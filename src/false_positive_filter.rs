//! Enhanced False Positive Filter
//!
//! This module implements the second of three filtering layers in the scanner pipeline:
//!
//! **Layer 1** (`scanner.rs::should_report_vulnerability`) -- context-aware per-category
//! filtering applied at detection time.
//!
//! **Layer 2** (this module) -- post-detection filtering that operates on the full list of
//! findings. It removes false positives through:
//!   1. **Safe-pattern matching**: recognizes well-known safe implementations (ReentrancyGuard,
//!      SafeMath, SafeERC20, ECDSA.recover, etc.) and suppresses findings they already guard.
//!   2. **Contract-context extraction**: detects Solidity version, imported libraries,
//!      inheritance chains, custom modifiers, and audit annotations to inform per-category
//!      filtering decisions.
//!   3. **Category-specific filters**: each vulnerability category has a dedicated filter
//!      function that checks for mitigating patterns (e.g., `nonReentrant` on a function,
//!      `onlyOwner` modifier for access-control, `SafeERC20` for unchecked returns).
//!   4. **Confidence adjustment**: raises or lowers the confidence score depending on
//!      whether safety measures are present (library usage, audit annotations, test context).
//!   5. **Deduplication**: removes exact (line, category) duplicates and merges related
//!      findings from the same code region, keeping only the highest-severity entry.
//!
//! **Layer 3** (advanced analyzers: `reachability_analyzer.rs`, `logic_analyzer.rs`) --
//! structural analysis that checks call-graph reachability and logic-level correctness.
//!
//! Together the three layers achieve 90%+ false-positive reduction while maintaining high
//! detection accuracy.

use crate::vulnerabilities::{Vulnerability, VulnerabilityCategory, VulnerabilitySeverity};
use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::HashSet;

/// Per-call-site regex cache. See `advanced_analysis::re!` for rationale.
/// Each macro expansion creates its own `static Lazy<Regex>` so the pattern is
/// compiled exactly once for the lifetime of the process.
macro_rules! re {
    ($pat:expr) => {{
        static RE: Lazy<Regex> = Lazy::new(|| Regex::new($pat).unwrap());
        &*RE
    }};
}

/// Configuration knobs that control how aggressively the false-positive filter
/// suppresses findings. All boolean flags default to `true` (trust safe libraries,
/// use version-aware filtering, etc.) except `strict_mode` which defaults to `false`.
#[derive(Clone)]
pub struct FilterConfig {
    /// When `true`, findings already guarded by OpenZeppelin patterns are suppressed.
    pub trust_openzeppelin: bool,
    /// When `true`, findings already guarded by Solmate patterns are suppressed.
    pub trust_solmate: bool,
    /// When `true`, findings already guarded by Solady patterns are suppressed.
    pub trust_solady: bool,
    /// When `true`, the Solidity compiler version is used to suppress findings that
    /// are handled by the compiler itself (e.g., overflow checks in 0.8+).
    pub version_aware_filtering: bool,
    /// When `true`, semantic analysis of code patterns (CEI ordering, modifier
    /// presence, etc.) is applied during filtering.
    pub semantic_analysis: bool,
    /// Findings with a confidence score below this threshold (0--100) are dropped
    /// after all other filtering and confidence adjustments have been applied.
    pub min_confidence: u8,
    /// When `true`, enables more aggressive filtering: all findings in test/mock
    /// contracts are suppressed entirely.
    pub strict_mode: bool,
}

impl Default for FilterConfig {
    fn default() -> Self {
        Self {
            trust_openzeppelin: true,
            trust_solmate: true,
            trust_solady: true,
            version_aware_filtering: true,
            semantic_analysis: true,
            min_confidence: 0,
            strict_mode: false,
        }
    }
}

/// Contextual information extracted from the contract source code. This is built
/// once per file by `extract_context()` and then passed to every per-category
/// filter so that filtering decisions can take the whole contract into account
/// (e.g., compiler version, library imports, modifier definitions).
#[derive(Debug, Default)]
pub struct ContractContext {
    /// The raw Solidity version string from the pragma (e.g., "0.8.20").
    pub solidity_version: Option<String>,
    /// `true` if the compiler version is 0.8.x or higher (built-in overflow checks).
    pub is_solidity_0_8_plus: bool,
    /// `true` if the contract uses the SafeMath library (pre-0.8 overflow protection).
    pub uses_safemath: bool,
    /// `true` if a ReentrancyGuard / nonReentrant pattern is detected.
    pub uses_reentrancy_guard: bool,
    /// `true` if the contract imports from `@openzeppelin`.
    pub uses_openzeppelin: bool,
    /// `true` if the contract imports from `solmate`.
    pub uses_solmate: bool,
    /// `true` if the contract imports from `solady`.
    pub uses_solady: bool,
    /// `true` if the contract uses SafeERC20 or `.safeTransfer()`.
    pub uses_safe_erc20: bool,
    /// `true` if the file contains only `interface` declarations and no `contract`.
    pub is_interface_only: bool,
    /// The source with all comments stripped, computed once per file. Whole-file
    /// "safe pattern" regexes match against this rather than the raw source so that
    /// prose in a comment cannot suppress a real finding.
    pub code_only: String,
    /// `true` if the file declares a `library` (not a contract).
    pub is_library: bool,
    /// `true` if the file is a Foundry/Hardhat test contract.
    pub is_test_contract: bool,
    /// `true` if the contract name or content indicates a mock.
    /// Line ranges (1-based, inclusive) of contracts that are themselves mocks or test
    /// helpers. Findings are checked against these per-line; see `mock_contract_spans`.
    pub mock_spans: Vec<(usize, usize)>,
    /// Line ranges (1-based, inclusive) of the BODIES of `interface` declarations -- from
    /// the line after `interface X {` to its closing brace. See `interface_body_spans`.
    pub interface_spans: Vec<(usize, usize)>,
    /// Titles of the findings that SURVIVED filtering outside every interface body. Filled
    /// in by `filter()` after its first pass (it depends on the findings, not just the
    /// source); used to decide whether a finding anchored on a prototype duplicates one
    /// on real code.
    pub titles_outside_interfaces: HashSet<String>,
    /// Brace-matched functions, modifiers and contracts of `code_only`; the basis of
    /// every local-evidence decision. See [`SourceIndex`].
    pub(crate) index: SourceIndex,
    /// `true` if any access-control pattern (Ownable, AccessControl, etc.) is detected.
    pub has_access_control: bool,
    /// Names of all `modifier` declarations found in the contract.
    pub custom_modifiers: Vec<String>,
    /// Modifier names that are KNOWN NOT to check the caller: the in-file declarations whose
    /// body performs no caller check, plus the same verdict from the resolved inheritance
    /// chain. No filter may credit one of these as access control, however familiar its
    /// name -- a vendored `modifier onlyOwner() { _; }` is the whole bug in several
    /// incidents. See [`has_local_access_control`].
    pub non_access_modifiers: Vec<String>,
    /// Names of contracts/interfaces in the `is` clause of the contract declaration.
    pub inherited_contracts: Vec<String>,
    /// Paths of all `import` statements.
    pub imported_files: Vec<String>,
    /// Any `@audit`, `@security`, `// SAFE:`, or `// AUDITED` annotations found.
    pub audit_annotations: Vec<String>,
}

/// The main false-positive filtering engine. It holds a `FilterConfig` and a
/// pre-compiled set of `SafePattern` regexes. Call `filter()` to run the full
/// pipeline (context extraction -> per-category filtering -> confidence
/// adjustment -> deduplication) on a list of findings.
pub struct FalsePositiveFilter {
    /// User-supplied configuration controlling filter aggressiveness. Readable through
    /// [`FalsePositiveFilter::config`] so a caller can layer `[settings]` from a config
    /// file on top of it instead of rebuilding from `FilterConfig::default()`.
    config: FilterConfig,
    /// Pre-compiled regexes that match known-safe implementations. If any of
    /// these match the contract source for a finding's category, the finding
    /// is suppressed.
    safe_patterns: Vec<SafePattern>,
}

/// A single safe-pattern rule: if `pattern` matches the contract source and the
/// finding's category equals `category`, the finding is considered a false
/// positive and is suppressed.
#[derive(Debug)]
struct SafePattern {
    /// The vulnerability category this pattern guards against.
    category: VulnerabilityCategory,
    /// A regex that matches known-safe code constructs for this category.
    /// `&'static Regex` because patterns come from the per-call-site `re!` cache —
    /// each is compiled exactly once at first use and lives for the process lifetime.
    pattern: &'static Regex,
}

/// Pull the backticked identifier out of a finding title, e.g.
/// ``Unchecked Arithmetic on State Variable `totalFees` `` -> `totalFees`.
///
/// Used by deduplication to avoid merging findings that are about different
/// variables. Titles without a backticked subject return `None`, which leaves the
/// existing merge behaviour untouched.
fn subject_identifier(title: &str) -> Option<&str> {
    let start = title.find('`')? + 1;
    let rest = &title[start..];
    let end = rest.find('`')?;
    let ident = &rest[..end];
    if ident.is_empty() {
        None
    } else {
        Some(ident)
    }
}

/// The declaration line of the function containing `line` (1-based).
///
/// Scans backwards to the nearest `function`/`constructor` declaration. Returns
/// `None` at contract level, where there is no enclosing function.
fn enclosing_function_signature(content: &str, line: usize) -> Option<String> {
    let lines: Vec<&str> = content.lines().collect();
    if line == 0 || line > lines.len() {
        return None;
    }
    let decl = re!(r"^\s*(function\s+\w+|constructor\s*\()");
    lines[..line]
        .iter()
        .rev()
        .find(|l| decl.is_match(l))
        .map(|l| format!(" {} ", l.trim()))
}

/// Is this file a test/script harness?
///
/// THE ONE implementation of that judgement, shared by the layer-1 filter (`scanner.rs`)
/// and this module, so the two can never disagree.
///
/// `code_only` MUST be comment- and string-stripped source (`parser::strip_comments`, or
/// `strip_comments_and_strings`). Every previous variant of this test ran on the RAW file
/// with bare `contains`, so a comment -- `// This contract is Tested by CI`, a leftover
/// `// import "hardhat/console.sol"` -- or a contract named `Testable` marked a production
/// file as a test harness. Combined with `strict_mode` (the CLI default) that took the
/// whole report to zero findings.
///
/// Evidence required, in code:
///   * an import that exists only in a test/script harness, as a real `import` statement, or
///   * a contract that inherits a recognised test base (word-boundaried, so `is Testable`
///     and `is TestHelper` do not match).
///
/// Is the `x.safeTransfer(..)` / `x.safeTransferFrom(..)` on `line` an ERC-20 move through
/// SafeERC20 rather than an ERC-721/1155 transfer with a receiver hook?
///
/// The name alone cannot tell them apart, so this reads the type evidence of the
/// contract's own scope (`scope` = `SourceIndex::contract_body`): it attaches SafeERC20
/// with `using`, and it never names an ERC-721/ERC-1155 type that could be the receiver.
/// Only the member call qualifies: `_safeMint`, `_safeTransfer` and
/// `safeBatchTransferFrom` are NFT-only names. ERC-777 hooks are a separate category.
pub(crate) fn is_safe_erc20_transfer(line: &str, scope: &str) -> bool {
    re!(r"\.\s*safeTransfer(?:From)?\s*\(").is_match(line)
        && re!(r"\busing\s+SafeERC20\w*\s+for\b").is_match(scope)
        && !re!(r"721|1155").is_match(scope)
}

pub(crate) fn is_test_contract(code_only: &str) -> bool {
    // `import ... "forge-std/Test.sol"` and friends: the path must appear in an import
    // statement, not merely somewhere in the file.
    //
    // `hardhat/console.sol` is deliberately NOT here. It is a logging library that
    // production contracts import during development and routinely ship with (two of
    // SecondSwap's audited contracts do); counting it as a harness skipped every
    // analyzer layer for those files.
    if re!(
        r#"(?s)\bimport\b[^;]{0,200}?["'][^"']*(?:forge-std/(?:Test|Script)\.sol|ds-test/test\.sol|truffle/Assert\.sol)["']"#
    )
    .is_match(code_only)
    {
        return true;
    }
    TEST_BASE_RE.is_match(code_only)
}

/// A contract that inherits a recognised test base contract. Word-boundaried so that
/// `is Testable` / `is TestHelper` do not count as a test harness.
static TEST_BASE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\bcontract\s+\w+\s+is\s+[^{;]*\b(?:Test|DSTest|StdCheats|StdAssertions|Script)\b")
        .expect("invalid test-base regex")
});

/// Does this code keep its state in ERC-7201 namespaced storage?
///
/// The evidence is the accessor's mechanism, not the `@custom:storage-location erc7201:`
/// NatSpec tag: a tag is a comment (a claim, and invisible in comment-stripped source),
/// whereas `$.slot := LOCATION` is what actually relocates the struct. The right-hand
/// side must be a CONSTANT -- a `bytes32 ... constant` declared in the file or a 32-byte
/// literal. That is what separates a namespaced-storage accessor from OpenZeppelin's
/// `StorageSlot` helpers (`r.slot := slot`, a parameter), which ordinary proxies with
/// plain sequential state use all the time.
/// Does `text` declare `name` and assign it a value: `... <name> = ...`?
/// `name` must appear as a whole identifier immediately before the `=`.
fn declares_name_then_value(text: &str, name: &str) -> bool {
    let Some(eq) = text.find('=') else {
        return false;
    };
    let head = text[..eq].trim_end();
    let Some(before) = head.strip_suffix(name) else {
        return false;
    };
    before
        .chars()
        .next_back()
        .is_none_or(|c| !(c.is_alphanumeric() || c == '_' || c == '$'))
}

pub(crate) fn uses_namespaced_storage(code: &str) -> bool {
    re!(r"\.slot\s*:=\s*(0x[0-9a-fA-F]{64}|[A-Za-z_]\w*)")
        .captures_iter(code)
        .filter_map(|caps| caps.get(1))
        .any(|rhs| {
            let rhs = rhs.as_str();
            if rhs.starts_with("0x") {
                return true;
            }
            // `bytes32 private constant NAME =` / `bytes32 constant internal NAME =`.
            // Found by a plain scan of the `constant` declarations rather than by compiling
            // a pattern per matched slot assignment (this runs per scanned file).
            code.lines()
                .any(|text| text.contains(" constant ") && declares_name_then_value(text, rhs))
        })
}

/// Does the contract whose declaration is the FIRST line of `lines` declare storage of
/// its own that is laid out sequentially (and can therefore collide across upgrades)?
///
/// Walks the brace-matched contract body and looks only at depth 1, so locals inside
/// functions and struct members do not count. `constant`/`immutable`/`transient` values
/// occupy no storage slot and are skipped. The previous test for "has state variables"
/// was `^\s+(uint|address|...)\s+` over the whole FILE, which every indented local
/// declaration satisfies -- and so did `address private immutable __self` in
/// `UUPSUpgradeable`, a contract with no storage at all.
pub(crate) fn contract_declares_sequential_state<'a>(lines: impl Iterator<Item = &'a str>) -> bool {
    contract_storage_facts(lines).0
}

/// `(declares sequential state, reserves a __gap)` for the contract whose declaration is
/// the first line of `lines`. Both facts are per CONTRACT: in a file with several
/// contracts, one contract's gap says nothing about its neighbour's layout.
pub(crate) fn contract_storage_facts<'a>(lines: impl Iterator<Item = &'a str>) -> (bool, bool) {
    let state_var = re!(
        r"^\s*(?:mapping\s*\(|(?:u?int\d*|address|bool|string|bytes\d*|[A-Z]\w*(?:\.\w+)?)(?:\s+payable)?(?:\s*\[[^\]]*\])*\s+(?:(?:public|private|internal|override)\s+)*\w+\s*(?:=|;))"
    );
    let mut depth: i32 = 0;
    let mut opened = false;
    let mut has_state = false;
    let mut has_gap = false;
    let masked =
        crate::parser::strip_comments_and_strings(&lines.take(4000).collect::<Vec<_>>().join("\n"));
    for line in masked.lines() {
        // Doc-comment continuation lines (` * {IERC20-approve} ...`) carry prose braces.
        let head = line.trim_start();
        if head.starts_with('*') || head.starts_with("/*") {
            continue;
        }
        if opened && depth == 1 && state_var.is_match(line) {
            if line.contains("__gap") {
                has_gap = true;
            } else if !line.contains(" constant ")
                && !line.contains(" immutable ")
                && !line.contains(" transient ")
            {
                let is_other_member = [
                    "function",
                    "event",
                    "error",
                    "modifier",
                    "using",
                    "struct",
                    "enum",
                    "return",
                    "emit",
                    "constructor",
                    "type ",
                ]
                .iter()
                .any(|kw| head.starts_with(kw));
                if !is_other_member {
                    has_state = true;
                }
            }
        }
        for ch in line.chars() {
            match ch {
                '{' => {
                    opened = true;
                    depth += 1;
                }
                '}' => depth -= 1,
                _ => {}
            }
        }
        if opened && depth <= 0 {
            break;
        }
    }
    (has_state, has_gap)
}

/// The full header (from `function` to the opening `{` or terminating `;`, possibly over
/// several lines) of the function enclosing 0-based line `idx`. `None` at contract level.
///
/// Unlike [`enclosing_function_signature`], which returns only the declaration LINE, this
/// sees mutability and visibility keywords that OpenZeppelin-style formatting puts on
/// continuation lines (`) internal pure returns (...) {`).
pub(crate) fn enclosing_function_header(lines: &[&str], idx: usize) -> Option<String> {
    let decl = re!(r"^\s*(?:function\s+\w+|constructor\s*\(|modifier\s+\w+)");
    let start = (0..=idx.min(lines.len().checked_sub(1)?))
        .rev()
        .take(400)
        .find(|&i| decl.is_match(lines[i]))?;
    let mut header = String::new();
    for line in lines.iter().skip(start).take(25) {
        let masked = crate::parser::strip_comments_and_strings(line);
        let code = masked.as_str();
        if let Some(stop) = code.find(['{', ';']) {
            header.push_str(&code[..stop]);
            break;
        }
        header.push_str(code);
        header.push(' ');
    }
    Some(header)
}

// ============================================================================
// LOCAL EVIDENCE
//
// A mitigation may excuse a finding only if it is LOCAL to that finding. The filter
// used to ask "does `onlyOwner` / `nonReentrant` / `using SafeERC20` occur anywhere in
// this file?" and, if so, dropped every finding of the category in the whole file. The
// most common real access-control bug is "five setters carry `onlyOwner`, the sixth
// forgot it" -- and the five guarded ones are precisely what silenced the sixth.
//
// Local means: the enclosing function's header (its modifiers) and brace-matched body,
// plus the in-file modifiers and internal helpers it demonstrably invokes, resolved
// only within the same contract and its in-file base contracts. A finding outside any
// function (a contract declaration, a state variable) is judged against its whole
// CONTRACT (plus in-file bases and file-level declarations), never the whole file.
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CallableKind {
    Function,
    Modifier,
    /// constructor / receive / fallback
    Special,
}

/// A function, modifier or special function with a body. Lines are 1-based, inclusive.
#[derive(Debug, Clone)]
pub(crate) struct Callable {
    pub kind: CallableKind,
    pub name: String,
    pub start: usize,
    pub end: usize,
}

/// A `contract` / `abstract contract` / `library` body. Lines are 1-based, inclusive.
#[derive(Debug, Clone)]
pub(crate) struct ContractSpan {
    pub name: String,
    /// `abstract contract X` or `library X`: code whose callers can live in another file
    /// (a derived contract, a `using L for T` consumer), so its internal functions are
    /// entry points as far as this file can tell.
    pub extends_elsewhere: bool,
    pub bases: Vec<String>,
    pub start: usize,
    pub end: usize,
}

/// Brace-matched structure of one comment-stripped source file, built once per file.
#[derive(Debug, Default)]
pub(crate) struct SourceIndex {
    lines: Vec<String>,
    pub callables: Vec<Callable>,
    pub contracts: Vec<ContractSpan>,
}

/// What can be seen from one finding's position.
#[derive(Debug, Default)]
pub(crate) struct LocalEvidence {
    /// `true` when the finding lies inside a function/modifier body or on its header.
    pub in_function: bool,
    /// Enclosing function: `function f(...) external onlyOwner returns (...)`.
    pub header: String,
    /// The MODIFIER POSITION of the header: what follows the parameter list's closing
    /// `)`, with the `returns (...)` clause removed. A guard's NAME is evidence only here;
    /// `function f(bool lock)` or `function setAdmin(address auth)` name a parameter.
    pub modifiers: String,
    /// Enclosing function: everything from its opening brace.
    pub body: String,
    /// Text of the in-file modifiers and internal helpers reachable from the function
    /// (or, for a contract-level finding, the contract, its in-file bases and the
    /// file-level declarations).
    pub closure: String,
}

impl LocalEvidence {
    /// Body plus everything it reaches: where an inline guard may live.
    pub fn reachable_code(&self) -> String {
        format!("{}\n{}", self.body, self.closure)
    }
}

/// The modifier position of a function header: the text after the parameter list's
/// closing parenthesis, minus any `returns (...)` clause. Parameters and return values
/// can be named anything (`lock`, `auth`, `owner`); only this part names modifiers.
pub(crate) fn modifier_position(header: &str) -> String {
    let Some(open) = header.find('(') else {
        return String::new();
    };
    let mut depth = 0usize;
    let mut close = None;
    for (i, ch) in header[open..].char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(open + i);
                    break;
                }
            }
            _ => {}
        }
    }
    let Some(close) = close else {
        return String::new();
    };
    re!(r"\breturns\s*\([^)]*\)")
        .replace_all(&header[close + 1..], " ")
        .into_owned()
}

/// Last line (0-based index) of the brace-matched block opening at or after `start`.
/// `None` for a prototype (`;` before any `{`) or an unterminated block.
fn block_end(lines: &[String], start: usize) -> Option<usize> {
    let mut depth: i32 = 0;
    let mut opened = false;
    for (offset, line) in lines.iter().enumerate().skip(start) {
        for ch in line.chars() {
            match ch {
                '{' => {
                    opened = true;
                    depth += 1;
                }
                '}' => depth -= 1,
                ';' if !opened => return None,
                _ => {}
            }
        }
        if opened && depth <= 0 {
            return Some(offset);
        }
    }
    None
}

impl SourceIndex {
    /// Builds from any source text: comments AND string-literal contents are blanked
    /// here (line numbers preserved), so prose can never count as a mitigation and a
    /// brace inside a literal (`emit Log("{")`, on-chain JSON metadata) can never
    /// unbalance a block. Idempotent on already-stripped input.
    pub fn new(code: &str) -> Self {
        let masked = crate::parser::strip_comments_and_strings(code);
        let lines: Vec<String> = masked.lines().map(str::to_string).collect();
        let callable_decl = re!(
            r"^\s*(?:(function)\s+(\w+)|(modifier)\s+(\w+)|(constructor)\s*\(|(receive)\s*\(|(fallback)\s*\()"
        );
        let contract_decl =
            re!(r"^\s*(?:abstract\s+)?(?:contract|library)\s+(\w+)(?:\s+is\s+([^{]*))?");

        let mut callables = Vec::new();
        let mut contracts = Vec::new();
        for idx in 0..lines.len() {
            if let Some(caps) = contract_decl.captures(&lines[idx]) {
                if let Some(end) = block_end(&lines, idx) {
                    // The `is` list may continue on following lines up to the `{`.
                    let mut inheritance = caps.get(2).map_or("", |m| m.as_str()).to_string();
                    if !lines[idx].contains('{') {
                        for next in lines.iter().skip(idx + 1).take(12) {
                            let (head, done) = match next.find('{') {
                                Some(at) => (&next[..at], true),
                                None => (next.as_str(), false),
                            };
                            inheritance.push(' ');
                            inheritance.push_str(head);
                            if done {
                                break;
                            }
                        }
                    }
                    let bases = inheritance
                        .trim_start()
                        .trim_start_matches("is ")
                        .split(',')
                        .filter_map(|b| {
                            b.trim()
                                .split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '.'))
                                .find(|t| !t.is_empty() && *t != "is")
                                .map(|t| t.rsplit('.').next().unwrap_or(t).to_string())
                        })
                        .collect();
                    let head = lines[idx].trim_start();
                    contracts.push(ContractSpan {
                        name: caps.get(1).map_or("", |m| m.as_str()).to_string(),
                        extends_elsewhere: head.starts_with("abstract")
                            || head.starts_with("library"),
                        bases,
                        start: idx + 1,
                        end: end + 1,
                    });
                }
                continue;
            }
            if let Some(caps) = callable_decl.captures(&lines[idx]) {
                let (kind, name) = if caps.get(1).is_some() {
                    (
                        CallableKind::Function,
                        caps.get(2).map_or("", |m| m.as_str()),
                    )
                } else if caps.get(3).is_some() {
                    (
                        CallableKind::Modifier,
                        caps.get(4).map_or("", |m| m.as_str()),
                    )
                } else {
                    (CallableKind::Special, "")
                };
                if let Some(end) = block_end(&lines, idx) {
                    callables.push(Callable {
                        kind,
                        name: name.to_string(),
                        start: idx + 1,
                        end: end + 1,
                    });
                }
            }
        }
        Self {
            lines,
            callables,
            contracts,
        }
    }

    /// The index for a file, memoised on the raw content so the layer-1 filter (which is
    /// invoked once per rule match) does not rebuild it for every match of the same file.
    /// One entry per thread: each scanning thread works through one file at a time.
    pub fn for_source(raw: &str) -> std::rc::Rc<SourceIndex> {
        use std::cell::RefCell;
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        use std::rc::Rc;
        thread_local! {
            static LAST: RefCell<Option<(u64, usize, Rc<SourceIndex>)>> = const { RefCell::new(None) };
        }
        let mut hasher = DefaultHasher::new();
        raw.hash(&mut hasher);
        let key = (hasher.finish(), raw.len());
        LAST.with(|slot| {
            if let Some((h, len, index)) = slot.borrow().as_ref() {
                if (*h, *len) == key {
                    return Rc::clone(index);
                }
            }
            let index = Rc::new(SourceIndex::new(raw));
            *slot.borrow_mut() = Some((key.0, key.1, Rc::clone(&index)));
            index
        })
    }

    fn text(&self, start: usize, end: usize) -> String {
        let from = start.saturating_sub(1).min(self.lines.len());
        let to = end.min(self.lines.len());
        self.lines[from..to.max(from)].join("\n")
    }

    /// Innermost callable containing `line` (1-based).
    pub fn callable_at(&self, line: usize) -> Option<&Callable> {
        self.callables
            .iter()
            .filter(|c| line >= c.start && line <= c.end)
            .min_by_key(|c| c.end - c.start)
    }

    fn contract_index_at(&self, line: usize) -> Option<usize> {
        self.contracts
            .iter()
            .position(|c| line >= c.start && line <= c.end)
    }

    /// The contract at `line` plus every in-file contract it inherits from, transitively.
    fn lineage(&self, line: usize) -> Vec<usize> {
        let Some(root) = self.contract_index_at(line) else {
            return Vec::new();
        };
        let mut seen = vec![root];
        let mut cursor = 0;
        while cursor < seen.len() {
            let bases = self.contracts[seen[cursor]].bases.clone();
            for base in bases {
                if let Some(i) = self.contracts.iter().position(|c| c.name == base) {
                    if !seen.contains(&i) {
                        seen.push(i);
                    }
                }
            }
            cursor += 1;
        }
        seen
    }

    /// Is `callable` visible from `line`: same contract, an in-file base, or file level?
    fn visible_from(&self, callable: &Callable, lineage: &[usize]) -> bool {
        match self.contract_index_at(callable.start) {
            None => true,
            Some(owner) => lineage.is_empty() || lineage.contains(&owner),
        }
    }

    /// File-level declarations: everything outside every contract body (imports, pragma,
    /// `using ... for ... global`, free functions). These really are file-global facts.
    fn preamble(&self) -> String {
        self.lines
            .iter()
            .enumerate()
            .filter(|(i, _)| self.contract_index_at(i + 1).is_none())
            .map(|(_, l)| l.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Is `other` inside the contract at `line` or one of its in-file bases?
    pub fn in_lineage_of(&self, other: usize, line: usize) -> bool {
        self.contract_index_at(other)
            .is_some_and(|owner| self.lineage(line).contains(&owner))
    }

    /// Whole-contract scope for `line`: its contract, in-file bases, and the preamble.
    /// Falls back to the whole file only when `line` is in no contract at all.
    pub fn contract_scope(&self, line: usize) -> String {
        let lineage = self.lineage(line);
        if lineage.is_empty() {
            return self.lines.join("\n");
        }
        let mut scope = self.preamble();
        for i in lineage {
            scope.push('\n');
            scope.push_str(&self.text(self.contracts[i].start, self.contracts[i].end));
        }
        scope
    }

    /// The whole file with comments and string contents blanked out and line numbers
    /// preserved: the text every structural analysis should be built on.
    pub fn masked_source(&self) -> String {
        self.lines.join("\n")
    }

    /// Is `line` inside an `abstract contract` or a `library`? See
    /// [`ContractSpan::extends_elsewhere`].
    pub fn line_is_in_abstract_or_library(&self, line: usize) -> bool {
        self.contracts
            .iter()
            .filter(|c| line >= c.start && line <= c.end)
            .min_by_key(|c| c.end - c.start)
            .is_some_and(|c| c.extends_elsewhere)
    }

    /// Is `line` inside a `library` body (as opposed to a contract, abstract or not)?
    /// A library declares no storage, so the operands of its arithmetic all come from
    /// callers that may live in another file.
    pub fn line_is_in_library(&self, line: usize) -> bool {
        self.contracts
            .iter()
            .filter(|c| line >= c.start && line <= c.end)
            .min_by_key(|c| c.end - c.start)
            .and_then(|c| self.lines.get(c.start.saturating_sub(1)))
            .is_some_and(|decl| decl.trim_start().starts_with("library"))
    }

    /// Name of the innermost contract/library whose body contains `line`, in CODE.
    /// `None` for a line outside every contract (pragma, import, free function).
    pub fn contract_name_at(&self, line: usize) -> Option<&str> {
        self.contracts
            .iter()
            .filter(|c| line >= c.start && line <= c.end)
            .min_by_key(|c| c.end - c.start)
            .map(|c| c.name.as_str())
    }

    /// The contract at `line` and its in-file bases only -- no file-level declarations.
    /// For TRIGGER conditions ("does this contract make an external call?"), where an
    /// import line mentioning `.call` or a free function must not count.
    pub fn contract_body(&self, line: usize) -> String {
        let lineage = self.lineage(line);
        if lineage.is_empty() {
            return self.lines.join("\n");
        }
        lineage
            .into_iter()
            .map(|i| self.text(self.contracts[i].start, self.contracts[i].end))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Everything that may legitimately excuse a finding at `line`.
    pub fn local_evidence(&self, line: usize) -> LocalEvidence {
        let Some(origin) = self.callable_at(line) else {
            return LocalEvidence {
                in_function: false,
                closure: self.contract_scope(line),
                ..Default::default()
            };
        };
        let full = self.text(origin.start, origin.end);
        let split = full.find('{').unwrap_or(full.len());
        let (header, body) = (full[..split].to_string(), full[split..].to_string());

        // Breadth-first over what the function invokes: modifiers named in a header,
        // internal (non-member) calls in a body. Three levels covers the usual
        // `onlyOwner` -> `_checkOwner()` -> `owner()` chain; the caps bound the cost.
        const MAX_DEPTH: usize = 3;
        const MAX_CALLABLES: usize = 24;
        let lineage = self.lineage(line);
        let call = re!(r"(?:^|[^\w.])([A-Za-z_]\w*)\s*\(");
        let ident = re!(r"[A-Za-z_]\w*");
        let mut visited: Vec<usize> = Vec::new();
        let mut frontier: Vec<(String, String)> = vec![(header.clone(), body.clone())];
        let mut closure = String::new();
        for _ in 0..MAX_DEPTH {
            let mut next = Vec::new();
            for (head, text) in &frontier {
                // Only the modifier position: a parameter named after a modifier
                // (`bool lock`) must not pull that modifier's body into the evidence.
                let position = modifier_position(head);
                let modifier_names: Vec<&str> =
                    ident.find_iter(&position).map(|m| m.as_str()).collect();
                let called: Vec<&str> = call
                    .captures_iter(text)
                    .filter_map(|c| c.get(1).map(|m| m.as_str()))
                    .collect();
                for (i, candidate) in self.callables.iter().enumerate() {
                    if visited.len() >= MAX_CALLABLES {
                        break;
                    }
                    if candidate.start == origin.start
                        || visited.contains(&i)
                        || candidate.name.is_empty()
                        || !self.visible_from(candidate, &lineage)
                    {
                        continue;
                    }
                    let invoked = match candidate.kind {
                        CallableKind::Modifier => modifier_names.contains(&candidate.name.as_str()),
                        CallableKind::Function => called.contains(&candidate.name.as_str()),
                        CallableKind::Special => false,
                    };
                    if invoked {
                        visited.push(i);
                        let text = self.text(candidate.start, candidate.end);
                        let split = text.find('{').unwrap_or(text.len());
                        next.push((text[..split].to_string(), text[split..].to_string()));
                        closure.push_str(&text);
                        closure.push('\n');
                    }
                }
            }
            if next.is_empty() {
                break;
            }
            frontier = next;
        }

        LocalEvidence {
            in_function: true,
            modifiers: modifier_position(&header),
            header,
            body,
            closure,
        }
    }

    /// First and last line (1-based, inclusive) of the innermost `unchecked { ... }` block
    /// containing `line`, bounded by its own braces -- two back-to-back blocks are two
    /// spans, not one.
    pub fn unchecked_block_span(&self, line: usize) -> Option<(usize, usize)> {
        let origin = self.callable_at(line)?;
        let opener = re!(r"\bunchecked\s*\{");
        let mut depth: i32 = 0;
        // (depth of the block's `{`, line it opened on)
        let mut open: Vec<(i32, usize)> = Vec::new();
        let mut best: Option<(usize, usize)> = None;
        for number in origin.start..=origin.end {
            let text = self.lines.get(number - 1)?;
            let starts: Vec<usize> = opener.find_iter(text).map(|m| m.end() - 1).collect();
            for (at, ch) in text.char_indices() {
                match ch {
                    '{' => {
                        depth += 1;
                        if starts.contains(&at) {
                            open.push((depth, number));
                        }
                    }
                    '}' => {
                        if open.last().map(|(d, _)| *d) == Some(depth) {
                            let (_, from) = open.pop().expect("checked non-empty");
                            let contains = from <= line && line <= number;
                            let tighter = best.is_none_or(|(s, e)| number - from < e - s);
                            if contains && tighter {
                                best = Some((from, number));
                            }
                        }
                        depth -= 1;
                    }
                    _ => {}
                }
            }
        }
        best
    }

    /// Is `line` inside an `unchecked { ... }` block of its enclosing function?
    pub fn in_unchecked_block(&self, line: usize) -> bool {
        let Some(origin) = self.callable_at(line) else {
            return false;
        };
        let opener = re!(r"\bunchecked\s*\{");
        let mut depth: i32 = 0;
        let mut open_at: Vec<i32> = Vec::new();
        for number in origin.start..=line.min(origin.end) {
            let text = &self.lines[number - 1];
            let starts: Vec<usize> = opener.find_iter(text).map(|m| m.end() - 1).collect();
            let mut inside_on_this_line = !open_at.is_empty();
            for (at, ch) in text.char_indices() {
                match ch {
                    '{' => {
                        depth += 1;
                        if starts.contains(&at) {
                            open_at.push(depth);
                            inside_on_this_line = true;
                        }
                    }
                    '}' => {
                        if open_at.last() == Some(&depth) {
                            open_at.pop();
                        }
                        depth -= 1;
                    }
                    _ => {}
                }
            }
            if number == line {
                return inside_on_this_line;
            }
        }
        false
    }
}

/// A reentrancy guard that actually covers this finding.
///
/// In a function: a guard modifier named in its header (defined in-file or inherited --
/// the NAME in the header is the evidence, the definition may live in another file), or a
/// lock being taken in the body or in a modifier/helper it invokes. At contract level: the
/// contract (not the file) uses a guard.
pub(crate) fn has_local_reentrancy_guard(evidence: &LocalEvidence) -> bool {
    // Tested on the MODIFIER POSITION only. On the whole header, `function f(bool lock)`
    // -- or `Lock memory lock`, or `returns (bool lock)` -- passed as a guard. In modifier
    // position `lock` IS a modifier (Uniswap V2's), so the short names stay there.
    let by_name =
        re!(r"(?i)\bnonReentrant\w*|\bnoReentran\w*|\breentrancyGuard\w*|\block\b|\bmutex\b");
    let lock_taken = re!(
        r"(?i)\b_?locked\s*=\s*true|\b_?status\s*=\s*_?(?:ENTERED|2)\b|\b_?unlocked\s*=\s*(?:0|false)\b|\breentrancy_?lock\w*\s*=|_nonReentrantBefore\s*\(|_reentrancyGuardEntered\s*\("
    );
    if !evidence.in_function {
        return by_name.is_match(&evidence.closure) || lock_taken.is_match(&evidence.closure);
    }
    by_name.is_match(&evidence.modifiers) || lock_taken.is_match(&evidence.reachable_code())
}

/// Is the UUPS `_authorizeUpgrade` hook governing the contract at `line` guarded?
///
/// The hook must belong to that contract or one of its in-file bases, and must itself
/// carry access control (header modifier, or a caller check in its body / invoked
/// helpers). `function _authorizeUpgrade(address) internal override {}` is the canonical
/// UUPS bug and is NOT guarded, however many `onlyOwner`s the rest of the file contains.
pub(crate) fn authorize_upgrade_is_guarded(
    index: &SourceIndex,
    line: usize,
    non_authorizing: &[String],
) -> bool {
    let scoped = SourceIndex::new(&index.contract_scope(line));
    scoped
        .callables
        .iter()
        .filter(|c| c.name == "_authorizeUpgrade")
        .any(|hook| has_local_access_control(&scoped.local_evidence(hook.start), non_authorizing))
}

/// Names that are authorization guards when they come from OUTSIDE this file (OZ's
/// `onlyOwner`, Solmate's `requiresAuth`, DS-Auth's `auth`, ...). A modifier of one of
/// these names DECLARED IN THIS FILE is only credited when its own body checks the
/// caller -- see `has_local_access_control`.
static AUTHORIZATION_GUARD_NAME: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^(?:only[A-Za-z_]\w*|requiresAuth|auth|authorized|restricted)$")
        .expect("invalid authorization guard regex")
});

/// Every `modifier` name declared in `code` (which must be comment-stripped).
pub(crate) fn declared_modifier_names(code: &str) -> Vec<String> {
    re!(r"\bmodifier\s+(\w+)")
        .captures_iter(code)
        .filter_map(|c| c.get(1).map(|m| m.as_str().to_string()))
        .collect()
}

/// Names of the modifiers DECLARED in `code` whose own body actually restricts the caller.
///
/// "Any modifier declared in this file" was treated as access control by both filter layers,
/// so `function setOwner(address o) external validAddr(o)` -- a zero-address check -- hid a
/// Critical missing-authorization finding. A modifier earns the name only by checking
/// `msg.sender` / `_msgSender()`, or by delegating to something that does (`_checkOwner()`,
/// `_checkRole(...)`, `hasRole(...)`).
///
/// `code` must be comment-stripped source.
pub(crate) fn caller_restricting_modifiers(code: &str) -> Vec<String> {
    // `new`, deliberately, NOT the memoised `for_source`. This runs about three times per
    // file (twice from `build_scan_context`, once from `extract_context_with`), so routing
    // it through the memo looks like the obvious win. It was tried: over the 262
    // OpenZeppelin contracts, best of five runs each, 0.39s with `new` against 0.53s
    // through the memo.
    //
    // Treat that pair of numbers as "no reliable win", NOT as evidence that the memo is
    // expensive here. The first explanation written down -- that the single-entry memo
    // thrashes because these calls interleave with `for_source` calls carrying other text
    // -- was measured afterwards and is WRONG: 1480 calls, 1174 hits, 306 misses over 262
    // files, which is near the one-per-file floor. The more careful interleaved A/B below
    // also showed this whole area sits under the measurement noise, with the sign of the
    // difference following run order. Both readings are kept because the mistake is
    // instructive: a plausible cause was attached to a real-looking number, and only the
    // second measurement caught it.
    //
    // The follow-up -- a multi-entry cache, and the index built once per file -- was then
    // written and measured, and is NOT here because it does not pay. Do not write it again
    // without new numbers. What was built: a content-keyed LRU of the RESULT (a handful of
    // entries, each owning its own source string, compared for equality on a hash hit) to
    // collapse the two `build_scan_context` calls, plus `extract_context_with` reusing the
    // `SourceIndex` it has already built from the same `ctx.code_only` two statements
    // earlier instead of building a second one. Output over the 262 contracts was
    // byte-identical, and the call counts confirmed it did what it claimed: index builds
    // across a whole scan fell from 1273 to 796, the two `build_scan_context` calls became
    // one (262 hits on 524 calls), and `extract_context_with`'s 215 rebuilds went away.
    //
    // It is still not worth it, because the thing being eliminated is small. One pass of
    // this function over all 262 files costs ~22ms of single-threaded CPU (84us per file),
    // so the 477 parses removed are ~40ms against a ~1.02s single-threaded scan: ~4% of
    // CPU, and spread over the eight threads the scan actually runs on, ~5ms of a ~0.45s
    // wall clock. That is under the measurement noise. Interleaved A/B of the two binaries
    // in the shipping configuration, min of eight runs each, disagreed about the SIGN
    // depending on which ran first: 0.423s vs 0.527s one way, 0.695s vs 0.765s the other.
    //
    // The remaining option -- threading one index per file down through `scanner.rs` --
    // buys the same ~40ms and no more, since 796 of the 1273 builds are already one per
    // file or close to it. `SourceIndex::for_source`'s single-entry memo was checked at the
    // same time and is not thrashing either: 1480 calls, 1174 hits, and its 306 misses over
    // 262 files are near the one-per-file floor. Index building is ~10% of a scan and most
    // of it is irreducible.
    let index = SourceIndex::new(code);
    index
        .callables
        .iter()
        .filter(|c| c.kind == CallableKind::Modifier && !c.name.is_empty())
        .filter(|c| has_local_access_control(&index.local_evidence(c.start), &[]))
        .map(|c| c.name.clone())
        .collect()
}

/// Does `code` declare `modifier <name>`? A plain scan rather than a formatted regex: this
/// runs per finding, and compiling a pattern per call showed up in profiles.
fn declares_modifier(code: &str, name: &str) -> bool {
    const KW: &str = "modifier";
    let is_word = |c: char| c.is_alphanumeric() || c == '_' || c == '$';
    for (at, _) in code.match_indices(KW) {
        if code[..at].chars().next_back().is_some_and(is_word) {
            continue;
        }
        let rest = code[at + KW.len()..].trim_start();
        if rest.len() == code[at + KW.len()..].len() {
            continue; // no whitespace after the keyword
        }
        if let Some(tail) = rest.strip_prefix(name) {
            if !tail.chars().next().is_some_and(is_word) {
                return true;
            }
        }
    }
    false
}

/// Is this finding's PREMISE that a privileged path exists, rather than a claim that
/// authorization is missing?
///
/// The access-control arm of the layer-1 filter suppresses a finding when the
/// enclosing function carries a caller-restricting modifier. That answers exactly one
/// question -- "could an arbitrary caller do this?" -- and it is the right answer for
/// `Missing Access Control on State-Changing Function`, `Critical Function Missing
/// Role Check`, `Unprotected Initialize Function` and friends.
///
/// It is the wrong answer, and a self-defeating one, for a rule whose regex only
/// matches BECAUSE the modifier is there. `Over-Privileged Admin Role` requires
/// `onlyRole(DEFAULT_ADMIN_ROLE)` on a mint/burn/transfer signature; `Role Assignment
/// Without Address Validation` requires `onlyRole` plus a `grantRole` of an
/// unvalidated argument. Both matches necessarily start on the `function ...` line, so
/// the suppression read the rule's own evidence as the rule's excuse and neither could
/// ever be reported. (`Role-Based Function with External Call` escaped only by
/// accident: its regex starts at `onlyRole(`, so the snippet handed to layer 1 holds
/// no `function` token and the modifier branch is skipped.)
///
/// The distinction is drawn from the title, in the vocabulary the two categories
/// already use: a claim of absent authorization ("access control", "role check",
/// "unprotected", "unauthorized") is answerable by a modifier; a statement about the
/// privileged path itself ("role", "privileged") is not. Titles that name neither --
/// `Missing Zero Address Validation`, `Missing Amount Validation` -- keep the
/// suppression: their harm really is bounded by who can reach the function.
pub(crate) fn premise_is_a_privileged_path(title: &str) -> bool {
    let title = title.to_ascii_lowercase();
    let claims_missing_authorization = title.contains("access control")
        || title.contains("role check")
        || title.contains("unprotected")
        || title.contains("unauthorized");
    let about_privilege = title.contains("role") || title.contains("privileg");
    about_privilege && !claims_missing_authorization
}

/// An authorization check that actually covers this finding.
///
/// `non_authorizing` names the modifiers whose definition is in reach and checks no caller;
/// they are never evidence. At contract level the contract (not the file) must use access
/// control somewhere.
///
/// A modifier counts as access control only when
///   * its resolved body (in-file, reached through `LocalEvidence::closure`) contains a
///     caller check -- `msg.sender`/`_msgSender()` compared, or handed to `_check*` /
///     `hasRole` / `require`; or
///   * it carries a known external guard name (`onlyOwner`, `onlyRole(...)`, `onlyAdmin`,
///     `auth`, `requiresAuth`, ...) and is NOT defined in this file, so its body lives in
///     a base contract whose guarantees we credit.
///
/// A no-op `modifier onlyOwner() { _; }` vendored into the file therefore counts for
/// nothing, and `validAddr(o)` on `setOwner` no longer hides the missing authorization.
pub(crate) fn has_local_access_control(
    evidence: &LocalEvidence,
    non_authorizing: &[String],
) -> bool {
    // `whenNotPaused` / `whenPaused` / `nonReentrant` were accepted here by name. They are
    // not authorization: they restrict WHEN a function may run, or whether it may be
    // re-entered -- never WHO may call it. `function setOwner(address a) external
    // nonReentrant` is callable by anybody, and because these are the most common
    // OpenZeppelin modifiers in existence, accepting them exempted every admin setter that
    // carried one. They are gone from the layer-1 keyword list too
    // (`Scanner::has_access_control_modifier`); the two must agree, or whichever layer
    // still credits them keeps the finding suppressed on its own -- which is also why
    // `initializer` / `reinitializer` stay here, matching the deliberate exception
    // documented at that keyword list.
    let guard_name = re!(
        r"\bonly[A-Za-z_]\w*|\brequiresAuth\b|\bauth\b|\bauthorized\b|\brestricted\b|\binitializer\b|\breinitializer\b"
    );
    let inline_check = re!(
        r"_checkOwner\s*\(|_checkRole\s*\(|_checkCanCall\s*\(|\bhasRole\s*\(|revert\s+\w*Unauthorized\w*|(?:require|if)\s*\([^;{}]*(?:msg\.sender|_msgSender\s*\(\s*\))\s*(?:==|!=)\s*[A-Za-z_]|(?:require|if)\s*\([^;{}]*[\w\])]\s*(?:==|!=)\s*(?:msg\.sender|_msgSender\s*\(\s*\))"
    );
    // `msg.sender != address(0)` authorizes nobody.
    let vs_zero = re!(
        r"(?:msg\.sender|_msgSender\s*\(\s*\))\s*(?:==|!=)\s*address\s*\(\s*0\s*\)|address\s*\(\s*0\s*\)\s*(?:==|!=)\s*(?:msg\.sender|_msgSender\s*\(\s*\))"
    );
    if !evidence.in_function {
        let scope = vs_zero.replace_all(&evidence.closure, "");
        return guard_name.is_match(&scope) || inline_check.is_match(&scope);
    }
    // Modifier position only: `function setAdmin(address auth)` names a parameter.
    let header_tokens: Vec<&str> = re!(r"[A-Za-z_]\w*")
        .find_iter(&evidence.modifiers)
        .map(|m| m.as_str())
        .collect();
    for token in &header_tokens {
        if !guard_name.is_match(token) {
            continue;
        }
        if !AUTHORIZATION_GUARD_NAME.is_match(token) {
            // `initializer` / `reinitializer`: accepted by name, as before.
            return true;
        }
        // An authorization name: definitions must prove themselves. `closure` holds the
        // bodies of the modifiers this function applies, so an in-file definition is always
        // there; `non_authorizing` carries the same verdict for definitions resolved in
        // another file through `inheritance.rs`.
        if non_authorizing.iter().any(|m| m == token) {
            continue;
        }
        if !declares_modifier(&evidence.closure, token) {
            return true;
        }
    }
    let reachable = evidence.reachable_code();
    inline_check.is_match(&vs_zero.replace_all(&reachable, ""))
}

/// Prove the narrow pull-payment idiom before suppressing the generic value-call
/// warning. This does not suppress CFG/state-write or cross-function findings.
/// The entire function must consist of snapshot, debit, payout and result check;
/// an unrelated debit, branch, helper, second call or later write fails the proof.
pub(crate) fn is_settled_pull_payment(content: &str, line: usize) -> bool {
    use crate::detections_2026::Source;
    let src = Source::new(content, content);
    let candidates: Vec<_> = src
        .funcs()
        .iter()
        .filter(|f| {
            src.line_of(f.body_off) <= line && line <= src.line_of(f.body_off + f.body.len())
        })
        .collect();
    if candidates.len() != 1 {
        return false;
    }
    let body: String = candidates[0]
        .body
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let Some(snapshot) =
        re!(r"^uint(?:256)?([A-Za-z_$][\w$]*)=([A-Za-z_$][\w$]*)\[(msg\.sender|_msgSender\(\))\];")
            .captures(&body)
    else {
        return false;
    };
    let amount = regex::escape(&snapshot[1]);
    let ledger = regex::escape(&snapshot[2]);
    let caller = regex::escape(&snapshot[3]);
    let event = r"(?:emit[A-Za-z_$][\w$]*\([^();{}]*\);)*";
    let pattern = format!(
        r#"^uint(?:256)?{amount}={ledger}\[{caller}\];(?:require\({amount}(?:>|!=)0(?:,"[^"]*")?\);)?(?:{ledger}\[{caller}\]=0;|delete{ledger}\[{caller}\];){event}\(bool([A-Za-z_$][\w$]*),\)=(?:{caller}|payable\({caller}\))\.call\{{value:{amount}\}}\(""\);(.*)$"#
    );
    let Some(re) = crate::advanced_analysis::cached_regex(&pattern) else {
        return false;
    };
    let Some(payout) = re.captures(&body) else {
        return false;
    };
    let success = regex::escape(&payout[1]);
    let tail = format!(
        r#"^(?:require\({success}(?:,"[^"]*")?\);|if\(!{success}\)(?:revert(?:[A-Za-z_$][\w$]*)?\([^();]*\);|\{{revert(?:[A-Za-z_$][\w$]*)?\([^();]*\);\}})){event}$"#
    );
    crate::advanced_analysis::cached_regex(&tail).is_some_and(|re| re.is_match(&payout[2]))
}

/// The source text of one function: its signature plus brace-matched body.
///
/// `lines` must start at the line holding the `function` keyword. Several filters used
/// to approximate "the function" as a fixed 15-20 line window, which is wrong in both
/// directions: a long function's guard falls outside the window (false positive), and a
/// short function's window bleeds into its neighbour, whose `require(msg.sender == owner)`
/// then excuses it (false negative). Comments are stripped so prose cannot act as a guard.
///
/// A declaration without a body (`function f() external;`) yields just that declaration.
pub(crate) fn function_text<'a>(lines: impl Iterator<Item = &'a str>) -> String {
    const MAX_LINES: usize = 400;
    let raw: Vec<&str> = lines.take(MAX_LINES).collect();
    // Strings blanked too: a `{` inside a literal must not keep the block open.
    let stripped = crate::parser::strip_comments_and_strings(&raw.join("\n"));

    let mut text = String::new();
    let mut depth: i32 = 0;
    let mut opened = false;
    for line in stripped.lines() {
        text.push_str(line);
        text.push('\n');
        for ch in line.chars() {
            match ch {
                '{' => {
                    opened = true;
                    depth += 1;
                }
                '}' => depth -= 1,
                _ => {}
            }
        }
        if (opened && depth <= 0) || (!opened && line.contains(';')) {
            break;
        }
    }
    text
}

/// Split the argument list that starts right after an opening parenthesis into its
/// top-level arguments. Returns `None` when the parenthesis never closes.
fn split_call_arguments(after_open_paren: &str) -> Option<Vec<&str>> {
    let mut depth = 0usize;
    let mut args = Vec::new();
    let mut start = 0usize;
    for (i, ch) in after_open_paren.char_indices() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                if depth == 0 {
                    let last = after_open_paren[start..i].trim();
                    if !last.is_empty() || !args.is_empty() {
                        args.push(last);
                    }
                    return Some(args);
                }
                depth -= 1;
            }
            ',' if depth == 0 => {
                args.push(after_open_paren[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    None
}

/// Is the function `name` declared `public`/`external` in this file?
///
/// `None` when the file holds no definition (the function is inherited). With several
/// overloads, every one must be externally visible: a single `internal` overload makes
/// the answer `Some(false)`, because the call site cannot be resolved to an overload here.
fn sibling_is_externally_visible(file_code: &str, name: &str) -> Option<bool> {
    let mut verdict = None;
    for (at, _) in file_code.match_indices(name) {
        let before = file_code[..at].trim_end();
        let is_definition = before.ends_with("function")
            && file_code[at + name.len()..].trim_start().starts_with('(')
            && before[..before.len() - "function".len()]
                .chars()
                .next_back()
                .is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
        if !is_definition {
            continue;
        }
        let rest = &file_code[at..];
        let header = &rest[..rest.find(['{', ';']).unwrap_or(rest.len())];
        let visible = re!(r"\b(?:public|external)\b").is_match(header);
        verdict = Some(verdict.unwrap_or(true) && visible);
    }
    verdict
}

/// Does the in-file function `name` DEBIT its first parameter -- reduce that account's
/// balance, burn from it, spend its allowance, or clear its slot?
///
/// `None` when the file holds no definition (inherited). With overloads, any one that
/// debits counts. This is what separates `_withdraw(address from, uint256 a) {
/// balances[from] -= a; ... }` (the caller as the debited principal) from
/// `_withdraw(address to, uint256 a) { to.call{value: a}("") }` (the caller as the
/// recipient of an open drain) -- the name stem alone cannot tell them apart.
///
/// The evidence is followed through in-file helpers: OpenZeppelin's `_transfer(from, ..)`
/// only calls `_update(from, ..)`, and it is `_update` that writes `_balances[from] =
/// fromBalance - value`. Writing the parameter's own approval/operator slot
/// (`_operatorApprovals[owner][operator] = approved`) is accepted as well: that is the
/// self-service `setApprovalForAll` shape, and no privilege table is named that way.
///
/// `resolve(name)` returns the texts of `name`'s definitions visible from the caller
/// (same contract or an in-file base), comment- and string-masked.
fn sibling_debits_first_parameter(
    name: &str,
    resolve: &dyn Fn(&str) -> Vec<String>,
) -> Option<bool> {
    fn go(
        name: &str,
        resolve: &dyn Fn(&str) -> Vec<String>,
        depth: usize,
        visited: &mut Vec<String>,
    ) -> Option<bool> {
        if depth > 3 || visited.iter().any(|v| v == name) {
            return Some(false);
        }
        visited.push(name.to_string());
        let definitions = resolve(name);
        if definitions.is_empty() {
            return None;
        }
        let mut verdict = false;
        for text in &definitions {
            let Some(open) = text.find('(') else { continue };
            let params = &text[open + 1..];
            let Some(close) = params.find(')') else {
                continue;
            };
            let first = params[..close].split(',').next().unwrap_or("").trim();
            let Some(param) = first
                .split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$'))
                .rfind(|t| !t.is_empty())
            else {
                continue;
            };
            let p = regex::escape(param);
            let debits = Regex::new(&format!(
                r"\[\s*{p}\s*\]\s*(?:\[[^\[\]]*\]\s*|\.\w+\s*)*(?:-=|=\s*0\s*;|=\s*[^;=+\-]+-[^;=+]+;)|\bdelete\s+\w+\s*\[\s*{p}\s*\]|\w*(?:allow|approv|operator)\w*\s*\[\s*{p}\s*\]"
            ))
            .ok()?;
            let body = text.find('{').map_or("", |at| &text[at..]);
            if debits.is_match(body) {
                verdict = true;
                break;
            }
            // Delegation with the parameter still FIRST: `_transfer(from, to, v)` ->
            // `_update(from, to, v)`. Internal helpers only (`[^\w.]` before the name):
            // `token.transfer(to, ..)` credits `to`. An inherited helper (no definition
            // here) proves nothing about the parameter's position.
            let forwards =
                Regex::new(&format!(r"(?:^|[^\w.])([A-Za-z_]\w*)\s*\(\s*{p}\s*,")).ok()?;
            for caps in forwards.captures_iter(body) {
                let callee = caps.get(1).map_or("", |m| m.as_str());
                if matches!(
                    callee,
                    "require" | "assert" | "if" | "while" | "for" | "emit" | "revert"
                ) {
                    continue;
                }
                if go(callee, resolve, depth + 1, visited) == Some(true) {
                    verdict = true;
                    break;
                }
            }
            if verdict {
                break;
            }
        }
        Some(verdict)
    }
    go(name, resolve, 0, &mut Vec::new())
}

/// Structural evidence that a public function needs no owner/role modifier because the
/// CALLER is the principal of the operation -- the account being debited or the one
/// whose authority is being checked.
///
/// This exists for the name-based access-control rules (`function (transfer|burn|mint|
/// withdraw|set...)` without a modifier), which otherwise report every standard token
/// entrypoint: `ERC20.transfer`, `ERC20Burnable.burn`, `ERC1155.setApprovalForAll`.
///
/// The test is deliberately positional, never "msg.sender appears somewhere". These are
/// all real bugs and none of them is accepted as evidence:
///
/// ```text
/// function mint(uint256 a) public { _mint(msg.sender, a); }                 // free mint
/// function withdraw() public { payable(msg.sender).transfer(bal); }         // open drain
/// function transferOwnership() public { _transferOwnership(msg.sender); }   // takeover
/// function setAdmin() public { admins[msg.sender] = true; }                 // self-grant
/// function setOwner(address o) public { owner = o; emit Set(msg.sender); }  // event only
/// ```
///
/// In each the caller is the BENEFICIARY. What is accepted is the caller as the source:
///
/// * first argument of an internal debit/ownership helper (`_burn(caller, ..)`,
///   `_transfer(caller, ..)`, `_approve(caller, ..)`, `_setApprovalForAll(caller, ..)`,
///   `_deposit(caller, ..)`), excluding privileged targets (`*Ownership`, `*Role`, ...);
/// * a debit of the caller's own mapping slot (`balances[msg.sender] -= x`) or the
///   caller setting their own allowance/approval/operator entry;
/// * an explicit authorization check: caller compared against something other than
///   `address(0)`/`tx.origin` in a guard, `hasRole(.., caller)`, `isApprovedForAll(x, caller)`,
///   `_spendAllowance(..)`, `_checkAuthorized(..)`, the OZ v5 `_update(.., .., caller)` auth slot;
/// * a thin wrapper that only forwards to a same-name overload, which is checked itself;
/// * delegation to a sibling PUBLIC entrypoint that the access-control detectors judge on
///   its own (`safeTransferFrom` -> `transferFrom`). Modifiers and inline guards of a
///   public function still run when it is called internally, so its protection carries
///   over -- and if it has none, the finding is reported there.
///
/// `function_text` is the output of [`function_text`]; `name` is the function's name;
/// `file_code` is the whole file, used only to look up a sibling function's visibility.
pub(crate) fn caller_scoped_authorization(
    function_text: &str,
    name: &str,
    file_code: &str,
    line: usize,
) -> bool {
    let Some(open) = function_text.find('{') else {
        return false;
    };
    let body = &function_text[open + 1..];
    // Sibling definitions are resolved within the judged function's own contract and its
    // in-file bases: another contract's `_withdraw` (which may well debit) must not vouch
    // for this contract's `_withdraw` (which may pay out).
    let index = SourceIndex::for_source(file_code);
    let sibling_text = |callee: &str| -> Vec<String> {
        let lineage = index.lineage(line);
        index
            .callables
            .iter()
            .filter(|c| c.kind == CallableKind::Function && c.name == callee)
            .filter(|c| index.visible_from(c, &lineage))
            .map(|c| index.text(c.start, c.end))
            .collect()
    };

    // A function with no statements at all changes no state and moves no value: there is
    // nothing for a modifier to protect, whatever its name suggests. (`function_text` has
    // already stripped comments, so a body holding only a comment is empty here.)
    if body.trim().trim_end_matches('}').trim().is_empty() {
        return true;
    }

    // Locals that are the caller under another name: `address owner = _msgSender();`.
    let aliases: Vec<&str> =
        re!(r"\baddress(?:\s+payable)?\s+(\w+)\s*=\s*(?:msg\.sender|_msgSender\s*\(\s*\))\s*;")
            .captures_iter(body)
            .filter_map(|c| c.get(1).map(|m| m.as_str()))
            .collect();
    let is_caller = |expr: &str| {
        let compact: String = expr.chars().filter(|c| !c.is_whitespace()).collect();
        compact == "msg.sender" || compact == "_msgSender()" || aliases.contains(&compact.as_str())
    };

    // --- Internal calls: caller as debited principal, or an authorization helper -------
    const DEBIT_STEMS: [&str; 12] = [
        "burn",
        "transfer",
        "safetransfer",
        "safebatchtransfer",
        "batchtransfer",
        "approve",
        "setapprovalforall",
        "setoperator",
        "deposit",
        "withdraw",
        "redeem",
        "delegate",
    ];
    const PRIVILEGED: [&str; 9] = [
        "owner",
        "admin",
        "role",
        "govern",
        "implementation",
        "beacon",
        "fee",
        "treasury",
        "guardian",
    ];
    // Helpers whose mere invocation is an authorization check.
    const AUTH_HELPERS: [&str; 6] = [
        "_spendAllowance",
        "_checkAuthorized",
        "_checkRole",
        "_checkOwner",
        "_checkCanCall",
        "_requireCallerIsOwner",
    ];
    // Name stems the access-control detectors report on (see `analyze_access_control`).
    const JUDGED_STEMS: [&str; 7] = [
        "withdraw", "transfer", "mint", "burn", "pause", "upgrade", "destroy",
    ];
    // Token-standard entrypoints: public by specification (ERC-20/721/1155).
    const STANDARD_ENTRYPOINTS: [&str; 5] = [
        "transfer",
        "transferFrom",
        "safeTransferFrom",
        "safeBatchTransferFrom",
        "approve",
    ];
    // Predicates that authorize when the caller is one of their arguments.
    const AUTH_PREDICATES: [&str; 8] = [
        "hasrole",
        "isapproved",
        "isauthorized",
        "isoperator",
        "isowner",
        "isadmin",
        "cancall",
        "isallowed",
    ];

    // `[^\w.]` before the name: a member call (`token.transfer(msg.sender, x)` pays the
    // caller; it is not this contract debiting them) must not count.
    let call = re!(r"(?:^|[^\w.])(_*[A-Za-z]\w*)\s*\(");
    for caps in call.captures_iter(body) {
        let Some(callee) = caps.get(1) else { continue };
        // `emit Transfer(msg.sender, ..)` / `revert Unauthorized(msg.sender)` are not calls.
        let before = body[..callee.start()].trim_end();
        if before.ends_with("emit") || before.ends_with("revert") || before.ends_with("new") {
            continue;
        }
        let Some(args) = split_call_arguments(&body[caps.get(0).map_or(0, |m| m.end())..]) else {
            continue;
        };
        let callee = callee.as_str();
        if AUTH_HELPERS.contains(&callee) {
            return true;
        }
        let lowered = callee.trim_start_matches('_').to_lowercase();
        if AUTH_PREDICATES.iter().any(|p| lowered.contains(p)) && args.iter().any(|a| is_caller(a))
        {
            return true;
        }
        // OpenZeppelin v5 ERC-721: `_update(to, tokenId, auth)` authorizes `auth`. Only the
        // LAST slot counts -- `_update(msg.sender, id, address(0))` is an unchecked mint.
        if callee == "_update" && args.len() == 3 && is_caller(args[2]) {
            return true;
        }
        if args.len() >= 2
            && is_caller(args[0])
            && DEBIT_STEMS.iter().any(|stem| lowered.starts_with(stem))
            && !PRIVILEGED.iter().any(|word| lowered.contains(word))
        {
            // The stem says "debit"; the DEFINITION decides. In `_withdraw(address to,
            // uint256 a) { to.call{value: a}("") }` the first parameter is the
            // RECIPIENT, and `withdraw(a) { _withdraw(msg.sender, a); }` is an open
            // drain. When the callee is defined in this file, its body must actually
            // debit its first parameter; the stem list is trusted only for callees
            // defined elsewhere (OpenZeppelin's `_withdraw(caller, receiver, owner, ..)`,
            // `_burn(account, ..)`, ...), whose bodies cannot be inspected here.
            match sibling_debits_first_parameter(callee, &sibling_text) {
                Some(true) | None => return true,
                Some(false) => {}
            }
        }
        // Delegation to a sibling entrypoint that is itself judged by the access-control
        // detectors. It must be provably public/external: an `internal` helper carries no
        // guard of its own, so `withdrawAll() { transferFunds(to, bal); }` stays reported.
        // When the callee is not defined in this file (inherited), only the token-standard
        // entrypoints, which the ERCs require to be public, are accepted.
        if callee != name
            && !callee.starts_with('_')
            && JUDGED_STEMS.iter().any(|stem| lowered.contains(stem))
            && !PRIVILEGED.iter().any(|word| lowered.contains(word))
        {
            match sibling_is_externally_visible(file_code, callee) {
                Some(true) => return true,
                Some(false) => {}
                None => {
                    if STANDARD_ENTRYPOINTS.contains(&callee) {
                        return true;
                    }
                }
            }
        }
    }

    // --- The caller's own storage slot ---------------------------------------------------
    // Debit: `balances[msg.sender] -= amount`, zeroing `deposits[msg.sender] = 0`,
    // `delete stakes[msg.sender]`; also nested keys and struct fields
    // (`x[msg.sender][id] -= ..`, `stakes[msg.sender].amount -= ..`).
    // The last alternative is the checked-then-unchecked idiom
    // `shares[msg.sender] = balance - amount;` -- a right-hand side that subtracts and
    // never adds (`= balance + amount` is a credit and does not match).
    let debit = re!(
        r"\[\s*([^\[\]]+?)\s*\]\s*(?:\[[^\[\]]*\]\s*|\.\w+\s*)*(?:-=|=\s*0\s*;|=\s*[^;=+\-]+-[^;=+]+;)"
    );
    let delete_slot = re!(r"\bdelete\s+\w+\s*\[\s*([^\[\]]+?)\s*\]");
    if debit
        .captures_iter(body)
        .chain(delete_slot.captures_iter(body))
        .any(|c| c.get(1).is_some_and(|key| is_caller(key.as_str())))
    {
        return true;
    }
    // Self-service approval: `allowance[msg.sender][spender] = amount`. Restricted to
    // allowance/approval/operator tables -- `admins[msg.sender] = true` is a self-grant.
    let self_approval = re!(r"(\w+)\s*\[\s*([^\[\]]+?)\s*\]\s*\[[^\[\]]*\]\s*=[^=]");
    if self_approval.captures_iter(body).any(|c| {
        let table = c.get(1).map_or("", |m| m.as_str()).to_lowercase();
        (table.contains("allow") || table.contains("approv") || table.contains("operator"))
            && c.get(2).is_some_and(|key| is_caller(key.as_str()))
    }) {
        return true;
    }

    // --- Explicit guard comparing the caller against an authority ------------------------
    let guard = re!(r"(?:require|if)\s*\(([^;{}]{0,300})");
    let comparison = re!(
        r"([A-Za-z_][\w.]*(?:\[[^\[\]]*\]|\([^()]*\))*)\s*(?:==|!=)\s*([A-Za-z_][\w.]*(?:\[[^\[\]]*\]|\([^()]*\))*)"
    );
    let not_an_authority = |expr: &str| {
        let compact: String = expr.chars().filter(|c| !c.is_whitespace()).collect();
        compact == "address(0)" || compact == "tx.origin" || compact == "address(0x0)"
    };
    for g in guard.captures_iter(body) {
        let condition = g.get(1).map_or("", |m| m.as_str());
        for c in comparison.captures_iter(condition) {
            let lhs = c.get(1).map_or("", |m| m.as_str());
            let rhs = c.get(2).map_or("", |m| m.as_str());
            if (is_caller(lhs) && !not_an_authority(rhs) && !is_caller(rhs))
                || (is_caller(rhs) && !not_an_authority(lhs) && !is_caller(lhs))
            {
                return true;
            }
        }
    }

    // --- A registry row keyed by the caller, required to hold an authority ---------------
    // `require(_tokenOwner[msg.sender] == address(v.token()), ..)` (SecondSwap
    // VestingDeployer), `require(isMinter[_msgSender()])`, `if (!operators[msg.sender])
    // revert ..`: the caller's own row in a table the contract maintains decides whether it
    // may proceed. The comparison above sees `_tokenOwner[msg.sender]` as an opaque operand,
    // not the caller. Polarity matters: `require(!claimed[msg.sender])` and
    // `require(owners[msg.sender] == address(0))` are once-per-caller / not-yet-registered
    // gates that ANY address passes once, and `if (!claimed[msg.sender]) { .. }` is a
    // branch, not a guard -- none of them restricts who may call.
    let lookup = re!(r"(!\s*)?\b([A-Za-z_]\w*)((?:\s*\[[^\[\]]*\])+)(?:\.\w+)*");
    let key = re!(r"\[\s*([^\[\]]+?)\s*\]");
    let unset = re!(r"^(?:address\s*\(\s*0(?:x0+)?\s*\)|0\b|false\b)");
    let unset_left = re!(r"(?:address\s*\(\s*0(?:x0+)?\s*\)|\b0|\bfalse)\s*[!=]=$");
    for g in guard.captures_iter(body) {
        let Some(cond) = g.get(1) else { continue };
        let condition = cond.as_str();
        let is_require = g.get(0).is_some_and(|m| m.as_str().starts_with("require"));
        // `if (..)` guards only when it reverts, inline or as the first statement of `{`.
        let reverts = condition.contains("revert")
            || body[cond.end()..]
                .trim_start()
                .strip_prefix('{')
                .is_some_and(|rest| rest.trim_start().starts_with("revert"));
        for l in lookup.captures_iter(condition) {
            let (Some(whole), Some(table), Some(keys)) = (l.get(0), l.get(2), l.get(3)) else {
                continue;
            };
            if !key.captures_iter(keys.as_str()).any(|k| is_caller(&k[1]))
                || table.as_str().to_lowercase().contains("balance")
            {
                continue;
            }
            let negated = l.get(1).is_some();
            let before = condition[..whole.start()].trim_end();
            let after = condition[whole.end()..].trim_start();
            // Some(true): "the caller's row holds an authority"; Some(false): its negation.
            let holds = if let Some(rhs) = after.strip_prefix("==") {
                (!negated && !unset.is_match(rhs.trim_start())).then_some(true)
            } else if let Some(rhs) = after.strip_prefix("!=") {
                (!negated && !unset.is_match(rhs.trim_start())).then_some(false)
            } else if before.ends_with("==") {
                (!negated && !unset_left.is_match(before)).then_some(true)
            } else if before.ends_with("!=") {
                (!negated && !unset_left.is_match(before)).then_some(false)
            } else if ([",", ")", "&&", "||"].iter().any(|t| after.starts_with(t))
                || after.is_empty())
                // A bare operand of the condition, not an argument: `f(nonces[msg.sender])`.
                && (before.is_empty()
                    || before.ends_with("&&")
                    || before.ends_with("||")
                    || before.strip_suffix('(').is_some_and(|b| {
                        !b.ends_with(|c: char| c.is_alphanumeric() || c == '_')
                    }))
            {
                Some(!negated)
            } else {
                None
            };
            // `require` passes when the row holds; `if (..) revert` reverts when it doesn't.
            let authorizes = match holds {
                Some(true) => is_require,
                Some(false) => !is_require && reverts,
                None => false,
            };
            if authorizes {
                return true;
            }
        }
    }

    // --- Thin overload wrapper -------------------------------------------------------------
    // `function transferAndCall(a, v) { return transferAndCall(a, v, ""); }` -- the
    // overload doing the work is matched by the same rule and judged on its own body.
    // That holds only if the overload is PUBLIC/EXTERNAL and defined here: forwarding to
    // `function withdraw(uint256) internal { payable(msg.sender).transfer(amount); }` is
    // the open drain itself, and an internal overload is never judged by the rule.
    let statements = body.matches(';').count();
    if statements == 1 && !name.is_empty() {
        let forwards = body.match_indices(name).any(|(at, _)| {
            let before_ok = body[..at]
                .chars()
                .next_back()
                .is_none_or(|c| !(c.is_alphanumeric() || c == '_' || c == '.'));
            before_ok && body[at + name.len()..].trim_start().starts_with('(')
        });
        if forwards && sibling_is_externally_visible(file_code, name) == Some(true) {
            return true;
        }
    }

    false
}

impl ContractContext {
    /// Does `line` fall inside a contract that is itself a mock or test helper?
    ///
    /// Per-line rather than per-file so that a mock declared alongside production code
    /// suppresses findings only within its own body.
    pub fn is_in_mock_contract(&self, line: usize) -> bool {
        self.mock_spans
            .iter()
            .any(|&(start, end)| line >= start && line <= end)
    }

    /// Does `line` fall inside the body of an `interface` declaration?
    pub fn is_in_interface_body(&self, line: usize) -> bool {
        self.interface_spans
            .iter()
            .any(|&(start, end)| line >= start && line <= end)
    }
}

impl FalsePositiveFilter {
    /// Create a new `FalsePositiveFilter` with the given configuration.
    /// Pre-compiles all safe-pattern regexes on construction so they can be
    /// reused across multiple `filter()` calls without recompilation overhead.
    pub fn new(config: FilterConfig) -> Self {
        Self {
            config,
            safe_patterns: Self::create_safe_patterns(),
        }
    }

    /// The configuration this filter was built with.
    pub fn config(&self) -> &FilterConfig {
        &self.config
    }

    fn strip_comment_lines(content: &str) -> String {
        // Delegates to the shared, string-aware stripper. The local copy this replaced
        // used `line.split("//").next()`, which truncated any line holding a URL in a
        // string literal (`"https://..."` became `"https:`) before the regexes ran.
        crate::parser::strip_comments(content)
    }

    /// FILE-GLOBAL safe patterns: facts that genuinely hold for every line of the file.
    ///
    /// Only compiler-level facts qualify. Everything else that used to live in this
    /// table matched the whole file and so let one guarded function excuse every
    /// unguarded one; those entries now require evidence local to the finding and live in
    /// the per-category filters (`filter_reentrancy`, `filter_unchecked_returns`,
    /// `filter_proxy_upgrade`, `filter_signature`) and, for the contract-level
    /// access-control case, [`Self::locally_mitigated`]. Audit of the former table:
    ///
    /// | former entry (whole file)                         | now                                   |
    /// |---------------------------------------------------|---------------------------------------|
    /// | Reentrancy: `nonReentrant`/`ReentrancyGuard`/lock | local: header, body, invoked helpers  |
    /// | Reentrancy: "CEI pattern" text                    | REMOVED: matched code-only text, so it |
    /// |                                                   | could only ever hit an identifier or  |
    /// |                                                   | string; a claim is not a mitigation   |
    /// | Arithmetic: `using SafeMath for` / `SafeMath.`    | stays global (library attached        |
    /// |                                                   | file/contract-wide)                   |
    /// | Arithmetic: pragma >= 0.8                         | stays global, EXCEPT inside           |
    /// |                                                   | `unchecked { }`, where it is false    |
    /// | AccessControl: `onlyOwner`/`onlyRole`/... names   | local: this function's header         |
    /// | AccessControl: `require(msg.sender ==`            | local: body + invoked modifiers/helpers|
    /// | UncheckedReturnValues: `using SafeERC20`          | local: the flagged call itself        |
    /// | UnprotectedProxyUpgrade: guarded `_authorizeUpgrade` | the hook of THIS contract/lineage  |
    /// | SignatureVulnerabilities: `ECDSA.recover` anywhere| local, malleability findings only     |
    fn create_safe_patterns() -> Vec<SafePattern> {
        vec![
            // Arithmetic: suppress if SafeMath is attached (pre-0.8 protection)
            SafePattern {
                category: VulnerabilityCategory::ArithmeticIssues,
                pattern: re!(r"using\s+SafeMath\s+for|SafeMath\."),
            },
            // Arithmetic: suppress if Solidity 0.8+ (compiler-level overflow protection)
            SafePattern {
                category: VulnerabilityCategory::ArithmeticIssues,
                pattern: re!(r"pragma\s+solidity\s*[\^>=<]*\s*0\.[89]"),
            },
        ]
    }

    /// Is this ArithmeticIssues finding inside an `unchecked { }` block, where neither the
    /// 0.8 compiler nor (in practice) SafeMath protects it? Bare loop-counter steps
    /// (`++i`) are excluded: that is the idiom `unchecked` exists for.
    fn arithmetic_is_unchecked(vuln: &Vulnerability, ctx: &ContractContext) -> bool {
        ctx.index.in_unchecked_block(vuln.line_number)
            && !re!(r"^\s*(?:unchecked\s*\{\s*)?(?:\+\+\w+|--\w+|\w+\+\+|\w+--|\w+\s*\+=\s*1)\s*;?\s*\}?\s*$")
                .is_match(&vuln.code_snippet)
    }

    /// Is the `unchecked` block at `line` an INTERNAL or PRIVATE routine of a `library`?
    ///
    /// A library holds no storage: every operand of its arithmetic is a parameter that a
    /// caller supplies, and that caller may live in another file (`using L for T`), so
    /// nothing here can decide whether the arithmetic wraps. That is the shape of every
    /// `unchecked` block in a math or collection library (`Math.mulDiv`,
    /// `EnumerableSet._at`, `SafeCast`), each annotated with the invariant its callers
    /// guarantee.
    ///
    /// A CONTRACT's `internal` helper is a different animal: it reads and writes the
    /// contract's own storage, and `function _sub(address a, uint256 v) internal {
    /// unchecked { balances[a] -= v; } }` is a real, reachable underflow. Accepting bare
    /// `internal`/`private` deleted every one of those.
    fn unchecked_is_library_internal(ctx: &ContractContext, line: usize) -> bool {
        if !ctx.index.line_is_in_library(line) {
            return false;
        }
        let evidence = ctx.index.local_evidence(line);
        evidence.in_function && re!(r"\b(?:internal|private)\b").is_match(&evidence.modifiers)
    }

    /// Solidity keywords, types and built-in namespaces: never an operand name.
    fn is_operand_name(token: &str) -> bool {
        const RESERVED: &[&str] = &[
            "unchecked",
            "if",
            "else",
            "for",
            "while",
            "do",
            "return",
            "returns",
            "require",
            "assert",
            "revert",
            "emit",
            "new",
            "delete",
            "break",
            "continue",
            "try",
            "catch",
            "memory",
            "storage",
            "calldata",
            "public",
            "private",
            "internal",
            "external",
            "view",
            "pure",
            "payable",
            "constant",
            "immutable",
            "function",
            "address",
            "bool",
            "string",
            "true",
            "false",
            "type",
            "this",
            "super",
            "abi",
            "keccak256",
            "wei",
            "gwei",
            "ether",
            "seconds",
            "minutes",
            "hours",
            "days",
            "weeks",
        ];
        !RESERVED.contains(&token) && !re!(r"^(?:u?int\d*|bytes\d*|fixed\d*x?\d*)$").is_match(token)
    }

    /// The condition of a guard line: the balanced contents of the parenthesis that
    /// follows `require` / `assert` / `if`, cut at `require`'s top-level `,` (the message).
    fn guard_condition(text: &str) -> Option<String> {
        let kw = re!(r"\b(?:require|assert|if)\s*\(").find(text)?;
        let mut depth = 0usize;
        let mut out = String::new();
        for ch in text[kw.end()..].chars() {
            match ch {
                '(' | '[' => depth += 1,
                ')' | ']' if depth == 0 => return Some(out),
                ')' | ']' => depth -= 1,
                ',' if depth == 0 => return Some(out),
                _ => {}
            }
            out.push(ch);
        }
        Some(out)
    }

    /// The identifiers appearing in `text`, with `msg.sender` / `block.timestamp` and the
    /// like folded into one token each so that a `require(msg.sender == owner)` cannot pass
    /// for two operand mentions.
    fn operand_names(text: &str) -> std::collections::BTreeSet<String> {
        let folded = re!(r"\b(msg|block|tx)\s*\.\s*(\w+)").replace_all(text, "${1}_${2}");
        re!(r"\b[A-Za-z_]\w*")
            .find_iter(&folded)
            .map(|m| m.as_str().to_string())
            .filter(|t| Self::is_operand_name(t))
            .collect()
    }

    /// Is every piece of arithmetic in this `unchecked` block shown, by the enclosing
    /// function, to be unable to wrap?
    ///
    /// The block is taken statement by statement, and EACH arithmetic statement needs an
    /// excuse of its own; one excuse never covers its neighbours. A statement is excused
    /// when it:
    ///
    /// 1. only adds a bare integer literal -- `_balances[to] += 1;` or `count++;`
    ///    (OpenZeppelin ERC721 `_mint`) needs 2**256 executions to wrap;
    /// 2. is `x += <rhs>;` and the same `<rhs>` was added, CHECKED, earlier in the function
    ///    -- OpenZeppelin's `_totalSupply += amount;` ahead of `unchecked {
    ///    _balances[account] += amount; }`: if the accumulator did not overflow, a part of
    ///    it cannot either; or
    /// 3. is covered by a comparison guard -- `require` / `if` / `assert` / a reverting
    ///    branch carrying a relational operator -- that names at least two of the
    ///    statement's own identifiers: `if (fromBalance < value) revert ...;` ahead of
    ///    `_balances[from] = fromBalance - value;`.
    ///
    /// 4. is `whole -= <name>;` and a guarded subtraction of the same `<name>` from a
    ///    part sits in the same block -- the part-to-whole mirror of (2).
    ///
    /// (1) and (2) are arguments about addition and never excuse a subtraction. The
    /// predecessors of this check accepted a bare `if (` anywhere in the function, then
    /// any shared operand with any earlier addition, then a single excused statement for
    /// the whole block -- each of which let `total = price * qty;` or an unguarded
    /// `balances[msg.sender] -= amount;` ride along with something harmless.
    fn unchecked_operands_validated(vuln: &Vulnerability, ctx: &ContractContext) -> bool {
        let line = vuln.line_number;
        let Some(callable) = ctx.index.callable_at(line) else {
            return false;
        };
        // The whole enclosing `unchecked { }` block, bounded by its own braces. The rule's
        // reported span ends where its regex stopped matching, which can be short of the
        // block's last statement.
        let Some((block_start, block_end)) = ctx.index.unchecked_block_span(line) else {
            return false;
        };
        let code: String = (block_start..=block_end)
            .filter_map(|n| ctx.index.lines.get(n - 1))
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join("\n");

        // Only CHECKED statements before the block are evidence: every line inside an
        // earlier `unchecked { }` is dropped, not just its header.
        let earlier: Vec<&str> = (callable.start..block_start)
            .filter(|&n| !ctx.index.in_unchecked_block(n))
            .filter_map(|n| ctx.index.lines.get(n - 1))
            .map(String::as_str)
            .filter(|text| !text.contains("unchecked"))
            .collect();

        let guard = re!(r"\brequire\s*\(|\brevert\b|\bassert\s*\(|\bif\s*\(");
        let comparison = re!(r"<=|>=|<|>|==|!=");
        // Every single comparison inside an earlier guard's CONDITION, as (left names,
        // right names, left side adds, right side adds). The condition is cut at its own
        // parenthesis -- the error arguments of `if (a < b) revert E(user, a, b);` are
        // not part of it -- and split on `&&` / `||`, so each relation is judged alone.
        // `!=` is left out: `user != address(0)` bounds nothing.
        type Names = std::collections::BTreeSet<String>;
        let relation = re!(r"<=|>=|==|<|>");
        let comparisons: Vec<(Names, Names, bool, bool)> = earlier
            .iter()
            .filter(|text| guard.is_match(text) && comparison.is_match(text))
            .filter_map(|text| Self::guard_condition(text))
            .flat_map(|condition| {
                condition
                    .split("&&")
                    .flat_map(|p| p.split("||"))
                    .filter_map(|piece| {
                        let m = relation.find(piece)?;
                        let (left, right) = (&piece[..m.start()], &piece[m.end()..]);
                        Some((
                            Self::operand_names(left),
                            Self::operand_names(right),
                            left.contains('+'),
                            right.contains('+'),
                        ))
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        let subtracts = re!(r"-=|--|\w\s*-\s*\w");
        let literal_add = re!(r"^[\w\[\]\.\s]+(?:\+=\s*\d+|\+\+)$|^\+\+[\w\[\]\.\s]+$");
        let compound_add = re!(r"^[\w\[\]\.\s]+\+=\s*(.+)$");

        let guarded = |stmt: &str| -> bool {
            // A guard must RELATE two of the statement's names: one on each side of a
            // single comparison. Merely naming both -- `require(user != address(0) &&
            // amount > 0)` ahead of `balances[user] -= amount` -- proves nothing.
            let operands = Self::operand_names(stmt);
            let adds_only = !subtracts.is_match(stmt);
            comparisons
                .iter()
                .any(|(left, right, left_adds, right_adds)| {
                    let l: Vec<_> = left.intersection(&operands).collect();
                    let r: Vec<_> = right.intersection(&operands).collect();
                    let related = l.iter().any(|a| r.iter().any(|b| a != b));
                    // `require(total + amount <= cap)` computes the same sum CHECKED, so it
                    // proves an unchecked `total += amount` cannot wrap.
                    let checked_sum = adds_only
                        && ((*left_adds && l.len() >= 2) || (*right_adds && r.len() >= 2));
                    related || checked_sum
                })
        };
        // The subtrahends of the block's GUARDED subtractions: `balance - amount` behind
        // `require(balance >= amount)` contributes `amount`.
        let subtrahend = re!(r"(?:-=|\w\s*-)\s*([A-Za-z_]\w*)\s*$");
        let body_for_parts = re!(r"\bunchecked\s*\{").replace_all(&code, " ");
        let guarded_subtrahends: Vec<String> = body_for_parts
            .split([';', '{', '}'])
            .map(str::trim)
            .filter(|stmt| subtracts.is_match(stmt) && guarded(stmt))
            .filter_map(|stmt| subtrahend.captures(stmt).and_then(|c| c.get(1)))
            .map(|m| m.as_str().to_string())
            .collect();
        let whole_minus = re!(r"^[\w\[\]\.\s]+-=\s*([A-Za-z_]\w*)$");

        let excused = |stmt: &str| -> bool {
            // (4) The mirror of (2): `totalShares -= amount;` beside a GUARDED
            // `shares[u] = balance - amount;` in the same block. The guard proves the part
            // holds `amount`, and the whole is at least the part -- OpenZeppelin's "value
            // <= fromBalance <= totalSupply". Only a bare `whole -= <name>` qualifies, and
            // only for a name some guarded subtraction in THIS block already took.
            if let Some(rhs) = whole_minus.captures(stmt).and_then(|c| c.get(1)) {
                if guarded_subtrahends.iter().any(|g| g == rhs.as_str()) {
                    return true;
                }
            }
            if !subtracts.is_match(stmt) {
                if literal_add.is_match(stmt) {
                    return true;
                }
                if let Some(rhs) = compound_add.captures(stmt).and_then(|c| c.get(1)) {
                    let pattern = format!(r"\+=\s*{}\s*;", regex::escape(rhs.as_str().trim()));
                    if Regex::new(&pattern)
                        .is_ok_and(|re| earlier.iter().any(|text| re.is_match(text)))
                    {
                        return true;
                    }
                }
            }
            guarded(stmt)
        };

        let body = re!(r"\bunchecked\s*\{").replace_all(&code, " ");
        let mut arithmetic = body
            .split([';', '{', '}'])
            .map(str::trim)
            .filter(|stmt| stmt.contains(['+', '-', '*', '/', '%']) || stmt.contains("<<"))
            .peekable();
        arithmetic.peek().is_some() && arithmetic.all(excused)
    }

    /// The statement a finding points at: its line, extended to the terminating `;`.
    fn flagged_statement(ctx: &ContractContext, line: usize) -> String {
        Self::flagged_statement_span(ctx, line).0
    }

    /// [`Self::flagged_statement`] plus the number of source lines it spans.
    fn flagged_statement_span(ctx: &ContractContext, line: usize) -> (String, usize) {
        let mut statement = String::new();
        let mut spanned = 0;
        for text in ctx.code_only.lines().skip(line.saturating_sub(1)).take(6) {
            statement.push_str(text);
            statement.push(' ');
            spanned += 1;
            if text.contains(';') || text.contains('{') {
                break;
            }
        }
        (statement, spanned)
    }

    /// Does the flagged call itself go through a reverting wrapper, or have its result
    /// checked? `using SafeERC20 for IERC20` elsewhere in the file says nothing about a
    /// raw `token.transfer(to, amount);` on THIS line.
    fn return_value_handled_here(vuln: &Vulnerability, ctx: &ContractContext) -> bool {
        let (statement, statement_lines) = Self::flagged_statement_span(ctx, vuln.line_number);
        if re!(r"\.\s*safe(?:Transfer|TransferFrom|Approve|IncreaseAllowance|DecreaseAllowance)\s*\(|\bSafeERC20\s*\.|\bSafeTransferLib\s*\.|\bTransferHelper\s*\.")
            .is_match(&statement)
            || re!(r"\b(?:require|assert|if)\s*\(|\breturn\b").is_match(&statement)
        {
            return true;
        }
        // Captured into a variable: `bool sent = token.transfer(..)` or `(bool ok, ) =`.
        // Capturing is not checking -- `sent` must be READ afterwards, in a guard or a
        // boolean expression, somewhere later in the same function.
        let captured = re!(r"^\s*(?:\(\s*)?(?:bool\s+)?([A-Za-z_]\w*)\s*(?:,[^)]*\))?\s*=[^=]")
            .captures(statement.trim_start())
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_string());
        let Some(var) = captured else {
            return false;
        };
        let Some(callable) = ctx.index.callable_at(vuln.line_number) else {
            return false;
        };
        // Everything in the function AFTER the capturing statement's line(s). (The
        // statement is assembled with spaces, not newlines, so its span is counted while
        // it is built rather than read back from the text.)
        let rest: String = ctx
            .index
            .lines
            .iter()
            .take(callable.end)
            .skip(vuln.line_number.saturating_sub(1) + statement_lines)
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join("\n");
        let v = regex::escape(&var);
        Regex::new(&format!(
            r"(?:require|assert|if|while)\s*\([^;]*\b{v}\b|\breturn\b[^;]*\b{v}\b|\b{v}\b\s*(?:&&|\|\||\?)|(?:&&|\|\|)\s*!?\s*\b{v}\b|!\s*{v}\b\s*\)"
        ))
        .is_ok_and(|read_later| read_later.is_match(&rest))
    }

    /// Is the `_authorizeUpgrade` hook that governs the contract at `line` guarded?
    /// The hook must belong to this contract or an in-file base -- a guarded hook in an
    /// unrelated contract of the same file protects nothing here.
    fn authorize_upgrade_is_guarded(ctx: &ContractContext, line: usize) -> bool {
        authorize_upgrade_is_guarded(&ctx.index, line, &ctx.non_access_modifiers)
    }

    /// Category mitigations that need evidence LOCAL to the finding (see
    /// [`Self::create_safe_patterns`] for the audit of what moved here and why).
    ///
    /// Only the access-control entry lives here: it is the one former whole-file pattern
    /// whose local form also answers CONTRACT-level findings, which `filter_access_control`
    /// deliberately leaves alone. The other moved entries (reentrancy guard, SafeERC20,
    /// guarded `_authorizeUpgrade`, ECDSA malleability) are exactly what the unconditional
    /// category filters (`filter_reentrancy`, `filter_unchecked_returns`,
    /// `filter_proxy_upgrade`, `filter_signature`) already decide, so repeating them here
    /// only ran the same local-evidence walk twice per finding.
    fn locally_mitigated(&self, vuln: &Vulnerability, ctx: &ContractContext) -> bool {
        match vuln.category {
            VulnerabilityCategory::AccessControl => has_local_access_control(
                &ctx.index.local_evidence(vuln.line_number),
                &ctx.non_access_modifiers,
            ),
            _ => false,
        }
    }

    /// OpenZeppelin ECDSA / SignatureChecker reject malleable signatures -- which is all
    /// they do. That excuses a MALLEABILITY finding whose own function recovers through
    /// them; it never excused `abi.encodePacked` hash collisions or replay, which the old
    /// whole-file check silenced along with everything else in the category.
    fn malleability_handled_locally(vuln: &Vulnerability, ctx: &ContractContext) -> bool {
        let title = vuln.title.to_lowercase();
        if !(title.contains("malleab") || title.contains("s-value")) {
            return false;
        }
        let evidence = ctx.index.local_evidence(vuln.line_number);
        let scope = if evidence.in_function {
            evidence.reachable_code()
        } else {
            evidence.closure
        };
        // EIP-2 enforced right here: `s` compared against secp256k1n / 2. This is THE
        // mitigation the finding asks for, so a raw `ecrecover` that performs it is not
        // malleable -- whether or not a library is involved.
        if scope
            .to_ascii_uppercase()
            .contains("7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0")
        {
            return true;
        }
        if vuln.code_snippet.contains("ecrecover(")
            || Self::flagged_statement(ctx, vuln.line_number).contains("ecrecover(")
        {
            return false; // the raw primitive is what is being flagged
        }
        re!(r"\bECDSA\s*\.\s*(?:recover|tryRecover)\s*\(|\bSignatureChecker\s*\.|\.\s*(?:recover|tryRecover)\s*\(")
            .is_match(&scope)
    }

    /// Parse the full contract source to extract contextual information that
    /// informs filtering decisions. This runs once per file and produces a
    /// `ContractContext` struct containing compiler version, library usage,
    /// inheritance, modifiers, and more.
    #[allow(dead_code)] // convenience wrapper; the scanner passes the chain verdict
    pub fn extract_context(&self, content: &str) -> ContractContext {
        self.extract_context_with(content, &[])
    }

    /// `extract_context`, plus the inheritance chain's verdict on modifier names that are
    /// defined but do NOT check the caller (`non_access_from_chain`). Passed in rather than
    /// stored on `self` because one filter instance serves every file of a parallel scan.
    pub fn extract_context_with(
        &self,
        content: &str,
        non_access_from_chain: &[String],
    ) -> ContractContext {
        let mut ctx = ContractContext {
            code_only: Self::strip_comment_lines(content),
            ..Default::default()
        };

        // Detect Solidity version from the pragma directive
        let version_pattern = re!(r"pragma\s+solidity\s*([\^>=<]*)?\s*(\d+\.\d+\.\d+|\d+\.\d+)");
        if let Some(caps) = version_pattern.captures(content) {
            ctx.solidity_version = caps.get(2).map(|m| m.as_str().to_string());
            if let Some(ref version) = ctx.solidity_version {
                // Gated on `version_aware_filtering`: withholding it means not crediting
                // the compiler's built-in checks, which is exactly what the knob promises.
                ctx.is_solidity_0_8_plus = self.config.version_aware_filtering
                    && (version.starts_with("0.8")
                        || version.starts_with("0.9")
                        || version.chars().next().is_some_and(|c| c > '0'));
            }
        }

        // Detect SafeMath (pre-0.8 overflow library) -- from CODE ONLY.
        //
        // This read RAW content, and it is a whole-file kill switch: `uses_safemath` drops
        // the entire `ArithmeticIssues` category. So one line of prose mentioning the
        // library disarmed every arithmetic finding in the file -- a NatSpec comment
        // reading "this accounting was updated without SafeMath." took a real pre-0.8
        // overflow from reported to silent, the sentence saying SafeMath is ABSENT being
        // read as proof that it is present. Same defect as the `is_test_contract` and
        // mitigation checks fixed earlier on this branch: a whole-file claim decided on
        // text that includes comments.
        ctx.uses_safemath =
            ctx.code_only.contains("using SafeMath for") || ctx.code_only.contains("SafeMath.");

        // Detect ReentrancyGuard (OZ, Solmate, or custom mutex pattern)
        ctx.uses_reentrancy_guard = content.contains("ReentrancyGuard")
            || content.contains("nonReentrant")
            || content.contains("_reentrancyGuard");

        // Detect OpenZeppelin imports or references.
        //
        // The `trust_*` flags are honoured here rather than at each use site: "trusting" a
        // library means crediting its guarantees when deciding whether a finding is a false
        // positive, so withholding trust is exactly equivalent to not detecting it. Gating
        // once keeps every downstream consumer of `ctx.uses_*` consistent by construction.
        ctx.uses_openzeppelin = self.config.trust_openzeppelin
            && (content.contains("@openzeppelin")
                || content.contains("openzeppelin-contracts")
                || content.contains("OpenZeppelin"));

        // Detect Solmate
        ctx.uses_solmate = self.config.trust_solmate
            && (content.contains("solmate") || content.contains("Solmate"));

        // Detect Solady
        ctx.uses_solady =
            self.config.trust_solady && (content.contains("solady") || content.contains("Solady"));

        // Detect SafeERC20 (wraps ERC20 calls with revert-on-failure)
        ctx.uses_safe_erc20 = content.contains("using SafeERC20 for")
            || content.contains("SafeERC20.")
            || content.contains(".safeTransfer(");

        // Detect interface-only files (no findings are relevant for pure interfaces)
        let interface_pattern = re!(r"^\s*interface\s+\w+");
        let contract_pattern = re!(r"^\s*(contract|abstract\s+contract)\s+\w+");
        let has_interface = content.lines().any(|line| interface_pattern.is_match(line));
        let has_contract = content.lines().any(|line| contract_pattern.is_match(line));
        ctx.is_interface_only = has_interface && !has_contract;

        // Detect library-ONLY files (libraries have restricted capabilities). Files that
        // bundle a helper library next to contracts keep full analysis of the contracts.
        // (?m) so ^ anchors per line, not just at the start of the file.
        ctx.is_library = re!(r"(?m)^\s*library\s+\w+").is_match(content) && !has_contract;

        // Detect test contracts (Foundry, Hardhat, DSTest frameworks) -- from CODE ONLY,
        // through the single shared implementation. See `is_test_contract`.
        ctx.is_test_contract = is_test_contract(&ctx.code_only);

        // Mock/test contracts, as LINE SPANS rather than a whole-file flag.
        //
        // This used to be `content.to_lowercase().contains("mock")` — the bare substring
        // anywhere in the file, including inside a comment. Combined with `strict_mode`
        // (on by default) dropping every finding in a "mock" file, appending
        // `contract MockToken {}` to a vulnerable contract silently suppressed the entire
        // report. Scoping to the declaring contract's own line range means a mock or test
        // helper sitting beside production code no longer hides bugs in its neighbour.
        ctx.mock_spans = Self::mock_contract_spans(content);
        ctx.interface_spans = Self::interface_body_spans(&ctx.code_only);
        ctx.index = SourceIndex::new(&ctx.code_only);

        // Detect broad access-control patterns (Ownable, RBAC, modifier keywords)
        ctx.has_access_control = content.contains("Ownable")
            || content.contains("AccessControl")
            || content.contains("onlyOwner")
            || content.contains("onlyRole");

        // Extract custom modifier names (used later to check per-function guards)
        // From code only: in the raw source, the prose "the modifier on this function"
        // declares a modifier called `on`.
        let modifier_pattern = re!(r"\bmodifier\s+(\w+)");
        for cap in modifier_pattern.captures_iter(&ctx.code_only) {
            if let Some(name) = cap.get(1) {
                ctx.custom_modifiers.push(name.as_str().to_string());
            }
        }
        // Which of them actually restrict the caller, and which are now known not to.
        let restricting = caller_restricting_modifiers(&ctx.code_only);
        ctx.non_access_modifiers = ctx
            .custom_modifiers
            .iter()
            .filter(|m| !restricting.contains(m))
            .cloned()
            .collect();
        ctx.non_access_modifiers
            .extend(non_access_from_chain.iter().cloned());

        // Extract the inheritance list (contracts/interfaces after `is`)
        let inherit_pattern = re!(r"(contract|abstract\s+contract)\s+\w+\s+is\s+([^{]+)");
        if let Some(caps) = inherit_pattern.captures(content) {
            if let Some(inherited) = caps.get(2) {
                for part in inherited.as_str().split(',') {
                    let name = part.split_whitespace().next().unwrap_or("");
                    if !name.is_empty() {
                        ctx.inherited_contracts.push(name.to_string());
                    }
                }
            }
        }

        // Extract all import paths (both direct and named import syntax)
        let import_pattern =
            re!(r#"import\s+["']([^"']+)["']|import\s+\{[^}]+\}\s+from\s+["']([^"']+)["']"#);
        for cap in import_pattern.captures_iter(content) {
            let path = cap
                .get(1)
                .or_else(|| cap.get(2))
                .map(|m| m.as_str().to_string());
            if let Some(p) = path {
                ctx.imported_files.push(p);
            }
        }

        // Extract developer-placed audit/security annotations from comments
        let audit_pattern = re!(r"@audit|@security|@notice\s+SAFE|// SAFE:|// AUDITED");
        for mat in audit_pattern.find_iter(content) {
            ctx.audit_annotations.push(mat.as_str().to_string());
        }

        // Parse all function declarations into structured FunctionInfo records

        ctx
    }

    /// Run the full false-positive filtering pipeline on a list of findings.
    ///
    /// The pipeline proceeds in four stages:
    /// 1. **Context extraction** -- parse the contract source once to build a
    ///    `ContractContext` (compiler version, imports, modifiers, etc.).
    /// 2. **Per-finding filtering** -- each finding is checked against safe
    ///    patterns and category-specific filters; false positives are dropped.
    /// 3. **Confidence adjustment** -- remaining findings have their confidence
    ///    score raised or lowered based on contextual signals (library usage,
    ///    audit annotations, test context).
    /// 4. **Deduplication** -- exact (line, category) duplicates are removed,
    ///    related findings within function scope are merged, and threat model
    ///    findings are suppressed when specific detections exist.
    #[allow(dead_code)] // convenience wrapper; the scanner passes the chain verdict
    pub fn filter(&self, vulnerabilities: Vec<Vulnerability>, content: &str) -> Vec<Vulnerability> {
        self.filter_with_chain(vulnerabilities, content, &[])
    }

    /// `filter`, told which modifier names the resolved inheritance chain defines WITHOUT a
    /// caller check. See [`ContractContext::non_access_modifiers`].
    pub fn filter_with_chain(
        &self,
        vulnerabilities: Vec<Vulnerability>,
        content: &str,
        non_access_from_chain: &[String],
    ) -> Vec<Vulnerability> {
        let mut ctx = self.extract_context_with(content, non_access_from_chain);

        // Interface-only files have no executable code; discard all findings
        if ctx.is_interface_only {
            return vec![];
        }

        // Stage 2: apply per-finding safe-pattern and category-specific filters.
        //
        // Two passes when the file declares an interface beside its code: a finding
        // anchored on a prototype is dropped as redundant only if the same title SURVIVES
        // on real code. Judging that from the pre-filter titles lost both instances when
        // the real one was filtered out afterwards. The original order is restored so the
        // later "keep the first" de-duplication sees the findings as they were reported.
        let mut filtered: Vec<Vulnerability> = if ctx.interface_spans.is_empty() {
            vulnerabilities
                .into_iter()
                .filter(|v| self.should_keep(v, content, &ctx))
                .collect()
        } else {
            let (inside, outside): (Vec<_>, Vec<_>) = vulnerabilities
                .into_iter()
                .enumerate()
                .partition(|(_, v)| ctx.is_in_interface_body(v.line_number));
            let mut kept: Vec<(usize, Vulnerability)> = outside
                .into_iter()
                .filter(|(_, v)| self.should_keep(v, content, &ctx))
                .collect();
            ctx.titles_outside_interfaces = kept.iter().map(|(_, v)| v.title.clone()).collect();
            kept.extend(
                inside
                    .into_iter()
                    .filter(|(_, v)| self.should_keep(v, content, &ctx)),
            );
            kept.sort_by_key(|(order, _)| *order);
            kept.into_iter().map(|(_, v)| v).collect()
        };

        // Stage 3: adjust confidence scores based on contract context
        for vuln in &mut filtered {
            self.adjust_confidence(vuln, &ctx);
        }

        // Drop findings that fall below the minimum confidence threshold
        if self.config.min_confidence > 0 {
            filtered.retain(|v| v.confidence_percent >= self.config.min_confidence);
        }

        // Stage 4: remove exact duplicates and merge related nearby findings
        self.deduplicate(&mut filtered, content);

        filtered
    }

    fn get_context_window(
        &self,
        content: &str,
        line_number: usize,
        before: usize,
        after: usize,
    ) -> String {
        let lines: Vec<&str> = content.lines().collect();
        if lines.is_empty() {
            return String::new();
        }

        let idx = line_number.saturating_sub(1);
        let start = idx.saturating_sub(before);
        let end = (idx + after + 1).min(lines.len());
        // A finding whose line number exceeds the file length would make `start > end`
        // and panic on the slice. Nothing should produce such a finding, but a scanner
        // must not be one bad base_line offset away from crashing on user input.
        let start = start.min(end);
        lines[start..end].join("\n")
    }

    /// `get_context_window`, clipped to the callable that contains `line_number`.
    ///
    /// A forward-looking window is asking "does the code that runs after this point
    /// mitigate the finding?" -- and the code after the closing brace of the enclosing
    /// function does not run after this point. An unbounded window let the NEXT function's
    /// guard (`require(msg.sender == owner)`, `minAmountOut`, `balances[msg.sender] = 0`)
    /// excuse a finding in this one, which is how `withdrawFees()` lost its Critical to the
    /// `deposit()` declared below it.
    fn function_scoped_window(
        &self,
        content: &str,
        ctx: &ContractContext,
        line_number: usize,
        before: usize,
        after: usize,
    ) -> String {
        let after = match ctx.index.callable_at(line_number) {
            Some(callable) => after.min(callable.end.saturating_sub(line_number)),
            None => after,
        };
        self.get_context_window(content, line_number, before, after)
    }

    fn has_guard_or_validation(&self, context: &str) -> bool {
        context.contains("require(")
            || context.contains("assert(")
            || context.contains("revert")
            || context.contains("if (")
            || context.contains("if(")
    }

    fn has_array_length_validation(&self, context: &str) -> bool {
        context.contains(".length") && self.has_guard_or_validation(context)
    }

    fn has_raw_bytes_validation(&self, context: &str) -> bool {
        context.contains("abi.decode")
            || context.contains("bytes4(")
            || context.contains("selector")
            || (context.contains(".length") && self.has_guard_or_validation(context))
    }

    fn has_fee_on_transfer_accounting(&self, context: &str) -> bool {
        (context.contains("balancebefore") && context.contains("balanceafter"))
            || (context.contains("beforebalance") && context.contains("afterbalance"))
            || (context.contains("received")
                && context.contains("balanceafter")
                && context.contains('-'))
            || (context.contains("balanceof(") && context.contains('-'))
    }

    fn has_access_control_guard(&self, context: &str) -> bool {
        context.contains("onlyowner")
            || context.contains("onlyadmin")
            || context.contains("onlyrole")
            || context.contains("requiresauth")
            || context.contains("authorized")
            || context.contains("governance")
            || context.contains("timelock")
            || context.contains("_checkowner()")
            || context.contains("_checkrole(")
            || context.contains("require(msg.sender")
            || context.contains("require(_msgsender()")
            || context.contains("if (msg.sender !=")
    }

    /// `scope` must be the finding's CONTRACT, comment-stripped (see callers): the words
    /// "shutdown"/"halted"/"paused" in a NatSpec sentence, or in a neighbouring contract,
    /// are not an emergency stop for this one.
    fn has_pause_guard(&self, scope: &str, context: &str) -> bool {
        let content_lower = scope.to_lowercase();
        let pause_keywords = [
            "pausable",
            "whennotpaused",
            "whenactive",
            "notpaused",
            "onlywhenactive",
            "onlywhenlive",
            "onlyoperational",
            "emergencyshutdown",
            "shutdown",
            "halted",
            "stopped",
            "circuitbreaker",
            "pauseguard",
        ];

        pause_keywords
            .iter()
            .any(|k| content_lower.contains(k) || context.contains(k))
            || context.contains("require(!paused")
            || context.contains("require(!ispaused")
            || context.contains("require(!emergencyshutdown")
            || context.contains("require(active")
            || context.contains("if (paused)")
            || context.contains("if (emergencyshutdown)")
            || context.contains("revert paused")
    }

    fn has_slippage_guard(&self, context: &str) -> bool {
        let slippage_keywords = [
            "amountoutmin",
            "minamountout",
            "minout",
            "minreturn",
            "minreceived",
            "minimumreceived",
            "minsharesout",
            "minshares",
            "minliquidity",
            "minamount",
            "mindy",
            "maxslippage",
            "slippagebps",
            "priceimpact",
        ];

        slippage_keywords.iter().any(|k| context.contains(k))
            && (self.has_guard_or_validation(context)
                || context.contains("quote(")
                || context.contains("preview")
                || context.contains("getamountsout")
                || context.contains("getamountout"))
    }

    fn has_deadline_guard(&self, context: &str) -> bool {
        let deadline_keywords = [
            "deadline",
            "expiry",
            "validuntil",
            "expiresat",
            "expiration",
        ];

        deadline_keywords.iter().any(|k| context.contains(k))
            && (context.contains("block.timestamp")
                || context.contains("<= ")
                || context.contains(" < ")
                || self.has_guard_or_validation(context))
    }

    fn has_signature_verification(&self, content: &str, context: &str) -> bool {
        let content_lower = content.to_lowercase();
        context.contains("_verify(")
            || context.contains("verify(")
            || context.contains("ecdsa.recover")
            || context.contains("signaturechecker")
            || context.contains("ecrecover")
            || context.contains("recover(")
            || content_lower.contains("erc20permit")
            || content_lower.contains("domain_separator")
    }

    fn has_nonce_management(&self, content: &str, context: &str) -> bool {
        let content_lower = content.to_lowercase();
        context.contains("_usenonce(")
            || context.contains("nonce++")
            || context.contains("++nonce")
            || context.contains("+= 1")
            || context.contains("nonce = nonce + 1")
            || context.contains("_nonces[")
            || context.contains("nonces[")
            || content_lower.contains("noncebitmap")
    }

    /// Line spans of contracts whose own name marks them as a mock or test helper.
    ///
    /// A span runs from the contract's declaration to the line before the next top-level
    /// declaration (or end of file), matching the boundary logic used by `deduplicate`.
    fn mock_contract_spans(content: &str) -> Vec<(usize, usize)> {
        let decl = re!(r"^\s*(?:abstract\s+)?(?:contract|library|interface)\s+(\w+)");
        let mut decls: Vec<(usize, bool)> = Vec::new();
        for (idx, line) in content.lines().enumerate() {
            if let Some(caps) = decl.captures(line) {
                let name = caps.get(1).map_or("", |m| m.as_str());
                let lower = name.to_lowercase();
                // Only genuine mock naming. A contract called `TestVulnerable` is
                // usually the fixture UNDER test, not a helper, so treating a `test`
                // prefix as a mock would suppress findings in exactly the contracts a
                // corpus exists to exercise. Real test harnesses are recognised
                // file-level instead, by their forge-std/ds-test imports.
                let is_mock = lower.contains("mock");
                decls.push((idx + 1, is_mock));
            }
        }
        let total = content.lines().count();
        let mut spans = Vec::new();
        for (i, &(start, is_mock)) in decls.iter().enumerate() {
            if is_mock {
                let end = decls
                    .get(i + 1)
                    .map_or(total, |&(n, _)| n.saturating_sub(1));
                spans.push((start, end));
            }
        }
        spans
    }

    /// Line spans (1-based, inclusive) of `interface` BODIES, by brace matching.
    ///
    /// `code` must be comment-stripped (line indices are preserved by the stripper). The
    /// declaration line itself is excluded, so a finding about the interface as a whole
    /// keeps its anchor; only the prototypes inside are covered.
    fn interface_body_spans(code: &str) -> Vec<(usize, usize)> {
        let decl = re!(r"^\s*interface\s+\w+");
        let masked = crate::parser::strip_comments_and_strings(code);
        let lines: Vec<&str> = masked.lines().collect();
        let mut spans = Vec::new();
        let mut idx = 0;
        while idx < lines.len() {
            if !decl.is_match(lines[idx]) {
                idx += 1;
                continue;
            }
            let mut depth: i32 = 0;
            let mut opened = false;
            let mut end = idx;
            for (offset, line) in lines.iter().enumerate().skip(idx) {
                for ch in line.chars() {
                    match ch {
                        '{' => {
                            opened = true;
                            depth += 1;
                        }
                        '}' => depth -= 1,
                        _ => {}
                    }
                }
                end = offset;
                if opened && depth <= 0 {
                    break;
                }
            }
            if opened && end > idx {
                spans.push((idx + 2, end + 1));
            }
            idx = end + 1;
        }
        spans
    }

    /// Determine if a vulnerability should be kept
    fn should_keep(&self, vuln: &Vulnerability, content: &str, ctx: &ContractContext) -> bool {
        // An interface body holds prototypes only: no statements, no state, nothing that
        // executes. `filter()` already discards interface-ONLY files for that reason; this
        // extends the idea to an interface declared beside a contract in one file (the
        // normal layout for single-file and flattened sources), where rules that key on a
        // function NAME report the prototype: "Chainlink Staleness Check Missing" on
        // `function latestRoundData() external view returns (...);`, "Read-Only
        // Reentrancy" on `function totalSupply() external view returns (uint256);`.
        //
        // It is deliberately NOT a blanket drop. Several analyzers make a WHOLE-FILE claim
        // ("decimals() is never checked", "no emergency stop") and merely anchor it on the
        // first textual match, which can be a prototype; dropping those loses a real
        // finding. So a finding inside an interface body is removed only when it is
        // provably redundant or provably about the prototype itself:
        //   1. the same title also survives outside every interface body in this file
        //      (the real instance is reported; this one duplicates it), or
        //   2. its title names the prototype's own function ("... in afterExecution"),
        //      i.e. it is explicitly a per-function claim about something with no body.
        if ctx.is_in_interface_body(vuln.line_number) {
            if ctx.titles_outside_interfaces.contains(&vuln.title) {
                return false;
            }
            let prototype_name = re!(r"\bfunction\s+([A-Za-z_]\w*)")
                .captures(&vuln.code_snippet)
                .and_then(|c| c.get(1))
                .map(|m| m.as_str());
            if let Some(name) = prototype_name {
                let names_prototype = vuln.title.match_indices(name).any(|(at, _)| {
                    let before_ok = vuln.title[..at]
                        .chars()
                        .next_back()
                        .is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
                    let after_ok = vuln.title[at + name.len()..]
                        .chars()
                        .next()
                        .is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
                    before_ok && after_ok
                });
                if names_prototype {
                    return false;
                }
            }
        }

        // Test/mock code in strict mode: DOWNGRADE, never silence.
        //
        // This used to drop every finding in a file the test heuristic accepted, which made
        // one stray `is Test` / harness-import mention worth a clean report. Test
        // fixtures are deliberately unsafe, so their noise is worth suppressing -- but only
        // the noise: Low and Info findings are dropped, while Medium and above survive with
        // the confidence penalty applied in `adjust_confidence`. A Critical in a file that
        // merely looks like a test is still a Critical.
        if self.config.strict_mode
            && (ctx.is_test_contract || ctx.is_in_mock_contract(vuln.line_number))
            && matches!(
                vuln.severity,
                VulnerabilitySeverity::Low | VulnerabilitySeverity::Info
            )
        {
            return false;
        }

        // Skip library-only findings for certain categories.
        // Libraries have no state of their own — state change, reentrancy, CEI,
        // missing events, and access control findings are the caller's responsibility.
        if ctx.is_library {
            match vuln.category {
                VulnerabilityCategory::AccessControl
                | VulnerabilityCategory::RoleBasedAccessControl
                | VulnerabilityCategory::Reentrancy
                | VulnerabilityCategory::CallbackReentrancy
                | VulnerabilityCategory::ERC777CallbackReentrancy
                | VulnerabilityCategory::ReadOnlyReentrancy
                | VulnerabilityCategory::MissingEvents
                | VulnerabilityCategory::MissingEmergencyStop
                // Audited math libraries (OZ Math, solady) use unchecked/shift tricks
                // deliberately; the caller-facing contract is where math risk surfaces.
                | VulnerabilityCategory::UncheckedMathOperation
                | VulnerabilityCategory::IsContractPostPectra => return false,
                _ => {
                    // Also suppress CEI/state-after-call findings in libraries
                    if vuln.title.contains("State Change After") || vuln.title.contains("CEI") {
                        return false;
                    }
                }
            }
        }

        // "Unused" internal helpers in abstract contracts, libraries, and interfaces are
        // the extension points those types exist to provide -- OpenZeppelin's
        // `_requireOwned`, `_domainSeparatorV4`, `_reentrancyGuardEntered` and friends
        // are all called by inheritors, not by the base file. Only report dead code in
        // files that declare a concrete, deployable contract.
        if matches!(vuln.category, VulnerabilityCategory::UnusedCode)
            && vuln.title.contains("Unused Function")
            && !re!(r"(?m)^\s*contract\s+\w+").is_match(content)
        {
            return false;
        }

        // Check for safe patterns.
        //
        // These are broad, case-insensitive, whole-file regexes that suppress an entire
        // category when the contract appears to mitigate it. They must be matched against
        // CODE ONLY. Previously they ran on the raw source, so prose in a comment was
        // enough to silence a real finding: adding `// This contract follows
        // checks-effects-interactions` removed a genuine "State Change After External
        // Call" reentrancy finding, and `// no ReentrancyGuard here` did the same. A
        // comment is a claim, not a mitigation.
        // Gated on `semantic_analysis`: these patterns are the "semantic analysis of code
        // patterns (CEI ordering, modifier presence)" the knob documents.
        //
        // Two tiers. File-global FACTS (compiler version, SafeMath) apply to every line --
        // except arithmetic inside `unchecked { }`, which the 0.8 compiler does not check.
        // Everything else needs evidence local to the finding: one guarded function must
        // not excuse its unguarded neighbour.
        if self.config.semantic_analysis {
            // Every safe pattern in this loop is an OVERFLOW mitigation (`using SafeMath`,
            // `pragma solidity 0.8`), so it may only answer an overflow claim. Both
            // ArithmeticIssues rules that claim something else already carry an explicit
            // exemption -- `filter_arithmetic`'s `Fee-on-Transfer` early-return and
            // `should_report_vulnerability_with_title`'s `overflow_claim` gate -- but this
            // loop runs BEFORE the category dispatch, so it silently deleted both findings
            // before either exemption could be consulted and the written exemptions were
            // unreachable code. The predicate mirrors the layer-1 `overflow_claim`:
            //   * a rule ABOUT an `unchecked { }` block (0.8 emits no check there), and
            //   * fee-on-transfer accounting, where `balanceOf(this) + amount` assumes the
            //     transferred amount arrived in full -- nothing to do with wrapping.
            let not_an_overflow_claim =
                matches!(vuln.category, VulnerabilityCategory::ArithmeticIssues)
                    && (Self::arithmetic_is_unchecked(vuln, ctx)
                        || vuln.title.contains("Unchecked Arithmetic")
                        || vuln.title.contains("Fee-on-Transfer"));
            for safe in &self.safe_patterns {
                if safe.category == vuln.category
                    && !not_an_overflow_claim
                    && safe.pattern.is_match(&ctx.code_only)
                {
                    return false;
                }
            }
            if self.locally_mitigated(vuln, ctx) {
                return false;
            }
        }

        // Contract-level mitigations ("a timelock exists", "`_disableInitializers()` is
        // called", "SafeCast is attached") are judged against the finding's own CONTRACT:
        // its body, its in-file base contracts and the file-level declarations -- in code,
        // not comments. They used to be `content.contains(..)` over the raw file, so an
        // unrelated contract (or a comment) in the same file could supply the mitigation.
        // Built only for the categories that consult it.
        let scope: String = if matches!(
            vuln.category,
            VulnerabilityCategory::UnprotectedProxyUpgrade
                | VulnerabilityCategory::ProxyAdminVulnerability
                | VulnerabilityCategory::DoubleClaiming
                | VulnerabilityCategory::GovernanceAttack
                | VulnerabilityCategory::MissingStorageGap
                | VulnerabilityCategory::MissingTimelock
                | VulnerabilityCategory::UnsafeDowncast
                | VulnerabilityCategory::UninitializedImplementation
                | VulnerabilityCategory::DoubleInitialization
                | VulnerabilityCategory::ERC2771MulticallSpoofing
                | VulnerabilityCategory::FeeOnTransferAssumption
                | VulnerabilityCategory::UnprotectedAdminSweep
                | VulnerabilityCategory::DonationAttackVector
        ) {
            ctx.index.contract_scope(vuln.line_number)
        } else {
            String::new()
        };

        // Category-specific filtering
        match vuln.category {
            VulnerabilityCategory::ArithmeticIssues => self.filter_arithmetic(vuln, ctx),
            VulnerabilityCategory::Reentrancy
            | VulnerabilityCategory::CallbackReentrancy
            | VulnerabilityCategory::ERC777CallbackReentrancy
            | VulnerabilityCategory::DepositForReentrancy
            | VulnerabilityCategory::TransientStorageReentrancy
            | VulnerabilityCategory::TransientStorageGasReentrancy => {
                self.filter_reentrancy(vuln, content, ctx)
            }
            VulnerabilityCategory::ReadOnlyReentrancy => {
                // ReadOnlyReentrancy IS about view functions — don't filter by view/pure.
                // A view function cannot carry `nonReentrant` itself; what protects its
                // readers is the guard on the CONTRACT's state-changing functions. So
                // this is a contract-level fact -- but this contract's (and its in-file
                // bases'), not some other contract that happens to share the file.
                if re!(r"(?i)ReentrancyGuard|nonReentrant|_reentrancyGuard")
                    .is_match(&ctx.index.contract_scope(vuln.line_number))
                {
                    return false;
                }
                if ctx.is_test_contract {
                    return false;
                }
                true
            }
            VulnerabilityCategory::AccessControl
            | VulnerabilityCategory::RoleBasedAccessControl => {
                self.filter_access_control(vuln, content, ctx)
            }
            VulnerabilityCategory::UncheckedReturnValues
            | VulnerabilityCategory::UnusedReturnValues => self.filter_unchecked_returns(vuln, ctx),
            VulnerabilityCategory::PragmaIssues => self.filter_pragma(vuln, ctx),
            VulnerabilityCategory::GasOptimization => {
                // Always filter gas optimizations in test contracts
                !ctx.is_test_contract
            }
            VulnerabilityCategory::MagicNumbers => self.filter_magic_numbers(vuln, content),
            VulnerabilityCategory::OracleManipulation => {
                // FP-6: Suppress if no pricing context (just routing usage)
                let lines: Vec<&str> = content.lines().collect();
                let vuln_line = vuln.line_number.saturating_sub(1);
                let start = vuln_line.saturating_sub(5);
                let end = (vuln_line + 6).min(lines.len());
                let context: String = lines[start..end].join("\n").to_lowercase();
                context.contains("price")
                    || context.contains("oracle")
                    || context.contains(" / ")
                    || context.contains(" * ")
            }
            VulnerabilityCategory::UnprotectedProxyUpgrade
            | VulnerabilityCategory::ProxyAdminVulnerability => {
                // FP-7: Suppress transferOwnership findings with Ownable2Step
                if (scope.contains("Ownable2Step")
                    || scope.contains("acceptOwnership")
                    || scope.contains("pendingOwner"))
                    && (vuln.code_snippet.contains("transferOwnership")
                        || vuln.title.contains("transferOwnership")
                        || vuln.description.contains("transferOwnership"))
                {
                    return false;
                }
                self.filter_proxy_upgrade(vuln, content, ctx)
            }
            VulnerabilityCategory::SignatureVulnerabilities
            | VulnerabilityCategory::SignatureReplay => self.filter_signature(vuln, content, ctx),
            VulnerabilityCategory::SignatureVerificationBypass => {
                self.filter_signature_bypass(vuln, content, ctx)
            }
            VulnerabilityCategory::BlockTimestamp | VulnerabilityCategory::TimeManipulation => {
                self.filter_timestamp(vuln, content)
            }
            VulnerabilityCategory::DelegateCalls => self.filter_delegatecall(vuln, content, ctx),
            VulnerabilityCategory::MissingEmergencyStop => {
                let context = self
                    .function_scoped_window(content, ctx, vuln.line_number, 3, 25)
                    .to_lowercase();
                // Don't report if any pause/circuit-breaker pattern is used
                if self.has_pause_guard(&ctx.index.contract_scope(vuln.line_number), &context) {
                    return false;
                }
                // Don't report in test contracts
                if ctx.is_test_contract {
                    return false;
                }
                true
            }
            VulnerabilityCategory::MetaTransactionVulnerability
            | VulnerabilityCategory::TrustedForwarderBypass => {
                self.filter_meta_transaction(vuln, content, ctx)
            }
            VulnerabilityCategory::DoubleClaiming => {
                // Don't report if rewardDebt or claimed mapping exists
                !(scope.contains("rewardDebt")
                    || scope.contains("claimed[")
                    || scope.contains("hasClaimed")
                    || scope.contains("_claimed"))
            }
            VulnerabilityCategory::UncheckedMathOperation => {
                // The Cetus $223M bug is an overflow in hand-rolled liquidity math -- a
                // shift or `sqrt` helper whose own guard is wrong -- so 0.8's checked
                // arithmetic is not a mitigation for it, and the helper call that the rule
                // matches (`liquidity = sqrt(amount0 * amount1)`) carries no `<<`/`>>`
                // token of its own. The version gate therefore deleted this rule on every
                // modern contract, which is every contract it is aimed at.
                let checked_arithmetic_is_no_mitigation =
                    vuln.title.contains("AMM Liquidity Calculation");
                // Don't report in Solidity 0.8+ for regular math (overflow protected)
                // Only keep for unchecked blocks and bit shifts
                !ctx.is_solidity_0_8_plus
                    || checked_arithmetic_is_no_mitigation
                    || vuln.code_snippet.contains("unchecked")
                    || vuln.code_snippet.contains("<<")
                    || vuln.code_snippet.contains(">>")
            }
            VulnerabilityCategory::InputValidationFailure => {
                let title = vuln.title.to_lowercase();
                let snippet = vuln.code_snippet.to_lowercase();
                let context = self
                    .function_scoped_window(content, ctx, vuln.line_number, 3, 25)
                    .to_lowercase();
                let contract_check_auth_like = title.contains("contract check bypassable")
                    && [
                        "function onlyeoa",
                        "function onlyhuman",
                        "function onlyexternallyowned",
                        "function requireeoa",
                        "function allowedeoa",
                        "function authorizedcaller",
                        "function isauthorized",
                        "function isallowed",
                        "function validatecaller",
                        "function gate",
                        "modifier onlyeoa",
                    ]
                    .iter()
                    .any(|pattern| context.contains(pattern));

                // Visibility and mutability are properties of the *enclosing* function,
                // so they must be read from its declaration rather than from a window of
                // surrounding lines. The window version suppressed a finding whenever any
                // nearby function happened to be `internal view` -- in Puppy Raffle, a
                // missing zero-address check in `changeFeeAddress` was hidden by the
                // unrelated `_isActivePlayer() internal view` five lines below it.
                let enclosing = enclosing_function_signature(content, vuln.line_number)
                    .unwrap_or_default()
                    .to_lowercase();

                // Don't report for view/pure functions
                if !contract_check_auth_like
                    && (snippet.contains(" view ")
                        || snippet.contains(" pure ")
                        || enclosing.contains(" view ")
                        || enclosing.contains(" pure "))
                {
                    return false;
                }

                // Don't report for internal/private functions
                if snippet.contains(" internal ")
                    || snippet.contains(" private ")
                    || enclosing.contains(" internal ")
                    || enclosing.contains(" private ")
                {
                    return false;
                }

                if (title.contains("array parameter") || title.contains("array length validation"))
                    && self.has_array_length_validation(&context)
                {
                    return false;
                }

                if title.contains("unchecked raw calldata") {
                    if self.has_raw_bytes_validation(&context) {
                        return false;
                    }
                    // Raw calldata supplied by a caller this function has already
                    // authorized is not unvalidated input: forwarding it verbatim is the
                    // point of `Governor.relay(target, value, data) onlyGovernance` and of
                    // every timelock executor. (Before the look-ahead window was bounded by
                    // the enclosing function, such a finding was suppressed by accident --
                    // the window reached into a NEIGHBOURING function's `abi.decode`.)
                    if has_local_access_control(
                        &ctx.index.local_evidence(vuln.line_number),
                        &ctx.non_access_modifiers,
                    ) {
                        return false;
                    }
                }

                if title.contains("fee-on-transfer")
                    && self.has_fee_on_transfer_accounting(&context)
                {
                    return false;
                }

                if title.contains("contract check bypassable") {
                    let helper_context = context.contains("function iscontract")
                        || context.contains("function _iscontract")
                        || snippet.trim_start().starts_with("return ")
                        || context.contains("returns (bool)")
                        || context.contains("returns(bool)");
                    let used_for_auth = context.contains("require(")
                        || context.contains("if (")
                        || context.contains("if(")
                        || context.contains("revert");
                    if helper_context && !contract_check_auth_like {
                        return false;
                    }
                    if !used_for_auth && !contract_check_auth_like {
                        return false;
                    }
                }

                !title.contains("layerzero missing payload validation")
                    || !self.has_raw_bytes_validation(&context)
            }
            VulnerabilityCategory::LowLevelCalls => {
                // Don't suppress return bomb findings (they flag captured data as the risk)
                if vuln.title.contains("Return Bomb") {
                    return true;
                }
                // Don't report if return value is captured
                if vuln.code_snippet.contains("(bool") || vuln.code_snippet.contains("success") {
                    return false;
                }
                true
            }
            VulnerabilityCategory::GovernanceAttack => {
                // Don't report if using OZ Governor
                if scope.contains("Governor") && ctx.uses_openzeppelin {
                    return false;
                }
                // Don't report if timelock is present
                if scope.contains("TimelockController") || scope.contains("timelock") {
                    return false;
                }
                true
            }
            VulnerabilityCategory::MissingStorageGap => {
                // Don't report if __gap exists -- as a declaration in CODE. A comment that
                // merely mentions `__gap` reserves no storage.
                if ctx.code_only.contains("__gap") {
                    return false;
                }
                // Don't report for non-upgradeable contracts
                if !scope.contains("Upgradeable") && !scope.contains("Initializable") {
                    return false;
                }
                true
            }
            VulnerabilityCategory::MissingTimelock => {
                // Don't report if timelock pattern exists
                if scope.contains("TimelockController")
                    || scope.contains("Timelock")
                    || scope.contains("delay") && scope.contains("queue")
                {
                    return false;
                }
                // Don't report in test contracts
                if ctx.is_test_contract {
                    return false;
                }
                true
            }
            VulnerabilityCategory::SelfdestructDeprecation => {
                // Don't report in test/mock contracts
                !(ctx.is_test_contract || ctx.is_in_mock_contract(vuln.line_number))
            }
            VulnerabilityCategory::UnsafeDowncast => {
                // Don't report if SafeCast is used
                !(scope.contains("SafeCast") || scope.contains("safeCast"))
            }
            VulnerabilityCategory::UninitializedImplementation
            | VulnerabilityCategory::DoubleInitialization => {
                // `_disableInitializers()` fixes an uninitialized IMPLEMENTATION only; the
                // proxy's `initialize` stays callable, so it does not answer double
                // initialization.
                if vuln.category == VulnerabilityCategory::UninitializedImplementation
                    && scope.contains("_disableInitializers")
                {
                    return false;
                }
                // Don't report if an initializer guard is on the function, as a modifier
                // on its whole header -- not a comment or a parameter name in the snippet.
                let header = ctx.index.local_evidence(vuln.line_number).header;
                let header = if header.is_empty() {
                    vuln.code_snippet.clone()
                } else {
                    header
                };
                !crate::advanced_analysis::initializer_guard_in_signature(&header)
            }
            VulnerabilityCategory::HardcodedGasAmount => {
                // Don't report if using gasleft()
                !vuln.code_snippet.contains("gasleft()")
            }
            VulnerabilityCategory::UnsafeTransferGas => {
                // Don't report ERC20 transfers (have 2 args)
                if vuln.code_snippet.contains(",") {
                    return false;
                }
                // Don't report in test
                if ctx.is_test_contract {
                    return false;
                }
                true
            }

            // --- v0.7.0 new category filters ---
            VulnerabilityCategory::ERC2771MulticallSpoofing => {
                // Suppress if using OZ ERC2771Forwarder v4.9+ (fixed version)
                if scope.contains("ERC2771Forwarder") {
                    return false;
                }
                // Suppress if multicall override strips suffix
                if scope.contains("_msgData()") && scope.contains("multicall") {
                    return false;
                }
                true
            }
            VulnerabilityCategory::FeeOnTransferAssumption => {
                // Suppress if balance diff pattern exists anywhere in the function
                if scope.contains("balanceBefore")
                    || scope.contains("balanceAfter")
                    || scope.contains("received =")
                    || scope.contains("_before") && scope.contains("_after")
                {
                    return false;
                }
                // Suppress in test contracts
                if ctx.is_test_contract {
                    return false;
                }
                true
            }
            VulnerabilityCategory::IsContractPostPectra => {
                // Suppress if used only in non-access-control context (e.g. isContract utility)
                if vuln.code_snippet.contains("function isContract") {
                    return false;
                }
                // Suppress in test contracts
                if ctx.is_test_contract {
                    return false;
                }
                true
            }
            VulnerabilityCategory::UnprotectedAdminSweep => {
                // Suppress if timelock exists
                if scope.contains("TimelockController")
                    || scope.contains("Timelock")
                    || scope.contains("delay") && scope.contains("queue")
                {
                    return false;
                }
                if ctx.is_test_contract {
                    return false;
                }
                true
            }
            VulnerabilityCategory::MissingSlippageProtection => {
                self.filter_slippage_or_mev(vuln, content, ctx, true)
            }
            VulnerabilityCategory::FrontRunning
            | VulnerabilityCategory::MEVExploitable
            | VulnerabilityCategory::MissingSwapDeadline => {
                self.filter_slippage_or_mev(vuln, content, ctx, false)
            }
            VulnerabilityCategory::MulticallStateReset
            | VulnerabilityCategory::InconsistentStateReset
            | VulnerabilityCategory::MulticallMsgValueReuse
            | VulnerabilityCategory::EIP7702TxOriginBypass
            | VulnerabilityCategory::UnvalidatedCrossChainReceiver
            | VulnerabilityCategory::CLMMMathOverflow
            | VulnerabilityCategory::InconsistentRounding
            | VulnerabilityCategory::ArbitraryReceiverCallback
            | VulnerabilityCategory::UnsafeMulticallDelegatecall => {
                // Critical/High findings — suppress in test contracts only
                !ctx.is_test_contract
            }
            VulnerabilityCategory::DonationAttackVector => {
                // Suppress if virtual offset pattern exists
                if scope.contains("virtualAssets")
                    || scope.contains("_decimalsOffset")
                    || scope.contains("INITIAL_DEPOSIT")
                {
                    return false;
                }
                if ctx.is_test_contract {
                    return false;
                }
                true
            }
            VulnerabilityCategory::AVSSlashingRisk => {
                // Suppress only when code, not comments, implements a delay/dispute flow
                let code_only = Self::strip_comment_lines(content).to_lowercase();
                !(code_only.contains("timelock")
                    || code_only.contains("dispute")
                    || code_only.contains("vetoable")
                    || code_only.contains("cooldown") && code_only.contains("queue"))
            }
            // Suppress SafeERC20 false positives in EIP-20 compliance checks
            _ => {
                if ctx.uses_safe_erc20 {
                    let snippet = &vuln.code_snippet;
                    if snippet.contains("safeTransfer")
                        || snippet.contains("SafeERC20")
                        || snippet.contains("safeApprove")
                        || snippet.contains("safeIncreaseAllowance")
                    {
                        return false;
                    }
                }
                true
            }
        }
    }

    /// Filter arithmetic issues
    fn filter_arithmetic(&self, vuln: &Vulnerability, ctx: &ContractContext) -> bool {
        // An `unchecked` block whose function has already constrained THE OPERANDS is a
        // deliberate gas optimisation, not a missing overflow check: a
        // `require(balance >= amount)` naming both sides of `balance - amount` is what
        // makes the wrap impossible, and OpenZeppelin annotates every such block with the
        // invariant that holds. This is judged BEFORE the "inside an unchecked block"
        // exemption below, which is what keeps the finding alive in the first place.
        // Neither exemption may rest on an unrelated conditional or on a visibility
        // keyword: both shapes suppressed real, reachable underflows.
        if vuln.title.contains("Unchecked Arithmetic")
            && (Self::unchecked_operands_validated(vuln, ctx)
                || Self::unchecked_is_library_internal(ctx, vuln.line_number))
        {
            return false;
        }
        // Both facts below are file-global -- and both stop holding inside an
        // `unchecked { }` block, where the 0.8 compiler emits no overflow check.
        if Self::arithmetic_is_unchecked(vuln, ctx) {
            return true;
        }
        // Fee-on-transfer accounting is not an overflow claim: neither the 0.8 compiler
        // nor SafeMath has anything to say about `balanceOf(address(this)) + amount`
        // assuming the transferred amount arrived in full.
        if vuln.title.contains("Fee-on-Transfer") {
            return true;
        }
        // Solidity 0.8+ has built-in overflow protection
        if ctx.is_solidity_0_8_plus {
            return false;
        }
        // SafeMath provides protection
        if ctx.uses_safemath {
            return false;
        }
        true
    }

    /// Filter reentrancy issues
    fn filter_reentrancy(
        &self,
        vuln: &Vulnerability,
        content: &str,
        ctx: &ContractContext,
    ) -> bool {
        // A guard that covers THIS finding: on the enclosing function's header (also when
        // it spans several lines, or the modifier is inherited from another file), or a
        // lock taken in its body / an in-file modifier or helper it invokes. It used to
        // be `ctx.uses_reentrancy_guard` -- "nonReentrant" anywhere in the file -- so one
        // guarded function silenced every unguarded one beside it.
        let _ = content;
        if has_local_reentrancy_guard(&ctx.index.local_evidence(vuln.line_number)) {
            return false;
        }

        // View/pure functions can't have reentrancy
        let snippet = &vuln.code_snippet.to_lowercase();
        !(snippet.contains("view") || snippet.contains("pure"))
    }

    /// Filter access control issues
    fn filter_access_control(
        &self,
        vuln: &Vulnerability,
        content: &str,
        ctx: &ContractContext,
    ) -> bool {
        let _ = content;
        let evidence = ctx.index.local_evidence(vuln.line_number);

        // Guarded: a modifier on THIS function's header (in-file or inherited -- the name
        // in the header is the evidence), or a caller check in its brace-matched body or
        // in a modifier/helper it invokes. `require(msg.sender != address(0))` does not
        // count. This replaces a 10-line "signature" read forward from the finding line
        // (wrong for any finding that is not on a declaration) and a 15-line body window.
        //
        // Function-scoped only. A contract-level finding in these categories ("Role
        // Definition Without Admin Setup" on a `bytes32 constant X_ROLE`) is not answered
        // by "the contract uses `onlyRole` somewhere" -- using the role is not setting up
        // its admin. The whole-contract answer is given, for the AccessControl category
        // only, by `locally_mitigated`, exactly where the old whole-file pattern applied.
        //
        // ... and only for a finding that CLAIMS authorization is missing. A rule whose
        // premise is that a privileged path exists (`Over-Privileged Admin Role`,
        // `Role Assignment Without Address Validation`) matches only because the modifier
        // is on the header, so crediting it here reads the rule's own evidence as the
        // rule's excuse -- the same defect this layer inherited from layer 1. See
        // `premise_is_a_privileged_path`.
        if evidence.in_function
            && !premise_is_a_privileged_path(&vuln.title)
            && has_local_access_control(&evidence, &ctx.non_access_modifiers)
        {
            return false;
        }

        // "Role Definition Without Admin Setup" claims the role's admin relationship may
        // be unconfigured. The evidence that answers THAT claim is the contract (or an
        // in-file base) configuring it: `_setRoleAdmin(..)`, or granting
        // `DEFAULT_ADMIN_ROLE` -- which is the admin of every role by default. (This used
        // to be suppressed by accident: the old code read a "signature" forward from the
        // constant's line until the next `{`, and any `only*` word in between hid it.)
        if vuln.title == "Role Definition Without Admin Setup"
            && re!(r"\b_setRoleAdmin\s*\(|\b_?(?:grantRole|setupRole)\s*\(\s*DEFAULT_ADMIN_ROLE\b")
                .is_match(&ctx.index.contract_scope(vuln.line_number))
        {
            return false;
        }

        // Visibility and mutability are properties of the enclosing FUNCTION: "read-only"
        // and "not externally callable" are claims about a function signature and nothing
        // else. The fallback to the flagged line for a finding outside any function read
        // a STATE VARIABLE declaration as though it were a signature, and
        // `string private s_password;` is exactly the declaration "Sensitive Data Storage
        // On-Chain" exists to report: `private` is a Solidity visibility keyword, not
        // encryption -- the slot is still readable with `eth_getStorageAt` -- so the
        // author who wrote it believing otherwise is the one the finding is for. The rule
        // was therefore suppressed on every occurrence that was actually right, and fired
        // only when the secret was declared `public`. Same test, same reason, in layer 1
        // (`Scanner::should_report_vulnerability_with_title`).
        if evidence.in_function {
            let header = format!(" {} ", evidence.header.replace('\n', " "));
            if re!(r"[\s)](?:view|pure)[\s)]").is_match(&header) {
                return false; // read-only, less critical
            }
            if re!(r"[\s)](?:internal|private)[\s)]").is_match(&header) {
                return false; // not externally callable
            }
        }

        // REMOVED: "file imports OpenZeppelin, some contract inherits Ownable, and some
        // `only*` modifier is declared => drop every access-control finding in the file".
        // That is the "five setters have onlyOwner, the sixth forgot it" blind spot in
        // its purest form: the more carefully the rest of the file is guarded, the more
        // certainly the unguarded function was hidden.
        true
    }

    /// Filter unchecked return value issues
    fn filter_unchecked_returns(&self, vuln: &Vulnerability, ctx: &ContractContext) -> bool {
        // SafeERC20 handles this -- for the calls that go through it. It used to be
        // `ctx.uses_safe_erc20` ("SafeERC20" anywhere in the file), which hid the one raw
        // `token.transfer(to, amount);` in a contract that otherwise used the wrapper.
        if ctx.index.callable_at(vuln.line_number).is_some() {
            return !Self::return_value_handled_here(vuln, ctx);
        }
        // Contract-level claim: answered by the contract, not by its file neighbours.
        !re!(r"using\s+SafeERC20\s+for|\bSafeERC20\s*\.|\.safeTransfer(?:From)?\(")
            .is_match(&ctx.index.contract_scope(vuln.line_number))
    }

    /// Filter pragma issues
    fn filter_pragma(&self, vuln: &Vulnerability, ctx: &ContractContext) -> bool {
        // Don't report in test contracts
        if ctx.is_test_contract {
            return false;
        }
        // A floating pragma is a finding about a DEPLOYABLE unit: the risk (SWC-103) is
        // that the bytecode put on chain was built by a compiler nobody tested against.
        // A file that declares only abstract contracts, libraries, interfaces or free
        // functions is never compiled on its own -- it is pulled into the compilation of
        // some concrete contract, and that contract's pragma is what pins the compiler
        // (and is still reported if it floats). For reusable code a caret range is the
        // correct choice: pinning `ERC20.sol` to one patch release would make it
        // unusable by every consumer on another. This was one finding per file on
        // OpenZeppelin (255 of 484).
        //
        // Only "Floating Pragma" is affected. The obsolete/vulnerable compiler-version
        // findings share this category and apply to any file, so they are kept.
        if vuln.title == "Floating Pragma"
            && !re!(r"(?m)^\s*contract\s+\w+").is_match(&ctx.code_only)
        {
            return false;
        }
        true
    }

    /// Filter magic numbers
    fn filter_magic_numbers(&self, vuln: &Vulnerability, content: &str) -> bool {
        let snippet = &vuln.code_snippet;

        // Common acceptable values
        let acceptable = [
            "0", "1", "2", "100", "1000", "10000", "1e18", "1e6", "10**18", "10**6",
        ];
        for val in &acceptable {
            if snippet.contains(val) {
                return false;
            }
        }

        // In constant definitions
        if snippet.contains("constant") || snippet.contains("immutable") {
            return false;
        }

        // Precision constants
        if snippet.contains("PRECISION") || snippet.contains("DECIMALS") || snippet.contains("WAD")
        {
            return false;
        }

        // Check if it's defining a constant nearby
        let lines: Vec<&str> = content.lines().collect();
        if vuln.line_number > 0 && vuln.line_number <= lines.len() {
            let line = lines[vuln.line_number - 1];
            if line.contains("constant") || line.contains("immutable") || line.contains("=") {
                return false;
            }
        }

        true
    }

    /// Filter proxy upgrade issues
    fn filter_proxy_upgrade(
        &self,
        vuln: &Vulnerability,
        content: &str,
        ctx: &ContractContext,
    ) -> bool {
        let _ = content;
        // The flagged upgrade function is itself guarded (header modifier, or a caller
        // check in its body / invoked helpers). Was a [-2, +20] line window matched
        // against words as loose as "governance" and "timelock".
        let evidence = ctx.index.local_evidence(vuln.line_number);
        if evidence.in_function && has_local_access_control(&evidence, &ctx.non_access_modifiers) {
            return false;
        }
        // UUPS: the public entrypoint is inherited and its protection is the
        // `_authorizeUpgrade` hook -- of THIS contract (or an in-file base), and only if
        // that hook is actually guarded. The previous checks were whole-file word
        // co-occurrence (`_authorizeUpgrade` anywhere + `onlyOwner`/"auth" anywhere --
        // and "auth" is a substring of `_authorizeUpgrade` itself), plus "imports
        // OpenZeppelin UUPS and mentions the hook" with no guard required at all. Both
        // excused the canonical UUPS bug: `function _authorizeUpgrade(address) internal
        // override {}`.
        !Self::authorize_upgrade_is_guarded(ctx, vuln.line_number)
    }

    /// Filter signature issues
    fn filter_signature(&self, vuln: &Vulnerability, content: &str, ctx: &ContractContext) -> bool {
        let title = vuln.title.to_lowercase();
        let context = self
            .function_scoped_window(content, ctx, vuln.line_number, 3, 30)
            .to_lowercase();

        // ECDSA libraries prevent malleability and bad recovery, but do not consume a
        // signed action. A function-scoped replay finding must survive library filtering.
        if vuln.title == "Signed Action Missing Replay Protection" {
            return true;
        }

        // Safe recovery libraries fix MALLEABILITY (and the zero-address result), for the
        // function that recovers through them. The three checks that stood here asked
        // whether `ECDSA.recover` / `SignatureChecker` / the word "ECDSA" occurred anywhere
        // in the file and, if so, dropped every SignatureReplay and
        // SignatureVulnerabilities finding in it -- including replay and
        // `abi.encodePacked` hash-collision findings, which no recovery library mitigates.
        let _ = ctx;
        if Self::malleability_handled_locally(vuln, ctx) {
            return false;
        }
        if (title.contains("deadline") || title.contains("permit"))
            && self.has_deadline_guard(&context)
        {
            return false;
        }
        if (title.contains("replay") || title.contains("signature"))
            && self.has_signature_verification(content, &context)
            && self.has_nonce_management(content, &context)
            && (self.has_deadline_guard(&context)
                || context.contains("domain_separator")
                || context.contains("block.chainid")
                || content.to_lowercase().contains("domain_separator"))
        {
            return false;
        }
        true
    }

    fn filter_signature_bypass(
        &self,
        vuln: &Vulnerability,
        content: &str,
        ctx: &ContractContext,
    ) -> bool {
        let context = self
            .function_scoped_window(content, ctx, vuln.line_number, 3, 20)
            .to_lowercase();

        // A validateUserOp success stub verifies nothing, so ECDSA being available
        // elsewhere in the file cannot mitigate it.
        if vuln
            .swc_id
            .as_ref()
            .is_some_and(|id| id.id == "EIP4337-001")
        {
            return true;
        }

        // A hardened recovery library validates the recovered signer -- for code that
        // recovers THROUGH it. "The file imports OpenZeppelin and mentions ECDSA" used to
        // drop every finding of this category, including a raw `ecrecover(...)` sitting
        // next to the import. A raw `ecrecover` is judged on its own checks below.
        if !vuln.code_snippet.contains("ecrecover") {
            let evidence = ctx.index.local_evidence(vuln.line_number);
            let scope = if evidence.in_function {
                evidence.reachable_code()
            } else {
                evidence.closure
            };
            if re!(r"\bECDSA\s*\.\s*(?:recover|tryRecover)\s*\(|\bSignatureChecker\s*\.|\.\s*(?:recover|tryRecover)\s*\(")
                .is_match(&scope)
            {
                return false;
            }
        }

        // The zero-address check on the recovered signer, whatever the variable is called.
        // The literal patterns below only recognise a variable named `recovered`, so
        // `address signer = ecrecover(..); if (signer == address(0)) revert ...;` -- the
        // OpenZeppelin ECDSA shape -- was reported as unchecked. Bind the check to the
        // variable that actually receives the `ecrecover` result, inside a guard.
        if let Some(var) = re!(r"(\w+)\s*=\s*ecrecover\s*\(")
            .captures(&vuln.code_snippet)
            .and_then(|c| c.get(1))
        {
            let var = regex::escape(&var.as_str().to_lowercase());
            let zero_check = Regex::new(&format!(
                r"(?:require|if)\s*\([^;{{}}]*(?:\b{var}\s*(?:==|!=)\s*address\s*\(\s*0\s*\)|address\s*\(\s*0\s*\)\s*(?:==|!=)\s*{var}\b)"
            ));
            if zero_check.is_ok_and(|re| re.is_match(&context)) {
                return false;
            }
        }

        !(context.contains("address(0)")
            && (context.contains("require(recovered !=")
                || context.contains("require(recovered!=")
                || context.contains("recovered == expected")
                || context.contains("recovered == owner")
                || context.contains("recovered == signer")))
    }

    fn filter_meta_transaction(
        &self,
        vuln: &Vulnerability,
        content: &str,
        ctx: &ContractContext,
    ) -> bool {
        let title = vuln.title.to_lowercase();
        let context = self
            .function_scoped_window(content, ctx, vuln.line_number, 3, 30)
            .to_lowercase();
        // Judged on CODE, not the raw file: a comment naming `ERC2771Context` is not an
        // inherited trusted-forwarder implementation.
        let scope = ctx.index.contract_scope(vuln.line_number);
        let content_lower = scope.to_lowercase();

        if ctx.uses_openzeppelin && scope.contains("ERC2771Context") {
            return false;
        }

        if title.contains("minimalforwarder pattern")
            || title.contains("kiloex-pattern forwarder exploit")
        {
            let has_safe_forwarder_flow = content_lower.contains("function execute")
                && self.has_signature_verification(content, &content_lower)
                && self.has_nonce_management(content, &content_lower);
            if has_safe_forwarder_flow {
                return false;
            }
        }

        if (title.contains("mutable trusted forwarder") || title.contains("trusted forwarder"))
            && (self.has_access_control_guard(&context)
                || context.contains("immutable")
                || context.contains("constructor("))
        {
            return false;
        }

        if self.has_signature_verification(content, &context)
            && self.has_nonce_management(content, &context)
        {
            return false;
        }

        if self.has_signature_verification(content, &context) && self.has_deadline_guard(&context) {
            return false;
        }

        true
    }

    fn filter_slippage_or_mev(
        &self,
        vuln: &Vulnerability,
        content: &str,
        ctx: &ContractContext,
        only_slippage: bool,
    ) -> bool {
        // Bounded by the enclosing function: a flat 35-line look-ahead reached into the NEXT
        // function, whose `minAmountOut` / `deadline` parameter then excused this one.
        let context = self
            .function_scoped_window(content, ctx, vuln.line_number, 3, 35)
            .to_lowercase();

        // An `internal`/`private` function has no external entry point, so no searcher can
        // position a trade around it -- that is the excuse here, and it is a statement about
        // the ENCLOSING FUNCTION's visibility. As a substring test over the snippet and a
        // 3-line lookback it was also answered by a STATE VARIABLE: `uint256 private
        // lastTrade;` declared above the function silenced "Zero Slippage Swap - Extreme
        // Sandwich Risk" (Critical), "Zero Slippage in swapExactTokensForTokens" (Critical)
        // and "Sandwich-Attackable Swap" (High) on a swap passing a literal 0 as
        // `amountOutMin`. A private state variable says nothing about who may call the swap,
        // and almost every contract has one. `function_scoped_window` clamps only its
        // look-AHEAD to the enclosing function, so the lookback reached contract scope.
        //
        // Read the enclosing function's own header instead -- `enclosing_function_header`
        // spans continuation lines, so `)\n    internal\n{` is seen too.
        let header_lines: Vec<&str> = content.lines().collect();
        let enclosing_has_no_external_entry =
            enclosing_function_header(&header_lines, vuln.line_number.saturating_sub(1))
                .is_some_and(|header| {
                    let padded = format!(" {} ", header.trim().to_lowercase());
                    padded.contains(" internal ") || padded.contains(" private ")
                });
        if enclosing_has_no_external_entry {
            return false;
        }
        if ctx.is_test_contract {
            return false;
        }
        if self.has_slippage_guard(&context) {
            if only_slippage {
                return false;
            }
            if !vuln.title.to_lowercase().contains("deadline") {
                return false;
            }
        }
        if self.has_deadline_guard(&context) && vuln.title.to_lowercase().contains("deadline") {
            return false;
        }
        if self.has_pause_guard(&ctx.index.contract_scope(vuln.line_number), &context)
            && vuln.category == VulnerabilityCategory::MissingEmergencyStop
        {
            return false;
        }
        true
    }

    /// Filter timestamp issues
    fn filter_timestamp(&self, vuln: &Vulnerability, content: &str) -> bool {
        let snippet = &vuln.code_snippet;

        // Event emissions using timestamp are fine
        if snippet.contains("emit")
            || content
                .lines()
                .nth(vuln.line_number.saturating_sub(1))
                .is_some_and(|l| l.contains("emit"))
        {
            return false;
        }

        // Logging/tracking uses
        if snippet.contains("lastUpdate") || snippet.contains("timestamp =") {
            return false;
        }

        true
    }

    /// Filter delegatecall issues
    fn filter_delegatecall(
        &self,
        vuln: &Vulnerability,
        _content: &str,
        ctx: &ContractContext,
    ) -> bool {
        // ERC-1967 proxy pattern. Read from the finding's CONTRACT, comment-stripped: a
        // NatSpec sentence mentioning ERC1967, or a proxy declared next to the vulnerable
        // contract, used to silence every `delegatecall` finding in the file.
        let scope = ctx.index.contract_scope(vuln.line_number);
        if scope.contains("_IMPLEMENTATION_SLOT") || scope.contains("ERC1967") {
            return false;
        }
        // Standard proxy patterns
        if ctx
            .inherited_contracts
            .iter()
            .any(|c| c.contains("Proxy") || c.contains("UUPS") || c.contains("Transparent"))
        {
            return false;
        }
        true
    }

    /// Adjust vulnerability confidence based on context
    fn adjust_confidence(&self, vuln: &mut Vulnerability, ctx: &ContractContext) {
        // Reduce confidence for test/mock contracts. Under `strict_mode` the penalty is
        // larger: that is what "strict" now means for test code (it no longer deletes
        // Medium+ findings outright -- see `should_keep`).
        if ctx.is_test_contract || ctx.is_in_mock_contract(vuln.line_number) {
            let penalty = if self.config.strict_mode { 40 } else { 30 };
            vuln.confidence_percent = vuln.confidence_percent.saturating_sub(penalty);
        }

        // Increase confidence for contracts without safety measures
        if !ctx.uses_openzeppelin && !ctx.uses_solmate && !ctx.uses_solady {
            vuln.confidence_percent = (vuln.confidence_percent + 10).min(100);
        }

        // Reduce confidence if audit annotations present
        if !ctx.audit_annotations.is_empty() {
            vuln.confidence_percent = vuln.confidence_percent.saturating_sub(15);
        }

        // Increase confidence for critical categories without guards
        match vuln.category {
            VulnerabilityCategory::Reentrancy if !ctx.uses_reentrancy_guard => {
                vuln.confidence_percent = (vuln.confidence_percent + 15).min(100);
            }
            VulnerabilityCategory::ArithmeticIssues
                if !ctx.is_solidity_0_8_plus && !ctx.uses_safemath =>
            {
                vuln.confidence_percent = (vuln.confidence_percent + 20).min(100);
            }
            _ => {}
        }

        // Update confidence enum
        vuln.confidence = if vuln.confidence_percent >= 80 {
            crate::vulnerabilities::VulnerabilityConfidence::High
        } else if vuln.confidence_percent >= 50 {
            crate::vulnerabilities::VulnerabilityConfidence::Medium
        } else {
            crate::vulnerabilities::VulnerabilityConfidence::Low
        };
    }

    /// Remove duplicate vulnerabilities using three passes:
    /// 1. Exact (line, category) dedup
    /// 2. Related-category merge within the same function (or 5-line fallback)
    /// 3. Threat model suppression when specific detections exist
    fn deduplicate(&self, vulnerabilities: &mut Vec<Vulnerability>, content: &str) {
        // Pass 1: exact (line, category, title) dedup.
        //
        // The title is part of the key on purpose. Keying on (line, category) alone
        // treated two DIFFERENT rules that happen to share a category and a line as
        // duplicates and dropped one at random — e.g. on a bridge `claim(bytes proof)`
        // line, "Bridge Proof Verification" and "Bridge Claim Replay Attack" are distinct
        // vulnerabilities, and whichever arrived second was silently discarded. Because
        // rule order is not stable under parallel scanning, which one survived also
        // varied between runs of the same binary on the same input.
        //
        // The same rule firing twice on one line is still collapsed, which is what this
        // pass is for. Findings that are genuinely redundant rather than merely co-located
        // are handled by the scope-merge pass below.
        let mut seen: HashSet<(usize, String, String)> = HashSet::new();
        vulnerabilities.retain(|v| {
            let key = (v.line_number, format!("{:?}", v.category), v.title.clone());
            if seen.contains(&key) {
                false
            } else {
                seen.insert(key);
                true
            }
        });

        // Build a map of contract/library boundaries (1-based line ranges) so that
        // findings in DIFFERENT contracts are never merged together, even when their
        // line numbers happen to fall within the merge window. Without this, e.g. a
        // finding at the end of contract A and one at the start of contract B could be
        // collapsed into one, silently dropping a real finding.
        let contract_boundaries: Vec<(usize, usize)> = {
            let mut spans = Vec::new();
            let decl = re!(r"^\s*(abstract\s+)?(contract|library|interface)\s+\w+");
            let mut starts: Vec<usize> = Vec::new();
            for (idx, line) in content.lines().enumerate() {
                if decl.is_match(line) {
                    starts.push(idx + 1);
                }
            }
            let total = content.lines().count();
            for (i, &s) in starts.iter().enumerate() {
                let end = starts.get(i + 1).map_or(total, |&n| n - 1);
                spans.push((s, end));
            }
            spans
        };
        // Which contract span a finding sits in. `None` (no span, e.g. a file-level
        // compiler finding at line 1) merges as before.
        let contract_span_of = |ln: usize| -> Option<usize> {
            contract_boundaries
                .iter()
                .position(|&(s, e)| ln >= s && ln <= e)
        };

        // Real function spans (1-based, inclusive, brace-matched). The merge below is
        // documented as "within the same function" but approximated that as "within 15
        // lines", which merges findings from ADJACENT functions: an unprotected
        // `initialize()` at line 175 and a `tx.origin` check in `transferAll()` at line
        // 184 are both AccessControl/Critical, so one of two unrelated bugs was dropped.
        // Findings in two different functions are never merged; a finding outside any
        // function (pragma, contract declaration, state variable) keeps the old window.
        let function_spans: Vec<(usize, usize)> = SourceIndex::for_source(content)
            .callables
            .iter()
            .map(|c| (c.start, c.end))
            .collect();
        // Which function a finding sits in; `None` means "outside every function".
        //
        // Two findings merge only when this is EQUAL for both. Treating "one inside a
        // function, one outside" as co-located (the previous behaviour) let a contract-level
        // finding -- a compiler advisory, a state-variable observation -- merge with any
        // same-group finding in the function that happened to start within the line window,
        // and one of the two real findings was dropped.
        let function_span_of = |ln: usize| -> Option<usize> {
            function_spans.iter().position(|&(s, e)| ln >= s && ln <= e)
        };

        // Pass 2: Merge related categories within the same function or 15-line window
        let category_group = |cat: &VulnerabilityCategory| -> u8 {
            match cat {
                // Group 1: Reentrancy variants
                VulnerabilityCategory::Reentrancy
                | VulnerabilityCategory::CallbackReentrancy
                | VulnerabilityCategory::ERC777CallbackReentrancy
                | VulnerabilityCategory::DepositForReentrancy
                | VulnerabilityCategory::TransientStorageReentrancy
                | VulnerabilityCategory::TransientStorageGasReentrancy
                | VulnerabilityCategory::ReadOnlyReentrancy
                | VulnerabilityCategory::UnsafeExternalCalls
                | VulnerabilityCategory::ArbitraryReceiverCallback => 1,

                // Group 2: Access control variants
                VulnerabilityCategory::AccessControl
                | VulnerabilityCategory::RoleBasedAccessControl
                | VulnerabilityCategory::ProxyAdminVulnerability
                | VulnerabilityCategory::UnprotectedProxyUpgrade
                | VulnerabilityCategory::UnprotectedAdminSweep => 2,

                // Group 3: Oracle / flash loan
                VulnerabilityCategory::FlashLoanAttack
                | VulnerabilityCategory::OracleManipulation
                | VulnerabilityCategory::LiquidityManipulation => 3,

                // Compiler / pragma findings are NOT merged. They were group 4, which
                // collapsed "Obsolete Compiler Version", "Floating Pragma", the PUSH0
                // compatibility note and the `Compiler advisories for 0.4.x` list -- all
                // reported near line 1 of the same file -- into a single finding, losing the
                // advisory list. Each is a separate observation with a separate fix.

                // Group 5: Signature
                VulnerabilityCategory::SignatureVulnerabilities
                | VulnerabilityCategory::SignatureReplay
                | VulnerabilityCategory::SignatureVerificationBypass => 5,

                // Group 6: Math / precision
                VulnerabilityCategory::ArithmeticIssues
                | VulnerabilityCategory::PrecisionLoss
                | VulnerabilityCategory::UncheckedMathOperation
                | VulnerabilityCategory::InconsistentRounding
                | VulnerabilityCategory::CLMMMathOverflow => 6,

                // Group 12: Truncating downcast. Deliberately NOT grouped with the
                // math group: a downcast that truncates and an addition that wraps are
                // different bugs with different fixes (widen the type vs. use checked
                // math), and they routinely sit on the same line -- Puppy Raffle's
                // `totalFees = totalFees + uint64(fee)` is both at once. Merging them
                // drops one real finding.
                VulnerabilityCategory::UnsafeDowncast => 12,

                // Group 7: ERC-4626 vault inflation / donation
                VulnerabilityCategory::ERC4626Inflation
                | VulnerabilityCategory::DonationAttackVector => 7,

                // Group 8: Cross-chain replay
                VulnerabilityCategory::CrossChainReplay
                | VulnerabilityCategory::CrossChainMessageReplay => 8,

                // Group 9: order-dependence findings -- an approval race, or a swap that can
                // be sandwiched. Reported by eip_analyzer as FrontRunning and by the logic
                // analyzer as LogicError; the topic table below keeps the two KINDS apart
                // while still merging the several reports of each kind.
                //
                // `MEVExploitable` is deliberately NOT a member: it is the category the
                // corpus asserts separately from `FrontRunning` for the same swap, and
                // merging the two hid one of the two categories entirely.
                VulnerabilityCategory::FrontRunning => 9,

                _ => 0, // group 0 = no grouping
            }
        };

        let severity_rank = |v: &Vulnerability| -> u8 {
            match v.severity {
                VulnerabilitySeverity::Critical => 4,
                VulnerabilitySeverity::High => 3,
                VulnerabilitySeverity::Medium => 2,
                VulnerabilitySeverity::Low => 1,
                VulnerabilitySeverity::Info => 0,
            }
        };

        let specificity_rank = |v: &Vulnerability| -> u8 {
            match v.category {
                VulnerabilityCategory::CLMMMathOverflow => 3,
                VulnerabilityCategory::DonationAttackVector => 3,
                VulnerabilityCategory::ERC4626Inflation => 3,
                VulnerabilityCategory::UncheckedMathOperation if v.title.contains("Cetus") => 2,
                VulnerabilityCategory::OracleManipulation if v.title.contains("Flash Loan") => 1,
                _ => 0,
            }
        };

        // Also treat LogicError with CEI/State After title as reentrancy group,
        // and LogicError with inflation-specific ERC-4626 titles as the same
        // group as the dedicated inflation detector. Keep other ERC-4626 logic
        // findings separate so distinct accounting bugs are not collapsed away.
        let is_erc4626_inflation_like_logic_error = |title: &str| -> bool {
            title.contains("First Depositor")
                || title.contains("Inflation")
                || title.contains("LP Inflation")
                || title.contains("Donation")
        };

        let effective_group = |v: &Vulnerability| -> u8 {
            // Group 13: upgradeable storage layout. "Storage Collision in Upgradeable
            // Contracts" and "Missing Storage Gap in X" are the same observation about the
            // same contract declaration, with the same fix; report it once.
            if matches!(v.category, VulnerabilityCategory::MissingStorageGap)
                || (matches!(v.category, VulnerabilityCategory::StateVariable)
                    && v.title.starts_with("Storage Collision"))
            {
                return 13;
            }
            if matches!(v.category, VulnerabilityCategory::SignatureVulnerabilities)
                && v.title.contains("Malleability")
            {
                return 10;
            }
            if matches!(v.category, VulnerabilityCategory::CLMMMathOverflow)
                || matches!(v.category, VulnerabilityCategory::UncheckedMathOperation)
                    && v.title.contains("Cetus")
            {
                return 11;
            }
            let g = category_group(&v.category);
            if g != 0 {
                return g;
            }
            if matches!(v.category, VulnerabilityCategory::LogicError) {
                if v.title.contains("CEI") || v.title.contains("State After") {
                    return 1; // reentrancy group
                }
                if is_erc4626_inflation_like_logic_error(&v.title) {
                    return 7; // ERC-4626 inflation group
                }
                if v.title.contains("Approve Race") {
                    return 9; // approval race group
                }
            }
            0
        };

        // Within a group, findings are the same observation only when they are about the
        // same THING. Two AccessControl findings in one function are one missing guard; an
        // `ecrecover` return value that is never validated and a missing nonce are two
        // different signature bugs with two different fixes, and merging them dropped one.
        //
        // This is the explicit equivalence table: same group AND same topic, or identical
        // titles. Nothing else merges.
        let merge_topic = |v: &Vulnerability| -> &'static str {
            let title = v.title.to_ascii_lowercase();
            match effective_group(v) {
                1 => "reentrancy",
                2 => "authorization",
                3 => "price-manipulation",
                5 => {
                    if title.contains("replay") || title.contains("nonce") {
                        "signature-replay"
                    } else if title.contains("ecrecover")
                        || title.contains("zero address")
                        || title.contains("return value")
                        || title.contains("unchecked")
                    {
                        "signature-recovery"
                    } else if title.contains("chain id") || title.contains("domain separator") {
                        "signature-domain"
                    } else {
                        "signature"
                    }
                }
                6 => {
                    if title.contains("precision")
                        || title.contains("rounding")
                        || title.contains("division")
                    {
                        "precision"
                    } else {
                        "overflow"
                    }
                }
                7 => "vault-inflation",
                8 => "cross-chain-replay",
                9 => {
                    if title.contains("approv") || title.contains("allowance") {
                        "approval-race"
                    } else if title.contains("sandwich")
                        || title.contains("mev")
                        || title.contains("slippage")
                        || title.contains("front")
                    {
                        "mev-sandwich"
                    } else {
                        "order-dependence"
                    }
                }
                10 => "signature-malleability",
                11 => "clmm-math",
                12 => "downcast",
                13 => "storage-layout",
                _ => "",
            }
        };
        // Two findings in the same function are the same observation however far apart they
        // sit inside it. The line window only bounds merges of contract-level findings,
        // which have no function to be scoped by.
        const CONTRACT_LEVEL_WINDOW: usize = 15;

        // Everything the pair loop needs, computed ONCE per finding. The loop is O(V^2) in
        // the number of findings, and deriving the group, topic, subject and span indices
        // inside it re-lowercased and re-scanned every title for every pair -- 2.25M string
        // allocations on a file with 1,500 findings.
        struct MergeKey<'a> {
            group: u8,
            topic: &'static str,
            title: &'a str,
            subject: Option<&'a str>,
            function: Option<usize>,
            contract: Option<usize>,
            line: usize,
            severity: u8,
            specificity: u8,
        }
        let keys: Vec<MergeKey<'_>> = vulnerabilities
            .iter()
            .map(|v| MergeKey {
                group: effective_group(v),
                topic: merge_topic(v),
                title: v.title.as_str(),
                subject: subject_identifier(&v.title),
                function: function_span_of(v.line_number),
                contract: contract_span_of(v.line_number),
                line: v.line_number,
                severity: severity_rank(v),
                specificity: specificity_rank(v),
            })
            .collect();

        let mut to_remove: HashSet<usize> = HashSet::new();
        for i in 0..keys.len() {
            if to_remove.contains(&i) || keys[i].group == 0 {
                continue;
            }
            for j in (i + 1)..keys.len() {
                if to_remove.contains(&j) {
                    continue;
                }
                let (a, b) = (&keys[i], &keys[j]);
                if a.group != b.group {
                    continue;
                }
                // Never merge findings that live in different contracts/libraries (a
                // contract-level finding with no span merges as before).
                if let (Some(x), Some(y)) = (a.contract, b.contract) {
                    if x != y {
                        continue;
                    }
                }
                // Nor findings that live in two different functions -- nor one inside a
                // function with one outside every function.
                if a.function != b.function {
                    continue;
                }
                // Findings that name different state variables are different bugs,
                // even inside one merge window: two unchecked accumulators in the same
                // function each need their own fix.
                if let (Some(x), Some(y)) = (a.subject, b.subject) {
                    if x != y {
                        continue;
                    }
                }
                // Same group is not enough: same topic, or the same title.
                if a.title != b.title && a.topic != b.topic {
                    continue;
                }
                let line_diff = (a.line as isize - b.line as isize).unsigned_abs();
                // Two findings in one function are the same observation however far apart
                // they sit inside it; contract-level findings keep the line window.
                if a.function.is_some() || line_diff <= CONTRACT_LEVEL_WINDOW {
                    let keep_i = a.severity > b.severity
                        || a.severity == b.severity && a.specificity >= b.specificity;
                    if keep_i {
                        to_remove.insert(j);
                    } else {
                        to_remove.insert(i);
                        break; // i is removed, stop comparing from i
                    }
                }
            }
        }

        let mut idx = 0;
        vulnerabilities.retain(|_| {
            let keep = !to_remove.contains(&idx);
            idx += 1;
            keep
        });

        // Pass 3: Suppress [Threat Model] findings when a specific detection
        // for the same category group already exists
        let has_specific_detection: HashSet<u8> = vulnerabilities
            .iter()
            .filter(|v| !v.title.starts_with("[Threat Model]"))
            .filter_map(|v| {
                let g = effective_group(v);
                if g != 0 {
                    Some(g)
                } else {
                    None
                }
            })
            .collect();

        if !has_specific_detection.is_empty() {
            vulnerabilities.retain(|v| {
                if v.title.starts_with("[Threat Model]") {
                    let g = effective_group(v);
                    // Keep if it's in a group that has no specific detection
                    g == 0 || !has_specific_detection.contains(&g)
                } else {
                    true
                }
            });
        }
    }

    /// Get statistics about filtering
    pub fn get_filter_stats(&self, original: usize, filtered: usize) -> String {
        let removed = original.saturating_sub(filtered);
        let percentage = if original > 0 {
            (removed as f64 / original as f64 * 100.0) as u32
        } else {
            0
        };

        format!(
            "False positive filtering: {} -> {} findings ({}% reduction, {} removed)",
            original, filtered, percentage, removed
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{FalsePositiveFilter, FilterConfig};
    use crate::vulnerabilities::{Vulnerability, VulnerabilityCategory, VulnerabilitySeverity};

    #[test]
    fn keeps_distinct_erc4626_liability_drift_finding() {
        let filter = FalsePositiveFilter::new(FilterConfig::default());
        let content = r#"contract ERC4626Vault {
    function slash() external {}
    function convertToShares(uint256 assets) external view returns (uint256) {
        return assets;
    }
}"#;

        let findings = vec![
            Vulnerability::high_confidence(
                VulnerabilitySeverity::Critical,
                VulnerabilityCategory::LogicError,
                "ERC4626 Liability Drift After Slash".to_string(),
                "distinct vault accounting bug".to_string(),
                22,
                "function slash()".to_string(),
                "sync liabilities".to_string(),
            ),
            Vulnerability::high_confidence(
                VulnerabilitySeverity::Critical,
                VulnerabilityCategory::ERC4626Inflation,
                "[EIP-4626] ERC-4626 First Depositor Inflation Attack".to_string(),
                "inflation bug".to_string(),
                31,
                "function convertToShares(uint256 assets)".to_string(),
                "virtual shares".to_string(),
            ),
            Vulnerability::high_confidence(
                VulnerabilitySeverity::Critical,
                VulnerabilityCategory::LogicError,
                "ERC-4626 First Depositor Logic Bug".to_string(),
                "duplicate inflation-style logic warning".to_string(),
                32,
                "function convertToShares(uint256 assets)".to_string(),
                "virtual shares".to_string(),
            ),
        ];

        let filtered = filter.filter(findings, content);
        let titles: Vec<&str> = filtered
            .iter()
            .map(|finding| finding.title.as_str())
            .collect();

        assert!(titles.contains(&"ERC4626 Liability Drift After Slash"));
        assert!(titles.contains(&"[EIP-4626] ERC-4626 First Depositor Inflation Attack"));
        assert_eq!(titles.len(), 2);
    }
}

/// Precision helpers added in the v0.13 accuracy pass. Every accepted ("safe") shape is
/// paired with the vulnerable shape it must NOT be confused with.
#[cfg(test)]
mod accuracy_tests {
    use super::{
        caller_scoped_authorization, contract_storage_facts, enclosing_function_header,
        function_text, uses_namespaced_storage, FalsePositiveFilter, FilterConfig,
    };
    use crate::vulnerabilities::{Vulnerability, VulnerabilityCategory, VulnerabilitySeverity};

    /// Judge the first function in `source` (its name is read from the declaration).
    fn scoped(source: &str) -> bool {
        let start = source
            .lines()
            .position(|l| l.contains("function "))
            .expect("fixture declares a function");
        let text = function_text(source.lines().skip(start));
        let name = source
            .lines()
            .nth(start)
            .unwrap()
            .split("function")
            .nth(1)
            .unwrap();
        let name = name.trim_start().split('(').next().unwrap().trim();
        caller_scoped_authorization(&text, name, source, start + 1)
    }

    #[test]
    fn caller_as_debited_principal_or_checked_authority_is_accepted() {
        for safe in [
            // OpenZeppelin house style: the caller under an alias, first argument.
            "function transfer(address to, uint256 v) public returns (bool) {\n address owner = _msgSender();\n _transfer(owner, to, v);\n return true;\n}",
            "function burn(uint256 v) public { _burn(_msgSender(), v); }",
            "function setApprovalForAll(address op, bool ok) public { _setApprovalForAll(_msgSender(), op, ok); }",
            "function mint(uint256 shares, address receiver) public returns (uint256) {\n uint256 assets = previewMint(shares);\n _deposit(_msgSender(), receiver, assets, shares);\n return assets;\n}",
            // Allowance consumption IS the authorization.
            "function transferFrom(address from, address to, uint256 v) public returns (bool) {\n _spendAllowance(from, msg.sender, v);\n _transfer(from, to, v);\n return true;\n}",
            // OZ v5 ERC-721: caller in the auth slot (LAST argument) of `_update`.
            "function burn(uint256 tokenId) public { _update(address(0), tokenId, _msgSender()); }",
            // Explicit guards, custom-error style, either operand order, role predicate.
            "function burn(address account, uint256 id, uint256 v) public {\n if (account != _msgSender() && !isApprovedForAll(account, _msgSender())) {\n revert Missing();\n }\n _burn(account, id, v);\n}",
            "function mint(address to, uint256 a) public {\n if (!hasRole(MINTER_ROLE, msg.sender)) {\n revert CallerNotMinter(msg.sender);\n }\n _mint(to, a);\n}",
            "function setFee(uint256 f) external {\n require(governor == msg.sender, \"no\");\n fee = f;\n}",
            // The caller's own storage slot: debit, zeroing, delete, struct field.
            "function withdraw(uint256 a) external {\n balances[msg.sender] -= a;\n payable(msg.sender).transfer(a);\n}",
            "function withdrawBalance() public {\n uint256 b = userBalance[msg.sender];\n (bool ok,) = msg.sender.call{value: b}(\"\");\n require(ok);\n userBalance[msg.sender] = 0;\n}",
            "function withdrawStake() external {\n uint256 a = stakes[msg.sender].amount;\n delete stakes[msg.sender];\n token.transfer(msg.sender, a);\n}",
            // Checked-then-unchecked debit: `= balance - amount`.
            "function burnShares(uint256 a) external {\n uint256 b = shares[msg.sender];\n require(b >= a, \"insufficient\");\n unchecked {\n shares[msg.sender] = b - a;\n }\n}",
            // Self-service approval tables.
            "function setOperator(address op, bool ok) external { _operators[msg.sender][op] = ok; }",
            // No statements at all: nothing to protect (the comment is not a statement).
            "function userWithdraw() external {\n // user-facing, nothing here yet\n}",
            // A registry row keyed by the caller, in a multi-line `require` (SecondSwap
            // VestingDeployer.transferVesting) and in its other spellings.
            "function transferVesting(address g, address b, uint256 a, address sv) external {\n require(\n _tokenOwner[msg.sender] == address(IStepVesting(sv).token()),\n \"caller is not the token owner\"\n );\n IStepVesting(sv).transferVesting(g, b, a);\n}",
            "function mint(address to, uint256 a) external {\n require(isMinter[_msgSender()], \"minter\");\n _mint(to, a);\n}",
            "function pause() external {\n if (!operators[msg.sender]) revert NotOperator();\n _pause();\n}",
            "function burnFrom(address f, uint256 a) external {\n if (roles[BURNER][msg.sender] != true) {\n revert NotBurner();\n }\n _burnFrom(f, a);\n}",
            // SecondSwap StepVesting: a multi-line `require` comparing the caller directly.
            "function transferVesting(address g, address b, uint256 a) external {\n require(\n msg.sender == tokenIssuer || msg.sender == manager || msg.sender == vestingDeployer,\n \"unauthorized\"\n );\n _move(g, b, a);\n}",
        ] {
            assert!(scoped(safe), "should be accepted as caller-scoped:\n{safe}");
        }
    }

    #[test]
    fn caller_as_beneficiary_is_never_accepted() {
        for vulnerable in [
            // Free mint: caller is first argument, but `_mint` CREDITS them.
            "function mint(uint256 a) external { _mint(msg.sender, a); }",
            // Free mint written as an assignment: the right-hand side ADDS.
            "function mintShares(uint256 a) external { shares[msg.sender] = shares[msg.sender] + a; }",
            "function mintShares(uint256 a) external { shares[msg.sender] += a; }",
            // Unchecked ERC-721 mint through `_update`: caller is the recipient slot.
            "function mint(uint256 id) external { _update(msg.sender, id, address(0)); }",
            // Open drain: a cast and a member call, neither debits the caller.
            "function withdraw() external { payable(msg.sender).transfer(address(this).balance); }",
            "function withdrawTokens() external { token.transfer(msg.sender, token.balanceOf(address(this))); }",
            // Takeover: debit-looking stem, privileged target.
            "function transferOwnership() external { _transferOwnership(msg.sender); }",
            "function withdrawFees() external { _withdrawFees(msg.sender, accrued); }",
            // Self-grant: not an allowance/approval table.
            "function setAdmin() external { admins[msg.sender] = true; }",
            "function setRole(bytes32 r) external { roles[msg.sender][r] = true; }",
            // The caller appears only in an event / a revert payload.
            "function setOwner(address o) external {\n owner = o;\n emit OwnerSet(msg.sender, o);\n}",
            // Comparisons that establish no authority.
            "function setTreasury(address t) external {\n require(msg.sender != address(0), \"zero\");\n treasury = t;\n}",
            "function setTreasury(address t) external {\n require(msg.sender == tx.origin, \"eoa\");\n treasury = t;\n}",
            // No mention of the caller at all.
            "function setValue(uint256 v) public { value = v; }",
            // Caller-keyed rows that restrict nobody: once-per-caller and not-yet-registered
            // gates (any address passes once), a branch that does not revert, a row handed
            // to a call rather than tested.
            "function mintOnce() external {\n require(!claimed[msg.sender], \"claimed\");\n claimed[msg.sender] = true;\n _mint(msg.sender, 1);\n}",
            "function mintTo(address t) external {\n require(\n _tokenOwner[msg.sender] == address(0),\n \"taken\"\n );\n _mint(t, 1);\n}",
            "function mintTo(address t) external {\n if (!claimed[msg.sender]) {\n bonus = 1;\n }\n _mint(t, 1);\n}",
            "function mintTo(address t) external {\n if (isAdmin[msg.sender]) {\n fee = 0;\n }\n _mint(t, 1);\n}",
            "function mintTo(address t) external {\n require(isFresh(nonces[msg.sender]), \"stale\");\n _mint(t, 1);\n}",
        ] {
            assert!(!scoped(vulnerable), "must stay reported:\n{vulnerable}");
        }
    }

    #[test]
    fn delegation_counts_only_toward_a_public_sibling_or_standard_entrypoint() {
        // Thin overload wrapper.
        assert!(scoped(
            "function transferAndCall(address to, uint256 v) public returns (bool) {\n return transferAndCall(to, v, \"\");\n}"
        ));
        // Sibling defined PUBLIC in this file: its own guards run on an internal call.
        assert!(scoped(
            "function safeTransferFrom(address f, address t, uint256 id, bytes memory d) public {\n transferFrom(f, t, id);\n _check(f, t, id, d);\n}\nfunction transferFrom(address f, address t, uint256 id) public { _move(f, t, id); }"
        ));
        // Inherited (not defined here) token-standard entrypoint.
        assert!(scoped(
            "function transferAndCall(address to, uint256 v, bytes memory d) public returns (bool) {\n if (!transfer(to, v)) revert Failed();\n _notify(to, v, d);\n return true;\n}"
        ));
        // Sibling is INTERNAL: no guard of its own -- stays reported.
        assert!(!scoped(
            "function withdrawAll(address payable to) external {\n transferFunds(to);\n}\nfunction transferFunds(address payable to) internal { to.transfer(address(this).balance); }"
        ));
        // Inherited helper that is not a standard entrypoint: unknown visibility.
        assert!(!scoped(
            "function withdrawAll(address to) external {\n withdrawEverything(to);\n}"
        ));
        // Privileged sibling is never evidence.
        assert!(!scoped(
            "function setOwnerAndGo(address o) external {\n transferOwnership(o);\n}\nfunction transferOwnership(address o) public { owner = o; }"
        ));
    }

    #[test]
    fn function_text_is_brace_matched_not_a_line_window() {
        let source = "function a() external {\n x = 1;\n}\n\nfunction b() external {\n require(msg.sender == owner);\n}";
        let text = function_text(source.lines());
        assert!(text.contains("x = 1"));
        assert!(
            !text.contains("msg.sender"),
            "must not read into the next function: {text}"
        );

        // Prototype: just the declaration.
        let proto =
            function_text("function f() external;\nfunction g() external { y = 2; }".lines());
        assert!(!proto.contains('{'), "{proto}");

        // A guard quoted in a comment is not a guard.
        let commented = function_text(
            "function c() external {\n // require(msg.sender == owner);\n z = 3;\n}".lines(),
        );
        assert!(!commented.contains("msg.sender"), "{commented}");
    }

    #[test]
    fn enclosing_header_sees_mutability_on_continuation_lines() {
        let lines: Vec<&str> =
            "function tryRecover(\n bytes32 hash,\n uint8 v\n) internal pure returns (address) {\n address s = ecrecover(hash, v, r, x);\n}"
                .lines()
                .collect();
        let header = enclosing_function_header(&lines, 4).unwrap();
        assert!(header.contains("pure"), "{header}");
        assert!(enclosing_function_header(&["uint256 x;"], 0).is_none());
    }

    #[test]
    fn storage_facts_are_per_contract_and_ignore_slotless_members() {
        // Sequential state, no gap.
        let plain = "contract A is Initializable {\n address public operator;\n mapping(address => uint256) spent;\n function f() external { uint256 local = 1; }\n}";
        assert_eq!(contract_storage_facts(plain.lines()), (true, false));

        // Constants, immutables, struct members and function locals occupy no slot.
        let slotless = "contract B is Initializable {\n uint256 public constant V = 1;\n address private immutable __self = address(this);\n struct S { uint256 a; }\n function f() external pure returns (uint256) { uint256 x = V; return x; }\n}";
        assert_eq!(contract_storage_facts(slotless.lines()), (false, false));

        // A gap counts only as a declaration, and only inside THIS contract.
        let gapped =
            "contract C is Initializable {\n uint256 public total;\n uint256[49] private __gap;\n}";
        assert_eq!(contract_storage_facts(gapped.lines()), (true, true));
        let comment_only = "contract D is Initializable {\n // TODO: add a __gap before shipping\n uint256 public total;\n}";
        assert_eq!(contract_storage_facts(comment_only.lines()), (true, false));
        let neighbour = "contract E is Initializable {\n uint256 public total;\n}\ncontract F {\n uint256[49] private __gap;\n}";
        assert_eq!(contract_storage_facts(neighbour.lines()), (true, false));
    }

    #[test]
    fn namespaced_storage_needs_a_constant_slot_not_a_parameter() {
        let erc7201 = "bytes32 private constant VAULT_STORAGE = 0x01;\nfunction _s() private pure returns (V storage $) { assembly { $.slot := VAULT_STORAGE } }";
        assert!(uses_namespaced_storage(erc7201));
        let camel = "bytes32 private constant ERC20StorageLocation = 0x02;\nfunction _s() private pure returns (V storage $) { assembly { $.slot := ERC20StorageLocation } }";
        assert!(uses_namespaced_storage(camel));
        // OpenZeppelin StorageSlot: the slot is a PARAMETER -- used by ordinary proxies.
        let storage_slot = "function getAddressSlot(bytes32 slot) internal pure returns (AddressSlot storage r) { assembly { r.slot := slot } }";
        assert!(!uses_namespaced_storage(storage_slot));
        assert!(!uses_namespaced_storage(
            "/// @custom:storage-location erc7201:x\ncontract C { uint256 a; }"
        ));
    }

    fn finding(
        category: VulnerabilityCategory,
        title: &str,
        line: usize,
        snippet: &str,
    ) -> Vulnerability {
        Vulnerability::high_confidence(
            VulnerabilitySeverity::Critical,
            category,
            title.to_string(),
            "test".to_string(),
            line,
            snippet.to_string(),
            "test".to_string(),
        )
    }

    const ORACLE_CONSUMER: &str = "pragma solidity 0.8.24;\n\ninterface IFeed {\n    function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80);\n    function afterExecution(bytes calldata data) external;\n}\n\ncontract Consumer {\n    IFeed feed;\n    function price() external view returns (int256 p) {\n        (, p, , , ) = feed.latestRoundData();\n    }\n}\n";

    #[test]
    fn prototype_findings_are_dropped_only_when_redundant_or_about_the_prototype() {
        let filter = FalsePositiveFilter::new(FilterConfig::default());
        let proto = "function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80);";
        let findings = vec![
            // Duplicated on real code (line 11): the prototype instance is redundant.
            finding(
                VulnerabilityCategory::OracleManipulation,
                "Chainlink Staleness Check Missing",
                4,
                proto,
            ),
            finding(
                VulnerabilityCategory::OracleManipulation,
                "Chainlink Staleness Check Missing",
                11,
                "(, p, , , ) = feed.latestRoundData(); // price oracle",
            ),
            // Names the prototype's own function: a per-function claim about no body.
            finding(
                VulnerabilityCategory::LogicError,
                "Unchecked Raw Calldata in afterExecution",
                5,
                "function afterExecution(bytes calldata data) external;",
            ),
            // A WHOLE-FILE claim that merely anchors on the prototype: must survive.
            finding(
                VulnerabilityCategory::LogicError,
                "Chainlink Decimals Not Checked",
                4,
                proto,
            ),
        ];
        let kept: Vec<(usize, String)> = filter
            .filter(findings, ORACLE_CONSUMER)
            .into_iter()
            .map(|v| (v.line_number, v.title))
            .collect();
        assert!(
            kept.contains(&(11, "Chainlink Staleness Check Missing".to_string())),
            "{kept:?}"
        );
        assert!(
            !kept.contains(&(4, "Chainlink Staleness Check Missing".to_string())),
            "{kept:?}"
        );
        assert!(
            !kept.iter().any(|(_, t)| t.contains("afterExecution")),
            "{kept:?}"
        );
        assert!(
            kept.contains(&(4, "Chainlink Decimals Not Checked".to_string())),
            "{kept:?}"
        );
    }

    #[test]
    fn prototype_finding_survives_when_its_real_twin_is_filtered_out() {
        // The twin outside the interface sits in a mock contract; at Low severity strict
        // mode drops it (Medium and above now survive a mock with a confidence penalty
        // instead of being deleted -- see `should_keep`). The prototype instance is then the
        // only report left and must not be judged "redundant" against the pre-filter titles
        // (judging it that way lost both instances).
        let filter = FalsePositiveFilter::new(FilterConfig {
            strict_mode: true,
            ..FilterConfig::default()
        });
        let source = "pragma solidity 0.8.24;\n\ninterface IFeed {\n    function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80);\n}\n\ncontract MockConsumer {\n    IFeed feed;\n    function price() external view returns (int256 p) {\n        (, p, , , ) = feed.latestRoundData();\n    }\n}\n";
        let title = "Chainlink Decimals Not Checked";
        let proto = "function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80);";
        let mut twin = finding(
            VulnerabilityCategory::LogicError,
            title,
            10,
            "(, p, , , ) = feed.latestRoundData();",
        );
        twin.severity = VulnerabilitySeverity::Low;
        let findings = vec![
            finding(VulnerabilityCategory::LogicError, title, 4, proto),
            twin,
        ];
        let kept: Vec<(usize, String)> = filter
            .filter(findings, source)
            .into_iter()
            .map(|v| (v.line_number, v.title))
            .collect();
        assert_eq!(kept, vec![(4, title.to_string())]);
    }

    #[test]
    fn floating_pragma_is_reported_for_deployable_units_only() {
        let filter = FalsePositiveFilter::new(FilterConfig::default());
        let pragma = |line| {
            let mut v = finding(
                VulnerabilityCategory::PragmaIssues,
                "Floating Pragma",
                line,
                "pragma solidity ^0.8.20;",
            );
            v.severity = VulnerabilitySeverity::Low;
            v
        };
        let library_only = "pragma solidity ^0.8.20;\nlibrary L { function f() internal pure {} }\nabstract contract A { function g() external virtual; }\n";
        assert!(filter.filter(vec![pragma(1)], library_only).is_empty());

        let deployable = "pragma solidity ^0.8.20;\ncontract Token { uint256 public x; }\n";
        assert_eq!(filter.filter(vec![pragma(1)], deployable).len(), 1);

        // `contract` in a comment does not make a library file deployable.
        let commented = "pragma solidity ^0.8.20;\n// contract Token is declared elsewhere\nlibrary L { function f() internal pure {} }\n";
        assert!(filter.filter(vec![pragma(1)], commented).is_empty());

        // Obsolete-compiler findings share the category and apply to ANY file.
        let mut obsolete = finding(
            VulnerabilityCategory::PragmaIssues,
            "Obsolete Compiler Version (0.4.x)",
            1,
            "pragma solidity ^0.4.24;",
        );
        obsolete.severity = VulnerabilitySeverity::High;
        let old_library = "pragma solidity ^0.4.24;\nlibrary L { function f() internal pure {} }\n";
        assert_eq!(filter.filter(vec![obsolete], old_library).len(), 1);
    }

    #[test]
    fn dedup_never_merges_findings_from_two_different_functions() {
        let filter = FalsePositiveFilter::new(FilterConfig::default());
        let source = "pragma solidity 0.8.24;\ncontract C {\n    address private _owner;\n    function initialize(address owner) external {\n        _owner = owner;\n    }\n\n    function transferAll(address to) external {\n        require(tx.origin == _owner, \"Not owner\");\n        payable(to).transfer(address(this).balance);\n    }\n}\n";
        let findings = vec![
            finding(
                VulnerabilityCategory::AccessControl,
                "Missing Access Control on State-Changing Function",
                4,
                "function initialize(address owner) external {",
            ),
            finding(
                VulnerabilityCategory::AccessControl,
                "tx.origin Authentication (Phishing Risk)",
                9,
                "require(tx.origin == _owner, \"Not owner\");",
            ),
        ];
        let kept: Vec<String> = filter
            .filter(findings, source)
            .into_iter()
            .map(|v| v.title)
            .collect();
        assert_eq!(
            kept.len(),
            2,
            "two bugs in two functions, five lines apart: {kept:?}"
        );

        // Same function: still merged (that is what the pass is for).
        let same = vec![
            finding(
                VulnerabilityCategory::AccessControl,
                "tx.origin Authentication (Phishing Risk)",
                9,
                "require(tx.origin == _owner, \"Not owner\");",
            ),
            finding(
                VulnerabilityCategory::AccessControl,
                "Unprotected Value Transfer",
                10,
                "payable(to).transfer(address(this).balance);",
            ),
        ];
        assert_eq!(filter.filter(same, source).len(), 1);
    }
}

/// Safe patterns must be LOCAL to the finding: one guarded function may not excuse its
/// unguarded neighbour. Each test pairs the guarded shape with the twin that forgot.
#[cfg(test)]
mod local_evidence_tests {
    use super::{
        authorize_upgrade_is_guarded, has_local_access_control, has_local_reentrancy_guard,
        FalsePositiveFilter, FilterConfig, SourceIndex,
    };
    use crate::vulnerabilities::{Vulnerability, VulnerabilityCategory, VulnerabilitySeverity};

    const TWINS: &str = r#"pragma solidity 0.8.24;
abstract contract Guards {
    address public owner;
    uint256 private _status = 1;
    modifier onlyOwner() {
        _checkOwner();
        _;
    }
    modifier nonReentrant() {
        require(_status == 1);
        _status = 2;
        _;
        _status = 1;
    }
    function _checkOwner() internal view {
        require(msg.sender == owner, "not owner");
    }
}
contract Treasury is Guards {
    address public a;
    function setA(address next) external onlyOwner {
        a = next;
    }
    function setB(address next) external {
        _checkOwner();
        a = next;
    }
    function setC(address next) external {
        a = next;
    }
    function payLocked() external nonReentrant {
        (bool ok, ) = msg.sender.call{value: 1}("");
        require(ok);
    }
    function payUnlocked() external {
        (bool ok, ) = msg.sender.call{value: 1}("");
        require(ok);
    }
}
contract Unrelated {
    address public owner;
    function setD(address next) external {
        owner = next;
    }
}
"#;

    fn line_of(source: &str, needle: &str) -> usize {
        source
            .lines()
            .position(|l| l.contains(needle))
            .unwrap_or_else(|| panic!("fixture has no line containing {needle:?}"))
            + 1
    }

    fn finding(
        category: VulnerabilityCategory,
        title: &str,
        line: usize,
        snippet: &str,
    ) -> Vulnerability {
        Vulnerability::high_confidence(
            VulnerabilitySeverity::Critical,
            category,
            title.to_string(),
            "test".to_string(),
            line,
            snippet.to_string(),
            "test".to_string(),
        )
    }

    #[test]
    fn index_resolves_functions_modifiers_and_in_file_lineage() {
        let index = SourceIndex::new(TWINS);
        let names: Vec<&str> = index.callables.iter().map(|c| c.name.as_str()).collect();
        for expected in [
            "onlyOwner",
            "nonReentrant",
            "_checkOwner",
            "setA",
            "setC",
            "payUnlocked",
            "setD",
        ] {
            assert!(names.contains(&expected), "missing {expected}: {names:?}");
        }
        assert_eq!(index.contracts.len(), 3);
        assert_eq!(index.contracts[1].bases, vec!["Guards".to_string()]);

        // Treasury sees its in-file base; Unrelated does not.
        let treasury_scope = index.contract_scope(line_of(TWINS, "address public a;"));
        assert!(treasury_scope.contains("modifier onlyOwner"));
        let unrelated_scope = index.contract_scope(line_of(TWINS, "function setD"));
        assert!(
            !unrelated_scope.contains("modifier onlyOwner"),
            "{unrelated_scope}"
        );
        assert!(
            unrelated_scope.contains("pragma solidity"),
            "file-level declarations are global"
        );
    }

    #[test]
    fn access_control_evidence_is_per_function() {
        let index = SourceIndex::new(TWINS);
        let guarded = |needle: &str| {
            has_local_access_control(&index.local_evidence(line_of(TWINS, needle)), &[])
        };
        assert!(guarded("function setA"), "modifier on the header");
        assert!(
            guarded("function setB"),
            "inline check via an in-file helper of the base"
        );
        assert!(
            !guarded("function setC"),
            "the twin that forgot must not borrow its neighbours' guards"
        );
        assert!(
            !guarded("function setD"),
            "a different contract's guards are not evidence"
        );

        // The modifier's own closure is followed: onlyOwner -> _checkOwner -> require(...).
        let evidence = index.local_evidence(line_of(TWINS, "function setA"));
        assert!(
            evidence.closure.contains("require(msg.sender == owner"),
            "{}",
            evidence.closure
        );

        // An inherited modifier defined in ANOTHER file: the name on the header is enough.
        let other_file = SourceIndex::new(
            "contract V is Ownable {\n function setX(uint256 x) external onlyOwner { v = x; }\n function setY(uint256 y) external { v = y; }\n}",
        );
        assert!(has_local_access_control(&other_file.local_evidence(2), &[]));
        assert!(!has_local_access_control(
            &other_file.local_evidence(3),
            &[]
        ));
    }

    #[test]
    fn reentrancy_guard_evidence_is_per_function() {
        let index = SourceIndex::new(TWINS);
        let locked = |needle: &str| {
            has_local_reentrancy_guard(&index.local_evidence(line_of(TWINS, needle)))
        };
        assert!(locked("function payLocked"));
        assert!(
            !locked("function payUnlocked"),
            "`nonReentrant` elsewhere in the file is not a guard here"
        );
        // A finding on a body line is attributed to its enclosing function.
        let body_line = TWINS
            .lines()
            .enumerate()
            .filter(|(_, l)| l.contains("msg.sender.call"))
            .map(|(i, _)| i + 1)
            .collect::<Vec<_>>();
        assert!(has_local_reentrancy_guard(
            &index.local_evidence(body_line[0])
        ));
        assert!(!has_local_reentrancy_guard(
            &index.local_evidence(body_line[1])
        ));
    }

    #[test]
    fn filter_keeps_the_unguarded_twin_and_drops_the_guarded_ones() {
        let filter = FalsePositiveFilter::new(FilterConfig::default());
        let title = "Missing Access Control on State-Changing Function";
        let at = |needle: &str| {
            finding(
                VulnerabilityCategory::AccessControl,
                title,
                line_of(TWINS, needle),
                needle,
            )
        };
        let reentrancy = |needle: &str, nth: usize| {
            let line = TWINS
                .lines()
                .enumerate()
                .filter(|(_, l)| l.contains(needle))
                .map(|(i, _)| i + 1)
                .nth(nth)
                .unwrap();
            finding(
                VulnerabilityCategory::Reentrancy,
                "Potential Reentrancy Attack",
                line,
                needle,
            )
        };
        let kept: Vec<(usize, String)> = filter
            .filter(
                vec![
                    at("function setA"),
                    at("function setB"),
                    at("function setC"),
                    at("function setD"),
                    reentrancy("msg.sender.call", 0),
                    reentrancy("msg.sender.call", 1),
                ],
                TWINS,
            )
            .into_iter()
            .map(|v| (v.line_number, v.title))
            .collect();
        let lines: Vec<usize> = kept.iter().map(|(l, _)| *l).collect();
        assert!(lines.contains(&line_of(TWINS, "function setC")), "{kept:?}");
        assert!(lines.contains(&line_of(TWINS, "function setD")), "{kept:?}");
        assert!(
            !lines.contains(&line_of(TWINS, "function setA")),
            "{kept:?}"
        );
        assert!(
            !lines.contains(&line_of(TWINS, "function setB")),
            "{kept:?}"
        );
        assert_eq!(
            kept.iter()
                .filter(|(_, t)| t.contains("Reentrancy"))
                .count(),
            1,
            "only the unlocked twin: {kept:?}"
        );
    }

    #[test]
    fn safe_erc20_excuses_only_the_call_that_uses_it() {
        let filter = FalsePositiveFilter::new(FilterConfig::default());
        let source = "pragma solidity 0.8.24;\ncontract S {\n    using SafeERC20 for IERC20;\n    function a(IERC20 t, address to, uint256 n) external {\n        t.safeTransfer(to, n);\n    }\n    function b(IERC20 t, address to, uint256 n) external {\n        t.transfer(to, n);\n    }\n    function c(IERC20 t, address to, uint256 n) external {\n        require(t.transfer(to, n), \"failed\");\n    }\n}\n";
        let title = "Missing Return Value Check on ERC-20 Transfer";
        let kept: Vec<usize> = filter
            .filter(
                vec![
                    finding(
                        VulnerabilityCategory::UncheckedReturnValues,
                        title,
                        5,
                        "t.safeTransfer(to, n);",
                    ),
                    finding(
                        VulnerabilityCategory::UncheckedReturnValues,
                        title,
                        8,
                        "t.transfer(to, n);",
                    ),
                    finding(
                        VulnerabilityCategory::UncheckedReturnValues,
                        title,
                        11,
                        "require(t.transfer(to, n), \"failed\");",
                    ),
                ],
                source,
            )
            .into_iter()
            .map(|v| v.line_number)
            .collect();
        assert_eq!(kept, vec![8], "only the raw, unchecked call");
    }

    #[test]
    fn uups_hook_must_itself_be_guarded_and_belong_to_this_contract() {
        let guarded = SourceIndex::new(
            "contract A is UUPSUpgradeable {\n function _authorizeUpgrade(address) internal override onlyOwner {}\n}",
        );
        assert!(authorize_upgrade_is_guarded(&guarded, 1, &[]));

        // The canonical UUPS bug, next to a perfectly guarded neighbour.
        let mixed = SourceIndex::new(
            "contract Good is UUPSUpgradeable {\n function _authorizeUpgrade(address) internal override onlyOwner {}\n}\ncontract Bad is UUPSUpgradeable {\n function _authorizeUpgrade(address) internal override {}\n function setX(uint256 x) external onlyOwner { v = x; }\n}",
        );
        assert!(authorize_upgrade_is_guarded(&mixed, 1, &[]));
        assert!(
            !authorize_upgrade_is_guarded(&mixed, 4, &[]),
            "empty hook; `onlyOwner` elsewhere is irrelevant"
        );

        // Guard written inline in the hook body.
        let inline = SourceIndex::new(
            "contract C is UUPSUpgradeable {\n function _authorizeUpgrade(address) internal override {\n  require(msg.sender == admin);\n }\n}",
        );
        assert!(authorize_upgrade_is_guarded(&inline, 1, &[]));
    }

    #[test]
    fn ecdsa_excuses_malleability_only_and_only_locally() {
        let filter = FalsePositiveFilter::new(FilterConfig::default());
        let source = "pragma solidity 0.8.24;\ncontract V {\n    function viaLibrary(bytes32 h, bytes memory sig) external {\n        address s = ECDSA.recover(h, sig);\n        act(s);\n    }\n    function raw(bytes32 h, uint8 v, bytes32 r, bytes32 s) external {\n        address signer = ecrecover(h, v, r, s);\n        act(signer);\n    }\n    function hashIt(string memory a, string memory b) external {\n        bytes32 h = keccak256(abi.encodePacked(a, b));\n        use(h);\n    }\n}\n";
        let kept: Vec<(usize, String)> = filter
            .filter(
                vec![
                    finding(
                        VulnerabilityCategory::SignatureVulnerabilities,
                        "Signature Malleability Vulnerability",
                        4,
                        "address s = ECDSA.recover(h, sig);",
                    ),
                    finding(
                        VulnerabilityCategory::SignatureVulnerabilities,
                        "Signature Malleability Vulnerability",
                        8,
                        "address signer = ecrecover(h, v, r, s);",
                    ),
                    finding(
                        VulnerabilityCategory::SignatureVulnerabilities,
                        "Hash Collision Risk with encodePacked",
                        12,
                        "bytes32 h = keccak256(abi.encodePacked(a, b));",
                    ),
                ],
                source,
            )
            .into_iter()
            .map(|v| (v.line_number, v.title))
            .collect();
        let lines: Vec<usize> = kept.iter().map(|(l, _)| *l).collect();
        assert!(
            !lines.contains(&4),
            "recovered through the library: {kept:?}"
        );
        assert!(
            lines.contains(&8),
            "a raw ecrecover beside the library is still raw: {kept:?}"
        );
        assert!(
            lines.contains(&12),
            "ECDSA never mitigated hash collisions: {kept:?}"
        );
    }

    #[test]
    fn pragma_0_8_does_not_vouch_for_unchecked_blocks() {
        let source = "pragma solidity 0.8.24;\ncontract M {\n    uint256 total;\n    function f(uint256 a, uint256 b) external {\n        uint256 checked = a - b;\n        unchecked {\n            uint256 wraps = a - b;\n            total = wraps;\n            ++total;\n        }\n        total += checked;\n    }\n}\n";
        let index = SourceIndex::new(source);
        assert!(!index.in_unchecked_block(5));
        assert!(index.in_unchecked_block(7));
        assert!(index.in_unchecked_block(9));
        assert!(!index.in_unchecked_block(11), "the block closed on line 10");

        let filter = FalsePositiveFilter::new(FilterConfig::default());
        let title = "Integer Subtraction Underflow Risk";
        let kept: Vec<usize> = filter
            .filter(
                vec![
                    finding(
                        VulnerabilityCategory::ArithmeticIssues,
                        title,
                        5,
                        "uint256 checked = a - b;",
                    ),
                    finding(
                        VulnerabilityCategory::ArithmeticIssues,
                        title,
                        7,
                        "uint256 wraps = a - b;",
                    ),
                    finding(
                        VulnerabilityCategory::ArithmeticIssues,
                        "Increment Overflow",
                        9,
                        "++total;",
                    ),
                ],
                source,
            )
            .into_iter()
            .map(|v| v.line_number)
            .collect();
        assert_eq!(
            kept,
            vec![7],
            "checked math is the compiler's job; a bare counter step is the idiom"
        );
    }

    #[test]
    fn a_modifier_mentioned_in_a_comment_is_not_a_modifier() {
        let filter = FalsePositiveFilter::new(FilterConfig::default());
        let source = "pragma solidity 0.8.24;\ncontract C {\n    address x;\n    // Guarded: modifier on the header would go here.\n    function setX(address next) external {\n        x = next;\n    }\n}\n";
        let ctx = filter.extract_context(source);
        assert!(
            ctx.custom_modifiers.is_empty(),
            "{:?}",
            ctx.custom_modifiers
        );
    }
}

/// Regressions found by review of the local-evidence code, each reproduced against the
/// v0.12.0 behaviour. One test per item; each pairs the bug with its safe counterpart.
#[cfg(test)]
mod review_regression_tests {
    use super::{
        caller_scoped_authorization, function_text, has_local_access_control,
        has_local_reentrancy_guard, modifier_position, FalsePositiveFilter, FilterConfig,
        SourceIndex,
    };
    use crate::vulnerabilities::{Vulnerability, VulnerabilityCategory, VulnerabilitySeverity};

    /// Judge the function declared on 1-based `line` of `source`.
    fn scoped_at(source: &str, line: usize) -> bool {
        let text = function_text(source.lines().skip(line - 1));
        let decl = source.lines().nth(line - 1).unwrap();
        let name = decl.split("function").nth(1).unwrap().trim_start();
        let name = name.split('(').next().unwrap().trim();
        caller_scoped_authorization(&text, name, source, line)
    }

    fn finding(
        category: VulnerabilityCategory,
        title: &str,
        line: usize,
        snippet: &str,
    ) -> Vulnerability {
        Vulnerability::high_confidence(
            VulnerabilitySeverity::High,
            category,
            title.to_string(),
            "test".to_string(),
            line,
            snippet.to_string(),
            "test".to_string(),
        )
    }

    #[test]
    fn item1_first_argument_of_an_in_file_helper_must_really_be_debited() {
        let drain = "contract D {\n function withdraw(uint256 a) public { _withdraw(msg.sender, a); }\n function _withdraw(address to, uint256 a) internal { (bool ok,) = to.call{value: a}(\"\"); require(ok); }\n}";
        assert!(!scoped_at(drain, 2), "the first parameter is the RECIPIENT");

        let debit = "contract V {\n mapping(address => uint256) balances;\n function withdraw(uint256 a) public { _withdraw(msg.sender, a); }\n function _withdraw(address from, uint256 a) internal { balances[from] -= a; (bool ok,) = from.call{value: a}(\"\"); require(ok); }\n}";
        assert!(scoped_at(debit, 3), "the helper debits its first parameter");

        // Inherited helper (not defined here): the stem is trusted, as before.
        let inherited = "contract W is ERC4626 {\n function withdraw(uint256 a, address r, address o) public override returns (uint256) { _withdraw(msg.sender, r, o, a, a); return a; }\n}";
        assert!(scoped_at(inherited, 2));

        // Another contract's debiting `_withdraw` must not vouch for this one's.
        let mixed = format!("{debit}\n{drain}");
        let drain_line = mixed.lines().count() - 2;
        assert!(!scoped_at(&mixed, drain_line), "{mixed}");
    }

    #[test]
    fn item2_thin_wrapper_must_forward_to_a_public_overload() {
        let internal = "contract D {\n receive() external payable {}\n function withdraw() public { withdraw(address(this).balance); }\n function withdraw(uint256 amount) internal { payable(msg.sender).transfer(amount); }\n}";
        assert!(!scoped_at(internal, 3));
        let public = "contract T {\n function transferAndCall(address to, uint256 v) public returns (bool) { return transferAndCall(to, v, \"\"); }\n function transferAndCall(address to, uint256 v, bytes memory d) public returns (bool) { _transfer(msg.sender, to, v); return true; }\n}";
        assert!(scoped_at(public, 2));
    }

    #[test]
    fn item3_braces_inside_string_literals_do_not_unbalance_blocks() {
        let source = "pragma solidity 0.8.24;\ncontract M {\n    address owner;\n    uint256 price;\n    event Log(string what);\n    modifier onlyOwner() { require(msg.sender == owner); _; }\n    function setBase(uint256 b) external onlyOwner { price = b; }\n    function setPrice(uint256 next) external {\n        emit Log(\"{\");\n        price = next;\n        emit Log('{\"name\":\"');\n    }\n    function later() external onlyOwner { price = 1; }\n}\n";
        let index = SourceIndex::new(source);
        let set_price = index.callable_at(8).expect("setPrice must be indexed");
        assert_eq!((set_price.start, set_price.end), (8, 12), "{set_price:?}");
        let evidence = index.local_evidence(10);
        assert!(evidence.in_function);
        assert!(
            !has_local_access_control(&evidence, &[]),
            "neighbours' onlyOwner is not evidence"
        );
        assert!(function_text(source.lines().skip(7))
            .trim_end()
            .ends_with('}'));

        // The masker keeps quotes and line structure, blanks contents.
        let masked = crate::parser::strip_comments_and_strings("a = \"{\"; // {\nb = '}';");
        assert_eq!(masked, "a = \" \";     \nb = ' ';");
    }

    #[test]
    fn item4_a_parameter_named_lock_is_not_a_reentrancy_guard() {
        let source = "contract E {\n struct Lock { uint64 until; }\n function release(bool lock, Lock memory mutex) external returns (bool locked) {\n  (bool ok,) = msg.sender.call{value: 1}(\"\");\n  require(ok);\n }\n function guarded(uint256 lock) external nonReentrant {\n  (bool ok,) = msg.sender.call{value: lock}(\"\");\n  require(ok);\n }\n function v2(uint256 a) external lock {\n  (bool ok,) = msg.sender.call{value: a}(\"\");\n  require(ok);\n }\n}";
        let index = SourceIndex::new(source);
        assert!(!has_local_reentrancy_guard(&index.local_evidence(4)));
        assert!(has_local_reentrancy_guard(&index.local_evidence(8)));
        assert!(
            has_local_reentrancy_guard(&index.local_evidence(12)),
            "`lock` in modifier position is Uniswap's guard"
        );
        assert_eq!(
            modifier_position(
                "function release(bool lock, Lock memory mutex) external returns (bool locked)"
            )
            .trim(),
            "external"
        );
    }

    #[test]
    fn item5_a_parameter_named_auth_is_not_an_access_control_modifier() {
        let source = "contract R {\n mapping(address => bool) admins;\n function setAdmin(address auth) external { admins[auth] = true; }\n function setRestricted(address restricted) external { admins[restricted] = true; }\n function setOnly(address onlyOwnerTarget_) external { admins[onlyOwnerTarget_] = true; }\n function ok(address a) external onlyOwner { admins[a] = true; }\n}";
        let index = SourceIndex::new(source);
        for line in [3, 4, 5] {
            assert!(
                !has_local_access_control(&index.local_evidence(line), &["auth".to_string()]),
                "line {line}"
            );
        }
        assert!(has_local_access_control(&index.local_evidence(6), &[]));
    }

    #[test]
    fn item6_a_captured_return_value_must_be_read_afterwards() {
        let filter = FalsePositiveFilter::new(FilterConfig::default());
        let source = "pragma solidity 0.8.24;\ncontract C {\n    IERC20 token;\n    mapping(address => uint256) credited;\n    function unchecked_(uint256 a) external {\n        bool sent = token.transferFrom(msg.sender, address(this), a);\n        credited[msg.sender] += a;\n    }\n    function checked(uint256 a) external {\n        bool sent = token.transferFrom(msg.sender, address(this), a);\n        credited[msg.sender] += a;\n        require(sent, \"failed\");\n    }\n    function either(uint256 a) external returns (bool) {\n        bool sent = token.transferFrom(msg.sender, address(this), a);\n        bool ok = sent && a > 0;\n        return ok;\n    }\n}\n";
        let title = "Missing Return Value Check on ERC-20 Transfer";
        let snippet = "bool sent = token.transferFrom(msg.sender, address(this), a);";
        let kept: Vec<usize> = filter
            .filter(
                vec![
                    finding(
                        VulnerabilityCategory::UncheckedReturnValues,
                        title,
                        6,
                        snippet,
                    ),
                    finding(
                        VulnerabilityCategory::UncheckedReturnValues,
                        title,
                        10,
                        snippet,
                    ),
                    finding(
                        VulnerabilityCategory::UncheckedReturnValues,
                        title,
                        15,
                        snippet,
                    ),
                ],
                source,
            )
            .into_iter()
            .map(|v| v.line_number)
            .collect();
        assert_eq!(kept, vec![6], "only the captured-and-ignored call");
    }
}
