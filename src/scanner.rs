//! Core scanning orchestration engine.
//!
//! `ContractScanner` coordinates the full analysis pipeline:
//! 1. Parse the Solidity source file
//! 2. Apply regex-based vulnerability rules (single-line and multiline)
//! 3. Run advanced analyzers (DeFi, NFT, exploit patterns, OWASP, L2)
//! 4. Run logic analysis for business logic bugs
//! 5. Run dependency/import analysis for known CVEs
//! 6. Generate threat model findings
//! 7. Filter unreachable code paths via reachability analysis
//! 8. Run EIP-specific compliance checks
//! 9. Apply false positive filtering to reduce noise
//!
//! Each phase can be independently toggled via `ScannerConfig`.

use crate::advanced_analysis::AdvancedAnalyzer;
use crate::dependency_analyzer::DependencyAnalyzer;
use crate::eip_analyzer::EIPAnalyzer;
use crate::false_positive_filter::{FalsePositiveFilter, FilterConfig};
use crate::inheritance::{ProjectIndex, ResolvedFile};
use crate::logic_analyzer::LogicAnalyzer;
use crate::parser::CompilerVersion;
use crate::parser::{CompilerInfo, SolidityParser};
use crate::reachability_analyzer::ReachabilityAnalyzer;
use crate::threat_model::ThreatModelGenerator;
use crate::unused_declarations::UnusedDeclarationAnalyzer;
use crate::vulnerabilities::{
    create_version_specific_rules, create_vulnerability_rules, Vulnerability, VulnerabilityRule,
};
use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};

type ParsedLine<'a> = (usize, &'a str);

/// Where in the source a rule matched, bundled so the context-aware filter takes one
/// positional argument instead of five. All fields are borrowed, so this is `Copy`.
#[derive(Clone, Copy)]
struct MatchSite<'a, 'src> {
    /// The text the rule actually matched against (comment-stripped for single-line rules).
    line: &'a str,
    /// The whole file with comments and string contents blanked out, line numbers
    /// preserved (`parser::strip_comments`). EVERY "is this mitigated?" judgement in the
    /// layer-1 filter reads this, never the raw source: prose in a comment claiming
    /// `ERC1967` / `_disableInitializers()` / `SafeCast` / "this contract is Tested" used
    /// to silence real Critical findings, which made a clean report one comment away.
    code_content: &'a str,
    /// Every parsed line of the file, as `(line_number, text)`.
    lines: &'a [ParsedLine<'src>],
    /// Zero-based index of `line` within `lines`.
    line_idx: usize,
    /// Per-file facts (SafeMath, guards, compiler version, ...) computed once.
    scan_context: &'a ScanContext,
}

#[cfg(test)]
mod review_regression_tests {
    use super::*;
    use std::path::PathBuf;

    fn fixture(name: &str, source: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "41swara-scanner-review-tests-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create scanner test directory");
        let path = dir.join(name);
        std::fs::write(&path, source).expect("write scanner test fixture");
        path
    }

    #[test]
    fn oversized_file_is_an_error_not_a_clean_scan() {
        let path = fixture("oversized.sol", "contract Oversized {}");
        let scanner = ContractScanner::with_config(
            false,
            ScannerConfig {
                max_file_size_bytes: 1,
                ..ScannerConfig::default()
            },
        );

        let error = scanner
            .scan_file(&path)
            .expect_err("oversized input must fail");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn unrelated_contract_layouts_are_not_proxy_collisions() {
        let path = fixture(
            "unrelated-layouts.sol",
            r#"pragma solidity ^0.8.20;
contract NamedProxyButNotAProxy { address public owner; }
contract Treasury { uint256 public balance; }
"#,
        );
        let result = ContractScanner::new(false)
            .scan_file(&path)
            .expect("scan succeeds");

        assert!(
            result
                .vulnerabilities
                .iter()
                .all(|v| !v.title.starts_with("Storage Slot Collision:")),
            "unrelated contracts must not be treated as proxy/implementation layouts"
        );
    }

    #[test]
    fn delegatecall_plus_a_proxy_name_does_not_collide_unrelated_contracts() {
        // A file can contain a delegatecall and something named `*Proxy` while still holding
        // contracts that have nothing to do with each other. Before the stem check these drew
        // a High "Storage Slot Collision" against every other storage-bearing contract.
        let path = fixture(
            "unrelated-with-delegatecall.sol",
            r#"pragma solidity ^0.8.20;
contract Alpha { uint256 public totalSupply; }
contract SomeProxy {
    address public implementation;
    fallback() external payable {
        (bool ok,) = implementation.delegatecall(msg.data);
        require(ok);
    }
}
"#,
        );
        let result = ContractScanner::new(false)
            .scan_file(&path)
            .expect("scan succeeds");

        assert!(
            result
                .vulnerabilities
                .iter()
                .all(|v| !v.title.starts_with("Storage Slot Collision:")),
            "contracts with unrelated name stems must not be paired as proxy/implementation"
        );
    }

    #[test]
    fn contract_name_stems_identify_proxy_implementation_pairs() {
        assert!(proxy_implementation_pair(
            "VaultProxy",
            "VaultImplementation"
        ));
        assert!(proxy_implementation_pair("TokenProxy", "TokenLogicV2"));
        assert!(!proxy_implementation_pair("SomeProxy", "Alpha"));
        assert!(
            !proxy_implementation_pair("Vault", "VaultImplementation"),
            "neither side is proxy-like, so there is no delegatecall relationship to assume"
        );
    }

    #[test]
    fn delegatecall_proxy_layout_collision_is_retained() {
        let path = fixture(
            "proxy-layouts.sol",
            r#"pragma solidity ^0.8.20;
contract VaultProxy {
    address public implementation;
    fallback() external payable {
        (bool ok,) = implementation.delegatecall(msg.data);
        require(ok);
    }
}
contract VaultImplementation { uint256 public totalSupply; }
"#,
        );
        let result = ContractScanner::new(false)
            .scan_file(&path)
            .expect("scan succeeds");

        assert!(result
            .vulnerabilities
            .iter()
            .any(|v| v.title.starts_with("Storage Slot Collision:")));
    }

    #[test]
    fn protocol_invariant_findings_survive_false_positive_filters() {
        let path = fixture(
            "bridge-invariants.sol",
            r#"pragma solidity ^0.8.20;
contract Bridge {
    mapping(address => bool) signers;
    function depositTokens(address from, address recipient, uint256 amount) external whenNotPaused {
        token.safeTransferFrom(from, address(vault), amount);
        emit Deposit(from, recipient, amount);
    }
    function send(uint8 v, bytes32 r, bytes32 s, bytes memory message) public nonReentrant {
        address signer = ECDSA.recover(keccak256(message), v, r, s);
        require(signers[signer]);
        (address target, uint256 value, bytes memory data) = abi.decode(message, (address, uint256, bytes));
        (bool success,) = target.call{value: value}(data);
        require(success);
    }
}
"#,
        );
        let result = ContractScanner::new(false)
            .scan_file(&path)
            .expect("scan succeeds");
        let titles: std::collections::HashSet<&str> = result
            .vulnerabilities
            .iter()
            .map(|finding| finding.title.as_str())
            .collect();
        assert!(titles.contains("Caller-Controlled Token Source"));
        assert!(titles.contains("Bridge Deposit Without Asset Movement"));
        assert!(titles.contains("Signed Action Missing Replay Protection"));
        assert!(titles.contains("Signed Message Authorizes Arbitrary External Call"));
    }
}

/// Strip the affixes that distinguish a proxy from the implementation it delegates into,
/// leaving the shared stem. `VaultProxy` and `VaultImplementationV2` both reduce to `vault`.
fn contract_name_stem(name: &str) -> String {
    let mut stem = name.to_ascii_lowercase();
    for affix in [
        "upgradeable",
        "implementation",
        "transparent",
        "beacon",
        "proxy",
        "impl",
        "logic",
    ] {
        stem = stem.replace(affix, "");
    }
    // Drop trailing version markers (`v2`, `_v2`, `2`) and separators left behind.
    let trimmed = stem.trim_matches(|c: char| c == '_' || c == '-' || c.is_ascii_digit());
    let trimmed = trimmed.strip_suffix('v').unwrap_or(trimmed);
    trimmed
        .trim_matches(|c: char| c == '_' || c == '-')
        .to_string()
}

/// Two contracts are a candidate proxy/implementation pair when one is named like a proxy
/// and both reduce to the same stem.
///
/// The stem check is what keeps unrelated contracts apart: a file that merely *contains* a
/// `delegatecall` and happens to declare something named `*Proxy` would otherwise report a
/// high-severity storage collision against every other contract in the file. Proving the real
/// call target is outside this scanner's model, so a shared name stem stands in for the
/// relationship. It errs towards silence, which is the right direction for a High finding.
fn proxy_implementation_pair(left: &str, right: &str) -> bool {
    let (l, r) = (left.to_ascii_lowercase(), right.to_ascii_lowercase());
    if !l.contains("proxy") && !r.contains("proxy") {
        return false;
    }
    let (ls, rs) = (contract_name_stem(left), contract_name_stem(right));
    !ls.is_empty() && ls == rs
}

/// The result of scanning a single Solidity file.
/// Bundles detected vulnerabilities together with compiler version information
/// so callers get both analysis results and contract metadata in one return value.
#[derive(Debug, Clone)]
pub struct ScanResult {
    /// All detected vulnerabilities (sorted by line number).
    pub vulnerabilities: Vec<Vulnerability>,
    /// Compiler version information extracted from the pragma statement.
    /// `None` if no `pragma solidity` line was found.
    pub compiler_info: Option<CompilerInfo>,
}

#[derive(Clone, Copy, Default)]
struct LineState {
    is_comment: bool,
    is_in_block_comment: bool,
    is_signature_only: bool,
}

struct ScanContext {
    has_safemath: bool,
    /// `__gap` (or a `uint256[..] private` reservation) declared in code, not comments.
    has_storage_gap_in_code: bool,
    has_safe_erc20: bool,
    has_reentrancy_guard: bool,
    uses_openzeppelin: bool,
    uses_solidity_0_8_plus: bool,
    uses_safe_signature_library: bool,
    known_modifiers: Vec<String>,
    /// Modifier names KNOWN NOT to restrict the caller: declared in this file (or in the
    /// resolved chain) with no caller check in the body. A name alone is never authorization
    /// when its definition is in reach and says otherwise -- `modifier onlyOwner() { _; }`.
    non_access_modifiers: Vec<String>,
    /// Cross-file inheritance facts for this file. `None` when the scan came from
    /// `scan_content` (no path to resolve against), in which case the single-file
    /// heuristics apply unchanged.
    inherited: Option<std::sync::Arc<ResolvedFile>>,
    line_states: Vec<LineState>,
    /// Brace-matched index of the file, built on first use by `local_index` and shared by
    /// every match of the file (see that function).
    index: once_cell::unsync::OnceCell<std::rc::Rc<crate::false_positive_filter::SourceIndex>>,
}

// =============================================================================
// Pre-compiled regex patterns (compiled once, reused across all scans)
// Prevents ReDoS risk from repeated compilation and improves performance.
// =============================================================================

/// The master rule set, compiled once per process. `create_vulnerability_rules`
/// compiles ~300 regexes (~200ms); every `ContractScanner` after the first gets
/// a cheap clone (`regex::Regex` is internally reference-counted). This matters
/// most for the test suite, which constructs dozens of scanners in one process.
static MASTER_RULES: Lazy<Vec<VulnerabilityRule>> = Lazy::new(|| {
    let started = std::time::Instant::now();
    let rules = create_vulnerability_rules();
    if std::env::var_os("SCAN_PROFILE").is_some() {
        eprintln!(
            "SCAN_PROFILE_STARTUP master_rules_compile={}",
            started.elapsed().as_micros()
        );
    }
    rules
});

static RE_INTERFACE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^\s*interface\s+\w+").expect("invalid interface regex"));
static RE_CONTRACT: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^\s*(contract|abstract\s+contract|library)\s+\w+").expect("invalid contract regex")
});
static RE_LIBRARY: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^\s*library\s+\w+").expect("invalid library regex"));
static RE_CONTRACT_ONLY: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^\s*(abstract\s+)?contract\s+\w+").expect("invalid contract-only regex")
});
static RE_SOLIDITY_08: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"pragma\s+solidity\s*[\^>=<]*\s*0\.([89]|[1-9]\d+)\.")
        .expect("invalid version regex")
});
static RE_STATE_MOD: Lazy<Regex> = Lazy::new(|| {
    // Compound assignment (`balances[msg.sender] += amount`) is the most common state
    // write there is, and none of the other alternatives could match it: `\w+\s*=` stops
    // at the `+`, and `\w+\[..\]\s*=` needs the `=` to follow the `]` directly. So a
    // callback-capable call followed only by `credited[to] += amount;` counted as "no
    // state change after the callback" and the finding was dropped -- the rule scored
    // zero hits across the whole vulnerable corpus.
    //
    // The lvalue ends in either an identifier (`totalSupply`) or a `]`
    // (`balances[msg.sender]`). Comparisons are not writes and stay out: the first
    // character of `==`, `!=`, `<=` and `>=` is never one of these operators, and a lone
    // `<`/`>` only qualifies as part of `<<=`/`>>=`.
    Regex::new(
        r"(\w+\s*=\s*[^=]|\w+\[[^\]]*\]\s*=|[\w\]]\s*(?:[+\-*/%|&^]|<<|>>)=|\+\+|--|\.\s*push\s*\(|delete\s+)",
    )
    .expect("invalid state mod regex")
});
static RE_NAMED_RETURN: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"returns\s*\([^)]*\b\w+\s+\w+[^)]*\)").expect("invalid named return regex")
});

static RE_BOUNDED_SHIFT: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(<<|>>)\s*uint8\s*\(").expect("invalid bounded shift regex"));

static RE_DOWNCAST_ARG: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b(?:uint|int)(?:8|16|24|32|48|64|96|128|160|192|224)\s*\(\s*(\w+)\s*\)")
        .expect("invalid downcast arg regex")
});

/// The caller compared with the zero address (either operand order): not an authority.
static RE_CALLER_VS_ZERO: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?:msg\.sender|caller)\s*(?:==|!=)\s*address\s*\(\s*0\s*\)|address\s*\(\s*0\s*\)\s*(?:==|!=)\s*(?:msg\.sender|caller)",
    )
    .expect("invalid caller-vs-zero regex")
});

/// secp256k1n / 2, upper-cased without the `0x`. Signatures with `s` above this value are
/// the malleable twins; comparing `s` against it is the standard (EIP-2) mitigation.
const SECP256K1_HALF_ORDER: &str =
    "7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0";

/// The three role mutators that ARE the OpenZeppelin AccessControl surface, as opposed to
/// an application function that happens to assign a role.
static RE_ACCESS_CONTROL_PRIMITIVE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\bfunction\s+(?:grantRole|revokeRole|renounceRole)\s*\(")
        .expect("invalid access control primitive regex")
});
/// The name written by each of the two `StorageDoSAttacks` indexed-write rules: the
/// identifier before the index in `a[++n] = v` ("Incremental Mapping") and in `a[b[i]] = v`
/// ("Storage Operations in Loops"). Each mirrors ITS rule's pattern, so the arm reads the
/// same target that rule matched -- one combined pattern let a memory `tmp[++k] = x;` ahead
/// of a storage `stor[ids[i]] = v;` in a loop stand in for the write the loop rule found.
static RE_INCREMENTAL_WRITE_TARGET: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(\w+)\s*\[\s*\+\+\w+\s*\]\s*[+-]?=\s*[^=\s]")
        .expect("invalid incremental write target regex")
});
static RE_NESTED_INDEX_WRITE_TARGET: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(\w+)\s*\[\s*\w+\s*\[[^\]]*\]\s*\]\s*[+-]?=\s*[^=\s]")
        .expect("invalid nested index write target regex")
});
/// The callback-capable names, spelled EXACTLY as the "ERC721/ERC1155 Callback Reentrancy
/// Risk" rule spells them. The two must stay in step: the rule's alternation was widened to
/// the `_safeTransfer` family (`_safeTransferFrom`, `_safeBatchTransfer`, ...) without
/// mirroring it here, so the declaration guard below stopped recognising
/// `function _safeTransferFrom(..)` and OpenZeppelin's ERC1155 reported its own
/// DECLARATION line as a callback reentrancy risk -- the precise thing this guard exists
/// to prevent.
const CALLBACK_NAMES: &str =
    r"(?:safeTransferFrom|safeBatchTransferFrom|_safe(?:Mint|(?:Batch)?Transfer(?:From)?))";
/// The declaration of a token's own callback-capable entrypoint, as opposed to a call.
static RE_CALLBACK_DECLARATION: Lazy<Regex> = Lazy::new(|| {
    Regex::new(&format!(r"\bfunction\s+{CALLBACK_NAMES}\s*\("))
        .expect("invalid callback declaration regex")
});
static RE_CALLBACK_NAME: Lazy<Regex> = Lazy::new(|| {
    Regex::new(&format!(r"\b{CALLBACK_NAMES}\s*\(")).expect("invalid callback name regex")
});
/// A member call `x.safeTransferFrom(` -- the only callback-name shape SafeERC20 shares.
static RE_MEMBER_SAFE_TRANSFER_FROM: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\.\s*safeTransferFrom\s*\(").expect("invalid member safeTransferFrom regex")
});
/// `using SafeERC20 for IERC20;` (also `SafeERC20Upgradeable`).
static RE_USING_SAFE_ERC20: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\busing\s+SafeERC20\w*\s+for\b").expect("invalid using SafeERC20 regex")
});
/// Any ERC-721 / ERC-1155 type or interface name (`IERC721`, `ERC1155Holder`, ...).
static RE_NFT_TYPE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"721|1155").expect("invalid NFT type regex"));
/// A typed local declaration with an initialiser: `uint256 id = ids[i];`.
static RE_TYPED_LOCAL_DECL: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^\s*(?:u?int\d*|address(?:\s+payable)?|bool|bytes\d*|string)\s+\w+\s*=[^=]")
        .expect("invalid typed local regex")
});

/// Brace-matched index of the file, for local-evidence checks in the layer-1 filter.
///
/// Built on demand, and only on the path where a whole-file fact says a mitigation exists
/// SOMEWHERE in the file ("nonReentrant appears", "SafeERC20 appears"). That fact used to
/// suppress the finding outright; it now only decides whether it is worth asking the real
/// question -- does the mitigation cover THIS finding? Files without the mitigation never
/// pay for the index. Built at most once per file: the per-file cell on the scan context
/// hands the same index to every match of the file, so no match pays a hash of the whole
/// source to find it.
fn local_index<'a>(
    scan_context: &'a ScanContext,
    code_content: &str,
) -> &'a crate::false_positive_filter::SourceIndex {
    scan_context
        .index
        .get_or_init(|| crate::false_positive_filter::SourceIndex::for_source(code_content))
}

/// Does this RAW source line declare a function, constructor, modifier, receive or
/// fallback -- in code? Comment lines and comment/string contents are ignored, so a
/// `// ... this function ...` remark inside a body is not mistaken for the body's header.
fn line_declares_callable(text: &str) -> bool {
    let head = text.trim_start();
    if head.starts_with("//") || head.starts_with('*') || head.starts_with("/*") {
        return false;
    }
    let code = crate::parser::strip_comments_and_strings(text);
    code.contains("function ")
        || code.contains("constructor")
        || code.contains("modifier ")
        || code.contains("receive()")
        || code.contains("fallback()")
}

/// Line range `[start, end)` of the function (or constructor/modifier) enclosing
/// `line_idx`, found by brace matching. `None` at contract level or in a malformed file.
fn enclosing_function_range(lines: &[ParsedLine<'_>], line_idx: usize) -> Option<(usize, usize)> {
    const MAX_LOOKBACK: usize = 400;
    let floor = line_idx.saturating_sub(MAX_LOOKBACK);
    // The header is searched for in CODE: matched on raw text, a comment such as
    // `// this function is the only recovery primitive` between the header and
    // `line_idx` became the "header", the brace walk then never opened the function's
    // block (or closed an inner `if` block instead), and the function-scoped checks that
    // rely on this range -- the low-s malleability check, the callback look-ahead bound --
    // silently judged the wrong span.
    let start = (floor..=line_idx)
        .rev()
        .find(|&i| line_declares_callable(lines[i].1))?;
    let mut depth: i32 = 0;
    let mut opened = false;
    for (offset, (_, raw)) in lines.iter().enumerate().skip(start) {
        // Comments and string contents blanked: a `{` in `emit Log("{")` is not a brace.
        let masked = crate::parser::strip_comments_and_strings(raw);
        for ch in masked.chars() {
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
            // The function closed before reaching `line_idx`: the match is not inside it.
            return (offset >= line_idx).then_some((start, offset + 1));
        }
    }
    None
}

/// Index one past the last line of the function enclosing `line_idx`, or `lines.len()`
/// when no enclosing function is found.
fn enclosing_function_end(lines: &[ParsedLine<'_>], line_idx: usize) -> usize {
    enclosing_function_range(lines, line_idx).map_or(lines.len(), |(_, end)| end)
}

/// Maximum file size (in bytes) the scanner will process.
/// Files larger than this are skipped to prevent DoS from excessively large inputs.
const MAX_FILE_SIZE_BYTES: u64 = 10 * 1024 * 1024; // 10 MB

/// Scanner configuration for analysis features
/// All advanced features are enabled by default for maximum accuracy
#[derive(Clone)]
pub struct ScannerConfig {
    pub enable_logic_analysis: bool,
    pub enable_reachability_analysis: bool,
    pub enable_dependency_analysis: bool,
    pub enable_threat_model: bool,
    /// Enable DeFi-specific analyzers and protocol heuristics
    pub enable_defi_analysis: bool,
    /// Enable modern Phase 6 detectors (ERC4626, Permit2, LayerZero, EIP-4337, etc.)
    pub enable_phase6_analysis: bool,
    /// Enable EIP-specific vulnerability detection
    pub enable_eip_analysis: bool,
    /// Enable enhanced false positive filtering
    pub enable_strict_filter: bool,
    /// Maximum file size to scan, in bytes. Files above this are skipped (DoS guard).
    /// Populated from `--max-file-size`; defaults to [`MAX_FILE_SIZE_BYTES`].
    pub max_file_size_bytes: u64,
}

impl Default for ScannerConfig {
    fn default() -> Self {
        Self {
            // All advanced features enabled by default
            enable_logic_analysis: true,
            enable_reachability_analysis: true,
            enable_dependency_analysis: true,
            enable_threat_model: true,
            enable_defi_analysis: true,
            enable_phase6_analysis: true,
            enable_eip_analysis: true,  // EIP analysis enabled by default
            enable_strict_filter: true, // Strict filtering enabled by default
            max_file_size_bytes: MAX_FILE_SIZE_BYTES,
        }
    }
}

/// The main scanner that orchestrates all analysis phases.
/// Holds references to all sub-analyzers and the vulnerability rule set.
pub struct ContractScanner {
    parser: SolidityParser,                            // Solidity source parser
    rules: Vec<VulnerabilityRule>,                     // Regex-based vulnerability detection rules
    verbose: bool,                                     // Enable detailed progress output
    advanced_analyzer: AdvancedAnalyzer, // DeFi/NFT/exploit/OWASP/L2 pattern detection
    logic_analyzer: LogicAnalyzer,       // Business logic vulnerability detection
    unused_declarations: UnusedDeclarationAnalyzer, // Declared-but-never-enforced analysis
    reachability_analyzer: ReachabilityAnalyzer, // Dead code / unreachable path filtering
    dependency_analyzer: DependencyAnalyzer, // Import/dependency CVE detection
    threat_model_generator: ThreatModelGenerator, // Automatic threat model generation
    eip_analyzer: EIPAnalyzer,           // ERC standard compliance checks
    false_positive_filter: FalsePositiveFilter, // Multi-pass false positive reduction
    ast_bridge: crate::ast::bridge::ASTAnalysisBridge, // AST/CFG/taint structural analysis
    defi_analyzer: crate::defi::DeFiAnalyzer, // AMM/lending/oracle/MEV protocol analysis
    config: ScannerConfig,               // Feature toggle configuration
    /// Memoized version-specific rule sets. `create_version_specific_rules` compiles
    /// ~44 regexes; without this it ran once per scanned file. Keyed by the 5-variant
    /// `CompilerVersion` enum, so at most 5 compilations happen per process. Shared
    /// across rayon worker threads via `Mutex` (contention is negligible: a cache miss
    /// only occurs the first time each version is seen).
    version_rules_cache: Mutex<HashMap<CompilerVersion, Arc<Vec<VulnerabilityRule>>>>,
    /// One `ProjectIndex` per scan root, shared across files and rayon workers.
    /// `DashMap` because `scan_file` is called concurrently by the parallel walker.
    inheritance_indexes: dashmap::DashMap<std::path::PathBuf, Arc<ProjectIndex>>,
}

// =============================================================================
// Context Detection Helpers
// These methods inspect the contract source for safe patterns (libraries,
// guards, modifiers, pragma versions) to suppress false positive findings.
// =============================================================================
impl ContractScanner {
    /// Check if SafeMath library is imported or used (pre-0.8 overflow protection).
    fn has_safemath(&self, content: &str) -> bool {
        content.contains("using SafeMath for")
            || content.contains("SafeMath.")
            || content.contains("import") && content.contains("SafeMath")
    }

    /// Check if SafeERC20 wrapper is used (handles unchecked return values).
    fn has_safe_erc20(&self, content: &str) -> bool {
        content.contains("using SafeERC20 for")
            || content.contains("SafeERC20.")
            || content.contains("import") && content.contains("SafeERC20")
    }

    /// Replace comment text with spaces while preserving byte offsets and newlines,
    /// so regex matches on the result map to the same line numbers as the original.
    /// String literals are left intact (a `//` inside a string, e.g. a URL, is not a comment).
    fn strip_comments(content: &str) -> String {
        crate::parser::strip_comments(content)
    }

    /// Check if the contract uses a reentrancy guard (OZ ReentrancyGuard or custom lock).
    fn has_reentrancy_guard(&self, content: &str) -> bool {
        content.contains("ReentrancyGuard")
            || content.contains("nonReentrant")
            || content.contains("_nonReentrantBefore")
            || content.contains("reentrancy_lock")
    }

    /// Check if this file contains only interface definitions (no contract/library bodies).
    /// Interface-only files are skipped since they have no implementation to analyze.
    fn is_interface_contract(&self, content: &str) -> bool {
        let has_interface = content.lines().any(|line| RE_INTERFACE.is_match(line));
        let has_contract = content.lines().any(|line| RE_CONTRACT.is_match(line));

        // Only skip if file has interfaces but NO contracts
        has_interface && !has_contract
    }

    /// Check if the file contains ONLY Solidity `library` code (stateless utility code).
    /// A helper library bundled alongside contracts must not disable analysis of those
    /// contracts, so files that also declare a contract are NOT treated as libraries.
    fn is_library(&self, content: &str) -> bool {
        let has_library = content.lines().any(|line| RE_LIBRARY.is_match(line));
        let has_contract = content.lines().any(|line| RE_CONTRACT_ONLY.is_match(line));
        has_library && !has_contract
    }

    /// Check if this is a test or mock contract (Foundry/Hardhat test patterns).
    /// Test contracts get relaxed checks for some vulnerability categories.
    /// Decide whether this *file* is a test harness, which relaxes ~18 analysis passes.
    ///
    /// This must stay narrow. The previous implementation matched the bare substrings
    /// `"contract Mock"` and `"is Test"` anywhere in the file, which made it trivially
    /// exploitable: appending `contract MockToken {}` to a vulnerable production file
    /// disabled the entire pipeline and took the finding count to zero. It also matched
    /// `is Testable` / `is TestHelper` by accident.
    ///
    /// Evidence now required is specific to a real test harness: an import that only
    /// appears in tests, or a contract that actually inherits a test base contract. A
    /// mock or helper *declared alongside* production code no longer disables scanning —
    /// findings inside such a contract are suppressed per-contract by the false-positive
    /// filter instead, which is where that decision belongs.
    ///
    /// `code_only` must be comment-stripped source: the judgement is delegated to the ONE
    /// shared implementation (`false_positive_filter::is_test_contract`) so that layer 1
    /// and layer 3 can never disagree about what a test file is. Callers that pass the raw
    /// source would let `// This contract is Tested by CI` disable ~18 analysis passes.
    fn is_test_contract(&self, code_only: &str) -> bool {
        crate::false_positive_filter::is_test_contract(code_only)
    }

    /// Check if OpenZeppelin libraries are imported (well-audited, trusted patterns).
    fn uses_openzeppelin(&self, content: &str) -> bool {
        content.contains("@openzeppelin")
            || content.contains("openzeppelin-contracts")
            || content.contains("Ownable")
            || content.contains("AccessControl")
            || content.contains("Pausable")
    }

    /// Check if the contract targets Solidity 0.8+ (built-in overflow/underflow protection).
    fn uses_solidity_0_8_plus(&self, content: &str) -> bool {
        RE_SOLIDITY_08.is_match(content)
    }

    /// Get the full function signature spanning multiple lines (from `function` keyword to `{`).
    /// Solidity function signatures can span many lines with parameters and modifiers.
    fn get_full_function_signature(
        &self,
        lines: &[ParsedLine<'_>],
        func_line_idx: usize,
    ) -> String {
        let mut sig = String::new();
        for parsed in lines.iter().skip(func_line_idx).take(15) {
            sig.push_str(parsed.1);
            sig.push(' ');
            if parsed.1.contains('{') {
                break;
            }
        }
        sig
    }

    /// Does `name` denote a guard that restricts WHEN a function may run, or whether it
    /// may be re-entered -- as opposed to WHO may call it?
    ///
    /// The resolved inheritance chain answers "is this modifier access control?" with
    /// `GuardKind::restricts_callers()`, which counts `GuardKind::Pause` (and
    /// `GuardKind::Initializer`) alongside `GuardKind::AccessControl`. So
    /// `contract V is Pausable` makes the chain report `whenNotPaused` as a caller
    /// restriction, and every admin setter carrying it was exempted from
    /// `Missing Access Control on State-Changing Function` even though a `whenNotPaused`
    /// setter is callable by anyone whenever the contract is live. The chain's verdict is
    /// therefore filtered here before it is trusted.
    ///
    /// `initializer` / `reinitializer` are deliberately NOT listed: see the note on
    /// `access_control_keywords` in [`Self::has_access_control_modifier`] for the
    /// measurement behind that.
    ///
    /// The names mirror `inheritance::classify_modifier`'s own name-based tests, which is
    /// how the overwhelming majority of these modifiers are classified. The root cause is
    /// `GuardKind::restricts_callers` in `inheritance.rs`; fixing it there would make this
    /// filter redundant, and would additionally catch the rare modifier that
    /// `classify_modifier` assigns to `Pause` from its BODY (`_paused`, `paused()`) under
    /// a name this predicate cannot recognise.
    fn is_timing_or_one_shot_guard(name: &str) -> bool {
        let name = name.to_ascii_lowercase();
        name.contains("paused")
            || name.contains("nonreentrant")
            || name.contains("noreentrancy")
            || name == "lock"
    }

    /// Resolve well-known modifiers from inherited contracts.
    /// Maps common base contracts to the modifiers they provide.
    fn resolve_known_modifiers(
        &self,
        content: &str,
        inherited: Option<&ResolvedFile>,
    ) -> Vec<String> {
        let mut modifiers = Vec::new();
        // Cross-file truth first: every modifier the resolved inheritance chain provides.
        // The string heuristics below remain as the fallback for files whose bases could
        // not be resolved (dependency not vendored, no project root, etc.).
        if let Some(r) = inherited {
            // Only the CALLER-RESTRICTING ones: this list is consumed as access-control
            // evidence, and `modifier_names()` is every modifier in the file.
            modifiers.extend(
                r.access_modifier_names()
                    .iter()
                    .filter(|m| !Self::is_timing_or_one_shot_guard(m))
                    .cloned(),
            );
        }
        // OpenZeppelin Ownable → onlyOwner
        if content.contains("Ownable") || content.contains("is Ownable") {
            modifiers.push("onlyOwner".to_string());
        }
        // AccessControl → onlyRole
        if content.contains("AccessControl") {
            modifiers.push("onlyRole".to_string());
        }
        // AccessManaged (OZ v5) → restricted
        if content.contains("AccessManaged") {
            modifiers.push("restricted".to_string());
        }
        // REMOVED: `ReentrancyGuard → nonReentrant`, `Pausable → whenNotPaused/whenPaused`
        // and `Initializable → initializer/reinitializer`. This list is consumed as
        // ACCESS-CONTROL evidence (every caller passes it to `has_access_control_modifier`,
        // whose final branch credits any name it holds), and none of those five modifiers
        // restricts WHO may call a function -- only when, how often, or whether it may be
        // re-entered. `inheritance.rs` has always classified them as `GuardKind::Pause` /
        // `Initializer` / `ReentrancyGuard` rather than `AccessControl`, so the resolved
        // chain above already excluded them; this string-matching fallback put them back
        // for every file whose bases were not vendored, which is most files. Reentrancy
        // suppression does not go through here: its arm tests the signature for
        // `nonReentrant` directly.
        // Contract-defined modifiers -- but only the ones whose body actually restricts the
        // caller. `modifier validAddr(address a) { require(a != address(0)); _; }` is not
        // access control, and crediting every declared modifier hid the Critical on
        // `function setOwner(address o) external validAddr(o)`.
        modifiers.extend(crate::false_positive_filter::caller_restricting_modifiers(
            content,
        ));
        modifiers
    }

    /// The modifier names whose definition is in reach and performs no caller check.
    fn resolve_non_access_modifiers(
        stripped: &str,
        inherited: Option<&ResolvedFile>,
    ) -> Vec<String> {
        let restricting = crate::false_positive_filter::caller_restricting_modifiers(stripped);
        let mut out: Vec<String> = crate::false_positive_filter::declared_modifier_names(stripped)
            .into_iter()
            .filter(|m| !restricting.contains(m))
            .collect();
        if let Some(r) = inherited {
            out.extend(r.non_access_modifier_names());
        }
        out
    }

    /// Check if a function declaration line contains access control modifiers
    /// (standard keywords like onlyOwner, or custom modifiers from the contract).
    fn has_access_control_modifier(
        &self,
        function_line: &str,
        modifiers: &[String],
        non_access: &[String],
        inherited: Option<&ResolvedFile>,
    ) -> bool {
        // Only the MODIFIER POSITION of the signature (after the parameter list, minus
        // `returns (...)`) can name a modifier. `function setAdmin(address auth)` names a
        // parameter, and a whole-signature test took it for the `auth` modifier. When the
        // text holds no parameter list at all, judge it as given.
        let position = crate::false_positive_filter::modifier_position(function_line);
        let function_line: &str = if function_line.contains('(') {
            &position
        } else {
            function_line
        };
        let tokens: Vec<&str> = function_line
            .split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$'))
            .filter(|t| !t.is_empty())
            .collect();

        // Authoritative: a modifier on this signature that the resolved inheritance chain
        // classifies as caller-restricting. This is what makes `contract Vault is Ownable`
        // with `onlyOwner` stop being reported as missing access control when `Ownable`
        // lives in another file. Binary search over a sorted slice; no allocation.
        if let Some(r) = inherited {
            for token in &tokens {
                if !Self::is_timing_or_one_shot_guard(token) && r.has_access_control_modifier(token)
                {
                    return true;
                }
            }
        }
        // ... and when the chain DOES define the modifier but does not classify it as a
        // caller check, that verdict is final: a vendored `modifier onlyOwner() { _; }`
        // authorizes nobody, however familiar its name. The name list below is a fallback
        // for names whose definition was not resolved at all.
        let resolved_but_not_access = |name: &str| -> bool { non_access.iter().any(|m| m == name) };
        // Modifier names that restrict WHO may call the function.
        //
        // REMOVED: `whenNotPaused`, `whenPaused` and `nonReentrant`. None of them names an
        // authority: they restrict WHEN a function may run (pause state) or whether it may
        // be RE-ENTERED. `function setOwner(address a) external nonReentrant { owner = a; }`
        // is callable by anybody, exactly once per transaction -- which is all it takes.
        // Because these are the most common OpenZeppelin modifiers in existence, crediting
        // them blanket-exempted every admin setter that carried one.
        //
        // KEPT, and deliberately: `initializer` / `reinitializer`. They are not
        // authorization either -- they restrict HOW OFTEN, not who -- but every bug that
        // fact exposes is already owned by a dedicated rule that does NOT consult this
        // predicate: `Unprotected Initializer Function`, `Missing Initializer Modifier`,
        // `Unprotected Critical Function: initialize` and the `UninitializedImplementation`
        // / `DoubleInitialization` categories. Dropping them here therefore reported no
        // bug that was not already reported -- measured across the 886 `.sol` files in
        // this repository it produced zero new true positives and two Critical false
        // positives on curated CLEAN corpus files, both a wrongly-titled duplicate
        // ("Missing Access Control on State-Changing Function") on the ordinary
        // `function initialize(...) external initializer` of an upgradeable contract.
        //
        // KEPT: `private` and `internal`. They are visibility, not authorization, but they
        // remove the function from the EXTERNAL call surface entirely, so "an arbitrary
        // caller may invoke this" -- the claim every consumer of this predicate is testing
        // -- is false for them in a way it is not for a timing or re-entry guard.
        let access_control_keywords = vec![
            "onlyOwner",
            "onlyAdmin",
            "onlyRole",
            "onlyMinter",
            "onlyGovernance",
            "authorized",
            "onlyController",
            "onlyOperator",
            "onlyProxy",
            "onlyDelegateCall",
            "onlyEntryPoint",
            "onlySelf",
            "restricted",
            "private",
            "internal",
            "initializer",
            "reinitializer",
        ];

        for keyword in &access_control_keywords {
            if tokens.contains(keyword) && !resolved_but_not_access(keyword) {
                return true;
            }
        }

        // Check custom modifiers -- as whole identifiers. This was a substring test, so a
        // modifier named `on` (or `at`, `is`, `to`...) "appeared" in every signature:
        // "functi-on", "extern-al". Together with comment-derived names that made one
        // stray sentence mark every function in a file as access-controlled. `modifiers`
        // holds only the caller-restricting ones (`resolve_known_modifiers`).
        modifiers
            .iter()
            .any(|m| tokens.contains(&m.as_str()) && !resolved_but_not_access(m))
    }

    /// Check if the function body contains inline access control checks
    /// (require(msg.sender==...), if(_msgSender()!=...), _checkOwner(), etc.).
    /// `lines` is the file already split once per scan (`ParsedLine`): splitting the whole
    /// source again here cost one pass over the file per rule match.
    fn has_access_control_check(
        &self,
        lines: &[ParsedLine<'_>],
        function_start: usize,
        function_end: usize,
    ) -> bool {
        if function_start >= lines.len() {
            return false;
        }

        let check_patterns = vec![
            "require(msg.sender ==",
            "require(msg.sender!=",
            "require(_msgSender() ==",
            "require(owner ==",
            "require(hasRole",
            "require(_owner ==",
            "if (msg.sender !=",
            "if(msg.sender!=",
            "if (_msgSender() !=",
            "revert Unauthorized",
            "revert OwnableUnauthorizedAccount",
            "revert AccessControlUnauthorizedAccount",
            "_checkOwner()",
            "_checkRole(",
            "_checkCanCall(",
        ];

        // tx.origin-based guards ARE authorization attempts (unsafe ones). The dedicated
        // TxOriginAuth detector reports the real defect, so treat one as "has a check"
        // here to avoid a redundant missing-access-control finding -- but only a real
        // tx.origin AUTH decision, judged by the same statement-level test the detector
        // uses. `require(tx.origin == msg.sender)` is an EOA check, not authorization.
        let body: String = lines
            .iter()
            .take(function_end.min(lines.len()))
            .skip(function_start)
            .map(|(_, l)| *l)
            .collect::<Vec<_>>()
            .join("\n");
        if !crate::advanced_analysis::tx_origin_auth_lines(&body).is_empty() {
            return true;
        }

        for (_, line) in lines
            .iter()
            .take(function_end.min(lines.len()))
            .skip(function_start)
        {
            // `require(msg.sender != address(0))` compares the caller with nothing that
            // holds authority -- it is a sanity check, not access control. Judge the line
            // with that comparison removed, so `msg.sender == owner && to != address(0)`
            // still counts while a lone zero-address comparison does not.
            let judged = RE_CALLER_VS_ZERO.replace_all(line, "");
            for pattern in &check_patterns {
                if judged.contains(pattern) {
                    return true;
                }
            }
            // OZ v5 style: `address caller = _msgSender(); if (caller != ...) revert XxxUnauthorized(...)`
            if line.contains("revert") && line.contains("Unauthorized") {
                return true;
            }
            if (judged.contains("caller !=")
                || judged.contains("caller ==")
                || judged.contains("msg.sender !=")
                || judged.contains("msg.sender =="))
                && (judged.contains("require")
                    || judged.contains("if")
                    || judged.contains("revert"))
            {
                return true;
            }
        }

        false
    }

    /// Check if a function is view/pure (read-only, no state modifications possible).
    fn is_view_or_pure_function(&self, function_line: &str) -> bool {
        function_line.contains(" view ")
            || function_line.contains(" pure ")
            || function_line.contains(" view)")
            || function_line.contains(" pure)")
    }

    /// Check if a function is internal/private (not externally callable).
    fn is_internal_or_private(&self, function_line: &str) -> bool {
        function_line.contains(" internal ")
            || function_line.contains(" private ")
            || function_line.contains(" internal)")
            || function_line.contains(" private)")
    }

    /// Check if a function declaration has no implementation body.
    /// This covers interface and abstract signatures like `function foo() external;`.
    fn is_signature_only_declaration(&self, line: &str) -> bool {
        let trimmed = line.trim();
        trimmed.starts_with("function ")
            && trimmed.ends_with(';')
            && !trimmed.contains('{')
            && !trimmed.contains("= ")
    }

    /// Build the per-line state used by the single-line rule pass.
    ///
    /// `stripped_lines` must be the line-for-line comment-stripped view of `lines`
    /// produced by [`Self::strip_comments`], which is a proper state machine that
    /// understands string literals.
    ///
    /// The previous implementation derived comment state from `line.contains("/*")`,
    /// which was wrong in two directions and silently disabled detection for the rest
    /// of the file:
    ///   - `// see the block below /*` set `in_block_comment` forever, because the `/*`
    ///     inside a line comment was taken literally;
    ///   - `string constant U = "https://x/*";` did the same from inside a string.
    ///
    /// Both made every subsequent single-line rule skip. Deriving the state from the
    /// stripped view instead makes it string- and comment-aware by construction, and
    /// also stops treating a continuation line that begins with `*` (a multiplication
    /// split across lines) as a comment.
    fn build_scan_context(
        &self,
        stripped: &str,
        lines: &[ParsedLine<'_>],
        stripped_lines: &[&str],
        inherited: Option<std::sync::Arc<ResolvedFile>>,
    ) -> ScanContext {
        let mut line_states = Vec::with_capacity(lines.len());

        for (idx, (_, line)) in lines.iter().enumerate() {
            // A line is comment-only when it has content but nothing survives stripping.
            let stripped = stripped_lines.get(idx).copied().unwrap_or("");
            let raw_blank = line.trim().is_empty();
            let stripped_blank = stripped.trim().is_empty();
            let is_comment_only = !raw_blank && stripped_blank;

            let state = LineState {
                is_comment: is_comment_only,
                is_in_block_comment: is_comment_only,
                is_signature_only: self.is_signature_only_declaration(stripped),
            };
            line_states.push(state);
        }

        // A reserved gap, or the `uint256[..] private` shape of one, declared in CODE:
        // computed once here from the stripped lines rather than by re-stripping the
        // whole file inside the per-match filter.
        let has_storage_gap_in_code = stripped_lines.iter().any(|l| l.contains("__gap"))
            || (stripped_lines.iter().any(|l| l.contains("uint256["))
                && stripped_lines.iter().any(|l| l.contains("private")));

        // A modifier whose definition is in reach and checks no caller is subtracted from the
        // "known modifiers" list, INCLUDING the names the base-contract heuristics below add
        // (`Ownable` in the text => `onlyOwner`). Otherwise a vendored no-op `onlyOwner`
        // was credited by that heuristic even after its body had been examined.
        let non_access_modifiers =
            Self::resolve_non_access_modifiers(stripped, inherited.as_deref());
        let known_modifiers: Vec<String> = self
            .resolve_known_modifiers(stripped, inherited.as_deref())
            .into_iter()
            .filter(|m| !non_access_modifiers.contains(m))
            .collect();

        // Every whole-file fact below is read from the COMMENT-STRIPPED view. On the raw
        // source, a sentence in a NatSpec block ("uses SafeMath", "see SafeERC20",
        // "nonReentrant is applied elsewhere") was enough to switch off whole rule families.
        ScanContext {
            has_safemath: self.has_safemath(stripped),
            has_storage_gap_in_code,
            has_safe_erc20: self.has_safe_erc20(stripped),
            // A guard reachable only through an imported base contract counts.
            has_reentrancy_guard: self.has_reentrancy_guard(stripped)
                || inherited.as_ref().is_some_and(|r| r.has_reentrancy_guard()),
            uses_openzeppelin: self.uses_openzeppelin(stripped),
            uses_solidity_0_8_plus: self.uses_solidity_0_8_plus(stripped),
            uses_safe_signature_library: stripped.contains("ECDSA.recover")
                || stripped.contains("SignatureChecker"),
            known_modifiers,
            non_access_modifiers,
            inherited,
            line_states,
            index: once_cell::unsync::OnceCell::new(),
        }
    }
}

impl ContractScanner {
    /// Create a new scanner with default configuration (all analysis features enabled).
    pub fn new(verbose: bool) -> Self {
        // The two regex-heavy constructions (master rules: ~300 compiles; EIP +
        // DeFi analyzers: ~100) run concurrently the first time in a process.
        let (rules, (eip_analyzer, defi_analyzer)) = rayon::join(
            || MASTER_RULES.clone(),
            || (EIPAnalyzer::new(verbose), crate::defi::DeFiAnalyzer::new()),
        );
        Self {
            parser: SolidityParser::new(),
            rules,
            verbose,
            advanced_analyzer: AdvancedAnalyzer::new(),
            logic_analyzer: LogicAnalyzer::new(),
            unused_declarations: UnusedDeclarationAnalyzer::new(),
            reachability_analyzer: ReachabilityAnalyzer::new(verbose),
            dependency_analyzer: DependencyAnalyzer::new(),
            threat_model_generator: ThreatModelGenerator::new(),
            eip_analyzer,
            false_positive_filter: FalsePositiveFilter::new(FilterConfig::default()),
            ast_bridge: crate::ast::bridge::ASTAnalysisBridge::new(),
            defi_analyzer,
            config: ScannerConfig::default(),
            version_rules_cache: Mutex::new(HashMap::new()),
            inheritance_indexes: dashmap::DashMap::new(),
        }
    }

    /// Create a scanner with custom configuration
    pub fn with_config(verbose: bool, config: ScannerConfig) -> Self {
        let filter_config = FilterConfig {
            strict_mode: config.enable_strict_filter,
            ..FilterConfig::default()
        };
        let (rules, (eip_analyzer, defi_analyzer)) = rayon::join(
            || MASTER_RULES.clone(),
            || (EIPAnalyzer::new(verbose), crate::defi::DeFiAnalyzer::new()),
        );
        Self {
            parser: SolidityParser::new(),
            rules,
            verbose,
            advanced_analyzer: AdvancedAnalyzer::new(),
            logic_analyzer: LogicAnalyzer::new(),
            unused_declarations: UnusedDeclarationAnalyzer::new(),
            reachability_analyzer: ReachabilityAnalyzer::new(verbose),
            dependency_analyzer: DependencyAnalyzer::new(),
            threat_model_generator: ThreatModelGenerator::new(),
            eip_analyzer,
            false_positive_filter: FalsePositiveFilter::new(filter_config),
            ast_bridge: crate::ast::bridge::ASTAnalysisBridge::new(),
            defi_analyzer,
            config,
            version_rules_cache: Mutex::new(HashMap::new()),
            inheritance_indexes: dashmap::DashMap::new(),
        }
    }

    /// Return the memoized version-specific rule set for `version`, compiling it on
    /// first use. See `version_rules_cache` for why this matters.
    fn version_rules(&self, version: &CompilerVersion) -> Arc<Vec<VulnerabilityRule>> {
        if let Ok(mut cache) = self.version_rules_cache.lock() {
            if let Some(rules) = cache.get(version) {
                return Arc::clone(rules);
            }
            let started = std::time::Instant::now();
            let rules = Arc::new(create_version_specific_rules(version));
            if std::env::var_os("SCAN_PROFILE").is_some() {
                eprintln!(
                    "SCAN_PROFILE_STARTUP version_rules_compile={}",
                    started.elapsed().as_micros()
                );
            }
            cache.insert(version.clone(), Arc::clone(&rules));
            return rules;
        }
        // Lock poisoned (a worker panicked): fall back to a one-off compile.
        Arc::new(create_version_specific_rules(version))
    }

    /// Add custom rules from TOML config to the scanner's rule set.
    pub fn add_custom_rules(&mut self, rules: Vec<VulnerabilityRule>) {
        self.rules.extend(rules);
    }

    /// Apply the `[settings]` block from TOML config to the false-positive filter.
    ///
    /// `[[overrides]]` used to be applied here too, by substring-matching the override's
    /// `rule_id` against `rule.title`. No built-in rule title contains its SWC/41S id
    /// (ids come from `category.get_swc_id()`), so severity overrides never applied and
    /// `enabled = false` only worked by accidental title substring; analyzer and
    /// version-specific findings never went through the rule list at all. Overrides are
    /// therefore applied to the finished finding list, keyed by the reported id
    /// (`cli::apply_filters`).
    pub fn apply_scan_settings(&mut self, config: &crate::config::ScanConfig) {
        // Apply the `[settings]` block. Every one of these keys is documented in the
        // config schema but none of them reached the filter before: a user could set
        // `trust_openzeppelin = false` or `min_confidence = 80` in `.41swara.toml` and
        // the scanner would silently ignore it.
        let s = &config.settings;
        if s.min_confidence.is_some()
            || s.trust_openzeppelin.is_some()
            || s.trust_solmate.is_some()
            || s.trust_solady.is_some()
        {
            // Layer onto the filter the scanner was BUILT with, never onto
            // `FilterConfig::default()`: the default has `strict_mode: false`, so a config
            // file that set any unrelated `[settings]` key silently turned off strict
            // filtering (and any other non-default field) for the whole run.
            let mut filter_config = self.false_positive_filter.config().clone();
            if let Some(v) = s.min_confidence {
                filter_config.min_confidence = v;
            }
            if let Some(v) = s.trust_openzeppelin {
                filter_config.trust_openzeppelin = v;
            }
            if let Some(v) = s.trust_solmate {
                filter_config.trust_solmate = v;
            }
            if let Some(v) = s.trust_solady {
                filter_config.trust_solady = v;
            }
            self.false_positive_filter = FalsePositiveFilter::new(filter_config);
        }
    }

    /// Is the false-positive filter running in strict mode?
    ///
    /// Exposed so a test can prove that layering `[settings]` from a config file does not
    /// silently reset it (it used to, via `FilterConfig::default()`).
    pub fn filter_is_strict(&self) -> bool {
        self.false_positive_filter.config().strict_mode
    }

    /// Enable all advanced analysis features
    pub fn with_advanced_mode(mut self) -> Self {
        self.config.enable_logic_analysis = true;
        self.config.enable_reachability_analysis = true;
        self.config.enable_dependency_analysis = true;
        self.config.enable_threat_model = true;
        self.config.enable_eip_analysis = true;
        self.config.enable_strict_filter = true;
        self
    }

    /// Scan a single Solidity file and return detected vulnerabilities plus compiler info.
    /// Reads the file, runs the full analysis pipeline, and returns sorted results.
    /// Files exceeding MAX_FILE_SIZE_BYTES are skipped to prevent DoS.
    pub fn scan_file<P: AsRef<Path>>(&self, file_path: P) -> io::Result<ScanResult> {
        // Security: enforce file size limit to prevent DoS from excessively large inputs.
        // The limit comes from `--max-file-size`; previously the flag was parsed and then
        // ignored in favour of the hard-coded constant.
        let metadata = std::fs::metadata(file_path.as_ref())?;
        if metadata.len() > self.config.max_file_size_bytes {
            // Always announce the skip. Staying silent unless --verbose meant an oversized
            // file was indistinguishable from a clean one in the report, which is exactly
            // the case where a missed finding matters most.
            eprintln!(
                "  ⚠️  Skipping {} ({}MB exceeds {}MB limit; raise with --max-file-size)",
                file_path.as_ref().display(),
                metadata.len() / (1024 * 1024),
                self.config.max_file_size_bytes / (1024 * 1024)
            );
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{} exceeds the configured {} byte file-size limit",
                    file_path.as_ref().display(),
                    self.config.max_file_size_bytes
                ),
            ));
        }

        let content = self.parser.read_file(&file_path)?;
        let file_name = file_path
            .as_ref()
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown");

        if self.verbose {
            println!(
                "🔍 Analyzing {} ({} lines)",
                file_name,
                content.lines().count()
            );
        }

        let inherited = self.resolve_inheritance(file_path.as_ref());
        let result = self.scan_content_with(&content, inherited);

        if self.verbose {
            if let Some(ref info) = result.compiler_info {
                println!(
                    "  📋 Compiler: Solidity {} ({})",
                    info.version_string, info.constraint
                );
            }
            println!(
                "✅ Found {} potential issues in {}",
                result.vulnerabilities.len(),
                file_name
            );
        }

        Ok(result)
    }

    /// Run the full analysis pipeline on raw Solidity source code.
    /// This is the core method that coordinates all analysis phases:
    /// regex rules, advanced analyzers, logic/reachability/dependency analysis,
    /// threat modeling, EIP checks, and false positive filtering.
    /// Resolve a file's inheritance closure, reusing one `ProjectIndex` per scan root.
    ///
    /// Never fails: an unresolvable project degrades to `None` and the single-file
    /// heuristics stay in charge, so a missing `lib/` checkout can only cost precision,
    /// never a crash or a skipped scan.
    fn resolve_inheritance(&self, path: &Path) -> Option<Arc<ResolvedFile>> {
        let root = crate::inheritance::root_for(path);
        let index = self
            .inheritance_indexes
            .entry(root.clone())
            .or_insert_with(|| Arc::new(ProjectIndex::for_root(&root)))
            .clone();
        let resolved = index.resolve(path);
        (!resolved.is_empty()).then_some(resolved)
    }

    /// Inputs used by the same bounded import resolver as the actual scan.
    pub(crate) fn cache_dependency_paths(&self, path: &Path) -> Vec<std::path::PathBuf> {
        let root = crate::inheritance::root_for(path);
        let index = self
            .inheritance_indexes
            .entry(root.clone())
            .or_insert_with(|| Arc::new(ProjectIndex::for_root(&root)))
            .clone();
        index.dependency_paths(path)
    }

    /// Detect proxy/implementation storage-slot collisions across the inheritance chain.
    ///
    /// This needs cross-file resolution to work at all: the proxy and the implementation
    /// almost always inherit their storage from bases in other files, so a single-file
    /// scanner cannot compute either layout and the whole bug class was invisible. Writing
    /// through one layout and reading through the other reinterprets the same bytes as a
    /// different type — the classic upgradeable-proxy footgun.
    ///
    /// Returns nothing when inheritance could not be resolved, when the file declares
    /// fewer than two storage-bearing contracts, or when the layouts agree.
    fn detect_proxy_storage_collisions(
        &self,
        scan_context: &ScanContext,
        stripped_content: &str,
    ) -> Vec<Vulnerability> {
        use crate::vulnerabilities::{VulnerabilityCategory, VulnerabilitySeverity};

        let mut findings = Vec::new();
        let Some(resolved) = scan_context.inherited.as_deref() else {
            return findings;
        };

        // A storage mismatch matters only when one layout is used through the other
        // via delegatecall. Comparing every pair of contracts in an ordinary source
        // file produces high-severity false positives for unrelated contracts.
        if !stripped_content.contains("delegatecall") {
            return findings;
        }

        // Only contracts that actually occupy storage can collide. Require one side
        // to be recognisably proxy-like as a conservative relationship check; a full
        // call-target proof is outside this regex-based scanner's current model.
        let storage_bearing: Vec<_> = resolved
            .contracts
            .iter()
            .filter(|c| c.kind.contributes_storage() && !c.storage.slots.is_empty())
            .collect();

        for (i, left) in storage_bearing.iter().enumerate() {
            for right in storage_bearing.iter().skip(i + 1) {
                if !proxy_implementation_pair(&left.name, &right.name) {
                    continue;
                }
                for collision in left.storage.collisions_with(&right.storage) {
                    findings.push(Vulnerability::new(
                        VulnerabilitySeverity::High,
                        VulnerabilityCategory::ProxyAdminVulnerability,
                        format!("Storage Slot Collision: {} vs {}", left.name, right.name),
                        format!(
                            "Slot {} (offset {}) holds `{}` in {} but `{}` in {}. {} \
                                 If one contract delegatecalls into the other, a write through \
                                 one layout is read back as a different type through the other, \
                                 silently corrupting state.",
                            collision.slot,
                            collision.offset,
                            collision.left,
                            left.name,
                            collision.right,
                            right.name,
                            collision.reason,
                        ),
                        1,
                        format!("slot {}", collision.slot),
                        "Align the storage layouts, or move to ERC-7201 namespaced \
                             storage so the two contracts cannot share slots."
                            .to_string(),
                    ));
                }
            }
        }
        findings
    }

    /// Scan source text with no file path, so no cross-file inheritance is available.
    pub fn scan_content(&self, content: &str) -> ScanResult {
        self.scan_content_with(content, None)
    }

    fn scan_content_with(&self, content: &str, inherited: Option<Arc<ResolvedFile>>) -> ScanResult {
        // Set SCAN_PROFILE=1 to print per-phase timings to stderr (perf diagnostics).
        let profile = std::env::var_os("SCAN_PROFILE").is_some();
        let mut phase_times: Vec<(&str, std::time::Duration)> = Vec::new();
        macro_rules! timed {
            ($name:expr, $e:expr) => {{
                let t = std::time::Instant::now();
                let r = $e;
                if profile {
                    phase_times.push(($name, t.elapsed()));
                }
                r
            }};
        }
        let mut vulnerabilities = Vec::new();
        let lines: Vec<ParsedLine<'_>> = content
            .lines()
            .enumerate()
            .map(|(idx, line)| (idx + 1, line))
            .collect();

        // Comment-stripped view of the source (line count and line numbers preserved).
        // Computed before the scan context because the context's per-line comment state
        // is derived from it — see `build_scan_context`.
        let stripped_content = timed!("strip_comments", Self::strip_comments(content));
        let stripped: &str = &stripped_content;
        let stripped_lines: Vec<&str> = stripped.lines().collect();
        debug_assert_eq!(
            lines.len(),
            stripped_lines.len(),
            "strip_comments must preserve line count"
        );

        let scan_context = timed!(
            "build_scan_context",
            self.build_scan_context(stripped, &lines, &stripped_lines, inherited)
        );

        // Extract compiler info early — used for version-aware analysis and returned in ScanResult
        let compiler_info = self.parser.extract_compiler_info(content);

        // Skip interface contracts - they define signatures only, no implementation vulnerabilities
        if self.is_interface_contract(content) {
            if self.verbose {
                println!("  ℹ️  Skipping interface contract (no implementation to analyze)");
            }
            return ScanResult {
                vulnerabilities,
                compiler_info,
            };
        }

        // Skip pure library contracts for many vulnerability types
        let is_library = self.is_library(content);

        // Note if this is a test contract (lower severity for some issues). Judged on the
        // comment-stripped view: see `is_test_contract`.
        let is_test = self.is_test_contract(stripped);
        if is_test && self.verbose {
            println!("  ℹ️  Test/mock contract detected - some checks relaxed");
        }

        // Run advanced analysis (skip some for libraries/tests)
        if !is_library {
            timed!(
                "analyze_control_flow",
                vulnerabilities.extend(self.advanced_analyzer.analyze_control_flow(stripped))
            );
        }

        // Availability and input-validation patterns. All three reason about a
        // contract's own state, so they are skipped for libraries (stateless) and
        // test contracts (deliberately unsafe by construction).
        if !is_test && !is_library {
            timed!(
                "push_payment_dos",
                vulnerabilities.extend(self.advanced_analyzer.detect_push_payment_dos(stripped))
            );
            timed!(
                "zero_address_check",
                vulnerabilities.extend(
                    self.advanced_analyzer
                        .detect_missing_zero_address_check(stripped)
                )
            );
            timed!(
                "sentinel_index",
                vulnerabilities.extend(
                    self.advanced_analyzer
                        .detect_ambiguous_sentinel_index(stripped)
                )
            );
        }
        timed!(
            "analyze_complexity",
            vulnerabilities.extend(self.advanced_analyzer.analyze_complexity(stripped))
        );

        if !is_test && !is_library {
            timed!(
                "analyze_access_control",
                vulnerabilities.extend(self.advanced_analyzer.analyze_access_control(stripped))
            );
        }
        timed!(
            "analyze_storage_layout",
            vulnerabilities.extend(self.advanced_analyzer.analyze_storage_layout(content))
        );
        timed!(
            "analyze_gas_optimization",
            vulnerabilities.extend(self.advanced_analyzer.analyze_gas_optimization(content))
        );

        // Run DeFi-specific analysis (skip for test contracts)
        if self.config.enable_defi_analysis && !is_test {
            timed!(
                "analyze_defi_vulnerabilities",
                vulnerabilities.extend(
                    self.advanced_analyzer
                        .analyze_defi_vulnerabilities(stripped)
                )
            );
        }

        // Run NFT-specific analysis
        if !is_test {
            timed!(
                "analyze_nft_vulnerabilities",
                vulnerabilities
                    .extend(self.advanced_analyzer.analyze_nft_vulnerabilities(stripped))
            );
        }

        // Run known exploit pattern detection
        timed!(
            "detect_known_exploits",
            vulnerabilities.extend(self.advanced_analyzer.detect_known_exploits(stripped))
        );

        timed!(
            "analyze_protocol_invariants",
            vulnerabilities.extend(self.advanced_analyzer.analyze_protocol_invariants(stripped))
        );

        // Run REKT.NEWS real-world exploit pattern detection (HIGH PRIORITY)
        // Based on $3.1B+ in actual losses from 2024-2025
        if !is_test {
            timed!(
                "analyze_rekt_news_patterns",
                vulnerabilities.extend(self.advanced_analyzer.analyze_rekt_news_patterns(stripped))
            );
        }

        // Run 2025 OWASP Smart Contract Top 10 analysis
        // Based on $1.42B in losses documented in 2024 incidents
        if !is_test {
            timed!(
                "analyze_owasp_2025_patterns",
                vulnerabilities
                    .extend(self.advanced_analyzer.analyze_owasp_2025_patterns(stripped))
            );
        }

        // Run Phase 6 modern detector suite (ERC4626, Permit2, LayerZero, EIP-4337, Merkle, etc.)
        if self.config.enable_phase6_analysis && !is_test {
            timed!(
                "analyze_phase6_patterns",
                vulnerabilities.extend(self.advanced_analyzer.analyze_phase6_patterns(stripped))
            );
        }

        // Run DeFi security research paper analysis (arXiv:2205.09524v1)
        // Covers dForce ($24M), Grim Finance ($30M), Popsicle Finance ($25M), Wormhole ($326M) patterns
        if !is_test {
            timed!(
                "analyze_defi_paper_vulnerabilities",
                vulnerabilities.extend(
                    self.advanced_analyzer
                        .analyze_defi_paper_vulnerabilities(stripped)
                )
            );
        }

        // Run L2/chain-specific analysis (PUSH0 compatibility, sequencer, etc.)
        if !is_test {
            timed!(
                "analyze_l2_patterns",
                vulnerabilities.extend(self.advanced_analyzer.analyze_l2_patterns(content))
            );
        }

        // Run security hardening analysis (storage gaps, timelocks, downcasts, etc.)
        if !is_test {
            timed!(
                "analyze_security_hardening",
                vulnerabilities.extend(self.advanced_analyzer.analyze_security_hardening(content))
            );
        }

        // Run 2025-2026 exploit pattern analysis (v0.7.0)
        // Covers $400M+ real-world exploits: Abracadabra, Yearn, Cetus, Balancer, GMX, Atlas, etc.
        if !is_test {
            timed!(
                "analyze_2025_exploit_patterns",
                vulnerabilities.extend(
                    self.advanced_analyzer
                        .analyze_2025_exploit_patterns(stripped)
                )
            );
        }

        // Run classic SWC-registry pattern analysis (tx.origin auth, push-payment DoS,
        // unlimited approvals). Timeless bugs that complement the modern detectors.
        if !is_test {
            timed!(
                "analyze_classic_patterns",
                vulnerabilities.extend(self.advanced_analyzer.analyze_classic_patterns(stripped))
            );
        }

        // === detections_2026 (41S-095..104): single call site =====================
        // Self-contained module; every rule is gated behind a `contains` prefilter, so
        // files that use none of the features pay only for the substring scans.
        // Takes the RAW source too: the ERC-7201 rule reads the NatSpec annotation.
        if !is_test {
            timed!(
                "detections_2026",
                vulnerabilities.extend(crate::detections_2026::analyze(content, stripped))
            );
        }

        // === state_relations (41S-105..107): compares what several functions do to
        // the same state (allowlists that only grow, drifting recomputations, fees read
        // at settlement). Same source model as detections_2026.
        if !is_test {
            timed!(
                "state_relations",
                vulnerabilities.extend(crate::state_relations::analyze(content, stripped))
            );
        }
        // ==========================================================================

        // Run DeFi-specific protocol analysis (AMM, Lending, Oracle, MEV)
        if self.config.enable_defi_analysis && !is_test && !is_library {
            let defi_findings = timed!("defi_analyzer", self.defi_analyzer.analyze(stripped));
            // Deduplicate DeFi findings against the findings that EXIST ALREADY, snapshotted
            // before the loop. Comparing against the growing list made the pass self-
            // referential: the first DeFi finding of a category suppressed every other DeFi
            // finding of that category within 3 lines -- two distinct bugs on adjacent lines
            // of one function, and one was silently dropped.
            let pre_defi = vulnerabilities.len();
            for df in defi_findings {
                let is_dup = vulnerabilities[..pre_defi].iter().any(|existing| {
                    existing.category == df.category
                        && (existing.line_number as i64 - df.line_number as i64).abs() <= 3
                });
                if !is_dup {
                    vulnerabilities.push(df);
                }
            }
        }

        // Run AST-based structural analysis (CFG reentrancy + taint tracking)
        if !is_test && !is_library {
            let ast_findings = timed!("ast_bridge", self.ast_bridge.analyze(content));
            // Deduplicate AST findings against the regex-based findings only (snapshot taken
            // before the loop), not against each other -- see the DeFi loop above.
            let pre_ast = vulnerabilities.len();
            for af in ast_findings {
                let is_dup = vulnerabilities[..pre_ast].iter().any(|existing| {
                    existing.category == af.category
                        && (existing.line_number as i64 - af.line_number as i64).abs() <= 3
                });
                if !is_dup {
                    vulnerabilities.push(af);
                }
            }
        }

        // Detect compiler version for version-specific checks
        let compiler_version = self.parser.get_compiler_version(content);

        // Official compiler ranges are informational unless a narrow source trigger
        // is present. Build settings remain explicit prerequisites, not inferred facts.
        if let Some(info) = compiler_info.as_ref() {
            vulnerabilities.extend(crate::compiler_advisories::analyze(content, info));
        }

        // Scan with general rules (multiline rules use the comment-stripped view)
        let t_rules = std::time::Instant::now();
        // Per-file inputs shared by every single-line rule (general and version-specific):
        // computed once here instead of once per rule inside `scan_line_patterns`.
        let line_scan = LineScanInputs::new(self, stripped, &lines, &stripped_lines, &scan_context);
        for rule in &self.rules {
            if rule.multiline {
                vulnerabilities.extend(self.scan_multiline_pattern(
                    &stripped_content,
                    content,
                    &lines,
                    &scan_context,
                    rule,
                ));
            } else {
                vulnerabilities.extend(self.scan_line_patterns(
                    content,
                    &lines,
                    &stripped_lines,
                    &scan_context,
                    rule,
                    &line_scan,
                ));
            }
        }
        if profile {
            phase_times.push(("general_rules", t_rules.elapsed()));
        }

        // Add version-specific vulnerability checks.
        // Skip them for open-ended constraints like `pragma solidity >=0.6.2;` (no upper
        // bound): such files compile with current compilers, so rules targeting the old
        // floor version (e.g. "0.6.x lacks overflow protection") do not apply.
        let pragma_text = self.parser.get_pragma_version(content).unwrap_or_default();
        let open_ended_pragma = pragma_text.contains(">=") && !pragma_text.contains('<');
        let t_vrules = std::time::Instant::now();
        if let Some(version) = compiler_version.filter(|_| !open_ended_pragma) {
            // Pre-0.8 compilers wrap on overflow. The regex rules below only catch
            // local declarations; storage accumulators need statement-level analysis.
            if matches!(
                version,
                CompilerVersion::V04
                    | CompilerVersion::V05
                    | CompilerVersion::V06
                    | CompilerVersion::V07
            ) {
                vulnerabilities.extend(
                    self.advanced_analyzer
                        .detect_legacy_unchecked_arithmetic(stripped),
                );
            }
            let version_rules = self.version_rules(&version);
            for rule in version_rules.iter() {
                if rule.multiline {
                    vulnerabilities.extend(self.scan_multiline_pattern(
                        &stripped_content,
                        content,
                        &lines,
                        &scan_context,
                        rule,
                    ));
                } else {
                    vulnerabilities.extend(self.scan_line_patterns(
                        content,
                        &lines,
                        &stripped_lines,
                        &scan_context,
                        rule,
                        &line_scan,
                    ));
                }
            }
        }
        if profile {
            phase_times.push(("version_rules", t_vrules.elapsed()));
        }

        // ============================================================================
        // Phase 6: Advanced Analysis Engine
        // ============================================================================

        // Run logic vulnerability analysis (business logic bugs).
        // Libraries are skipped: they hold no state and take salts/params by design
        // (e.g. Clones.cloneDeterministic legitimately accepts a caller-chosen salt).
        if self.config.enable_logic_analysis && !is_test && !is_library {
            if self.verbose {
                println!("  🧠 Running logic vulnerability analysis...");
            }
            timed!(
                "logic_analyzer",
                vulnerabilities.extend(self.logic_analyzer.analyze(stripped))
            );
            // 41S-093 / 41S-094. Kept separate from LogicAnalyzer on purpose: its
            // extract_functions matches a signature and its opening brace on one
            // line, so it never sees the multi-line signatures both of these
            // findings live in.
            timed!(
                "unused_declarations",
                vulnerabilities.extend(self.unused_declarations.analyze(stripped))
            );
        }

        // Run dependency/import analysis
        if self.config.enable_dependency_analysis {
            if self.verbose {
                println!("  📦 Running dependency analysis...");
            }
            timed!(
                "dependency_analyzer",
                vulnerabilities.extend(self.dependency_analyzer.analyze(content))
            );
        }

        // Generate threat model vulnerabilities
        if self.config.enable_threat_model && !is_test {
            if self.verbose {
                println!("  🎯 Generating threat model...");
            }
            let threat_model = timed!(
                "threat_model",
                self.threat_model_generator.generate(content)
            );
            timed!(
                "threat_model_vulns",
                vulnerabilities.extend(
                    self.threat_model_generator
                        .to_vulnerabilities_with_content(&threat_model, content),
                )
            );
        }

        // Apply reachability analysis to filter unreachable vulnerabilities
        if self.config.enable_reachability_analysis {
            if self.verbose {
                println!("  🔗 Running reachability analysis...");
            }
            let t_reach = std::time::Instant::now();
            // Single-pass reachability: builds the call graph once and runs
            // unreachable filtering, confidence adjustment, and external call
            // chain detection against it.
            vulnerabilities = self.reachability_analyzer.process(vulnerabilities, content);
            if profile {
                phase_times.push(("reachability", t_reach.elapsed()));
            }
        }

        // ============================================================================
        // Phase 7: EIP Analysis & Enhanced False Positive Filtering
        // ============================================================================

        // Run EIP-specific vulnerability analysis
        if self.config.enable_eip_analysis && !is_test {
            if self.verbose {
                println!("  📋 Running EIP vulnerability analysis...");
            }
            timed!(
                "eip_analyzer",
                vulnerabilities.extend(self.eip_analyzer.analyze(content))
            );
        }

        // Apply enhanced false positive filtering. The chain's verdict on non-authorizing
        // modifier names travels with it: layer 3 must not credit `onlyOwner` when the base
        // that defines it makes no caller check.
        let non_access_modifiers: Vec<String> = scan_context
            .inherited
            .as_deref()
            .map(|r| r.non_access_modifier_names())
            .unwrap_or_default();
        if self.config.enable_strict_filter {
            if self.verbose {
                let original_count = vulnerabilities.len();
                vulnerabilities = self.false_positive_filter.filter_with_chain(
                    vulnerabilities,
                    content,
                    &non_access_modifiers,
                );
                let filtered_count = vulnerabilities.len();
                println!(
                    "  🧹 {}",
                    self.false_positive_filter
                        .get_filter_stats(original_count, filtered_count)
                );
            } else {
                vulnerabilities = timed!(
                    "fp_filter",
                    self.false_positive_filter.filter_with_chain(
                        vulnerabilities,
                        content,
                        &non_access_modifiers
                    )
                );
            }
        }

        // Enrich all findings with CVSS scores, exploit references, and attack paths
        timed!("enrichment", {
            vulnerabilities.extend(self.detect_proxy_storage_collisions(&scan_context, stripped));

            crate::cvss::enrich_with_cvss(&mut vulnerabilities);
            crate::exploit_db::enrich_with_exploits(&mut vulnerabilities);
            crate::attack_path::enrich_with_attack_paths(&mut vulnerabilities, content);
        });

        // Sort by composite risk score (highest first) so the most dangerous
        // findings surface at the top of every report, with line number as a
        // stable tiebreaker. Risk enrichment above (CVSS + exploit history) is
        // complete at this point, so risk_score() is fully resolved.
        vulnerabilities.sort_by(|a, b| {
            b.risk_score()
                .partial_cmp(&a.risk_score())
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(a.line_number.cmp(&b.line_number))
        });

        if profile {
            let mut out = String::from("SCAN_PROFILE");
            for (name, dur) in &phase_times {
                out.push_str(&format!(" {}={}", name, dur.as_micros()));
            }
            eprintln!("{out}");
        }

        ScanResult {
            vulnerabilities,
            compiler_info,
        }
    }

    /// Apply a single-line regex rule against all lines in the file.
    /// Skips commented lines and applies context-aware filtering to reduce false positives.
    /// Apply a single-line rule to every line of the file.
    ///
    /// Rules are matched against `stripped_lines` — the comment-stripped, string-aware
    /// view — while the finding still reports the raw line as its snippet. Previously
    /// the match ran on the raw line, so `uint256 x = 1; // never use tx.origin here`
    /// tripped the tx.origin rules from inside a trailing comment. Multiline rules
    /// already ran on the stripped view; this makes the two paths symmetric.
    fn scan_line_patterns(
        &self,
        content: &str,
        lines: &[ParsedLine<'_>],
        stripped_lines: &[&str],
        scan_context: &ScanContext,
        rule: &VulnerabilityRule,
        line_scan: &LineScanInputs<'_>,
    ) -> Vec<Vulnerability> {
        let mut vulnerabilities = Vec::new();

        // Whole-file prefilter. For a pattern without text/line anchors, a match on any
        // single stripped line implies a match somewhere in the whole stripped file
        // (see `pattern_is_anchor_free`), so "no match in the file" proves "no match on
        // any line" and the per-line loop can be skipped. One literal-accelerated pass
        // over the file replaces `lines` separate regex invocations for the (vast
        // majority of) rules that do not fire on a given file.
        if line_scan.prefilter_usable
            && pattern_is_anchor_free(rule.pattern.as_str())
            && !rule.pattern.is_match(line_scan.stripped_content)
        {
            return vulnerabilities;
        }

        for (idx, (line_number, line_content)) in lines.iter().enumerate() {
            // Skip comment lines, and interface/abstract signatures (no executable body
            // to analyze). Precomputed once per file in `LineScanInputs::new`.
            if line_scan.skip_line[idx] {
                continue;
            }

            // Match on code only; report the raw line.
            let match_target = stripped_lines.get(idx).copied().unwrap_or(*line_content);

            if rule.pattern.is_match(match_target) {
                // Context-aware filtering to reduce false positives
                let should_report = self.should_report_vulnerability_with_title(
                    &rule.category,
                    Some(&rule.title),
                    MatchSite {
                        line: match_target,
                        code_content: line_scan.stripped_content,
                        lines,
                        line_idx: idx,
                        scan_context,
                    },
                );

                if should_report {
                    // Extract context around the vulnerability
                    let (context_before, context_after) =
                        Vulnerability::extract_context(content, *line_number, 2);

                    let mut vulnerability = Vulnerability::new(
                        rule.severity.clone(),
                        rule.category.clone(),
                        rule.title.clone(),
                        rule.description.clone(),
                        *line_number,
                        line_content.trim().to_string(),
                        rule.recommendation.clone(),
                    )
                    .with_context(context_before, context_after);
                    // Provenance for the rule-liveness sweep: which catalogue rule this
                    // finding came from, which its title alone cannot say.
                    vulnerability.rule_id = rule.id.clone();

                    vulnerabilities.push(vulnerability);
                }
            }
        }

        vulnerabilities
    }

    /// Context-aware false positive suppression per vulnerability category.
    /// Uses surrounding code context (SafeMath, ReentrancyGuard, modifiers, Solidity version,
    /// OZ patterns, etc.) to decide whether a regex match is a true positive.
    /// This is the first layer of filtering before `false_positive_filter.rs`.
    fn should_report_vulnerability_with_title(
        &self,
        category: &crate::vulnerabilities::VulnerabilityCategory,
        rule_title: Option<&str>,
        site: MatchSite<'_, '_>,
    ) -> bool {
        use crate::vulnerabilities::VulnerabilityCategory;

        let MatchSite {
            line,
            code_content,
            lines,
            line_idx,
            scan_context,
        } = site;

        // Global filter: Skip commented lines
        if scan_context
            .line_states
            .get(line_idx)
            .is_some_and(|state| state.is_comment || state.is_in_block_comment)
        {
            return false;
        }

        match category {
            VulnerabilityCategory::ArithmeticIssues => {
                let title = rule_title.unwrap_or("");
                // Two kinds of ArithmeticIssues rule are NOT claims that the compiler
                // forgot to check an addition, and the blanket 0.8+/SafeMath/`unchecked`
                // suppressions below made both of them dead code -- they only ever fire on
                // exactly the input the suppression rejects:
                //   * a rule ABOUT an `unchecked { }` block: that is where 0.8 emits no
                //     check, so "the file is 0.8+" is the precondition, not the excuse;
                //   * fee-on-transfer accounting: nothing about it involves overflow.
                let about_unchecked_block = title.contains("Unchecked Arithmetic");
                let about_fee_on_transfer = title.contains("Fee-on-Transfer");
                let overflow_claim = !about_unchecked_block && !about_fee_on_transfer;

                // FP-5: Suppress "Division by Zero" in Solidity 0.8+ (auto-reverts)
                if title.contains("Division by Zero") && scan_context.uses_solidity_0_8_plus {
                    return false;
                }
                // Don't report if SafeMath is being used
                if scan_context.has_safemath && overflow_claim {
                    return false;
                }
                // Don't report in Solidity 0.8+ (has built-in overflow protection)
                if scan_context.uses_solidity_0_8_plus && overflow_claim {
                    return false;
                }
                // Don't report simple counter increments
                if line.contains("++")
                    && (line.contains("for") || line.contains("i++") || line.contains("++i"))
                {
                    return false;
                }
                // Don't report if it's inside unchecked block and we know it's intentional
                if line.contains("unchecked") && overflow_claim {
                    return false;
                }
                true
            }

            VulnerabilityCategory::StorageDoSAttacks => {
                // Only the two indexed-write rules are argued below. "Unbounded Array Push
                // DoS" and "Submission Function Without Rate Limiting" share the category
                // but key on `.push(msg.sender)` / a `submit*` counter, so the first
                // indexed write further down the function says nothing about them -- an
                // unrelated `tmp[ids[i]] = ..` into a memory scratch array must not drop a
                // finding about a storage `players.push(msg.sender)`.
                let title = rule_title.unwrap_or("");
                if !title.contains("Incremental Mapping")
                    && !title.contains("Storage Operations in Loops")
                {
                    return true;
                }
                // Both rules in this category key on an INDEXED WRITE -- `a[++n] = v` and
                // `a[b[i]] = v` -- and a local `memory` array satisfies either exactly as
                // well as a storage mapping does. Neither pattern can carry that evidence
                // itself: the rules table is pure regex, and `regex` has no backreference
                // with which to tie the written name to a declared state variable. So the
                // storage half of the claim is decided here.
                //
                // Without it, the High "Potential Storage DoS via Incremental Mapping"
                // fired on `uint256[8] memory slots; slots[++counter] = v;` and
                // "Storage Operations in Loops" on `bool[] memory seen;
                // seen[indexes[i]] = true;` -- both inside `pure` helpers, where storage
                // cannot be touched at all, let alone grown without bound.
                let Some((fn_start, fn_end)) = enclosing_function_range(lines, line_idx) else {
                    // Contract level: no locals are in scope, so the write is storage.
                    return true;
                };
                if self.is_view_or_pure_function(&self.get_full_function_signature(lines, fn_start))
                {
                    return false;
                }
                // "Storage Operations in Loops" is a MULTILINE rule, so `line` is only its
                // `for (..)` header and the write itself is further down -- reading the
                // target from `line` alone left the exclusion dead for one of the two rules
                // it is meant to cover. Search from the reported line to the end of the
                // function instead, and take the first indexed write.
                let span: String = lines[line_idx..fn_end]
                    .iter()
                    .map(|(_, l)| *l)
                    .collect::<Vec<_>>()
                    .join("\n");
                let write_target = if title.contains("Incremental Mapping") {
                    &*RE_INCREMENTAL_WRITE_TARGET
                } else {
                    &*RE_NESTED_INDEX_WRITE_TARGET
                };
                if let Some(target) = write_target
                    .captures(&span)
                    .and_then(|c| c.get(1))
                    .map(|m| m.as_str())
                {
                    // A `memory` declaration of that same name anywhere in the function --
                    // a local OR a parameter, since `f(uint256[] memory ids)` makes
                    // `ids[i] = v` a memory write just the same.
                    // It has to be a DECLARATION -- `memory` immediately followed by the
                    // name. A line that merely mentions both, such as the storage-to-memory
                    // copy `Proposal memory p = proposals[id];`, says nothing about
                    // `proposals` itself and used to excuse a genuine storage write to it.
                    let declared = Regex::new(&format!(r"\bmemory\s+{}\b", regex::escape(target)))
                        .expect("escaped identifier is a valid regex");
                    let is_memory_local = lines[fn_start..fn_end]
                        .iter()
                        .any(|(_, l)| declared.is_match(l));
                    if is_memory_local {
                        return false;
                    }
                }
                true
            }

            VulnerabilityCategory::UnusedReturnValues => {
                // SafeERC20 handles this -- for calls made THROUGH it. `has_safe_erc20` is
                // "SafeERC20 appears somewhere in the file"; it used to drop the finding
                // outright, hiding the one raw `token.transferFrom(..)` in a contract that
                // otherwise uses the wrapper. Only the flagged call itself can be excused.
                if scan_context.has_safe_erc20
                    && (line.contains("safeTransfer")
                        || line.contains("SafeERC20.")
                        || line.contains("safeApprove")
                        || line.contains("safeIncreaseAllowance"))
                {
                    return false;
                }
                // Check if return value is actually being checked on the same or next line
                if line.contains("require(") || line.contains("assert(") || line.contains("if (") {
                    return false;
                }
                // Check if it's assigned to a variable
                if line.contains("= ")
                    && (line.contains("transfer") || line.contains("transferFrom"))
                {
                    return false;
                }
                // Check next line for require/assert
                if line_idx + 1 < lines.len() {
                    let next_line = &lines[line_idx + 1].1;
                    if next_line.contains("require(")
                        || next_line.contains("assert(")
                        || next_line.contains("if (")
                    {
                        return false;
                    }
                }
                true
            }

            VulnerabilityCategory::AccessControl
            | VulnerabilityCategory::RoleBasedAccessControl => {
                // FP-3: Suppress "Missing Zero Address Validation" if validation exists nearby.
                //
                // "Role Assignment Without Address Validation" names a missing check too,
                // but spells it "Address Validation", so it never reached this test and
                // fired whether or not the check was there -- it asserted nothing its title
                // claimed. It is included now.
                if let Some(title) = rule_title {
                    if title.contains("Zero Address") || title.contains("Address Validation") {
                        let end = (line_idx + 16)
                            .min(lines.len())
                            .min(enclosing_function_end(lines, line_idx));
                        let has_zero_check = lines[line_idx..end].iter().any(|(_, l)| {
                            l.contains("!= address(0)")
                                || l.contains("== address(0)")
                                || l.contains("address(0)")
                                    && (l.contains("require")
                                        || l.contains("if")
                                        || l.contains("revert"))
                                || l.contains("_checkNonZero")
                        });
                        if has_zero_check {
                            return false;
                        }
                    }
                    // The same rule's `grantRole\s*\(` also matches the `_grantRole(` that
                    // OpenZeppelin's own `grantRole` forwards to, so AccessControl's
                    // reference implementation reported itself. These three functions ARE
                    // the standard's surface: they take no validation policy of their own,
                    // and granting a role to `address(0)` is inert because nothing can ever
                    // sign for it. Vendored and flattened OZ is common enough that leaving
                    // this would put a spurious High on a large share of real codebases.
                    // An application-level `addOperator(address)` is unaffected.
                    if title.contains("Address Validation")
                        && RE_ACCESS_CONTROL_PRIMITIVE.is_match(line)
                    {
                        return false;
                    }
                }
                // Does this finding claim that authorization is MISSING? Only such a
                // finding is answered by "the function is guarded" -- see
                // `premise_is_a_privileged_path` for the rules that are not.
                let modifier_is_a_mitigation =
                    !crate::false_positive_filter::premise_is_a_privileged_path(
                        rule_title.unwrap_or(""),
                    );
                // Check if function already has modifiers or access control
                if line.contains("function") && modifier_is_a_mitigation {
                    // Use multi-line signature to catch modifiers on continuation lines
                    let full_sig = self.get_full_function_signature(lines, line_idx);
                    if self.has_access_control_modifier(
                        &full_sig,
                        &scan_context.known_modifiers,
                        &scan_context.non_access_modifiers,
                        scan_context.inherited.as_deref(),
                    ) {
                        return false;
                    }
                    // Check if there's an inline access control check within the function.
                    // Bounded by the function's real end: the flat 20-line window let a
                    // short function borrow the `require(msg.sender == owner)` of the
                    // function declared after it and go unreported.
                    let func_end = (line_idx + 20)
                        .min(lines.len())
                        .min(enclosing_function_end(lines, line_idx));
                    if self.has_access_control_check(lines, line_idx, func_end) {
                        return false;
                    }
                    // The name-based rule (`function (transfer|burn|mint|set...)` with no
                    // modifier) cannot tell an admin setter from a standard self-service
                    // token entrypoint. `ERC20.transfer`, `ERC20Burnable.burn` and
                    // `ERC1155.setApprovalForAll` need no `onlyOwner`: the caller is the
                    // account being debited or the authority being checked. Evidence is
                    // positional and read from the brace-matched body -- see
                    // `caller_scoped_authorization` for what is, and is not, accepted.
                    if matches!(
                        rule_title,
                        Some("Missing Access Control on State-Changing Function")
                            | Some("Critical Function Missing Role Check")
                    ) {
                        let text = crate::false_positive_filter::function_text(
                            lines[line_idx..].iter().map(|(_, l)| *l),
                        );
                        let name = line
                            .split("function")
                            .nth(1)
                            .and_then(|rest| {
                                rest.trim_start()
                                    .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                                    .next()
                            })
                            .unwrap_or("");
                        if crate::false_positive_filter::caller_scoped_authorization(
                            &text,
                            name,
                            code_content,
                            line_idx + 1,
                        ) {
                            return false;
                        }
                    }
                }
                // Both tests below read a FUNCTION SIGNATURE: "is this function read-only"
                // and "is this function externally callable". Applied to any line, the
                // substring test for " private " / " internal " also matches a STATE
                // VARIABLE declaration -- and `string private s_password;` is precisely
                // what "Sensitive Data Storage On-Chain" exists to report. `private` is a
                // Solidity visibility keyword, not encryption: the slot is still readable
                // with `eth_getStorageAt`, and an author who wrote `private` believing
                // otherwise is the one who needs the finding. Gate them on the line being
                // a function, as the modifier checks above already are.
                if line.contains("function") {
                    // Don't report view/pure functions as critical (read-only)
                    if self.is_view_or_pure_function(line) {
                        return false;
                    }
                    // Don't report internal/private functions (can't be called externally)
                    if self.is_internal_or_private(line) {
                        return false;
                    }
                }
                // Don't report if using OpenZeppelin access control with any only* modifier
                if scan_context.uses_openzeppelin
                    && line.contains("function")
                    && modifier_is_a_mitigation
                {
                    let full_sig = self.get_full_function_signature(lines, line_idx);
                    if scan_context
                        .known_modifiers
                        .iter()
                        .any(|m| m.starts_with("only") && full_sig.contains(m.as_str()))
                    {
                        return false;
                    }
                }
                // Don't flag user-facing withdrawals that check msg.sender balance
                // (e.g., withdraw() with balances[msg.sender] is not an admin function)
                if line.contains("withdraw") || line.contains("transfer") {
                    let func_end = (line_idx + 15)
                        .min(lines.len())
                        .min(enclosing_function_end(lines, line_idx));
                    let func_body: String = lines[line_idx..func_end]
                        .iter()
                        .map(|(_, l)| *l)
                        .collect::<Vec<_>>()
                        .join("\n");
                    if func_body.contains("msg.sender")
                        && (func_body.contains("balances[") || func_body.contains("balance["))
                    {
                        return false;
                    }
                }
                true
            }

            VulnerabilityCategory::Reentrancy => {
                // Don't report if a reentrancy guard covers THIS match: on the enclosing
                // function's header, or a lock taken in its body / an in-file modifier or
                // helper it invokes. `has_reentrancy_guard` ("nonReentrant appears in the
                // file") used to be sufficient on its own, so one guarded function
                // silenced every unguarded one next to it.
                if scan_context.has_reentrancy_guard
                    && crate::false_positive_filter::has_local_reentrancy_guard(
                        &local_index(scan_context, code_content).local_evidence(line_idx + 1),
                    )
                {
                    return false;
                }
                // .transfer() and .send() use 2300 gas — safe from reentrancy
                if line.contains(".transfer(") || line.contains(".send(") {
                    return false;
                }
                // Use multi-line signature to check for nonReentrant or access control modifier
                // Find the enclosing function by scanning backwards
                let enclosing_func_idx = (0..=line_idx)
                    .rev()
                    .find(|&i| lines[i].1.contains("function "))
                    .unwrap_or(line_idx);
                let full_sig = self.get_full_function_signature(lines, enclosing_func_idx);
                if full_sig.contains("nonReentrant") {
                    return false;
                }
                // Don't report reentrancy inside onlyOwner functions (only owner can trigger)
                if self.has_access_control_modifier(
                    &full_sig,
                    &scan_context.known_modifiers,
                    &scan_context.non_access_modifiers,
                    scan_context.inherited.as_deref(),
                ) {
                    return false;
                }
                // Don't report for view/pure functions
                if self.is_view_or_pure_function(line)
                    || full_sig.contains(" view ")
                    || full_sig.contains(" pure ")
                {
                    return false;
                }
                true
            }

            VulnerabilityCategory::GasOptimization | VulnerabilityCategory::ImmutabilityIssues => {
                // These are informational - check if intentional
                // Don't report if variable is clearly being modified elsewhere
                if line.contains("address")
                    && code_content.contains(&format!(
                        "{} =",
                        line.split_whitespace().last().unwrap_or("")
                    ))
                {
                    return false;
                }
                // Don't report if it's a constant or immutable already
                if line.contains("constant") || line.contains("immutable") {
                    return false;
                }
                true
            }

            VulnerabilityCategory::UninitializedVariables => {
                // Only report if it's a critical state variable without initialization
                // Don't report function parameters or local variables
                if line.contains("function") || line.contains("(") && line.contains(")") {
                    return false;
                }
                // Don't report if it's an array or mapping (they auto-initialize)
                if line.contains("mapping") || line.contains("[]") {
                    return false;
                }
                // Don't report immutable variables (must be set in constructor)
                if line.contains("immutable") {
                    return false;
                }
                true
            }

            VulnerabilityCategory::MagicNumbers => {
                // Don't report common values like 0, 1, 2, 100, 1000
                if line.contains("* 0")
                    || line.contains("/ 1")
                    || line.contains("* 1 ")
                    || line.contains("* 2 ")
                    || line.contains("/ 2 ")
                {
                    return false;
                }
                // Don't report if it's in a constant definition
                if line.contains("constant") {
                    return false;
                }
                // Don't report common precision constants
                if line.contains("1e18")
                    || line.contains("1e6")
                    || line.contains("10**18")
                    || line.contains("100")
                    || line.contains("1000")
                    || line.contains("10000")
                {
                    return false;
                }
                true
            }

            VulnerabilityCategory::DelegateCalls => {
                // Only report if the target is user-controlled
                // Don't report if it's part of a proxy pattern with fixed implementation
                // Scoped to the finding's own CONTRACT: a proxy declared beside a
                // vulnerable contract, or the identifier mentioned in a comment, is not a
                // reason to trust this `delegatecall`.
                let scope = local_index(scan_context, code_content).contract_scope(line_idx + 1);
                if scope.contains("_IMPLEMENTATION_SLOT") || scope.contains("ERC1967") {
                    return false;
                }
                true
            }

            VulnerabilityCategory::BlockTimestamp | VulnerabilityCategory::TimeManipulation => {
                // Don't report simple logging or non-critical timestamp usage
                if line.contains("emit") || line.contains("event") {
                    return false;
                }
                true
            }

            VulnerabilityCategory::PragmaIssues => {
                // Don't report floating pragma in test files
                if self.is_test_contract(code_content) {
                    return false;
                }
                // Interface-only files intentionally use open pragmas (>=x.y.z) so they
                // can be imported by consumers on any compatible compiler version.
                if self.is_interface_contract(code_content) {
                    return false;
                }
                true
            }

            VulnerabilityCategory::ArbitraryExternalCall => {
                // Governance executors (Governor/Timelock) make arbitrary calls BY
                // DESIGN — the protection is the proposal/vote/timelock flow, not a
                // target whitelist. Flagging every governor as Critical is noise.
                // Per CONTRACT, in code: the word "proposal" in a NatSpec sentence, or a
                // Governor declared next to this contract, is not this contract's timelock.
                let scope = local_index(scan_context, code_content).contract_scope(line_idx + 1);
                if (scope.contains("proposal") || scope.contains("Proposal"))
                    && (scope.contains("Governor")
                        || scope.contains("quorum")
                        || scope.contains("timelock")
                        || scope.contains("Timelock"))
                {
                    return false;
                }
                true
            }

            VulnerabilityCategory::UncheckedMathOperation => {
                // Shift amounts produced by a uint8 cast are bounded to 0-255 and cannot
                // exceed the 256-bit shift range (e.g. `1 << uint8(enumValue)`).
                if RE_BOUNDED_SHIFT.is_match(line) {
                    return false;
                }
                true
            }

            VulnerabilityCategory::UnsafeDowncast => {
                // Don't report if SafeCast is used
                let scope = local_index(scan_context, code_content).contract_scope(line_idx + 1);
                if scope.contains("SafeCast") || scope.contains("safeCast") {
                    return false;
                }
                // Don't report in pure/view functions (less risky)
                if self.is_view_or_pure_function(line) {
                    return false;
                }
                // Don't report casts of constants/literals
                if line.contains("(0)") || line.contains("(1)") || line.contains("(2)") {
                    return false;
                }
                // Only flag downcasts of financial-looking values. Casting enums,
                // addresses (uint160(target)), packed validation words, selectors etc.
                // is deliberate bit manipulation, not a truncation-of-funds risk.
                let financial = [
                    "amount",
                    "balance",
                    "share",
                    "price",
                    "fee",
                    "supply",
                    "debt",
                    "reward",
                    "liquidity",
                    "total",
                    "wei",
                    "assets",
                ];
                if let Some(caps) = RE_DOWNCAST_ARG.captures(line) {
                    let var = caps.get(1).map_or("", |m| m.as_str()).to_lowercase();
                    if !financial.iter().any(|f| var.contains(f)) {
                        return false;
                    }
                }
                true
            }

            VulnerabilityCategory::AssemblyUsage => {
                // FP-2: Suppress assembly in libraries
                if self.is_library(code_content) {
                    return false;
                }
                // FP-2: Suppress known-safe proxy/ERC-1967 assembly patterns
                let safe_assembly_ops = [
                    "_IMPLEMENTATION_SLOT",
                    "_ADMIN_SLOT",
                    "slot :=",
                    "returndatasize",
                    "returndatacopy",
                    "chainid",
                ];
                // Check the next 10 lines for safe assembly body
                let end = (line_idx + 10)
                    .min(lines.len())
                    .min(enclosing_function_end(lines, line_idx));
                let assembly_body: String = lines[line_idx..end]
                    .iter()
                    .map(|(_, l)| *l)
                    .collect::<Vec<_>>()
                    .join("\n");
                if safe_assembly_ops
                    .iter()
                    .any(|op| assembly_body.contains(op))
                {
                    return false;
                }
                true
            }

            VulnerabilityCategory::UnsafeExternalCalls => {
                // Don't report if return value is captured
                if line.contains("(bool") || line.contains("= ") || line.contains("require(") {
                    return false;
                }
                // Don't report in view/pure functions
                if self.is_view_or_pure_function(line) {
                    return false;
                }
                true
            }

            VulnerabilityCategory::CallbackReentrancy
            | VulnerabilityCategory::ERC777CallbackReentrancy
            | VulnerabilityCategory::DepositForReentrancy => {
                // Don't report if a reentrancy guard covers THIS match (see the Reentrancy
                // branch): the whole-file test alone is no longer enough.
                if self.has_reentrancy_guard(code_content)
                    && crate::false_positive_filter::has_local_reentrancy_guard(
                        &local_index(scan_context, code_content).local_evidence(line_idx + 1),
                    )
                {
                    return false;
                }
                // Don't report in view/pure functions
                if self.is_view_or_pure_function(line) {
                    return false;
                }
                // The callback rules match the NAME `safeTransferFrom(`/`_safeMint(`, which
                // also matches the declaration of a token's own entrypoint
                // (`function safeTransferFrom(address from, ...) public {`). A declaration
                // is not a call site: nothing is handed to a receiver on that line.
                if RE_CALLBACK_DECLARATION.is_match(line)
                    && RE_CALLBACK_NAME.find_iter(line).count() == 1
                {
                    return false;
                }
                // SafeERC20's `token.safeTransferFrom(from, to, value)` shares the ERC-721
                // name but moves ERC-20 tokens: there is no onERC721Received /
                // onERC1155Received hook to re-enter through (ERC-777 hooks are the separate
                // ERC777CallbackReentrancy category). The name alone cannot tell the two
                // apart, so this reads the type evidence of THIS contract (and its in-file
                // bases): it attaches SafeERC20 with `using`, and it never names an
                // ERC-721/ERC-1155 type that could be the receiver. Only the member call
                // qualifies; `_safeMint` / `_safeTransfer` / `safeBatchTransferFrom` are
                // NFT-only names and keep the finding.
                if RE_CALLBACK_NAME
                    .find_iter(line)
                    .all(|m| m.as_str().starts_with("safeTransferFrom"))
                    && RE_MEMBER_SAFE_TRANSFER_FROM.is_match(line)
                {
                    let scope = local_index(scan_context, code_content).contract_body(line_idx + 1);
                    if RE_USING_SAFE_ERC20.is_match(&scope) && !RE_NFT_TYPE.is_match(&scope) {
                        return false;
                    }
                }
                // FP-1: Suppress if no state changes follow the callback-capable call.
                // The look-ahead must stop at the end of the ENCLOSING FUNCTION. It used to
                // be a flat 10 lines, so for a call near the end of a function it read on
                // into the next one and took that function's first assignment for a
                // "state change after the callback" (ERC721Wrapper.depositFor -> withdrawTo).
                // Bounding it can only shrink the window, never widen it.
                let end = (line_idx + 11)
                    .min(lines.len())
                    .min(enclosing_function_end(lines, line_idx));
                let start = (line_idx + 1).min(end);
                let has_state_change = lines[start..end].iter().any(|(_, l)| {
                    let trimmed = l.trim();
                    // Skip comments, closing braces, local var declarations
                    if trimmed.starts_with("//") || trimmed == "}" || trimmed.is_empty() {
                        return false;
                    }
                    if l.contains("memory") || l.contains("calldata") {
                        return false;
                    }
                    // `uint256 tokenId = tokenIds[i];` declares a local; it writes no state.
                    if RE_TYPED_LOCAL_DECL.is_match(l) {
                        return false;
                    }
                    // A loop header's `uint256 i = 0` / `++i` is its counter, not state.
                    if trimmed.starts_with("for (") || trimmed.starts_with("for(") {
                        return false;
                    }
                    RE_STATE_MOD.is_match(l)
                });
                if !has_state_change {
                    return false;
                }
                true
            }

            VulnerabilityCategory::ProxyAdminVulnerability
            | VulnerabilityCategory::UnprotectedProxyUpgrade => {
                // Don't report if the UUPS hook that governs THIS contract is guarded.
                // Previously: `_authorizeUpgrade` anywhere + `onlyOwner` anywhere, or the
                // mere words "UUPSUpgradeable"/"TransparentUpgradeableProxy" anywhere --
                // which excused an empty `_authorizeUpgrade(address) internal override {}`
                // (the canonical UUPS bug) as long as the file was otherwise well guarded.
                //
                // The third argument is `non_authorizing`: the names that are NEVER
                // evidence of authorization. Passing `known_modifiers` (the names that
                // COUNT as access control) inverted it, so a resolved `onlyOwner` /
                // `onlyRole` / `restricted` disqualified itself and a genuinely guarded
                // hook was never credited.
                if code_content.contains("_authorizeUpgrade")
                    && crate::false_positive_filter::authorize_upgrade_is_guarded(
                        local_index(scan_context, code_content),
                        line_idx + 1,
                        &scan_context.non_access_modifiers,
                    )
                {
                    return false;
                }
                // The Transparent pattern keeps upgrade authority in the proxy's admin, so
                // the proxy contract itself legitimately exposes no guarded function. Scoped
                // to the contract that IS (or extends) the proxy, not to a file mentioning it.
                if code_content.contains("TransparentUpgradeableProxy")
                    && local_index(scan_context, code_content)
                        .contract_scope(line_idx + 1)
                        .contains("TransparentUpgradeableProxy")
                {
                    return false;
                }
                // Don't report if function has access control. `known_modifiers` already
                // holds every in-file modifier name (plus the resolved inherited ones);
                // re-extracting them here stripped the whole file once per match.
                if line.contains("function")
                    && self.has_access_control_modifier(
                        line,
                        &scan_context.known_modifiers,
                        &scan_context.non_access_modifiers,
                        scan_context.inherited.as_deref(),
                    )
                {
                    return false;
                }
                true
            }

            VulnerabilityCategory::MissingEmergencyStop => {
                // Pausable must be THIS contract's, in code: the word in a comment, or a
                // paused neighbour in the same file, is not an emergency stop here.
                let scope = local_index(scan_context, code_content).contract_scope(line_idx + 1);
                if scope.contains("Pausable") || scope.contains("whenNotPaused") {
                    return false;
                }
                // Don't report if function has whenNotPaused modifier
                if line.contains("whenNotPaused") {
                    return false;
                }
                true
            }

            VulnerabilityCategory::SignatureReplay
            | VulnerabilityCategory::SignatureVulnerabilities => {
                // OpenZeppelin ECDSA / SignatureChecker fix malleability for code that
                // recovers THROUGH them. `uses_safe_signature_library` ("ECDSA.recover
                // appears in the file") used to drop every SignatureReplay and
                // SignatureVulnerabilities match in the file -- including a raw
                // `ecrecover` beside the import, replay findings and `abi.encodePacked`
                // collisions, none of which the library addresses. It now excuses only a
                // malleability match that is not itself a raw `ecrecover`, in a function
                // that recovers through the library.
                if scan_context.uses_safe_signature_library
                    && rule_title.is_some_and(|t| t.contains("Malleab"))
                    && !line.contains("ecrecover")
                {
                    let evidence =
                        local_index(scan_context, code_content).local_evidence(line_idx + 1);
                    let reachable = evidence.reachable_code();
                    if reachable.contains("ECDSA.recover")
                        || reachable.contains("ECDSA.tryRecover")
                        || reachable.contains("SignatureChecker.")
                    {
                        return false;
                    }
                }
                // Malleability is mitigated by exactly one thing: rejecting the upper half
                // of the curve order, `s > 0x7FFF...20A0`. When that comparison sits in the
                // same function as the `ecrecover`, the call is the hardened primitive
                // itself (OpenZeppelin `ECDSA.tryRecover`, solady, or a hand-rolled
                // equivalent) and reporting it as malleable is wrong by construction.
                // Function-scoped and read from comment-stripped lines, so neither a check
                // in an unrelated function nor the constant quoted in prose counts.
                if rule_title == Some("Signature Malleability Vulnerability") {
                    if let Some((start, end)) = enclosing_function_range(lines, line_idx) {
                        let has_low_s_check = lines[start..end].iter().any(|(_, l)| {
                            let code = l.split("//").next().unwrap_or("").to_ascii_uppercase();
                            code.contains(SECP256K1_HALF_ORDER)
                                && (code.contains('>') || code.contains('<'))
                        });
                        if has_low_s_check {
                            return false;
                        }
                    }
                }
                true
            }

            VulnerabilityCategory::LowLevelCalls => {
                // Don't suppress return bomb findings (they specifically flag captured data)
                if let Some(title) = rule_title {
                    if title.contains("Return Bomb") {
                        return true;
                    }
                }
                // Don't report unchecked calls if the call result is captured/checked
                if line.contains("(bool") || line.contains("success") || line.contains("require(") {
                    return false;
                }
                true
            }

            VulnerabilityCategory::InputValidationFailure => {
                // `address(this).code.length == 0` inspects the contract's OWN code to
                // detect constructor-time execution (OZ Initializable) — an attacker
                // cannot bypass a self-check, so the construction-bypass rule is moot.
                if let Some(title) = rule_title {
                    if title.contains("Contract Check Bypassable") && line.contains("address(this)")
                    {
                        return false;
                    }
                }
                // Don't report if function is internal/private
                if self.is_internal_or_private(line) {
                    return false;
                }
                // Don't report if function is view/pure
                if self.is_view_or_pure_function(line) {
                    return false;
                }
                // FP-4: Suppress "Array Parameter" if length validation exists nearby
                if let Some(title) = rule_title {
                    if title.contains("Array Parameter") {
                        let end = (line_idx + 16)
                            .min(lines.len())
                            .min(enclosing_function_end(lines, line_idx));
                        let has_length_check = lines[line_idx..end].iter().any(|(_, l)| {
                            l.contains(".length")
                                && (l.contains("require")
                                    || l.contains("if ")
                                    || l.contains(">")
                                    || l.contains("<")
                                    || l.contains("<="))
                        });
                        if has_length_check {
                            return false;
                        }
                    }
                }
                true
            }

            VulnerabilityCategory::MetaTransactionVulnerability
            | VulnerabilityCategory::TrustedForwarderBypass => {
                // Don't report if using OpenZeppelin's Context/ERC2771Context properly
                if scan_context.uses_openzeppelin && code_content.contains("ERC2771Context") {
                    return false;
                }
                true
            }

            VulnerabilityCategory::StateVariable => {
                // "Storage Collision in Upgradeable Contracts" matches the bare declaration
                // `contract X is ... Initializable` -- i.e. "this contract is upgradeable",
                // which is a design choice, not a defect. A layout-collision risk needs
                // storage that can actually collide, so require the evidence:
                if rule_title == Some("Storage Collision in Upgradeable Contracts") {
                    // Both facts are read from THIS contract's brace-matched body, in code
                    // (comments stripped per line), so that neither a neighbouring
                    // contract's gap nor a comment that merely mentions `__gap` counts.
                    let (has_sequential_state, has_gap) =
                        crate::false_positive_filter::contract_storage_facts(
                            lines.iter().skip(line_idx).map(|(_, l)| *l),
                        );
                    // No sequential state of its own: nothing to collide. This is also
                    // what excuses ERC-7201 namespaced storage (OpenZeppelin v5
                    // upgradeable) -- such a contract declares only a struct type, a
                    // constant slot and an accessor, none of which occupies a slot. A
                    // contract that MIXES namespaced and plain state is still reported.
                    if !has_sequential_state {
                        return false;
                    }
                    // Reserved gap: the layout is already being managed.
                    if has_gap {
                        return false;
                    }
                }
                true
            }

            VulnerabilityCategory::MissingStorageGap => {
                // Only report if contract doesn't already have __gap -- in code. Matching
                // the raw source let a comment mentioning `__gap` silence the finding.
                if scan_context.has_storage_gap_in_code {
                    return false;
                }
                // Don't report for non-upgradeable contracts
                if !code_content.contains("Upgradeable") && !code_content.contains("Initializable")
                {
                    return false;
                }
                true
            }

            VulnerabilityCategory::UninitializedImplementation
            | VulnerabilityCategory::DoubleInitialization => {
                // `_disableInitializers()` must be called by THIS contract (in code), not
                // merely named somewhere in the file or in a comment. It fixes an
                // UNINITIALIZED IMPLEMENTATION only: it locks the implementation's own
                // storage, while the proxy's `initialize` stays callable, so it is no
                // answer to double initialization.
                if matches!(category, VulnerabilityCategory::UninitializedImplementation)
                    && local_index(scan_context, code_content)
                        .contract_scope(line_idx + 1)
                        .contains("_disableInitializers()")
                {
                    return false;
                }
                // Don't report if an initializer guard is on the function -- as a
                // modifier, judged on the whole signature. The raw line test accepted
                // `external /* initializer */` and a parameter named `initializerKeeper`.
                let signature: String = lines[line_idx..]
                    .iter()
                    .take(12)
                    .map(|(_, l)| *l)
                    .scan(false, |done, l| {
                        if *done {
                            return None;
                        }
                        *done = l.contains('{') || l.contains(';');
                        Some(l)
                    })
                    .collect::<Vec<_>>()
                    .join(" ");
                if crate::advanced_analysis::initializer_guard_in_signature(&signature) {
                    // For DoubleInitialization, the modifier IS the fix
                    if matches!(category, VulnerabilityCategory::DoubleInitialization) {
                        return false;
                    }
                }
                true
            }

            VulnerabilityCategory::SelfdestructDeprecation => {
                // Don't report in test/mock contracts
                if self.is_test_contract(code_content) {
                    return false;
                }
                true
            }

            VulnerabilityCategory::MissingSwapDeadline => {
                // Don't report if function body contains deadline check
                let end = (line_idx + 20)
                    .min(lines.len())
                    .min(enclosing_function_end(lines, line_idx));
                let has_deadline = lines[line_idx..end].iter().any(|(_, l)| {
                    l.contains("deadline")
                        || l.contains("Deadline")
                        || l.contains("block.timestamp")
                });
                if has_deadline {
                    return false;
                }
                true
            }

            VulnerabilityCategory::UnsafeTransferGas => {
                // Don't report in test/mock contracts
                if self.is_test_contract(code_content) {
                    return false;
                }
                // Don't report ERC20 .transfer(to, amount) - only ETH .transfer(amount)
                // ERC20 transfers have 2 args: .transfer(address, uint256)
                if line.contains(",") {
                    return false;
                }
                true
            }

            VulnerabilityCategory::HardcodedGasAmount => {
                // Don't report if gas amount is a variable
                if line.contains("gas: gasleft()") || line.contains("gas: _gas") {
                    return false;
                }
                true
            }

            VulnerabilityCategory::MissingEvents => {
                // Check if the function body contains an emit statement
                let end = (line_idx + 30)
                    .min(lines.len())
                    .min(enclosing_function_end(lines, line_idx));
                let has_emit = lines[line_idx..end]
                    .iter()
                    .any(|(_, l)| l.trim().starts_with("emit ") || l.contains("emit "));
                if has_emit {
                    return false;
                }
                // Don't report view/pure functions
                if self.is_view_or_pure_function(line) {
                    return false;
                }
                // Don't report internal/private functions
                if self.is_internal_or_private(line) {
                    return false;
                }
                true
            }

            // --- v0.7.0 context-aware filtering for new categories ---
            VulnerabilityCategory::TransientStorageGasReentrancy => {
                // Only report if contract actually uses transient storage
                code_content.contains("tstore")
                    || code_content.contains("tload")
                    || code_content.contains("TSTORE")
                    || code_content.contains("TLOAD")
                    || code_content.contains("transient")
            }

            VulnerabilityCategory::EIP7702TxOriginBypass => {
                // Only report if contract uses tx.origin == msg.sender
                code_content.contains("tx.origin") && code_content.contains("msg.sender")
            }

            VulnerabilityCategory::ReadOnlyReentrancy => {
                // Skip if THIS contract (or an in-file base) uses a reentrancy guard. A view
                // function cannot carry `nonReentrant`; its readers are protected by the
                // guard on the contract's state-changing functions -- a contract-level
                // fact, but not a file-level one.
                if self.has_reentrancy_guard(code_content) {
                    let scope =
                        local_index(scan_context, code_content).contract_scope(line_idx + 1);
                    if self.has_reentrancy_guard(&scope) {
                        return false;
                    }
                }
                true
            }

            VulnerabilityCategory::IsContractPostPectra => {
                // Skip if not used for access control (just a utility check)
                if !line.contains("require") && !line.contains("if") && !line.contains("revert") {
                    return false;
                }
                true
            }

            VulnerabilityCategory::RandomnessVulnerabilities => {
                // Suppress block.timestamp % N when used for time period calculations.
                // "block.timestamp % 7 days" is computing elapsed time in a week, not randomness.
                let time_units = ["days", "hours", "minutes", "seconds", "weeks"];
                if time_units.iter().any(|u| line.contains(u)) {
                    return false;
                }
                // Also suppress if the context shows time calculation patterns
                if line.contains("elapsed")
                    || line.contains("period")
                    || line.contains("duration")
                    || line.contains("interval")
                    || line.contains("revenue")
                    || line.contains("reward")
                {
                    return false;
                }
                true
            }

            VulnerabilityCategory::MissingReturnValue => {
                // Suppress "Conditional Without Return" for functions with named return variables.
                // Solidity auto-returns named return vars, so `returns (uint256 shares)` doesn't
                // need explicit `return` statements — the variable is returned automatically.
                // Check if the returns clause has named parameters (type + name, not just type).
                if RE_NAMED_RETURN.is_match(line) || RE_NAMED_RETURN.is_match(code_content) {
                    // Check within 5 lines of match start for named returns
                    let start = line_idx.saturating_sub(5);
                    let end = (line_idx + 5)
                        .min(lines.len())
                        .min(enclosing_function_end(lines, line_idx));
                    let context: String = lines[start..end]
                        .iter()
                        .map(|(_, l)| *l)
                        .collect::<Vec<_>>()
                        .join("\n");
                    if RE_NAMED_RETURN.is_match(&context) {
                        return false;
                    }
                }
                true
            }

            // 41S-090 / 41S-091 / 41S-092: smart-account execution surface. These fire
            // on a function signature (installModule/execute/executeFromExecutor); the
            // vulnerability is the ABSENCE of a caller restriction. Suppress when the
            // signature line or the opening lines of the body carry an access-control
            // signal (modifier, self check, or an installed-module gate).
            VulnerabilityCategory::ERC7579UnprotectedModule
            | VulnerabilityCategory::ERC7821UnprotectedExecute
            | VulnerabilityCategory::ERC7579UnrestrictedExecutor => {
                // Signature + up to 8 following lines (modifiers may wrap; guards are
                // usually the first statements of the body). Skip comment lines so an
                // explanatory comment (e.g. "// only callable by entryPoint") cannot
                // masquerade as a real access-control guard.
                let end = (line_idx + 8)
                    .min(lines.len())
                    .min(enclosing_function_end(lines, line_idx));
                let window: String = (line_idx..end)
                    .filter(|&i| {
                        !scan_context
                            .line_states
                            .get(i)
                            .is_some_and(|s| s.is_comment || s.is_in_block_comment)
                    })
                    .map(|i| lines[i].1)
                    .collect::<Vec<_>>()
                    .join("\n");
                let auth_signals = [
                    "onlyEntryPointOrSelf",
                    "onlyEntryPoint",
                    "_onlyEntryPointOrSelf",
                    "requireFromEntryPoint",
                    "onlyExecutorModule",
                    "onlyInstalledModule",
                    "onlyModule",
                    "isModuleInstalled",
                    "onlyOwner",
                    "onlyAuthorized",
                    "onlySelf",
                    "_checkAccess",
                    "_authorizeExecute",
                    "address(this)", // require(msg.sender == address(this)) / entryPoint idiom
                    "entryPoint()",
                    "_entryPoint",
                ];
                if auth_signals.iter().any(|sig| window.contains(sig)) {
                    return false;
                }
                true
            }

            // 41S-086 / 41S-088 are multiline rules; their whole-file context
            // guards live in `multiline_category_suppressed`, not here.
            _ => true, // Report all other categories by default
        }
    }

    /// Apply a multiline regex rule against the entire file content.
    /// Used for patterns that span multiple lines (e.g., state changes after external calls).
    /// Content-level suppression for multiline rules. The line-based
    /// `should_report_vulnerability_with_title` filter never sees multiline
    /// matches, so category guards that depend only on whole-file context live
    /// here. Returns `true` when the whole rule should be skipped for this file.
    fn multiline_category_suppressed(
        category: &crate::vulnerabilities::VulnerabilityCategory,
        content: &str,
    ) -> bool {
        use crate::vulnerabilities::VulnerabilityCategory;
        match category {
            // 41S-086: mitigated by ERC-7201 namespaced storage.
            VulnerabilityCategory::EIP7702DelegateStorageCollision => {
                content.contains("erc7201:") || content.contains("@custom:storage-location")
            }
            // 41S-088: mitigated by binding originData to a verified orderId or
            // tracking filled orders. These are precise idioms; a bare `require`
            // elsewhere in the file is not evidence the fill path is guarded.
            VulnerabilityCategory::ERC7683UnvalidatedFill => {
                content.contains("keccak256(originData")
                    || content.contains("keccak256(abi.encode(orderId")
                    || content.contains("filledOrders")
                    || content.contains("orderStatus")
                    || content.contains("usedOrders")
            }
            _ => false,
        }
    }

    /// Apply a multiline rule to the comment-stripped source.
    ///
    /// Multiline findings now go through the same context-aware layer-1 filter as
    /// single-line ones. Previously they bypassed it entirely and relied only on
    /// `multiline_category_suppressed`, which covers just two categories — so 30-odd
    /// multiline rules in categories the filter *does* suppress (ArithmeticIssues,
    /// AccessControl, DelegateCalls, RoleBasedAccessControl, UnsafeExternalCalls, …)
    /// never saw the SafeMath / Solidity-0.8 / `nonReentrant` / access-modifier
    /// suppressions that their single-line counterparts did.
    fn scan_multiline_pattern(
        &self,
        content: &str,
        raw_content: &str,
        lines: &[ParsedLine<'_>],
        scan_context: &ScanContext,
        rule: &VulnerabilityRule,
    ) -> Vec<Vulnerability> {
        let mut vulnerabilities = Vec::new();

        // Suppression consults the raw (un-stripped) source so mitigations that
        // live in NatSpec annotations (e.g. @custom:storage-location) are visible.
        if Self::multiline_category_suppressed(&rule.category, raw_content) {
            return vulnerabilities;
        }

        for mat in rule.pattern.find_iter(content) {
            // Find the line number where this match starts
            let match_start = mat.start();
            let match_end = mat.end();
            let lines_before = content[..match_start].matches('\n').count();
            let line_number = lines_before + 1;

            // Calculate end line number for multi-line matches
            let lines_in_match = content[match_start..match_end].matches('\n').count();
            let end_line_number = line_number + lines_in_match;

            // Get the matched text and clean it up
            let matched_text = mat.as_str();
            let code_snippet = matched_text
                .lines()
                .next()
                .unwrap_or(matched_text)
                .trim()
                .to_string();

            // Same context-aware filtering the single-line path applies, anchored at
            // the line where the match begins.
            let idx = line_number.saturating_sub(1);
            if idx < lines.len()
                && !self.should_report_vulnerability_with_title(
                    &rule.category,
                    Some(&rule.title),
                    MatchSite {
                        line: &code_snippet,
                        code_content: content, // already the comment-stripped view
                        lines,
                        line_idx: idx,
                        scan_context,
                    },
                )
            {
                continue;
            }

            // Extract context
            let (context_before, context_after) =
                Vulnerability::extract_context(content, line_number, 2);

            let mut vulnerability = Vulnerability::new(
                rule.severity.clone(),
                rule.category.clone(),
                rule.title.clone(),
                rule.description.clone(),
                line_number,
                code_snippet,
                rule.recommendation.clone(),
            )
            .with_context(context_before, context_after);

            // Set end line if it spans multiple lines
            if end_line_number > line_number {
                vulnerability = vulnerability.with_end_line(end_line_number);
            }

            // Provenance for the rule-liveness sweep: which catalogue rule this finding
            // came from, which its title alone cannot say.
            vulnerability.rule_id = rule.id.clone();

            vulnerabilities.push(vulnerability);
        }

        vulnerabilities
    }
}

/// Per-file inputs shared by all single-line rules. Built once per scanned file.
struct LineScanInputs<'a> {
    /// The whole comment-stripped file that `stripped_lines` was split from.
    stripped_content: &'a str,
    /// `skip_line[idx]` is true when line `idx` is a comment line or a body-less
    /// interface/abstract signature — exactly the two per-line skips
    /// `scan_line_patterns` used to evaluate once per (rule, line) pair.
    skip_line: Vec<bool>,
    /// The whole-file prefilter is only sound when every line's match target is a line
    /// of `stripped_content`, i.e. when `scan_line_patterns` never falls back to the raw
    /// line because `stripped_lines` is shorter than `lines`.
    prefilter_usable: bool,
}

impl<'a> LineScanInputs<'a> {
    fn new(
        scanner: &ContractScanner,
        stripped_content: &'a str,
        lines: &[ParsedLine<'_>],
        stripped_lines: &[&str],
        scan_context: &ScanContext,
    ) -> Self {
        // "Is this line a comment?" is answered by the STRIPPED view (`line_states`), not by
        // a raw-prefix test. The prefix test also treated any continuation line beginning
        // with `*` as a comment, so the second line of
        //     uint256 r = seed
        //         * uint256(keccak256(abi.encodePacked(block.timestamp)));
        // was invisible to every single-line rule.
        let _ = scanner;
        let skip_line = (0..lines.len())
            .map(|idx| {
                scan_context.line_states[idx].is_comment
                    || scan_context.line_states[idx].is_signature_only
            })
            .collect();
        Self {
            stripped_content,
            skip_line,
            prefilter_usable: stripped_lines.len() >= lines.len(),
        }
    }
}

/// True when `pattern` contains no text or line anchor (`^`, `$`, `\A`, `\z`) outside a
/// character class. Memoized per thread by pattern string.
///
/// Why this makes the whole-file prefilter exact: the `regex` crate has no look-around,
/// so the only constructs whose result depends on text *outside* the matched span are
/// anchors and word-boundary assertions. A line produced by `str::lines()` is bordered
/// in the full text by `\n`, `\r` or the text edge — all non-word characters, exactly
/// like the edges of the standalone line — so every word-boundary assertion evaluates
/// the same in both. With anchors excluded, any match on a standalone line is therefore
/// also a match at the same position in the full text. The scan errs on the side of
/// reporting an anchor, which merely disables the prefilter for that rule.
fn pattern_is_anchor_free(pattern: &str) -> bool {
    thread_local! {
        static MEMO: std::cell::RefCell<HashMap<String, bool>> =
            std::cell::RefCell::new(HashMap::new());
    }
    MEMO.with(|memo| {
        if let Some(&known) = memo.borrow().get(pattern) {
            return known;
        }
        let computed = compute_anchor_free(pattern);
        memo.borrow_mut().insert(pattern.to_string(), computed);
        computed
    })
}

fn compute_anchor_free(pattern: &str) -> bool {
    // Verbose mode (`(?x)`, `(?ix:` ...) allows `#` comments that could hide anything
    // from this lightweight scan; treat such patterns as anchored.
    let mut rest = pattern;
    while let Some(pos) = rest.find("(?") {
        rest = &rest[pos + 2..];
        let flags_end = rest
            .find(|c: char| !(c.is_ascii_alphabetic() || c == '-'))
            .unwrap_or(rest.len());
        if rest[..flags_end].contains('x') {
            return false;
        }
    }

    let mut class_depth = 0usize;
    // True right after a class opener (`[` or `[^`): a `]` there is a literal, not the
    // class terminator.
    let mut at_class_start = false;
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        let was_class_start = at_class_start;
        at_class_start = false;
        match c {
            '\\' => {
                // `\A` / `\z` are text anchors. `\Z` is not valid in this flavour but is
                // treated as an anchor anyway to stay conservative.
                if matches!(chars.next(), Some('A') | Some('z') | Some('Z')) && class_depth == 0 {
                    return false;
                }
            }
            '[' => {
                class_depth += 1;
                at_class_start = true;
                if chars.peek() == Some(&'^') {
                    chars.next();
                }
            }
            ']' if class_depth > 0 && !was_class_start => class_depth -= 1,
            '^' | '$' if class_depth == 0 => return false,
            _ => {}
        }
    }
    // An unterminated class means this scan mis-tracked the pattern: be conservative.
    class_depth == 0
}

#[cfg(test)]
mod line_prefilter_tests {
    use super::compute_anchor_free;

    #[test]
    fn detects_anchors_outside_classes_only() {
        assert!(compute_anchor_free(r"function\s+swap\w*\s*\([^)]*\)"));
        assert!(compute_anchor_free(r"[^$]+\$\^"));
        assert!(compute_anchor_free(r"[]^$]x[^]$]y[[:alpha:]^]z"));
        assert!(compute_anchor_free(r"a[b&&[^c$]]d\bfoo\B"));
        assert!(!compute_anchor_free(r"^\s*function"));
        assert!(!compute_anchor_free(r"return;$"));
        assert!(!compute_anchor_free(r"(?m)^pragma"));
        assert!(!compute_anchor_free(r"\Afoo"));
        assert!(!compute_anchor_free(r"foo\z"));
        assert!(!compute_anchor_free(r"[a-z]+$"));
        assert!(!compute_anchor_free(r"(?x) foo # [ \n ^bar"));
        assert!(!compute_anchor_free(r"(?i-x)foo")); // conservative: mentions x
        assert!(compute_anchor_free(r"\\A\[\^"));
    }

    /// The property the prefilter relies on, checked for every shipped single-line
    /// rule against every line of the repository's test contracts: if a rule's
    /// pattern is judged anchor-free and matches a line on its own, it must also
    /// match the whole text that line came from.
    #[test]
    fn anchor_free_line_match_implies_whole_file_match() {
        use crate::parser::CompilerVersion;
        let mut rules = crate::vulnerabilities::create_vulnerability_rules();
        for v in [
            CompilerVersion::V04,
            CompilerVersion::V05,
            CompilerVersion::V06,
            CompilerVersion::V07,
            CompilerVersion::V08,
        ] {
            rules.extend(crate::vulnerabilities::create_version_specific_rules(&v));
        }
        let rules: Vec<_> = rules
            .into_iter()
            .filter(|r| !r.multiline && compute_anchor_free(r.pattern.as_str()))
            .collect();
        assert!(!rules.is_empty());

        let mut files = Vec::new();
        for dir in [
            "tests/contracts",
            "tests/corpus/vuln",
            "tests/corpus/clean",
            "test_contracts",
        ] {
            let Ok(entries) = std::fs::read_dir(dir) else {
                continue;
            };
            for e in entries.flatten() {
                if e.path().extension().is_some_and(|x| x == "sol") {
                    files.push(e.path());
                }
            }
        }
        assert!(!files.is_empty());
        for path in files {
            let raw = std::fs::read_to_string(&path).unwrap();
            // Exercise both line-ending conventions.
            for text in [raw.clone(), raw.replace('\n', "\r\n")] {
                let stripped = super::ContractScanner::strip_comments(&text);
                for rule in &rules {
                    let any_line = stripped.lines().any(|l| rule.pattern.is_match(l));
                    if any_line {
                        assert!(
                            rule.pattern.is_match(&stripped),
                            "prefilter unsound for rule {:?} on {}",
                            rule.title,
                            path.display()
                        );
                    }
                }
            }
        }
    }
}

/// Rule liveness: every declared detection rule must fire on something.
///
/// `scripts/benchmark.sh` compares *finding counts* against a committed baseline, so it
/// can only see regressions in what the scanner already detects. A rule that fires on
/// nothing changes no count anywhere, meets no `// EXPECT:` marker (those assert a
/// CATEGORY, which some other rule almost always still produces), and is therefore
/// indistinguishable from a clean codebase. Eleven rules reached v0.14.0 in exactly that
/// state — a regex that could never match, a category whose filter always suppressed it,
/// a guard that treated the rule's own premise as its excuse.
///
/// This module closes that hole: it scans the repository's Solidity fixtures, records
/// every finding title actually emitted, and requires each title the catalogue declares
/// to appear — or to be listed in [`UNEXERCISED_RULES`] with a reason. Both directions
/// are asserted, so the allowlist cannot silently rot either.
#[cfg(test)]
mod rule_liveness_tests {
    use crate::parser::CompilerVersion;
    use crate::vulnerabilities::{
        create_version_specific_rules, create_vulnerability_rules, RuleId,
    };
    use rayon::prelude::*;
    use std::collections::{BTreeMap, HashSet};
    use std::path::PathBuf;

    /// Directories walked (recursively) for the liveness sweep. Everything Solidity that
    /// ships in the repository, so a rule only lands on the allowlist when *no* fixture
    /// anywhere exercises it.
    const FIXTURE_ROOTS: &[&str] = &[
        "tests/corpus/vuln",
        "tests/corpus/clean",
        "tests/contracts",
        "test_contracts",
    ];

    /// Sanity floors. A refactor that moves the fixtures or empties the catalogue would
    /// otherwise turn this test into a no-op (or into 144 spurious failures) instead of
    /// saying what actually broke.
    const MIN_FIXTURES: usize = 150;
    const MIN_DECLARED_RULES: usize = 100;

    /// Rules that are declared but currently fire on nothing in the fixture corpus, each
    /// with the reason it is acceptable. **This list is reviewed, not inherited**: an
    /// entry here is a rule nothing guards, so every line is a standing invitation to
    /// write a fixture and delete it.
    ///
    /// Two rules govern edits:
    ///
    /// - Adding an entry requires a reason that distinguishes "the corpus lacks this
    ///   shape" from "the rule cannot fire". The second is a bug — fix the rule instead.
    /// - Removing an entry is mandatory the moment the rule starts firing. The test
    ///   fails on a listed rule that fires, so the list cannot accumulate stale excuses.
    ///
    /// `// pending: pre-0.8 corpus` marks entries expected to disappear as pre-0.8
    /// fixtures land; they are gated to compiler versions the corpus barely contains.
    const UNEXERCISED_RULES: &[(&str, &str)] = &[
        // --- Shadowed: the shape IS in the corpus, but a sibling finding always wins ---
        // These fire and are then merged away or filtered. Each is a candidate for
        // deletion in its own right: a rule that a better sibling always outranks is a
        // rule that never reaches a user.
        (
            "Critical Function Missing Role Check",
            "merged into the AccessControl 'authorization' dedup group behind \
             `Missing Access Control on State-Changing Function`, which matches the same line",
        ),
        (
            "Critical: setPassword Missing Access Control",
            "pattern is hardcoded to one contest contract's identifiers (`setPassword`/`s_password`) \
             and the generic missing-access-control finding dedups it away where they do appear",
        ),
        (
            "Custom Safe Shift Implementation (Cetus Pattern)",
            "the only corpus match is a `pure` helper with no unchecked shift, which the \
             UncheckedMathOperation filter exempts",
        ),
        (
            "Default Admin Role Auto-Assignment",
            "Info-severity note deduped behind `Constructor Role Assignment to Deployer`, \
             which reports the same `_grantRole(DEFAULT_ADMIN_ROLE, msg.sender)` line",
        ),
        (
            "ERC-777 Callback Hook Implemented (dForce Attack Pattern)",
            "receiver-callback dedup cluster: `[EIP-777] ERC-777 Reentrancy via tokensReceived Hook` \
             reports the same declaration",
        ),
        (
            "Potential Division by Zero",
            "ArithmeticIssues is dropped on 0.8+ as an overflow claim the compiler already handles; \
             `Division Without Zero Check in <fn>` (LogicError) carries the finding instead",
        ),
        (
            "Potentially Uninitialized Implementation",
            "the only corpus `initialize(...) initializer` functions are the guard fixtures under \
             tests/contracts/false_positives, written to be exempt",
        ),
        (
            "Proxy Upgrade Function Detected",
            "presence-only rule: every corpus `upgrade*` function carries an access-control \
             modifier, which the AccessControl context filter exempts",
        ),
        (
            "Role Admin Hierarchy Setup",
            "Medium presence-only note on a `_setRoleAdmin` line; the rule itself fires, but \
             the one corpus file carrying the shape also reports `Constructor Role Assignment \
             to Deployer`, which dedups this away",
        ),
        (
            "Single-Step Ownership Transfer",
            "every corpus `transferOwnership` is OpenZeppelin `Ownable`/`Ownable2Step` shaped, \
             which the AccessControl filter exempts",
        ),
        (
            "Unchecked External Call",
            "deduped behind `Unchecked Low-Level Call`, which reports the same `x.call(data);` line \
             under both UncheckedReturnValues and LowLevelCalls",
        ),
        (
            "Unprotected Add Liquidity Function",
            "superseded on the same function by `Missing Slippage Protection in addLiquidity()` and \
             `First Depositor Attack Vector`",
        ),
        (
            "Unprotected Initialize Function",
            "merged into the AccessControl 'authorization' group behind \
             `Unprotected Initializer Function` and `Missing Initializer Modifier`",
        ),
        (
            "Unprotected Proxy Admin Function (Aevo Pattern)",
            "deduped behind `Unprotected Critical Function: transferOwnership` on the same line",
        ),
        (
            "Unprotected Selfdestruct",
            "selfdestruct dedup cluster: `Unprotected Critical Function: <fn>` and \
             `Deprecated selfdestruct Usage (EIP-6780)` both outrank it",
        ),
        (
            "Unsafe Integer Downcast",
            "the only corpus downcasts are the deliberately-safe ones in \
             tests/contracts/rules/dead_precision_downcast_safe_08.sol, which the \
             SafeCast/view/literal filter exempts",
        ),
        // --- Corpus gap: no fixture contains the shape the pattern requires ---
        // Write one and delete the entry. The described shape is what the fixture needs.
        (
            "Assembly Delegatecall",
            "no fixture puts a `delegatecall` inside an `assembly { ... }` block",
        ),
        (
            "Bad Pseudo-Random Number Generation",
            "no fixture assigns `uint x = uint(... block.<field> ...) %` -- corpus PRNG cases use \
             the keccak256 form another rule covers",
        ),
        (
            "Balance Division Without Remainder Check",
            "no fixture divides a bare `balance` by a variable and ends the statement there",
        ),
        (
            "Block Number Based Randomness",
            "no fixture uses `block.number %` or `block.number ^` (the keccak form is \
             `Weak Randomness Source`)",
        ),
        (
            "Conditional Delegatecall",
            "no fixture puts a `delegatecall` inside an `if (...) { ... }` body",
        ),
        (
            "Custom Signature Verification Function (Wormhole Pattern)",
            "no fixture declares a `verify*Signature*` function",
        ),
        (
            "Delegatecall with Calldata",
            "no fixture passes `calldata` directly into `delegatecall(...)`",
        ),
        (
            "Delegatecall with Stored Address",
            "no fixture delegatecalls through an identifier ending in `Address`",
        ),
        (
            "Delegatecall with User-Controlled Address",
            "no fixture writes `.delegatecall(... msg.sender ...)` on one line",
        ),
        // pending: pre-0.8 corpus
        (
            "Deprecated Function Usage",
            "no fixture calls `.callcode`, `.sha3` or `.suicide`; these are pre-0.5 spellings \
             that a 0.4-era fixture would exercise",
        ),
        (
            "Documentation Parameter Mismatch",
            "no fixture has a NatSpec `@param` tag within 300 characters of a zero-argument function",
        ),
        (
            "ECDSA.recover Usage Detected",
            "fixtures use raw `ecrecover`; none calls OpenZeppelin `ECDSA.recover(...)` as a bare \
             statement",
        ),
        (
            "ERC-4337 Paymaster Validation",
            "no fixture declares `validatePaymasterUserOp`",
        ),
        (
            "Financial Division Without Remainder Handling",
            "pattern is the literal `participant_payout_amount = balance / valid_submissions` from \
             one audit-contest contract, so nothing else can ever match it -- delete or generalise",
        ),
        (
            "Flash Loan Price Manipulation Vector",
            "no fixture pairs `getReserves()` with a lowercase `price` on one line, divides \
             `reserveN / reserveN`, or writes `tokenN.balanceOf ... price`",
        ),
        (
            "Governance Execution Without Timelock",
            "no fixture declares an `execute*` function taking `proposalId` with `external` on the \
             same line",
        ),
        (
            "MEV-Exposed Rebalance/Harvest",
            "no fixture declares an external `rebalance`/`harvest`/`compound`/`skim`/`rebase` \
             function",
        ),
        (
            "Manual Remainder Calculation",
            "no fixture declares `uint256 remainder = x - (...)`",
        ),
        (
            "Payout Calculation Precision Loss",
            "no fixture assigns `payout... = ... address(this).balance / ...`",
        ),
        (
            "Permit2 Unlimited Allowance",
            "no fixture calls `permit2.approve(..., type(uint160).max)`",
        ),
        (
            "Potential Reward Calculation Logic Error",
            "no fixture has a `reward* = a * b / c *` multiply-divide-multiply chain",
        ),
        (
            "Potential Storage to Memory Copy",
            "no fixture assigns a storage array to a `T[] memory` local in a single statement",
        ),
        (
            "Precision Loss in Pricing Calculation",
            "no fixture has a `price`/`value`/`amount` assignment of the form `a / b * c`",
        ),
        (
            "Proxy Function with Delegatecall",
            "no fixture declares a function whose name contains `proxy` with a `delegatecall` in \
             its first 400 characters",
        ),
        (
            "Quadratic Loop Over Dynamic Array (DoS)",
            "no fixture nests two `.length`-bounded `for` loops (the Puppy Raffle duplicate check \
             is the canonical shape)",
        ),
        (
            "Remainder Transfer to msg.sender",
            "pattern requires a local literally named `remainder` in \
             `msg.sender.call{value: remainder}` -- one contest contract's spelling, not a shape",
        ),
        (
            "Reward Calculation Based on Balance",
            "no fixture multiplies `balanceOf(msg.sender)` by a reward or fee term",
        ),
        (
            "Role Management Function Without Access Control",
            "no fixture declares its own external `grant`/`revoke`/`renounce`*`Role` function body \
             (fixtures call OpenZeppelin's)",
        ),
        (
            "Role-Based Function with External Call",
            "no fixture has `onlyRole(...)` within 400 characters of a `.call{value:`",
        ),
        (
            "State Variable Shadowing",
            "pattern only catches a parameter literally named `totalSupply`; no fixture has one, \
             and the rule's title promises far more than the pattern delivers",
        ),
        (
            "Submission Function Without Rate Limiting",
            "no fixture declares an external `submit*` whose body contains a `++`",
        ),
        (
            "Upgradeable Storage Layout Risk",
            "no fixture declares a contract with three or more bases and `Upgradeable` in the base \
             list",
        ),
        (
            "Withdrawal Balance Update Logic",
            "no fixture has a `withdraw*` body containing `balance -=` or `balance = balance -` \
             (fixtures write `balances[msg.sender] -=`)",
        ),
    ];

    /// What the catalogue declares about one rule, for the failure report.
    struct DeclaredRule {
        /// Which rule sets declare this title: `base`, or the compiler versions whose
        /// version-specific set contains it.
        gates: Vec<&'static str>,
        /// Every catalogue position declaring this title -- one per entry in `gates`. The
        /// title is alive if ANY of them fired, which is what `gates` has always meant:
        /// a rule gated to 0.4 is not dead because the 0.8 corpus cannot reach it.
        ids: Vec<RuleId>,
        category: String,
        multiline: bool,
        pattern: String,
    }

    /// Every `.sol` file under [`FIXTURE_ROOTS`], sorted for a deterministic report.
    fn collect_sol_files() -> Vec<PathBuf> {
        let mut files = Vec::new();
        let mut stack: Vec<PathBuf> = FIXTURE_ROOTS.iter().map(PathBuf::from).collect();
        while let Some(dir) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().is_some_and(|ext| ext == "sol") {
                    files.push(path);
                }
            }
        }
        files.sort();
        files
    }

    /// The declared catalogue: the version-independent rule set plus the version-specific
    /// set for every compiler generation, keyed by title (several versions declare the
    /// same rule).
    fn declared_rules() -> BTreeMap<String, DeclaredRule> {
        let mut declared: BTreeMap<String, DeclaredRule> = BTreeMap::new();
        let sets = [
            ("base", None),
            ("0.4", Some(CompilerVersion::V04)),
            ("0.5", Some(CompilerVersion::V05)),
            ("0.6", Some(CompilerVersion::V06)),
            ("0.7", Some(CompilerVersion::V07)),
            ("0.8", Some(CompilerVersion::V08)),
        ];
        for (gate, version) in sets {
            let rules = match version {
                None => create_vulnerability_rules(),
                Some(v) => create_version_specific_rules(&v),
            };
            for rule in rules {
                let entry = declared
                    .entry(rule.title.clone())
                    .or_insert_with(|| DeclaredRule {
                        gates: Vec::new(),
                        ids: Vec::new(),
                        category: format!("{:?}", rule.category),
                        multiline: rule.multiline,
                        pattern: rule.pattern.as_str().to_string(),
                    });
                entry.gates.push(gate);
                // Stamped by the catalogue builders; absent only for custom TOML rules,
                // which no catalogue declares and this sweep therefore never asks about.
                if let Some(id) = rule.id.clone() {
                    entry.ids.push(id);
                }
            }
        }
        declared
    }

    /// The two properties the whole sweep now rests on, neither of which the sweep itself
    /// can notice losing.
    ///
    /// **Distinct.** Every catalogue position must stamp a different id. A stamp that
    /// collapsed positions together — a constant, a truncated key — would not fail
    /// anything: the first rule that fires would mark every rule sharing its id alive, and
    /// the sweep would go quietly green while guarding nothing.
    ///
    /// **Stable.** `declared_rules` builds the catalogue here; the scanner built its own
    /// copy at process start. The ids only line up because both builders are documented to
    /// produce the same rules in the same order. If one became order-dependent — a
    /// conditionally included rule, a parallel build that collected out of order — the two
    /// would stamp the same rule differently and the sweep would credit and condemn rules
    /// at random.
    #[test]
    fn catalogue_ids_are_distinct_and_stable_across_builds() {
        let sets = [
            None,
            Some(CompilerVersion::V04),
            Some(CompilerVersion::V05),
            Some(CompilerVersion::V06),
            Some(CompilerVersion::V07),
            Some(CompilerVersion::V08),
        ];
        let build = |version: &Option<CompilerVersion>| -> Vec<(RuleId, String)> {
            let rules = match version {
                None => create_vulnerability_rules(),
                Some(v) => create_version_specific_rules(v),
            };
            rules
                .into_iter()
                .map(|rule| {
                    let id = rule.id.clone().unwrap_or_else(|| {
                        panic!(
                            "catalogue rule {:?} came back unstamped -- \
                             `stamp_catalogue_ids` no longer covers every rule it returns",
                            rule.title,
                        )
                    });
                    (id, rule.title)
                })
                .collect()
        };

        for version in &sets {
            let first = build(version);
            assert!(
                !first.is_empty(),
                "catalogue for {version:?} is empty -- this test is measuring nothing",
            );

            let unique: HashSet<&RuleId> = first.iter().map(|(id, _)| id).collect();
            assert_eq!(
                unique.len(),
                first.len(),
                "catalogue for {version:?} stamps {} rules with only {} distinct ids. \
                 Rules sharing an id vouch for each other: one of them firing marks all of \
                 them alive, and the liveness sweep stops guarding any of them.",
                first.len(),
                unique.len(),
            );

            let second = build(version);
            assert_eq!(
                first, second,
                "catalogue for {version:?} built two different orders in one process. \
                 The liveness sweep and the scanner each build their own copy and compare \
                 ids across them, so an order that is not reproducible makes every \
                 liveness verdict arbitrary.",
            );
        }
    }

    /// Every catalogue rule that produced a finding SURVIVING the whole pipeline, over the
    /// fixture corpus, in the scanner's default configuration — so a rule whose match a
    /// filter suppresses or a dedup group merges away does not count as firing, which is
    /// the point: such a rule reaches no user.
    ///
    /// Keyed by `RuleId` rather than by title, because titles are not unique across
    /// subsystems. `Unchecked Low-Level Call` and `Flash Loan Price Manipulation Vector`
    /// are each declared in `vulnerabilities.rs` AND emitted independently by
    /// `advanced_analysis.rs`; while this was keyed on the title string, either regex rule
    /// could have been broken without the sweep noticing, because the analyzer's
    /// same-named finding kept answering for it. Keying on the identity the finding
    /// actually carries also makes title decoration irrelevant — a `[EIP-3156] ` prefix or
    /// a `: withdraw` suffix applied downstream no longer has to be parsed back off.
    fn fired_rule_ids(files: &[PathBuf]) -> HashSet<RuleId> {
        let scanner = super::ContractScanner::with_config(false, super::ScannerConfig::default());
        files
            .par_iter()
            .map(|path| {
                let mut ids = HashSet::new();
                if let Ok(result) = scanner.scan_file(path) {
                    for vuln in &result.vulnerabilities {
                        if let Some(id) = vuln.rule_id.as_ref() {
                            ids.insert(id.clone());
                        }
                    }
                }
                ids
            })
            .reduce(HashSet::new, |mut acc, ids| {
                acc.extend(ids);
                acc
            })
    }

    /// Why a dead rule is dead, as far as its regex alone can tell. Distinguishes "no
    /// fixture contains this shape" (write one) from "the shape is there and something
    /// downstream removed the finding" (a filter, a dedup group, or a broken rule).
    fn diagnose(rule: &DeclaredRule, texts: &[(PathBuf, String)]) -> String {
        let Ok(re) = regex::Regex::new(&rule.pattern) else {
            return "pattern failed to recompile for diagnosis".to_string();
        };
        let mut hits = 0usize;
        let mut sample = None;
        for (path, text) in texts {
            if rule.multiline {
                if re.is_match(text) {
                    hits += 1;
                    sample.get_or_insert_with(|| format!("{}", path.display()));
                }
            } else {
                for (idx, line) in text.lines().enumerate() {
                    if re.is_match(line) {
                        hits += 1;
                        sample.get_or_insert_with(|| {
                            format!("{}:{} {}", path.display(), idx + 1, line.trim())
                        });
                        break;
                    }
                }
            }
        }
        match sample {
            None => "pattern matches NOTHING in the corpus -> the corpus lacks the shape, \
                     or the pattern cannot match Solidity at all"
                .to_string(),
            Some(sample) => format!(
                "pattern matches {hits} file(s) but no finding survived -> a filter, a dedup \
                 group, or a version gate removed it; first match at {sample}"
            ),
        }
    }

    #[test]
    fn every_declared_rule_fires_on_something() {
        let files = collect_sol_files();
        assert!(
            files.len() >= MIN_FIXTURES,
            "only {} Solidity fixtures found under {:?} (expected at least {MIN_FIXTURES}). \
             The liveness sweep has lost its corpus -- check the paths, and run the test from \
             the crate root.",
            files.len(),
            FIXTURE_ROOTS,
        );

        let declared = declared_rules();
        assert!(
            declared.len() >= MIN_DECLARED_RULES,
            "only {} rules in the catalogue (expected at least {MIN_DECLARED_RULES}). \
             Either the rule set shrank drastically or this test is no longer reading it.",
            declared.len(),
        );

        let fired = fired_rule_ids(&files);
        // A title is alive if any catalogue position declaring it fired.
        let is_alive = |rule: &DeclaredRule| rule.ids.iter().any(|id| fired.contains(id));
        let allowlisted: BTreeMap<&str, &str> = UNEXERCISED_RULES.iter().copied().collect();
        assert_eq!(
            allowlisted.len(),
            UNEXERCISED_RULES.len(),
            "UNEXERCISED_RULES contains a duplicate title",
        );

        // Direction 1: an allowlist entry for a rule the catalogue no longer declares is a
        // stale excuse -- the rule was renamed or deleted and the entry outlived it.
        let stale: Vec<&str> = allowlisted
            .keys()
            .copied()
            .filter(|title| !declared.contains_key(*title))
            .collect();

        // Direction 2: an allowlist entry for a rule that now fires. Leaving it listed
        // would let the rule die again unnoticed.
        let revived: Vec<&str> = allowlisted
            .keys()
            .copied()
            .filter(|title| declared.get(*title).is_some_and(&is_alive))
            .collect();

        // Direction 3: the one this test exists for -- a declared rule that fired on
        // nothing and nobody has signed off on it.
        let dead: Vec<&String> = declared
            .iter()
            .filter(|(title, rule)| !is_alive(rule) && !allowlisted.contains_key(title.as_str()))
            .map(|(title, _)| title)
            .collect();

        if stale.is_empty() && revived.is_empty() && dead.is_empty() {
            return;
        }

        let mut report = String::new();
        report.push_str(&format!(
            "\nRule liveness sweep over {} Solidity fixtures: {} rules declared, {} fired.\n",
            files.len(),
            declared.len(),
            declared.values().filter(|rule| is_alive(rule)).count(),
        ));

        if !dead.is_empty() {
            // Only read the corpus a second time when there is something to explain.
            let texts: Vec<(PathBuf, String)> = files
                .par_iter()
                .filter_map(|path| {
                    std::fs::read_to_string(path)
                        .ok()
                        .map(|raw| (path.clone(), super::ContractScanner::strip_comments(&raw)))
                })
                .collect();

            report.push_str(&format!(
                "\n{} DECLARED RULE(S) FIRED ON NOTHING.\n\
                 A rule that never fires is indistinguishable from a clean codebase: it moves \
                 no\nbenchmark count and meets no `// EXPECT:` marker, so nothing else in the \
                 suite can\nsee it die. For each one, decide which of these it is and act:\n\
                 \n  (a) the rule is broken      -> fix the pattern, the filter, or the \
                 category\n  (b) the corpus lacks it     -> add a fixture that exercises the \
                 shape\n  (c) legitimately unexercised -> add it to UNEXERCISED_RULES in \
                 src/scanner.rs\n                                  with a one-line reason \
                 saying why\n\n",
                dead.len(),
            ));
            for title in &dead {
                let rule = &declared[*title];
                report.push_str(&format!(
                    "  * {title}\n      category {} | {} | applies to: {}\n      {}\n",
                    rule.category,
                    if rule.multiline {
                        "multiline"
                    } else {
                        "single-line"
                    },
                    rule.gates.join(", "),
                    diagnose(rule, &texts),
                ));
            }
        }

        if !revived.is_empty() {
            report.push_str(&format!(
                "\n{} ALLOWLISTED RULE(S) NOW FIRE.\n\
                 Delete them from UNEXERCISED_RULES in src/scanner.rs -- a rule left on the \
                 list is\na rule this test stops guarding, and the list is only useful while \
                 it is exact.\n\n",
                revived.len(),
            ));
            for title in &revived {
                report.push_str(&format!("  * {title}\n      was: {}\n", allowlisted[title]));
            }
        }

        if !stale.is_empty() {
            report.push_str(&format!(
                "\n{} ALLOWLIST ENTR(IES) NAME A RULE THE CATALOGUE NO LONGER DECLARES.\n\
                 The rule was renamed or removed; drop the entry (or fix the title) in\n\
                 UNEXERCISED_RULES in src/scanner.rs.\n\n",
                stale.len(),
            ));
            for title in &stale {
                report.push_str(&format!("  * {title}\n"));
            }
        }

        panic!("{report}");
    }
}
