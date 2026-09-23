//! September-2026 modern-standard detections (41S-095 .. 41S-104).
//!
//! Ten rules for features that are in production use now and that the older
//! analyzers do not cover: Uniswap v4 `unlockCallback`, the P-256 precompile
//! (EIP-7951 / RIP-7212), Pyth pull oracles, ERC-2612 permit griefing, LayerZero v2
//! composers, ERC-7540 async vaults, ERC-1363 callbacks, ERC-7201 namespaced
//! storage, Solidity `transient` state variables and the EIP-7825 gas cap.
//!
//! Design rules every detection here follows:
//!
//! * **Local structural evidence.** A rule never fires on keyword presence. It
//!   locates the function that implements the feature, then proves the guard is
//!   absent from that function's modifiers, its body, and the bodies of the in-file
//!   helpers it calls.
//! * **Conservative about what it cannot see.** A modifier or a `_check*` helper
//!   that is not defined in this file (inherited) is assumed to be a guard.
//! * **Masked input.** All matching runs on a view with comments AND string
//!   literals blanked, so prose can neither trigger nor suppress a finding. The one
//!   exception is the ERC-7201 rule, whose annotation lives in a NatSpec comment.
//! * **Bounded wildcards.** Every regex wildcard excludes `;` (and usually `(`/`)`),
//!   so a match cannot run across statements. Function extents come from balanced
//!   delimiter scanning, not from regexes.
//! * **Cheap when irrelevant.** Each rule sits behind a `contains` prefilter and the
//!   function table is built lazily, so a file using none of these features costs a
//!   handful of substring scans.

use crate::vulnerabilities::{Vulnerability, VulnerabilityCategory, VulnerabilitySeverity};
use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::{HashMap, HashSet};

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

/// Runs every 2026 detection.
///
/// * `raw` - the original source (needed for NatSpec annotations and snippets).
/// * `stripped` - the comment-stripped view produced by the scanner. Line count
///   and line numbers match `raw`.
pub fn analyze(raw: &str, stripped: &str) -> Vec<Vulnerability> {
    const PREFILTERS: [&str; 15] = [
        "unlockCallback",
        "staticcall",
        "PriceUnsafe",
        "PriceNoOlderThan",
        ".permit(",
        "lzCompose",
        "requestDeposit",
        "requestRedeem",
        "onTransferReceived",
        "onApprovalReceived",
        "uint256(keccak256(",
        "transient",
        "gasleft",
        "gas:",
        ".gas(",
    ];
    // The ERC-7201 annotation is NatSpec, so it is only visible in the raw source.
    let has_erc7201 = raw.contains("erc7201:");
    if !has_erc7201 && !PREFILTERS.iter().any(|needle| stripped.contains(needle)) {
        return Vec::new();
    }

    let src = Source::new(raw, stripped);
    let mut findings = Vec::new();

    if src.code.contains("unlockCallback") {
        detect_unlock_callback(&src, &mut findings);
    }
    if src.code.contains("staticcall") && src.code.contains("100") {
        detect_p256_unchecked(&src, &mut findings);
    }
    if src.code.contains("PriceUnsafe") || src.code.contains("PriceNoOlderThan") {
        detect_pyth_unsafe(&src, &mut findings);
    }
    if src.code.contains(".permit(") {
        detect_permit_dos(&src, &mut findings);
    }
    if src.code.contains("lzCompose") {
        detect_lz_compose(&src, &mut findings);
    }
    if src.code.contains("requestDeposit") || src.code.contains("requestRedeem") {
        detect_erc7540_request(&src, &mut findings);
    }
    if src.code.contains("onTransferReceived") || src.code.contains("onApprovalReceived") {
        detect_erc1363_callback(&src, &mut findings);
    }
    if has_erc7201 || src.code.contains("uint256(keccak256(") {
        detect_erc7201_mismatch(&src, &mut findings);
    }
    if src.code.contains(" transient ") {
        detect_transient_not_cleared(&src, &mut findings);
    }
    if src.code.contains("gasleft") || src.code.contains("gas:") || src.code.contains(".gas(") {
        detect_gas_cap(&src, &mut findings);
    }

    findings
}

// ---------------------------------------------------------------------------
// Source model: masked code + lazily parsed functions and modifiers
// ---------------------------------------------------------------------------

pub(crate) struct Func {
    pub(crate) name: String,
    /// 1-based line of the `function` keyword.
    pub(crate) line: usize,
    /// Text between the parameter-list parentheses.
    pub(crate) params: String,
    /// Text between the parameter list and the body: visibility, modifiers, returns.
    pub(crate) header: String,
    /// Text between the outermost body braces.
    pub(crate) body: String,
    /// Byte offset of the body's first character in `Source::code`.
    pub(crate) body_off: usize,
}

impl Func {
    pub(crate) fn is_externally_callable(&self) -> bool {
        has_word(&self.header, "external") || has_word(&self.header, "public")
    }
}

pub(crate) struct Source<'a> {
    raw_lines: Vec<&'a str>,
    /// Comments and string literals blanked; line structure preserved relative to
    /// `stripped` (every offset used below is an offset into `code` itself).
    pub(crate) code: String,
    raw: &'a str,
    funcs: once_cell::unsync::OnceCell<Vec<Func>>,
    modifiers: once_cell::unsync::OnceCell<HashMap<String, String>>,
}

impl<'a> Source<'a> {
    pub(crate) fn new(raw: &'a str, stripped: &'a str) -> Self {
        Self {
            raw_lines: raw.lines().collect(),
            // String-literal contents blanked (quotes kept; comments are already gone, and
            // the shared stripper is idempotent on stripped input). Newlines are preserved,
            // so offsets into `code` map straight back to lines.
            code: crate::parser::strip_comments_and_strings(stripped),
            raw,
            funcs: once_cell::unsync::OnceCell::new(),
            modifiers: once_cell::unsync::OnceCell::new(),
        }
    }

    pub(crate) fn funcs(&self) -> &[Func] {
        self.funcs.get_or_init(|| parse_functions(&self.code))
    }

    pub(crate) fn modifiers(&self) -> &HashMap<String, String> {
        self.modifiers.get_or_init(|| parse_modifiers(&self.code))
    }

    pub(crate) fn line_of(&self, offset: usize) -> usize {
        line_of(&self.code, offset)
    }

    pub(crate) fn snippet(&self, line: usize) -> String {
        self.raw_lines
            .get(line.saturating_sub(1))
            .map(|l| l.trim().to_string())
            .unwrap_or_default()
    }

    pub(crate) fn func_named(&self, name: &str) -> Option<&Func> {
        self.funcs().iter().find(|f| f.name == name)
    }

    /// The function body plus the bodies of the in-file functions it calls (one
    /// level). Guards are routinely factored into `_check*` helpers; evidence of
    /// absence has to look there too.
    pub(crate) fn body_with_callees(&self, func: &Func) -> String {
        let mut text = func.body.clone();
        let mut seen: HashSet<&str> = HashSet::new();
        for caps in CALL_IDENT.captures_iter(&func.body) {
            let callee = caps.get(1).map_or("", |m| m.as_str());
            if callee == func.name || !seen.insert(callee) {
                continue;
            }
            for f in self.funcs().iter().filter(|f| f.name == callee) {
                text.push_str("\n;");
                text.push_str(&f.body);
            }
        }
        text
    }

    /// True when the function restricts who may call it: an access-control
    /// modifier, a `msg.sender` comparison in the body, or a guard helper.
    pub(crate) fn has_caller_guard(&self, func: &Func) -> bool {
        if self.has_guard_modifier(func) {
            return true;
        }
        if has_sender_check(&self.body_with_callees(func)) {
            return true;
        }
        // An inherited `_checkOwner()` / `_onlyEndpoint()` style helper: not visible
        // in this file, so assume it does what its name says.
        CALL_IDENT.captures_iter(&func.body).any(|caps| {
            let name = caps.get(1).map_or("", |m| m.as_str());
            GUARD_HELPER_NAME.is_match(name) && self.func_named(name).is_none()
        })
    }

    pub(crate) fn has_guard_modifier(&self, func: &Func) -> bool {
        modifier_names(&func.header).iter().any(|name| {
            match self.modifiers().get(name.as_str()) {
                // Defined here: it is a caller guard only if it inspects the caller.
                Some(body) => {
                    has_sender_check(body)
                        || CALL_IDENT.captures_iter(body).any(|caps| {
                            let callee = caps.get(1).map_or("", |m| m.as_str());
                            GUARD_HELPER_NAME.is_match(callee)
                                || self
                                    .funcs()
                                    .iter()
                                    .any(|f| f.name == callee && has_sender_check(&f.body))
                        })
                }
                // Inherited: cannot see it, assume it guards.
                None => true,
            }
        })
    }
}

static FUNC_START: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\bfunction\s+([A-Za-z_$][\w$]*)\s*\(").expect("FUNC_START"));
static MODIFIER_START: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\bmodifier\s+([A-Za-z_$][\w$]*)").expect("MODIFIER_START"));
static CALL_IDENT: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?:^|[^.\w$])([A-Za-z_$][\w$]*)\s*\(").expect("CALL_IDENT"));
static GUARD_HELPER_NAME: Lazy<Regex> = Lazy::new(|| {
    // A prefix followed by an upper-case letter or `_`, so the `require`/`assert`
    // builtins themselves never count as a guard helper.
    Regex::new(
        r"^_?(?:[oO]nly|[cC]heck|[rR]equire|[vV]alidate|[eE]nforce|[aA]ssert|[aA]uthorize|[aA]uth|[vV]erify)[A-Z_]",
    )
        .expect("GUARD_HELPER_NAME")
});
static SENDER: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\bmsg\s*\.\s*sender\b|\b_msgSender\s*\(").expect("SENDER"));
static IDENT: Lazy<Regex> = Lazy::new(|| Regex::new(r"[A-Za-z_$][\w$]*").expect("IDENT"));

/// Header keywords that are not access-control modifiers. Reentrancy and pause
/// modifiers are listed because they restrict *when*, not *who*.
const BENIGN_HEADER_WORDS: [&str; 17] = [
    "external",
    "public",
    "internal",
    "private",
    "view",
    "pure",
    "payable",
    "virtual",
    "override",
    "returns",
    "nonReentrant",
    "nonreentrant",
    "whenNotPaused",
    "whenPaused",
    "initializer",
    "reinitializer",
    "lock",
];

fn line_of(text: &str, offset: usize) -> usize {
    let end = offset.min(text.len());
    text.as_bytes()[..end]
        .iter()
        .filter(|&&b| b == b'\n')
        .count()
        + 1
}

/// Index of the delimiter closing the one at `open_idx`. Input is masked, so no
/// comment or string handling is needed.
pub(crate) fn match_delim(bytes: &[u8], open_idx: usize, open: u8, close: u8) -> Option<usize> {
    let mut depth = 0usize;
    for (i, &b) in bytes.iter().enumerate().skip(open_idx) {
        if b == open {
            depth += 1;
        } else if b == close {
            depth = depth.checked_sub(1)?;
            if depth == 0 {
                return Some(i);
            }
        }
    }
    None
}

fn parse_functions(code: &str) -> Vec<Func> {
    let bytes = code.as_bytes();
    let mut out = Vec::new();
    for caps in FUNC_START.captures_iter(code) {
        let whole = caps.get(0).expect("group 0");
        let open_paren = whole.end() - 1;
        let Some(close_paren) = match_delim(bytes, open_paren, b'(', b')') else {
            continue;
        };
        let mut cursor = close_paren + 1;
        while cursor < bytes.len() && bytes[cursor] != b'{' && bytes[cursor] != b';' {
            cursor += 1;
        }
        // `;` first: interface / abstract declaration, nothing to analyze.
        if cursor >= bytes.len() || bytes[cursor] == b';' {
            continue;
        }
        let Some(close_brace) = match_delim(bytes, cursor, b'{', b'}') else {
            continue;
        };
        out.push(Func {
            name: caps[1].to_string(),
            line: line_of(code, whole.start()),
            params: code[open_paren + 1..close_paren].to_string(),
            header: code[close_paren + 1..cursor].to_string(),
            body: code[cursor + 1..close_brace].to_string(),
            body_off: cursor + 1,
        });
    }
    out
}

fn parse_modifiers(code: &str) -> HashMap<String, String> {
    let bytes = code.as_bytes();
    let mut out = HashMap::new();
    for caps in MODIFIER_START.captures_iter(code) {
        let mut cursor = caps.get(0).expect("group 0").end();
        while cursor < bytes.len() && bytes[cursor] != b'{' && bytes[cursor] != b';' {
            cursor += 1;
        }
        if cursor >= bytes.len() || bytes[cursor] == b';' {
            continue;
        }
        if let Some(close) = match_delim(bytes, cursor, b'{', b'}') {
            out.insert(caps[1].to_string(), code[cursor + 1..close].to_string());
        }
    }
    out
}

/// Modifier names applied in a function header, with keyword noise, modifier
/// arguments and the `returns (...)` clause removed.
fn modifier_names(header: &str) -> Vec<String> {
    let head = match find_word(header, "returns") {
        Some(idx) => &header[..idx],
        None => header,
    };
    // Drop parenthesised argument lists: `onlyRole(ADMIN)`, `override(A, B)`.
    let mut flat = String::with_capacity(head.len());
    let mut depth = 0usize;
    for ch in head.chars() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            _ if depth == 0 => flat.push(ch),
            _ => {}
        }
    }
    IDENT
        .find_iter(&flat)
        .map(|m| m.as_str().to_string())
        .filter(|w| !BENIGN_HEADER_WORDS.contains(&w.as_str()))
        .collect()
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

/// Byte index of `word` as a whole identifier in `text`.
pub(crate) fn find_word(text: &str, word: &str) -> Option<usize> {
    if word.is_empty() {
        return None;
    }
    let bytes = text.as_bytes();
    let mut from = 0;
    while let Some(rel) = text[from..].find(word) {
        let start = from + rel;
        let end = start + word.len();
        let left_ok = start == 0 || !is_ident_byte(bytes[start - 1]);
        let right_ok = end >= bytes.len() || !is_ident_byte(bytes[end]);
        if left_ok && right_ok {
            return Some(start);
        }
        from = end;
    }
    None
}

pub(crate) fn has_word(text: &str, word: &str) -> bool {
    find_word(text, word).is_some()
}

/// The statement containing byte `idx`: from the previous `;`/`{`/`}` to the next
/// `;`/`{`/`}`. For `if (cond) {` this yields `if (cond)`.
pub(crate) fn statement_around(text: &str, idx: usize) -> &str {
    let bytes = text.as_bytes();
    let is_sep = |b: u8| b == b';' || b == b'{' || b == b'}';
    let start = bytes[..idx]
        .iter()
        .rposition(|&b| is_sep(b))
        .map_or(0, |p| p + 1);
    let end = bytes[idx..]
        .iter()
        .position(|&b| is_sep(b))
        .map_or(bytes.len(), |p| idx + p);
    &text[start..end]
}

/// True when `text` *tests* the caller: `msg.sender` inside a `require`/`if`/
/// `assert` condition or an `==`/`!=` comparison. Merely *using* `msg.sender`
/// (`IPoolManager(msg.sender).take(...)`, `token.transfer(msg.sender, x)`) is not a
/// check - trusting the unverified caller that way is the bug, not the fix.
fn has_sender_check(text: &str) -> bool {
    SENDER.find_iter(text).any(|m| {
        let stmt = statement_around(text, m.start());
        let head = stmt.trim_start();
        let head = head.strip_prefix("else").map_or(head, str::trim_start);
        stmt.contains("==")
            || stmt.contains("!=")
            || ["require", "assert", "if"].iter().any(|kw| {
                head.strip_prefix(kw)
                    .is_some_and(|rest| !rest.as_bytes().first().is_some_and(|b| is_ident_byte(*b)))
            })
    })
}

/// Splits a parameter list on top-level commas.
pub(crate) fn split_params(list: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut start = 0;
    for (i, ch) in list.char_indices() {
        match ch {
            '(' | '[' => depth += 1,
            ')' | ']' => depth -= 1,
            ',' if depth == 0 => {
                parts.push(&list[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    if !list[start..].trim().is_empty() {
        parts.push(&list[start..]);
    }
    parts
}

/// `(type_text, name)` for one parameter; `name` is `None` when unnamed.
fn param_parts(param: &str) -> (String, Option<String>) {
    let words: Vec<&str> = param.split_whitespace().collect();
    match words.as_slice() {
        [] => (String::new(), None),
        [only] => ((*only).to_string(), None),
        [first, .., last] => {
            let is_location = matches!(*last, "memory" | "calldata" | "storage" | "payable");
            let name = (!is_location).then(|| (*last).to_string());
            ((*first).to_string(), name)
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn finding(
    severity: VulnerabilitySeverity,
    category: VulnerabilityCategory,
    confidence: u8,
    title: impl Into<String>,
    description: impl Into<String>,
    line: usize,
    snippet: String,
    recommendation: impl Into<String>,
) -> Vulnerability {
    Vulnerability::new(
        severity,
        category,
        title.into(),
        description.into(),
        line,
        snippet,
        recommendation.into(),
    )
    .with_confidence_percent(confidence)
}

// ---------------------------------------------------------------------------
// 41S-095: Uniswap v4 unlockCallback without a PoolManager check
// ---------------------------------------------------------------------------

/// `PoolManager.unlock()` calls back `unlockCallback(bytes)` on `msg.sender`. The
/// callback is where a router/hook settles deltas and moves user funds, and it is
/// an ordinary external function: unless it checks the caller, anyone can invoke it
/// directly with crafted `data`. v4-periphery's `SafeCallback` applies
/// `onlyPoolManager` for exactly this reason.
fn detect_unlock_callback(src: &Source<'_>, out: &mut Vec<Vulnerability>) {
    // v4 context, so an unrelated `unlockCallback` in another protocol is ignored.
    let v4_context = ["PoolManager", "poolManager", "IUnlockCallback", ".unlock("]
        .iter()
        .any(|needle| src.code.contains(needle));
    if !v4_context {
        return;
    }
    for func in src.funcs().iter().filter(|f| f.name == "unlockCallback") {
        if !func.is_externally_callable() || src.has_caller_guard(func) {
            continue;
        }
        out.push(finding(
            VulnerabilitySeverity::Critical,
            VulnerabilityCategory::UniswapV4UnlockCallbackUnprotected,
            85,
            "Uniswap v4 unlockCallback() Without PoolManager Caller Check",
            "`unlockCallback(bytes)` is external and neither a modifier, the body, nor a \
             helper it calls compares `msg.sender` with the PoolManager. The function is \
             meant to run only as the callback of `PoolManager.unlock()`, but nothing \
             enforces that: any account can call it directly with attacker-chosen `data` \
             and drive the settle/take/transfer logic inside - typically pulling tokens \
             from users who approved this contract, or paying out the contract's balance.",
            func.line,
            src.snippet(func.line),
            "Inherit v4-periphery `SafeCallback` (its `unlockCallback` is `onlyPoolManager` \
             and forwards to `_unlockCallback`), or add \
             `if (msg.sender != address(poolManager)) revert NotPoolManager();` as the \
             first statement.",
        ));
    }
}

// ---------------------------------------------------------------------------
// 41S-096: P-256 precompile result accepted on `success` alone
// ---------------------------------------------------------------------------

/// `0x100`, bare or left-padded to 20 bytes.
static P256_ADDR: Lazy<Regex> = Lazy::new(|| Regex::new(r"^0x(?:0{37})?100$").expect("P256_ADDR"));
static ADDR_CONST: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"\bconstant\s+([A-Za-z_$][\w$]*)\s*=\s*(?:address\s*\(\s*)?(?:uint160\s*\(\s*)?(0x[0-9a-fA-F]+)\b",
    )
    .expect("ADDR_CONST")
});
/// Solidity-level `[ (bool ok, bytes memory ret) = ] <target>.staticcall(`.
static SOL_STATICCALL: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?:\(\s*(?:bool\s+)?([A-Za-z_$][\w$]*)?\s*,\s*(?:bytes\s+memory\s+)?([A-Za-z_$][\w$]*)?\s*\)\s*=\s*)?(address\s*\(\s*(?:0x[0-9a-fA-F]+|[A-Za-z_$][\w$]*)\s*\)|[A-Za-z_$][\w$]*)\s*\.\s*staticcall\s*\(",
    )
    .expect("SOL_STATICCALL")
});
/// Yul `staticcall(<gas>, <target>, ...)`; `<gas>` is `gas()`, an identifier or a literal.
static ASM_STATICCALL: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"\bstaticcall\s*\(\s*(?:gas\s*\(\s*\)|[\w$]+)\s*,\s*(0x[0-9a-fA-F]+|[A-Za-z_$][\w$]*)\s*,",
    )
    .expect("ASM_STATICCALL")
});
static HEX_LITERAL: Lazy<Regex> = Lazy::new(|| Regex::new(r"0x[0-9a-fA-F]+").expect("HEX_LITERAL"));

/// EIP-7951 (and RIP-7212 on L2s): the precompile returns 32 bytes `1` for a valid
/// signature and EMPTY return data for an invalid one - it never reverts. On a chain
/// where the precompile does not exist the call hits an empty account and also
/// "succeeds" with empty data. Code that accepts the signature on `success` alone
/// therefore accepts every signature.
fn detect_p256_unchecked(src: &Source<'_>, out: &mut Vec<Vulnerability>) {
    let p256_consts: HashSet<&str> = ADDR_CONST
        .captures_iter(&src.code)
        .filter(|caps| P256_ADDR.is_match(&caps[2]))
        .map(|caps| caps.get(1).expect("const name").as_str())
        .collect();
    let is_p256_target = |target: &str| match HEX_LITERAL.find(target) {
        Some(lit) => P256_ADDR.is_match(lit.as_str()),
        None => IDENT
            .find_iter(target)
            .any(|word| p256_consts.contains(word.as_str())),
    };

    for func in src.funcs() {
        if !func.body.contains("staticcall") {
            continue;
        }
        // (offset in body, is the result validated?)
        let mut sites: Vec<(usize, bool)> = Vec::new();

        for caps in SOL_STATICCALL.captures_iter(&func.body) {
            if !is_p256_target(&caps[3]) {
                continue;
            }
            let whole = caps.get(0).expect("group 0");
            let after = &func.body[whole.end()..];
            // Validated iff the returned bytes are captured and then looked at.
            let validated = caps.get(2).is_some_and(|ret| has_word(after, ret.as_str()));
            sites.push((whole.start(), validated));
        }
        for caps in ASM_STATICCALL.captures_iter(&func.body) {
            if !is_p256_target(&caps[1]) {
                continue;
            }
            let whole = caps.get(0).expect("group 0");
            let after = &func.body[whole.end()..];
            let validated = after.contains("returndatasize") || after.contains("mload");
            sites.push((whole.start(), validated));
        }

        for (offset, validated) in sites {
            if validated {
                continue;
            }
            let line = src.line_of(func.body_off + offset);
            out.push(finding(
                VulnerabilitySeverity::Critical,
                VulnerabilityCategory::P256PrecompileUncheckedResult,
                85,
                format!("P-256 Precompile Result Not Validated in {}()", func.name),
                "The P256VERIFY precompile at 0x100 (EIP-7951 on L1 since Fusaka, RIP-7212 on \
                 L2s) never reverts: a valid signature returns 32 bytes equal to 1, an INVALID \
                 signature returns EMPTY data with `success == true`. On a chain without the \
                 precompile the call lands on an empty account and also succeeds with empty \
                 data. This call site never inspects the returned bytes, so the `success` flag \
                 is the only signal - and it is true for every input. Any passkey / WebAuthn \
                 signature, including garbage, is accepted.",
                line,
                src.snippet(line),
                "Require the 32-byte result: \
                 `(bool ok, bytes memory ret) = address(0x100).staticcall(input); \
                 return ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1;` \
                 (in Yul: check `returndatasize() == 0x20` and `mload(out) == 1` on a zeroed \
                 word). Note the precompile does not enforce low-s: reject `s > n/2` or bind \
                 every signature to a nonce if malleability matters. OpenZeppelin `P256.verify` \
                 does both.",
            ));
        }
    }
}

// ---------------------------------------------------------------------------
// 41S-097: Pyth price read without staleness / confidence validation
// ---------------------------------------------------------------------------

static PYTH_UNSAFE_CALL: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\.\s*(get(?:Ema)?PriceUnsafe)\s*\(").expect("PYTH_UNSAFE_CALL"));
static PYTH_ANY_CALL: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\.\s*(get(?:Ema)?Price(?:Unsafe|NoOlderThan))\s*\(").expect("PYTH_ANY_CALL")
});
static DOT_PRICE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\.\s*price\b").expect("DOT_PRICE"));
static DOT_PUBLISH_TIME: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\.\s*publishTime\b").expect("DOT_PUBLISH_TIME"));
static DOT_CONF: Lazy<Regex> = Lazy::new(|| Regex::new(r"\.\s*conf\b").expect("DOT_CONF"));

/// `getPriceUnsafe()` returns whatever update was stored last, however old. The
/// only way to bound its age is the struct's `publishTime` field, so a file that
/// calls it and never reads `.publishTime` provably has no staleness check.
fn detect_pyth_unsafe(src: &Source<'_>, out: &mut Vec<Vulnerability>) {
    let checks_publish_time = DOT_PUBLISH_TIME.is_match(&src.code);
    let mut flagged_unsafe = false;

    if !checks_publish_time {
        for func in src.funcs() {
            for caps in PYTH_UNSAFE_CALL.captures_iter(&func.body) {
                let whole = caps.get(0).expect("group 0");
                let line = src.line_of(func.body_off + whole.start());
                flagged_unsafe = true;
                out.push(finding(
                    VulnerabilitySeverity::High,
                    VulnerabilityCategory::PythUnsafePriceRead,
                    85,
                    format!("Pyth {}() Without publishTime Staleness Check", &caps[1]),
                    format!(
                        "`{}()` returns the last price stored in the Pyth contract no matter \
                         how old it is - Pyth is a pull oracle, so without a fresh update the \
                         stored price can be hours or days stale. Nothing in this file reads \
                         the returned `publishTime`, so the price is consumed with no age \
                         bound. An attacker waits for the market to move away from the stored \
                         price and trades, borrows or liquidates against the stale value.",
                        &caps[1]
                    ),
                    line,
                    src.snippet(line),
                    "Use `getPriceNoOlderThan(id, maxAge)` (reverts when stale), or keep the \
                     unsafe getter and add \
                     `require(block.timestamp - p.publishTime <= MAX_AGE)`. Also require \
                     `p.price > 0` and bound `p.conf`.",
                ));
            }
        }
    }

    // Confidence interval ignored. One finding per file, at the first price read.
    if flagged_unsafe || DOT_CONF.is_match(&src.code) || !DOT_PRICE.is_match(&src.code) {
        return;
    }
    let first = src.funcs().iter().find_map(|func| {
        PYTH_ANY_CALL
            .find(&func.body)
            .map(|m| src.line_of(func.body_off + m.start()))
    });
    if let Some(line) = first {
        out.push(finding(
            VulnerabilitySeverity::Medium,
            VulnerabilityCategory::PythUnsafePriceRead,
            60,
            "Pyth Price Used Without Confidence Interval Check",
            "The contract reads `.price` from a Pyth price struct but never reads `.conf`. \
             Pyth publishes a confidence interval precisely because its aggregate can be \
             wide during volatility, thin liquidity or publisher disagreement; using the \
             midpoint alone lets positions be opened or liquidated at a price the oracle \
             itself reports as uncertain.",
            line,
            src.snippet(line),
            "Follow Pyth's best practices: reject the price when `conf * BPS / price` exceeds \
             a threshold, or value collateral at `price - conf` and debt at `price + conf`.",
        ));
    }
}

// ---------------------------------------------------------------------------
// 41S-098: permit() front-run DoS
// ---------------------------------------------------------------------------

static PERMIT_CALL: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"([\w$\]\[.()]*)\.\s*permit\s*\(").expect("PERMIT_CALL"));

/// A permit signature is public once the transaction is in the mempool. Anyone can
/// submit it first; the nonce is consumed and the victim's bare `token.permit(...)`
/// reverts, taking the deposit/swap that follows down with it. OpenZeppelin's
/// `IERC20Permit` documentation prescribes `try token.permit(...) {} catch {}`.
fn detect_permit_dos(src: &Source<'_>, out: &mut Vec<Vulnerability>) {
    for func in src.funcs() {
        if !func.is_externally_callable() || !func.body.contains(".permit(") {
            continue;
        }
        // An allowance fallback (`selfPermitIfNecessary` style) tolerates front-running.
        if func.body.contains("allowance(") {
            continue;
        }
        for caps in PERMIT_CALL.captures_iter(&func.body) {
            let whole = caps.get(0).expect("group 0");
            // Permit2 is a different signature scheme and already has its own rules.
            if caps[1].to_ascii_lowercase().contains("permit2") {
                continue;
            }
            let stmt_head = statement_around(&func.body, whole.start()).trim_start();
            if stmt_head.starts_with("try ") || stmt_head.starts_with("try\n") {
                continue;
            }
            // Only a problem when something depends on it in the same call.
            let after = &func.body[whole.end()..];
            let pulls_after = after.contains("transferFrom")
                || CALL_IDENT.captures_iter(after).any(|c| {
                    let callee = c.get(1).map_or("", |m| m.as_str());
                    src.funcs()
                        .iter()
                        .any(|f| f.name == callee && f.body.contains("transferFrom"))
                });
            if !pulls_after {
                continue;
            }
            let line = src.line_of(func.body_off + whole.start());
            out.push(finding(
                VulnerabilitySeverity::Medium,
                VulnerabilityCategory::PermitFrontRunDoS,
                75,
                format!("permit() Not Wrapped in try/catch in {}()", func.name),
                "The function calls `permit()` as a bare statement and then pulls tokens. The \
                 permit signature is visible in the mempool and `permit()` is callable by \
                 anyone, so a griefer can replay it first. The allowance is still granted, but \
                 the nonce is now used: this function's own `permit()` call reverts and the \
                 user's deposit/swap fails. The attack costs only gas and can be repeated \
                 against every permit-based transaction.",
                line,
                src.snippet(line),
                "Make the permit best-effort: \
                 `try IERC20Permit(token).permit(owner, address(this), value, deadline, v, r, s) \
                 {} catch {}` and let the following `transferFrom` be the real check, or skip \
                 the permit when `allowance(owner, address(this)) >= value`.",
            ));
        }
    }
}

// ---------------------------------------------------------------------------
// 41S-099: LayerZero v2 lzCompose without endpoint / OApp validation
// ---------------------------------------------------------------------------

/// `lzCompose(address _from, bytes32 _guid, bytes _message, address _executor,
/// bytes _extraData)` is invoked by the EndpointV2. LayerZero's composer guidance
/// requires both `msg.sender == endpoint` and `_from == <trusted OApp/OFT>`: the
/// first stops direct calls, the second stops any *other* OApp from queueing a
/// compose message to this composer through the real endpoint.
fn detect_lz_compose(src: &Source<'_>, out: &mut Vec<Vulnerability>) {
    for func in src.funcs().iter().filter(|f| f.name == "lzCompose") {
        if !func.is_externally_callable() {
            continue;
        }
        if !src.has_caller_guard(func) {
            out.push(finding(
                VulnerabilitySeverity::Critical,
                VulnerabilityCategory::LayerZeroComposeUnvalidated,
                85,
                "lzCompose() Callable by Anyone (No Endpoint Check)",
                "`lzCompose` is external and nothing - no modifier, no statement in the body, \
                 no helper - compares `msg.sender` with the LayerZero endpoint. Any account can \
                 call it with a forged `_message` and trigger the composed action (swap, \
                 deposit, release) as if a verified cross-chain transfer had arrived.",
                func.line,
                src.snippet(func.line),
                "Add `require(msg.sender == address(endpoint));` and \
                 `require(_from == trustedOApp);` as the first statements.",
            ));
            continue;
        }

        // Endpoint is checked; is the originating OApp?
        let params = split_params(&func.params);
        let Some(from_name) = params.first().and_then(|p| param_parts(p).1) else {
            // Unnamed first parameter: it cannot have been validated.
            out.push(lz_from_finding(src, func, "the (unnamed) first parameter"));
            continue;
        };
        // Merely MENTIONING the parameter is not validation: `emit Composed(_from, guid)`
        // and `abi.encode(_from, ...)` both satisfied `has_word` while leaving the origin
        // unchecked. Require it to take part in a comparison, a revert-guard, or a
        // validation helper / trusted-peer lookup.
        let body = src.body_with_callees(func);
        let esc = regex::escape(&from_name);
        let validated = crate::advanced_analysis::cached_regex(&format!(
            r"\b{esc}\b\s*(?:==|!=)|(?:==|!=)\s*{esc}\b|(?i:require|assert|revert|if)\s*\([^;]*\b{esc}\b|(?i:_?(?:check|assert|valid|verify|ensure|only)\w*)\s*\([^;]*\b{esc}\b|(?i:trusted|peer|allowed|authoriz)\w*\s*\[\s*{esc}\s*\]"
        ))
        .is_some_and(|re| re.is_match(&body));
        if !validated {
            out.push(lz_from_finding(src, func, &format!("`{from_name}`")));
        }
    }
}

fn lz_from_finding(src: &Source<'_>, func: &Func, what: &str) -> Vulnerability {
    finding(
        VulnerabilitySeverity::High,
        VulnerabilityCategory::LayerZeroComposeUnvalidated,
        80,
        "lzCompose() Does Not Validate the Originating OApp",
        format!(
            "`lzCompose` verifies the endpoint but never reads {what}, the address of the OApp \
             that queued the compose message. `EndpointV2.sendCompose` can be called by ANY \
             contract, naming this composer as the target, so an attacker-deployed OApp can \
             deliver an arbitrary `_message` through the genuine endpoint. The endpoint check \
             passes and the forged payload is executed."
        ),
        func.line,
        src.snippet(func.line),
        "Compare the first argument with the trusted OApp/OFT: \
         `require(_from == address(oft), \"untrusted OApp\");`.",
    )
}

// ---------------------------------------------------------------------------
// 41S-100: ERC-7540 request on behalf of `owner` without authorization
// ---------------------------------------------------------------------------

/// ERC-7540: "`owner` MUST equal `msg.sender` unless the `owner` has approved the
/// `msg.sender` as an operator" (requestRedeem additionally allows ERC-20 share
/// allowance). Without it, `requestDeposit(assets, attacker, victim)` pulls the
/// victim's approved assets into a request the attacker controls and later claims.
fn detect_erc7540_request(src: &Source<'_>, out: &mut Vec<Vulnerability>) {
    for func in src.funcs() {
        if func.name != "requestDeposit" && func.name != "requestRedeem" {
            continue;
        }
        if !func.is_externally_callable() {
            continue;
        }
        let params = split_params(&func.params);
        if params.len() < 3 {
            continue;
        }
        let (ty, name) = param_parts(params[2]);
        let Some(owner) = name else { continue };
        if ty != "address" {
            continue;
        }
        // If `owner` is never used the function sources funds from msg.sender.
        if !has_word(&func.body, &owner) {
            continue;
        }
        if src.has_guard_modifier(func) {
            continue;
        }
        let text = src.body_with_callees(func);
        // A helper that tests the caller (`_authorize(owner)` whose parameter has
        // another name), or an inherited `_check*`-style helper.
        let helper_authorizes = CALL_IDENT.captures_iter(&func.body).any(|caps| {
            let callee = caps.get(1).map_or("", |m| m.as_str());
            match src.func_named(callee) {
                Some(f) => has_sender_check(&f.body),
                None => GUARD_HELPER_NAME.is_match(callee),
            }
        });
        if helper_authorizes {
            continue;
        }
        let authorizes = [
            "isOperator",
            "allowance",
            "_spendAllowance",
            "_checkOperator",
        ]
        .iter()
        .any(|needle| text.contains(needle))
            || SENDER.find_iter(&text).any(|m| {
                let stmt = statement_around(&text, m.start());
                (stmt.contains("==") || stmt.contains("!=")) && has_word(stmt, &owner)
            });
        if authorizes {
            continue;
        }
        let asset = if func.name == "requestDeposit" {
            "assets"
        } else {
            "shares"
        };
        out.push(finding(
            VulnerabilitySeverity::Critical,
            VulnerabilityCategory::ERC7540UnauthorizedRequest,
            80,
            format!(
                "ERC-7540 {}() Spends `{}` Funds Without Authorization",
                func.name, owner
            ),
            format!(
                "`{name}()` takes {asset} from `{owner}` but never requires \
                 `{owner} == msg.sender`, an operator approval (`isOperator[{owner}][msg.sender]`) \
                 or a share allowance. ERC-7540 mandates that check. Without it anyone can call \
                 `{name}(amount, attacker, victim)`: the victim's {asset} are locked into a \
                 request whose `controller` is the attacker, who then claims the proceeds.",
                name = func.name,
            ),
            func.line,
            src.snippet(func.line),
            format!(
                "Add `require({owner} == msg.sender || isOperator[{owner}][msg.sender], \
                 \"unauthorized\");` before moving funds (for `requestRedeem`, spending an \
                 ERC-20 share allowance is the permitted alternative)."
            ),
        ));
    }
}

// ---------------------------------------------------------------------------
// 41S-101: ERC-1363 receiver/spender callback without token authentication
// ---------------------------------------------------------------------------

/// Effects worth stealing: a compound update, a write through an index
/// (`credit[from] = x`), a mint, or a payout. A plain `x = y` is deliberately not
/// listed - it is indistinguishable from a local variable here.
static STATE_EFFECT: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\+=|-=|\]\s*=[^=]|\b_?mint\s*\(|\.\s*(?:safeT|t)ransfer\s*\(")
        .expect("STATE_EFFECT")
});

/// ERC-1363: "the token contract address is always the message sender". The
/// callbacks are plain external functions, so a receiver that credits a deposit
/// inside `onTransferReceived` without checking `msg.sender` can be called directly
/// with a fabricated `amount` - no tokens ever move.
fn detect_erc1363_callback(src: &Source<'_>, out: &mut Vec<Vulnerability>) {
    for func in src.funcs() {
        if func.name != "onTransferReceived" && func.name != "onApprovalReceived" {
            continue;
        }
        if !func.is_externally_callable() || src.has_guard_modifier(func) {
            continue;
        }
        let text = src.body_with_callees(func);
        // Any use of msg.sender counts here: keying the credit by the calling token
        // (`balances[msg.sender][from] += amount`) is a sound design.
        if SENDER.is_match(&text) || !STATE_EFFECT.is_match(&text) {
            continue;
        }
        if CALL_IDENT.captures_iter(&func.body).any(|caps| {
            let name = caps.get(1).map_or("", |m| m.as_str());
            GUARD_HELPER_NAME.is_match(name) && src.func_named(name).is_none()
        }) {
            continue;
        }
        out.push(finding(
            VulnerabilitySeverity::High,
            VulnerabilityCategory::ERC1363CallbackUnauthenticated,
            80,
            format!("ERC-1363 {}() Does Not Authenticate the Token", func.name),
            format!(
                "`{}()` changes state (credits a balance, mints, or pays out) but never looks \
                 at `msg.sender`. Under ERC-1363 the calling token IS the message sender, and \
                 that is the receiver's only proof that a transfer/approval really happened. \
                 As written, anyone can call the callback directly with an arbitrary `from` and \
                 `amount` and be credited for tokens that were never sent - or route a \
                 worthless ERC-1363 token through it.",
                func.name
            ),
            func.line,
            src.snippet(func.line),
            "First statement: `require(msg.sender == address(acceptedToken), \"untrusted \
             token\");`.",
        ));
    }
}

// ---------------------------------------------------------------------------
// 41S-102: ERC-7201 namespace id vs. slot constant / formula
// ---------------------------------------------------------------------------

static ERC7201_ANNOTATION: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"@custom:storage-location\s+erc7201:([A-Za-z0-9_.\-:/]+)")
        .expect("ERC7201_ANNOTATION")
});
static BYTES32_CONST: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"\bbytes32\s+(?:(?:private|internal|public)\s+)?constant\s+(?:(?:private|internal|public)\s+)?([A-Za-z_$][\w$]*)\s*=\s*0x([0-9a-fA-F]{64})\s*;",
    )
    .expect("BYTES32_CONST")
});
static ERC7201_FORMULA: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"keccak256\s*\(\s*abi\s*\.\s*encode\s*\(\s*uint256\s*\(\s*keccak256\s*\(")
        .expect("ERC7201_FORMULA")
});
static MINUS_ONE: Lazy<Regex> = Lazy::new(|| Regex::new(r"-\s*1\b").expect("MINUS_ONE"));
/// The `& ~bytes32(uint256(0xff))` mask, in either spelling. `&\s*~` alone missed the
/// equivalent hand-written literal `& 0xff..ff00` (62 `f` nibbles then `00`), so a correct
/// formula was reported as "mask missing".
static MASK_FF: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"&\s*~|&\s*(?:bytes32\s*\(\s*)?0x[fF]{62}00").expect("MASK_FF"));

static SLOT_NAME: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)storage|slot|location|namespace|position").expect("SLOT_NAME"));
static SLOT_ASSIGN: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\.\s*slot\s*:=\s*([A-Za-z_$][\w$]*)").expect("SLOT_ASSIGN"));

/// How far below its annotation a slot constant may sit (the struct is in between).
const ERC7201_PAIRING_WINDOW: usize = 60;

/// ERC-7201: `slot = keccak256(abi.encode(uint256(keccak256(id)) - 1)) & ~0xff`.
/// The slot is normally pasted in as a literal, and nothing ties it to the
/// annotated id. The classic failure is copy-paste: a second module keeps the first
/// module's constant, and both structs silently share storage. Here the expected
/// slot is recomputed and compared.
fn detect_erc7201_mismatch(src: &Source<'_>, out: &mut Vec<Vulnerability>) {
    // (line, id, expected slot hex)
    let annotations: Vec<(usize, String, String)> = ERC7201_ANNOTATION
        .captures_iter(src.raw)
        .map(|caps| {
            let at = caps.get(0).expect("group 0").start();
            let id = caps[1].trim_end_matches(['.', ':']).to_string();
            let slot = hex(&erc7201_slot(&id));
            (line_of(src.raw, at), id, slot)
        })
        .collect();

    if !annotations.is_empty() {
        let expected: HashSet<&str> = annotations.iter().map(|a| a.2.as_str()).collect();
        // (line, name, value) of every bytes32 literal constant.
        let constants: Vec<(usize, String, String)> = BYTES32_CONST
            .captures_iter(&src.code)
            .map(|caps| {
                let at = caps.get(0).expect("group 0").start();
                (
                    src.line_of(at),
                    caps[1].to_string(),
                    caps[2].to_ascii_lowercase(),
                )
            })
            .collect();
        let present: HashSet<&str> = constants.iter().map(|c| c.2.as_str()).collect();
        // Constants that are demonstrably storage pointers: assigned to `.slot` in
        // assembly. Together with the name test below this keeps role hashes,
        // typehashes and other bytes32 constants from being paired with an annotation.
        let slot_pointers: HashSet<&str> = SLOT_ASSIGN
            .captures_iter(&src.code)
            .map(|caps| caps.get(1).expect("slot name").as_str())
            .collect();
        let mut claimed: HashSet<usize> = HashSet::new();

        for (ann_line, id, slot) in &annotations {
            if present.contains(slot.as_str()) {
                continue;
            }
            // Nearest following slot constant. No such constant => the slot is computed or
            // lives in another file; nothing to compare.
            //
            // The filter `!expected.contains(value)` used to exempt a constant that equals
            // some OTHER annotation's correct slot -- which is exactly the copy-paste bug
            // this detector exists to find (module B keeps module A's constant, and the two
            // structs silently share storage). Note that a constant matching THIS
            // annotation's own slot is already handled above by the `present` check, so
            // dropping the filter cannot flag a correct pairing.
            let candidate = constants.iter().find(|(line, name, _value)| {
                (SLOT_NAME.is_match(name) || slot_pointers.contains(name.as_str()))
                    && *line > *ann_line
                    && *line <= ann_line + ERC7201_PAIRING_WINDOW
                    && !claimed.contains(line)
            });
            let Some((line, name, value)) = candidate else {
                continue;
            };
            claimed.insert(*line);

            let inner = keccak256(id.as_bytes());
            let diagnosis = if expected.contains(value.as_str()) {
                " The constant is the correct ERC-7201 slot of a DIFFERENT namespace \
                 annotated in this file - a copy-paste that makes the two structs share \
                 storage."
            } else if *value == hex(&inner) {
                " The constant is the plain `keccak256(id)` - the `- 1`, the second hash and \
                 the `& ~0xff` mask are all missing."
            } else if *value == hex(&keccak256(&minus_one(inner))) {
                " The constant is `keccak256(uint256(keccak256(id)) - 1)` without the \
                 `& ~0xff` mask."
            } else {
                " It matches no variant of the formula for this id - typically a constant \
                 copied from another module, which makes the two structs share storage."
            };
            out.push(finding(
                VulnerabilitySeverity::High,
                VulnerabilityCategory::ERC7201NamespaceMismatch,
                90,
                format!("ERC-7201 Slot Constant `{name}` Does Not Match Namespace `{id}`"),
                format!(
                    "The struct is annotated `@custom:storage-location erc7201:{id}`, whose \
                     ERC-7201 location is 0x{slot}, but the constant that follows is \
                     0x{value}.{diagnosis} Upgrade-safety tooling (OpenZeppelin Upgrades, \
                     storage-layout diffing) trusts the annotation, so it reports a layout the \
                     contract does not actually use, and a collision with another namespace or \
                     with a past version of this one goes undetected."
                ),
                *line,
                src.snippet(*line),
                format!(
                    "Set the constant to 0x{slot} = keccak256(abi.encode(uint256(keccak256(\
                     \"{id}\")) - 1)) & ~bytes32(uint256(0xff)), or fix the annotation if the \
                     id is what is wrong. For a deployed upgradeable contract changing the slot \
                     orphans existing state - correct the annotation instead."
                ),
            ));
        }
    }

    // The formula written out in code, with a step missing. Uses the string-masked
    // view; the statement is bounded by `;` on both sides.
    for m in ERC7201_FORMULA.find_iter(&src.code) {
        let stmt = statement_around(&src.code, m.start());
        let missing_minus = !MINUS_ONE.is_match(stmt);
        let missing_mask = !MASK_FF.is_match(stmt);
        if !missing_minus && !missing_mask {
            continue;
        }
        let what = match (missing_minus, missing_mask) {
            (true, true) => "both the `- 1` and the `& ~bytes32(uint256(0xff))` mask",
            (true, false) => "the `- 1`",
            _ => "the `& ~bytes32(uint256(0xff))` mask",
        };
        let line = src.line_of(m.start());
        out.push(finding(
            VulnerabilitySeverity::Medium,
            VulnerabilityCategory::ERC7201NamespaceMismatch,
            85,
            "ERC-7201 Storage Location Formula Is Incomplete",
            format!(
                "This expression has the shape of the ERC-7201 formula but omits {what}. The \
                 resulting slot is not the one tooling derives from the namespace id, so layout \
                 checks validate the wrong location. Without the mask the low byte is non-zero \
                 and the 256 slots ERC-7201 reserves for the struct can run into a neighbouring \
                 hash-derived location; without the `- 1` the slot has a known keccak preimage, \
                 which is what the subtraction exists to prevent."
            ),
            line,
            src.snippet(line),
            "Use exactly `keccak256(abi.encode(uint256(keccak256(\"<id>\")) - 1)) & \
             ~bytes32(uint256(0xff))`.",
        ));
    }
}

fn erc7201_slot(id: &str) -> [u8; 32] {
    let mut slot = keccak256(&minus_one(keccak256(id.as_bytes())));
    slot[31] = 0;
    slot
}

/// Big-endian 256-bit decrement (wrapping, though keccak never yields zero).
fn minus_one(mut word: [u8; 32]) -> [u8; 32] {
    for byte in word.iter_mut().rev() {
        let (value, borrow) = byte.overflowing_sub(1);
        *byte = value;
        if !borrow {
            break;
        }
    }
    word
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Keccak-256 (the pre-NIST padding Ethereum uses). Implemented here because the
/// crate has no keccak dependency and adding one is out of scope; verified against
/// the ERC-7201 reference vector in the tests below.
fn keccak256(input: &[u8]) -> [u8; 32] {
    sponge256(input, 0x01)
}

/// Keccak[512] sponge with a 256-bit output. `domain` is the first padding byte:
/// 0x01 for Ethereum's Keccak-256, 0x06 for NIST SHA3-256 (used only to cross-check
/// the permutation against published SHA-3 vectors in the tests).
fn sponge256(input: &[u8], domain: u8) -> [u8; 32] {
    const RATE: usize = 136;
    const RC: [u64; 24] = [
        0x0000_0000_0000_0001,
        0x0000_0000_0000_8082,
        0x8000_0000_0000_808a,
        0x8000_0000_8000_8000,
        0x0000_0000_0000_808b,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8009,
        0x0000_0000_0000_008a,
        0x0000_0000_0000_0088,
        0x0000_0000_8000_8009,
        0x0000_0000_8000_000a,
        0x0000_0000_8000_808b,
        0x8000_0000_0000_008b,
        0x8000_0000_0000_8089,
        0x8000_0000_0000_8003,
        0x8000_0000_0000_8002,
        0x8000_0000_0000_0080,
        0x0000_0000_0000_800a,
        0x8000_0000_8000_000a,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8080,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8008,
    ];
    const ROTC: [u32; 24] = [
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
    ];
    const PILN: [usize; 24] = [
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
    ];

    fn permute(state: &mut [u64; 25]) {
        for rc in RC {
            let mut c = [0u64; 5];
            for x in 0..5 {
                c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
            }
            for x in 0..5 {
                let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
                for y in 0..5 {
                    state[x + 5 * y] ^= d;
                }
            }
            let mut last = state[1];
            for i in 0..24 {
                let j = PILN[i];
                let tmp = state[j];
                state[j] = last.rotate_left(ROTC[i]);
                last = tmp;
            }
            for y in 0..5 {
                let row = [
                    state[5 * y],
                    state[5 * y + 1],
                    state[5 * y + 2],
                    state[5 * y + 3],
                    state[5 * y + 4],
                ];
                for x in 0..5 {
                    state[5 * y + x] = row[x] ^ (!row[(x + 1) % 5] & row[(x + 2) % 5]);
                }
            }
            state[0] ^= rc;
        }
    }

    let mut padded = input.to_vec();
    padded.push(domain);
    // `usize::is_multiple_of` needs Rust 1.87; the crate's MSRV is 1.85.
    while padded.len() % RATE != 0 {
        padded.push(0x00);
    }
    let last = padded.len() - 1;
    padded[last] |= 0x80;

    let mut state = [0u64; 25];
    for block in padded.chunks(RATE) {
        for (i, lane) in block.chunks(8).enumerate() {
            let mut word = [0u8; 8];
            word.copy_from_slice(lane);
            state[i] ^= u64::from_le_bytes(word);
        }
        permute(&mut state);
    }

    let mut out = [0u8; 32];
    for (i, chunk) in out.chunks_mut(8).enumerate() {
        chunk.copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

// ---------------------------------------------------------------------------
// 41S-103: `transient` state variable written but never cleared
// ---------------------------------------------------------------------------

static TRANSIENT_DECL: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?m)^\s*([A-Za-z_$][\w$.]*(?:\s+payable)?)\s+(?:(?:public|private|internal)\s+)?transient\s+(?:(?:public|private|internal)\s+)?([A-Za-z_$][\w$]*)\s*;",
    )
    .expect("TRANSIENT_DECL")
});
/// `name = rhs;` - the RHS cannot start with `=` (so `==` is excluded) and cannot
/// cross a `;`.
static ASSIGNMENT: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?:^|[^\w$.\]])([A-Za-z_$][\w$]*)\s*=\s*([^=;][^;]*);").expect("ASSIGNMENT")
});
static COMPOUND_SET: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?:^|[^\w$.])([A-Za-z_$][\w$]*)\s*(?:\+\+|\+=|\|=)").expect("COMPOUND_SET")
});
static DELETE_STMT: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\bdelete\s+([A-Za-z_$][\w$]*)\s*;").expect("DELETE_STMT"));
static ZERO_LIKE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?i)^(?:0|0x0+|false|(?:address|bytes\d*|u?int\d*)\s*\(\s*0\s*\)|\w*(?:not_?entered|unlocked|idle|none)\w*)$",
    )
    .expect("ZERO_LIKE")
});
static LOCKISH: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)lock|entered|reentran|guard|status|mutex").expect("LOCKISH"));
/// A declaration of a LOCAL variable with an initialiser, e.g. `uint256 lock = 0;` or
/// `address prev = ctx;`. Used to tell a local that shadows a transient state variable's
/// name from a real write to that state variable.
static LOCAL_DECL: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?:^|[;{}])\s*(?:(?:u?int\d*|bool|address|bytes\d*|string)|[A-Za-z_$][\w$.]*)(?:\s+payable)?\s+(?:memory\s+|calldata\s+|storage\s+|payable\s+)?([A-Za-z_$][\w$]*)\s*=[^=]",
    )
    .expect("LOCAL_DECL")
});

/// Is the assignment at `at` in fact a local variable DECLARATION of `name`?
///
/// Scans back to the start of the statement and checks whether `name` is preceded by a type.
fn is_local_declaration(code: &str, at: usize, name: &str) -> bool {
    let start = code[..at].rfind([';', '{', '}']).unwrap_or(0);
    let stmt = &code[start..code[at..].find(';').map_or(code.len(), |i| at + i + 1)];
    LOCAL_DECL
        .captures(stmt)
        .is_some_and(|caps| caps.get(1).is_some_and(|m| m.as_str() == name))
}

/// Transient storage lives for the whole TRANSACTION, not the call. A transient
/// variable that is set and never reset is still set when the contract is called
/// again later in the same transaction - which is the normal case under multicall,
/// ERC-4337 bundles, EIP-7702 batches and any router. The Solidity team's guidance
/// is to always clear transient storage at the end of the call.
fn detect_transient_not_cleared(src: &Source<'_>, out: &mut Vec<Vulnerability>) {
    let decls: Vec<(usize, &str, &str)> = TRANSIENT_DECL
        .captures_iter(&src.code)
        .map(|caps| {
            let name = caps.get(2).expect("name");
            (
                src.line_of(name.start()),
                caps.get(1).expect("type").as_str(),
                name.as_str(),
            )
        })
        .collect();
    if decls.is_empty() {
        return;
    }

    let transient_names: HashSet<&str> = decls.iter().map(|d| d.2).collect();
    // Locals that hold a saved copy of a transient variable (`address prev = ctx;`).
    // Writing one back (`ctx = prev;`) is the nested-context restore pattern and
    // leaves the variable as the call found it, so it counts as clearing.
    let saved_copies: HashSet<(&str, &str)> = ASSIGNMENT
        .captures_iter(&src.code)
        .filter_map(|caps| {
            let local = caps.get(1)?.as_str();
            let source = caps.get(2)?.as_str().trim();
            transient_names.contains(source).then_some((source, local))
        })
        .collect();

    let mut set: HashSet<&str> = HashSet::new();
    let mut cleared: HashSet<&str> = HashSet::new();
    for caps in ASSIGNMENT.captures_iter(&src.code) {
        let name = caps.get(1).expect("name").as_str();
        let rhs = caps.get(2).expect("rhs").as_str().trim();
        // A LOCAL of the same name is a different variable. `uint256 lock = 0;` in some
        // unrelated function used to mark the transient `lock` as cleared and silence the
        // finding; a local initialised to a non-zero value used to mark it as set.
        if is_local_declaration(&src.code, caps.get(0).expect("group 0").start(), name) {
            continue;
        }
        if ZERO_LIKE.is_match(rhs) || saved_copies.contains(&(name, rhs)) {
            cleared.insert(name);
        } else {
            set.insert(name);
        }
    }
    for caps in COMPOUND_SET.captures_iter(&src.code) {
        set.insert(caps.get(1).expect("name").as_str());
    }
    for caps in DELETE_STMT.captures_iter(&src.code) {
        cleared.insert(caps.get(1).expect("name").as_str());
    }

    for (line, ty, name) in decls {
        if !set.contains(name) || cleared.contains(name) {
            continue;
        }
        let (title, consequence) = if LOCKISH.is_match(name) {
            (
                format!("Transient Lock `{name}` Is Never Released"),
                "Because it acts as a lock, the second entry in the same transaction reverts: \
                 the contract cannot be used twice in one multicall, ERC-4337 bundle, EIP-7702 \
                 batch or router path, and an attacker can burn a victim's batched operation by \
                 touching the contract first.",
            )
        } else {
            (
                format!("Transient Variable `{name}` Is Never Cleared"),
                "A later call in the same transaction - from a different caller, through a \
                 multicall, ERC-4337 bundle, EIP-7702 batch or router - reads the value the \
                 previous call left behind, e.g. another user's callback context, amount or \
                 authorization flag.",
            )
        };
        out.push(finding(
            VulnerabilitySeverity::Medium,
            VulnerabilityCategory::TransientStateNotCleared,
            80,
            title,
            format!(
                "`{ty} transient {name}` is assigned a non-zero value but no code path in this \
                 file resets it (`{name} = 0/false/address(0)` or `delete {name}`). Transient \
                 storage is discarded at the end of the TRANSACTION, not at the end of the \
                 call. {consequence}"
            ),
            line,
            src.snippet(line),
            format!(
                "Reset `{name}` on every exit path of the function that sets it (for a \
                 modifier: after the `_;`). The Solidity team recommends always clearing \
                 transient storage at the end of the call."
            ),
        ));
    }
}

// ---------------------------------------------------------------------------
// 41S-104: gas amounts above the EIP-7825 per-transaction cap
// ---------------------------------------------------------------------------

/// EIP-7825 (Fusaka, mainnet 2025-12-03): a transaction's gas limit is capped at 2^24.
const TX_GAS_CAP: u128 = 16_777_216;

const NUM: &str = r"0x[0-9a-fA-F]+|\d[\d_]*(?:[eE]\d+)?";

static GASLEFT_CMP: Lazy<Regex> = Lazy::new(|| {
    Regex::new(&format!(
        r"gasleft\s*\(\s*\)\s*(>=|<=|>|<)\s*({NUM}|[A-Za-z_$][\w$]*)|({NUM}|[A-Za-z_$][\w$]*)\s*(>=|<=|>|<)\s*gasleft\s*\("
    ))
    .expect("GASLEFT_CMP")
});
static GAS_FORWARD: Lazy<Regex> = Lazy::new(|| {
    Regex::new(&format!(
        r"(?:\bgas\s*:\s*|\.\s*gas\s*\(\s*)({NUM}|[A-Za-z_$][\w$]*)\s*[,)}}]"
    ))
    .expect("GAS_FORWARD")
});
static UINT_CONST: Lazy<Regex> = Lazy::new(|| {
    Regex::new(&format!(
        r"\bconstant\s+([A-Za-z_$][\w$]*)\s*=\s*({NUM})\s*;"
    ))
    .expect("UINT_CONST")
});

fn parse_uint(literal: &str) -> Option<u128> {
    let clean = literal.replace('_', "");
    if let Some(hex_digits) = clean.strip_prefix("0x") {
        return u128::from_str_radix(hex_digits, 16).ok();
    }
    if let Some((mantissa, exponent)) = clean.split_once(['e', 'E']) {
        let pow = 10u128.checked_pow(exponent.parse().ok()?)?;
        return mantissa.parse::<u128>().ok()?.checked_mul(pow);
    }
    clean.parse().ok()
}

/// Since Fusaka no transaction can carry more than 16,777,216 gas, so `gasleft()`
/// can never exceed it. A `require(gasleft() >= N)` with N above the cap can never
/// pass: the function is permanently uncallable. Such thresholds were reasonable
/// against a 30M/45M block limit and appear in batchers, relayers and keepers.
fn detect_gas_cap(src: &Source<'_>, out: &mut Vec<Vulnerability>) {
    let constants: HashMap<&str, u128> = UINT_CONST
        .captures_iter(&src.code)
        .filter_map(|caps| {
            let value = parse_uint(caps.get(2)?.as_str())?;
            Some((caps.get(1)?.as_str(), value))
        })
        .collect();
    let resolve = |token: &str| -> Option<u128> {
        if token.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            parse_uint(token)
        } else {
            constants.get(token).copied()
        }
    };

    for caps in GASLEFT_CMP.captures_iter(&src.code) {
        // Either `gasleft() <op> value` (groups 1, 2) or `value <op> gasleft()` (groups 3, 4).
        let (op, token, gas_on_left) = match (caps.get(1), caps.get(2), caps.get(3), caps.get(4)) {
            (Some(op), Some(token), _, _) => (op.as_str(), token, true),
            (_, _, Some(token), Some(op)) => (op.as_str(), token, false),
            _ => continue,
        };
        let Some(value) = resolve(token.as_str()).filter(|v| *v > TX_GAS_CAP) else {
            continue;
        };
        // Normalise to "gasleft() must be >= / > value" (gas on the left of the operator).
        let demands_more_gas_than_cap =
            matches!((gas_on_left, op), (true, ">=" | ">") | (false, "<=" | "<"));
        let line = src.line_of(caps.get(0).expect("group 0").start());
        let (severity, confidence, outcome) = if demands_more_gas_than_cap {
            (
                VulnerabilitySeverity::High,
                90,
                "the condition is always FALSE: a `require`/`if` guard of this shape reverts on \
                 every call and the function is permanently uncallable",
            )
        } else {
            (
                VulnerabilitySeverity::Medium,
                75,
                "the condition is always TRUE: as a `require` it is a no-op, as an `if` the \
                 branch (typically an early return or revert) is taken on every call",
            )
        };
        out.push(finding(
            severity,
            VulnerabilityCategory::EIP7825GasCapExceeded,
            confidence,
            "gasleft() Compared Against a Value Above the EIP-7825 Transaction Gas Cap",
            format!(
                "`gasleft()` is compared with {value}, which is above 16,777,216 (2^24) - the \
                 per-transaction gas limit EIP-7825 enforces since the Fusaka hard fork \
                 (mainnet, December 2025). No transaction can start with more gas than the cap, \
                 so the comparison has a fixed outcome: {outcome}. Thresholds like this were \
                 sized against the 30M+ block gas limit."
            ),
            line,
            src.snippet(line),
            "Re-derive the threshold from what the operation needs and keep it well under \
             16,777,216; split work that no longer fits into several transactions (paginate \
             the batch).",
        ));
    }

    for caps in GAS_FORWARD.captures_iter(&src.code) {
        let token = caps.get(1).expect("operand");
        let Some(value) = resolve(token.as_str()).filter(|v| *v > TX_GAS_CAP) else {
            continue;
        };
        let line = src.line_of(caps.get(0).expect("group 0").start());
        out.push(finding(
            VulnerabilitySeverity::Low,
            VulnerabilityCategory::EIP7825GasCapExceeded,
            85,
            "External Call Forwards More Gas Than a Transaction Can Hold (EIP-7825)",
            format!(
                "The call requests {value} gas, above the 16,777,216 per-transaction cap \
                 (EIP-7825, Fusaka). The EVM silently clamps the forward to 63/64 of what is \
                 left, so the callee can never receive the budget this code promises it. A \
                 callee that needs that much gas now runs out of gas on every call, and an \
                 'explicit gas limit' that was meant to bound the callee bounds nothing."
            ),
            line,
            src.snippet(line),
            "Size the forward from the callee's real requirement (well under 2^24) and split \
             oversized operations across transactions.",
        ));
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn run(source: &str) -> Vec<Vulnerability> {
        analyze(source, &crate::parser::strip_comments(source))
    }

    fn titles(source: &str) -> Vec<String> {
        run(source).into_iter().map(|v| v.title).collect()
    }

    #[test]
    fn keccak_matches_known_vectors() {
        assert_eq!(
            hex(&keccak256(b"")),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
        // transfer(address,uint256) selector.
        assert!(hex(&keccak256(b"transfer(address,uint256)")).starts_with("a9059cbb"));
        // Same sponge with the NIST domain byte, against SHA3-256 vectors: the empty
        // string, and the standard 200 x 0xa3 message that spans two rate blocks.
        assert_eq!(
            hex(&sponge256(b"", 0x06)),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        assert_eq!(
            hex(&sponge256(&[0xa3; 200], 0x06)),
            "79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787"
        );
    }

    #[test]
    fn erc7201_reference_vector() {
        // From the ERC-7201 specification.
        assert_eq!(
            hex(&erc7201_slot("example.main")),
            "183a6125c38840424c4a85fa12bab2ab606c4b6d0e7cc73c0c06ba5300eab500"
        );
        // OpenZeppelin Initializable.
        assert_eq!(
            hex(&erc7201_slot("openzeppelin.storage.Initializable")),
            "f0c57e16840df040f15088dc2f81fe391c3923bec73e23a9662efc9c229c6a00"
        );
    }

    #[test]
    fn unrelated_source_is_free() {
        assert!(run("contract A { uint256 x; function f() external { x = 1; } }").is_empty());
    }

    #[test]
    fn sender_used_but_not_checked_is_not_a_guard() {
        assert!(!has_sender_check(
            "IPoolManager(msg.sender).take(c, to, amount);"
        ));
        assert!(has_sender_check(
            "require(msg.sender == address(poolManager));"
        ));
        assert!(has_sender_check(
            "if (msg.sender != endpoint) revert Nope();"
        ));
        assert!(has_sender_check("require(trusted[msg.sender], \"no\");"));
    }

    #[test]
    fn modifier_names_ignore_keywords_and_arguments() {
        assert_eq!(
            modifier_names(" external payable override(A, B) onlyRole(X) returns (bytes memory)"),
            vec!["onlyRole".to_string()]
        );
        assert!(modifier_names(" external nonReentrant whenNotPaused").is_empty());
    }

    #[test]
    fn gas_literals_parse() {
        assert_eq!(parse_uint("30_000_000"), Some(30_000_000));
        assert_eq!(parse_uint("3e7"), Some(30_000_000));
        assert_eq!(parse_uint("0x1000000"), Some(16_777_216));
    }

    #[test]
    fn gas_cap_boundary() {
        let at_cap = "contract A { function f() external { require(gasleft() >= 16_777_216); } }";
        assert!(titles(at_cap).is_empty());
        let over = "contract A { function f() external { require(gasleft() >= 16_777_217); } }";
        assert_eq!(titles(over).len(), 1);
    }

    #[test]
    fn gas_cap_direction_sets_severity() {
        // `gasleft() >= N` (or `N <= gasleft()`) can never hold: the guard always fails.
        for always_false in [
            "contract A { function f() external { require(gasleft() > 30_000_000); } }",
            "contract A { function f() external { require(30_000_000 <= gasleft()); } }",
        ] {
            let found = run(always_false);
            assert_eq!(found.len(), 1, "{always_false}");
            assert_eq!(found[0].severity, VulnerabilitySeverity::High);
            assert!(found[0].description.contains("always FALSE"));
        }
        // `gasleft() < N` always holds: a no-op require, or an always-taken branch.
        for always_true in [
            "contract A { function f() external { require(gasleft() < 30_000_000); } }",
            "contract A { function f() external { if (30_000_000 > gasleft()) { return; } } }",
        ] {
            let found = run(always_true);
            assert_eq!(found.len(), 1, "{always_true}");
            assert_eq!(found[0].severity, VulnerabilitySeverity::Medium);
            assert!(found[0].description.contains("always TRUE"));
        }
    }

    #[test]
    fn comment_and_string_mentions_do_not_fire() {
        let source = r#"
contract A {
    // function unlockCallback(bytes calldata) external {} poolManager
    string constant NOTE = "function lzCompose(address a) external { x = 1; }";
    /* require(gasleft() > 30_000_000); */
    function f() external pure returns (uint256) { return 1; }
}"#;
        assert!(run(source).is_empty(), "{:?}", titles(source));
    }

    #[test]
    fn inherited_guards_are_trusted() {
        // v4-periphery SafeCallback shape: the modifier lives in a parent file.
        let safe_callback = r#"
abstract contract SafeCallback is ImmutableState, IUnlockCallback {
    function unlockCallback(bytes calldata data) external onlyPoolManager returns (bytes memory) {
        return _unlockCallback(data);
    }
}"#;
        assert!(run(safe_callback).is_empty(), "{:?}", titles(safe_callback));

        // An inherited `_check*` helper called first thing.
        let helper = r#"
contract Composer is Base {
    function lzCompose(address _from, bytes32, bytes calldata m, address, bytes calldata) external payable {
        _checkEndpointAndPeer(_from);
        _handle(m);
    }
}"#;
        assert!(run(helper).is_empty(), "{:?}", titles(helper));
    }

    #[test]
    fn builtin_require_is_not_a_guard_helper() {
        let source = r#"
contract R {
    IPoolManager poolManager;
    function unlockCallback(bytes calldata data) external returns (bytes memory) {
        require(data.length > 0, "empty");
        assert(data.length < 1000);
        return data;
    }
}"#;
        assert_eq!(titles(source).len(), 1, "{:?}", titles(source));
    }

    #[test]
    fn self_permit_without_a_pull_is_not_flagged() {
        // Uniswap SelfPermit shape: the permit IS the whole function.
        let source = r#"
contract SelfPermit {
    function selfPermit(address token, uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s) public payable {
        IERC20Permit(token).permit(msg.sender, address(this), value, deadline, v, r, s);
    }
}"#;
        assert!(run(source).is_empty(), "{:?}", titles(source));
    }

    #[test]
    fn erc7540_unused_owner_means_msg_sender_funds() {
        let source = r#"
contract V {
    function requestDeposit(uint256 assets, address controller, address owner) external returns (uint256) {
        asset.transferFrom(msg.sender, address(this), assets);
        pending[controller] += assets;
        return 0;
    }
}"#;
        assert!(run(source).is_empty(), "{:?}", titles(source));
    }

    #[test]
    fn p256_memory_offset_0x100_is_not_a_target() {
        // 0x100 as a MEMORY offset in a modexp (0x05) call, not the call target.
        let source = r#"
contract A {
    function modexp() external view returns (bool ok) {
        assembly { ok := staticcall(gas(), 0x05, 0x100, 0xc0, 0x100, 0x20) }
    }
}"#;
        assert!(run(source).is_empty(), "{:?}", titles(source));
    }
}
