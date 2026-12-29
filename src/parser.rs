use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Result;
use std::path::Path;

// Compiled once per process — version parsing runs for every scanned file.
/// A version in a pragma. The patch is optional: `pragma solidity ^0.8;` is legal and
/// requiring three components meant such a file got no `CompilerInfo` at all -- no version,
/// no EVM feature set, and no compiler advisories.
static VERSION_TRIPLE_RE: Lazy<regex::Regex> =
    Lazy::new(|| regex::Regex::new(r"(\d+)\.(\d+)(?:\.(\d+))?").unwrap());

/// Exclusive upper bound of a range pragma, e.g. the `<0.9.0` in `>=0.4.22 <0.9.0`.
/// The patch is captured because it decides whether the minor is still permitted.
static PRAGMA_UPPER_BOUND_RE: Lazy<regex::Regex> =
    Lazy::new(|| regex::Regex::new(r"<\s*(\d+)\.(\d+)(?:\.(\d+))?").unwrap());

/// Any `major.minor` pair appearing in a pragma.
static PRAGMA_VERSION_PAIR_RE: Lazy<regex::Regex> =
    Lazy::new(|| regex::Regex::new(r"(\d+)\.(\d+)(?:\.\d+)?").unwrap());

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CompilerVersion {
    V04, // 0.4.x - Very old, many issues
    V05, // 0.5.x - Breaking changes from 0.4
    V06, // 0.6.x - Try-catch, array slices
    V07, // 0.7.x - Last version before overflow protection
    V08, // 0.8.x - Built-in overflow protection
}

#[derive(Debug, Clone, PartialEq)]
pub struct DetailedVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl std::fmt::Display for DetailedVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// How the pragma constrains the compiler version.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum PragmaConstraint {
    /// `^0.8.19` — allows patches but not minor bumps
    Caret,
    /// `>=0.8.0` — allows any version at or above
    GreaterEqual,
    /// `>=0.8.0 <0.9.0` — bounded range
    Range,
    /// `0.8.19` — exact pinned version (no operator)
    Exact,
    /// `>0.8.0` — strictly greater
    Greater,
    /// Other or unparseable constraint
    Other,
}

impl std::fmt::Display for PragmaConstraint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PragmaConstraint::Caret => write!(f, "Floating (^)"),
            PragmaConstraint::GreaterEqual => write!(f, "Floating (>=)"),
            PragmaConstraint::Range => write!(f, "Range"),
            PragmaConstraint::Greater => write!(f, "Floating (>)"),
            PragmaConstraint::Exact => write!(f, "Pinned"),
            PragmaConstraint::Other => write!(f, "Unknown"),
        }
    }
}

/// How outdated the compiler version is.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum VersionAge {
    /// At or above the latest stable release in the bundled advisory snapshot
    Current,
    /// Recent 0.8.x, below the bundled latest stable release
    Recent,
    /// Getting old (0.8.0-0.8.19)
    Aging,
    /// Pre-0.8 without overflow protection (0.6-0.7)
    Outdated,
    /// Critically old (0.4-0.5)
    Critical,
}

impl std::fmt::Display for VersionAge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VersionAge::Current => write!(f, "Current"),
            VersionAge::Recent => write!(f, "Recent"),
            VersionAge::Aging => write!(f, "Aging"),
            VersionAge::Outdated => write!(f, "Outdated"),
            VersionAge::Critical => write!(f, "Critically Outdated"),
        }
    }
}

/// EVM features available at a given compiler version.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvmFeatures {
    /// Built-in overflow/underflow protection (0.8+)
    pub overflow_protection: bool,
    /// try/catch for external calls (0.6+)
    pub try_catch: bool,
    /// Custom errors with `error` keyword (0.8.4+)
    pub custom_errors: bool,
    /// User-defined value types (0.8.8+)
    pub user_defined_value_types: bool,
    /// PUSH0 opcode / Shanghai EVM target (0.8.20+)
    pub push0_opcode: bool,
    /// Transient storage TSTORE/TLOAD (0.8.24+)
    pub transient_storage: bool,
    /// Immutable variables (0.6.5+)
    pub immutable_vars: bool,
    /// ABI coder v2 by default (0.8.0+)
    pub abi_coder_v2_default: bool,
}

/// Comprehensive compiler version information extracted from a Solidity source file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompilerInfo {
    /// The raw pragma line (e.g., "pragma solidity ^0.8.19;")
    pub pragma_raw: String,
    /// Parsed version string (e.g., "0.8.19")
    pub version_string: String,
    /// Major.minor.patch components
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    /// How the pragma constrains the version
    pub constraint: PragmaConstraint,
    /// Whether the pragma is floating (allows different versions to compile)
    pub is_floating: bool,
    /// How old this version is
    pub age: VersionAge,
    /// The latest recommended Solidity version
    pub latest_recommended: String,
    /// Whether an upgrade is recommended
    pub upgrade_recommended: bool,
    /// EVM features available at this version
    pub evm_features: EvmFeatures,
    /// Legacy field name: number of official SOL-* advisories for the stated version.
    /// Does not mean that this source triggers those bugs.
    pub known_cves: usize,
    /// Date on which the bundled advisory snapshot was verified.
    pub advisory_database_date: String,
    /// Whether the pragma identifies exactly one release rather than a range.
    pub version_is_exact: bool,
    /// Security recommendation based on version analysis
    pub security_note: String,
}

/// Decode raw file bytes into analysable source text.
///
/// Returns the text plus whether invalid UTF-8 had to be replaced, or a human-readable
/// reason when the bytes are not source text at all. Normalisations applied:
/// - a leading UTF-8 byte-order mark is dropped (it otherwise hides a first-line pragma);
/// - lone `\r` line endings become `\n` (Solidity treats CR as a line terminator; without
///   this a classic-Mac file is one giant line and everything after the first `//` is
///   swallowed as a comment). `\r\n` is left untouched so CRLF files scan exactly as before.
pub fn decode_source(bytes: &[u8]) -> std::result::Result<(String, bool), String> {
    let nul_count = bytes.iter().filter(|&&b| b == 0).count();
    let (text, lossy) = match std::str::from_utf8(bytes) {
        Ok(text) => {
            // Valid UTF-8 that is mostly NULs is UTF-16/UTF-32 text or a sparse binary.
            if nul_count * 10 > bytes.len() {
                return Err("not UTF-8 text (looks like UTF-16 or binary data)".to_string());
            }
            (text.to_string(), false)
        }
        Err(_) => {
            if nul_count > 0 {
                return Err(
                    "binary or non-UTF-8 (UTF-16?) content, not Solidity source".to_string()
                );
            }
            let text = String::from_utf8_lossy(bytes).into_owned();
            let replaced = text.chars().filter(|&c| c == '\u{FFFD}').count();
            // More than 5% undecodable (and not just a couple of stray bytes in a tiny
            // file) means this is not text in any encoding we can usefully analyse.
            if replaced >= 16 && replaced * 20 > bytes.len() {
                return Err("mostly undecodable bytes, not Solidity source".to_string());
            }
            (text, true)
        }
    };

    let text = match text.strip_prefix('\u{FEFF}') {
        Some(stripped) => stripped.to_string(),
        None => text,
    };

    Ok((normalize_lone_cr(text), lossy))
}

/// Replace `\r` that is not part of a `\r\n` pair with `\n`.
fn normalize_lone_cr(text: String) -> String {
    let bytes = text.as_bytes();
    let has_lone_cr = bytes
        .iter()
        .enumerate()
        .any(|(i, &b)| b == b'\r' && bytes.get(i + 1) != Some(&b'\n'));
    if !has_lone_cr {
        return text;
    }
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\r' && chars.peek() != Some(&'\n') {
            out.push('\n');
        } else {
            out.push(c);
        }
    }
    out
}

pub struct SolidityParser;

impl Default for SolidityParser {
    fn default() -> Self {
        Self::new()
    }
}

impl SolidityParser {
    pub fn new() -> Self {
        Self
    }

    /// Read a source file for analysis, tolerating the encodings real repositories contain.
    ///
    /// `fs::read_to_string` rejects a whole file over a single stray byte, so one Latin-1
    /// character in a comment made the scanner skip the contract entirely. Invalid UTF-8
    /// is now decoded lossily (with a warning on stderr), while content that is clearly not
    /// text (NUL bytes: binaries, UTF-16) is still refused with an explicit reason.
    pub fn read_file<P: AsRef<Path>>(&self, path: P) -> Result<String> {
        let path = path.as_ref();
        let bytes = fs::read(path)?;
        let (content, lossy) = decode_source(&bytes)
            .map_err(|reason| std::io::Error::new(std::io::ErrorKind::InvalidData, reason))?;
        if lossy {
            eprintln!(
                "Warning: {} is not valid UTF-8; invalid bytes were replaced before scanning",
                path.display()
            );
        }
        Ok(content)
    }

    pub fn get_pragma_version(&self, content: &str) -> Option<String> {
        static PRAGMA: Lazy<regex::Regex> =
            // The space after `solidity` is optional: `pragma solidity^0.7.6;` compiles,
            // and failing to match it meant no compiler version and no advisories at all.
            Lazy::new(|| {
                regex::Regex::new(r"(?m)^[ \t]*pragma\s+solidity\s*([^;]+);").unwrap()
            });
        let code = strip_comments(content);
        let captures = PRAGMA.captures(&code)?;
        Some(format!("pragma solidity {};", captures[1].trim()))
    }

    /// Determine which compiler generation's rule set applies to this source.
    ///
    /// The version selected is the HIGHEST the pragma permits, because that is what the
    /// project will actually be compiled with. This matters for range pragmas: the old
    /// implementation was an ordered chain of `pragma.contains("0.4.")` tests against the
    /// whole pragma string, so the ubiquitous `pragma solidity >=0.4.22 <0.9.0;` matched
    /// the first arm and was treated as Solidity 0.4 — running the entire legacy 0.4 rule
    /// set, including pre-0.8 unchecked-arithmetic findings, against code that in practice
    /// compiles under 0.8 and has built-in overflow checks.
    pub fn get_compiler_version(&self, content: &str) -> Option<CompilerVersion> {
        let pragma = self.get_pragma_version(content)?;

        // An exclusive upper bound (`<0.9.0`) caps the range: the highest usable minor is
        // one below it. This dominates any lower bound present in the same pragma.
        if let Some(caps) = PRAGMA_UPPER_BOUND_RE.captures(&pragma) {
            if let (Some(major), Some(minor)) = (caps.get(1), caps.get(2)) {
                let major: u32 = major.as_str().parse().ok()?;
                let minor: u32 = minor.as_str().parse().ok()?;
                // `<0.9.0` permits 0.8.x, so the minor drops by one -- but only when the
                // bound excludes the whole minor. `<0.7.6` still permits 0.7.5, and dropping
                // to 0.6 there ran the 0.6 rule set (with its fabricated "Array Bounds Check
                // Bypass" Critical) against 0.7 code.
                let patch: u32 = caps
                    .get(3)
                    .and_then(|p| p.as_str().parse().ok())
                    .unwrap_or(0);
                let effective_minor = if patch > 0 {
                    minor
                } else {
                    minor.saturating_sub(1)
                };
                return Self::minor_to_compiler_version(major, effective_minor);
            }
        }

        // Otherwise take the highest minor version mentioned anywhere in the pragma,
        // which covers both a bare pin (`0.8.20`) and a floor (`^0.8.0`, `>=0.6.2`).
        let mut best: Option<(u32, u32)> = None;
        for caps in PRAGMA_VERSION_PAIR_RE.captures_iter(&pragma) {
            let major: u32 = caps.get(1)?.as_str().parse().ok()?;
            let minor: u32 = caps.get(2)?.as_str().parse().ok()?;
            if best.is_none_or(|(bmaj, bmin)| (major, minor) > (bmaj, bmin)) {
                best = Some((major, minor));
            }
        }
        let (major, minor) = best?;
        Self::minor_to_compiler_version(major, minor)
    }

    /// Map a `major.minor` pair onto the coarse rule-set generation.
    ///
    /// Anything at or above 0.8 uses the 0.8 rule set; that is the newest generation the
    /// scanner models, and later releases keep 0.8's checked-arithmetic semantics.
    fn minor_to_compiler_version(major: u32, minor: u32) -> Option<CompilerVersion> {
        if major > 0 || minor >= 8 {
            return Some(CompilerVersion::V08);
        }
        match minor {
            7 => Some(CompilerVersion::V07),
            6 => Some(CompilerVersion::V06),
            5 => Some(CompilerVersion::V05),
            0..=4 => Some(CompilerVersion::V04),
            _ => None,
        }
    }

    pub fn get_detailed_version(&self, content: &str) -> Option<DetailedVersion> {
        if let Some(pragma) = self.get_pragma_version(content) {
            // Extract version number from pragma
            // Handles formats like: "^0.8.19", ">=0.8.0", "0.8.20", etc.
            if let Some(captures) = VERSION_TRIPLE_RE.captures(&pragma) {
                let major = captures.get(1)?.as_str().parse().ok()?;
                let minor = captures.get(2)?.as_str().parse().ok()?;
                // `^0.8` means 0.8.0 for every purpose this value is put to.
                let patch = captures
                    .get(3)
                    .and_then(|p| p.as_str().parse().ok())
                    .unwrap_or(0);

                return Some(DetailedVersion {
                    major,
                    minor,
                    patch,
                });
            }
        }
        None
    }

    /// Extract comprehensive compiler information from contract source.
    /// Returns None if no pragma solidity statement is found.
    pub fn extract_compiler_info(&self, content: &str) -> Option<CompilerInfo> {
        let pragma_raw = self.get_pragma_version(content)?;
        let detailed = self.get_detailed_version(content)?;

        let version_string = format!("{}.{}.{}", detailed.major, detailed.minor, detailed.patch);

        // Only a bare version (optionally prefixed by =) identifies one release.
        // A range's floor is not evidence of the compiler that built the contract.
        static EXACT_VERSION: Lazy<regex::Regex> =
            Lazy::new(|| regex::Regex::new(r"^=?\s*\d+\.\d+\.\d+\s*;$").unwrap());
        let after_solidity = pragma_raw
            .strip_prefix("pragma solidity")
            .unwrap_or("")
            .trim();
        let constraint = if EXACT_VERSION.is_match(after_solidity) {
            PragmaConstraint::Exact
        } else if after_solidity.contains('<') || after_solidity.contains("||") {
            PragmaConstraint::Range
        } else if after_solidity.starts_with('^') {
            PragmaConstraint::Caret
        } else if after_solidity.starts_with(">=") {
            PragmaConstraint::GreaterEqual
        } else if after_solidity.starts_with('>') {
            PragmaConstraint::Greater
        } else {
            PragmaConstraint::Other
        };
        let version_is_exact = constraint == PragmaConstraint::Exact;
        let is_floating = !version_is_exact;
        let database = &crate::compiler_advisories::DATABASE;
        let latest = crate::compiler_advisories::version_tuple(&database.latest_solidity)
            .expect("validated latest compiler version");
        let selected = (detailed.major, detailed.minor, detailed.patch);
        let age = match selected {
            (0, 0..=5, _) => VersionAge::Critical,
            (0, 6..=7, _) => VersionAge::Outdated,
            (0, 8, 0..=19) => VersionAge::Aging,
            _ if selected < latest => VersionAge::Recent,
            _ => VersionAge::Current,
        };
        let latest_recommended = database.latest_solidity.clone();
        // Unknown/range-selected compilers must be checked, not asserted outdated.
        let upgrade_recommended = version_is_exact && selected < latest;

        // Determine EVM features
        let evm_features = EvmFeatures {
            overflow_protection: detailed.minor >= 8 || detailed.major > 0,
            try_catch: (detailed.minor >= 6 || detailed.major > 0),
            custom_errors: (detailed.minor > 8 || (detailed.minor == 8 && detailed.patch >= 4))
                || detailed.major > 0,
            user_defined_value_types: (detailed.minor > 8
                || (detailed.minor == 8 && detailed.patch >= 8))
                || detailed.major > 0,
            push0_opcode: (detailed.minor > 8 || (detailed.minor == 8 && detailed.patch >= 20))
                || detailed.major > 0,
            transient_storage: (detailed.minor > 8
                || (detailed.minor == 8 && detailed.patch >= 24))
                || detailed.major > 0,
            immutable_vars: (detailed.minor > 6 || (detailed.minor == 6 && detailed.patch >= 5))
                || detailed.major > 0,
            abi_coder_v2_default: detailed.minor >= 8 || detailed.major > 0,
        };

        // Count known CVEs
        let cves = self.is_version_vulnerable(&detailed);
        let known_cves = cves.len();

        let security_note = if !version_is_exact {
            format!("The pragma allows multiple compiler versions. {} is its first stated version, not verified build metadata. Resolve the compiler, optimizer, viaIR and EVM target before applying advisories. Latest verified release: {} (snapshot {}).", version_string, latest_recommended, database.checked_at)
        } else if selected > latest {
            format!("Solidity {} is newer than the advisory snapshot verified {}. Update the scanner's knowledge before assessing compiler risk.", version_string, database.checked_at)
        } else {
            format!("Solidity {} falls in {} official compiler advisory range(s). Applicability depends on code and build settings; these are not confirmed source defects. Latest verified stable: {} (snapshot {}).", version_string, known_cves, latest_recommended, database.checked_at)
        };

        Some(CompilerInfo {
            pragma_raw,
            version_string,
            major: detailed.major,
            minor: detailed.minor,
            patch: detailed.patch,
            constraint,
            is_floating,
            age,
            latest_recommended,
            upgrade_recommended,
            evm_features,
            known_cves,
            advisory_database_date: database.checked_at.clone(),
            version_is_exact,
            security_note,
        })
    }

    /// Official version-range advisories, without asserting source applicability.
    pub fn is_version_vulnerable(&self, version: &DetailedVersion) -> Vec<String> {
        crate::compiler_advisories::bugs_for_version(version)
            .iter()
            .map(|bug| bug.advisory_text())
            .collect()
    }
}

/// Strip Solidity comments, preserving line count and column positions.
///
/// Every comment character is replaced by a space and every newline is kept, so a
/// stripped line has the same index and length as the raw line it came from. This is a
/// real state machine: it understands string literals, so `"https://example.com"` and
/// `revert("/* not a comment */")` survive intact.
///
/// This is the single source of truth for comment stripping. Three near-identical
/// copies previously existed; two of them used `line.split("//").next()`, which
/// truncated any line containing a URL in a string literal, and treated a continuation
/// line beginning with `*` as a comment.
///
/// Note: non-ASCII characters inside comments each become one ASCII space, so *byte*
/// offsets are not preserved for such files — line and character indices are.
pub fn strip_comments(content: &str) -> String {
    strip(content, false)
}

/// Like [`strip_comments`], and additionally blanks the CONTENTS of string literals
/// (the quotes stay, so the token structure is unchanged). Line numbers and character
/// indices are preserved.
///
/// This is the input every brace matcher must use. `strip_comments` keeps literals, so
/// `emit Log("{");` -- or any on-chain-metadata contract building `'{"name":"'` -- left an
/// unbalanced `{` that made the enclosing function's block never close. The function was
/// then not indexed, its findings were judged as contract-level, and a neighbour's
/// `onlyOwner` excused them.
pub fn strip_comments_and_strings(content: &str) -> String {
    strip(content, true)
}

fn strip(content: &str, mask_strings: bool) -> String {
    #[derive(PartialEq)]
    enum State {
        Code,
        LineComment,
        BlockComment,
        DoubleQuote,
        SingleQuote,
    }
    let mut out = String::with_capacity(content.len());
    let mut state = State::Code;
    let mut chars = content.chars().peekable();
    while let Some(c) = chars.next() {
        match state {
            State::Code => match c {
                '/' if chars.peek() == Some(&'/') => {
                    state = State::LineComment;
                    out.push(' ');
                }
                '/' if chars.peek() == Some(&'*') => {
                    state = State::BlockComment;
                    out.push(' ');
                }
                '"' => {
                    state = State::DoubleQuote;
                    out.push(c);
                }
                '\'' => {
                    state = State::SingleQuote;
                    out.push(c);
                }
                _ => out.push(c),
            },
            State::LineComment => {
                if c == '\n' {
                    state = State::Code;
                    out.push('\n');
                } else {
                    out.push(' ');
                }
            }
            State::BlockComment => {
                if c == '*' && chars.peek() == Some(&'/') {
                    chars.next();
                    out.push_str("  ");
                    state = State::Code;
                } else if c == '\n' {
                    out.push('\n');
                } else {
                    out.push(' ');
                }
            }
            State::DoubleQuote | State::SingleQuote => {
                let quote = if state == State::DoubleQuote {
                    '"'
                } else {
                    '\''
                };
                if c == '\\' {
                    out.push(if mask_strings { ' ' } else { c });
                    if let Some(next) = chars.next() {
                        out.push(if mask_strings && next != '\n' {
                            ' '
                        } else {
                            next
                        });
                    }
                } else {
                    if c == quote || c == '\n' {
                        state = State::Code;
                    }
                    out.push(if mask_strings && c != quote && c != '\n' {
                        ' '
                    } else {
                        c
                    });
                }
            }
        }
    }
    out
}
