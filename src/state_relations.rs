//! State-relationship detections (41S-105 .. 41S-107).
//!
//! The rule catalogue looks for a dangerous line. The bugs auditors actually report
//! are mostly about how pieces of state relate to each other across functions, and no
//! single line shows them. These rules compare what several functions do to the same
//! piece of state:
//!
//! * **41S-105 One-way registry flag.** An admin-maintained allowlist
//!   (`mapping(K => bool)` gating a `require`) that is only ever set to `true`. An
//!   entry that turns bad (depegged payment token, compromised adapter) can never be
//!   withdrawn.
//! * **41S-106 Derived-field formula drift.** The same field (`releaseRate`) is
//!   recomputed by division in several places, and one recomputation reads a strict
//!   subset of the inputs another uses: it forgot a term (`stepsClaimed`,
//!   `amountClaimed`).
//! * **41S-107 Settlement reads a live fee.** A function that settles an existing
//!   record (a listing with a creation timestamp) charges a fee read from mutable
//!   configuration instead of the value in force when the record was created, and
//!   the record has no field that snapshots it.
//!
//! Same source model and guarantees as `detections_2026`: masked input (comments and
//! string literals blanked), balanced-delimiter extents, `contains` prefilters.

use crate::detections_2026::{
    finding, has_word, match_delim, split_params, statement_around, Func, Source,
};
use crate::vulnerabilities::{Vulnerability, VulnerabilityCategory, VulnerabilitySeverity};
use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::{BTreeSet, HashMap};

/// Runs every state-relationship detection.
///
/// * `raw` - the original source (snippets).
/// * `stripped` - the comment-stripped view produced by the scanner.
pub fn analyze(raw: &str, stripped: &str) -> Vec<Vulnerability> {
    let has_bool_mapping = stripped.contains("bool") && stripped.contains("mapping");
    let has_division = stripped.contains('/');
    let has_struct = stripped.contains("struct ") && stripped.contains(" storage ");
    if !has_bool_mapping && !has_division && !has_struct {
        return Vec::new();
    }

    let src = Source::new(raw, stripped);
    let mut findings = Vec::new();
    if has_bool_mapping {
        detect_one_way_registry(&src, &mut findings);
    }
    if has_division {
        detect_formula_drift(&src, &mut findings);
    }
    if has_struct {
        detect_live_fee_at_settlement(&src, &mut findings);
    }
    findings
}

static IDENT: Lazy<Regex> = Lazy::new(|| Regex::new(r"[A-Za-z_$][\w$]*").expect("IDENT"));

/// The function whose body contains byte `offset` of `Source::code`.
fn enclosing_func<'s>(src: &'s Source<'_>, offset: usize) -> Option<&'s Func> {
    src.funcs()
        .iter()
        .find(|f| f.body_off <= offset && offset < f.body_off + f.body.len())
}

fn inside_any_func(src: &Source<'_>, offset: usize) -> bool {
    enclosing_func(src, offset).is_some()
}

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

/// Every whole-word occurrence of `word` in `text`, as byte offsets.
fn word_offsets(text: &str, word: &str) -> Vec<usize> {
    let bytes = text.as_bytes();
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'$';
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(rel) = text[from..].find(word) {
        let start = from + rel;
        let end = start + word.len();
        if (start == 0 || !is_ident(bytes[start - 1]))
            && (end >= bytes.len() || !is_ident(bytes[end]))
        {
            out.push(start);
        }
        from = end;
    }
    out
}

// ---------------------------------------------------------------------------
// 41S-105: admin allowlist that can only grow
// ---------------------------------------------------------------------------

static BOOL_MAPPING: Lazy<Regex> = Lazy::new(|| {
    // `mapping(address => bool) public isSupported;`, including named key/value
    // parameters (`mapping(address token => bool ok)`). Single-level only.
    Regex::new(
        r"\bmapping\s*\(\s*[\w.$]+(?:\s+[\w$]+)?\s*=>\s*bool(?:\s+[\w$]+)?\s*\)\s*(?:(?:public|internal|private)\s+)?([A-Za-z_$][\w$]*)\s*;",
    )
    .expect("BOOL_MAPPING")
});

/// Flags whose set-once behaviour is the design: replay protection, one-shot claims,
/// completed actions. Never removing them is correct.
static ONE_SHOT_NAME: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?i)used|claimed|spent|executed|processed|nonce|minted|redeemed|initiali[sz]ed|consumed|seen|finali[sz]ed|revealed|voted|done|complete|cancel|settled|withdrawn|registered|paid|filled",
    )
    .expect("ONE_SHOT_NAME")
});

enum Use {
    /// `name[key] = true`, with the key expression.
    SetTrue(String),
    /// Any other write or a `delete`: the entry can be cleared.
    Clear,
    /// `name[key]` read in a condition without negation: the flag grants something.
    PositiveGate,
    Other,
}

fn classify_use(code: &str, at: usize, name: &str) -> Use {
    let bytes = code.as_bytes();
    let before = code[..at].trim_end();
    if before.ends_with("delete") {
        return Use::Clear;
    }
    let open = skip_ws(bytes, at + name.len());
    if bytes.get(open) != Some(&b'[') {
        // Passed as a storage reference to a helper we do not follow: cannot prove
        // the entry is never cleared.
        return Use::Clear;
    }
    let Some(close) = match_delim(bytes, open, b'[', b']') else {
        return Use::Other;
    };
    let key = code[open + 1..close].trim().to_string();
    let next = skip_ws(bytes, close + 1);
    match (bytes.get(next), bytes.get(next + 1)) {
        (Some(b'='), Some(b'=')) => {}
        (Some(b'='), _) => {
            let end = code[next + 1..]
                .find(';')
                .map_or(code.len(), |p| next + 1 + p);
            return if code[next + 1..end].trim() == "true" {
                Use::SetTrue(key)
            } else {
                Use::Clear
            };
        }
        // `|=`, `&=`, `^=`: value is computed, treat as clearable.
        (Some(b'|' | b'&' | b'^'), Some(b'=')) => return Use::Clear,
        _ => {}
    }
    let negated = before.ends_with('!');
    let stmt = statement_around(code, at);
    let head = stmt.trim_start();
    let is_condition = ["require", "if", "assert"].iter().any(|kw| {
        head.strip_prefix(kw)
            .is_some_and(|rest| rest.trim_start().starts_with('('))
    });
    if is_condition && !negated && !stmt.contains("== false") && !stmt.contains("false ==") {
        Use::PositiveGate
    } else {
        Use::Other
    }
}

fn detect_one_way_registry(src: &Source<'_>, out: &mut Vec<Vulnerability>) {
    let code = &src.code;
    for caps in BOOL_MAPPING.captures_iter(code) {
        let decl = caps.get(0).expect("group 0");
        let name = &caps[1];
        if inside_any_func(src, decl.start()) || ONE_SHOT_NAME.is_match(name) {
            continue;
        }

        let mut guarded_add: Option<usize> = None;
        let mut cleared = false;
        let mut gates = false;
        for at in word_offsets(code, name) {
            if at >= decl.start() && at < decl.end() {
                continue;
            }
            match classify_use(code, at, name) {
                Use::Clear => cleared = true,
                Use::PositiveGate => gates = true,
                Use::SetTrue(key) => {
                    // A per-caller flag (`joined[msg.sender] = true`) is user state,
                    // not an admin-maintained registry.
                    if key.contains("msg.sender") || key.contains("_msgSender") {
                        continue;
                    }
                    if guarded_add.is_none()
                        && enclosing_func(src, at).is_some_and(|f| src.has_caller_guard(f))
                    {
                        guarded_add = Some(at);
                    }
                }
                Use::Other => {}
            }
            if cleared {
                break;
            }
        }
        let (Some(at), false, true) = (guarded_add, cleared, gates) else {
            continue;
        };
        let line = src.line_of(at);
        out.push(finding(
            VulnerabilitySeverity::Medium,
            VulnerabilityCategory::OneWayRegistryFlag,
            60,
            "Allowlist Entry Can Never Be Removed",
            format!(
                "`{name}` is an admin-maintained allowlist: entries are added with `{name}[..] = true` \
                 behind an access check and gate behaviour through a `require`/`if`, but nothing in \
                 this file ever sets an entry back to `false` or deletes it. Once an entry turns bad \
                 (a depegged or paused payment token, a compromised adapter or target) the admin \
                 cannot withdraw support, and every user of the gated path stays exposed."
            ),
            line,
            src.snippet(line),
            format!(
                "Add an access-controlled removal path (`{name}[key] = false` or `delete {name}[key]`) \
                 and emit an event for it. Decide what happens to state that already relies on the \
                 entry, such as open listings or positions."
            ),
        ));
    }
}

// ---------------------------------------------------------------------------
// 41S-106: a derived field recomputed from fewer inputs than elsewhere
// ---------------------------------------------------------------------------

/// `.field = rhs;` (plain assignment; `==`, `+=` and friends do not match).
static MEMBER_ASSIGN: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\.\s*([A-Za-z_$][\w$]*)\s*=([^=;][^;]*);").expect("MEMBER_ASSIGN"));
/// `Name({` opening a struct literal with named fields.
static STRUCT_LITERAL: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b[A-Z][\w$]*\s*\(\s*\{").expect("STRUCT_LITERAL"));
static TYPE_WORD: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^(?:u?int\d*|address|bytes\d*|bool|string|type|true|false|payable|this)$")
        .expect("TYPE_WORD")
});

struct Formula {
    field: String,
    /// Byte offset of the right-hand side in `Source::code`.
    offset: usize,
    inputs: BTreeSet<String>,
    /// Assignment to an existing record, as opposed to a struct literal building a
    /// new one. Only updates are reported: a record under construction legitimately
    /// omits terms that are zero at creation (`amountClaimed`).
    is_update: bool,
}

/// The state/parameter terms a formula reads. Index expressions are dropped
/// (`_vestings[_beneficiary].x` reads `x`, not `_beneficiary`), member chains keep
/// their last segment, leading underscores are ignored so a parameter `_stepsClaimed`
/// and the field `stepsClaimed` count as the same term, and constants and type names
/// are not inputs.
fn formula_inputs(rhs: &str) -> BTreeSet<String> {
    let mut flat = String::with_capacity(rhs.len());
    let mut depth = 0usize;
    for ch in rhs.chars() {
        match ch {
            '[' => depth += 1,
            ']' => depth = depth.saturating_sub(1),
            _ if depth == 0 => flat.push(ch),
            _ => {}
        }
    }
    let bytes = flat.as_bytes();
    let mut out = BTreeSet::new();
    for m in IDENT.find_iter(&flat) {
        let word = m.as_str();
        // Base of a member chain (`vesting` in `vesting.total`): the record, not a term.
        if bytes.get(skip_ws(bytes, m.end())) == Some(&b'.') {
            continue;
        }
        if word
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            || TYPE_WORD.is_match(word)
            || word.bytes().next().is_some_and(|b| b.is_ascii_digit())
        {
            continue;
        }
        out.insert(word.trim_start_matches('_').to_string());
    }
    out
}

fn collect_formulas(src: &Source<'_>) -> Vec<Formula> {
    let code = &src.code;
    let mut out = Vec::new();
    for caps in MEMBER_ASSIGN.captures_iter(code) {
        let rhs = caps.get(2).expect("group 2");
        if !rhs.as_str().contains('/') || !inside_any_func(src, rhs.start()) {
            continue;
        }
        out.push(Formula {
            field: caps[1].to_string(),
            offset: rhs.start(),
            inputs: formula_inputs(rhs.as_str()),
            is_update: true,
        });
    }
    let bytes = code.as_bytes();
    for m in STRUCT_LITERAL.find_iter(code) {
        let open = m.end() - 1;
        let Some(close) = match_delim(bytes, open, b'{', b'}') else {
            continue;
        };
        let body = &code[open + 1..close];
        let base = open + 1;
        for part in split_params(body) {
            let Some((field, rhs)) = part.split_once(':') else {
                continue;
            };
            if !rhs.contains('/') {
                continue;
            }
            let offset = base + (part.as_ptr() as usize - body.as_ptr() as usize);
            out.push(Formula {
                field: field.trim().to_string(),
                offset,
                inputs: formula_inputs(rhs),
                is_update: false,
            });
        }
    }
    out
}

fn detect_formula_drift(src: &Source<'_>, out: &mut Vec<Vulnerability>) {
    let formulas = collect_formulas(src);
    let mut by_field: HashMap<&str, Vec<&Formula>> = HashMap::new();
    for f in &formulas {
        by_field.entry(f.field.as_str()).or_default().push(f);
    }
    for (field, group) in by_field {
        if group.len() < 2 {
            continue;
        }
        for candidate in group.iter().filter(|f| f.is_update && !f.inputs.is_empty()) {
            // Compare against the most complete formula: it is the likeliest canonical
            // one, and naming every term the candidate drops is what the reader needs.
            // (The closest superset can itself be a creation-time formula missing a
            // term that is zero at creation, which would hide half the defect.)
            let reference = group
                .iter()
                .filter(|r| r.offset != candidate.offset)
                .filter(|r| {
                    candidate.inputs.is_subset(&r.inputs) && r.inputs.len() > candidate.inputs.len()
                })
                .max_by_key(|r| (r.inputs.len(), std::cmp::Reverse(r.offset)));
            let Some(reference) = reference else {
                continue;
            };
            let missing: Vec<&str> = reference
                .inputs
                .difference(&candidate.inputs)
                .map(String::as_str)
                .collect();
            let line = src.line_of(candidate.offset);
            let ref_line = src.line_of(reference.offset);
            let missing_list = missing.join("`, `");
            out.push(finding(
                VulnerabilitySeverity::Medium,
                VulnerabilityCategory::DerivedFieldFormulaDrift,
                55,
                format!("Inconsistent Recalculation of `{field}`"),
                format!(
                    "`{field}` is recomputed here from a strict subset of the inputs used to compute \
                     it on line {ref_line}: this recalculation ignores `{missing_list}`. When a derived \
                     value (a release rate, share price or per-step amount) is refreshed after a partial \
                     transfer, claim or withdrawal, dropping a term such as the amount or steps already \
                     claimed lets the holder unlock more than the remaining balance, or strands funds."
                ),
                line,
                src.snippet(line),
                format!(
                    "Recompute `{field}` with the same formula everywhere, ideally from one internal \
                     helper, and account for `{missing_list}`. Add a test that transfers or claims part \
                     of a position and then checks the total releasable amount."
                ),
            ));
        }
    }
}

// ---------------------------------------------------------------------------
// 41S-107: settlement charges the fee in force now, not at creation
// ---------------------------------------------------------------------------

static STRUCT_DECL: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\bstruct\s+([A-Za-z_$][\w$]*)\s*\{").expect("STRUCT_DECL"));
/// A field recording when the record was created: `listTime`, `createdAt`,
/// `orderTimestamp`, `requestBlock`.
static CREATION_TIME_FIELD: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?i)^_?(?:list|listing|creat|creation|open|submit|request|order|deposit|lock)\w*(?:time|timestamp|at|date|block)$",
    )
    .expect("CREATION_TIME_FIELD")
});
static FEE_NAME: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)fee|penalty|commission|royalt").expect("FEE_NAME"));
/// A zero-argument getter call whose name is fee-like: `settings.penaltyFee()`.
static FEE_GETTER: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\.\s*([A-Za-z_$]*(?:[fF]ee|[pP]enalty|[cC]ommission|[rR]oyalty)[\w$]*)\s*\(\s*\)")
        .expect("FEE_GETTER")
});
/// Where fees go, not how much they are: `feeCollector()`, `feeRecipient()`.
static FEE_DESTINATION: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?i)(?:collector|recipient|receiver|address|wallet|treasury|vault|to|token|manager)$",
    )
    .expect("FEE_DESTINATION")
});
/// A contract-level integer state variable, capturing its name.
static UINT_STATE_VAR: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?m)^\s*u?int\d*\s+((?:(?:public|internal|private|constant|immutable)\s+)*)([A-Za-z_$][\w$]*)\s*[;=]")
        .expect("UINT_STATE_VAR")
});

struct RecordType {
    name: String,
    time_field: String,
}

fn record_types(src: &Source<'_>) -> Vec<RecordType> {
    let code = &src.code;
    let bytes = code.as_bytes();
    let mut out = Vec::new();
    for caps in STRUCT_DECL.captures_iter(code) {
        let open = caps.get(0).expect("group 0").end() - 1;
        let Some(close) = match_delim(bytes, open, b'{', b'}') else {
            continue;
        };
        let fields: Vec<&str> = code[open + 1..close]
            .split(';')
            .filter_map(|decl| decl.split_whitespace().last())
            .collect();
        // A record that already snapshots a fee is not this bug.
        if fields.iter().any(|f| FEE_NAME.is_match(f)) {
            continue;
        }
        if let Some(time_field) = fields.iter().find(|f| CREATION_TIME_FIELD.is_match(f)) {
            out.push(RecordType {
                name: caps[1].to_string(),
                time_field: (*time_field).to_string(),
            });
        }
    }
    out
}

/// Fee-named integer state variables that some function can change.
fn mutable_fee_vars(src: &Source<'_>) -> Vec<String> {
    let code = &src.code;
    UINT_STATE_VAR
        .captures_iter(code)
        .filter(|caps| !inside_any_func(src, caps.get(0).expect("group 0").start()))
        .filter(|caps| {
            let quals = &caps[1];
            !has_word(quals, "constant")
                && !has_word(quals, "immutable")
                && FEE_NAME.is_match(&caps[2])
        })
        .map(|caps| caps[2].to_string())
        .filter(|name| {
            src.funcs().iter().any(|f| {
                word_offsets(&f.body, name).into_iter().any(|at| {
                    let b = f.body.as_bytes();
                    let next = skip_ws(b, at + name.len());
                    b.get(next) == Some(&b'=') && b.get(next + 1) != Some(&b'=')
                })
            })
        })
        .collect()
}

fn detect_live_fee_at_settlement(src: &Source<'_>, out: &mut Vec<Vulnerability>) {
    let records = record_types(src);
    if records.is_empty() {
        return;
    }
    let fee_vars = mutable_fee_vars(src);
    for func in src.funcs() {
        if has_word(&func.header, "view")
            || has_word(&func.header, "pure")
            || !func.is_externally_callable()
        {
            continue;
        }
        let text = format!("{} {}", func.params, func.body);
        let Some(record) = records.iter().find(|r| {
            let loads = Regex::new(&format!(
                r"\b{}\s+storage\s+[A-Za-z_$]",
                regex::escape(&r.name)
            ))
            .is_ok_and(|re| re.is_match(&text));
            // The function that creates the record, or stamps its creation time, is
            // where the fee is legitimately current.
            let creates = func.body.contains(&format!("{}(", r.name))
                || func.body.contains(&format!("{} memory", r.name))
                || (has_word(&func.body, &r.time_field)
                    && Regex::new(&format!(
                        r"\b{}\s*(?::|=[^=])",
                        regex::escape(&r.time_field)
                    ))
                    .is_ok_and(|re| re.is_match(&func.body)));
            loads && !creates
        }) else {
            continue;
        };

        let mut reads: Vec<(usize, String)> = FEE_GETTER
            .captures_iter(&func.body)
            .filter(|c| !FEE_DESTINATION.is_match(&c[1]))
            .map(|c| (c.get(0).expect("group 0").start(), c[1].to_string()))
            .collect();
        for var in &fee_vars {
            for at in word_offsets(&func.body, var) {
                // `listing.fee` is a member of something else, not the state variable.
                if !func.body[..at].trim_end().ends_with('.') {
                    reads.push((at, var.clone()));
                }
            }
        }
        if reads.is_empty() {
            continue;
        }
        reads.sort();
        let first = src.line_of(func.body_off + reads[0].0);
        let last = src.line_of(func.body_off + reads[reads.len() - 1].0);
        let mut names: Vec<String> = reads.into_iter().map(|(_, n)| n).collect();
        names.sort();
        names.dedup();
        let fee_list = names.join("`, `");
        out.push(
            finding(
                VulnerabilitySeverity::Medium,
                VulnerabilityCategory::SettlementUsesLiveParameter,
                50,
                "Fee Read at Settlement Instead of Fixed at Creation",
                format!(
                    "`{}` settles an existing `{}` record (created at `{}`) but charges `{fee_list}` \
                     read from mutable configuration now, and `{}` stores no fee of its own. An admin \
                     change between creation and settlement applies retroactively: the counterparty \
                     pays a fee they never agreed to, and a pending change can be front-run.",
                    func.name, record.name, record.time_field, record.name
                ),
                first,
                src.snippet(first),
                format!(
                    "Snapshot `{fee_list}` into the `{}` record when it is created and charge the stored \
                     value at settlement, or document that fees are variable and cap how far and how fast \
                     they can change.",
                    record.name
                ),
            )
            .with_end_line(last),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inputs(rhs: &str) -> Vec<String> {
        formula_inputs(rhs).into_iter().collect()
    }

    #[test]
    fn formula_inputs_ignore_record_bases_indices_constants_and_underscores() {
        assert_eq!(
            inputs("(_vestings[_who].totalAmount - _vestings[_who].amountClaimed) / (numOfSteps - _stepsClaimed)"),
            ["amountClaimed", "numOfSteps", "stepsClaimed", "totalAmount"]
        );
        assert_eq!(inputs("uint256(v.total) / NUM_STEPS"), ["total"]);
    }

    #[test]
    fn negated_and_equals_false_reads_are_not_positive_gates() {
        let code = "function f(address a) external { require(!ok[a]); require(ok[a] == false); require(ok[a]); }";
        let kinds: Vec<bool> = word_offsets(code, "ok")
            .into_iter()
            .map(|at| matches!(classify_use(code, at, "ok"), Use::PositiveGate))
            .collect();
        assert_eq!(kinds, [false, false, true]);
    }

    #[test]
    fn computed_and_deleted_writes_count_as_clearing() {
        for code in ["ok[a] = flag;", "delete ok[a];", "ok[a] |= b;", "_set(ok);"] {
            let at = word_offsets(code, "ok")[0];
            assert!(matches!(classify_use(code, at, "ok"), Use::Clear), "{code}");
        }
        let at = word_offsets("ok[a] = true;", "ok")[0];
        assert!(matches!(classify_use("ok[a] = true;", at, "ok"), Use::SetTrue(ref k) if k == "a"));
    }
}
