//! Local return-data copy review candidates, informed by Superfluid's Celo report.
//! A gas stipend limits the callee, not memory expansion in the caller. We do not
//! infer protocol impact or attempt to prove arbitrary Yul control flow safe.

use crate::detections_2026::{finding, match_delim, split_params, Source};
use crate::vulnerabilities::{Vulnerability, VulnerabilityCategory, VulnerabilitySeverity};
use once_cell::sync::Lazy;
use regex::Regex;

static CAPTURE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"\(\s*(?:bool\s+[\w$]+)?\s*,\s*bytes\s+memory\s+[\w$]+\s*\)\s*=\s*[^;={}]+?\.\s*(?:call|staticcall|delegatecall)\s*(?:\{[^{};]*\}\s*)?\(",
    ).unwrap()
});
static ASSEMBLY: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\bassembly\s*(?:\([^)]*\)\s*)?\{").unwrap());
static COPY: Lazy<Regex> = Lazy::new(|| Regex::new(r"\breturndatacopy\s*\(").unwrap());
static CALL: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b(?:call|staticcall|delegatecall)\s*\(").unwrap());
static IDENT: Lazy<Regex> = Lazy::new(|| Regex::new(r"^[A-Za-z_$][\w$]*$").unwrap());

fn compact(text: &str) -> String {
    text.chars().filter(|c| !c.is_whitespace()).collect()
}

pub fn analyze(raw: &str, stripped: &str) -> Vec<Vulnerability> {
    if !stripped.contains("call") {
        return Vec::new();
    }
    let src = Source::new(raw, stripped);
    let mut out = Vec::new();
    for func in src.funcs() {
        for capture in CAPTURE.find_iter(&func.body) {
            emit(&src, func.body_off + capture.start(), &mut out);
        }
        for assembly in ASSEMBLY.find_iter(&func.body) {
            let start = assembly.end();
            let Some(end) = match_delim(func.body.as_bytes(), start - 1, b'{', b'}') else {
                continue;
            };
            let body = &func.body[start..end];
            for copy in COPY.find_iter(body) {
                let Some(close) = match_delim(body.as_bytes(), copy.end() - 1, b'(', b')') else {
                    continue;
                };
                let args = split_params(&body[copy.end()..close]);
                if args.len() != 3 {
                    continue;
                }
                let before = &body[..copy.start()];
                let size = compact(args[2]);
                if !CALL.is_match(before) || !is_full_size(before, &size) {
                    continue;
                }
                if immediately_bounded(before, &size) {
                    continue;
                }
                // Transparent proxy bubbling is intentional: no caller-side work
                // follows this copy. Only recognize an exact terminal return/revert.
                let after = compact(&body[close + 1..]);
                let destination = compact(args[0]);
                if ["return", "revert"]
                    .iter()
                    .any(|op| after == format!("{op}({destination},{size})"))
                    && compact(args[1]) == "0"
                {
                    continue;
                }
                emit(&src, func.body_off + start + copy.start(), &mut out);
            }
        }
    }
    out
}

fn is_full_size(before: &str, size: &str) -> bool {
    if size == "returndatasize()" {
        return true;
    }
    if !IDENT.is_match(size) {
        return false;
    }
    // Only a simple local alias, with no subsequent reassignment. Clamping and
    // more involved size calculations are deliberately left to manual review.
    let assignment = Regex::new(&format!(r"\b{}\s*:=\s*", regex::escape(size))).unwrap();
    let assignments: Vec<_> = assignment.find_iter(before).collect();
    assignments.len() == 1
        && compact(&before[assignments[0].end()..]).starts_with("returndatasize()")
}

fn immediately_bounded(before: &str, size: &str) -> bool {
    // A terminating, literal size cap immediately before the copy. No unrelated
    // guard, comment, later check, or cap on forwarded gas is accepted as a bound.
    let code = compact(before);
    let guard = Regex::new(&format!(
        r"ifgt\({},(0x[0-9a-fA-F]+|[0-9]+)\)\{{revert\(0,0\)\}}$",
        regex::escape(size)
    ))
    .unwrap();
    let Some(caps) = guard.captures(&code) else {
        return false;
    };
    let limit = caps[1]
        .strip_prefix("0x")
        .and_then(|n| u64::from_str_radix(n, 16).ok())
        .or_else(|| caps[1].parse::<u64>().ok());
    limit.is_some_and(|limit| limit <= 1024 * 1024)
}

fn emit(src: &Source<'_>, offset: usize, out: &mut Vec<Vulnerability>) {
    let line = src.line_of(offset);
    out.push(finding(
        VulnerabilitySeverity::Medium,
        VulnerabilityCategory::UnboundedReturndataCopy,
        80,
        "Return Bomb Risk - Unbounded Return Data",
        "External return data is copied without a visible size cap before allocation. An untrusted callee may exhaust caller gas through memory expansion. A callback gas stipend or a length check after copying does not bound this cost. Review target trust and whether failure blocks settlement or liquidation.",
        line,
        src.snippet(line),
        "Discard unused return data, or call with a zero-sized output area and cap returndatasize() before allocating/copying. Define a bounded failure path so a malicious callback cannot prevent critical cleanup.",
    ));
}
