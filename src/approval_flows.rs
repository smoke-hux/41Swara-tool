//! Narrow, source-level approval-flow checks inspired by Immunefi's Beanstalk
//! and Zapper bugfix reviews. See docs/IMMUNEFI_WORKFLOW.md for provenance and
//! limitations. These are review candidates, not proofs of live exploitability.
//!
//! Local aliases and guard paths are modeled. Contracts are analyzed
//! separately, comments/strings are masked, and a token's allowance to this
//! contract is never mistaken for authorization of the current caller.

use crate::detections_2026::{finding, match_delim, split_params, Func, Source};
use crate::vulnerabilities::{Vulnerability, VulnerabilityCategory, VulnerabilitySeverity};
mod flow;

use once_cell::sync::Lazy;
use regex::Regex;

static CONTRACT: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\bcontract\s+([A-Za-z_$][\w$]*)([^;{}]*)\{").unwrap());
static TRANSFER: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\.\s*(?:safeTransferFrom|transferFrom)\s*\(").unwrap());
static CALL: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\.\s*(call|functionCall|functionCallWithValue)\s*(?:\{[^{};]*\}\s*)?\(").unwrap()
});
static INTERNAL_CALL: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?:^|[^\w.$])([A-Za-z_$][\w$]*)\s*\(").unwrap());

pub fn analyze(raw: &str, stripped: &str) -> Vec<Vulnerability> {
    if !TRANSFER.is_match(stripped) && !CALL.is_match(stripped) {
        return Vec::new();
    }
    let code = crate::parser::strip_comments_and_strings(stripped);
    let raw_lines: Vec<_> = raw.lines().collect();
    let mut out = Vec::new();
    for (scope, root_len, line_offset) in scopes(&code) {
        let src = Source::new(&scope, &scope);
        let mut local = Vec::new();
        for func in src
            .funcs()
            .iter()
            .filter(|f| f.body_off < root_len && f.is_externally_callable())
        {
            analyze_entry(&src, func, None, root_len, &mut Vec::new(), &mut local);
        }
        for mut v in local {
            v.line_number += line_offset;
            v.code_snippet = raw_lines
                .get(v.line_number - 1)
                .unwrap_or(&"")
                .trim()
                .to_string();
            out.push(v);
        }
    }
    out
}

/// Follow visible internal calls from real entrypoints, carrying argument and
/// guard evidence. A reusable helper is not independently treated as public.
fn analyze_entry(
    src: &Source<'_>,
    func: &Func,
    seed: Option<flow::Facts>,
    root_len: usize,
    stack: &mut Vec<usize>,
    out: &mut Vec<Vulnerability>,
) {
    if stack.len() >= 4 || stack.contains(&func.body_off) {
        return;
    }
    stack.push(func.body_off);
    detect_transfer(src, func, seed.as_ref(), out);
    detect_forwarded_data(src, func, seed.as_ref(), out);
    for call in INTERNAL_CALL.captures_iter(&func.body) {
        let whole = call.get(0).unwrap();
        let Some(close) = match_delim(func.body.as_bytes(), whole.end() - 1, b'(', b')') else {
            continue;
        };
        let args = split_params(&func.body[whole.end()..close]);
        let callees: Vec<_> = src
            .funcs()
            .iter()
            .filter(|f| {
                f.body_off < root_len
                    && f.name == call[1]
                    && split_params(&f.params).len() == args.len()
                    && !crate::detections_2026::has_word(&f.header, "external")
            })
            .collect();
        if callees.is_empty() {
            continue;
        }
        let facts = flow::before_with(src, func, call.get(1).unwrap().start(), seed.clone());
        if !facts.reachable {
            continue;
        }
        for callee in callees {
            let bound = flow::for_call(src, &facts, callee, &args);
            analyze_entry(src, callee, Some(bound), root_len, stack, out);
        }
    }
    stack.pop();
}

/// Root first, then only its in-file bases. Sibling contracts cannot supply a
/// guard; an in-file inherited no-op modifier cannot be trusted by name.
fn scopes(code: &str) -> Vec<(String, usize, usize)> {
    let units: Vec<_> = CONTRACT
        .captures_iter(code)
        .filter_map(|c| {
            let decl = c.get(0)?;
            let end = match_delim(code.as_bytes(), decl.end() - 1, b'{', b'}')?;
            Some((c[1].to_string(), c[2].to_string(), decl.start()..end + 1))
        })
        .collect();
    let mut result = Vec::new();
    for (root, (_, _, range)) in units.iter().enumerate() {
        let mut scope = code[range.clone()].to_string();
        let root_len = scope.len();
        let mut lineage = vec![root];
        let mut cursor = 0;
        while cursor < lineage.len() && cursor < 64 {
            let header = &units[lineage[cursor]].1;
            if let Some(bases) = header.trim().strip_prefix("is ") {
                for base in split_params(bases) {
                    let name = base
                        .trim()
                        .split(['(', ' ', '\n', '\t'])
                        .next()
                        .unwrap_or("");
                    if let Some(index) = units.iter().position(|u| u.0 == name) {
                        if !lineage.contains(&index) {
                            lineage.push(index);
                            scope.push('\n');
                            scope.push_str(&code[units[index].2.clone()]);
                        }
                    }
                }
            }
            cursor += 1;
        }
        result.push((
            scope,
            root_len,
            code[..range.start].bytes().filter(|b| *b == b'\n').count(),
        ));
    }
    result
}

/// Shared evidence for the AST taint pass: a caller-controlled target is not an
/// authorization bug when the actual execution path requires a privileged caller.
pub(crate) fn privileged_call_lines(content: &str) -> std::collections::HashSet<usize> {
    if !CALL.is_match(content) {
        return std::collections::HashSet::new();
    }
    let code = crate::parser::strip_comments_and_strings(content);
    let mut states = std::collections::HashMap::new();
    for (scope, root_len, line_offset) in scopes(&code) {
        let src = Source::new(&scope, &scope);
        for func in src.funcs().iter().filter(|f| f.body_off < root_len) {
            for call in CALL.find_iter(&func.body) {
                let line = src.line_of(func.body_off + call.start()) + line_offset;
                let proven = flow::before(&src, func, call.start()).privileged;
                states
                    .entry(line)
                    .and_modify(|v| *v &= proven)
                    .or_insert(proven);
            }
        }
    }
    states
        .into_iter()
        .filter_map(|(line, proven)| proven.then_some(line))
        .collect()
}

fn compact(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

fn detect_transfer(
    src: &Source<'_>,
    func: &Func,
    seed: Option<&flow::Facts>,
    out: &mut Vec<Vulnerability>,
) {
    for call in TRANSFER.find_iter(&func.body) {
        let open = call.end() - 1;
        let Some(close) = match_delim(func.body.as_bytes(), open, b'(', b')') else {
            continue;
        };
        let args = split_params(&func.body[open + 1..close]);
        // Member ERC20/ERC721 calls. Four-argument NFT calls and static library
        // forms are left for a future typed call resolver.
        if args.len() != 3 {
            continue;
        }
        let facts = flow::before_with(src, func, call.start(), seed.cloned());
        let owner_value = facts.value(args[0]);
        let recipient_value = facts.value(args[1]);
        let owner = compact(args[0]);
        let recipient = compact(args[1]);
        if !owner_value.user_controlled()
            || !recipient_value.user_controlled()
            || owner_value == recipient_value
            || compact(args[2]) == "0"
        {
            continue;
        }
        if facts.authorizes(&owner_value) {
            continue;
        }
        let line = src.line_of(func.body_off + call.start());
        out.push(finding(
            VulnerabilitySeverity::High,
            VulnerabilityCategory::ArbitraryTokenApprovalSpend,
            85,
            format!("Caller Can Spend Another Owner's Token Approval in {}()", func.name),
            format!("The external entry point passes caller-selected `{owner}` and recipient `{recipient}` to a token transfer without a recognized owner/caller authorization check. If a victim has approved this contract, a caller may spend that approval for their own benefit. SafeERC20 and nonReentrant do not authorize the caller. Verify any custom signature or operator checks before treating this candidate as exploitable. Reference: https://immunefi.com/blog/bug-fix-reviews/beanstalk-logic-error-bugfix-review/"),
            line, src.snippet(line),
            "Bind the debited owner to msg.sender, or verify owner authorization binding token, recipient, amount, nonce and deadline. The token's allowance(owner, address(this)) alone does not authorize this caller.",
        ));
    }
}

fn detect_forwarded_data(
    src: &Source<'_>,
    func: &Func,
    seed: Option<&flow::Facts>,
    out: &mut Vec<Vulnerability>,
) {
    for c in CALL.captures_iter(&func.body) {
        let whole = c.get(0).unwrap();
        let open = whole.end() - 1;
        let Some(close) = match_delim(func.body.as_bytes(), open, b'(', b')') else {
            continue;
        };
        let args = split_params(&func.body[open + 1..close]);
        // Address.functionCall(target, data) as well as target.functionCall(data).
        let receiver = func.body[..whole.start()].trim_end();
        let data_index =
            usize::from(receiver.ends_with("Address") || receiver.ends_with("AddressUpgradeable"));
        let Some(data) = args.get(data_index) else {
            continue;
        };
        let data = compact(data);
        let facts = flow::before_with(src, func, whole.start(), seed.cloned());
        if !matches!(facts.value(&data), flow::Value::Input(_))
            || facts.privileged
            || !facts.reachable
        {
            continue;
        }
        let line = src.line_of(func.body_off + whole.start());
        out.push(finding(
            VulnerabilitySeverity::High,
            VulnerabilityCategory::ArbitraryExternalCall,
            80,
            if &c[1] == "call" && !whole.as_str().contains('{') {
                "Arbitrary Calldata Execution".to_string()
            } else {
                format!("Caller-Controlled Calldata Forwarded in {}()", func.name)
            },
            format!("Parameter `{data}` is forwarded as executable calldata from this contract. A checked call result, target allowlist, or reentrancy lock does not constrain the selector and arguments. If the target holds this contract's assets or user approvals, a caller may encode transfers against them. Validate the intended router trust model and any custom payload validation. Reference: https://immunefi.com/blog/bug-fix-reviews/zapper-arbitrary-call-data-bugfix-review/"),
            line, src.snippet(line),
            "Construct typed calldata on-chain from validated fields, or authenticate the complete action including target, selector, owner, recipient, amount and value. For permit flows, use the typed permit interface and bind the owner to the authorized user.",
        ));
    }
}
