//! Regression tests for the analysis-engine fixes of the 2026-09-19 audit.
//!
//! One test per audited defect. Each runs the real binary over a fixture in
//! `tests/contracts/engine/` and asserts what the report must (or must not) contain.
//!
//! The recurring theme of the audited defects is that a whole-file `contains` on the RAW
//! source decided whether a finding survived, so a comment, a neighbouring contract or a
//! vendored no-op could take a report to zero findings. The fixtures below are therefore
//! mostly pairs: one where the "mitigation" is only prose or only a name, and one where it
//! is real code that must still be trusted.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

fn scanner_bin() -> &'static Path {
    static SCANNER_BIN: OnceLock<PathBuf> = OnceLock::new();
    SCANNER_BIN
        .get_or_init(|| {
            option_env!("CARGO_BIN_EXE_41swara")
                .map(PathBuf::from)
                .or_else(|| std::env::var_os("CARGO_BIN_EXE_41swara").map(PathBuf::from))
                .unwrap_or_else(|| PathBuf::from("target/debug/41swara"))
        })
        .as_path()
}

#[derive(Debug, Clone)]
struct Finding {
    severity: String,
    category: String,
    title: String,
    line: u64,
    confidence_percent: u64,
    cvss_score: Option<f64>,
    description: String,
    attack_path: String,
}

fn fixture(name: &str) -> PathBuf {
    let path = PathBuf::from("tests/contracts/engine").join(name);
    assert!(path.exists(), "missing fixture: {}", path.display());
    path
}

fn scan_raw(path: &Path, extra: &[&str]) -> String {
    let output = Command::new(scanner_bin())
        .arg(path)
        .args(["--format", "json", "--min-severity", "info"])
        .args(extra)
        .output()
        .expect("failed to run scanner");
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    assert!(
        matches!(output.status.code(), Some(0..=3)),
        "scanner failed for {}: status {:?}\n{}\n{}",
        path.display(),
        output.status.code(),
        stdout,
        String::from_utf8_lossy(&output.stderr)
    );
    stdout
}

fn parse(json: &str) -> Vec<Finding> {
    let parsed: serde_json::Value =
        serde_json::from_str(json).expect("scanner output should be valid JSON");
    let mut out = Vec::new();
    let mut push = |v: &serde_json::Value| {
        out.push(Finding {
            severity: v["severity"].as_str().unwrap_or_default().to_string(),
            category: v["category"].as_str().unwrap_or_default().to_string(),
            title: v["title"].as_str().unwrap_or_default().to_string(),
            line: v["line_number"].as_u64().unwrap_or_default(),
            confidence_percent: v["confidence_percent"].as_u64().unwrap_or_default(),
            cvss_score: v["cvss_score"].as_f64(),
            description: v["description"].as_str().unwrap_or_default().to_string(),
            attack_path: v["attack_path"].as_str().unwrap_or_default().to_string(),
        });
    };
    if let Some(vulns) = parsed["vulnerabilities"].as_array() {
        vulns.iter().for_each(&mut push);
    }
    if let Some(results) = parsed["results"].as_array() {
        for r in results {
            if let Some(vulns) = r["vulnerabilities"].as_array() {
                vulns.iter().for_each(&mut push);
            }
        }
    }
    out
}

fn scan(name: &str) -> Vec<Finding> {
    let path = fixture(name);
    parse(&scan_raw(&path, &[]))
}

fn titled<'a>(findings: &'a [Finding], needle: &str) -> Vec<&'a Finding> {
    findings
        .iter()
        .filter(|f| f.title.contains(needle))
        .collect()
}

fn has(findings: &[Finding], needle: &str) -> bool {
    !titled(findings, needle).is_empty()
}

fn summary(findings: &[Finding]) -> String {
    findings
        .iter()
        .map(|f| format!("  {} L{} {}\n", f.severity, f.line, f.title))
        .collect()
}

// ===========================================================================
// Item 1 -- test-harness heuristics run on comment-stripped code, and a test
// file's Medium+ findings survive strict mode.
// ===========================================================================

#[test]
fn item1_words_in_comments_do_not_make_a_file_a_test_harness() {
    let findings = scan("test_words_in_comments.sol");
    assert!(
        has(&findings, "State Change After External Call"),
        "a comment saying the contract `is Tested`, and a commented-out hardhat import, \
         must not disable analysis:\n{}",
        summary(&findings)
    );
    assert!(
        has(&findings, "Missing Access Control"),
        "{}",
        summary(&findings)
    );
}

#[test]
fn item1_real_test_harness_keeps_its_critical_findings() {
    let findings = scan("real_forge_test.sol");
    let critical: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.severity == "Critical")
        .collect();
    assert!(
        !critical.is_empty(),
        "strict mode on a test file must lower confidence, not zero the report:\n{}",
        summary(&findings)
    );
    assert!(
        findings
            .iter()
            .all(|f| f.severity != "Low" && f.severity != "Info"),
        "strict mode should still drop Low/Info noise in a real test harness:\n{}",
        summary(&findings)
    );
    assert!(
        critical.iter().all(|f| f.confidence_percent < 95),
        "test-file findings must carry the confidence penalty:\n{}",
        summary(&findings)
    );
}

// ===========================================================================
// Item 2 -- layer-1 mitigations are judged on code, scoped to the contract.
// ===========================================================================

#[test]
fn item2_mitigations_named_only_in_comments_do_not_suppress() {
    let findings = scan("mitigation_named_in_comments.sol");
    for needle in [
        "Delegatecall Usage Detected",
        "Missing Initializer Modifier",
        "Arbitrary Calldata Execution",
    ] {
        assert!(
            has(&findings, needle),
            "`{needle}` must survive a comment that merely names ERC1967 / \
             _disableInitializers() / a Governor timelock:\n{}",
            summary(&findings)
        );
    }
}

#[test]
fn item2_real_erc1967_slot_still_suppresses_delegatecall() {
    let findings = scan("mitigation_in_code.sol");
    assert!(
        !has(&findings, "Delegatecall Usage Detected"),
        "a real `_IMPLEMENTATION_SLOT` constant in the same contract is still trusted:\n{}",
        summary(&findings)
    );
}

// ===========================================================================
// Item 3 -- reachability never deletes a finding.
// ===========================================================================

#[test]
fn item3_library_internals_are_still_analyzed() {
    let findings = scan("reach_library.sol");
    assert!(
        has(&findings, "Delegatecall Usage Detected"),
        "a `library` has no entry points of its own; its findings must not be deleted:\n{}",
        summary(&findings)
    );
}

#[test]
fn item3_callee_reached_only_from_a_modifier_is_reported() {
    let findings = scan("reach_modifier_caller.sol");
    assert!(
        has(&findings, "State Change After External Call"),
        "a modifier body is an execution path:\n{}",
        summary(&findings)
    );
}

#[test]
fn item3_multiline_function_header_does_not_hide_the_callee() {
    let findings = scan("reach_multiline_header.sol");
    assert!(
        has(&findings, "State Change After External Call"),
        "{}",
        summary(&findings)
    );
}

#[test]
fn item3_fallback_with_calldata_is_an_entry_point() {
    let findings = scan("reach_fallback_bytes.sol");
    assert!(
        has(&findings, "CFG: State Change After External Call")
            || has(&findings, "State Change After External Call"),
        "`fallback(bytes calldata) external payable returns (bytes memory)` is a fallback:\n{}",
        summary(&findings)
    );
}

#[test]
fn item3_brace_inside_a_comment_does_not_truncate_the_call_graph() {
    let findings = scan("reach_comment_brace.sol");
    assert!(
        has(&findings, "State Change After External Call"),
        "{}",
        summary(&findings)
    );
}

#[test]
fn item3_internal_function_of_an_abstract_base_is_an_entry_point() {
    let findings = scan("reach_abstract_base.sol");
    assert!(
        has(&findings, "State Change After External Call"),
        "the public caller of an abstract base lives in another file:\n{}",
        summary(&findings)
    );
}

// ===========================================================================
// Item 4 -- a modifier counts as access control only if it checks the caller.
// ===========================================================================

#[test]
fn item4_argument_validator_is_not_access_control() {
    let findings = scan("modB_oneline.sol");
    assert!(
        has(&findings, "Missing Access Control"),
        "`validAddr(o)` validates an argument, not the caller:\n{}",
        summary(&findings)
    );
}

#[test]
fn item4_vendored_noop_guard_is_not_access_control() {
    let findings = scan("modifier_noop_guard.sol");
    assert!(
        has(&findings, "Missing Access Control"),
        "`modifier onlyOwner() {{ _; }}` authorizes nobody:\n{}",
        summary(&findings)
    );
}

#[test]
fn item4_real_guard_still_suppresses_the_finding() {
    let findings = scan("modifier_real_guard.sol");
    assert!(
        !has(&findings, "Missing Access Control"),
        "a modifier that compares msg.sender is access control:\n{}",
        summary(&findings)
    );
}

// ===========================================================================
// Item 7 -- forward windows stop at the end of the enclosing function.
// ===========================================================================

#[test]
fn item7_next_functions_guard_does_not_excuse_this_one() {
    let findings = scan("forward_window.sol");
    // Either access-control detector may carry it: the advanced detector had the same
    // flat-window defect and, fixed, now reports this function itself.
    let mut found = titled(&findings, "Missing Access Control");
    found.extend(titled(&findings, "Unprotected Critical Function"));
    assert!(
        found.iter().any(|f| f.line == 9),
        "`withdrawFees` must keep its finding although the NEXT function writes \
         balances[msg.sender]:\n{}",
        summary(&findings)
    );
}

// ===========================================================================
// Item 8 -- a continuation line starting with `*` is code, not a comment.
// ===========================================================================

#[test]
fn item8_multiplication_continuation_line_is_scanned() {
    let findings = scan("star_continuation.sol");
    assert!(
        has(&findings, "Weak Randomness"),
        "a line beginning with `*` continues an expression; it is not a comment:\n{}",
        summary(&findings)
    );
}

// ===========================================================================
// Item 13 -- the 0.8-specific arithmetic rule is no longer dead code.
// ===========================================================================

#[test]
fn item13_unchecked_arithmetic_rule_fires_on_0_8_code() {
    let findings = scan("unchecked_arithmetic_0_8.sol");
    assert!(
        has(&findings, "Unchecked Arithmetic"),
        "an `unchecked {{ }}` block is where 0.8 emits no overflow check, so the blanket \
         \"file is 0.8+\" suppression must not apply to a rule about it:\n{}",
        summary(&findings)
    );
}

// ===========================================================================
// Item 9 -- dedup pass 2 merges only equivalent findings.
// ===========================================================================

#[test]
fn item9_two_different_signature_bugs_are_both_reported() {
    let findings = scan("dedup_two_signature_bugs.sol");
    assert!(
        has(&findings, "ecrecover Result Not Validated"),
        "{}",
        summary(&findings)
    );
    assert!(
        has(&findings, "Replay Protection"),
        "a missing nonce and an unchecked ecrecover are two bugs:\n{}",
        summary(&findings)
    );
}

#[test]
fn item9_compiler_advisories_are_never_merged_away() {
    let findings = scan("dedup_pragma_and_advisories.sol");
    assert!(
        has(&findings, "Obsolete Compiler Version"),
        "{}",
        summary(&findings)
    );
    assert!(
        has(&findings, "Compiler advisories for"),
        "the advisory list must survive next to the pragma findings:\n{}",
        summary(&findings)
    );
    assert!(has(&findings, "Floating Pragma"), "{}", summary(&findings));
}

// ===========================================================================
// Item 10 -- ERC-4626 protection must belong to the vault's own contract.
// ===========================================================================

#[test]
fn item10_unrelated_contracts_constant_does_not_protect_the_vault() {
    let findings = scan("erc4626_unrelated_constant.sol");
    assert!(
        has(&findings, "First Depositor"),
        "`MIN_SHARES` in an unrelated contract is not this vault's protection:\n{}",
        summary(&findings)
    );
}

// ===========================================================================
// Item 14 -- adjacent findings of one category are not collapsed into one.
// ===========================================================================

#[test]
fn item14_adjacent_same_category_findings_are_both_kept() {
    let findings = scan("defi_adjacent_findings.sol");
    let sequencer = titled(&findings, "Sequencer Uptime");
    assert!(
        sequencer.len() >= 2,
        "two unchecked feed reads two lines apart are two findings:\n{}",
        summary(&findings)
    );
}

// ===========================================================================
// Item 75 / 82 -- one CFG finding per external call, and no O(N^2) blowup.
// ===========================================================================

#[test]
fn item75_one_cfg_finding_per_external_call() {
    let findings = scan("cfg_comment_brace.sol");
    let cfg = titled(&findings, "CFG: State Change After External Call");
    assert!(
        cfg.len() <= 1,
        "one finding per external call, not one per (call, later write) pair:\n{}",
        summary(&findings)
    );
}

#[test]
fn item75_many_call_write_pairs_finish_quickly() {
    // 600 (call, write) pairs in one function: 360,000 pairs under the old cross product,
    // which took ~30 s and 200 MB for 500 pairs and never finished for 1,500.
    let dir = std::env::temp_dir().join(format!("41swara-engine-cfg-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let path = dir.join("cfg_big_N.sol");
    let mut source = String::from("pragma solidity ^0.8.20;\ncontract C {\n    address t;\n    uint256 x;\n    function f() external {\n");
    for i in 0..600 {
        source.push_str(&format!(
            "        (bool ok{i},) = t.call(\"\");\n        x = {i};\n"
        ));
    }
    source.push_str("    }\n}\n");
    std::fs::write(&path, source).expect("write fixture");

    let started = std::time::Instant::now();
    let findings = parse(&scan_raw(&path, &[]));
    let elapsed = started.elapsed();
    let cfg = titled(&findings, "CFG: State Change After External Call");
    assert!(
        cfg.len() <= 2,
        "the CFG pass must not multiply findings: {} CFG findings",
        cfg.len()
    );
    assert!(
        elapsed.as_secs() < 120,
        "600 call/write pairs took {elapsed:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ===========================================================================
// Item 76 -- no panic when the import window ends mid-character.
// ===========================================================================

#[test]
fn item76_non_char_boundary_import_window_does_not_panic() {
    let path = fixture("unicode_import_window.sol");
    let json = scan_raw(&path, &[]);
    assert!(
        !json.contains("\"panic\""),
        "a NBSP / e-acute / U+FFFD near an import must not panic the parser: {json}"
    );
    let findings = parse(&json);
    assert!(
        has(&findings, "Missing Access Control"),
        "the file must actually be scanned:\n{}",
        summary(&findings)
    );
}

// ===========================================================================
// Item 83 -- taint descriptions are deterministic.
// ===========================================================================

#[test]
fn item83_taint_findings_are_identical_across_runs() {
    let path = fixture("mitigation_named_in_comments.sol");
    let first: Vec<(u64, String)> = parse(&scan_raw(&path, &[]))
        .into_iter()
        .map(|f| (f.line, f.description))
        .collect();
    for _ in 0..3 {
        let again: Vec<(u64, String)> = parse(&scan_raw(&path, &[]))
            .into_iter()
            .map(|f| (f.line, f.description))
            .collect();
        assert_eq!(first, again, "finding descriptions must not vary per run");
    }
    assert!(
        first.iter().all(|(_, d)| !d.contains("FunctionParameter(")),
        "a taint source must be rendered through Display, not `{{:?}}`: {first:?}"
    );
}

// ===========================================================================
// Item 84 -- CVSS never contradicts a finding's severity.
// ===========================================================================

#[test]
fn item84_critical_pragma_finding_is_not_scored_zero() {
    let findings = scan("dedup_pragma_and_advisories.sol");
    let obsolete = titled(&findings, "Obsolete Compiler Version");
    assert!(!obsolete.is_empty(), "{}", summary(&findings));
    for f in obsolete {
        assert_eq!(f.severity, "Critical");
        assert!(
            f.cvss_score.unwrap_or(0.0) >= 9.0,
            "a Critical must not be scored {:?}",
            f.cvss_score
        );
    }
}

// ===========================================================================
// Item 85 -- CFG/taint see casts, real state writes, and masked braces.
// ===========================================================================

#[test]
fn item85_comment_brace_does_not_truncate_the_cfg_body() {
    let findings = scan("cfg_comment_brace.sol");
    assert!(
        has(&findings, "CFG: State Change After External Call"),
        "a `}}` inside a comment must not end the function body:\n{}",
        summary(&findings)
    );
}

#[test]
fn item85_call_on_a_cast_target_is_an_external_call() {
    let findings = scan("cfg_payable_cast.sol");
    assert!(
        findings.iter().any(|f| f.category == "Reentrancy"),
        "`payable(msg.sender).call{{value: 1}}(\"\")` is an external call:\n{}",
        summary(&findings)
    );
}

#[test]
fn item85_local_assignment_after_a_call_is_not_a_state_write() {
    let findings = scan("cfg_local_write_only.sol");
    assert!(
        !has(&findings, "CFG: State Change After External Call"),
        "assigning to a local declared in this function is not a state change:\n{}",
        summary(&findings)
    );
}

// ===========================================================================
// Item 86 -- line numbers of column-0 declarations.
// ===========================================================================

#[test]
fn item86_free_function_findings_point_at_the_declaration_line() {
    let findings = scan("free_function_line.sol");
    let deadline = titled(&findings, "Deadline Parameter Never Enforced");
    assert!(!deadline.is_empty(), "{}", summary(&findings));
    for f in deadline {
        assert_eq!(
            f.line,
            3,
            "the free function is declared on line 3:\n{}",
            summary(&findings)
        );
    }
}

// ===========================================================================
// Items 87 / 48 -- pragma bound arithmetic and pragma spelling.
// ===========================================================================

#[test]
fn item87_exclusive_upper_bound_with_a_patch_keeps_its_minor() {
    let findings = scan("pragma_range_upper_patch.sol");
    // `>=0.7.0 <0.7.6` permits 0.7.5, so the 0.7 rule set applies -- not 0.6's.
    assert!(
        !findings
            .iter()
            .any(|f| f.title.contains("0.6.x") || f.title.contains("Array Bounds Check Bypass")),
        "`<0.7.6` must not select the 0.6 rule set:\n{}",
        summary(&findings)
    );
    assert!(
        has(&findings, "0.7.x") || has(&findings, "Compiler advisories for 0.7"),
        "the 0.7 generation should be recognised:\n{}",
        summary(&findings)
    );
}

#[test]
fn item48_pragma_without_a_patch_or_a_space_still_yields_compiler_info() {
    for name in ["pragma_no_patch.sol", "pragma_no_space.sol"] {
        let json = scan_raw(&fixture(name), &[]);
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
        assert!(
            parsed["compiler_info"]["version"].is_string(),
            "{name} should produce compiler info: {}",
            parsed["compiler_info"]
        );
        let findings = parse(&json);
        assert!(
            has(&findings, "Compiler advisories for"),
            "{name} should produce advisories:\n{}",
            summary(&findings)
        );
    }
}

// ===========================================================================
// Item 88 -- contract declarations after a closing brace, and a BOM.
// ===========================================================================

#[test]
fn item88_contract_declared_after_a_closing_brace_is_parsed() {
    let findings = scan("contract_after_brace.sol");
    assert!(
        has(&findings, "Missing Access Control"),
        "`}} contract B is A {{` on one line still declares contract B:\n{}",
        summary(&findings)
    );
}

#[test]
fn item88_bom_prefixed_file_is_scanned() {
    let findings = scan("bom_prefixed.sol");
    assert!(
        has(&findings, "Missing Access Control"),
        "a UTF-8 BOM is not source text:\n{}",
        summary(&findings)
    );
}

#[test]
fn item88_function_typed_state_variable_does_not_break_parsing() {
    let findings = scan("function_type_state_var.sol");
    assert!(
        has(&findings, "Missing Access Control"),
        "a `function (uint256) external ... public callback;` state variable must not \
         derail the file:\n{}",
        summary(&findings)
    );
}

// ===========================================================================
// Item 89 -- narratives name the contract the finding is in.
// ===========================================================================

#[test]
fn item89_attack_path_names_the_findings_own_contract() {
    let findings = scan("attack_path_second_contract.sol");
    let access = titled(&findings, "Missing Access Control");
    assert!(!access.is_empty(), "{}", summary(&findings));
    for f in access {
        assert!(
            f.attack_path.contains("SecondInFile"),
            "the narrative must name the contract holding the finding, not the first \
             contract in the file: {}",
            f.attack_path
        );
    }
}

// ---------------------------------------------------------------------------------------
// Tier-1 item 12: a `[settings]` key must not reset the rest of the filter config
// ---------------------------------------------------------------------------------------

/// `apply_scan_settings` used to rebuild `FilterConfig::default()`, whose `strict_mode` is
/// `false`. So merely having a `.41swara.toml` with any `[settings]` key turned strict
/// filtering off for the whole run — the behaviour of a scan depended on whether a config
/// file happened to exist, and the flag the CLI passed was thrown away.
#[test]
fn item12_a_settings_key_does_not_reset_strict_mode() {
    use solidity_scanner::config::ScanConfig;
    use solidity_scanner::scanner::{ContractScanner, ScannerConfig};

    let source = "// SPDX-License-Identifier: MIT\npragma solidity 0.8.24;\n\n\
                  contract MockVault {\n    uint256 public total;\n\
                  \x20   function setTotal(uint256 v) external { total = v; }\n}\n";

    let strict = ScannerConfig {
        enable_strict_filter: true,
        ..Default::default()
    };
    let baseline = ContractScanner::with_config(false, strict.clone())
        .scan_content(source)
        .vulnerabilities
        .len();

    // A config that says nothing about strict mode, only an unrelated knob.
    let toml = "[settings]\nmin_confidence = 1\n";
    let cfg: ScanConfig = toml::from_str(toml).expect("config parses");

    let mut scanner = ContractScanner::with_config(false, strict);
    scanner.apply_scan_settings(&cfg);
    let after = scanner.scan_content(source).vulnerabilities.len();

    // `min_confidence = 1` can only ever keep MORE findings than the default 70, so the
    // count may rise; what must not happen is strict mode being silently dropped, which
    // showed up as the mock-contract suppression disappearing entirely.
    assert!(
        after >= baseline,
        "lowering min_confidence should not lose findings: {baseline} -> {after}"
    );
    assert!(
        scanner.filter_is_strict(),
        "strict mode must survive an unrelated [settings] key"
    );
}

// ===========================================================================
// Audit follow-up -- the `Unchecked Arithmetic` exemptions must rest on the
// OPERANDS being validated, not on an unrelated conditional or a visibility
// keyword. Both shapes below silently deleted genuine balance underflows.
// ===========================================================================

#[test]
fn unchecked_underflow_survives_an_unrelated_guard_and_internal_visibility() {
    let findings = scan("fix_unchecked_underflow_reported.sol");
    let unchecked = titled(&findings, "Unchecked Arithmetic");
    assert!(
        unchecked.iter().any(|f| f.line == 12),
        "`if (paused) revert();` constrains neither `balances[msg.sender]` nor `amount`, \
         so the underflow below it must still be reported:\n{}",
        summary(&findings)
    );
    assert!(
        unchecked.iter().any(|f| f.line == 20),
        "a contract's `internal` helper writes the contract's own storage and its callers \
         are in this file; `internal` is not evidence that `amount` is bounded:\n{}",
        summary(&findings)
    );
}

#[test]
fn unchecked_block_with_validated_operands_stays_suppressed() {
    let findings = scan("fix_unchecked_operands_validated.sol");
    assert!(
        !has(&findings, "Unchecked Arithmetic"),
        "`require(balance >= amount)` names both operands of `balance - amount`, and a \
         `library`'s internal routine has no storage of its own -- neither is a finding:\n{}",
        summary(&findings)
    );
}

// ===========================================================================
// Audit follow-up -- `authorize_upgrade_is_guarded`'s third argument names the
// modifiers that are NEVER authorization. The layer-1 call site passed the
// opposite set (`known_modifiers`), so every real guard name disqualified
// itself and the suppression could never fire. Observable with --no-fp-filter.
// ===========================================================================

#[test]
fn guarded_authorize_upgrade_is_credited_without_the_fp_filter() {
    let raw = scan_raw(&fixture("fix_uups_guarded_hook.sol"), &["--no-fp-filter"]);
    let findings = parse(&raw);
    assert!(
        !has(&findings, "Proxy Upgrade Function Detected"),
        "`_authorizeUpgrade(address) internal override onlyOwner` is guarded by an \
         inherited OZ modifier, so the upgrade path is not unprotected:\n{}",
        summary(&findings)
    );
}

#[test]
fn empty_authorize_upgrade_is_still_reported_without_the_fp_filter() {
    let raw = scan_raw(&fixture("fix_uups_open_hook.sol"), &["--no-fp-filter"]);
    let findings = parse(&raw);
    assert!(
        has(&findings, "Proxy Upgrade Function Detected"),
        "an EMPTY `_authorizeUpgrade` leaves the upgrade path open, however many \
         `onlyOwner`s the rest of the file carries:\n{}",
        summary(&findings)
    );
}

// ===========================================================================
// Dead-filter audit -- rules that were correct but silently suppressed before
// they could be reported. Each test names the suppression that was removed.
// ===========================================================================

/// `nonReentrant`, `whenNotPaused` and `whenPaused` were credited as caller authorization
/// by the layer-1 keyword list, by the modifier names resolved from the inheritance chain,
/// and by the layer-3 `has_local_access_control` guard-name regex. None of them says WHO
/// may call a function.
#[test]
fn dead_timing_modifiers_do_not_count_as_access_control() {
    let findings = scan("dead_timing_modifiers_are_not_authorization.sol");
    let unguarded: Vec<u64> = titled(&findings, "Missing Access Control")
        .iter()
        .map(|f| f.line)
        .collect();
    for (line, modifier) in [(24, "nonReentrant"), (28, "whenNotPaused")] {
        assert!(
            unguarded.contains(&line),
            "`{}` restricts when the function runs, not who may call it, so the setter at \
             line {} is seizable by anybody:\n{}",
            modifier,
            line,
            summary(&findings)
        );
    }
    assert!(
        !unguarded.contains(&37),
        "`onlyOwner` IS a caller check and must still suppress the finding:\n{}",
        summary(&findings)
    );
    // `initializer` (line 32) is not authorization either, but it is deliberately still
    // credited: the bug it would otherwise hide is owned by `Unprotected Initializer
    // Function`, `Missing Initializer Modifier` and the `UninitializedImplementation`
    // category, none of which consults this predicate. Withdrawing the credit measured as
    // zero new true positives and two Critical false positives on the clean corpus.
    assert!(
        !unguarded.contains(&32),
        "the `initializer` exception is deliberate -- see has_access_control_modifier:\n{}",
        summary(&findings)
    );
}

/// The rule's premise is `onlyRole(DEFAULT_ADMIN_ROLE)` on a mint signature, and the match
/// starts on the `function ...` line -- so both filter layers read the rule's own evidence
/// as its excuse and the rule could never fire.
#[test]
fn dead_over_privileged_admin_role_is_reportable() {
    let findings = scan("dead_over_privileged_admin_role.sol");
    assert!(
        has(&findings, "Over-Privileged Admin Role"),
        "a rule whose premise is that a privileged modifier is present must not be \
         suppressed because that modifier is present:\n{}",
        summary(&findings)
    );
}

/// Identical mechanism to `Over-Privileged Admin Role`.
#[test]
fn dead_role_assignment_without_validation_is_reportable() {
    let findings = scan("dead_role_assignment_without_validation.sol");
    assert!(
        has(&findings, "Role Assignment Without Address Validation"),
        "`onlyRole` is this rule's precondition, not its mitigation:\n{}",
        summary(&findings)
    );
}

/// `internal`/`private` excuses a swap because an internal helper has no external entry
/// point to sandwich -- a claim about the ENCLOSING FUNCTION. Both layers tested it as a
/// bare substring over a window, so an ordinary `uint256 private lastTrade;` state variable
/// answered it: two Criticals and a High vanished from a swap passing a literal 0 as
/// `amountOutMin`. A private state variable says nothing about who may call the swap.
#[test]
fn dead_private_state_var_does_not_excuse_a_zero_slippage_swap() {
    let findings = scan("dead_slippage_private_state_var.sol");
    assert!(
        has(&findings, "Zero Slippage Swap"),
        "`uint256 private lastTrade;` is a storage declaration, not the swap's visibility:\n{}",
        summary(&findings)
    );
}

/// The over-correction guard for the test above: a genuinely `internal` swap helper really
/// does have no external entry point, and must stay suppressed.
#[test]
fn dead_internal_swap_helper_is_still_excused() {
    let findings = scan("dead_slippage_internal_function.sol");
    assert!(
        !has(&findings, "Zero Slippage Swap"),
        "an internal helper cannot be entered directly by a searcher:\n{}",
        summary(&findings)
    );
}

/// The AMM analyzer's backward window was a flat 30 lines, so it reached past the enclosing
/// declaration into the PREVIOUS function -- the same "one function must not excuse its
/// neighbour" defect the forward windows had. Here `commitTrade` is a different function.
#[test]
fn dead_neighbouring_commit_reveal_does_not_excuse_the_next_swap() {
    let findings = scan("dead_slippage_neighbour_commit.sol");
    assert!(
        has(&findings, "Zero Slippage Swap"),
        "`commitTrade` protects itself, not `badSwap`:\n{}",
        summary(&findings)
    );
}

/// Un-killing the rule above exposed that it never asserted its own title: it fired whether
/// or not the address was validated, because the FP-3 check keys on "Zero Address" and this
/// title says "Address Validation". And its `grantRole\s*\(` matches the `_grantRole(` that
/// OpenZeppelin's own `grantRole` forwards to, so AccessControl's reference implementation
/// reported itself -- a spurious High on every vendored or flattened copy of OZ.
#[test]
fn dead_role_assignment_spares_the_primitive_and_the_validated_grant() {
    let findings = scan("dead_role_assignment_primitive_and_validated.sol");
    let hits = titled(&findings, "Role Assignment Without Address Validation");
    let lines: Vec<u64> = hits.iter().map(|f| f.line).collect();
    assert_eq!(
        lines,
        vec![18],
        "only the unvalidated application-level grant qualifies: OZ's own `grantRole` (L14) \
         takes no validation policy of its own, and `addAuditor` (L23) has the very check \
         the title names:\n{}",
        summary(&findings)
    );
}

/// `is_internal_or_private` is a substring test for a FUNCTION signature; applied to every
/// line it also matched `string private s_password;`, which is the declaration the rule
/// exists to report. The same test at layer 3 fell back to the flagged line for a finding
/// outside any function.
#[test]
fn dead_private_secret_is_still_stored_on_chain() {
    let findings = scan("dead_private_secret_on_chain.sol");
    assert!(
        has(&findings, "Sensitive Data Storage On-Chain"),
        "`private` is a visibility keyword, not encryption -- the slot is still readable \
         with eth_getStorageAt:\n{}",
        summary(&findings)
    );
}

/// The `create_safe_patterns` loop (SafeMath / pragma 0.8) runs before the category
/// dispatch, so the `Fee-on-Transfer` exemptions written in `filter_arithmetic` and in
/// layer 1 were unreachable code.
#[test]
fn dead_fee_on_transfer_survives_the_0_8_overflow_mitigations() {
    let findings = scan("dead_fee_on_transfer_on_0_8.sol");
    assert!(
        has(&findings, "Fee-on-Transfer Token Vulnerability"),
        "neither the 0.8 compiler nor SafeMath has anything to say about assuming the \
         transferred amount arrived in full:\n{}",
        summary(&findings)
    );
}

/// The `UncheckedMathOperation` arm dropped every 0.8+ finding whose snippet held no
/// `unchecked` / `<<` / `>>`, which is every occurrence of the Cetus liquidity pattern.
#[test]
fn dead_cetus_liquidity_pattern_survives_on_0_8() {
    let findings = scan("dead_cetus_liquidity_on_0_8.sol");
    assert!(
        has(&findings, "AMM Liquidity Calculation"),
        "the Cetus bug is an overflow in hand-rolled liquidity math, so 0.8's checked \
         arithmetic is not a mitigation for it:\n{}",
        summary(&findings)
    );
}

// ---------------------------------------------------------------------------
// Regressions introduced by the dead-rule revival itself, caught on review.
// ---------------------------------------------------------------------------

/// The callback rule's alternation was widened to the `_safeTransfer` family without
/// mirroring it into `RE_CALLBACK_DECLARATION`, so the guard stopped recognising
/// `function _safeTransferFrom(..)` and OpenZeppelin's ERC1155 reported its own DECLARATION
/// line as a callback reentrancy risk -- the exact thing that guard exists to prevent.
#[test]
fn rev_callback_declaration_is_not_a_call_site() {
    let findings = scan("rev_callback_declaration.sol");
    assert!(
        !has(&findings, "ERC721/ERC1155 Callback Reentrancy Risk"),
        "a declaration hands control to nobody; only a call site does:\n{}",
        summary(&findings)
    );
}

/// Both `StorageDoSAttacks` rules key on an indexed WRITE, which a local `memory` array
/// satisfies just as well as a storage mapping -- and a `pure` function cannot touch
/// storage at all. Without storage evidence the High fired on `uint256[8] memory slots;
/// slots[++counter] = v;`.
#[test]
fn rev_memory_arrays_are_not_a_storage_dos() {
    let findings = scan("rev_memory_not_storage.sol");
    for title in [
        "Storage Operations in Loops",
        "Potential Storage DoS via Incremental Mapping",
    ] {
        assert!(
            !has(&findings, title),
            "{title} on a `memory` array -- the fixture's last function is NOT `pure`, so \
             the exclusion has to read the write target out of the multiline rule's span:\n{}",
            summary(&findings)
        );
    }
}

/// The true-positive twin of the test above: an unbounded loop writing a storage mapping is
/// exactly what the rule is for, and narrowing it must not cost that.
#[test]
fn rev_storage_write_in_a_loop_is_still_reported() {
    let findings = scan("rev_storage_write_in_loop.sol");
    assert!(
        has(&findings, "Storage Operations in Loops"),
        "`balances[users[i]] = amounts[i]` writes a storage mapping once per caller-supplied \
         entry:\n{}",
        summary(&findings)
    );
}

/// `unchecked_operands_validated` accepted only a comparison guard naming two operands, so
/// OpenZeppelin's checked-invariant shape -- `_totalSupply += amount;` bounding an unchecked
/// part-add -- was reported High. The widening is deliberately limited to ADDITION: a
/// preceding checked add proves nothing about an unchecked subtraction, which is the
/// dangerous direction and the one the original fix existed to catch.
#[test]
fn rev_checked_invariant_excuses_addition_but_never_subtraction() {
    let findings = scan("rev_unchecked_checked_invariant.sol");
    let lines: Vec<u64> = findings
        .iter()
        .filter(|f| f.title.contains("Unchecked Arithmetic"))
        .map(|f| f.line)
        .collect();
    assert_eq!(
        lines,
        vec![21],
        "`_mint` (L12) is bounded by the checked total; `drain` (L21) is an underflow the \
         same preceding add says nothing about:\n{}",
        summary(&findings)
    );
}

/// `uses_safemath` is a whole-file kill switch -- it drops the entire `ArithmeticIssues`
/// category -- and it was decided on RAW content. A NatSpec line reading "this accounting
/// was updated without SafeMath." therefore disarmed every arithmetic finding in the file:
/// the sentence saying the library is ABSENT was read as proof that it is present.
#[test]
fn rev_safemath_named_in_a_comment_does_not_disarm_arithmetic() {
    let findings = scan("rev_safemath_in_a_comment.sol");
    assert!(
        has(&findings, "Integer Overflow Risk"),
        "a comment mentioning SafeMath is prose, not a mitigation:\n{}",
        summary(&findings)
    );
}

/// The twin: where SafeMath really is in use, the suppression must still apply.
#[test]
fn rev_safemath_actually_used_still_suppresses_arithmetic() {
    let findings = scan("rev_safemath_actually_used.sol");
    assert!(
        !has(&findings, "Integer Overflow Risk"),
        "`using SafeMath for uint256` is the mitigation this check exists for:\n{}",
        summary(&findings)
    );
}

// ===========================================================================
// Review of 5626228..3f8b273 -- exclusions that excused more than they proved.
// ===========================================================================

/// The StorageDoSAttacks memory-local exclusion accepted any `memory` line that MENTIONED
/// the write target, so a storage-to-memory copy excused a write to the storage mapping it
/// copied from. It also read `==` as a write, and ran on the category's two rules that do
/// not key on an indexed write at all.
#[test]
fn rev_storage_dos_is_not_excused_by_a_memory_mention() {
    let findings = scan("rev_storage_dos_memory_mention.sol");
    let lines =
        |title: &str| -> Vec<u64> { titled(&findings, title).iter().map(|f| f.line).collect() };
    assert_eq!(
        lines("Potential Storage DoS via Incremental Mapping"),
        vec![28],
        "`Proposal memory p = proposals[id];` copies FROM storage; it does not make \
         `proposals` a memory local:\n{}",
        summary(&findings)
    );
    let mut loops = lines("Storage Operations in Loops");
    loops.sort_unstable();
    assert_eq!(
        loops,
        vec![33, 43, 61],
        "`Info memory x = infos[..]` is a copy, and `seen[ids[i]] == 0` is a comparison, \
         not the write, and a memory `tmp[++k] = ..` is not the write the loop rule \
         matched -- all three loops write a storage mapping:\n{}",
        summary(&findings)
    );
    assert_eq!(
        lines("Unbounded Array Push DoS"),
        vec![51],
        "a later memory scratch write says nothing about `players.push(msg.sender)`:\n{}",
        summary(&findings)
    );
}

/// Both `unchecked` shortcuts excused a whole block on the strength of one statement in
/// it: a shared operand with ANY earlier checked addition, and a `+= 1` sitting beside a
/// plain-assignment multiplication.
#[test]
fn rev_unchecked_shortcuts_do_not_excuse_a_multiplication() {
    let findings = scan("rev_unchecked_excuse_scope.sol");
    let mut lines: Vec<u64> = titled(&findings, "Unchecked Arithmetic")
        .iter()
        .map(|f| f.line)
        .collect();
    lines.sort_unstable();
    assert_eq!(
        lines,
        vec![18, 25, 41, 56, 65, 75],
        "`amount + FEE` does not bound `amount * multiplier`; `count += 1` excuses neither \
         `total = price * qty` nor a later `order.price * qty` the rule's match stopped \
         short of; an UNCHECKED `+= amount` is no checked accumulation; and a guard on \
         the subtraction says nothing about `price * qty` beside it, nor about taking a \
         DIFFERENT amount from the total:\n{}",
        summary(&findings)
    );
}

/// Two back-to-back `unchecked` blocks are two blocks. Merging them let the guarded `-=`
/// of the first disqualify the literal-add excuse of the second, `nonce += 1`.
#[test]
fn fix_adjacent_unchecked_blocks_are_judged_separately() {
    let findings = scan("fix_unchecked_adjacent_blocks.sol");
    assert!(
        !has(&findings, "Unchecked Arithmetic"),
        "the subtraction is guarded and the counter adds a literal:\n{}",
        summary(&findings)
    );
}

/// A guard has to RELATE two of a statement's operands -- one on each side of a single
/// comparison -- not merely name them. `require(user != address(0) && amount > 0)` names
/// both `user` and `amount` and hid the underflow in `balances[user] -= amount`.
#[test]
fn rev_unrelated_guard_does_not_excuse_an_unchecked_underflow() {
    let findings = scan("rev_unchecked_guard_unrelated.sol");
    let lines: Vec<u64> = titled(&findings, "Unchecked Arithmetic")
        .iter()
        .map(|f| f.line)
        .collect();
    assert_eq!(
        lines,
        vec![11],
        "two unrelated non-zero checks bound nothing:\n{}",
        summary(&findings)
    );
}

/// The twin: a guard that relates the operands (`balance < amount`) or computes the same
/// sum checked (`total + amount <= CAP`) still excuses its block.
#[test]
fn fix_relating_guard_still_excuses_an_unchecked_block() {
    let findings = scan("fix_unchecked_guard_checked_sum.sol");
    assert!(
        !has(&findings, "Unchecked Arithmetic"),
        "both blocks are bounded by the guard in front of them:\n{}",
        summary(&findings)
    );
}
