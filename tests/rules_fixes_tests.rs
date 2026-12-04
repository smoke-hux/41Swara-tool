//! Regression tests for the rule-catalogue corrections of GitHub issue #10 (items 21-49)
//! and the rules half of issue #12 item 82.
//!
//! Every fixture under `tests/contracts/rules/` is the exact repro the audit used. For a
//! DELETED rule the test asserts the false positive is gone; for a FIXED rule there is also
//! a vulnerable twin (`*_vuln.sol`) asserting the rule still fires on the real shape.
//!
//! These tests drive the compiled binary, so they cover the whole pipeline (rules ->
//! context filter -> false-positive filter -> reachability), not just the regex.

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

fn fixture(name: &str) -> PathBuf {
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.push("tests/contracts/rules");
    path.push(name);
    assert!(path.exists(), "missing fixture {}", path.display());
    path
}

/// Scan one fixture and return the parsed findings as (severity, category, title, line).
fn scan(name: &str) -> Vec<(String, String, String, u64)> {
    let output = Command::new(scanner_bin())
        .arg(fixture(name))
        .args(["--format", "json", "--min-severity", "info"])
        .output()
        .expect("failed to run scanner");
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    assert!(
        matches!(output.status.code(), Some(0..=3)),
        "scanner failed on {name}: status {:?}\n{}\n{}",
        output.status.code(),
        stdout,
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("bad JSON for {name}: {e}"));
    let mut rows = Vec::new();
    for result in parsed["results"].as_array().into_iter().flatten() {
        for vuln in result["vulnerabilities"].as_array().into_iter().flatten() {
            rows.push((
                vuln["severity"].as_str().unwrap_or("?").to_string(),
                vuln["category"].as_str().unwrap_or("?").to_string(),
                vuln["title"].as_str().unwrap_or("?").to_string(),
                vuln["line_number"].as_u64().unwrap_or(0),
            ));
        }
    }
    rows
}

/// Scan with the false-positive/dedup pass disabled, to prove a RULE fires independently of
/// whether a same-category finding on the same line wins deduplication.
fn scan_rule_only(name: &str) -> Vec<(String, String, String, u64)> {
    let output = Command::new(scanner_bin())
        .arg(fixture(name))
        .args([
            "--format",
            "json",
            "--min-severity",
            "info",
            "--no-fp-filter",
        ])
        .output()
        .expect("failed to run scanner");
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let parsed: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("bad JSON for {name} (--no-fp-filter): {e}"));
    let mut rows = Vec::new();
    for result in parsed["results"].as_array().into_iter().flatten() {
        for vuln in result["vulnerabilities"].as_array().into_iter().flatten() {
            rows.push((
                vuln["severity"].as_str().unwrap_or("?").to_string(),
                vuln["category"].as_str().unwrap_or("?").to_string(),
                vuln["title"].as_str().unwrap_or("?").to_string(),
                vuln["line_number"].as_u64().unwrap_or(0),
            ));
        }
    }
    rows
}

fn describe(rows: &[(String, String, String, u64)]) -> String {
    rows.iter()
        .map(|(sev, cat, title, line)| format!("  {sev:<8} {cat:<32} {title} :{line}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// No finding whose title contains `needle`.
fn assert_absent(name: &str, needle: &str) {
    let rows = scan(name);
    assert!(
        !rows.iter().any(|(_, _, title, _)| title.contains(needle)),
        "{name}: expected no finding containing {needle:?}, got:\n{}",
        describe(&rows)
    );
}

/// At least one finding whose title contains `needle`.
fn assert_present(name: &str, needle: &str) {
    let rows = scan(name);
    assert!(
        rows.iter().any(|(_, _, title, _)| title.contains(needle)),
        "{name}: expected a finding containing {needle:?}, got:\n{}",
        describe(&rows)
    );
}

/// How many findings have a title containing `needle`.
fn count(name: &str, needle: &str) -> usize {
    scan(name)
        .iter()
        .filter(|(_, _, title, _)| title.contains(needle))
        .count()
}

/// No Critical or High finding at all.
fn assert_no_critical_or_high(name: &str) {
    let rows = scan(name);
    let loud: Vec<_> = rows
        .iter()
        .filter(|(sev, _, _, _)| sev == "Critical" || sev == "High")
        .cloned()
        .collect();
    assert!(
        loud.is_empty(),
        "{name}: expected no Critical/High findings, got:\n{}",
        describe(&loud)
    );
}

// =====================================================================================
// #21 - fabricated compiler bugs (deleted)
// =====================================================================================

#[test]
fn issue10_21_no_fabricated_compiler_bug_rules_on_solidity_06() {
    // `v_old06.sol`: a 0.6.12 contract with an array index, a mapping read, a payable
    // function and a capitalised function name. None of these is a compiler bug.
    for gone in [
        "Array Bounds Check Bypass",
        "Try-Catch External Call Risk",
        "Function Modifier Order Vulnerability",
        "Constructor Naming Vulnerability",
        "Uninitialized Storage Pointer",
        "ABI Encoder V1 Vulnerabilities",
        "Inline Assembly Return Data Bug",
        "ABI Encoder Struct Bug",
    ] {
        assert_absent("v_old06.sol", gone);
    }
}

#[test]
fn issue10_21_misresolved_version_range_no_longer_yields_a_fabricated_critical() {
    // `v_range_07.sol` pins `>=0.7.0 <0.7.6`, which parser.rs currently resolves to the 0.6
    // rule set (issue #10 item 48, engine track). That mis-resolution used to turn every
    // `arr[i]` into a Critical "Array Bounds Check Bypass". With the fabricated rule gone the
    // mis-resolution can no longer invent a Critical, whatever the parser decides.
    assert_absent("v_range_07.sol", "Array Bounds Check Bypass");
    assert_no_critical_or_high("v_range_07.sol");
}

#[test]
fn issue10_21_real_pragma_advisory_still_reported_on_solidity_06() {
    // The version finding that IS true stays: 0.6.x predates checked arithmetic.
    assert_present("v_old06.sol", "Vulnerable Compiler Version (0.6.x)");
}

// =====================================================================================
// #22 - `transfer` removed from the access-control verb list
// =====================================================================================

#[test]
fn issue10_22_erc20_transfer_and_transferfrom_are_not_missing_access_control() {
    assert_absent("v_erc20.sol", "Missing Access Control");
}

#[test]
fn issue10_22_unprotected_setter_is_still_missing_access_control() {
    // `v_ac.sol` has `function set(uint256) external` with no modifier.
    assert_present("v_ac.sol", "Missing Access Control");
}

// =====================================================================================
// #23 - `>>` cannot overflow
// =====================================================================================

#[test]
fn issue10_23_right_shift_is_not_an_overflow() {
    assert_absent("adv_t19_shift.sol", "Bit Shift");
    assert_absent("adv_t19_shift.sol", "CLMM");
    assert_absent("v_decimals.sol", "Bit Shift");
}

#[test]
fn issue10_23_variable_left_shift_is_still_reported() {
    assert_present("vuln_left_shift.sol", "Variable Left Shift Operation");
}

// =====================================================================================
// #24 - Chainlink is not flash-manipulable; the L2 sequencer rule needs chain context
// =====================================================================================

#[test]
fn issue10_24_chainlink_consumer_is_not_oracle_manipulation_or_l2_sequencer() {
    assert_absent("v_oracle.sol", "Oracle Manipulation Attack Risk");
    assert_absent("v_oracle.sol", "L2 Sequencer");
    assert_absent(
        "defi_t8_l2_chainlink.sol",
        "Oracle Manipulation Attack Risk",
    );
}

#[test]
fn issue10_24_deprecated_latest_answer_is_still_reported() {
    assert_present(
        "vuln_latest_answer.sol",
        "Deprecated Chainlink Aggregator API",
    );
}

#[test]
fn issue10_24_l2_sequencer_fires_with_chain_context() {
    assert_present("vuln_l2_sequencer.sol", "L2 Sequencer Uptime Not Checked");
}

// =====================================================================================
// #25 - deadline comparisons are not a time dependency
// =====================================================================================

#[test]
fn issue10_25_deadline_comparison_is_not_a_time_dependency() {
    assert_absent("vuln_deadline_ok.sol", "Time Dependency");
}

#[test]
fn issue10_25_bare_seconds_window_is_still_a_time_dependency() {
    assert_present("vuln_short_window.sol", "Time Dependency");
}

// =====================================================================================
// #26 - permit rules: only one, and only when no deadline is passed
// =====================================================================================

#[test]
fn issue10_26_correct_erc2612_permit_produces_no_permit_finding() {
    assert_absent("v_permit.sol", "Missing Signature Deadline");
    assert_absent("v_permit.sol", "ERC-2612 Permit Implementation");
    assert_absent("v_permit.sol", "Permit Without Deadline");
}

#[test]
fn issue10_26_permit_without_deadline_is_reported_once() {
    // The rule fires exactly once. Checked with the dedup pass off, because the generic
    // "Signed Action Missing Replay Protection" finding is in the same category on the same
    // line and wins the merge -- which is the intended single-finding-per-line behaviour.
    let rows = scan_rule_only("vuln_permit_no_deadline.sol");
    let hits: Vec<_> = rows
        .iter()
        .filter(|(_, _, title, _)| title.contains("Permit Without Deadline"))
        .cloned()
        .collect();
    assert_eq!(
        hits.len(),
        1,
        "a deadline-less permit must produce exactly one finding, got:\n{}",
        describe(&rows)
    );
}

// =====================================================================================
// #27 - EIP-1271 rule deleted (its advice was impossible)
// =====================================================================================

#[test]
fn issue10_27_conforming_is_valid_signature_is_not_flagged() {
    assert_absent("v_flash.sol", "EIP-1271 Signature Without Nonce Tracking");
}

// =====================================================================================
// #28 - recommendation no longer suggests msg.sender == tx.origin
// =====================================================================================

#[test]
fn issue10_28_iscontract_recommendation_does_not_suggest_tx_origin_equality() {
    let output = Command::new(scanner_bin())
        .arg(fixture("vuln_iscontract_gate.sol"))
        .args(["--format", "json", "--min-severity", "info"])
        .output()
        .expect("failed to run scanner");
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("bad JSON");
    let mut seen = false;
    for result in parsed["results"].as_array().into_iter().flatten() {
        for vuln in result["vulnerabilities"].as_array().into_iter().flatten() {
            if vuln["title"].as_str() == Some("Contract Check Bypassable During Construction") {
                seen = true;
                let rec = vuln["recommendation"].as_str().unwrap_or_default();
                assert!(
                    !rec.contains("Use msg.sender == tx.origin"),
                    "41S-062 forbids this idiom post-EIP-7702; recommendation was: {rec}"
                );
            }
        }
    }
    assert!(seen, "the isContract finding itself must still be reported");
}

// =====================================================================================
// #29 - MinimalForwarder anchored on the contract name
// =====================================================================================

#[test]
fn issue10_29_erc2771context_is_not_a_minimalforwarder() {
    assert_absent("v_forwarder.sol", "MinimalForwarder Pattern");
    assert_no_critical_or_high("v_forwarder.sol");
}

#[test]
fn issue10_29_minimalforwarder_contract_is_still_flagged() {
    assert_present("vuln_minimal_forwarder.sol", "MinimalForwarder Pattern");
}

// =====================================================================================
// #30 - decimal-mismatch rules need two DIFFERENT scales, combined additively
// =====================================================================================

#[test]
fn issue10_30_same_precision_addition_is_not_a_decimal_mismatch() {
    assert_absent("v_decimals.sol", "Decimal Precision Mismatch");
    assert_absent("v_decimals.sol", "Mixed Decimal");
    assert_absent("v_decimals.sol", "Mixed Decimals");
}

#[test]
fn issue10_30_correct_chainlink_scaling_is_not_a_decimal_mismatch() {
    assert_absent("adv_t9_decimals.sol", "Mixed Decimal");
    assert_absent("adv_t9_decimals.sol", "Decimal Precision Mismatch");
    assert_absent(
        "defi_t7_decimals.sol",
        "Mixed Decimals Without Normalization",
    );
}

#[test]
fn issue10_30_additive_scale_mismatch_is_still_reported() {
    assert_present("vuln_decimal_mismatch.sol", "Decimal Precision Mismatch");
}

// =====================================================================================
// #31 - swapOwner is not a trade
// =====================================================================================

#[test]
fn issue10_31_swap_owner_is_not_a_sandwichable_swap() {
    // `adv_t2_swapowner.sol` line 7 is `swapOwner(address newOwner)`. It used to draw
    // 2x Critical + 2x High + 2x Medium from the four swap detectors.
    let rows = scan("adv_t2_swapowner.sol");
    let swap_findings: Vec<_> = rows
        .iter()
        .filter(|(_, _, title, line)| {
            *line == 7
                && (title.contains("Sandwich")
                    || title.contains("MEV")
                    || title.contains("Slippage")
                    || title.contains("Deadline"))
        })
        .cloned()
        .collect();
    assert!(
        swap_findings.is_empty(),
        "swapOwner(address) is an owner rotation, not a trade:\n{}",
        describe(&swap_findings)
    );
}

#[test]
fn issue10_31_pure_quote_helper_is_not_a_sandwichable_swap() {
    // `swapExactForFee(uint256) external pure` (line 12 of the same fixture) writes no
    // state, so no amount of missing slippage makes it sandwichable.
    let rows = scan("adv_t2_swapowner.sol");
    let loud: Vec<_> = rows
        .iter()
        .filter(|(sev, _, title, line)| {
            *line == 12
                && sev == "Critical"
                && (title.contains("Swap") || title.contains("Sandwich"))
        })
        .cloned()
        .collect();
    assert!(
        loud.is_empty(),
        "a pure quote helper must not be a Critical:\n{}",
        describe(&loud)
    );
}

#[test]
fn issue10_31_unprotected_swap_is_still_sandwichable() {
    assert_present("vuln_swap_unprotected.sol", "Sandwich-Attackable Swap");
}

// =====================================================================================
// #32 - onlyRole / msg.sender == are access control
// =====================================================================================

#[test]
fn issue10_32_role_gated_set_oracle_is_not_unprotected() {
    assert_absent("adv_t7_setoracle.sol", "Aevo");
    assert_absent("defi_t5_oracle_role.sol", "Public Oracle Update");
}

#[test]
fn issue10_32_ungated_oracle_setter_is_still_reported() {
    assert_present("vuln_oracle_setter_open.sol", "Public Oracle Update");
}

// =====================================================================================
// #33 - flash-loan callbacks: initiator by PARAMETER POSITION
// =====================================================================================

#[test]
fn issue10_33_guarded_flash_callbacks_are_not_reported() {
    // ERC-3156 with both checks, and uniswapV2Call guarded on its `sender` parameter.
    // ERC-3156 with both the pool and the initiator checked.
    assert_absent("v_flash.sol", "Flash Loan Callback");
    // uniswapV2Call guarded on the PAIR and on its `sender` parameter (the initiator at
    // position 0) -- the exact shape the old literal-name check reported anyway.
    assert_absent("adv_t10_v2call.sol", "Flash Loan Callback");
    // Balancer passes no initiator by spec; the vault check is the whole defence.
    assert_absent("defi_u4_flash.sol", "Flash Loan Callback");
}

#[test]
fn issue10_33_flash_callback_without_any_check_is_still_reported() {
    assert_present("vuln_flash_callback_open.sol", "Flash Loan Callback");
    // Both contracts in the audit's own fixture read `sender` (the initiator at position 0)
    // without ever comparing it, so both stay reported. `Arb` (line 6) checks only the pair;
    // `Arb2` (line 14) checks nothing meaningful at all. Getting this right is the point of
    // resolving the initiator by POSITION: a plain `contains("sender")` used to be satisfied
    // by the CALLER check `require(msg.sender == pair)` and hid both.
    let rows = scan("defi_t9_v2call.sol");
    for line in [6u64, 14] {
        assert!(
            rows.iter()
                .any(|(_, _, title, l)| *l == line && title.contains("Flash Loan Callback")),
            "uniswapV2Call at line {line} reads `sender` without checking it:\n{}",
            describe(&rows)
        );
    }
}

#[test]
fn issue10_33_uniswap_v3_flash_callback_is_recognised() {
    assert_present("vuln_v3_flash_callback.sol", "Flash Loan Callback");
}

// =====================================================================================
// #34 - Merkle leaf binding / bitmap replay tracking
// =====================================================================================

#[test]
fn issue10_34_canonical_merkle_distributor_is_clean() {
    assert_absent("adv_t15_merkle.sol", "Merkle Proof Without Address Binding");
    assert_absent(
        "adv_t15_merkle.sol",
        "Merkle Claim Without Replay Protection",
    );
}

#[test]
fn issue10_34_unbound_merkle_leaf_is_still_reported() {
    assert_present(
        "vuln_merkle_unbound.sol",
        "Merkle Proof Without Address Binding",
    );
}

// =====================================================================================
// #35 - rounding direction only when the same quantity is rounded both ways
// =====================================================================================

#[test]
fn issue10_35_down_for_user_up_for_fee_is_not_inconsistent_rounding() {
    assert_absent("adv_t23_rounding.sol", "Inconsistent Rounding");
}

#[test]
fn issue10_35_same_quantity_rounded_both_ways_is_still_reported() {
    assert_present("vuln_rounding_same_qty.sol", "Inconsistent Rounding");
}

// =====================================================================================
// #36 - multicall+delegatecall fires on the PAYABLE case
// =====================================================================================

#[test]
fn issue10_36_non_payable_multicall_is_not_value_reuse() {
    assert_absent("adv_t18_multicall.sol", "Multicall Uses delegatecall");
}

#[test]
fn issue10_36_payable_multicall_without_value_tracking_is_reported() {
    assert_present("vuln_multicall_payable.sol", "Multicall Uses delegatecall");
}

// =====================================================================================
// #37 - metamorphic contracts are impossible post-EIP-6780
// =====================================================================================

#[test]
fn issue10_37_metamorphic_rule_is_gone() {
    assert_absent("adv_t29_metamorphic.sol", "Metamorphic");
}

// =====================================================================================
// #38 - direction/subject of the code.length check
// =====================================================================================

#[test]
fn issue10_38_callee_code_length_check_is_not_an_eoa_gate() {
    assert_absent("adv_t20_codelen.sol", "extcodesize/isContract Unreliable");
}

#[test]
fn issue10_38_caller_code_length_gate_is_still_reported() {
    assert_present(
        "vuln_caller_codelen.sol",
        "extcodesize/isContract Unreliable",
    );
}

// =====================================================================================
// #39 - EIP analyzer rules
// =====================================================================================

#[test]
fn issue10_39_native_eth_transfer_is_not_an_erc20_return_value() {
    assert_absent(
        "eip_t1_erc20_eth_transfer.sol",
        "Missing Return Value Check on ERC-20 Transfer",
    );
}

#[test]
fn issue10_39_unchecked_erc20_transfer_is_still_reported() {
    assert_present(
        "vuln_erc20_unchecked_transfer.sol",
        "Missing Return Value Check on ERC-20 Transfer",
    );
}

#[test]
fn issue10_39_onerc721received_presence_is_not_critical() {
    // A CALL to the hook (OpenZeppelin's reference `try … catch` shape) is not this
    // contract's re-entry surface.
    assert_absent(
        "eip_t10_erc721_oz_check.sol",
        "ERC-721 Reentrancy via onERC721Received",
    );
}

#[test]
fn issue10_39_onerc721received_hook_that_acts_is_still_reported() {
    // IMPLEMENTING the hook with a body that writes state and calls out still fires.
    assert_present(
        "vuln_erc721_hook_acts.sol",
        "ERC-721 Reentrancy via onERC721Received",
    );
}

#[test]
fn issue10_39_vault_with_virtual_shares_is_not_a_first_depositor_attack() {
    // The EIP-analyzer rules (hyphenated titles) are the ones fixed here. A separate
    // whole-file `contains("MIN_SHARES")` allow-list in logic_analyzer.rs still reports
    // "ERC4626 First Depositor Inflation Attack" (no hyphen) -- that is issue #10 item 10,
    // owned by the engine track, so it is deliberately not asserted against.
    assert_absent(
        "eip_t6_4626_rounding.sol",
        "ERC-4626 First Depositor Inflation Attack",
    );
    assert_absent("eip_t6_4626_rounding.sol", "Share/Asset Rounding Exploit");
    assert_absent(
        "vuln_vault_virtual_shares.sol",
        "ERC-4626 First Depositor Inflation Attack",
    );
}

#[test]
fn issue10_39_recommended_flashloan_callback_check_is_not_unchecked() {
    assert_absent(
        "eip_t5_flashloan_reference.sol",
        "Flash Loan Unchecked Callback Return",
    );
}

#[test]
fn issue10_39_standard_approve_is_not_high() {
    assert_absent(
        "eip_t20_solmate_approve.sol",
        "ERC-20 Approval Race Condition",
    );
    assert_absent("v_erc20.sol", "ERC-20 Approval Race Condition");
}

#[test]
fn issue10_39_forwarder_returning_true_unconditionally_is_reported() {
    assert_present(
        "eip_t4_forwarder_return_true.sol",
        "Trusted Forwarder Bypass",
    );
}

// =====================================================================================
// #40 - DeFi analyzers
// =====================================================================================

#[test]
fn issue10_40_thousand_is_not_zero_slippage() {
    assert_absent("defi_t1_zero_slip.sol", "Zero Slippage Swap");
}

#[test]
fn issue10_40_literal_zero_min_out_is_still_reported() {
    assert_present("vuln_zero_slippage.sol", "Zero Slippage Swap");
}

#[test]
fn issue10_40_borrow_rate_accessor_is_not_a_borrow_entrypoint() {
    let rows = scan("defi_t2_borrow_view.sol");
    let borrow: Vec<_> = rows
        .iter()
        .filter(|(_, _, title, _)| {
            title.contains("Borrow Function") || title.contains("Repay Without Debt")
        })
        .cloned()
        .collect();
    assert!(
        borrow.is_empty(),
        "borrowRatePerBlock() is a view accessor:\n{}",
        describe(&borrow)
    );
}

#[test]
fn issue10_40_pair_checked_callback_still_sees_state_changes() {
    // `require(msg.sender == pair)` must not switch the state-change detector off.
    assert_present("vuln_v2_callback_state.sol", "Uniswap V2 Callback");
}

#[test]
fn issue10_40_answered_in_round_is_no_longer_demanded() {
    assert_absent("v_oracle.sol", "Chainlink Round Validation Missing");
    assert_absent(
        "defi_u6_chainlink.sol",
        "Chainlink Round Validation Missing",
    );
}

// =====================================================================================
// #41 - deduplication: one line, one finding
// =====================================================================================

#[test]
fn issue10_41_selfdestruct_is_reported_once() {
    assert_eq!(
        count("v_dup_selfdestruct.sol", "elfdestruct"),
        1,
        "selfdestruct( used to produce three findings"
    );
}

#[test]
fn issue10_41_balance_strict_equality_is_reported_once() {
    assert_eq!(
        count("v_dup_selfdestruct.sol", "Strict Balance Equality"),
        1
    );
    assert_absent("v_dup_selfdestruct.sol", "Strict Equality on Balance");
    assert_absent(
        "v_dup_selfdestruct.sol",
        "Strict Equality on Contract Balance",
    );
}

#[test]
fn issue10_41_tx_origin_is_reported_once() {
    assert_eq!(count("vuln_tx_origin.sol", "tx.origin"), 1);
}

#[test]
fn issue10_41_flash_callback_declaration_is_not_three_criticals() {
    assert_absent("v_flash.sol", "Flash Loan Callback Function");
    assert_absent("v_flash.sol", "Flash Loan Amount Manipulation Risk");
    assert_absent("v_flash.sol", "Flash Loan Attack Surface");
}

// =====================================================================================
// #42 - rules that could never match
// =====================================================================================

#[test]
fn issue10_42_dead_rules_are_gone() {
    for (fixture_name, gone) in [
        ("v_erc20.sol", "ERC-20 Transfer Missing Return Value"),
        ("v_misc.sol", "Storage DoS via Unbounded Mapping Assignment"),
        (
            "v_misc.sol",
            "Constructor/Initialize With Address Parameter",
        ),
        ("v_erc20.sol", "Unbounded Array Iteration Risk"),
        (
            "v_dup_selfdestruct.sol",
            "Hash Collision Risk with encodePacked",
        ),
        ("v_erc20.sol", "Storage Parameter in External Function"),
        ("v_erc20.sol", "Fee-on-Transfer Token Vulnerability"),
        ("v_erc20.sol", "Front-running Attack Vulnerability"),
    ] {
        assert_absent(fixture_name, gone);
    }
}

#[test]
fn issue10_42_floating_pragma_reaches_the_early_08_advisories() {
    // Both early-0.8 advisories required an EXACT pin (`pragma solidity 0.8.13;`), so the
    // floating form never reached them. The Optimizer-Bug rule is the observable one: the
    // Info-severity "Early 0.8.x Version Vulnerabilities" finding is merged into the
    // "Floating Pragma" finding on the same line by dedup group 4.
    assert_present("vuln_floating_0813.sol", "Optimizer Bug (0.8.13-0.8.16)");
}

// =====================================================================================
// #43 - encodePacked collision needs two adjacent dynamic types
// =====================================================================================

#[test]
fn issue10_43_fixed_size_pack_is_not_a_hash_collision() {
    assert_absent("vuln_pack_fixed.sol", "Hash Collision Attack Risk");
}

#[test]
fn issue10_43_two_dynamic_args_are_still_a_hash_collision() {
    assert_present("vuln_pack_dynamic.sol", "Hash Collision Attack Risk");
}

// =====================================================================================
// #44 - `transient` implies solc >= 0.8.28
// =====================================================================================

#[test]
fn issue10_44_transient_under_a_floating_pragma_is_reported() {
    assert_present("v_transient.sol", "Transient Storage Clearing Bug");
}

#[test]
fn issue10_44_transient_pinned_above_the_fixed_release_is_not_reported() {
    assert_absent("vuln_transient_fixed.sol", "Transient Storage Clearing Bug");
}

// =====================================================================================
// #45 - presence-only Criticals/Highs
// =====================================================================================

#[test]
fn issue10_45_presence_only_rules_no_longer_fire() {
    for (fixture_name, gone) in [
        ("v_misc.sol", "DepositFor Pattern"),
        ("v_misc.sol", "Reward Claiming Function"),
        ("v_misc.sol", "AMM Liquidity Calculation"),
        ("v_misc.sol", "CREATE2 Predictable Address Attack"),
        ("adv_t16_erc777.sol", "ERC-777 Token Integration"),
        ("v_decimals.sol", "Percentage Calculation Precision Loss"),
        ("adv_t24_precision.sol", "Complex Division Chain"),
        (
            "adv_t31_nft_transfer.sol",
            "ERC1155 Callback Reentrancy Risk",
        ),
        ("v_erc20.sol", "Cross-Chain Protocol Integration"),
        ("v_erc20.sol", "Bridge Relayer Trust Pattern"),
    ] {
        assert_absent(fixture_name, gone);
    }
}

#[test]
fn issue10_45_default_admin_auto_assignment_is_informational() {
    let rows = scan("v_misc.sol");
    for (severity, _, title, _) in &rows {
        if title.contains("Default Admin Role Auto-Assignment") {
            assert_eq!(
                severity, "Info",
                "the canonical OZ bootstrap line is a centralisation note, not a High"
            );
        }
    }
}

#[test]
fn issue10_45_caller_supplied_token_deposit_is_still_reported() {
    assert_present(
        "vuln_deposit_token_param.sol",
        "Caller-Supplied Token in Deposit",
    );
}

#[test]
fn issue10_45_erc777_hook_implementation_is_still_reported() {
    // Implementing the hook is still reported as an ERC-777 reentrancy surface; which of the
    // two ERC777CallbackReentrancy producers survives the same-category dedup is not part of
    // the contract, so assert on the category claim rather than one title.
    let rows = scan("vuln_erc777_hook.sol");
    assert!(
        rows.iter()
            .any(|(_, cat, _, _)| cat == "ERC777CallbackReentrancy"),
        "implementing tokensReceived is a real re-entry point:\n{}",
        describe(&rows)
    );
}

#[test]
fn issue10_45_compounded_division_is_still_reported() {
    assert_present("vuln_double_division.sol", "Compounded Division Truncation");
}

// =====================================================================================
// #46 - 41S-102 / 41S-103 / 41S-099
// =====================================================================================

#[test]
fn issue10_46_copy_pasted_erc7201_slot_is_reported() {
    assert_present("eip_t16_erc7201.sol", "Does Not Match Namespace");
}

#[test]
fn issue10_46_literal_mask_counts_as_the_erc7201_mask() {
    // `eip_t16_erc7201.sol` writes the mask out as `& 0xff..ff00` instead of
    // `& ~bytes32(uint256(0xff))`; `&\s*~` alone reported the complete formula as incomplete.
    assert_absent("eip_t16_erc7201.sol", "Formula Is Incomplete");
}

#[test]
fn issue10_46_same_named_local_does_not_clear_a_transient_variable() {
    assert_present("eip_t15_transient_local_collision.sol", "Is Never");
}

#[test]
fn issue10_46_transient_lock_is_reported_once() {
    let rows = scan("eip_t14_transient_dup.sol");
    let transient: Vec<_> = rows
        .iter()
        .filter(|(_, _, title, _)| {
            title.contains("Transient Lock") || title.contains("Transient Reentrancy Lock")
        })
        .cloned()
        .collect();
    assert_eq!(
        transient.len(),
        1,
        "41S-103 and EIP1153-002 used to both report the same lock:\n{}",
        describe(&transient)
    );
}

#[test]
fn issue10_46_emitting_the_origin_is_not_validating_it() {
    assert_present("eip_t19_lzcompose.sol", "lzCompose()");
}

// =====================================================================================
// #47 - 41S-086 needs a dispatch entry point
// =====================================================================================

#[test]
fn issue10_47_plain_self_call_guard_is_not_a_7702_delegate() {
    assert_absent(
        "vuln_self_call_guard.sol",
        "EIP-7702 Delegate Uses Raw Storage Slots",
    );
}

#[test]
fn issue10_47_7702_delegate_dispatch_is_still_reported() {
    assert_present(
        "vuln_7702_delegate.sol",
        "EIP-7702 Delegate Uses Raw Storage Slots",
    );
}

// =====================================================================================
// #49 - exploit database dates / root causes
// =====================================================================================

#[test]
fn issue10_49_exploit_references_carry_the_corrected_dates() {
    use solidity_scanner::exploit_db::get_exploits;
    use solidity_scanner::vulnerabilities::VulnerabilityCategory;

    let expect = |category: VulnerabilityCategory, name: &str, date: &str| {
        let refs = get_exploits(&category);
        let found = refs
            .iter()
            .find(|r| r.name == name)
            .unwrap_or_else(|| panic!("{name} missing from {category:?}: {refs:?}"));
        assert_eq!(found.date, date, "{name} date");
    };

    expect(
        VulnerabilityCategory::CallbackReentrancy,
        "Omni Protocol",
        "2022-07",
    );
    expect(
        VulnerabilityCategory::InconsistentRounding,
        "Balancer",
        "2025-11",
    );
    expect(
        VulnerabilityCategory::ArbitraryReceiverCallback,
        "GMX",
        "2025-07",
    );
    expect(
        VulnerabilityCategory::UnprotectedAdminSweep,
        "zkSync",
        "2025-04",
    );
    expect(
        VulnerabilityCategory::LayerZeroSingleDVN,
        "Kelp DAO",
        "2025-11",
    );

    // KiloEx: April 2025, and the root cause was an unauthenticated oracle update.
    let kilo = get_exploits(&VulnerabilityCategory::UncheckedMathOperation);
    let kilo = kilo
        .iter()
        .find(|r| r.name == "KiloEx")
        .expect("KiloEx reference");
    assert_eq!(kilo.date, "2025-04");
    assert!(
        kilo.description.contains("oracle"),
        "KiloEx root cause was an unauthenticated oracle price update, got: {}",
        kilo.description
    );
}

// ---------------------------------------------------------------------------
// Second-pass corrections: defects found by reviewing the issue #10 rule work
// itself. Each pair is (false positive the rewrite introduced or left behind,
// true positive that must survive the correction).
// ---------------------------------------------------------------------------

/// `\w+/\w+/\w+` with no left context also describes a PATH. `strip_comments` blanks
/// comments but keeps string literals, so an import reached the rule and
/// `@openzeppelin/contracts/token/ERC20/IERC20.sol` matched at `contracts/token/ERC20`.
#[test]
fn compounded_division_does_not_match_an_import_path_or_url() {
    assert_absent(
        "fix_compounded_division_fp.sol",
        "Compounded Division Truncation",
    );
}

/// The true-positive twin, and a second regression in one: the rule used to sit in
/// `ArithmeticIssues`, whose context filter drops any title on Solidity 0.8+ that does not
/// name "Unchecked Arithmetic"/"Fee-on-Transfer" as an overflow claim the compiler already
/// handles. Truncation is not overflow, so the rule was silent on exactly the modern
/// contracts it exists for. This fixture is `^0.8.20`: if the category regresses, it
/// disappears again.
#[test]
fn compounded_division_still_fires_on_two_divisions_on_0_8() {
    let rows = scan("fix_compounded_division_vuln.sol");
    let hits: Vec<_> = rows
        .iter()
        .filter(|(_, _, title, _)| title.contains("Compounded Division Truncation"))
        .collect();
    assert_eq!(
        hits.len(),
        2,
        "expected both `a / b / c` and `a / b * c / d`, got:\n{}",
        describe(&rows)
    );
    assert!(
        hits.iter().all(|(_, cat, _, _)| cat == "PrecisionLoss"),
        "must not return to ArithmeticIssues, where the 0.8+ overflow filter silences it:\n{}",
        describe(&rows)
    );
}

/// As a `[\s\S]{0,400}?` multiline rule the two dynamic parameters and the packed hash were
/// free to come from DIFFERENT functions. Here the dynamic parameters belong to `setInfo`
/// and the only `abi.encodePacked` packs one fixed-size `bytes32` in `id`.
#[test]
fn hash_collision_needs_the_dynamic_args_and_the_hash_in_one_function() {
    assert_absent("fix_hash_collision_fp.sol", "Hash Collision Attack Risk");
}

/// The true positive, plus the reporting half of the same defect: a multiline finding is
/// reported at the line its match STARTS on, so the old rule pointed at the function
/// signature. It must point at the hash (line 9), not at `function commit` (line 8). The
/// EIP-712 digest in the same file is all fixed-width and must stay unreported.
#[test]
fn hash_collision_is_reported_on_the_hash_and_spares_eip712() {
    let rows = scan("fix_hash_collision_vuln.sol");
    let hits: Vec<_> = rows
        .iter()
        .filter(|(_, _, title, _)| title.contains("Hash Collision Attack Risk"))
        .collect();
    assert_eq!(
        hits.len(),
        1,
        "only the two-adjacent-dynamic-args pack collides:\n{}",
        describe(&rows)
    );
    assert_eq!(
        hits[0].3,
        9,
        "must report the keccak256 line, not the signature:\n{}",
        describe(&rows)
    );
}

/// `\b_safe(?:Mint|Transfer|BatchTransferFrom)\s*\(` put `\s*\(` directly after the
/// alternation, turning the intended `_safeTransfer` PREFIX into an exact name: OpenZeppelin
/// ERC1155's internal `_safeTransferFrom(...)` never matched while `_safeBatchTransferFrom(`
/// did. Both hand control to the recipient before the caller finishes.
#[test]
fn erc1155_internal_safe_transfer_helpers_are_both_detected() {
    let rows = scan("fix_erc1155_safe_transfer_from.sol");
    let lines: Vec<u64> = rows
        .iter()
        .filter(|(_, _, title, _)| title.contains("ERC721/ERC1155 Callback Reentrancy Risk"))
        .map(|(_, _, _, line)| *line)
        .collect();
    assert_eq!(
        lines,
        vec![10, 17],
        "expected the _safeTransferFrom and _safeBatchTransferFrom call sites:\n{}",
        describe(&rows)
    );
}

/// The two `IncorrectEquality` rules were deleted in favour of the SWC-132 rule, but that
/// one required the comparison to sit inside `require|assert|if|while(`, so the bare
/// assignment and bare return forms of the same selfdestruct-forced-ETH bypass were left
/// reported by nothing. All three forms, once each.
#[test]
fn strict_balance_equality_covers_assignment_return_and_require() {
    let rows = scan("fix_strict_balance_equality.sol");
    let lines: Vec<u64> = rows
        .iter()
        .filter(|(_, _, title, _)| title.contains("Strict Balance Equality"))
        .map(|(_, _, _, line)| *line)
        .collect();
    assert_eq!(
        lines,
        vec![11, 16, 20],
        "expected the `bool s =`, `return` and `require(` forms exactly once each:\n{}",
        describe(&rows)
    );
}

/// `(?m)^\s*receiver\.onFlashLoan\s*\(` re-anchors `^` on every CONTINUATION line, so the
/// canonical ERC-3156 lender -- which wraps `require(` across lines and begins the next one
/// with the call -- still matched the "unchecked" rule that recommends that very check.
#[test]
fn flash_loan_callback_checked_across_lines_is_not_reported() {
    assert_absent(
        "fix_flashloan_checked_callback.sol",
        "Flash Loan Unchecked Callback Return",
    );
}

/// The true-positive twin: the return value really is discarded.
#[test]
fn flash_loan_callback_with_a_discarded_return_is_reported() {
    assert_present(
        "fix_flashloan_unchecked_callback.sol",
        "Flash Loan Unchecked Callback Return",
    );
}

/// A rounding line with no assignment target named no quantity, but fell back to a SHARED
/// `"<return>"` sentinel -- so two DIFFERENT `return` statements in opposite branches looked
/// like one quantity rounded both ways, and the standard `Math.Rounding`-parameterised
/// ERC-4626 converter was reported Critical.
#[test]
fn rounding_parameterised_converter_is_not_inconsistent() {
    assert_absent("fix_rounding_converter.sol", "Inconsistent Rounding");
}

/// The true-positive twin: one named quantity really is assigned both a down-rounded and an
/// up-rounded value in the same function.
#[test]
fn rounding_of_one_named_quantity_both_ways_is_still_reported() {
    assert_present("fix_rounding_same_quantity.sol", "Inconsistent Rounding");
}

// =====================================================================================
// Dead rules: rules that could never fire, or that were filed under a category whose
// context filter killed them. Fixtures are prefixed `dead_`.
// =====================================================================================

/// All findings on `name` whose title contains `needle`, as (category, line).
fn hits(name: &str, needle: &str) -> Vec<(String, u64)> {
    scan(name)
        .into_iter()
        .filter(|(_, _, title, _)| title.contains(needle))
        .map(|(_, category, _, line)| (category, line))
        .collect()
}

/// `Precision Loss in Division` was filed under ArithmeticIssues, whose context filter
/// treats every title that is not "Unchecked Arithmetic"/"Fee-on-Transfer" as an overflow
/// claim and drops it on Solidity 0.8+ -- 847 of the 874 pragmas in this repository.
/// Integer truncation is not overflow and checked arithmetic does nothing about it, so the
/// rule was silent on exactly the contracts it exists for. It now reports under
/// PrecisionLoss, which has no such suppression.
#[test]
fn dead_precision_loss_in_division_fires_on_solidity_08() {
    let found = hits(
        "dead_precision_downcast_08.sol",
        "Precision Loss in Division",
    );
    assert_eq!(
        found.len(),
        1,
        "`amount / 100 * 3` on 0.8.24 must be reported once, got:\n{}",
        describe(&scan("dead_precision_downcast_08.sol"))
    );
    assert_eq!(found[0].0, "PrecisionLoss", "wrong category: {found:?}");
}

/// Same defect, same fix: an explicit `uint64(uint256 x)` truncates silently on every
/// compiler version, so the 0.8+ overflow suppression had no business hiding it.
/// UnsafeDowncast is the category that carries the right filters for it.
#[test]
fn dead_unsafe_type_downcast_fires_on_solidity_08() {
    let found = hits("dead_precision_downcast_08.sol", "Unsafe Type Downcast");
    assert_eq!(
        found.len(),
        1,
        "`uint64(uint256(amount))` on 0.8.24 must be reported once, got:\n{}",
        describe(&scan("dead_precision_downcast_08.sol"))
    );
    assert_eq!(found[0].0, "UnsafeDowncast", "wrong category: {found:?}");
}

/// The other direction. Recategorising must not smuggle the findings past the new
/// category's own filters, and must not widen the ArithmeticIssues overflow suppression:
/// a SafeCast-guarded downcast stays silent, and plain `a + b` on 0.8+ stays silent.
#[test]
fn dead_recategorised_rules_still_respect_their_new_filters() {
    assert_absent(
        "dead_precision_downcast_safe_08.sol",
        "Unsafe Type Downcast",
    );
    assert_absent(
        "dead_precision_downcast_safe_08.sol",
        "Unsafe Integer Downcast",
    );
    let rows = scan("dead_precision_downcast_safe_08.sol");
    let arithmetic: Vec<_> = rows
        .iter()
        .filter(|(_, category, _, _)| category == "ArithmeticIssues")
        .cloned()
        .collect();
    assert!(
        arithmetic.is_empty(),
        "checked arithmetic on 0.8.24 is still not an overflow finding, got:\n{}",
        describe(&arithmetic)
    );
}

/// `Potential Storage DoS via Incremental Mapping` wanted the `mapping(..)` DECLARATION and
/// the `[++counter]` write on one physical line, on a rule registered single-line. The
/// declaration is at contract scope and the write is inside a function, so the two are
/// never on the same line: zero matches across every `.sol` file in the repository.
#[test]
fn dead_incremental_mapping_write_is_reported() {
    let found = hits(
        "dead_storage_incremental_map.sol",
        "Potential Storage DoS via Incremental Mapping",
    );
    assert_eq!(
        found.len(),
        2,
        "`participants[++n] = ..` and `stakes[++m] += ..` must both be reported, got:\n{}",
        describe(&scan("dead_storage_incremental_map.sol"))
    );
    assert!(
        found
            .iter()
            .all(|(category, _)| category == "StorageDoSAttacks"),
        "wrong category: {found:?}"
    );
}

/// The other direction: `[++i]` inside a COMPARISON grows nothing, and the bare
/// `mapping(..)` declaration the old pattern keyed on is not a finding on its own.
#[test]
fn dead_incremental_mapping_comparison_is_not_reported() {
    assert_absent(
        "dead_storage_incremental_cmp.sol",
        "Potential Storage DoS via Incremental Mapping",
    );
}

/// `Storage Operations in Loops` required the literal keyword `mapping` INSIDE the loop
/// body. That keyword only ever appears in a declaration, so the canonical unbounded
/// airdrop produced nothing.
#[test]
fn dead_storage_write_in_loop_is_reported() {
    let found = hits("dead_storage_loop_write.sol", "Storage Operations in Loops");
    assert_eq!(
        found.len(),
        2,
        "both the `=` and the `+=` airdrop loop must be reported, got:\n{}",
        describe(&scan("dead_storage_loop_write.sol"))
    );
    assert!(
        found
            .iter()
            .all(|(category, _)| category == "StorageDoSAttacks"),
        "wrong category: {found:?}"
    );
}

/// The other direction, and the reason the rule was worth fixing rather than leaving: the
/// ONLY shape the old pattern matched was a local `mapping(..) storage ptr = ..` alias
/// inside a loop, which is a gas optimisation. Filling a memory array is not a storage
/// write either.
#[test]
fn dead_storage_alias_and_memory_writes_in_loops_are_not_reported() {
    assert_absent("dead_storage_loop_alias.sol", "Storage Operations in Loops");
}

/// `[EIP-2612] Permit Signature Replay Attack` was dead twice over: the pattern had no
/// `(?s)`, so `function permit ( .. ecrecover` needed both tokens on one physical line,
/// and the finding was then dropped by a blanket "title contains Replay + the file
/// mentions block.chainid" suppression that every real ERC-2612 token satisfies.
#[test]
fn dead_permit_without_nonce_consumption_is_reported() {
    let found = hits(
        "dead_permit_no_nonce.sol",
        "[EIP-2612] Permit Signature Replay",
    );
    assert_eq!(
        found.len(),
        1,
        "a permit that recovers a signer but never advances a nonce must be reported, got:\n{}",
        describe(&scan("dead_permit_no_nonce.sol"))
    );
}

/// The other direction, and the one that matters most here: a CORRECT ERC-2612 permit --
/// `nonces[owner]++` in the digest, OpenZeppelin's `_useNonce(owner)`, or a bodyless
/// interface declaration -- must stay silent. Advancing the nonce is what makes the
/// signature single-use, so testing for it directly is what keeps this from becoming a
/// finding on every permit in existence.
#[test]
fn dead_permit_with_nonce_consumption_is_not_reported() {
    assert_absent(
        "dead_permit_with_nonce.sol",
        "[EIP-2612] Permit Signature Replay",
    );
}

/// The guard class that keeps this rule off import paths included `-`, but a path segment
/// IS introduced by a hyphen: `contracts-upgradeable/access/...`, `forge-std/interfaces/...`
/// and `@redstone-oracles-monorepo/packages/evm-connector/...` all matched at the hyphen.
/// Moving the rule to `PrecisionLoss` removed the 0.8+ suppression that had hidden them.
#[test]
fn rev_compounded_division_ignores_hyphenated_import_paths() {
    let rows = scan("rev_division_import_paths.sol");
    let lines: Vec<u64> = rows
        .iter()
        .filter(|(_, _, title, _)| title.contains("Compounded Division Truncation"))
        .map(|(_, _, _, line)| *line)
        .collect();
    assert_eq!(
        lines,
        vec![15],
        "only the real `amount / users / rounds` qualifies; the three imports are paths:\n{}",
        describe(&rows)
    );
}

// =====================================================================================
// Pre-0.8 version-gated rules — coverage for rules that had no corpus at all
//
// `create_version_specific_rules` registers a whole family of rules only for
// `CompilerVersion::V04..V07`, and a few for a single era. The repository's corpora held
// 290 files at 0.8, 8 at 0.7, one at 0.6, one at 0.4 and NONE at 0.5, so most of these
// rules could have been broken indefinitely with every test still green. The fixtures
// below are the missing input; each also carries the other direction (a safe twin, a
// version-gate twin, or both) so the rule is held to a precision standard too.
// =====================================================================================

/// The six arithmetic rules registered only for pre-0.8 compilers. They are all
/// `ArithmeticIssues`, and the dedup pass merges same-group findings **within one
/// function**, so the fixture gives each rule a function of its own — otherwise only the
/// loudest of the six would be observable.
#[test]
fn pre08_arithmetic_rules_fire_on_a_0_7_contract() {
    for title in [
        "Integer Overflow Risk (Pre-0.8.0)",
        "Integer Underflow Risk (Pre-0.8.0)",
        "Integer Multiplication Overflow Risk",
        "Unchecked Increment (Pre-0.8.0)",
        "Unchecked Decrement (Pre-0.8.0)",
        "Token Balance Manipulation",
    ] {
        assert_present("pre08_arith_v07_vuln.sol", title);
    }
}

/// Precision, half one: the same six operations routed through a checked-math library.
/// `ScanContext::has_safemath` is the suppression that makes this rule family usable at
/// all — without it every 2017-era contract would report six Criticals for doing the
/// right thing.
#[test]
fn pre08_arithmetic_rules_are_silent_when_safemath_is_used() {
    for title in [
        "Integer Overflow Risk (Pre-0.8.0)",
        "Integer Underflow Risk (Pre-0.8.0)",
        "Integer Multiplication Overflow Risk",
        "Unchecked Increment (Pre-0.8.0)",
        "Unchecked Decrement (Pre-0.8.0)",
        "Token Balance Manipulation",
    ] {
        assert_absent("pre08_arith_v07_safe.sol", title);
    }
}

/// Precision, half two: the version gate itself. The fixture is the vulnerable one with
/// the pragma changed to 0.8.24, where the compiler reverts on overflow and none of these
/// rules may be registered.
#[test]
fn pre08_arithmetic_rules_are_not_registered_on_0_8() {
    for title in [
        "Integer Overflow Risk (Pre-0.8.0)",
        "Integer Underflow Risk (Pre-0.8.0)",
        "Integer Multiplication Overflow Risk",
        "Unchecked Increment (Pre-0.8.0)",
        "Unchecked Decrement (Pre-0.8.0)",
        "Token Balance Manipulation",
    ] {
        assert_absent("pre08_arith_v08_gate.sol", title);
    }
}

/// 0.4.x only: the contract-name constructor. `suicide()` (0.4/0.5) and the `.transfer()`
/// gas note (0.4/0.5/0.6) are in scope at this pragma too.
#[test]
fn pre08_v04_constructor_suicide_and_transfer_gas_are_reported() {
    for title in [
        "Constructor as Function Name (0.4.x)",
        "Unprotected Suicide Function",
        "transfer() Gas Limitation",
    ] {
        assert_present("pre08_v04_legacy_vuln.sol", title);
    }
}

/// The other direction for all three: a 0.4.26 contract using the `constructor` keyword,
/// a pull payment and no `suicide()` must draw none of them.
#[test]
fn pre08_v04_modern_constructor_and_pull_payment_are_silent() {
    for title in [
        "Constructor as Function Name (0.4.x)",
        "Unprotected Suicide Function",
        "transfer() Gas Limitation",
    ] {
        assert_absent("pre08_v04_legacy_safe.sol", title);
    }
}

/// `Legacy Compiler Version (0.5.x)` is registered for `CompilerVersion::V05` alone, and
/// the repository contained no 0.5 file whatsoever — the rule had never once been
/// executed. `suicide()` and the `.transfer()` gas note are still in scope at 0.5.
#[test]
fn pre08_v05_legacy_pragma_suicide_and_transfer_gas_are_reported() {
    for title in [
        "Legacy Compiler Version (0.5.x)",
        "Unprotected Suicide Function",
        "transfer() Gas Limitation",
    ] {
        assert_present("pre08_v05_legacy_vuln.sol", title);
    }
}

/// The 0.5 pragma rule and the `suicide()` rule are both gated OFF at 0.6: the 0.6 rule
/// set carries `selfdestruct` instead, so the fixture's literal `suicide(treasury)` call
/// must produce nothing.
#[test]
fn pre08_legacy_05_pragma_and_suicide_rules_are_not_registered_on_0_6() {
    assert_absent(
        "pre08_v06_truncation_vuln.sol",
        "Legacy Compiler Version (0.5.x)",
    );
    assert_absent(
        "pre08_v06_truncation_vuln.sol",
        "Unprotected Suicide Function",
    );
}

/// `Precision Loss in Division` and `Unsafe Type Downcast` fire on every version, but both
/// used to be filed under `ArithmeticIssues` and so were invisible on 0.8+. This is the
/// pre-0.8 half of their coverage; `dead_precision_downcast_08.sol` above is the 0.8 half.
/// The `.transfer()` gas note is still registered at 0.6.
#[test]
fn pre08_v06_precision_loss_and_downcast_are_reported() {
    for title in [
        "Precision Loss in Division",
        "Unsafe Type Downcast",
        "transfer() Gas Limitation",
    ] {
        assert_present("pre08_v06_truncation_vuln.sol", title);
    }
}

/// The other direction: multiplying before dividing loses no precision, and a bounds-
/// checked `SafeCast` narrowing reverts instead of truncating.
#[test]
fn pre08_v06_mul_before_div_and_safecast_are_silent() {
    assert_absent(
        "pre08_v06_truncation_safe.sol",
        "Precision Loss in Division",
    );
    assert_absent("pre08_v06_truncation_safe.sol", "Unsafe Type Downcast");
}

/// `Free Memory Pointer Corruption` is registered for `CompilerVersion::V07` alone.
#[test]
fn pre08_v07_free_memory_pointer_corruption_is_reported() {
    let found = hits(
        "pre08_v07_memptr_vuln.sol",
        "Free Memory Pointer Corruption",
    );
    assert_eq!(
        found.len(),
        1,
        "the assembly block that stores to 0x40 must be reported once, got:\n{}",
        describe(&scan("pre08_v07_memptr_vuln.sol"))
    );
    assert_eq!(
        found[0].0, "UnsafeExternalCalls",
        "wrong category: {found:?}"
    );
}

/// The other direction: the rule requires a STORE to 0x40. An assembly block that only
/// reads the free memory pointer (`mload(0x40)`) — by far the more common shape — is not
/// a finding.
#[test]
fn pre08_v07_reading_the_free_memory_pointer_is_not_reported() {
    assert_absent(
        "pre08_v07_memptr_safe.sol",
        "Free Memory Pointer Corruption",
    );
}

/// The version gate: the identical assembly block on 0.8 draws nothing, because the rule
/// is only added to the 0.7 rule set.
#[test]
fn pre08_free_memory_pointer_rule_is_not_registered_on_0_8() {
    assert_absent(
        "pre08_v08_memptr_gate.sol",
        "Free Memory Pointer Corruption",
    );
}

/// The `.transfer()` gas note is registered for 0.4/0.5/0.6 only. The 0.7 fixture calls
/// `sink.transfer(amount)` and must NOT draw it — the 2300-gas stipend is identical on
/// 0.7, so this asymmetry is the rule's declared scope, not a property of the code.
#[test]
fn pre08_transfer_gas_rule_is_not_registered_on_0_7() {
    assert_absent("pre08_v07_memptr_vuln.sol", "transfer() Gas Limitation");
}

/// The typo list matched by bare substring, so the CORRECTLY spelled `Deposited` hit the
/// `Deposite` entry: `event Deposited(..)` and every `emit Deposited(..)` beside it were
/// reported as typos. A trailing boundary on `Deposite` keeps it on its own misspelling.
#[test]
fn rev_typo_rule_spares_correctly_spelled_identifiers() {
    let rows = scan("rev_typo_correct_spelling.sol");
    let lines: Vec<u64> = rows
        .iter()
        .filter(|(_, _, title, _)| title.contains("Potential Typo in Code"))
        .map(|(_, _, _, line)| *line)
        .collect();
    assert_eq!(
        lines,
        vec![10],
        "only `recieve` is a typo; `Deposited` is the word spelled right:\n{}",
        describe(&rows)
    );
}

/// The other half of that fix. `Deposite` is the only entry that is a prefix of a
/// correctly spelled word, so it is the only one that needed a boundary; putting one on
/// BOTH ends of the whole alternation dropped every misspelling that sits inside a longer
/// identifier. All six lines below matched before that change and must match again —
/// `recievedTotal` and `recieveEther` are what a trailing boundary loses,
/// `_transferedAmount` is what a leading one loses — while `Deposited` stays quiet.
#[test]
fn rev_typo_rule_still_reports_misspellings_inside_identifiers() {
    let rows = scan("rev_typo_embedded_misspellings.sol");
    let mut lines: Vec<u64> = rows
        .iter()
        .filter(|(_, _, title, _)| title.contains("Potential Typo in Code"))
        .map(|(_, _, _, line)| *line)
        .collect();
    lines.sort_unstable();
    assert_eq!(
        lines,
        vec![8, 9, 11, 13, 14, 18, 19],
        "every misspelling must be reported wherever it sits in the identifier, and the \
         correctly spelled `Deposited` on lines 22 and 25 must not be:\n{}",
        describe(&rows)
    );
}

/// OpenZeppelin 3.x `draft-ERC20Permit` advances the nonce with the `Counters` library,
/// `_nonces[owner].increment()`. The `block.chainid` suppression this branch removed used
/// to hide the fact that the nonce check did not recognise it. The function-scoped
/// "Signed Action Missing Replay Protection" check had the same blind spot.
#[test]
fn rev_counters_nonce_increment_is_nonce_consumption() {
    assert_absent("rev_permit_counters_nonce.sol", "Permit Signature Replay");
    assert_absent(
        "rev_permit_counters_nonce.sol",
        "Signed Action Missing Replay Protection",
    );
}

// =====================================================================================
// Accuracy sweep 2026-09-21 -- missed detections
//
// Realistic variants of each planted-bug class, written the way real code spells them.
// Each fixture keeps the bug and changes only its surface form; the scanner has to see
// through that form.
// =====================================================================================

/// `tx.origin` authorization was only recognised as `require/if(… tx.origin ==|!= …)` on
/// one line with `tx.origin` on the LEFT. Reversed operands, a mapping keyed by
/// `tx.origin`, a local copy, a multi-line `require(` and a boolean helper all went
/// unreported -- and the access-control detectors stood down on the bare substring, so
/// nothing reported those functions at all. The EOA check and a non-auth use stay silent.
#[test]
fn fn_tx_origin_auth_is_recognised_in_every_spelling() {
    let rows = scan("fn_tx_origin_variants.sol");
    let mut lines: Vec<u64> = rows
        .iter()
        .filter(|(_, _, title, _)| title.starts_with("tx.origin Authentication"))
        .map(|(_, _, _, line)| *line)
        .collect();
    lines.sort_unstable();
    assert_eq!(
        lines,
        vec![17, 22, 28, 34, 41],
        "reversed, keyed, aliased, multi-line and helper shapes are all tx.origin auth; \
         `msg.sender == tx.origin` and `emit Paid(tx.origin)` are not:\n{}",
        describe(&rows)
    );
}

/// The unchecked-call detector knew only the literal `.call(` on one line and took any
/// `(bool` as proof of a check; there was no `.send()` rule at all. A discarded `.send`,
/// a captured-but-unread `ok`, a multi-line `.call{value: v}(` and a flag that is only
/// emitted all went unreported. A tested flag, a returned flag and ERC-777's reverting
/// three-argument `send` stay silent.
#[test]
fn fn_unchecked_send_and_call_results_are_reported() {
    let rows = scan("fn_unchecked_calls.sol");
    let mut lines: Vec<u64> = rows
        .iter()
        .filter(|(_, cat, _, _)| cat == "UncheckedReturnValues")
        .map(|(_, _, _, line)| *line)
        .collect();
    lines.sort_unstable();
    assert_eq!(
        lines,
        vec![14, 18, 22, 28],
        "every discarded or untested success flag is a finding; the checked shapes are \
         not:\n{}",
        describe(&rows)
    );
}

/// The initializer checks matched only `initialize(` on one line, accepted the substring
/// "initializer" anywhere in the line as the guard, and treated `_disableInitializers()`
/// as a fix. `init`, a multi-line `initialize(`, a comment `/* initializer */`, a
/// parameter named `initializerKeeper` and a public `__X_init` were all unreported --
/// `_disableInitializers()` locks only the implementation's storage, never the proxy's.
/// Real `reinitializer(n)` / `onlyInitializing` guards, multi-line or not, stay silent.
#[test]
fn fn_unguarded_initializers_are_reported_in_every_spelling() {
    let rows = scan("fn_initializer_variants.sol");
    let mut lines: Vec<u64> = rows
        .iter()
        .filter(|(_, _, title, _)| title == "Unprotected Initializer Function")
        .map(|(_, _, _, line)| *line)
        .collect();
    lines.sort_unstable();
    assert_eq!(
        lines,
        vec![22, 26, 34, 38, 42],
        "each unguarded initializer is a finding; the guarded ones are not:\n{}",
        describe(&rows)
    );
}

/// A public `mint` on an ERC-20 child was excused by name (as if `mint` were part of
/// ERC-20), by its body calling `_mint(` (as if that were a same-name overload), and by a
/// 20-line window that ran into a neighbouring contract's `_burn(msg.sender, ..)`. The
/// free mint below produced no finding at all. The guarded mint and the self-service
/// burn stay silent.
#[test]
fn fn_free_mint_on_an_erc20_child_is_reported() {
    let rows = scan("fn_erc20_free_mint.sol");
    let access: Vec<(String, u64)> = rows
        .iter()
        .filter(|(_, cat, _, _)| cat == "AccessControl")
        .map(|(_, _, title, line)| (title.clone(), *line))
        .collect();
    assert_eq!(
        access,
        vec![("Unprotected Critical Function: mint".to_string(), 28)],
        "only FreeMint.mint is unguarded:\n{}",
        describe(&rows)
    );
}

// =====================================================================================
// SecondSwap (Code4rena, Dec 2024) triage: false positives on audited code, each paired
// with the vulnerable shape the rule must keep reporting.
// =====================================================================================

/// `require(\n _tokenOwner[msg.sender] == address(v.token()),\n ..)` -- the caller used as
/// a MAPPING KEY in a multi-line require -- was not recognised as authorization, so
/// VestingDeployer.transferVesting was a Critical "Unprotected Critical Function". The
/// StepVesting shape (a multi-line direct comparison) stays silent too; the once-per-
/// caller `_tokenOwner[msg.sender] == address(0)` gate authorizes nobody and is reported.
#[test]
fn secondswap_caller_keyed_require_is_authorization() {
    let rows = scan("secondswap_caller_keyed_auth.sol");
    let unprotected: Vec<u64> = rows
        .iter()
        .filter(|(_, _, title, _)| title == "Unprotected Critical Function: transferVesting")
        .map(|(_, _, _, line)| *line)
        .collect();
    assert_eq!(
        unprotected,
        vec![44],
        "only OpenDeployer.transferVesting is unguarded:\n{}",
        describe(&rows)
    );
}

/// `require(_tokenOwner[_owner] == address(0), "exists")` is a not-yet-registered check on
/// a mapping slot, not an inverted zero-address check. A parameter required to BE zero
/// still is.
#[test]
fn secondswap_mapping_slot_unset_check_is_not_inverted() {
    let rows = scan("secondswap_zero_slot_check.sol");
    let inverted: Vec<u64> = rows
        .iter()
        .filter(|(_, _, title, _)| title == "Inverted Zero Address Check")
        .map(|(_, _, _, line)| *line)
        .collect();
    assert_eq!(inverted, vec![22], "{}", describe(&rows));
}

/// SafeERC20's `token.safeTransferFrom(from, to, value)` moves ERC-20 tokens; it has no
/// onERC721Received / onERC1155Received hook. An ERC-721 `safeTransferFrom` followed by a
/// state write is still reported.
#[test]
fn secondswap_safe_erc20_transfer_from_is_not_an_nft_callback() {
    assert_absent(
        "secondswap_safeerc20_callback.sol",
        "ERC721/ERC1155 Callback Reentrancy Risk",
    );
    assert_present(
        "secondswap_nft_callback_vuln.sol",
        "ERC721/ERC1155 Callback Reentrancy Risk",
    );
}

/// A view is exposed to read-only reentrancy only while its contract is mid-update: a
/// call followed by a state write. StepVesting finishes its writes before
/// `token.safeTransfer`; Pool writes `shares` after sending ETH.
#[test]
fn secondswap_read_only_reentrancy_needs_a_write_after_the_call() {
    let rows = scan("secondswap_readonly_reentrancy.sol");
    let views: Vec<u64> = rows
        .iter()
        .filter(|(_, _, title, _)| title == "Read-Only Reentrancy Risk in View Function")
        .map(|(_, _, _, line)| *line)
        .collect();
    assert_eq!(
        views,
        vec![31],
        "only Pool.totalShares is exposed:\n{}",
        describe(&rows)
    );
}

/// "Missing Storage Gap" is about a CHILD whose slots shift when the base grows. A leaf
/// implementation (SecondSwap VestingDeployer) keeps only the Medium storage-layout
/// advisory; a base that an in-file contract inherits is still High.
#[test]
fn secondswap_storage_gap_is_reported_for_bases_not_leaves() {
    assert_absent("secondswap_storage_gap_leaf.sol", "Missing Storage Gap");
    assert_present(
        "secondswap_storage_gap_leaf.sol",
        "Storage Collision in Upgradeable Contracts",
    );
    assert_present(
        "secondswap_storage_gap_base.sol",
        "Missing Storage Gap in BaseV1",
    );
}

// ---------------------------------------------------------------------------------------
// State-relationship detections (41S-105..107, src/state_relations.rs). Each was found
// missing by the SecondSwap recall benchmark (M-03, H-03, M-08). Every safe twin below
// was mutation-checked: removing the one feature it relies on makes the rule fire.
// ---------------------------------------------------------------------------------------

/// Lines of findings in `category`.
fn lines_in(name: &str, category: &str) -> Vec<u64> {
    let rows = scan(name);
    let mut lines: Vec<u64> = rows
        .iter()
        .filter(|(_, cat, _, _)| cat == category)
        .map(|(_, _, _, line)| *line)
        .collect();
    lines.sort_unstable();
    lines
}

/// 41S-105. The vulnerable fixture also imports `hardhat/console.sol`: production code
/// that still carries the debugging import must not be classed as a test harness, or
/// every analyzer layer (this one included) is skipped for the file.
#[test]
fn one_way_allowlist_is_reported_and_removable_or_one_shot_flags_are_not() {
    assert_eq!(
        lines_in("state_oneway_registry_vuln.sol", "OneWayRegistryFlag"),
        vec![19]
    );
    // Removable, replay-protection, per-caller and negatively-gated (ban list) flags.
    assert_eq!(
        lines_in("state_oneway_registry_safe.sol", "OneWayRegistryFlag"),
        Vec::<u64>::new()
    );
}

/// 41S-106. Creation-time struct literals may omit terms that are zero at creation;
/// only an update that drops a term another computation uses is reported. Constants
/// (`NUM_STEPS`) are not inputs, so a one-term update still counts.
#[test]
fn derived_field_recomputed_from_fewer_inputs_is_reported() {
    assert_eq!(
        lines_in("state_formula_drift_vuln.sol", "DerivedFieldFormulaDrift"),
        vec![31]
    );
    assert_eq!(
        lines_in("state_formula_drift_safe.sol", "DerivedFieldFormulaDrift"),
        Vec::<u64>::new()
    );
}

/// 41S-107. Snapshotted fees, records with no creation time, views and fee
/// destinations (`feeRecipient()`) are not reported.
#[test]
fn fee_read_live_when_settling_a_timestamped_record_is_reported() {
    assert_eq!(
        lines_in("state_live_fee_vuln.sol", "SettlementUsesLiveParameter"),
        vec![36, 43]
    );
    assert_eq!(
        lines_in("state_live_fee_safe.sol", "SettlementUsesLiveParameter"),
        Vec::<u64>::new()
    );
}

// ---------------------------------------------------------------------------------------
// SecondSwap false positives exposed once `hardhat/console.sol` stopped marking its
// production contracts as test harnesses. Each safe fixture was mutation-checked.
// ---------------------------------------------------------------------------------------

/// A SafeERC20 pull next to a `balanceOf` check opens no reentrancy window: ERC-20 has no
/// receiver hook. An ERC-721 `safeTransferFrom` (onERC721Received) still does.
#[test]
fn curve_read_only_reentrancy_needs_a_call_that_hands_over_control() {
    let title = "Read-Only Reentrancy (Curve Pattern)";
    assert_absent("curve_ror_safeerc20_safe.sol", title);
    assert_eq!(count("curve_ror_nft_vuln.sol", title), 1);
}

/// `staticcall` can neither change state nor re-enter; an attacker-chosen target
/// controls only return data. A tainted `call` target is still High.
#[test]
fn taint_flow_ignores_staticcall_targets() {
    let title = "Taint Flow: User Input to External Call";
    assert_absent("taint_staticcall_safe.sol", title);
    assert_present("taint_call_vuln.sol", title);
}

/// The divisor is the whole member chain (`listing.total`), so a zero check on it is
/// recognised; and a zero divisor reverts rather than miscomputing, so the finding is Low.
#[test]
fn division_zero_check_reads_member_divisors_and_is_low() {
    let rows = scan("division_member_divisor.sol");
    let hits: Vec<(&str, u64)> = rows
        .iter()
        .filter(|(_, _, title, _)| title.starts_with("Division Without Zero Check"))
        .map(|(sev, _, _, line)| (sev.as_str(), *line))
        .collect();
    assert_eq!(hits, vec![("Low", 12)], "{}", describe(&rows));
}
