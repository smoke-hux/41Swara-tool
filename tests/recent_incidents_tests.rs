//! Incident provenance and full scan-pipeline regressions, using synthetic code.
use solidity_scanner::exploit_db::{get_exploits, recent_incidents, IncidentCoverage};
use solidity_scanner::{ContractScanner, ScannerConfig, Vulnerability, VulnerabilityCategory};
use std::collections::HashSet;

fn scan(body: &str) -> Vec<Vulnerability> {
    let source = format!(
        "pragma solidity 0.8.30;\ncontract CallbackHost {{\nfunction invoke(address target, bytes memory payload) external returns (bool success) {{\n{body}\n}}\n}}"
    );
    ContractScanner::with_config(false, ScannerConfig::default())
        .scan_content(&source)
        .vulnerabilities
        .into_iter()
        .filter(|v| v.category == VulnerabilityCategory::UnboundedReturndataCopy)
        .collect()
}

fn assembly(body: &str) -> String {
    format!("assembly {{\nlet ok := call(gas(), target, 0, 0, 0, 0, 0)\n{body}\nsuccess := ok\n}}")
}

#[test]
fn catalog_dates_sources_and_coverage_are_consistent() {
    let catalog = recent_incidents();
    let date = regex::Regex::new(r"^\d{4}-\d{2}-\d{2}$").unwrap();
    assert!(date.is_match(&catalog.reviewed_on));
    let mut seen = HashSet::new();
    for incident in &catalog.incidents {
        assert!(seen.insert((&incident.name, &incident.date)));
        assert!(date.is_match(&incident.date));
        assert!(incident.date <= catalog.reviewed_on);
        assert!(!incident.sources.is_empty());
        assert!(incident
            .sources
            .iter()
            .all(|url| url.starts_with("https://")));
        assert!(!incident.coverage_note.is_empty());
        assert!(!incident.description.is_empty());
        let mapped = matches!(
            incident.coverage,
            IncidentCoverage::Pattern | IncidentCoverage::RelatedPattern
        );
        assert_eq!(mapped, !incident.categories.is_empty());
        for category in &incident.categories {
            assert!(category.get_swc_id().is_some());
        }
    }
    assert!(catalog
        .incidents
        .windows(2)
        .all(|pair| pair[0].date >= pair[1].date));
}

#[test]
fn approval_incidents_are_recent_sourced_and_not_claimed_as_exact_detection() {
    let references = get_exploits(&VulnerabilityCategory::ArbitraryTokenApprovalSpend);
    assert_eq!(references[0].name, "Sifi Diamond");
    assert_eq!(references[1].name, "Butter Network Router");
    for reference in references {
        let text = reference.to_string_compact();
        assert!(text.contains("exact exploit not detected"));
        assert!(text.contains("https://revoke.cash/exploits/"));
    }
}

#[test]
fn key_compromises_do_not_become_missing_access_control_references() {
    for category in [
        VulnerabilityCategory::AccessControl,
        VulnerabilityCategory::UnprotectedProxyUpgrade,
        VulnerabilityCategory::ArbitraryTokenApprovalSpend,
    ] {
        for reference in get_exploits(&category) {
            assert!(!reference.name.contains("Hegic"));
            assert!(!reference.name.contains("PoolTogether"));
        }
    }
    assert!(get_exploits(&VulnerabilityCategory::Reentrancy)
        .iter()
        .any(|r| r.name == "The DAO"));
}

#[test]
fn public_approval_spend_gets_incident_references_in_pipeline() {
    let source = "pragma solidity 0.8.30; interface IERC20 { function transferFrom(address,address,uint256) external returns(bool); } contract Router { function route(IERC20 token,address from,address to,uint256 amount) external { token.transferFrom(from,to,amount); } }";
    let result = ContractScanner::with_config(false, ScannerConfig::default()).scan_content(source);
    let finding = result
        .vulnerabilities
        .iter()
        .find(|v| v.category == VulnerabilityCategory::ArbitraryTokenApprovalSpend)
        .unwrap();
    assert!(finding
        .exploit_references
        .iter()
        .any(|r| r.contains("Sifi Diamond")));
    assert!(finding
        .exploit_references
        .iter()
        .any(|r| r.contains("Butter Network")));
}

#[test]
fn full_copy_has_rule_source_location_and_availability_score() {
    let findings = scan(&assembly(
        "returndatacopy(mload(0x40), 0, returndatasize())",
    ));
    assert_eq!(findings.len(), 1);
    let finding = &findings[0];
    assert_eq!(finding.get_swc_id_str(), Some("41S-109"));
    assert_eq!(finding.line_number, 6);
    assert!(finding.code_snippet.starts_with("returndatacopy"));
    assert!(finding
        .exploit_references
        .iter()
        .any(|r| r.contains("Superfluid Celo") && r.contains("https://forum.superfluid.org/")));
    let vector = solidity_scanner::cvss::category_to_cvss(&finding.category).unwrap();
    assert_eq!(vector.calculate_base_score(), 5.9);
    let json = serde_json::to_string(finding).unwrap();
    assert!(json.contains("UnboundedReturndataCopy"));
}

#[test]
fn simple_size_alias_is_detected() {
    assert_eq!(
        scan(&assembly(
            "let size := returndatasize()\nreturndatacopy(mload(0x40), 0, size)"
        ))
        .len(),
        1
    );
}

#[test]
fn multiline_capture_cast_targets_and_gas_stipends_are_detected() {
    for body in [
        "(bool ok, bytes memory response) = target.call(payload); return ok && response.length > 0;",
        "(\nbool ok,\nbytes memory response\n) = address(target).call{gas: 50000}(payload); return ok && response.length > 0;",
        "(bool ok, bytes memory response) = target.staticcall(payload); require(response.length < 4096); return ok;",
        "(, bytes memory response) = target.call(payload); return response.length > 0;",
    ] {
        assert_eq!(scan(body).len(), 1, "{body}");
    }
}

#[test]
fn bounded_copies_and_discarded_data_do_not_report() {
    for body in [
        "returndatacopy(mload(0x40), 0, 32)",
        "if gt(returndatasize(), 4096) { revert(0, 0) }\nreturndatacopy(mload(0x40), 0, returndatasize())",
        "let size := returndatasize()\nif gt(size, 0x1000) { revert(0, 0) }\nreturndatacopy(mload(0x40), 0, size)",
        "let size := returndatasize()\nif gt(size, 4096) { size := 4096 }\nreturndatacopy(mload(0x40), 0, size)",
    ] {
        assert!(scan(&assembly(body)).is_empty(), "{body}");
    }
    assert!(scan("(bool ok, ) = target.call(payload); return ok;").is_empty());
}

#[test]
fn unrelated_late_or_conditional_bounds_do_not_suppress() {
    for body in [
        "if gt(gas(), 4096) { revert(0, 0) }\nreturndatacopy(mload(0x40), 0, returndatasize())",
        "returndatacopy(mload(0x40), 0, returndatasize())\nif gt(returndatasize(), 4096) { revert(0, 0) }",
        "if ok { if gt(returndatasize(), 4096) { revert(0, 0) } }\nreturndatacopy(mload(0x40), 0, returndatasize())",
        "// if gt(returndatasize(), 4096) { revert(0, 0) }\nreturndatacopy(mload(0x40), 0, returndatasize())",
        "if gt(returndatasize(), 99999999999999999) { revert(0, 0) }\nreturndatacopy(mload(0x40), 0, returndatasize())",
    ] {
        assert_eq!(scan(&assembly(body)).len(), 1, "{body}");
    }
}

#[test]
fn comments_strings_and_neighbor_calls_are_ignored() {
    for body in [
        "// (bool ok, bytes memory response) = target.call(payload);\nreturn true;",
        "string memory note = '(bool ok, bytes memory response) = target.call(payload);'; return bytes(note).length > 0;",
        "assembly { returndatacopy(0, 0, returndatasize()) } return true;",
        "assembly { let ok := call(gas(), target, 0, 0, 0, 0, 0) } assembly { returndatacopy(0, 0, returndatasize()) } return true;",
    ] {
        assert!(scan(body).is_empty(), "{body}");
    }
}

#[test]
fn exact_terminal_bubbling_is_not_callback_processing() {
    assert!(scan("assembly { let ok := delegatecall(gas(), target, 0, 0, 0, 0) returndatacopy(0, 0, returndatasize()) return(0, returndatasize()) }").is_empty());
    // A terminal return must refer to the same copied region.
    assert_eq!(scan("assembly { let ok := call(gas(), target, 0, 0, 0, 0, 0) returndatacopy(0, 0, returndatasize()) return(64, 32) }").len(), 1);
}
