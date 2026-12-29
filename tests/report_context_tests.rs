use solidity_scanner::exploit_db::enrich_with_exploits;
use solidity_scanner::professional_reporter::{AuditInfo, ProfessionalReporter};
use solidity_scanner::reporter::VulnerabilityReporter;
use solidity_scanner::reporting::{findings_json, FindingReview, ReportContext};
use solidity_scanner::sarif_report::SarifReport;
use solidity_scanner::{
    Vulnerability, VulnerabilityCategory as Category, VulnerabilitySeverity as Severity,
};
use std::path::{Path, PathBuf};

fn candidate(category: Category, severity: Severity) -> Vulnerability {
    let mut v = Vulnerability::new(
        severity,
        category,
        "Review this operation".into(),
        "A local pattern requires validation.".into(),
        12,
        "token.transferFrom(from, to, amount);".into(),
        "Bind the owner to an authorized caller.".into(),
    )
    .with_confidence_percent(83);
    solidity_scanner::cvss::enrich_with_cvss(std::slice::from_mut(&mut v));
    enrich_with_exploits(std::slice::from_mut(&mut v));
    v
}

fn professional() -> ProfessionalReporter {
    ProfessionalReporter::new(AuditInfo {
        project_name: "Report demo".into(),
        sponsor: "Local review".into(),
        auditor: "41Swara".into(),
        start_date: "2026-12-28".into(),
        end_date: "2026-12-28".into(),
        repository_url: Some("https://github.com/example/project".into()),
        commit_hash: None,
    })
}

fn assert_review_markdown(text: &str) {
    for expected in [
        "Incident snapshot reviewed:",
        "2026-12-28",
        "Needs review",
        "83%",
        "41S-108",
        "Sifi Diamond",
        "Butter Network Router",
        "exact exploit not detected",
        "https://revoke.cash/exploits/sifi",
        "Verification steps:",
        "assembly memory corruption",
    ] {
        assert!(text.contains(expected), "missing {expected}: {text}");
    }
    assert!(!text.contains("Hegic"));
    assert!(!text.contains("PoolTogether"));
    assert!(!text.contains("Working Test Case"));
    assert!(!text.contains("Exploit successful"));
}

#[test]
fn json_review_is_additive_and_preserves_original_finding_fields() {
    let v = candidate(Category::ArbitraryTokenApprovalSpend, Severity::High);
    let original = serde_json::to_value(&v).unwrap();
    let output = findings_json(std::slice::from_ref(&v)).pop().unwrap();
    for (key, value) in original.as_object().unwrap() {
        assert_eq!(&output[key], value, "original field {key} changed");
    }
    assert_eq!(output["review"]["status"], "needs_review");
    assert_eq!(output["review"]["priority"], v.priority_label());
    assert_eq!(output["review"]["risk_score"], v.risk_score());
    assert_eq!(
        output["review"]["recent_incidents"][0]["coverage"],
        "related_pattern"
    );
    assert_eq!(
        output["review"]["recent_incidents"][0]["sources"][0],
        "https://revoke.cash/exploits/sifi"
    );
    // The additive metadata does not prevent legacy finding deserialization.
    let roundtrip: Vulnerability = serde_json::from_value(output).unwrap();
    assert_eq!(roundtrip.category, v.category);
}

#[test]
fn review_uses_effective_policy_values_and_does_not_promote_confidence_to_proof() {
    let mut v = candidate(Category::ArbitraryTokenApprovalSpend, Severity::High);
    v.severity = Severity::Low;
    v.cvss_score = Some(2.0);
    v.confidence_percent = 100;
    let review = FindingReview::from_finding(&v);
    assert_eq!(review.status, "needs_review");
    assert_eq!(review.priority, v.priority_label());
    assert_eq!(review.priority, "P3 - Backlog");
}

#[test]
fn human_reports_include_incident_scope_evidence_and_verification() {
    let v = candidate(Category::ArbitraryTokenApprovalSpend, Severity::High);
    let mut reporter = VulnerabilityReporter::new("text");
    assert_review_markdown(
        &reporter.render_clean_report(Path::new("src/Router.sol"), std::slice::from_ref(&v)),
    );
    reporter.add_file_results_silent(Path::new("src/Router.sol"), vec![v.clone()]);
    assert_review_markdown(&reporter.generate_markdown_report());
    let mut audit = professional();
    audit.add_vulnerabilities(vec![v], "src/Router.sol");
    let text = audit.generate_professional_report();
    assert_review_markdown(&text);
    assert!(text.contains("src/Router.sol:12"));
    assert!(!text.contains("project#L12"));
    assert!(audit.findings[0].proof_of_concept.is_none());
}

#[test]
fn audit_does_not_invent_executed_pocs_or_dilute_critical_findings() {
    let mut audit = professional();
    let mut critical = candidate(Category::AccessControl, Severity::Critical);
    critical.cvss_score = Some(9.8);
    audit.add_vulnerabilities(vec![critical], "src/Privileged.sol");
    for i in 0..20 {
        let mut info = candidate(Category::NamingConventions, Severity::Info);
        info.cvss_score = Some(0.0);
        audit.add_vulnerabilities(vec![info], &format!("src/Info{i}.sol"));
    }
    let text = audit.generate_professional_report();
    assert!(text.contains("Highest reported severity: **CRITICAL**"));
    assert!(!text.contains("Working Test Case"));
    assert!(!text.contains("target.Unknown()"));
    assert!(!text.contains("complete smart contract codebase"));
    assert!(audit.findings.iter().all(|f| f.proof_of_concept.is_none()));
}

#[test]
fn empty_and_incomplete_reports_do_not_certify_security() {
    let mut reporter = VulnerabilityReporter::new("text");
    let short = reporter.render_clean_report(Path::new("Empty.sol"), &[]);
    assert!(short.contains("Report Context"));
    assert!(short.contains("No findings matched"));
    reporter.set_scan_stats(0, 1);
    let text = reporter.generate_markdown_report();
    assert!(text.contains("Scan incomplete"));
    assert!(!text.contains("passed all checks"));
    let text = professional().generate_professional_report();
    assert!(text.contains("NONE REPORTED"));
    assert!(!text.contains("Only informational findings noted"));
}

#[test]
fn sarif_keeps_review_metadata_sources_fingerprints_and_failure_status() {
    let v = candidate(Category::ArbitraryTokenApprovalSpend, Severity::High);
    let files = vec![(PathBuf::from("src/Router.sol"), vec![v.clone()])];
    let report = SarifReport::with_scan_errors(
        files,
        "test",
        &[(PathBuf::from("Missing.sol"), "unreadable".into())],
    );
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(
        json["runs"][0]["properties"]["reportContext"]["incident_snapshot_reviewed_on"],
        "2026-12-28"
    );
    assert_eq!(
        json["runs"][0]["results"][0]["properties"]["review"],
        findings_json(std::slice::from_ref(&v))[0]["review"]
    );
    assert_eq!(
        json["runs"][0]["invocations"][0]["executionSuccessful"],
        false
    );
    assert_eq!(json["runs"][0]["results"][0]["ruleId"], "41S-108");
    let mut without_references = v;
    without_references.exploit_references.clear();
    let previous = SarifReport::new(
        vec![(PathBuf::from("src/Router.sol"), vec![without_references])],
        "test",
    );
    assert_eq!(
        report.runs[0].results[0].partial_fingerprints,
        previous.runs[0].results[0].partial_fingerprints
    );
    // Older SARIF produced by this library remains deserializable.
    let mut older = json;
    older["runs"][0]
        .as_object_mut()
        .unwrap()
        .remove("properties");
    let props = older["runs"][0]["results"][0]["properties"]
        .as_object_mut()
        .unwrap();
    props.remove("review");
    props.remove("exploit_references");
    serde_json::from_value::<SarifReport>(older).unwrap();
}

#[test]
fn unmapped_categories_have_no_fabricated_recent_incidents() {
    let v = candidate(Category::NamingConventions, Severity::Info);
    let review = FindingReview::from_finding(&v);
    assert!(review.recent_incidents.is_empty());
    assert!(review.weakness_id.is_none());
    assert!(ReportContext::current()
        .limitations
        .iter()
        .any(|s| s.contains("Key compromise")));
}

#[test]
fn cli_json_sarif_and_failed_scans_carry_report_context() {
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/reporting/ReviewCandidates.sol");
    for target in [fixture.clone(), fixture.parent().unwrap().to_path_buf()] {
        let run = |format: &str| {
            std::process::Command::new(env!("CARGO_BIN_EXE_41swara"))
                .arg(&target)
                .args([
                    "--format",
                    format,
                    "--quiet",
                    "--no-color",
                    "--include-swc",
                    "41S-108,41S-109",
                    "--threads",
                    "1",
                    "--fail-on",
                    "high",
                ])
                .output()
                .unwrap()
        };
        let output = run("json");
        assert_eq!(
            output.status.code(),
            Some(1),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(json["report_context"]["incident_count"], 6);
        let findings = json["results"][0]["vulnerabilities"].as_array().unwrap();
        assert_eq!(findings.len(), 2);
        assert!(findings
            .iter()
            .all(|v| v["review"]["status"] == "needs_review"));
        let output = run("sarif");
        assert_eq!(output.status.code(), Some(1));
        let sarif: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            sarif["runs"][0]["properties"]["reportContext"],
            json["report_context"]
        );
        assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 2);
    }
    let unreadable =
        std::env::temp_dir().join(format!("41swara-report-invalid-{}.sol", std::process::id()));
    std::fs::write(&unreadable, [0_u8, 159, 146, 150]).unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_41swara"))
        .arg(&unreadable)
        .args(["-f", "json", "-q"])
        .output()
        .unwrap();
    std::fs::remove_file(unreadable).unwrap();
    assert_eq!(output.status.code(), Some(10));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["scan_complete"], false);
    assert_eq!(json["report_context"]["finding_status"], "needs_review");

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_41swara"))
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("test_contracts/TestContract.abi.json"))
        .args(["--abi", "-f", "json", "-q"])
        .output()
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["scan_complete"], true);
    assert_eq!(json["report_context"]["schema_version"], 1);
    assert!(json["results"][0]["vulnerabilities"]
        .as_array()
        .unwrap()
        .iter()
        .all(|v| v["review"]["status"] == "needs_review"));
}
