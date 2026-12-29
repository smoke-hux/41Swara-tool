//! Reporting policy must also hold for findings returned by either AI scope.

use super::*;
use crate::ai::provider::{AiError, Completion, Pricing, Provider};
use crate::cache::tests::TestDirectory;
use std::collections::{BTreeSet, VecDeque};

const SOURCE: &str = "pragma solidity 0.8.24;\ncontract Vault {\n uint256 shares;\n function withdraw() external {\n payable(msg.sender).transfer(shares);\n }\n}\n";

struct MockProvider(Mutex<VecDeque<String>>);

impl Provider for MockProvider {
    fn name(&self) -> &'static str {
        "reporting-policy-test"
    }
    fn model(&self) -> &str {
        "offline-fixture"
    }
    fn pricing(&self) -> Pricing {
        Pricing::FREE
    }
    fn transmits_offsite(&self) -> bool {
        false
    }
    fn complete(&self, _: &str, _: &str, _: u32) -> Result<Completion, AiError> {
        Ok(Completion {
            text: self
                .0
                .lock()
                .unwrap()
                .pop_front()
                .expect("expected AI call"),
            input_tokens: 1,
            output_tokens: 1,
        })
    }
}

fn session(scope: AiScope, replies: Vec<String>) -> AiSession {
    AiSession::with_provider(
        AiConfig {
            enabled: true,
            deep: true,
            scope,
            context_pass: false,
            cache: false,
            concurrency: 1,
            ..AiConfig::default()
        },
        Box::new(MockProvider(Mutex::new(replies.into()))),
    )
}

fn fixture() -> (TestDirectory, Args, ScanContext, PathBuf) {
    let dir = TestDirectory::new();
    let path = dir.0.join("Vault.sol");
    std::fs::write(&path, SOURCE).unwrap();
    let args = Args::parse_from(["41swara", dir.0.to_str().unwrap(), "--quiet"]);
    let ctx = ScanContext::build(&args, &dir.0).unwrap();
    (dir, args, ctx, path)
}

fn hunt(scope: AiScope, args: &Args, ctx: &ScanContext, path: &Path) -> Vec<Vulnerability> {
    let finding = serde_json::json!({"findings": [{
        "title": "Shares paid as wei",
        "severity": "High",
        "file": "Vault.sol",
        "line_number": 5,
        "description": "`payable(msg.sender).transfer(shares)` pays shares as wei",
        "impact": "vault drained",
        "exploit_steps": ["deposit", "withdraw shares as wei"],
        "recommendation": "convert shares",
        "confidence": 0.99
    }]})
    .to_string();
    let mut replies = vec![finding];
    if scope == AiScope::Protocol {
        replies.push(r#"{"verdicts":[{"id":0,"verdict":"true_positive","confidence":0.99,"reasoning":"matches the cited transfer"}]}"#.into());
    }
    let session = session(scope, replies);
    let mut matched = BTreeSet::new();
    let (findings, report) = if scope == AiScope::Protocol {
        let mut results = Vec::new();
        let report = run_ai_protocol_pass(
            &session,
            &ctx.root,
            &[path.to_path_buf()],
            &mut results,
            args,
            ctx,
            &mut matched,
        );
        (results.into_iter().flat_map(|(_, v)| v).collect(), report)
    } else {
        review_ai_file(&session, path, SOURCE, vec![], args, ctx, &mut matched)
    };
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert_eq!(
        report.ai_findings_added, 1,
        "the hunter must produce a finding before policy"
    );
    findings
}

#[test]
fn both_ai_scopes_honour_confidence_and_weakness_selection() {
    for scope in [AiScope::File, AiScope::Protocol] {
        let (_dir, mut args, ctx, path) = fixture();
        let base = hunt(scope, &args, &ctx, &path);
        assert_eq!(base.len(), 1);
        assert_eq!(base[0].confidence_percent, 75);
        let id = base[0].get_swc_id_str().unwrap().to_string();
        args.confidence_threshold = Some(80);
        assert!(hunt(scope, &args, &ctx, &path).is_empty());
        args.confidence_threshold = Some(75);
        args.include_swc = vec!["SWC-107".into()];
        assert_ne!(id, "SWC-107");
        assert!(hunt(scope, &args, &ctx, &path).is_empty());
        args.include_swc = vec![id.clone()];
        assert_eq!(hunt(scope, &args, &ctx, &path).len(), 1);
        args.exclude_swc = vec![id];
        assert!(hunt(scope, &args, &ctx, &path).is_empty());
    }
}

#[test]
fn both_ai_scopes_apply_overrides_before_the_severity_floor() {
    for scope in [AiScope::File, AiScope::Protocol] {
        let (_dir, mut args, mut ctx, path) = fixture();
        let base = hunt(scope, &args, &ctx, &path);
        let id = base[0].get_swc_id_str().unwrap().to_string();
        args.min_severity = MinSeverity::Critical;
        assert!(hunt(scope, &args, &ctx, &path).is_empty());
        ctx.overrides.entries = vec![(id.clone(), false, Some(VulnerabilitySeverity::Critical))];
        assert_eq!(
            hunt(scope, &args, &ctx, &path)[0].severity,
            VulnerabilitySeverity::Critical
        );
        args.min_severity = MinSeverity::High;
        ctx.overrides.entries = vec![(id.clone(), false, Some(VulnerabilitySeverity::Low))];
        assert!(hunt(scope, &args, &ctx, &path).is_empty());
        args.min_severity = MinSeverity::Info;
        ctx.overrides.entries = vec![(id, true, None)];
        assert!(hunt(scope, &args, &ctx, &path).is_empty());
    }
}

#[test]
fn both_ai_scopes_honour_baselines_and_diff_output() {
    for scope in [AiScope::File, AiScope::Protocol] {
        let (_dir, mut args, mut ctx, path) = fixture();
        let base = hunt(scope, &args, &ctx, &path);
        ctx.baseline
            .v2
            .insert(finding_fingerprint(&base[0], &ctx.root, &path));
        assert!(hunt(scope, &args, &ctx, &path).is_empty());
        args.diff_output = true;
        assert_eq!(hunt(scope, &args, &ctx, &path).len(), 1);
    }
}

#[test]
fn ai_downgrades_are_filtered_without_reapplying_severity_overrides() {
    for floor in [MinSeverity::High, MinSeverity::Info] {
        let (_dir, mut args, mut ctx, path) = fixture();
        args.min_severity = floor;
        let finding = Vulnerability::new(
            VulnerabilitySeverity::High,
            crate::vulnerabilities::VulnerabilityCategory::Reentrancy,
            "Static finding".into(),
            "details".into(),
            5,
            "payable(msg.sender).transfer(shares);".into(),
            "fix it".into(),
        );
        ctx.overrides.entries = vec![("SWC-107".into(), false, Some(VulnerabilitySeverity::High))];
        let session = session(AiScope::Protocol, vec![
            r#"{"verdicts":[{"id":0,"verdict":"false_positive","confidence":0.99,"reasoning":"protected"}]}"#.into(),
        ]);
        let (reviewed, report) = review_ai_file(
            &session,
            &path,
            SOURCE,
            vec![finding],
            &args,
            &ctx,
            &mut BTreeSet::new(),
        );
        assert_eq!(report.false_positives, 1);
        if matches!(floor, MinSeverity::High) {
            assert!(reviewed.is_empty());
        } else {
            assert_eq!(reviewed.len(), 1);
            assert_eq!(reviewed[0].severity, VulnerabilitySeverity::Info);
        }
    }
}
