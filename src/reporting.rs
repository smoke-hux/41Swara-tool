//! Report-only annotations. These do not alter findings, severity, scan policy,
//! caches, or exit codes, and they do not claim that an exploit was reproduced.

use crate::exploit_db::{recent_incidents, recent_incidents_for, IncidentCoverage, RecentIncident};
use crate::vulnerabilities::{Vulnerability, VulnerabilityCategory};
use serde::{Deserialize, Serialize};

pub const REVIEW_STATUS: &str = "needs_review";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportContext {
    pub schema_version: u32,
    pub incident_snapshot_reviewed_on: String,
    pub incident_count: usize,
    pub finding_status: String,
    pub limitations: Vec<String>,
}

impl ReportContext {
    pub fn current() -> Self {
        Self {
            schema_version: 1,
            incident_snapshot_reviewed_on: recent_incidents().reviewed_on.clone(),
            incident_count: recent_incidents().incidents.len(),
            finding_status: REVIEW_STATUS.into(),
            limitations: vec![
                "Findings are review candidates. Confidence and CVSS do not prove exploitability.".into(),
                "Incident references compare patterns; they do not establish that this contract has the same exploit or loss exposure.".into(),
                "Coverage depends on supplied files, resolved dependencies, enabled checks, and reporting filters. No reported findings is not a security certification.".into(),
                "The incident snapshot is curated and offline. Key compromise, frontend attacks, and protocol-specific coverage gaps require separate review.".into(),
            ],
        }
    }

    pub fn markdown(&self) -> String {
        let mut out = format!(
            "## Report Context\n\n**Incident snapshot reviewed:** {} ({} curated incidents).\n\n",
            self.incident_snapshot_reviewed_on, self.incident_count
        );
        for limitation in &self.limitations {
            out.push_str(&format!("- {limitation}\n"));
        }
        out.push('\n');
        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingReview {
    pub status: String,
    pub priority: String,
    pub risk_score: f64,
    pub confidence_percent: u8,
    pub weakness_id: Option<String>,
    pub cwe_id: Option<String>,
    pub recent_incidents: Vec<RecentIncident>,
    pub verification_steps: Vec<String>,
}

impl FindingReview {
    pub fn from_finding(vuln: &Vulnerability) -> Self {
        let specific = match vuln.category {
            VulnerabilityCategory::ArbitraryTokenApprovalSpend =>
                "Trace the token owner, recipient, allowance, and caller authorization through the reachable entrypoint and its helpers. An allowance alone does not authorize the caller.",
            VulnerabilityCategory::UnboundedReturndataCopy =>
                "Confirm target trust and bound return data before allocation or copying. Test oversized callback responses and whether failure blocks settlement or liquidation.",
            VulnerabilityCategory::Reentrancy | VulnerabilityCategory::ReadOnlyReentrancy |
            VulnerabilityCategory::CallbackReentrancy =>
                "Confirm an external callback and a relevant state change share a reachable path; inspect effective guards and the affected accounting invariant.",
            _ => "Verify the reported operation, reachable caller, effective guards, and affected invariant in the supplied source and dependencies.",
        };
        Self {
            status: REVIEW_STATUS.into(),
            priority: vuln.priority_label().into(),
            risk_score: vuln.risk_score(),
            confidence_percent: vuln.confidence_percent,
            weakness_id: vuln.get_swc_id_str().map(str::to_owned),
            cwe_id: vuln.get_cwe_id().map(str::to_owned),
            recent_incidents: recent_incidents_for(&vuln.category).into_iter().cloned().collect(),
            verification_steps: vec![
                specific.into(),
                "Reproduce the suspected invariant violation in an authorized local test, with a guarded or corrected control case; record prerequisites and observed impact.".into(),
                "Apply the mitigation and rerun the reproduction and regression tests before marking the finding resolved.".into(),
            ],
        }
    }

    pub fn markdown(&self) -> String {
        let mut out = format!(
            "**Validation status:** Needs review; no executed reproduction is asserted.\n\n\
             **Confidence:** {}% | **Priority:** {} | **Risk score:** {:.2}/10\n\n",
            self.confidence_percent, self.priority, self.risk_score
        );
        if let Some(id) = &self.weakness_id {
            out.push_str(&format!("**Weakness ID:** `{id}`"));
            if let Some(cwe) = &self.cwe_id {
                out.push_str(&format!(" | **CWE:** `{cwe}`"));
            }
            out.push_str("\n\n");
        }
        out.push_str(&self.incidents_markdown());
        out.push_str("**Verification steps:**\n\n");
        for (index, step) in self.verification_steps.iter().enumerate() {
            out.push_str(&format!("{}. {step}\n", index + 1));
        }
        out.push('\n');
        out
    }

    pub fn incidents_markdown(&self) -> String {
        if self.recent_incidents.is_empty() {
            return String::new();
        }
        let mut out = String::from("**Recent incident comparisons:**\n\n");
        for incident in &self.recent_incidents {
            let coverage = match incident.coverage {
                IncidentCoverage::Pattern => "Pattern reference",
                IncidentCoverage::RelatedPattern => "Related pattern; exact exploit not detected",
                IncidentCoverage::ContextOnly => "Context only",
                IncidentCoverage::OutOfScope => "Outside Solidity analysis",
            };
            out.push_str(&format!(
                "- **{}** ({}) — {}. {}. {}\n",
                incident.name, incident.date, incident.amount, coverage, incident.coverage_note
            ));
            out.push_str("  Sources: ");
            let links: Vec<_> = incident
                .sources
                .iter()
                .enumerate()
                .map(|(i, url)| format!("[Source {}]({url})", i + 1))
                .collect();
            out.push_str(&links.join(", "));
            out.push('\n');
        }
        out.push('\n');
        out
    }
}

/// Additive JSON presentation fields; keep the original serialized finding intact.
pub fn findings_json(findings: &[Vulnerability]) -> Vec<serde_json::Value> {
    findings
        .iter()
        .map(|finding| {
            let mut value = serde_json::to_value(finding).expect("finding is JSON serializable");
            value["review"] = serde_json::to_value(FindingReview::from_finding(finding))
                .expect("review is JSON serializable");
            value
        })
        .collect()
}
