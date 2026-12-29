use crate::reporting::{FindingReview, ReportContext};
use crate::vulnerabilities::{
    Vulnerability, VulnerabilityCategory, VulnerabilityConfidence, VulnerabilitySeverity,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// SARIF 2.1.0 schema URL. The OASIS **errata01/os** document is the published
/// standard; the report used to point at `csprd01`, a public-review *draft* that some
/// validators reject.
const SARIF_SCHEMA: &str =
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";

/// SARIF 2.1.0 report for CI/CD and code-scanning integrations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifReport {
    #[serde(rename = "$schema")]
    pub schema: String,
    pub version: String,
    pub runs: Vec<SarifRun>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifRun {
    pub tool: SarifTool,
    /// Present only when some files could not be analysed, so a consumer can tell an
    /// incomplete scan from a clean one (`executionSuccessful: false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invocations: Option<Vec<SarifInvocation>>,
    pub results: Vec<SarifResult>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub properties: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifInvocation {
    #[serde(rename = "executionSuccessful")]
    pub execution_successful: bool,
    #[serde(rename = "toolExecutionNotifications")]
    pub tool_execution_notifications: Vec<SarifNotification>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifNotification {
    pub level: String,
    pub message: SarifMessage,
    pub locations: Vec<SarifNotificationLocation>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifNotificationLocation {
    #[serde(rename = "physicalLocation")]
    pub physical_location: SarifNotificationPhysicalLocation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifNotificationPhysicalLocation {
    #[serde(rename = "artifactLocation")]
    pub artifact_location: SarifArtifactLocation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifTool {
    pub driver: SarifDriver,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifDriver {
    pub name: String,
    pub version: String,
    #[serde(rename = "informationUri")]
    pub information_uri: String,
    pub rules: Vec<SarifRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifRule {
    pub id: String,
    pub name: String,
    #[serde(rename = "shortDescription")]
    pub short_description: SarifMessage,
    #[serde(rename = "fullDescription")]
    pub full_description: SarifMessage,
    #[serde(rename = "defaultConfiguration")]
    pub default_configuration: SarifConfiguration,
    pub help: SarifMessage,
    pub properties: SarifRuleProperties,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifConfiguration {
    pub level: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifRuleProperties {
    pub tags: Vec<String>,
    pub precision: String,
    #[serde(rename = "security-severity")]
    pub security_severity: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifResult {
    #[serde(rename = "ruleId")]
    pub rule_id: String,
    /// Index of `ruleId` in `tool.driver.rules`, which consumers are allowed to use
    /// instead of resolving the id.
    #[serde(rename = "ruleIndex")]
    pub rule_index: usize,
    pub level: String,
    pub message: SarifMessage,
    pub locations: Vec<SarifLocation>,
    /// Per-result severity. The rule-level `security-severity` describes the whole
    /// category; a Medium instance of a rule whose category peaks at Critical must not
    /// inherit 10.0, so every result carries its own score.
    pub properties: SarifResultProperties,
    /// Lets a consumer track the same finding across runs when line numbers move.
    #[serde(rename = "partialFingerprints")]
    pub partial_fingerprints: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifResultProperties {
    #[serde(rename = "security-severity")]
    pub security_severity: String,
    pub precision: String,
    #[serde(rename = "confidencePercent")]
    pub confidence_percent: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review: Option<FindingReview>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exploit_references: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifMessage {
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifLocation {
    #[serde(rename = "physicalLocation")]
    pub physical_location: SarifPhysicalLocation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifPhysicalLocation {
    #[serde(rename = "artifactLocation")]
    pub artifact_location: SarifArtifactLocation,
    pub region: SarifRegion,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifArtifactLocation {
    pub uri: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifRegion {
    #[serde(rename = "startLine")]
    pub start_line: usize,
    #[serde(rename = "endLine", skip_serializing_if = "Option::is_none")]
    pub end_line: Option<usize>,
    pub snippet: SarifSnippet,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifSnippet {
    pub text: String,
}

impl SarifReport {
    pub fn new(results: Vec<(PathBuf, Vec<Vulnerability>)>, scanner_version: &str) -> Self {
        Self::with_scan_errors(results, scanner_version, &[])
    }

    /// Build a report that also records files that could not be analysed, as
    /// `(path, reason)` pairs, under `runs[0].invocations`.
    pub fn with_scan_errors(
        results: Vec<(PathBuf, Vec<Vulnerability>)>,
        scanner_version: &str,
        scan_errors: &[(PathBuf, String)],
    ) -> Self {
        let invocations = if scan_errors.is_empty() {
            None
        } else {
            Some(vec![SarifInvocation {
                execution_successful: false,
                tool_execution_notifications: scan_errors
                    .iter()
                    .map(|(path, reason)| SarifNotification {
                        level: "error".to_string(),
                        message: SarifMessage {
                            text: format!("File was not scanned: {reason}"),
                        },
                        locations: vec![SarifNotificationLocation {
                            physical_location: SarifNotificationPhysicalLocation {
                                artifact_location: SarifArtifactLocation {
                                    uri: path_to_sarif_uri(path),
                                },
                            },
                        }],
                    })
                    .collect(),
            }])
        };

        // Pass 1: build the results and, per rule id, the aggregate the rule object
        // describes. The rule table used to copy name/level/security-severity from the
        // *first* finding carrying that id, so `SWC-107` was named after one function
        // ("... in vulnerableFunction") and pinned at that finding's level and score
        // while its results included Medium ones.
        struct PendingResult {
            rule_id: String,
            level: String,
            message: String,
            uri: String,
            start_line: usize,
            end_line: Option<usize>,
            snippet: String,
            security_severity: String,
            precision: String,
            confidence_percent: u8,
            fingerprint: String,
            review: FindingReview,
            exploit_references: Vec<String>,
        }

        let mut pending: Vec<PendingResult> = Vec::new();
        let mut rule_aggregates: BTreeMap<String, RuleAggregate> = BTreeMap::new();

        for (file_path, vulnerabilities) in results {
            let file_uri = path_to_sarif_uri(&file_path);

            for vulnerability in vulnerabilities {
                let rule_id = rule_id_for(&vulnerability);
                let level = severity_to_sarif_level(&vulnerability.severity);
                let start_line = vulnerability.line_number.max(1);
                let security_severity = vulnerability
                    .cvss_score
                    .map(|score| format!("{score:.1}"))
                    .unwrap_or_else(|| severity_to_score(&vulnerability.severity));

                rule_aggregates
                    .entry(rule_id.clone())
                    .or_insert_with(|| RuleAggregate::new(&vulnerability))
                    .merge(&vulnerability);

                pending.push(PendingResult {
                    review: FindingReview::from_finding(&vulnerability),
                    exploit_references: vulnerability.exploit_references.clone(),
                    rule_id,
                    level,
                    message: vulnerability.description.clone(),
                    fingerprint: line_hash(&file_uri, &vulnerability),
                    uri: file_uri.clone(),
                    start_line,
                    end_line: vulnerability
                        .end_line_number
                        .filter(|end| *end >= start_line),
                    snippet: vulnerability.code_snippet.clone(),
                    security_severity,
                    precision: confidence_to_precision(&vulnerability.confidence),
                    confidence_percent: vulnerability.confidence_percent,
                });
            }
        }

        // Pass 2: the rule table, and the index every result points at.
        let rule_index: BTreeMap<&String, usize> = rule_aggregates
            .keys()
            .enumerate()
            .map(|(idx, id)| (id, idx))
            .collect();
        let rules: Vec<SarifRule> = rule_aggregates
            .iter()
            .map(|(id, agg)| agg.to_rule(id))
            .collect();

        let sarif_results = pending
            .into_iter()
            .map(|p| SarifResult {
                rule_index: rule_index.get(&p.rule_id).copied().unwrap_or(0),
                rule_id: p.rule_id,
                level: p.level,
                message: SarifMessage { text: p.message },
                locations: vec![SarifLocation {
                    physical_location: SarifPhysicalLocation {
                        artifact_location: SarifArtifactLocation { uri: p.uri },
                        region: SarifRegion {
                            // SARIF lines are 1-based; a contract-level finding
                            // reported at line 0 would make the document invalid.
                            start_line: p.start_line,
                            end_line: p.end_line,
                            snippet: SarifSnippet { text: p.snippet },
                        },
                    },
                }],
                properties: SarifResultProperties {
                    security_severity: p.security_severity,
                    precision: p.precision,
                    confidence_percent: p.confidence_percent,
                    review: Some(p.review),
                    exploit_references: p.exploit_references,
                },
                partial_fingerprints: BTreeMap::from([(
                    "primaryLocationLineHash".to_string(),
                    p.fingerprint,
                )]),
            })
            .collect();

        Self {
            schema: SARIF_SCHEMA.to_string(),
            version: "2.1.0".to_string(),
            runs: vec![SarifRun {
                tool: SarifTool {
                    driver: SarifDriver {
                        name: "41Swara Smart Contract Scanner".to_string(),
                        version: scanner_version.to_string(),
                        information_uri: "https://github.com/41swara/smart-contract-scanner"
                            .to_string(),
                        rules,
                    },
                },
                invocations,
                results: sarif_results,
                properties: BTreeMap::from([(
                    "reportContext".into(),
                    serde_json::to_value(ReportContext::current())
                        .expect("report context is serializable"),
                )]),
            }],
        }
    }
}

/// Turn a scanned path into a valid SARIF `artifactLocation.uri` (an RFC 3986 URI
/// reference). Raw paths are not URIs: a space or non-ASCII character makes the document
/// fail schema validation, and code-scanning UIs only map *relative* URIs onto the
/// repository. Paths inside the working directory therefore become relative
/// (`contracts/My%20Vault.sol`); anything else becomes an absolute `file://` URI.
pub fn path_to_sarif_uri(path: &Path) -> String {
    let relative = if path.is_absolute() {
        std::env::current_dir()
            .ok()
            .and_then(|cwd| path.strip_prefix(cwd).ok().map(Path::to_path_buf))
    } else {
        Some(path.to_path_buf())
    };

    let (prefix, target) = match relative {
        Some(rel) => ("", rel),
        None => ("file://", path.to_path_buf()),
    };

    let mut segments: Vec<String> = Vec::new();
    for component in target.components() {
        use std::path::Component;
        match component {
            Component::CurDir | Component::RootDir => {}
            Component::ParentDir => segments.push("..".to_string()),
            Component::Prefix(p) => segments.push(percent_encode(&p.as_os_str().to_string_lossy())),
            Component::Normal(name) => segments.push(percent_encode(&name.to_string_lossy())),
        }
    }
    let joined = segments.join("/");
    if prefix.is_empty() {
        joined
    } else {
        format!("{prefix}/{joined}")
    }
}

/// Percent-encode everything outside RFC 3986 "unreserved".
fn percent_encode(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Stable SARIF rule id for a finding.
///
/// Findings with an SWC/41S id use it verbatim. Everything else used to get
/// `format!("41S-{:?}", category)` — ids like `41S-GasOptimization`, which are not 41S
/// ids at all and collide with the real `41S-0xx` namespace. Unmapped categories get a
/// namespaced `category/<slug>` key instead, which is stable across runs and cannot be
/// mistaken for a registry id.
fn rule_id_for(vulnerability: &Vulnerability) -> String {
    if let Some(id) = vulnerability.get_swc_id_str() {
        if !id.is_empty() {
            return id.to_string();
        }
    }
    format!("category/{}", category_slug(&vulnerability.category))
}

/// `OracleManipulation` -> `oracle-manipulation`.
fn category_slug(category: &VulnerabilityCategory) -> String {
    let debug = format!("{category:?}");
    let mut out = String::with_capacity(debug.len() + 4);
    for (idx, ch) in debug.char_indices() {
        if ch.is_uppercase() && idx != 0 {
            out.push('-');
        }
        out.extend(ch.to_lowercase());
    }
    out
}

/// A `primaryLocationLineHash`-style fingerprint: stable while the rest of the file
/// moves, so a consumer can match a finding across runs.
fn line_hash(uri: &str, vulnerability: &Vulnerability) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(uri.as_bytes());
    hasher.update(b"\0");
    hasher.update(vulnerability.code_snippet.trim().as_bytes());
    hasher.update(b"\0");
    hasher.update(rule_id_for(vulnerability).as_bytes());
    let hash = hasher.finalize();
    let bytes = hash.as_bytes();
    let mut hex = String::with_capacity(32);
    for byte in &bytes[..16] {
        hex.push_str(&format!("{byte:02x}"));
    }
    // GitHub writes these as `<hash>:<ordinal>`; 1 means "first occurrence".
    format!("{hex}:1")
}

/// What the rule object says about a category, aggregated over every finding that
/// reported it rather than copied from whichever one came first.
struct RuleAggregate {
    category: VulnerabilityCategory,
    cwe: Option<String>,
    /// Most severe level seen, as the rule's `defaultConfiguration.level`.
    severity: VulnerabilitySeverity,
    /// Highest per-finding CVSS seen, as the rule's `security-severity`.
    score: f64,
    /// Best precision seen.
    precision: VulnerabilityConfidence,
    /// A representative description/recommendation for `help`.
    description: String,
    recommendation: String,
}

impl RuleAggregate {
    fn new(vulnerability: &Vulnerability) -> Self {
        Self {
            category: vulnerability.category.clone(),
            cwe: vulnerability.get_cwe_id().map(ToOwned::to_owned),
            severity: VulnerabilitySeverity::Info,
            score: 0.0,
            precision: VulnerabilityConfidence::Low,
            description: vulnerability.description.clone(),
            recommendation: vulnerability.recommendation.clone(),
        }
    }

    fn merge(&mut self, vulnerability: &Vulnerability) {
        if severity_rank(&vulnerability.severity) > severity_rank(&self.severity) {
            self.severity = vulnerability.severity.clone();
            self.description = vulnerability.description.clone();
            self.recommendation = vulnerability.recommendation.clone();
        }
        let score = vulnerability.cvss_score.unwrap_or_else(|| {
            severity_to_score(&vulnerability.severity)
                .parse()
                .unwrap_or(0.0)
        });
        if score > self.score {
            self.score = score;
        }
        if precision_rank(&vulnerability.confidence) > precision_rank(&self.precision) {
            self.precision = vulnerability.confidence.clone();
        }
        if self.cwe.is_none() {
            self.cwe = vulnerability.get_cwe_id().map(ToOwned::to_owned);
        }
    }

    fn to_rule(&self, rule_id: &str) -> SarifRule {
        let mut tags = vec![
            "security".to_string(),
            "smart-contract".to_string(),
            category_slug(&self.category),
        ];
        // GitHub Code Scanning surfaces CWE from the rule's `properties.tags`, reading
        // both the bare identifier and the `external/cwe/cwe-nnn` taxonomy form.
        if let Some(cwe) = &self.cwe {
            tags.push(cwe.clone());
            tags.push(format!("external/cwe/{}", cwe.to_lowercase()));
        }

        SarifRule {
            id: rule_id.to_string(),
            // The rule is the category, so it is named after the category — not after
            // the function the first matching finding happened to sit in.
            name: self.category.as_str().to_string(),
            short_description: SarifMessage {
                text: self.category.as_str().to_string(),
            },
            full_description: SarifMessage {
                text: self.description.clone(),
            },
            default_configuration: SarifConfiguration {
                level: severity_to_sarif_level(&self.severity),
            },
            help: SarifMessage {
                text: format!(
                    "{}\n\nRecommendation: {}",
                    self.description, self.recommendation
                ),
            },
            properties: SarifRuleProperties {
                tags,
                precision: confidence_to_precision(&self.precision),
                security_severity: format!("{:.1}", self.score),
            },
        }
    }
}

fn severity_rank(severity: &VulnerabilitySeverity) -> u8 {
    match severity {
        VulnerabilitySeverity::Critical => 5,
        VulnerabilitySeverity::High => 4,
        VulnerabilitySeverity::Medium => 3,
        VulnerabilitySeverity::Low => 2,
        VulnerabilitySeverity::Info => 1,
    }
}

fn precision_rank(confidence: &VulnerabilityConfidence) -> u8 {
    match confidence {
        VulnerabilityConfidence::High => 3,
        VulnerabilityConfidence::Medium => 2,
        VulnerabilityConfidence::Low => 1,
    }
}

fn severity_to_sarif_level(severity: &VulnerabilitySeverity) -> String {
    match severity {
        VulnerabilitySeverity::Critical | VulnerabilitySeverity::High => "error",
        VulnerabilitySeverity::Medium => "warning",
        VulnerabilitySeverity::Low | VulnerabilitySeverity::Info => "note",
    }
    .to_string()
}

fn severity_to_score(severity: &VulnerabilitySeverity) -> String {
    match severity {
        VulnerabilitySeverity::Critical => "9.0",
        VulnerabilitySeverity::High => "7.0",
        VulnerabilitySeverity::Medium => "5.0",
        VulnerabilitySeverity::Low => "3.0",
        VulnerabilitySeverity::Info => "1.0",
    }
    .to_string()
}

fn confidence_to_precision(confidence: &VulnerabilityConfidence) -> String {
    match confidence {
        VulnerabilityConfidence::High => "high",
        VulnerabilityConfidence::Medium => "medium",
        VulnerabilityConfidence::Low => "low",
    }
    .to_string()
}

#[cfg(test)]
mod robustness_tests {
    use super::*;

    #[test]
    fn relative_paths_become_percent_encoded_relative_uris() {
        assert_eq!(
            path_to_sarif_uri(Path::new("./contracts/my vault ü.sol")),
            "contracts/my%20vault%20%C3%BC.sol"
        );
        assert_eq!(
            path_to_sarif_uri(Path::new("../lib/A#1.sol")),
            "../lib/A%231.sol"
        );
    }

    #[test]
    fn paths_under_the_working_directory_become_relative() {
        let cwd = std::env::current_dir().unwrap();
        assert_eq!(
            path_to_sarif_uri(&cwd.join("src/Vault.sol")),
            "src/Vault.sol"
        );
    }

    #[cfg(unix)]
    #[test]
    fn foreign_absolute_paths_become_file_uris() {
        assert_eq!(
            path_to_sarif_uri(Path::new("/nonexistent-root-41swara/a b.sol")),
            "file:///nonexistent-root-41swara/a%20b.sol"
        );
    }

    #[test]
    fn line_zero_is_clamped_and_inverted_end_lines_are_dropped() {
        let mut finding = Vulnerability::new(
            VulnerabilitySeverity::High,
            crate::vulnerabilities::VulnerabilityCategory::LogicError,
            "t".to_string(),
            "d".to_string(),
            0,
            "code".to_string(),
            "r".to_string(),
        );
        finding.end_line_number = Some(0);
        let report = SarifReport::new(vec![(PathBuf::from("A.sol"), vec![finding])], "0.0.0");
        let region = &report.runs[0].results[0].locations[0]
            .physical_location
            .region;
        assert_eq!(region.start_line, 1);
        assert_eq!(region.end_line, None);
        assert!(report.runs[0].invocations.is_none());
    }

    #[test]
    fn unmapped_categories_get_a_namespaced_key_not_a_fake_41s_id() {
        let mut low = Vulnerability::new(
            VulnerabilitySeverity::Low,
            crate::vulnerabilities::VulnerabilityCategory::GasOptimization,
            "Cheaper loop in transfer".to_string(),
            "d".to_string(),
            3,
            "for (;;) {}".to_string(),
            "r".to_string(),
        );
        low.confidence_percent = 50;
        low.confidence = VulnerabilityConfidence::Low;
        let mut high = low.clone();
        high.severity = VulnerabilitySeverity::High;
        high.cvss_score = Some(7.4);
        high.confidence = VulnerabilityConfidence::High;

        let report = SarifReport::new(vec![(PathBuf::from("A.sol"), vec![low, high])], "0.0.0");
        let rules = &report.runs[0].tool.driver.rules;
        assert_eq!(rules.len(), 1);
        // `41S-GasOptimization` collided with the real 41S-0xx namespace.
        assert_eq!(rules[0].id, "category/gas-optimization");
        // The rule is named after the category, not after the first finding's title.
        assert_eq!(rules[0].name, "Gas Optimization");
        // Aggregated over every finding: the most severe level and the highest score.
        assert_eq!(rules[0].default_configuration.level, "error");
        assert_eq!(rules[0].properties.security_severity, "7.4");
        assert_eq!(rules[0].properties.precision, "high");

        // Per-result severity survives: the Low result does not inherit 7.4.
        let results = &report.runs[0].results;
        assert_eq!(results[0].level, "note");
        assert_eq!(results[0].properties.security_severity, "3.0");
        assert_eq!(results[1].properties.security_severity, "7.4");
        for result in results {
            assert_eq!(result.rule_index, 0);
            assert!(result
                .partial_fingerprints
                .get("primaryLocationLineHash")
                .is_some_and(|hash| hash.ends_with(":1")));
        }
        assert!(report.schema.contains("errata01"));
    }

    #[test]
    fn scan_errors_are_recorded_as_an_unsuccessful_invocation() {
        let report = SarifReport::with_scan_errors(
            Vec::new(),
            "0.0.0",
            &[(PathBuf::from("bad file.sol"), "binary".to_string())],
        );
        let json = serde_json::to_value(&report).unwrap();
        let invocation = &json["runs"][0]["invocations"][0];
        assert_eq!(invocation["executionSuccessful"], false);
        assert_eq!(
            invocation["toolExecutionNotifications"][0]["locations"][0]["physicalLocation"]
                ["artifactLocation"]["uri"],
            "bad%20file.sol"
        );
    }
}
