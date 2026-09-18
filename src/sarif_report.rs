use crate::vulnerabilities::{Vulnerability, VulnerabilityConfidence, VulnerabilitySeverity};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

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
    pub level: String,
    pub message: SarifMessage,
    pub locations: Vec<SarifLocation>,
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

        let mut sarif_results = Vec::new();
        let mut rules = BTreeMap::new();

        for (file_path, vulnerabilities) in results {
            let file_uri = path_to_sarif_uri(&file_path);

            for vulnerability in vulnerabilities {
                let rule_id = vulnerability
                    .get_swc_id_str()
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| format!("41S-{:?}", vulnerability.category));
                let level = severity_to_sarif_level(&vulnerability.severity);

                rules
                    .entry(rule_id.clone())
                    .or_insert_with(|| create_sarif_rule(&rule_id, &vulnerability, &level));

                sarif_results.push(SarifResult {
                    rule_id,
                    level,
                    message: SarifMessage {
                        text: vulnerability.description.clone(),
                    },
                    locations: vec![SarifLocation {
                        physical_location: SarifPhysicalLocation {
                            artifact_location: SarifArtifactLocation {
                                uri: file_uri.clone(),
                            },
                            region: SarifRegion {
                                // SARIF lines are 1-based; a contract-level finding
                                // reported at line 0 would make the document invalid.
                                start_line: vulnerability.line_number.max(1),
                                end_line: vulnerability
                                    .end_line_number
                                    .filter(|end| *end >= vulnerability.line_number.max(1)),
                                snippet: SarifSnippet {
                                    text: vulnerability.code_snippet.clone(),
                                },
                            },
                        },
                    }],
                });
            }
        }

        Self {
            schema: "https://docs.oasis-open.org/sarif/sarif/v2.1.0/csprd01/schemas/sarif-schema-2.1.0.json".to_string(),
            version: "2.1.0".to_string(),
            runs: vec![SarifRun {
                tool: SarifTool {
                    driver: SarifDriver {
                        name: "41Swara Smart Contract Scanner".to_string(),
                        version: scanner_version.to_string(),
                        information_uri: "https://github.com/41swara/smart-contract-scanner"
                            .to_string(),
                        rules: rules.into_values().collect(),
                    },
                },
                invocations,
                results: sarif_results,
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

fn create_sarif_rule(rule_id: &str, vulnerability: &Vulnerability, level: &str) -> SarifRule {
    let category = format!("{:?}", vulnerability.category).to_lowercase();

    let mut tags = vec![
        "security".to_string(),
        "smart-contract".to_string(),
        category,
    ];
    // GitHub Code Scanning surfaces CWE from the rule's `properties.tags`, reading both
    // the bare identifier and the `external/cwe/cwe-nnn` taxonomy form.
    if let Some(cwe) = vulnerability.get_cwe_id() {
        tags.push(cwe.to_string());
        tags.push(format!("external/cwe/{}", cwe.to_lowercase()));
    }

    SarifRule {
        id: rule_id.to_string(),
        name: vulnerability.title.clone(),
        short_description: SarifMessage {
            text: vulnerability.title.clone(),
        },
        full_description: SarifMessage {
            text: vulnerability.description.clone(),
        },
        default_configuration: SarifConfiguration {
            level: level.to_string(),
        },
        help: SarifMessage {
            text: format!(
                "{}\n\nRecommendation: {}",
                vulnerability.description, vulnerability.recommendation
            ),
        },
        properties: SarifRuleProperties {
            tags,
            precision: confidence_to_precision(&vulnerability.confidence),
            security_severity: vulnerability
                .cvss_score
                .map(|score| format!("{score:.1}"))
                .unwrap_or_else(|| severity_to_score(&vulnerability.severity)),
        },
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
