//! Pinned official Solidity advisories. Version membership is an advisory, not
//! proof that a contract triggers a compiler bug. Source-only analysis cannot
//! establish optimizer settings, viaIR, or the compiler selected by a range pragma.

use crate::parser::{CompilerInfo, DetailedVersion};
use crate::vulnerabilities::{Vulnerability, VulnerabilityCategory, VulnerabilitySeverity};
use once_cell::sync::Lazy;
use regex::Regex;
use serde::Deserialize;
use std::collections::{BTreeMap, HashSet};

#[derive(Debug, Deserialize)]
pub struct AdvisoryDatabase {
    pub schema_version: u32,
    pub checked_at: String,
    pub latest_solidity: String,
    pub source: String,
    pub upstream_sha256: String,
    pub bugs: Vec<CompilerBug>,
}

#[derive(Debug, Deserialize)]
pub struct CompilerBug {
    pub uid: String,
    pub name: String,
    pub introduced: Option<String>,
    pub fixed: String,
    pub severity: String,
    #[serde(default)]
    pub conditions: BTreeMap<String, serde_json::Value>,
    pub link: Option<String>,
}

pub static DATABASE: Lazy<AdvisoryDatabase> = Lazy::new(|| {
    let db: AdvisoryDatabase = serde_json::from_str(include_str!("../data/solidity-bugs.json"))
        .expect("embedded Solidity advisory snapshot must be valid");
    assert_eq!(db.schema_version, 1);
    assert_eq!(db.upstream_sha256.len(), 64);
    db
});

pub fn version_tuple(version: &str) -> Option<(u32, u32, u32)> {
    let mut parts = version.split('.');
    let result = (
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    );
    parts.next().is_none().then_some(result)
}

pub fn bugs_for_version(version: &DetailedVersion) -> Vec<&'static CompilerBug> {
    let version = (version.major, version.minor, version.patch);
    let mut seen = HashSet::new();
    DATABASE
        .bugs
        .iter()
        .filter(|bug| {
            let introduced = bug
                .introduced
                .as_deref()
                .and_then(version_tuple)
                .unwrap_or((0, 0, 0));
            let fixed = version_tuple(&bug.fixed).expect("validated advisory version");
            version >= introduced && version < fixed
        })
        .filter(|bug| seen.insert(bug.uid.as_str()))
        .collect()
}

impl CompilerBug {
    pub fn advisory_text(&self) -> String {
        let conditions = if self.conditions.is_empty() {
            String::new()
        } else {
            format!(
                "; build conditions: {}",
                serde_json::to_string(&self.conditions).unwrap()
            )
        };
        format!(
            "{}: {} (upstream severity: {}; fixed in {}{}) — {}",
            self.uid,
            self.name,
            self.severity,
            self.fixed,
            conditions,
            self.link.as_deref().unwrap_or(&DATABASE.source),
        )
    }
}

// Mask strings as well as comments so prose cannot activate code-pattern checks.
static STRINGS: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"(?s)"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'"#).unwrap());
static FUNCTIONS: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\bfunction\s+[A-Za-z_$][\w$]*\s*\(").unwrap());
static MEMORY_BYTES: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\bbytes\s+memory\s+([A-Za-z_$][\w$]*)\b").unwrap());
static REQUIRE_NAMED_ERROR: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?s)\brequire\s*\([^;{}]*,\s*([A-Za-z_$][\w$]*)\s*\(\s*\{([^{}]*)\}").unwrap()
});

fn code_only(source: &str) -> String {
    let code = crate::parser::strip_comments(source);
    STRINGS
        .replace_all(&code, |caps: &regex::Captures<'_>| {
            caps[0]
                .bytes()
                .map(|b| if b == b'\n' { '\n' } else { ' ' })
                .collect::<String>()
        })
        .into_owned()
}

/// Return a source location only for narrowly recognizable trigger shapes. Other
/// official advisories remain visible as version metadata, without fabricated PoCs.
fn trigger_offset(bug: &CompilerBug, code: &str) -> Option<usize> {
    match bug.uid.as_str() {
        "SOL-2026-5" => {
            // Limit the declaration/use pairing to the same function; a storage
            // variable with the same name elsewhere must not become a memory bug.
            for function in FUNCTIONS.find_iter(code) {
                let suffix = &code[function.start()..];
                let Some(open) = suffix.find('{') else {
                    continue;
                };
                if suffix[..open].contains(';') {
                    continue;
                }
                let mut depth = 0;
                let mut end = None;
                for (i, byte) in suffix.bytes().enumerate().skip(open) {
                    if byte == b'{' {
                        depth += 1;
                    }
                    if byte == b'}' {
                        depth -= 1;
                        if depth == 0 {
                            end = Some(i + 1);
                            break;
                        }
                    }
                }
                let Some(end) = end else { continue };
                let scope = &suffix[..end];
                for declaration in MEMORY_BYTES.captures_iter(scope) {
                    let delete = Regex::new(&format!(
                        r"\bdelete\s+{}\s*\[",
                        regex::escape(&declaration[1])
                    ))
                    .unwrap();
                    if let Some(found) = delete.find(scope) {
                        return Some(function.start() + found.start());
                    }
                }
            }
            None
        }
        "SOL-2026-6" => {
            // Named syntax in declaration order is unaffected. Resolve a unique
            // visible error declaration and require an actual argument reorder.
            // Unknown/overloaded errors stay in the informational advisory list.
            for call in REQUIRE_NAMED_ERROR.captures_iter(code) {
                let definition = Regex::new(&format!(
                    r"\berror\s+{}\s*\(([^()]*)\)",
                    regex::escape(&call[1])
                ))
                .unwrap();
                let definitions: Vec<_> = definition.captures_iter(code).collect();
                if definitions.len() != 1 {
                    continue;
                }
                let declared: Vec<_> = definitions[0][1]
                    .split(',')
                    .filter_map(|parameter| parameter.split_whitespace().last())
                    .collect();
                let supplied: Vec<_> = call[2]
                    .split(',')
                    .filter_map(|argument| argument.split_once(':').map(|(name, _)| name.trim()))
                    .collect();
                if declared.len() >= 2
                    && declared.len() == supplied.len()
                    && declared
                        .iter()
                        .all(|name| supplied.iter().filter(|value| *value == name).count() == 1)
                    && declared != supplied
                {
                    return call.get(0).map(|matched| matched.start());
                }
            }
            None
        }
        _ => None,
    }
}

pub fn analyze(source: &str, info: &CompilerInfo) -> Vec<Vulnerability> {
    let version = DetailedVersion {
        major: info.major,
        minor: info.minor,
        patch: info.patch,
    };
    let bugs = bugs_for_version(&version);
    if bugs.is_empty() {
        return Vec::new();
    }
    let code = code_only(source);
    let mut findings = Vec::new();
    let mut matched = HashSet::new();
    if info.version_is_exact {
        for bug in &bugs {
            if let Some(offset) = trigger_offset(bug, &code) {
                let line = code[..offset].bytes().filter(|b| *b == b'\n').count() + 1;
                let severity = if bug.severity.contains("medium") {
                    VulnerabilitySeverity::Medium
                } else {
                    VulnerabilitySeverity::Low
                };
                findings.push(Vulnerability::new(
                    severity,
                    VulnerabilityCategory::CompilerBug,
                    format!("Compiler trigger candidate: {} ({})", bug.uid, bug.name),
                    format!("A source pattern associated with this compiler bug is present. {}. Verify the actual build settings before treating this candidate as a confirmed defect.", bug.advisory_text()),
                    line,
                    source.lines().nth(line - 1).unwrap_or("").to_string(),
                    format!("Check viaIR and the exact compiler in build metadata. Upgrade to a compatible release at or after {}, rebuild, and test the affected operation.", bug.fixed),
                ));
                matched.insert(bug.uid.as_str());
            }
        }
    }
    let remaining: Vec<_> = bugs
        .iter()
        .filter(|bug| !matched.contains(bug.uid.as_str()))
        .collect();
    // A RANGE pragma on a file that declares no concrete contract (only abstract
    // contracts, libraries, interfaces) says nothing about any build: the file is never
    // compiled on its own, and the range's floor is not the compiler that will be used.
    // The note below already concedes this ("not the compiler used to build the
    // contract"); on reusable library code it was one Info finding per file. The concrete
    // contract that imports the file gets the advisory for its own pragma. An EXACT pin
    // is kept everywhere -- it does determine the compiler -- as are trigger candidates.
    static CONCRETE_CONTRACT: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"(?m)^\s*contract\s+[A-Za-z_$]").unwrap());
    let is_deployable_unit = CONCRETE_CONTRACT.is_match(&code);
    if !remaining.is_empty() && (info.version_is_exact || is_deployable_unit) {
        let explanation = if info.version_is_exact {
            "The pinned version falls in these advisory ranges. Source triggers and build settings are not established; version membership alone does not prove a vulnerability."
        } else {
            "The pragma allows multiple compilers. These advisories describe its first stated version, not the compiler used to build the contract. Resolve the actual compiler and settings from build metadata before assessing applicability."
        };
        let pragma_line = code
            .lines()
            .position(|line| line.trim_start().starts_with("pragma solidity"))
            .map_or(1, |n| n + 1);
        findings.push(Vulnerability::new(
            VulnerabilitySeverity::Info,
            VulnerabilityCategory::CompilerBug,
            format!("Compiler advisories for {} (build verification required)", info.version_string),
            format!("{} Snapshot verified {}.\n{}", explanation, DATABASE.checked_at,
                remaining.iter().map(|bug| bug.advisory_text()).collect::<Vec<_>>().join("\n")),
            pragma_line,
            info.pragma_raw.clone(),
            format!("Review the official advisories and actual build settings. Latest verified stable release: {}. Rebuild and test before deploying compiler changes.", DATABASE.latest_solidity),
        ));
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::SolidityParser;

    fn version(patch: u32) -> DetailedVersion {
        DetailedVersion {
            major: 0,
            minor: 8,
            patch,
        }
    }
    fn scan(source: &str) -> Vec<Vulnerability> {
        analyze(
            source,
            &SolidityParser::new().extract_compiler_info(source).unwrap(),
        )
    }

    #[test]
    fn official_ranges_include_introduced_and_exclude_fixed_release() {
        assert!(!bugs_for_version(&version(25))
            .iter()
            .any(|b| b.uid == "SOL-2026-6"));
        assert!(bugs_for_version(&version(26))
            .iter()
            .any(|b| b.uid == "SOL-2026-6"));
        assert!(bugs_for_version(&version(36))
            .iter()
            .any(|b| b.uid == "SOL-2026-5"));
        assert!(bugs_for_version(&version(37)).is_empty());
        assert!(!bugs_for_version(&version(34))
            .iter()
            .any(|b| b.uid == "SOL-2026-1"));
    }

    #[test]
    fn memory_delete_candidate_requires_memory_bytes_and_affected_pin() {
        let source = "pragma solidity 0.8.36; contract C { function f(bytes memory data) external pure { delete data[0]; } }";
        assert!(scan(source)
            .iter()
            .any(|v| v.title.contains("candidate: SOL-2026-5")));
        for safe in [
            source.replace("0.8.36", "0.8.37"),
            source.replace("delete data[0]", "data[0] = 0"),
            source.replace("bytes memory", "bytes32[] memory"),
            source.replace("0.8.36", "^0.8.36"),
        ] {
            assert!(scan(&safe)
                .iter()
                .all(|v| v.severity == VulnerabilitySeverity::Info));
        }
    }

    #[test]
    fn names_in_other_functions_and_prose_do_not_trigger() {
        let source = "pragma solidity 0.8.36; contract C { bytes data; function f(bytes memory data) external {} function g() external { delete data[0]; } }";
        assert!(scan(source)
            .iter()
            .all(|v| v.severity == VulnerabilitySeverity::Info));
        let prose = "pragma solidity 0.8.36; contract C { // function f(bytes memory data) { delete data[0]; }\n string constant s = 'require(ok, E({x: 1}))'; }";
        assert!(scan(prose)
            .iter()
            .all(|v| v.severity == VulnerabilitySeverity::Info));
    }

    #[test]
    fn named_error_requires_require_and_keeps_build_condition() {
        let source = "pragma solidity 0.8.36; contract C { error E(uint x, uint y); function f(bool ok) external pure { require(ok, E({y: 2, x: 1})); } }";
        let findings = scan(source);
        let candidate = findings
            .iter()
            .find(|v| v.title.contains("candidate: SOL-2026-6"))
            .unwrap();
        assert!(candidate.description.contains("viaIR"));
        assert!(candidate.description.contains("true"));
        assert!(scan(&source.replace("{y: 2, x: 1}", "{x: 1, y: 2}"))
            .iter()
            .all(|v| v.severity == VulnerabilitySeverity::Info));
        assert!(
            scan(&source.replace("require(ok, E({y: 2, x: 1}))", "revert E({y: 2, x: 1})"))
                .iter()
                .all(|v| v.severity == VulnerabilitySeverity::Info)
        );
    }

    #[test]
    fn metadata_distinguishes_ranges_pins_and_future_versions() {
        let parser = SolidityParser::new();
        for constraint in [
            "^0.8.36",
            ">=0.8.20 <0.9.0",
            "0.8.20 || 0.8.36",
            "~0.8.36",
            "<0.8.37",
        ] {
            let info = parser
                .extract_compiler_info(&format!("pragma solidity {constraint};"))
                .unwrap();
            assert!(!info.version_is_exact, "{constraint}");
            assert!(info.is_floating);
            assert!(!info.upgrade_recommended);
            assert!(info.security_note.contains("not verified build metadata"));
        }
        let info = parser
            .extract_compiler_info("/* pragma solidity 0.4.0; */\npragma solidity =0.8.36;")
            .unwrap();
        assert!(info.version_is_exact && info.upgrade_recommended);
        assert_eq!(info.latest_recommended, "0.8.37");
        assert_eq!(info.advisory_database_date, "2026-09-14");
        let future = parser
            .extract_compiler_info("pragma solidity 0.8.99;")
            .unwrap();
        assert!(future
            .security_note
            .contains("newer than the advisory snapshot"));
    }
}
