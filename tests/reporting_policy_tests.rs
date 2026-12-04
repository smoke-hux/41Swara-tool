//! Severity overrides must affect selection and exit status in every scan mode.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

const TITLE: &str = "Policy marker requires review";

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "41swara-reporting-policy-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("src/Marker.sol"),
            "pragma solidity 0.8.24;\ncontract Marker {\n uint256 public marker;\n}\n",
        )
        .unwrap();
        Self(root)
    }

    fn policy(&self, original: &str, effective: &str) {
        fs::write(
            self.0.join(".41swara.toml"),
            format!(
                r#"
[[rules]]
id = "POLICY-001"
title = "{TITLE}"
description = "A custom rule for the reporting policy fixture"
severity = "{original}"
pattern = "uint256 public marker"
recommendation = "Review the marker"
confidence = 95

[[overrides]]
rule_id = "POLICY-001"
severity = "{effective}"
"#
            ),
        )
        .unwrap();
    }

    fn run(&self, target: &str, flags: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_41swara"))
            .current_dir(&self.0)
            .args([
                target,
                "--quiet",
                "--no-color",
                "--fast",
                "--no-fp-filter",
                "--include-swc",
                "POLICY-001",
                "--min-severity",
                "high",
                "--fail-on",
                "high",
                "--threads",
                "1",
            ])
            .args(flags)
            .env_remove("SWARA_TEST_INJECT_PANIC")
            .stdin(Stdio::null())
            .output()
            .expect("run scanner")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn assert_report(output: &Output, visible: bool) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(i32::from(visible)),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    // Project reports summarize findings rather than listing each title when
    // there is no cross-file impact. Check the report's actual public contract.
    if stdout.contains("Total Vulnerabilities:") {
        assert!(
            stdout
                .lines()
                .any(|line| line.trim()
                    == format!("Total Vulnerabilities: {}", usize::from(visible))),
            "stdout:\n{stdout}\nstderr:\n{stderr}"
        );
    } else {
        assert_eq!(
            stdout.contains(TITLE),
            visible,
            "stdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }
}

#[test]
fn overrides_control_severity_selection_in_file_directory_project_and_reports() {
    let fixture = Fixture::new();
    let modes: [(&str, &[&str]); 7] = [
        ("src/Marker.sol", &["--format", "json"]),
        ("src", &["--format", "json"]),
        ("src", &["--project-analysis"]),
        ("src/Marker.sol", &["--report"]),
        ("src", &["--report"]),
        ("src/Marker.sol", &["--audit"]),
        ("src", &["--audit"]),
    ];
    for (original, effective, visible) in [("Low", "High", true), ("High", "Low", false)] {
        fixture.policy(original, effective);
        for (target, flags) in modes {
            assert_report(&fixture.run(target, flags), visible);
        }
    }
}

#[test]
fn warm_and_cold_caches_keep_findings_until_after_severity_overrides() {
    let fixture = Fixture::new();
    for (original, effective, visible) in [("Low", "High", true), ("High", "Low", false)] {
        fixture.policy(original, effective);
        for target in ["src/Marker.sol", "src"] {
            // Each target gets its own cache so the first scan exercises population
            // and the second exercises retrieval of the raw, pre-override findings.
            let cache_dir = fixture
                .0
                .join(format!("cache-{original}-{}", target.replace('/', "-")));
            let flags = [
                "--format",
                "json",
                "--cache",
                "--cache-dir",
                cache_dir.to_str().unwrap(),
            ];
            let cold = fixture.run(target, &flags);
            let warm = fixture.run(target, &flags);
            assert_report(&cold, visible);
            assert_report(&warm, visible);
            let cold: serde_json::Value = serde_json::from_slice(&cold.stdout).unwrap();
            let warm: serde_json::Value = serde_json::from_slice(&warm.stdout).unwrap();
            assert_eq!(cold["results"], warm["results"]);
        }
    }
}

#[test]
fn directory_reports_preserve_baseline_errors_even_without_source_files() {
    let fixture = Fixture::new();
    fixture.policy("High", "High");
    fs::create_dir(fixture.0.join("empty")).unwrap();
    fs::write(fixture.0.join("invalid-baseline.json"), "{").unwrap();

    for mode in ["--report", "--audit"] {
        for target in ["empty", "src"] {
            for baseline in ["missing-baseline.json", "invalid-baseline.json"] {
                let output = fixture.run(
                    target,
                    &[mode, "--baseline", baseline, "--output", "saved-report.md"],
                );
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert_eq!(output.status.code(), Some(10), "{mode} {target}: {stderr}");
                let report = fs::read_to_string(fixture.0.join("saved-report.md")).unwrap();
                assert!(report.contains("Scan incomplete"), "{report}");
                assert!(report.contains(baseline), "{report}");
                assert_eq!(report.contains(TITLE), target == "src", "{report}");
            }
        }
        let clean = fixture.run("empty", &[mode]);
        assert_eq!(clean.status.code(), Some(0));
        assert!(!String::from_utf8_lossy(&clean.stdout).contains("Scan incomplete"));
    }
}
