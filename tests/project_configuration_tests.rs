//! Project scans must use the same detection configuration as ordinary scans.

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "41swara-project-configuration-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(path.join("src")).expect("create fixture directory");
        Self(path)
    }

    fn write(&self, path: &str, contents: impl AsRef<[u8]>) {
        fs::write(self.0.join(path), contents).expect("write fixture");
    }

    fn scan(&self, project: bool, args: &[&str]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_41swara"));
        command
            .current_dir(&self.0)
            .args(["src", "--quiet", "--no-color"])
            .args(args)
            .env_remove("SWARA_TEST_INJECT_PANIC")
            .stdin(Stdio::null());
        if project {
            command.arg("--project-analysis");
        } else {
            command.args(["--format", "json"]);
        }
        command.output().expect("run scanner")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn output_text(output: &Output) -> String {
    format!(
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn findings(output: &Output) -> Vec<Value> {
    let report: Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("invalid JSON: {error}\n{}", output_text(output)));
    report["results"]
        .as_array()
        .expect("results array")
        .iter()
        .flat_map(|file| {
            file["vulnerabilities"]
                .as_array()
                .expect("findings array")
                .iter()
                .cloned()
        })
        .collect()
}

fn assert_project_count(output: &Output, count: usize) {
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        text.lines()
            .any(|line| line.trim() == format!("Total Vulnerabilities: {count}")),
        "{}",
        output_text(output)
    );
}

#[test]
fn project_scan_honours_custom_rules_and_their_reporting_metadata() {
    let scratch = Scratch::new();
    scratch.write(
        "src/Marker.sol",
        "pragma solidity 0.8.24;\ncontract Marker {\n    uint256 public marker;\n}\n",
    );
    scratch.write(
        ".41swara.toml",
        r#"
[[rules]]
id = "PROJ-001"
title = "Project marker requires review"
description = "A project-specific marker was found"
severity = "High"
pattern = "uint256 public marker"
recommendation = "Review the project-specific invariant"
confidence = 75
"#,
    );
    let args = [
        "--include-swc",
        "PROJ-001",
        "--confidence-threshold",
        "70",
        "--fail-on",
        "high",
    ];
    let ordinary = scratch.scan(false, &args);
    assert_eq!(
        ordinary.status.code(),
        Some(1),
        "{}",
        output_text(&ordinary)
    );
    let detected = findings(&ordinary);
    assert_eq!(detected.len(), 1);
    assert_eq!(detected[0]["title"], "Project marker requires review");
    assert_eq!(detected[0]["swc_id"]["id"], "PROJ-001");
    assert_eq!(detected[0]["confidence_percent"], 75);

    let project = scratch.scan(true, &args);
    assert_eq!(project.status.code(), Some(1), "{}", output_text(&project));
    assert_project_count(&project, 1);
}

#[test]
fn project_scan_honours_the_configured_file_size_limit() {
    let scratch = Scratch::new();
    // Valid, otherwise clean source over the requested 1 MiB cap but below the
    // default 10 MiB cap. Padding stays on one line to keep the regression cheap.
    let mut source = String::from("pragma solidity 0.8.24;\ninterface Oversized {}\n//");
    source.push_str(&" ".repeat(1024 * 1024));
    scratch.write("src/Oversized.sol", source);
    scratch.write(
        "src/Small.sol",
        "pragma solidity 0.8.24;\ninterface Small {}\n",
    );

    for project in [false, true] {
        let output = scratch.scan(project, &["--max-file-size", "1"]);
        assert_eq!(output.status.code(), Some(10), "{}", output_text(&output));
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("exceeds"),
            "{}",
            output_text(&output)
        );
        if project {
            assert!(
                String::from_utf8_lossy(&output.stdout)
                    .contains("Files not analysed: 1 (results are incomplete)"),
                "{}",
                output_text(&output)
            );
        } else {
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(report["scan_complete"], false);
            let errors = report["errors"].as_array().expect("scan errors");
            assert_eq!(errors.len(), 1);
            assert_eq!(
                Path::new(errors[0]["file"].as_str().unwrap()).file_name(),
                Some(std::ffi::OsStr::new("Oversized.sol"))
            );
        }
    }
}

#[test]
fn project_scan_honours_analysis_switches() {
    let scratch = Scratch::new();
    scratch.write(
        "src/Router.sol",
        r#"pragma solidity 0.8.24;
contract Router {
    function deposit(uint256 amount, uint64 deadline) external returns (uint256) {
        return amount;
    }
}
"#,
    );

    for project in [false, true] {
        let enabled = scratch.scan(project, &["--include-swc", "41S-093"]);
        assert!(
            matches!(enabled.status.code(), Some(1..=3)),
            "{}",
            output_text(&enabled)
        );
        if project {
            assert_project_count(&enabled, 1);
        } else {
            let detected = findings(&enabled);
            assert_eq!(detected.len(), 1);
            assert_eq!(detected[0]["category"], "UnenforcedDeadlineParameter");
        }

        let disabled = scratch.scan(
            project,
            &["--include-swc", "41S-093", "--no-logic-analysis"],
        );
        assert_eq!(
            disabled.status.code(),
            Some(0),
            "{}",
            output_text(&disabled)
        );
        if project {
            assert_project_count(&disabled, 0);
        } else {
            assert!(findings(&disabled).is_empty());
        }
    }
}
