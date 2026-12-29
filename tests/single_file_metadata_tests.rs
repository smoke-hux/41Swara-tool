//! Policy failures must be visible to machine consumers even when source analysis succeeds.

use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "41swara-single-metadata-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        fs::write(
            path.join("Clean.sol"),
            "pragma solidity 0.8.24;\ninterface Clean {}\n",
        )
        .unwrap();
        fs::write(path.join("Contract.json"), "[]").unwrap();
        fs::write(path.join("broken.json"), "not JSON").unwrap();
        fs::write(
            path.join("unsupported.json"),
            r#"{"version":99,"fingerprints":[]}"#,
        )
        .unwrap();
        fs::write(
            path.join("valid.json"),
            r#"{"version":2,"fingerprints":[]}"#,
        )
        .unwrap();
        Self(path)
    }

    fn scan(&self, source: &str, format: &str, baseline: &str, saved: bool) -> (Output, Value) {
        let mut command = Command::new(env!("CARGO_BIN_EXE_41swara"));
        command
            .current_dir(&self.0)
            .args([
                source,
                "--format",
                format,
                "--quiet",
                "--no-color",
                "--threads",
                "1",
                "--baseline",
                baseline,
            ])
            .env_remove("SWARA_TEST_INJECT_PANIC");
        if source.ends_with(".json") {
            command.arg("--abi");
        }
        if saved {
            command.args(["--output", "report.json"]);
        }
        let output = command.output().unwrap();
        let bytes = if saved {
            assert!(
                output.stdout.is_empty(),
                "saved output must not also print a document"
            );
            fs::read(self.0.join("report.json")).unwrap()
        } else {
            output.stdout.clone()
        };
        let report = serde_json::from_slice(&bytes).unwrap_or_else(|error| {
            panic!(
                "invalid report: {error}; stderr: {}",
                String::from_utf8_lossy(&output.stderr)
            )
        });
        (output, report)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn single_file_policy_errors_reach_json_and_sarif_on_stdout_and_disk() {
    let scratch = Scratch::new();
    for source in ["Clean.sol", "Contract.json"] {
        for baseline in ["missing.json", "broken.json", "unsupported.json"] {
            for format in ["json", "sarif"] {
                for saved in [false, true] {
                    let (output, report) = scratch.scan(source, format, baseline, saved);
                    assert_eq!(
                        output.status.code(),
                        Some(10),
                        "{source}/{baseline}/{format}: {report}"
                    );
                    if format == "json" {
                        assert_eq!(report["files_scanned"], 1, "the source was still analyzed");
                        assert_eq!(report["files_discovered"], 1);
                        assert_eq!(report["files_errored"], 1);
                        assert_eq!(report["scan_complete"], false);
                        let errors = report["errors"].as_array().unwrap();
                        assert_eq!(errors.len(), 1);
                        assert_eq!(errors[0]["file"], baseline);
                        assert!(errors[0]["error"].as_str().unwrap().contains("baseline"));
                    } else {
                        let invocation = &report["runs"][0]["invocations"][0];
                        assert_eq!(invocation["executionSuccessful"], false);
                        let notices = invocation["toolExecutionNotifications"].as_array().unwrap();
                        assert_eq!(notices.len(), 1);
                        assert!(notices[0]["message"]["text"]
                            .as_str()
                            .unwrap()
                            .contains("baseline"));
                        assert_eq!(
                            notices[0]["locations"][0]["physicalLocation"]["artifactLocation"]
                                ["uri"],
                            baseline
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn valid_single_file_policy_keeps_success_metadata() {
    let scratch = Scratch::new();
    for source in ["Clean.sol", "Contract.json"] {
        for format in ["json", "sarif"] {
            let (output, report) = scratch.scan(source, format, "valid.json", false);
            assert_eq!(output.status.code(), Some(0), "{report}");
            if format == "json" {
                assert_eq!(report["scan_complete"], true);
                assert_eq!(report["files_errored"], 0);
                assert_eq!(report["errors"], serde_json::json!([]));
            } else {
                assert!(report["runs"][0].get("invocations").is_none());
            }
        }
    }
}

#[test]
fn a_source_error_does_not_hide_the_baseline_error() {
    let scratch = Scratch::new();
    fs::write(scratch.0.join("Unreadable.sol"), [0xff; 64]).unwrap();
    for format in ["json", "sarif"] {
        let (output, report) = scratch.scan("Unreadable.sol", format, "missing.json", false);
        assert_eq!(output.status.code(), Some(10));
        if format == "json" {
            assert_eq!(report["scan_complete"], false);
            assert_eq!(report["files_scanned"], 0);
            assert_eq!(report["files_errored"], 2);
            let files: Vec<_> = report["errors"]
                .as_array()
                .unwrap()
                .iter()
                .map(|error| error["file"].as_str().unwrap())
                .collect();
            assert!(files.contains(&"missing.json"));
            assert!(files.iter().any(|path| path.ends_with("Unreadable.sol")));
        } else {
            assert_eq!(
                report["runs"][0]["invocations"][0]["executionSuccessful"],
                false
            );
            assert_eq!(
                report["runs"][0]["invocations"][0]["toolExecutionNotifications"]
                    .as_array()
                    .unwrap()
                    .len(),
                2
            );
        }
    }
}

#[test]
fn abi_source_errors_preserve_policy_errors_on_stdout_and_disk() {
    let scratch = Scratch::new();
    fs::write(scratch.0.join("Malformed.json"), "not JSON").unwrap();
    // JSON requires UTF-8; this reliably exercises the read/decode error path
    // without depending on Unix permissions or whether tests run as root.
    fs::write(scratch.0.join("InvalidUtf8.json"), [0xff; 64]).unwrap();
    for (source, expected_kind) in [
        ("Malformed.json", "parse"),
        ("InvalidUtf8.json", "unreadable"),
    ] {
        for format in ["json", "sarif"] {
            for saved in [false, true] {
                // A failed scan must replace a previous successful report rather
                // than leave stale success metadata for the consumer to read.
                fs::write(scratch.0.join("report.json"), r#"{"scan_complete":true}"#).unwrap();
                let (output, report) = scratch.scan(source, format, "missing.json", saved);
                assert_eq!(
                    output.status.code(),
                    Some(10),
                    "{source}/{format}: {report}"
                );
                if format == "json" {
                    assert_eq!(report["scan_complete"], false);
                    assert_eq!(report["files_scanned"], 0);
                    assert_eq!(report["files_discovered"], 1);
                    assert_eq!(report["files_errored"], 2);
                    assert_eq!(report["results"], serde_json::json!([]));
                    let errors = report["errors"].as_array().unwrap();
                    assert_eq!(errors.len(), 2);
                    assert!(errors.iter().any(|error| error["file"] == "missing.json"));
                    assert!(errors.iter().any(|error| {
                        error["file"] == source && error["kind"] == expected_kind
                    }));
                } else {
                    let invocation = &report["runs"][0]["invocations"][0];
                    assert_eq!(invocation["executionSuccessful"], false);
                    let notices = invocation["toolExecutionNotifications"].as_array().unwrap();
                    assert_eq!(notices.len(), 2);
                    for file in ["missing.json", source] {
                        assert!(notices.iter().any(|notice| {
                            notice["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                                == file
                        }));
                    }
                }
            }
        }
    }
}

#[test]
fn human_readable_reports_include_policy_errors() {
    let scratch = Scratch::new();
    fs::create_dir(scratch.0.join("src")).unwrap();
    fs::copy(scratch.0.join("Clean.sol"), scratch.0.join("src/Clean.sol")).unwrap();
    for (source, mode) in [
        ("Clean.sol", "--report"),
        ("Clean.sol", "--audit"),
        ("Contract.json", "--abi"),
        ("src", "--project-analysis"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_41swara"))
            .current_dir(&scratch.0)
            .args([
                source,
                mode,
                "--baseline",
                "broken.json",
                "--quiet",
                "--no-color",
                "--output",
                "report.md",
            ])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(10), "{source}/{mode}");
        let report = fs::read_to_string(scratch.0.join("report.md")).unwrap();
        assert!(report.contains("Scan incomplete"), "{mode}: {report}");
        assert!(report.contains("broken.json"), "{mode}: {report}");
    }
}
