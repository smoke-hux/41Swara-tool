//! Watch results must agree with a fresh scan after source and project-input changes.
//!
//! The watcher runs as a real child process. Tests wait for a complete severity
//! summary instead of guessing how long a scan takes, and every child is killed
//! and reaped on drop, including when an assertion or deadline fails.

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const SAFE_BASE: &str = r#"pragma solidity 0.8.24;
contract Base {
    address public owner;
    modifier onlyOwner() {
        require(msg.sender == owner);
        _;
    }
}
"#;

const DEADLINE: Duration = Duration::from_secs(120);

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after Unix epoch")
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "41swara-watch-{}-{}-{stamp}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&root).expect("create private watch fixture");
        let scratch = Self(root);
        scratch.write("foundry.toml", "[profile.default]\nsrc = \"src\"\n");
        // Creating a new file can make a previously missing import resolvable.
        // Prepare our output captures before watch starts so the harness itself
        // cannot queue an unrelated scan when it later runs the fresh comparison.
        scratch.write("fresh-stdout.log", "");
        scratch.write("fresh-stderr.log", "");
        scratch
    }

    fn write(&self, relative: &str, content: &str) {
        let path = self.0.join(relative);
        fs::create_dir_all(path.parent().expect("fixture parent"))
            .expect("create fixture directories");
        fs::write(path, content).expect("write watch fixture");
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ScannerProcess {
    child: Child,
    stdout: PathBuf,
    stderr: PathBuf,
}

impl ScannerProcess {
    fn spawn(root: &Path, watch: bool) -> Self {
        Self::spawn_target(root, watch, ".")
    }

    fn spawn_target(root: &Path, watch: bool, target: &str) -> Self {
        let label = if watch { "watch" } else { "fresh" };
        let stdout = root.join(format!("{label}-stdout.log"));
        let stderr = root.join(format!("{label}-stderr.log"));
        let mut command = Command::new(env!("CARGO_BIN_EXE_41swara"));
        command
            .arg(target)
            .args(["--no-color", "--min-severity", "high", "--threads", "1"])
            .env_remove("SWARA_TEST_INJECT_PANIC")
            .current_dir(root)
            .stdin(Stdio::null())
            // Files cannot fill a pipe buffer while the parent waits for a summary.
            .stdout(File::create(&stdout).expect("create stdout capture"))
            .stderr(File::create(&stderr).expect("create stderr capture"));
        if watch {
            command.arg("--watch");
        } else {
            command.args(["--format", "json", "--quiet"]);
        }
        Self {
            child: command.spawn().expect("spawn scanner"),
            stdout,
            stderr,
        }
    }

    fn output(&self) -> String {
        fs::read_to_string(&self.stdout).expect("read scanner stdout")
    }

    fn diagnostics(&self) -> String {
        format!(
            "stdout:\n{}\nstderr:\n{}",
            self.output(),
            fs::read_to_string(&self.stderr).unwrap_or_default()
        )
    }

    fn wait_for_scan(&mut self, completed_before: usize) -> SeveritySummary {
        let deadline = Instant::now() + DEADLINE;
        loop {
            let summaries = completed_summaries(&self.output());
            if summaries.len() > completed_before {
                return summaries[completed_before];
            }
            if let Some(status) = self.child.try_wait().expect("poll watcher") {
                panic!("watcher exited with {status}: {}", self.diagnostics());
            }
            assert!(
                Instant::now() < deadline,
                "watcher produced no complete scan after {DEADLINE:?}: {}",
                self.diagnostics()
            );
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    fn wait_for_configuration_error(&mut self) {
        let deadline = Instant::now() + DEADLINE;
        loop {
            let errors = fs::read_to_string(&self.stderr).expect("read watcher stderr");
            if errors.contains("Scan incomplete: configuration could not be loaded") {
                return;
            }
            if let Some(status) = self.child.try_wait().expect("poll watcher") {
                panic!("watcher exited with {status}: {}", self.diagnostics());
            }
            assert!(
                Instant::now() < deadline,
                "watcher did not report the malformed policy: {}",
                self.diagnostics()
            );
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    fn finish_fresh_scan(&mut self) -> SeveritySummary {
        let deadline = Instant::now() + DEADLINE;
        let status = loop {
            if let Some(status) = self.child.try_wait().expect("poll fresh scanner") {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "fresh scan exceeded {DEADLINE:?}: {}",
                self.diagnostics()
            );
            std::thread::sleep(Duration::from_millis(25));
        };
        assert!(
            matches!(status.code(), Some(0 | 1)),
            "fresh high-severity scan failed with {status}: {}",
            self.diagnostics()
        );
        let document: serde_json::Value =
            serde_json::from_str(&self.output()).expect("fresh scan JSON");
        assert_eq!(document["scan_complete"], true, "{document}");
        let mut summary = SeveritySummary::default();
        for file in document["results"].as_array().expect("results array") {
            for finding in file["vulnerabilities"].as_array().expect("findings array") {
                summary.total += 1;
                match finding["severity"].as_str().expect("finding severity") {
                    "Critical" => summary.critical += 1,
                    "High" => summary.high += 1,
                    other => panic!("--min-severity high emitted {other}"),
                }
            }
        }
        summary
    }
}

impl Drop for ScannerProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct SeveritySummary {
    total: usize,
    critical: usize,
    high: usize,
}

fn completed_summaries(output: &str) -> Vec<SeveritySummary> {
    let mut completed = Vec::new();
    let mut current = None;
    for line in output.lines() {
        if line.contains("No vulnerabilities found") {
            current = Some(SeveritySummary::default());
        } else if line.ends_with(" vulnerabilities found") {
            let total = line
                .split_whitespace()
                .find_map(|part| part.parse().ok())
                .expect("numeric finding count");
            current = Some(SeveritySummary {
                total,
                ..SeveritySummary::default()
            });
        } else if let Some(summary) = current.as_mut() {
            if let Some((_, count)) = line.split_once("Critical: ") {
                summary.critical = count.trim().parse().expect("Critical count");
            } else if let Some((_, count)) = line.split_once("High: ") {
                summary.high = count.trim().parse().expect("High count");
            } else if line == "━".repeat(60) {
                completed.push(current.take().expect("summary in progress"));
            }
        }
    }
    completed
}

fn child_contract(import: &str) -> String {
    format!(
        r#"pragma solidity 0.8.24;
import "{import}";
contract Child is Base {{
    function setOwner(address newOwner) external onlyOwner {{
        require(newOwner != address(0));
        owner = newOwner;
    }}
}}
"#
    )
}

fn open_base() -> String {
    SAFE_BASE.replace("        require(msg.sender == owner);\n", "")
}

fn fresh_summary(root: &Path) -> SeveritySummary {
    ScannerProcess::spawn(root, false).finish_fresh_scan()
}

#[test]
fn imported_guard_edit_matches_a_fresh_scan() {
    let scratch = Scratch::new();
    scratch.write("src/Base.sol", SAFE_BASE);
    scratch.write("src/Child.sol", &child_contract("./Base.sol"));
    let mut watch = ScannerProcess::spawn(&scratch.0, true);
    assert_eq!(watch.wait_for_scan(0), SeveritySummary::default());

    scratch.write("src/Base.sol", &open_base());
    let watched = watch.wait_for_scan(1);
    let fresh = fresh_summary(&scratch.0);
    assert!(fresh.critical > 0, "fixture must expose the missing guard");
    assert_eq!(watched, fresh, "watch retained the old inherited guard");
}

#[test]
fn unrelated_file_activity_does_not_starve_a_pending_rescan() {
    let scratch = Scratch::new();
    scratch.write("src/Base.sol", SAFE_BASE);
    scratch.write("src/Child.sol", &child_contract("./Base.sol"));
    scratch.write("build.log", "");
    let mut watch = ScannerProcess::spawn(&scratch.0, true);
    assert_eq!(watch.wait_for_scan(0), SeveritySummary::default());

    std::thread::scope(|scope| {
        // The sender is dropped even on an assertion failure, stopping the writer
        // before the scoped thread is joined. Keep writing until the scan finishes.
        let (stop, stopped) = std::sync::mpsc::channel::<()>();
        let log = scratch.0.join("build.log");
        scope.spawn(move || {
            while matches!(
                stopped.recv_timeout(Duration::from_millis(25)),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            ) {
                fs::write(&log, "build progress\n").expect("update unrelated log");
            }
        });
        scratch.write("src/Base.sol", &open_base());
        let watched = watch.wait_for_scan(1);
        drop(stop);
        let fresh = fresh_summary(&scratch.0);
        assert!(fresh.critical > 0, "fixture must expose the missing guard");
        assert_eq!(watched, fresh, "background activity delayed the rescan");
    });
}

#[test]
fn imported_non_solidity_extension_changes_refresh_inheritance() {
    let scratch = Scratch::new();
    // Solidity import targets need not end in .sol. This file is only visited
    // through the import resolver, so discovery alone cannot identify the change.
    scratch.write("src/Base.inc", SAFE_BASE);
    scratch.write("src/Child.sol", &child_contract("./Base.inc"));
    let mut watch = ScannerProcess::spawn(&scratch.0, true);
    assert_eq!(watch.wait_for_scan(0), SeveritySummary::default());

    scratch.write("src/Base.inc", &open_base());
    let watched = watch.wait_for_scan(1);
    let fresh = fresh_summary(&scratch.0);
    assert!(fresh.critical > 0, "fixture must expose the missing guard");
    assert_eq!(
        watched, fresh,
        "watch ignored an imported file whose extension is not .sol"
    );
}

#[test]
fn deleted_contract_triggers_a_fresh_summary() {
    let scratch = Scratch::new();
    scratch.write("src/Base.sol", &open_base());
    scratch.write("src/Child.sol", &child_contract("./Base.sol"));
    let mut watch = ScannerProcess::spawn(&scratch.0, true);
    let initial = watch.wait_for_scan(0);
    assert!(initial.critical > 0, "fixture must start vulnerable");

    fs::remove_file(scratch.0.join("src/Child.sol")).expect("remove test-owned contract");
    let watched = watch.wait_for_scan(1);
    let fresh = fresh_summary(&scratch.0);
    assert_eq!(fresh, SeveritySummary::default());
    assert_eq!(
        watched, fresh,
        "watch retained a deleted contract's findings"
    );
}

#[test]
fn directory_moved_out_of_the_watch_root_clears_its_findings() {
    let scratch = Scratch::new();
    let destination = Scratch::new();
    scratch.write("src/Base.sol", &open_base());
    scratch.write("src/affected/Child.sol", &child_contract("../Base.sol"));
    let mut watch = ScannerProcess::spawn(&scratch.0, true);
    assert!(
        watch.wait_for_scan(0).critical > 0,
        "fixture must start vulnerable"
    );

    // Unlike a move within the tree, the destination is not watched. The source
    // path no longer exists when its rename notification is processed, so an
    // is_dir() check on that path cannot establish what disappeared.
    fs::rename(scratch.0.join("src/affected"), destination.0.join("moved"))
        .expect("move test-owned source directory outside the watched project");
    let watched = watch.wait_for_scan(1);
    let fresh = fresh_summary(&scratch.0);
    assert_eq!(fresh, SeveritySummary::default());
    assert_eq!(
        watched, fresh,
        "watch retained findings from a directory moved outside its root"
    );
}

#[test]
fn changed_remapping_refreshes_an_excluded_dependency() {
    let scratch = Scratch::new();
    scratch.write("lib/safe/Base.sol", SAFE_BASE);
    scratch.write("lib/open/Base.sol", &open_base());
    scratch.write("remappings.txt", "guards/=lib/safe/\n");
    scratch.write("src/Child.sol", &child_contract("guards/Base.sol"));
    // Only src/ is scanned; both the remapping and inherited bases live outside it.
    let mut watch = ScannerProcess::spawn_target(&scratch.0, true, "src");
    assert_eq!(watch.wait_for_scan(0), SeveritySummary::default());

    scratch.write("remappings.txt", "guards/=lib/open/\n");
    let watched = watch.wait_for_scan(1);
    let fresh = ScannerProcess::spawn_target(&scratch.0, false, "src").finish_fresh_scan();
    assert!(
        fresh.critical > 0,
        "remapping must resolve the unguarded base"
    );
    assert_eq!(
        watched, fresh,
        "watch retained an obsolete import resolution"
    );
}

#[test]
fn policy_changes_recover_from_invalid_configuration_and_replace_custom_rules() {
    let scratch = Scratch::new();
    scratch.write(
        "src/Marker.sol",
        "pragma solidity 0.8.24;\ncontract Marker {\nuint256 public marker;\n}\n",
    );
    let enabled_policy = r#"[[rules]]
id = "WATCH-001"
title = "Watch policy marker"
description = "A custom rule for the watch fixture"
severity = "High"
pattern = "uint256 public marker"
recommendation = "Review fixture only"
enabled = true
"#;
    let disabled_policy = enabled_policy.replace("enabled = true", "enabled = false");
    scratch.write(".41swara.toml", &disabled_policy);
    let mut watch = ScannerProcess::spawn(&scratch.0, true);
    assert_eq!(watch.wait_for_scan(0), SeveritySummary::default());

    scratch.write(".41swara.toml", "[[rules\n");
    watch.wait_for_configuration_error();
    assert_eq!(
        completed_summaries(&watch.output()).len(),
        1,
        "an invalid policy must not produce another clean scan"
    );

    scratch.write(".41swara.toml", enabled_policy);
    let watched = watch.wait_for_scan(1);
    let fresh = fresh_summary(&scratch.0);
    assert_eq!(fresh.high, 1, "the enabled custom rule must be active");
    assert_eq!(watched, fresh, "watch did not recover with the new policy");

    scratch.write(".41swara.toml", &disabled_policy);
    let watched = watch.wait_for_scan(2);
    let fresh = fresh_summary(&scratch.0);
    assert_eq!(fresh, SeveritySummary::default());
    assert_eq!(watched, fresh, "watch retained the disabled custom rule");
}

#[test]
fn severity_overrides_are_applied_before_watch_selection_and_reloaded() {
    let scratch = Scratch::new();
    scratch.write(
        "src/Marker.sol",
        "pragma solidity 0.8.24;\ncontract Marker {\nuint256 public marker;\n}\n",
    );
    let policy = r#"[[rules]]
id = "WATCH-OVERRIDE"
title = "Watch severity override marker"
description = "A custom rule for the watch fixture"
severity = "Low"
pattern = "uint256 public marker"
recommendation = "Review fixture only"

[[overrides]]
rule_id = "WATCH-OVERRIDE"
severity = "High"
"#;
    scratch.write(".41swara.toml", policy);
    let mut watch = ScannerProcess::spawn(&scratch.0, true);
    assert_eq!(
        watch.wait_for_scan(0),
        SeveritySummary {
            total: 1,
            critical: 0,
            high: 1
        },
        "the Low finding must be promoted before the High severity floor"
    );

    scratch.write(
        ".41swara.toml",
        &policy.replace("severity = \"High\"", "severity = \"Info\""),
    );
    assert_eq!(watch.wait_for_scan(1), SeveritySummary::default());

    scratch.write(".41swara.toml", policy);
    assert_eq!(watch.wait_for_scan(2), fresh_summary(&scratch.0));
}
