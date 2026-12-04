//! CLI, reporting and integration regression tests.
//!
//! Every test here pins one defect from the 2026-09-19 audit that was reproduced against
//! the release binary: an exit code that lied, a flag that was parsed and never read, a
//! report that ignored `--output`, a filter that only some modes applied. The scanner is
//! driven as a process, because all of these are only visible from the outside.
//!
//! Inputs live in a private directory under `std::env::temp_dir()` and the binary always
//! runs with that directory as its working directory, so the auto-saved `reports/` and the
//! generated PoCs never land in the repository.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// A Critical + High + Low fixture: reentrancy (SWC-107), tx.origin auth (SWC-115),
/// selfdestruct, floating pragma (SWC-103).
const VULNERABLE: &str = r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Vault {
    mapping(address => uint256) public balances;
    address public owner;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "insufficient");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "fail");
        balances[msg.sender] -= amount;
    }

    function kill() external {
        require(tx.origin == owner);
        selfdestruct(payable(owner));
    }
}
"#;

fn scanner_bin() -> PathBuf {
    option_env!("CARGO_BIN_EXE_41swara")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("target/debug/41swara"))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// A private scratch directory, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "41swara-cli-{}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst),
            tag
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create scratch dir");
        Scratch(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn write(&self, relative: &str, content: impl AsRef<[u8]>) -> PathBuf {
        let path = self.0.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dir");
        }
        fs::write(&path, content).expect("write fixture");
        path
    }

    fn read(&self, relative: &str) -> String {
        fs::read_to_string(self.0.join(relative)).unwrap_or_default()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Run the scanner in `cwd`, failing the test instead of hanging.
fn run_in(cwd: &Path, args: &[&str]) -> Output {
    let mut command = Command::new(scanner_bin());
    command
        .args(args)
        .arg("--no-color")
        .current_dir(cwd)
        .env_remove("SWARA_TEST_INJECT_PANIC")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().expect("spawn scanner");

    let mut stdout_pipe = child.stdout.take().expect("stdout pipe");
    let mut stderr_pipe = child.stderr.take().expect("stderr pipe");
    let out_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = std::io::Read::read_to_end(&mut stdout_pipe, &mut buf);
        buf
    });
    let err_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = std::io::Read::read_to_end(&mut stderr_pipe, &mut buf);
        buf
    });

    let deadline = Instant::now() + Duration::from_secs(300);
    let status = loop {
        match child.try_wait().expect("wait for scanner") {
            Some(status) => break status,
            None if Instant::now() > deadline => {
                let _ = child.kill();
                panic!("scanner hung (>300s) on args {args:?}");
            }
            None => std::thread::sleep(Duration::from_millis(50)),
        }
    };
    Output {
        status,
        stdout: out_reader.join().expect("stdout reader"),
        stderr: err_reader.join().expect("stderr reader"),
    }
}

/// Like [`run_in`], but without `--no-color` and with `CLICOLOR_FORCE=1`, so `colored`
/// behaves as it does on an interactive terminal even though the test captures pipes.
fn run_in_colour(cwd: &Path, args: &[&str]) -> Output {
    Command::new(scanner_bin())
        .args(args)
        .current_dir(cwd)
        .env("CLICOLOR_FORCE", "1")
        .env_remove("NO_COLOR")
        .env_remove("SWARA_TEST_INJECT_PANIC")
        .stdin(Stdio::null())
        .output()
        .expect("run scanner")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).to_string()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).to_string()
}

fn exit_code(output: &Output) -> i32 {
    output.status.code().expect("killed by a signal")
}

fn parse_json(text: &str) -> serde_json::Value {
    serde_json::from_str(text)
        .unwrap_or_else(|e| panic!("not valid JSON ({e}):\n{}", &text[..text.len().min(600)]))
}

fn total(json: &serde_json::Value) -> u64 {
    json["total_vulnerabilities"].as_u64().expect("total")
}

/// A scratch directory with one vulnerable contract under `src/`.
fn vulnerable_project(tag: &str) -> Scratch {
    let scratch = Scratch::new(tag);
    scratch.write("src/Vault.sol", VULNERABLE);
    scratch
}

// ---------------------------------------------------------------------------------------
// #50 / #59 — one exit-code path for every mode
// ---------------------------------------------------------------------------------------

#[test]
fn audit_report_and_project_modes_honour_fail_on() {
    let scratch = vulnerable_project("modes");

    // All three used to `return 0` unconditionally, whatever they found.
    for mode in ["--audit", "--report", "--project-analysis"] {
        let out = run_in(scratch.path(), &["src", mode, "-q", "--fail-on", "high"]);
        assert_eq!(
            exit_code(&out),
            1,
            "{mode} must fail the gate on a Critical finding\n{}",
            stderr(&out)
        );

        // Nothing at or above the gate -> 0, in the same mode. `--include-swc SWC-103`
        // keeps only the Low floating-pragma finding, so a `critical` gate must pass:
        // that also proves these modes apply `--include-swc`, which they used to ignore.
        let out = run_in(
            scratch.path(),
            &[
                "src",
                mode,
                "-q",
                "--fail-on",
                "critical",
                "--include-swc",
                "SWC-103",
            ],
        );
        assert_eq!(
            exit_code(&out),
            0,
            "{mode} must pass the gate once only Low findings are selected\n{}",
            stderr(&out)
        );
    }
}

#[test]
fn audit_and_report_modes_apply_the_reporting_filters() {
    let scratch = vulnerable_project("mode-filters");

    let out = run_in(scratch.path(), &["src", "--audit", "-q", "-o", "audit.md"]);
    let audit = scratch.read("audit.md");
    assert!(
        audit.contains("Floating Pragma"),
        "unfiltered audit: {audit:.400}"
    );

    // --min-severity used to be ignored by --audit entirely.
    let out2 = run_in(
        scratch.path(),
        &[
            "src",
            "--audit",
            "-q",
            "--min-severity",
            "critical",
            "-o",
            "audit2.md",
        ],
    );
    let filtered = scratch.read("audit2.md");
    assert!(
        !filtered.contains("Floating Pragma"),
        "a Low finding survived --min-severity critical in --audit"
    );
    assert_eq!(exit_code(&out), 1);
    assert_eq!(exit_code(&out2), 1);
}

#[test]
fn a_skipped_file_exits_ten_even_with_findings() {
    let scratch = vulnerable_project("incomplete");
    // Oversized relative to --max-file-size 1: skipped, not analysed.
    scratch.write(
        "src/Huge.sol",
        format!(
            "pragma solidity ^0.8.20;\ncontract Huge {{\n{}}}\n",
            "    uint256 public filler;\n".repeat(60_000)
        ),
    );

    let out = run_in(
        scratch.path(),
        &["src", "-f", "json", "-q", "--max-file-size", "1"],
    );
    let json = parse_json(&stdout(&out));
    // Findings AND a skipped file: exit 10 used to require zero findings, so one Low
    // finding was enough to report an incomplete scan as exit 3.
    assert!(total(&json) > 0, "the vulnerable file should still report");
    assert_eq!(json["scan_complete"], false);
    assert_eq!(exit_code(&out), 10, "stderr:\n{}", stderr(&out));
}

// ---------------------------------------------------------------------------------------
// #51 — [[overrides]] at the finding level
// ---------------------------------------------------------------------------------------

#[test]
fn overrides_disable_rules_and_change_severity_by_id() {
    let scratch = vulnerable_project("overrides");
    scratch.write(
        "over.toml",
        r#"
[[overrides]]
rule_id = "SWC-103"
enabled = false

[[overrides]]
rule_id = "SWC-115"
severity = "Low"

[[overrides]]
rule_id = "41S-111"
severity = "Low"
"#,
    );

    let base = parse_json(&stdout(&run_in(
        scratch.path(),
        &["src", "-f", "json", "-q"],
    )));
    let ids = |json: &serde_json::Value, wanted: &str| -> Vec<serde_json::Value> {
        json["results"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|r| r["vulnerabilities"].as_array().unwrap().clone())
            .filter(|v| v["swc_id"]["id"].as_str() == Some(wanted))
            .collect()
    };
    assert_eq!(
        ids(&base, "SWC-103").len(),
        1,
        "fixture lost its Low finding"
    );
    assert_eq!(
        ids(&base, "SWC-115")[0]["severity"].as_str(),
        Some("High"),
        "fixture lost its High finding"
    );

    let out = run_in(
        scratch.path(),
        &["src", "-f", "json", "--config", "over.toml"],
    );
    let json = parse_json(&stdout(&out));
    // `enabled = false` used to work only by accidental title substring.
    assert!(
        ids(&json, "SWC-103").is_empty(),
        "disabled rule still reported"
    );
    // A severity override never applied at all: no rule title contains its id.
    let downgraded = ids(&json, "SWC-115");
    assert_eq!(downgraded.len(), 1);
    assert_eq!(downgraded[0]["severity"].as_str(), Some("Low"));
    // ... and the CVSS/priority pair is recomputed from the new severity, so ranking
    // follows. (A category with an explicit CVSS vector keeps that vector by design, so
    // the score may stay the same; it must never go UP on a downgrade.)
    let before = ids(&base, "SWC-115")[0]["cvss_score"].as_f64().unwrap();
    let after = downgraded[0]["cvss_score"].as_f64().unwrap();
    assert!(
        after <= before,
        "CVSS rose after a downgrade ({before} -> {after})"
    );

    let err = stderr(&out);
    assert!(err.contains("2 override id(s) applied"), "{err}");
    // An id that matches nothing is reported, instead of counting as "disabled".
    assert!(
        err.contains("41S-111"),
        "unmatched override id not warned: {err}"
    );
}

#[test]
fn custom_rules_carry_their_own_id_and_confidence() {
    let scratch = Scratch::new("custom-rules");
    scratch.write(
        "src/Admin.sol",
        "// SPDX-License-Identifier: MIT\npragma solidity 0.8.20;\n\ncontract Admin {\n    address public admin = 0x1111111111111111111111111111111111111111;\n}\n",
    );
    scratch.write(
        "rules.toml",
        r#"
[[rules]]
id = "PROJ-001"
title = "Hardcoded admin address"
description = "Admin address should not be hardcoded"
severity = "Medium"
pattern = "admin\\s*=\\s*0x[0-9a-fA-F]{40}"
recommendation = "Inject it through the constructor"
confidence = 42
"#,
    );

    let out = run_in(
        scratch.path(),
        &["src", "-f", "json", "-q", "--config", "rules.toml"],
    );
    let json = parse_json(&stdout(&out));
    let finding = json["results"][0]["vulnerabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["title"].as_str() == Some("Hardcoded admin address"))
        .expect("custom rule did not fire")
        .clone();
    // Used to report the built-in category id (41S-015) and confidence 95.
    assert_eq!(finding["swc_id"]["id"].as_str(), Some("PROJ-001"));
    assert_eq!(finding["confidence_percent"].as_u64(), Some(42));

    // The custom id is therefore selectable and overridable.
    let out = run_in(
        scratch.path(),
        &[
            "src",
            "-f",
            "json",
            "-q",
            "--config",
            "rules.toml",
            "--include-swc",
            "PROJ-001",
        ],
    );
    let json = parse_json(&stdout(&out));
    assert_eq!(
        total(&json),
        1,
        "custom id is not selectable: {}",
        stdout(&out)
    );
}

// ---------------------------------------------------------------------------------------
// #52 — --diff-output
// ---------------------------------------------------------------------------------------

#[test]
fn diff_output_labels_new_known_and_resolved() {
    let scratch = vulnerable_project("diff");

    assert_eq!(
        exit_code(&run_in(
            scratch.path(),
            &["src", "-q", "-f", "json", "--export-baseline", "base.json"]
        )),
        1
    );
    // Versioned format, so an old baseline still loads.
    let baseline: serde_json::Value = parse_json(&scratch.read("base.json"));
    assert_eq!(baseline["version"], 2);
    let mut fingerprints = baseline["fingerprints"].as_array().unwrap().clone();
    assert!(
        fingerprints
            .iter()
            .all(|f| f.as_str().unwrap().starts_with("Vault.sol:")),
        "the fingerprint must carry the root-relative path: {fingerprints:?}"
    );
    // A finding that no longer occurs is [RESOLVED].
    fingerprints.push(serde_json::json!("Ghost.sol:Reentrancy:Gone:1:abc"));
    scratch.write(
        "base2.json",
        serde_json::to_string(&serde_json::json!({
            "version": 2,
            "fingerprints": fingerprints,
        }))
        .unwrap(),
    );

    // A new finding on top of the baseline.
    scratch.write(
        "src/New.sol",
        "pragma solidity ^0.8.20;\ncontract N {\n  function f(address t) external { t.delegatecall(msg.data); }\n}\n",
    );

    let out = run_in(
        scratch.path(),
        &["src", "-q", "--baseline", "base2.json", "--diff-output"],
    );
    let text = stdout(&out);
    assert!(text.contains("[NEW]"), "no [NEW] label:\n{text}");
    assert!(text.contains("[KNOWN]"), "no [KNOWN] label:\n{text}");
    assert!(
        text.contains("[RESOLVED] Ghost.sol:Reentrancy:Gone:1:abc"),
        "no [RESOLVED] section:\n{text}"
    );
}

#[test]
fn a_baseline_fingerprint_is_scoped_to_its_file() {
    let scratch = Scratch::new("baseline-scope");
    scratch.write("src/A.sol", VULNERABLE);

    run_in(
        scratch.path(),
        &["src", "-q", "-f", "json", "--export-baseline", "base.json"],
    );
    // The identical contract in another file is a different finding.
    scratch.write("src/B.sol", VULNERABLE);
    let out = run_in(
        scratch.path(),
        &["src", "-f", "json", "-q", "--baseline", "base.json"],
    );
    let json = parse_json(&stdout(&out));
    assert!(
        total(&json) > 0,
        "a baseline entry for A.sol suppressed the same finding in B.sol"
    );
    for entry in json["results"].as_array().unwrap() {
        assert!(
            entry["file"].as_str().unwrap().ends_with("B.sol"),
            "A.sol should still be fully suppressed: {entry}"
        );
    }
}

#[test]
fn a_legacy_baseline_still_loads() {
    let scratch = vulnerable_project("baseline-v1");
    run_in(
        scratch.path(),
        &["src", "-q", "-f", "json", "--export-baseline", "v2.json"],
    );
    // v1 = a bare array of path-less fingerprints, as written by releases up to 0.13.0.
    let v2: serde_json::Value = parse_json(&scratch.read("v2.json"));
    let legacy: Vec<String> = v2["fingerprints"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let s = f.as_str().unwrap();
            s.split_once(':').unwrap().1.to_string()
        })
        .collect();
    scratch.write("v1.json", serde_json::to_string(&legacy).unwrap());

    let out = run_in(
        scratch.path(),
        &["src", "-f", "json", "-q", "--baseline", "v1.json"],
    );
    assert_eq!(total(&parse_json(&stdout(&out))), 0, "{}", stderr(&out));
    assert_eq!(exit_code(&out), 0);
}

// ---------------------------------------------------------------------------------------
// #53 — --fast keeps the false-positive filter
// ---------------------------------------------------------------------------------------

#[test]
fn fast_never_reports_more_than_a_default_scan() {
    let corpus = repo_root().join("tests/corpus/vuln");
    let corpus = corpus.to_string_lossy().to_string();
    let scratch = Scratch::new("fast");

    let default = total(&parse_json(&stdout(&run_in(
        scratch.path(),
        &[&corpus, "-f", "json", "-q"],
    ))));
    let fast = total(&parse_json(&stdout(&run_in(
        scratch.path(),
        &[&corpus, "-f", "json", "-q", "--fast"],
    ))));
    // `--fast` used to disable the FP filter as well as the analyzers, so the "fast"
    // scan reported MORE findings than the full one.
    assert!(
        fast <= default,
        "--fast reported more findings than the default scan ({fast} > {default})"
    );
}

// ---------------------------------------------------------------------------------------
// #54 — PoC generation
// ---------------------------------------------------------------------------------------

#[test]
fn pocs_are_written_outside_the_scanned_tree() {
    let scratch = vulnerable_project("poc");

    let out = run_in(
        scratch.path(),
        &["src", "-q", "-f", "json", "--generate-poc"],
    );
    assert!(matches!(exit_code(&out), 0..=3), "{}", stderr(&out));
    // Used to write <target>/test/poc/*.t.sol, which the next scan then picked up.
    assert!(
        !scratch.path().join("src/test/poc").exists(),
        "PoCs were written into the scanned tree"
    );
    let generated: Vec<PathBuf> = fs::read_dir(scratch.path().join("41swara-poc"))
        .expect("default PoC directory")
        .flatten()
        .map(|e| e.path())
        .collect();
    assert!(!generated.is_empty(), "no PoC was written");

    // The generated PoC directory is default-excluded, so it never becomes an input even
    // when it sits inside the scanned tree.
    scratch.write("src/41swara-poc/PoC_01.t.sol", VULNERABLE);
    let json = parse_json(&stdout(&run_in(
        scratch.path(),
        &["src", "-f", "json", "-q"],
    )));
    for entry in json["results"].as_array().unwrap() {
        assert!(
            !entry["file"].as_str().unwrap().contains("41swara-poc"),
            "generated PoC was scanned as a source file"
        );
    }
}

#[test]
fn poc_generation_works_for_a_single_file_and_reports_failures() {
    let scratch = vulnerable_project("poc-single");

    // `A.sol/test/poc` is an ENOTDIR; nothing was written and nothing was said.
    let out = run_in(
        scratch.path(),
        &[
            "src/Vault.sol",
            "-q",
            "-f",
            "json",
            "--generate-poc",
            "--poc-out",
            "pocs",
        ],
    );
    assert!(matches!(exit_code(&out), 0..=3), "{}", stderr(&out));
    let generated: Vec<String> = fs::read_dir(scratch.path().join("pocs"))
        .expect("PoC directory for a single-file scan")
        .flatten()
        .map(|e| fs::read_to_string(e.path()).unwrap_or_default())
        .collect();
    assert!(!generated.is_empty(), "single-file mode wrote no PoC");
    // The header names the enclosing function (from the code or the finding title),
    // instead of the placeholder `target` the matched line alone produced.
    assert!(
        generated
            .iter()
            .any(|body| body.contains("function `withdraw`")),
        "no PoC header named the enclosing function"
    );

    // A PoC directory inside the scanned tree is refused, loudly.
    let out = run_in(
        scratch.path(),
        &[
            "src",
            "-q",
            "-f",
            "json",
            "--generate-poc",
            "--poc-out",
            "src/pocs",
        ],
    );
    assert_eq!(exit_code(&out), 10);
    assert!(
        stderr(&out).contains("inside the scanned tree"),
        "{}",
        stderr(&out)
    );
}

// ---------------------------------------------------------------------------------------
// #55 — audit finding ids and contract attribution
// ---------------------------------------------------------------------------------------

#[test]
fn a_directory_audit_has_unique_ids_and_names_the_real_contract() {
    let scratch = Scratch::new("audit-ids");
    scratch.write("src/Vault.sol", VULNERABLE);
    scratch.write(
        "src/Other.sol",
        VULNERABLE.replace("contract Vault", "contract Other"),
    );

    run_in(
        scratch.path(),
        &[
            "src",
            "--audit",
            "-q",
            "--project",
            "MyDApp",
            "-o",
            "audit.md",
        ],
    );
    let audit = scratch.read("audit.md");

    // The counter used to be per file, so the second file restarted at C-01.
    let mut ids: Vec<&str> = audit
        .lines()
        .filter_map(|line| {
            line.split_whitespace().find(|w| {
                w.len() == 4
                    && w.as_bytes()[1] == b'-'
                    && matches!(w.as_bytes()[0], b'C' | b'H' | b'M' | b'L' | b'I')
                    && w[2..].chars().all(|c| c.is_ascii_digit())
            })
        })
        .collect();
    ids.sort_unstable();
    let unique = {
        let mut u = ids.clone();
        u.dedup();
        u
    };
    assert!(
        !ids.is_empty(),
        "no finding ids in the audit:\n{audit:.400}"
    );
    assert_eq!(
        ids, unique,
        "duplicate finding ids in a directory audit: {ids:?}"
    );

    // Findings used to be attributed to a contract called "Analysis" — the last word of
    // "<project> - Security Analysis".
    assert!(
        !audit.contains("::Analysis") && !audit.contains("The Analysis contract"),
        "findings are still attributed to the project title"
    );
    assert!(
        audit.contains("Vault::") || audit.contains("Other::"),
        "no finding names its real contract:\n{audit:.600}"
    );
}

// ---------------------------------------------------------------------------------------
// #56 / #57 — -o and -q for every mode
// ---------------------------------------------------------------------------------------

#[test]
fn output_is_honoured_for_audit_report_and_abi_text() {
    let scratch = vulnerable_project("output");
    scratch.write(
        "token.json",
        r#"[{"type":"function","name":"upgradeTo","inputs":[{"name":"impl","type":"address"}],"stateMutability":"nonpayable"}]"#,
    );

    for (args, file, needle) in [
        (
            vec!["src", "--audit", "-q", "-o", "audit.md"],
            "audit.md",
            "Security Audit Report",
        ),
        (
            vec!["src", "--report", "-q", "-o", "report.md"],
            "report.md",
            "Smart Contract Vulnerability Report",
        ),
        (
            vec!["src", "--project-analysis", "-q", "-o", "project.txt"],
            "project.txt",
            "PROJECT SECURITY ANALYSIS REPORT",
        ),
        (
            vec!["token.json", "--abi", "-q", "-o", "abi.txt"],
            "abi.txt",
            "ABI ANALYSIS",
        ),
    ] {
        let out = run_in(scratch.path(), &args);
        let body = scratch.read(file);
        assert!(
            body.contains(needle),
            "{args:?} did not write {file} ({} bytes)\nstdout:\n{:.300}",
            body.len(),
            stdout(&out)
        );
        // The document goes to the file, not to stdout as well.
        assert!(
            !stdout(&out).contains(needle),
            "{args:?} printed the report to stdout despite -o"
        );
    }
}

#[test]
fn quiet_suppresses_per_finding_output_but_keeps_the_summary() {
    let scratch = vulnerable_project("quiet");

    let loud = stdout(&run_in(scratch.path(), &["src"]));
    assert!(loud.contains("SCAN RESULTS FOR"), "{loud:.300}");

    let quiet = stdout(&run_in(scratch.path(), &["src", "-q"]));
    // `-q` documents itself as "only show summary"; the per-finding block used to print
    // regardless.
    assert!(
        !quiet.contains("SCAN RESULTS FOR"),
        "-q still printed every finding:\n{quiet:.600}"
    );
    assert!(
        quiet.contains("VULNERABILITY SCAN SUMMARY"),
        "-q lost the summary:\n{quiet}"
    );
}

// ---------------------------------------------------------------------------------------
// #58 — --show-fixes
// ---------------------------------------------------------------------------------------

#[test]
fn show_fixes_is_read() {
    let scratch = vulnerable_project("show-fixes");
    let without = stdout(&run_in(scratch.path(), &["src"]));
    let with = stdout(&run_in(scratch.path(), &["src", "--show-fixes"]));
    assert!(!without.contains("Fix:"), "fixes shown without the flag");
    assert!(
        with.contains("Fix:"),
        "--show-fixes was parsed and then ignored:\n{with:.600}"
    );
}

// ---------------------------------------------------------------------------------------
// #60 — --git-diff
// ---------------------------------------------------------------------------------------

#[test]
fn git_diff_works_from_a_subdirectory_and_sees_untracked_files() {
    let scratch = Scratch::new("git-diff");
    let git = |args: &[&str]| {
        let status = Command::new("git")
            .args(args)
            .current_dir(scratch.path())
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.com")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.com")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        match status {
            Ok(status) => status.success(),
            Err(_) => false,
        }
    };
    if !git(&["init", "-q", "-b", "main", "."]) {
        eprintln!("git is not available; skipping");
        return;
    }
    scratch.write("README.md", "seed\n");
    assert!(git(&["add", "."]));
    assert!(git(&["commit", "-qm", "seed"]));

    // An untracked new contract, in a subdirectory.
    scratch.write("contracts/Vault.sol", VULNERABLE);

    // Run from the subdirectory: `Repository::open` required cwd == repo root, so this
    // used to fail with "Failed to open git repository" and exit 10.
    let out = run_in(
        &scratch.path().join("contracts"),
        &[".", "--git-diff", "-f", "json", "-q"],
    );
    assert_ne!(
        exit_code(&out),
        10,
        "--git-diff failed outside the repository root:\n{}",
        stderr(&out)
    );
    let json = parse_json(&stdout(&out));
    assert!(
        total(&json) > 0,
        "an untracked new .sol file was not scanned:\n{}",
        stdout(&out)
    );
    // Paths are relative to the scan target, exactly as in a normal scan.
    for entry in json["results"].as_array().unwrap() {
        let file = entry["file"].as_str().unwrap();
        assert!(
            !Path::new(file).is_absolute(),
            "--git-diff emitted an absolute path: {file}"
        );
    }
}

// ---------------------------------------------------------------------------------------
// #62 — Slither merge
// ---------------------------------------------------------------------------------------

#[test]
fn slither_only_findings_are_merged_once() {
    let scratch = Scratch::new("slither");
    scratch.write("src/A.sol", VULNERABLE);
    scratch.write("src/B.sol", VULNERABLE);
    scratch.write("src/C.sol", VULNERABLE);
    scratch.write(
        "slither.json",
        r#"{
          "success": true,
          "error": null,
          "results": {"detectors": [{
            "check": "arbitrary-send-eth",
            "impact": "High",
            "confidence": "High",
            "description": "Vault.sendTo sends eth to arbitrary user",
            "elements": [{
              "name": "sendTo",
              "source_mapping": {"lines": [99], "filename_relative": "src/B.sol"}
            }]
          }]}
        }"#,
    );

    let out = run_in(
        scratch.path(),
        &["src", "-f", "json", "-q", "--slither-json", "slither.json"],
    );
    let json = parse_json(&stdout(&out));
    let mut per_file = Vec::new();
    for entry in json["results"].as_array().unwrap() {
        let count = entry["vulnerabilities"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|v| {
                v["description"]
                    .as_str()
                    .unwrap_or("")
                    .contains("arbitrary user")
            })
            .count();
        per_file.push((entry["file"].as_str().unwrap().to_string(), count));
    }
    let copies: usize = per_file.iter().map(|(_, n)| n).sum();
    // The document was merged once per scanned file, so this used to be 3.
    assert_eq!(copies, 1, "Slither-only finding duplicated: {per_file:?}");
    let (file, _) = per_file.iter().find(|(_, n)| *n == 1).unwrap();
    assert!(
        file.ends_with("B.sol"),
        "the Slither finding landed in the wrong file: {file}"
    );
}

// ---------------------------------------------------------------------------------------
// #63 / #64 / #65 / #94 — input validation
// ---------------------------------------------------------------------------------------

#[test]
fn include_swc_is_trimmed_and_unknown_ids_are_rejected() {
    let scratch = vulnerable_project("swc");

    // `--include-swc "SWC-107, SWC-115"` is one shell word: the id after the space used
    // to keep its blank and match nothing.
    let out = run_in(
        scratch.path(),
        &[
            "src",
            "-f",
            "json",
            "-q",
            "--include-swc",
            "SWC-107, SWC-115",
        ],
    );
    assert_eq!(total(&parse_json(&stdout(&out))), 2, "{}", stderr(&out));

    // An unknown id used to select nothing at all, so CI passed with 0 findings.
    for bad in ["SWC-999", "FOO-1", "swc107"] {
        let out = run_in(
            scratch.path(),
            &["src", "-f", "json", "-q", "--include-swc", bad],
        );
        assert_eq!(exit_code(&out), 10, "'{bad}' was accepted");
        assert!(
            stderr(&out).contains("not a known weakness id"),
            "{}",
            stderr(&out)
        );
    }
}

#[test]
fn anchored_exclude_patterns_match_the_relative_path() {
    let scratch = Scratch::new("exclude");
    scratch.write("src/Vault.sol", VULNERABLE);
    scratch.write("src/test/Mock.sol", VULNERABLE);

    // `test/**` is what `examples/41swara.toml` ships; it never matched the walked
    // `src/test/Mock.sol`, because only `**/test/**` did.
    let out = run_in(
        scratch.path(),
        &["src", "-f", "json", "-q", "--exclude-pattern", "test/**"],
    );
    let json = parse_json(&stdout(&out));
    for entry in json["results"].as_array().unwrap() {
        assert!(
            !entry["file"].as_str().unwrap().contains("test"),
            "anchored exclude pattern did not match: {entry}"
        );
    }

    // An unparseable glob is fatal, instead of a warning followed by scanning everything.
    let out = run_in(
        scratch.path(),
        &["src", "-f", "json", "-q", "--exclude-pattern", "a[b"],
    );
    assert_eq!(exit_code(&out), 10);
    assert!(
        stderr(&out).contains("invalid exclude pattern"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn export_baseline_to_an_unwritable_path_exits_ten() {
    let scratch = vulnerable_project("export-fail");
    let out = run_in(
        scratch.path(),
        &[
            "src",
            "-f",
            "json",
            "-q",
            "--export-baseline",
            "no-such-dir-41swara/baseline.json",
        ],
    );
    // Used to print an error and exit 0/1, so a CI job "refreshed" a baseline that was
    // never written.
    assert_eq!(exit_code(&out), 10, "{}", stderr(&out));
    assert!(stderr(&out).contains("baseline"), "{}", stderr(&out));
}

#[test]
fn an_unreadable_baseline_marks_the_run_incomplete() {
    let scratch = vulnerable_project("baseline-missing");
    let out = run_in(
        scratch.path(),
        &["src", "-f", "json", "-q", "--baseline", "missing.json"],
    );
    let json = parse_json(&stdout(&out));
    // The findings are still reported (unsuppressed), but the run is not a success: it
    // did not do what it was told.
    assert!(total(&json) > 0);
    assert_eq!(json["scan_complete"], false);
    assert_eq!(exit_code(&out), 10, "{}", stderr(&out));
}

#[test]
fn a_zero_max_file_size_is_rejected() {
    let scratch = vulnerable_project("max-size");
    // `--max-file-size 0` was accepted and then skipped every file with the nonsensical
    // message "0MB exceeds 0MB".
    let out = run_in(scratch.path(), &["src", "-q", "--max-file-size", "0"]);
    assert_ne!(exit_code(&out), 0);
    assert!(
        stderr(&out).contains("not in") || stderr(&out).contains("invalid value"),
        "{}",
        stderr(&out)
    );
}

// ---------------------------------------------------------------------------------------
// #66 — ABI mode
// ---------------------------------------------------------------------------------------

#[test]
fn abi_json_has_the_scan_envelope_and_a_real_exit_code() {
    let scratch = Scratch::new("abi");
    // A Hardhat/Foundry artifact, which used to be rejected outright.
    scratch.write(
        "artifact.json",
        r#"{"contractName":"T","abi":[
            {"type":"receive","stateMutability":"payable"},
            {"type":"constructor","inputs":[],"stateMutability":"nonpayable"},
            {"type":"function","name":"upgradeTo","inputs":[{"name":"impl","type":"address"}],"stateMutability":"nonpayable"},
            {"type":"function","name":"totalSupply","inputs":[],"stateMutability":"view"}
        ]}"#,
    );

    let out = run_in(
        scratch.path(),
        &["artifact.json", "--abi", "-f", "json", "-q"],
    );
    let json = parse_json(&stdout(&out));
    // Was a bare array: no way to tell "clean" from "never ran".
    assert!(json.is_object(), "--abi -f json is not an envelope");
    // The envelope carries the same invariants a source scan guarantees.
    assert_eq!(json["version"].as_str(), Some(env!("CARGO_PKG_VERSION")));
    assert_eq!(json["files_scanned"].as_u64(), Some(1));
    assert_eq!(json["files_discovered"].as_u64(), Some(1));
    assert_eq!(json["files_errored"].as_u64(), Some(0));
    assert_eq!(json["scan_complete"], true);
    assert_eq!(json["errors"].as_array().map(Vec::len), Some(0));
    assert_eq!(json["min_severity_filter"].as_str(), Some("Info"));
    let results = json["results"].as_array().expect("results[]").clone();
    assert_eq!(
        json["files_with_findings"].as_u64(),
        Some(results.len() as u64)
    );
    let counted: u64 = results
        .iter()
        .map(|r| {
            r["vulnerabilities"]
                .as_array()
                .expect("vulnerabilities[]")
                .len() as u64
        })
        .sum();
    assert_eq!(
        total(&json),
        counted,
        "total_vulnerabilities disagrees with results[]"
    );
    assert_eq!(results[0]["file"].as_str(), Some("artifact.json"));
    assert_eq!(json["abi"]["functions"].as_u64(), Some(4));
    assert_eq!(json["abi"]["events"].as_u64(), Some(0));
    assert_eq!(json["abi"]["contract_type"].as_str(), Some("Proxy"));
    // Critical findings used to exit 0 without --fail-on.
    assert!(total(&json) > 0);
    assert_eq!(exit_code(&out), 1, "{}", stdout(&out));

    // `receive`/`constructor` are not nameless payable functions.
    let titles: Vec<String> = json["results"][0]["vulnerabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["title"].as_str().unwrap().to_string())
        .collect();
    assert!(
        !titles.iter().any(|t| t.contains("Payable Function: ''")),
        "{titles:?}"
    );
}

// ---------------------------------------------------------------------------------------
// #68 / #69 — cache location, version info
// ---------------------------------------------------------------------------------------

#[test]
fn the_default_cache_never_lands_in_the_scanned_tree() {
    let scratch = vulnerable_project("cache");
    let out = run_in(scratch.path(), &["src", "-q", "-f", "json", "--cache"]);
    assert!(matches!(exit_code(&out), 0..=3), "{}", stderr(&out));
    assert!(
        !scratch.path().join("src/.41swara_cache").exists(),
        "the cache was written inside the scanned directory"
    );

    // Single-file mode ignored --cache entirely; now the second run is a cache hit and
    // reports the same findings.
    let first = run_in(
        scratch.path(),
        &[
            "src/Vault.sol",
            "-f",
            "json",
            "-q",
            "--cache",
            "--cache-dir",
            "cachedir",
        ],
    );
    let second = run_in(
        scratch.path(),
        &[
            "src/Vault.sol",
            "-f",
            "json",
            "-q",
            "--cache",
            "--cache-dir",
            "cachedir",
        ],
    );
    assert!(scratch.path().join("cachedir").exists(), "no cache written");
    assert_eq!(
        total(&parse_json(&stdout(&first))),
        total(&parse_json(&stdout(&second))),
        "a cached single-file scan reported a different number of findings"
    );
}

#[test]
fn version_output_names_the_product_and_the_real_compiler() {
    let scratch = Scratch::new("version");
    let version = stdout(&run_in(scratch.path(), &["--version"]));
    assert!(
        version.starts_with("41swara "),
        "--version still prints another name: {version}"
    );

    let full = stdout(&run_in(scratch.path(), &["--version-full"]));
    // "Rust Version" was the crate MSRV, not the compiler that built the binary.
    let rust_line = full
        .lines()
        .find(|l| l.starts_with("Rust Version:"))
        .expect("no Rust Version line");
    assert!(
        rust_line.contains("rustc"),
        "Rust Version is not the compiler version: {rust_line}"
    );
    assert!(full.contains("MSRV:"), "the MSRV is no longer reported");
}

// ---------------------------------------------------------------------------------------
// #71 / #73 — JSON and SARIF shape
// ---------------------------------------------------------------------------------------

#[test]
fn directory_scans_report_compiler_info_per_file() {
    let scratch = vulnerable_project("compiler-info");
    let json = parse_json(&stdout(&run_in(
        scratch.path(),
        &["src", "-f", "json", "-q"],
    )));
    let entry = &json["results"][0];
    // Only single-file documents used to carry it.
    assert_eq!(entry["compiler_info"]["version"].as_str(), Some("0.8.20"));
    assert_eq!(entry["compiler_info"]["is_floating"], true);
    assert!(entry["file"].as_str().unwrap().ends_with("Vault.sol"));
}

#[test]
fn sarif_rule_ids_are_stable_and_results_carry_their_own_severity() {
    let scratch = vulnerable_project("sarif");
    let sarif = parse_json(&stdout(&run_in(
        scratch.path(),
        &["src", "-f", "sarif", "-q"],
    )));

    assert!(
        !sarif["$schema"].as_str().unwrap().contains("csprd"),
        "still pointing at the SARIF draft schema"
    );
    let run = &sarif["runs"][0];
    let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
    for rule in rules {
        let id = rule["id"].as_str().unwrap();
        // `41S-{:?}` of a category produced ids like `41S-GasOptimization`, colliding
        // with the real 41S-0xx namespace.
        if let Some(rest) = id.strip_prefix("41S-") {
            assert!(
                rest.chars().all(|c| c.is_ascii_digit()),
                "fabricated 41S id: {id}"
            );
        }
        // The rule is named after its category, not after the first finding's function.
        assert!(
            !rule["name"].as_str().unwrap().contains(" in "),
            "rule name copied from a finding title: {}",
            rule["name"]
        );
    }

    for result in run["results"].as_array().unwrap() {
        assert!(
            result["properties"]["security-severity"].is_string(),
            "no per-result security-severity: {result}"
        );
        assert!(
            result["partialFingerprints"]["primaryLocationLineHash"].is_string(),
            "no partialFingerprints: {result}"
        );
        let index = result["ruleIndex"].as_u64().expect("ruleIndex") as usize;
        assert_eq!(
            rules[index]["id"], result["ruleId"],
            "ruleIndex does not point at its rule"
        );
    }
}

// ---------------------------------------------------------------------------------------
// #74 / #93 — argument validation
// ---------------------------------------------------------------------------------------

#[test]
fn a_negative_ai_cost_cap_is_rejected() {
    let scratch = vulnerable_project("ai-cost");
    // `.max(0.0)` turned `-5` into 0.0, which *means uncapped*.
    let out = run_in(scratch.path(), &["src", "-q", "--ai-max-cost", "-5"]);
    assert_eq!(exit_code(&out), 10);
    assert!(stderr(&out).contains("--ai-max-cost"), "{}", stderr(&out));
}

/// Protocol-scope flags configure `--ai --ai-deep`; anywhere else they would silently do
/// nothing. All of these fail validation before an AI session exists, so no key is read
/// and nothing is contacted.
#[test]
fn protocol_scope_flags_are_rejected_where_they_would_do_nothing() {
    let scratch = vulnerable_project("ai-scope");
    for (args, needle) in [
        (&["--ai-scope", "protocol"][..], "--ai-scope protocol"),
        (
            &["--ai", "--ai-scope", "protocol"][..],
            "--ai-scope protocol",
        ),
        (
            &["--ai", "--ai-deep", "--ai-rounds", "3"][..],
            "--ai-rounds",
        ),
        (
            &["--ai", "--ai-deep", "--ai-no-context"][..],
            "--ai-no-context",
        ),
    ] {
        let mut argv = vec!["src", "-q"];
        argv.extend_from_slice(args);
        let out = run_in(scratch.path(), &argv);
        assert_eq!(exit_code(&out), 10, "{argv:?}: {}", stderr(&out));
        assert!(stderr(&out).contains(needle), "{argv:?}: {}", stderr(&out));
    }
    // Out-of-range round counts are refused by the parser itself.
    let out = run_in(
        scratch.path(),
        &[
            "src",
            "-q",
            "--ai",
            "--ai-deep",
            "--ai-scope",
            "protocol",
            "--ai-rounds",
            "11",
        ],
    );
    assert_ne!(exit_code(&out), 0);
    assert!(stderr(&out).contains("--ai-rounds"), "{}", stderr(&out));
}

#[test]
fn the_hidden_legacy_no_op_flags_say_so() {
    let scratch = vulnerable_project("legacy-flags");
    for flag in ["--eip-analysis", "--strict-filter"] {
        let out = run_in(scratch.path(), &["src", "-q", flag]);
        assert!(
            stderr(&out).contains("is a no-op"),
            "{flag} is still silently accepted:\n{}",
            stderr(&out)
        );
    }
    // ... and `--about` no longer advertises them as features.
    let about = stdout(&run_in(scratch.path(), &["--about"]));
    assert!(!about.contains("--eip-analysis"), "{about:.2000}");
    assert!(!about.contains("--strict-filter"));
}

// ---------------------------------------------------------------------------------------
// #67 — --fetch failures are scan errors, not "medium findings"
// ---------------------------------------------------------------------------------------

#[test]
fn fetch_failures_exit_with_the_scan_error_code() {
    let scratch = Scratch::new("fetch");
    // Both of these fail before any network I/O: an unknown chain name and a malformed
    // address are rejected by the argument parsing in `onchain`.
    for args in [
        vec![
            "--fetch",
            "0x0000000000000000000000000000000000000001",
            "--chain",
            "nope",
        ],
        vec!["--fetch", "not-an-address"],
    ] {
        let out = run_in(scratch.path(), &args);
        // 2 used to be the code, which also means "medium-severity findings".
        assert_eq!(exit_code(&out), 10, "{args:?}\n{}", stderr(&out));
    }
}

// ---------------------------------------------------------------------------------------
// #79 — project analysis
// ---------------------------------------------------------------------------------------

/// `--project-analysis` rendered its report BEFORE applying the reporting filters, and then
/// applied them only to a clone that fed the exit code. So `--min-severity critical`
/// printed every Low and Info the scan had found, and the hotspots, risk score and critical
/// paths were all computed over findings the same command had just excluded.
#[test]
fn project_analysis_report_honours_min_severity() {
    let scratch = Scratch::new("project_filter");
    scratch.write("src/Vault.sol", VULNERABLE);

    let unfiltered = stdout(&run_in(scratch.path(), &["src", "--project-analysis"]));
    let filtered = stdout(&run_in(
        scratch.path(),
        &["src", "--project-analysis", "--min-severity", "critical"],
    ));

    let count = |text: &str| -> usize {
        text.lines()
            .find_map(|l| {
                l.split("Total Vulnerabilities:")
                    .nth(1)
                    .and_then(|rest| rest.split_whitespace().next())
                    .and_then(|n| n.parse::<usize>().ok())
            })
            .unwrap_or_else(|| panic!("no vulnerability total in:\n{text}"))
    };

    let all = count(&unfiltered);
    let critical_only = count(&filtered);
    assert!(all > 0, "the fixture must produce findings:\n{unfiltered}");
    assert!(
        critical_only < all,
        "`--min-severity critical` must reach the printed report: {all} -> {critical_only}\n{filtered}"
    );
}

#[test]
fn project_analysis_honours_excludes_and_is_deterministic() {
    let scratch = Scratch::new("project");
    scratch.write("src/Vault.sol", VULNERABLE);
    scratch.write("src/lib/Vendored.sol", VULNERABLE);
    // A NatSpec comment mentioning "contract" used to name the contract after a word in
    // the prose.
    scratch.write(
        "src/Doc.sol",
        "// This contract handles the lifecycle\npragma solidity 0.8.20;\ncontract Documented { uint256 x; }\n",
    );

    let first = stdout(&run_in(
        scratch.path(),
        &[
            "src",
            "--project-analysis",
            "--exclude-pattern",
            "**/lib/**",
        ],
    ));
    let second = stdout(&run_in(
        scratch.path(),
        &[
            "src",
            "--project-analysis",
            "--exclude-pattern",
            "**/lib/**",
        ],
    ));
    assert_eq!(
        first, second,
        "--project-analysis output is not deterministic"
    );
    assert!(
        !first.contains("Vendored.sol"),
        "--project-analysis ignored --exclude-pattern:\n{first}"
    );
    assert!(
        !first.contains("handles"),
        "a contract was named after comment prose:\n{first}"
    );
}

// ---------------------------------------------------------------------------------------
// Doc drift — the man page is generated from --help, so it cannot fall behind again
// ---------------------------------------------------------------------------------------

#[test]
fn the_man_page_documents_every_option() {
    let scratch = Scratch::new("man");
    let help = stdout(&run_in(scratch.path(), &["--help"]));
    let man = fs::read_to_string(repo_root().join("man/41.1")).expect("man/41.1");

    // Only the flag column of the Options: block, so words like "--audit)" inside a
    // description are not mistaken for options.
    let mut missing = Vec::new();
    for line in help.lines() {
        let trimmed = line.trim_start();
        if !line.starts_with(' ') || !trimmed.starts_with('-') {
            continue;
        }
        for word in trimmed.split_whitespace() {
            let flag = word.trim_end_matches(',');
            if !flag.starts_with("--") {
                break; // past the flag column: the description starts here
            }
            // roff escapes every hyphen of a flag name.
            let escaped = flag.replace('-', "\\-");
            if !man.contains(&escaped) {
                missing.push(flag.to_string());
            }
        }
    }
    missing.sort();
    missing.dedup();
    assert!(
        missing.is_empty(),
        "man/41.1 is missing {} option(s): {:?}\nRun: python3 scripts/gen_man.py",
        missing.len(),
        missing
    );

    // The header carries the crate version, not a hand-written one.
    let version = env!("CARGO_PKG_VERSION");
    assert!(
        man.contains(&format!("41Swara v{version}")),
        "man page header version is stale"
    );
    // The exit-status table documents every code the binary can return.
    for code in ["\n.B 0\n", "\n.B 1\n", "\n.B 2\n", "\n.B 3\n", "\n.B 10\n"] {
        assert!(man.contains(code), "exit status {code:?} is undocumented");
    }
}

#[test]
fn the_shipped_example_config_uses_patterns_that_actually_match() {
    let scratch = Scratch::new("example-config");
    scratch.write("src/Vault.sol", VULNERABLE);
    scratch.write("src/test/Mock.sol", VULNERABLE);
    let example = fs::read_to_string(repo_root().join("examples/41swara.toml")).expect("example");
    scratch.write(".41swara.toml", &example);

    let out = run_in(scratch.path(), &["src", "-f", "json", "-q"]);
    let json = parse_json(&stdout(&out));
    for entry in json["results"].as_array().unwrap() {
        assert!(
            !entry["file"].as_str().unwrap().contains("/test/"),
            "the shipped config's exclude list still matches nothing: {entry}"
        );
    }
}

// ---------------------------------------------------------------------------------------
// 2026-09-20 follow-up audit — path matching, the PoC directory, coloured files
// ---------------------------------------------------------------------------------------

/// A Slither finding is attributed by whole path components, not by string suffix.
///
/// Slither reports `Vault.sol`; the scan contains `src/MyVault.sol` *and* `src/Vault.sol`.
/// `"src/MyVault.sol".ends_with("Vault.sol")` is true, so the Slither-only finding (and
/// the cross-tool confidence boost) used to land on `MyVault.sol` — the first file that
/// happened to match.
#[test]
fn a_slither_finding_is_not_attributed_by_filename_suffix() {
    let scratch = Scratch::new("slither-suffix");
    // MyVault.sol sorts first, so a suffix match claims it before Vault.sol is reached.
    scratch.write(
        "src/MyVault.sol",
        VULNERABLE.replace("contract Vault", "contract MyVault"),
    );
    scratch.write("src/Vault.sol", VULNERABLE);
    scratch.write(
        "slither.json",
        r#"{
          "success": true,
          "error": null,
          "results": {"detectors": [{
            "check": "arbitrary-send-eth",
            "impact": "High",
            "confidence": "High",
            "description": "Vault.sendTo sends eth to arbitrary user",
            "elements": [{
              "name": "sendTo",
              "source_mapping": {"lines": [7], "filename_relative": "Vault.sol"}
            }]
          }]}
        }"#,
    );

    let out = run_in(
        scratch.path(),
        &["src", "-f", "json", "-q", "--slither-json", "slither.json"],
    );
    let json = parse_json(&stdout(&out));
    let mut landed = Vec::new();
    for entry in json["results"].as_array().unwrap() {
        for v in entry["vulnerabilities"].as_array().unwrap() {
            if v["description"]
                .as_str()
                .unwrap_or("")
                .contains("arbitrary user")
            {
                landed.push(entry["file"].as_str().unwrap().to_string());
            }
        }
    }
    assert_eq!(
        landed.len(),
        1,
        "Slither-only finding duplicated: {landed:?}"
    );
    assert!(
        landed[0].replace('\\', "/").ends_with("/Vault.sol"),
        "the Slither finding landed in the wrong file: {}",
        landed[0]
    );
}

/// The default `--generate-poc` invocation works twice, and never pollutes the scan.
///
/// Run 1 used to write into the scanned tree (the guard fell open because the output
/// directory did not exist yet and could not be canonicalised); run 2 of the identical
/// command then aborted with EXIT_SCAN_ERROR because it *did* exist.
#[test]
fn the_default_poc_directory_survives_a_second_run_and_is_never_scanned() {
    let scratch = Scratch::new("poc-default");
    scratch.write("Vault.sol", VULNERABLE);

    for run in 1..=2 {
        let out = run_in(scratch.path(), &[".", "-q", "-f", "json", "--generate-poc"]);
        assert!(
            matches!(exit_code(&out), 0..=3),
            "run {run} failed: {}",
            stderr(&out)
        );
        assert!(
            !stderr(&out).contains("Pick a directory outside it"),
            "run {run} refused its own default output directory: {}",
            stderr(&out)
        );
    }

    let generated: Vec<PathBuf> = fs::read_dir(scratch.path().join("41swara-poc"))
        .expect("default PoC directory")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.to_string_lossy().ends_with(".t.sol"))
        .collect();
    assert!(!generated.is_empty(), "no PoC was written");

    // And the next scan of the same tree does not pick them up as sources.
    let json = parse_json(&stdout(&run_in(scratch.path(), &[".", "-f", "json", "-q"])));
    assert_eq!(
        json["files_discovered"].as_u64().unwrap(),
        1,
        "generated PoCs were discovered as sources: {json}"
    );
    assert_eq!(
        json["files_excluded"].as_u64().unwrap(),
        generated.len() as u64,
        "excluded PoCs were not reported: {json}"
    );
}

/// An explicit `--poc-out` inside the scanned tree is still refused, existing or not.
#[test]
fn an_explicit_poc_out_inside_the_tree_is_refused_on_the_first_run() {
    let scratch = Scratch::new("poc-inside");
    scratch.write("Vault.sol", VULNERABLE);

    let out = run_in(
        scratch.path(),
        &[
            ".",
            "-q",
            "-f",
            "json",
            "--generate-poc",
            "--poc-out",
            "pocs",
        ],
    );
    assert_eq!(exit_code(&out), 10, "{}", stderr(&out));
    assert!(
        stderr(&out).contains("inside the scanned tree"),
        "{}",
        stderr(&out)
    );
    assert!(
        !scratch.path().join("pocs").exists(),
        "tests were written into the scanned tree anyway"
    );
}

/// Hand-written `test/poc/` sources are scanned, and a fully excluded scan says so.
///
/// `**/test/poc/**` used to be excluded unconditionally, so a repo whose only source is
/// `test/poc/Exploit.sol` reported `files_discovered: 0, scan_complete: true`, exit 0 — a
/// silently empty scan indistinguishable from a clean one.
#[test]
fn hand_written_test_poc_sources_are_scanned_and_exclusions_are_visible() {
    let scratch = Scratch::new("test-poc");
    scratch.write("test/poc/Exploit.sol", VULNERABLE);

    let out = run_in(scratch.path(), &[".", "-f", "json", "-q"]);
    let json = parse_json(&stdout(&out));
    assert_eq!(
        json["files_discovered"].as_u64().unwrap(),
        1,
        "a hand-written test/poc source was silently excluded: {json}"
    );
    assert!(total(&json) > 0, "nothing was reported: {json}");

    // When an exclude pattern *is* what emptied the scan, the run says so instead of
    // looking clean.
    let excluded = run_in(
        scratch.path(),
        &[".", "-f", "json", "-q", "--exclude-pattern", "**/poc/**"],
    );
    let json = parse_json(&stdout(&excluded));
    assert_eq!(json["files_discovered"].as_u64().unwrap(), 0);
    assert_eq!(
        json["files_excluded"].as_u64().unwrap(),
        1,
        "an empty scan did not report why it was empty: {json}"
    );
}

/// `--project-analysis` impact is a path-component match, not a string suffix.
///
/// `Other.sol` imports `./mocks/MyToken.sol`; it is not an importer of `src/Token.sol`,
/// so it must not appear in `Token.sol`'s critical paths.
#[test]
fn project_analysis_impact_does_not_match_on_a_filename_suffix() {
    let scratch = Scratch::new("project-impact");
    scratch.write("src/Token.sol", VULNERABLE);
    scratch.write(
        "src/mocks/MyToken.sol",
        "// SPDX-License-Identifier: MIT\npragma solidity 0.8.20;\ncontract MyToken { uint256 public z; }\n",
    );
    scratch.write(
        "src/Other.sol",
        "// SPDX-License-Identifier: MIT\npragma solidity 0.8.20;\nimport \"./mocks/MyToken.sol\";\ncontract Other { uint256 public w; }\n",
    );
    // The positive control: this one really does import the vulnerable file.
    scratch.write(
        "src/Real.sol",
        "// SPDX-License-Identifier: MIT\npragma solidity 0.8.20;\nimport \"./Token.sol\";\ncontract Real { uint256 public v; }\n",
    );

    let out = run_in(
        scratch.path(),
        &[".", "--project-analysis", "-q", "-o", "report.txt"],
    );
    assert!(matches!(exit_code(&out), 0..=3), "{}", stderr(&out));
    let report = scratch.read("report.txt");
    // Only the "Critical Vulnerability Paths" section: every file is named in the
    // hotspots list whether or not it imports anything.
    let paths = report
        .split("Critical Vulnerability Paths")
        .nth(1)
        .map(|tail| tail.split("Contract Dependencies").next().unwrap_or(tail))
        .unwrap_or_default()
        .to_string();
    assert!(
        paths.contains("Real.sol"),
        "a real importer dropped out of the critical paths:\n{report}"
    );
    assert!(
        !paths.contains("Other.sol"),
        "a file importing ./mocks/MyToken.sol was counted as an importer of Token.sol:\n{report}"
    );
}

/// A report written to `--output` is plain text even when the terminal wants colour.
#[test]
fn text_reports_written_to_a_file_are_never_ansi_coloured() {
    let scratch = Scratch::new("colour-output");
    scratch.write("src/Vault.sol", VULNERABLE);
    scratch.write(
        "abi.json",
        r#"[{"type":"function","name":"withdrawAll","inputs":[],"outputs":[],"stateMutability":"nonpayable"},
            {"type":"function","name":"selfdestruct","inputs":[],"outputs":[],"stateMutability":"nonpayable"}]"#,
    );

    for args in [
        vec![".", "--project-analysis", "-q", "-o", "project.txt"],
        vec!["--abi", "abi.json", "-q", "-o", "abi.txt"],
    ] {
        let name = args.last().unwrap().to_string();
        let out = run_in_colour(scratch.path(), &args);
        assert!(matches!(exit_code(&out), 0..=3), "{}", stderr(&out));
        let written = scratch.read(&name);
        assert!(!written.is_empty(), "{name} is empty");
        assert!(
            !written.contains('\u{1b}'),
            "{name} contains ANSI escape sequences: {:?}",
            &written[..written.len().min(120)]
        );
    }

    // The terminal still gets its colour.
    let terminal = run_in_colour(scratch.path(), &[".", "--project-analysis", "-q"]);
    assert!(
        stdout(&terminal).contains('\u{1b}'),
        "terminal output lost its colour"
    );
}

// ---------------------------------------------------------------------------------------
// SecondSwap triage — pragma-level findings repeated once per file
// ---------------------------------------------------------------------------------------

/// A directory scan listed Floating Pragma / PUSH0 / compiler advisories once per file
/// (5x each on the 5-file SecondSwap tree). The terminal and Markdown reports now show
/// each such file-level finding once with the files it affects; JSON keeps one finding per
/// file, because machine consumers and the corpus baseline depend on that.
#[test]
fn repeated_pragma_findings_are_grouped_in_text_and_markdown_but_not_json() {
    let scratch = Scratch::new("grouped-pragma");
    let vault = VULNERABLE;
    scratch.write("src/Vault.sol", vault);
    scratch.write(
        "src/Vault2.sol",
        vault.replace("contract Vault", "contract Vault2"),
    );

    let text = stdout(&run_in(scratch.path(), &["src", "-o", "report.md"]));
    assert_eq!(
        text.matches("Floating Pragma [Line").count(),
        0,
        "Floating Pragma is still printed per file:\n{text}"
    );
    assert!(
        text.contains("REPEATED ACROSS FILES") && text.contains("Floating Pragma [2 files]"),
        "no grouped entry:\n{text}"
    );
    // Findings on code are never grouped: each file keeps its own reentrancy finding.
    assert_eq!(text.matches("SCAN RESULTS FOR").count(), 2, "{text}");

    let markdown = scratch.read("report.md");
    assert!(
        markdown.contains("File-Level Findings Repeated Across Files"),
        "markdown lost the grouped section:\n{markdown:.800}"
    );
    assert_eq!(
        markdown.matches("Floating Pragma").count(),
        1,
        "markdown repeats Floating Pragma:\n{markdown}"
    );

    let json = parse_json(&stdout(&run_in(
        scratch.path(),
        &["src", "--format", "json"],
    )));
    let per_file: usize = json["results"]
        .as_array()
        .expect("results")
        .iter()
        .map(|r| {
            r["vulnerabilities"]
                .as_array()
                .expect("vulnerabilities")
                .iter()
                .filter(|v| v["title"] == "Floating Pragma")
                .count()
        })
        .sum();
    assert_eq!(per_file, 2, "JSON must keep one Floating Pragma per file");
}
