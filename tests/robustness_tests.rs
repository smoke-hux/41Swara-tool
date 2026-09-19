//! Robustness regression tests.
//!
//! The scanner must never crash, hang, or emit wrong-format / misleading output, whatever
//! it is pointed at. Every test here pins a defect that was reproduced by experiment.
//! Inputs are created in a private directory under `std::env::temp_dir()` and removed
//! afterwards; the binary is always run with that directory as its working directory so
//! the auto-saved `reports/` never lands in the repository.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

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

const CLEAN: &str = "// SPDX-License-Identifier: MIT\npragma solidity 0.8.20;\n\ninterface IClean {\n    function ping() external view returns (uint256);\n}\n";

fn scanner_bin() -> PathBuf {
    option_env!("CARGO_BIN_EXE_41swara")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("target/debug/41swara"))
}

/// A private scratch directory that is removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "41swara-robustness-{}-{}-{}",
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
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Run the scanner with `cwd` as working directory. Fails the test instead of hanging
/// forever if the process does not finish.
fn run_in(cwd: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut command = Command::new(scanner_bin());
    command
        .args(args)
        .arg("--no-color")
        .current_dir(cwd)
        .env_remove("SWARA_TEST_INJECT_PANIC")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, value) in env {
        command.env(key, value);
    }
    let mut child = command.spawn().expect("spawn scanner");

    // Drain the pipes on threads so a large report cannot dead-lock against the wait below.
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

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).to_string()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).to_string()
}

fn exit_code(output: &Output) -> i32 {
    output
        .status
        .code()
        .expect("scanner was killed by a signal")
}

fn assert_no_crash(output: &Output) {
    let err = stderr(output);
    assert!(
        !err.contains("panicked at") && exit_code(output) != 101,
        "scanner panicked:\n{err}"
    );
}

fn parse_json(text: &str) -> serde_json::Value {
    serde_json::from_str(text)
        .unwrap_or_else(|e| panic!("not valid JSON ({e}):\n{}", &text[..text.len().min(400)]))
}

fn total(json: &serde_json::Value) -> u64 {
    json["total_vulnerabilities"].as_u64().expect("total")
}

// ---------------------------------------------------------------------------------------
// --output must honour --format
// ---------------------------------------------------------------------------------------

#[test]
fn output_flag_honours_format_for_directory_scans() {
    let scratch = Scratch::new("out-dir");
    scratch.write("src/Vault.sol", VULNERABLE);

    // json: used to receive the Markdown report regardless of --format.
    let out = run_in(
        scratch.path(),
        &["src", "-f", "json", "-q", "-o", "out.json"],
        &[],
    );
    assert_no_crash(&out);
    let json = parse_json(&fs::read_to_string(scratch.path().join("out.json")).unwrap());
    assert!(total(&json) > 0 && json["results"].is_array());
    assert!(
        stdout(&out).trim().is_empty(),
        "-o must replace stdout, not duplicate it"
    );

    let out = run_in(
        scratch.path(),
        &["src", "-f", "sarif", "-q", "-o", "out.sarif"],
        &[],
    );
    assert_no_crash(&out);
    let sarif = parse_json(&fs::read_to_string(scratch.path().join("out.sarif")).unwrap());
    assert_eq!(sarif["version"], "2.1.0");
    assert!(!sarif["runs"][0]["results"].as_array().unwrap().is_empty());

    // text: the file form of the text report is still the Markdown report.
    let out = run_in(scratch.path(), &["src", "-q", "-o", "out.md"], &[]);
    assert_no_crash(&out);
    let markdown = fs::read_to_string(scratch.path().join("out.md")).unwrap();
    assert!(
        markdown.starts_with("# 41Swara"),
        "{}",
        &markdown[..60.min(markdown.len())]
    );
}

#[test]
fn machine_formats_do_not_auto_save_a_markdown_report() {
    // `-f json > out.json` in CI used to leave `reports/41swara_report_*.md` in the working
    // directory on every run (and `cargo test` littered ~300 of them). Only the text
    // format auto-saves its Markdown form.
    let scratch = Scratch::new("no-autosave");
    scratch.write("src/Vault.sol", VULNERABLE);
    for (format, target) in [("json", "src"), ("sarif", "src"), ("json", "src/Vault.sol")] {
        let out = run_in(scratch.path(), &[target, "-f", format, "-q"], &[]);
        assert_no_crash(&out);
        let document = parse_json(&stdout(&out));
        let reported = if format == "sarif" {
            document["runs"][0]["results"]
                .as_array()
                .map_or(0, Vec::len) as u64
        } else {
            total(&document)
        };
        assert!(reported > 0, "-f {format} on {target} reported nothing");
        assert!(
            !scratch.path().join("reports").exists(),
            "-f {format} on {target} auto-saved a report"
        );
    }
    let out = run_in(scratch.path(), &["src", "-q"], &[]);
    assert_no_crash(&out);
    let reports: Vec<_> = fs::read_dir(scratch.path().join("reports"))
        .expect("text format still auto-saves under reports/")
        .flatten()
        .collect();
    assert_eq!(reports.len(), 1);
}

#[test]
fn output_flag_honours_format_for_single_file_scans() {
    let scratch = Scratch::new("out-file");
    scratch.write("Vault.sol", VULNERABLE);

    let out = run_in(
        scratch.path(),
        &["Vault.sol", "-f", "json", "-q", "-o", "one.json"],
        &[],
    );
    assert_no_crash(&out);
    let json = parse_json(&fs::read_to_string(scratch.path().join("one.json")).unwrap());
    assert!(total(&json) > 0);
    assert!(
        json["compiler_info"].is_object(),
        "single-file JSON keeps compiler_info"
    );
}

#[test]
fn unwritable_output_path_fails_the_run_with_the_error_code() {
    let scratch = Scratch::new("out-bad");
    scratch.write("Vault.sol", VULNERABLE);
    let out = run_in(
        scratch.path(),
        &[
            "Vault.sol",
            "-f",
            "json",
            "-q",
            "-o",
            "no/such/dir/out.json",
        ],
        &[],
    );
    assert_no_crash(&out);
    assert_eq!(exit_code(&out), 10, "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("Failed to write"));
}

// ---------------------------------------------------------------------------------------
// Reports state the real version and the real file counts
// ---------------------------------------------------------------------------------------

#[test]
fn markdown_report_states_the_real_scanner_version_and_file_counts() {
    let scratch = Scratch::new("version");
    scratch.write("src/Vault.sol", VULNERABLE);
    scratch.write("src/IClean.sol", CLEAN);

    let out = run_in(scratch.path(), &["src", "-q", "-o", "report.md"], &[]);
    assert_no_crash(&out);
    let markdown = fs::read_to_string(scratch.path().join("report.md")).unwrap();
    let version = env!("CARGO_PKG_VERSION");
    assert!(
        markdown.contains(&format!("**Scanner Version**: {version}")),
        "{markdown}"
    );
    assert!(markdown.contains(&format!("Scanner v{version}")));
    assert!(!markdown.contains("0.8.1"), "stale hard-coded version");
    // "Files Scanned" used to be the number of files *with findings*.
    assert!(markdown.contains("**Files Scanned**: 2"), "{markdown}");
    assert!(markdown.contains("**Files With Findings**: 1"));
}

#[test]
fn files_scanned_counts_clean_files_and_results_only_list_files_with_findings() {
    let scratch = Scratch::new("counts");
    scratch.write("src/Vault.sol", VULNERABLE);
    scratch.write("src/IClean.sol", CLEAN);
    scratch.write("src/nested/IClean2.sol", CLEAN);

    let out = run_in(scratch.path(), &["src", "-f", "json", "-q"], &[]);
    assert_no_crash(&out);
    let json = parse_json(&stdout(&out));
    assert_eq!(json["files_discovered"], 3);
    assert_eq!(json["files_scanned"], 3);
    assert_eq!(json["files_with_findings"], 1);
    assert_eq!(json["results"].as_array().unwrap().len(), 1);
    assert_eq!(json["files_errored"], 0);
    assert_eq!(json["scan_complete"], true);
    assert!(json["errors"].as_array().unwrap().is_empty());
}

// ---------------------------------------------------------------------------------------
// Files that cannot be scanned are visible, and fail the gate
// ---------------------------------------------------------------------------------------

#[test]
fn unscannable_file_is_reported_and_fails_the_gate_instead_of_vanishing() {
    let scratch = Scratch::new("skipped");
    scratch.write("src/IClean.sol", CLEAN);
    let mut binary: Vec<u8> = (0u8..=255).collect();
    binary.extend_from_slice(&[0xff, 0xfe, 0x00, 0x00]);
    scratch.write("src/Blob.sol", binary);

    for extra in [&[][..], &["--fail-on", "critical"][..]] {
        let mut args = vec!["src", "-f", "json", "-q"];
        args.extend_from_slice(extra);
        let out = run_in(scratch.path(), &args, &[]);
        assert_no_crash(&out);
        // Previously: exit 0 under --fail-on, files_scanned 2, and not a word on stderr.
        assert_eq!(
            exit_code(&out),
            10,
            "args {args:?}: a partial scan must not pass"
        );
        let json = parse_json(&stdout(&out));
        assert_eq!(json["files_discovered"], 2);
        assert_eq!(json["files_scanned"], 1);
        assert_eq!(json["files_errored"], 1);
        assert_eq!(json["scan_complete"], false);
        let error = &json["errors"][0];
        assert!(error["file"].as_str().unwrap().ends_with("Blob.sol"));
        assert_eq!(error["kind"], "skipped");
        assert!(stderr(&out).contains("Not scanned"), "{}", stderr(&out));
        assert!(stderr(&out).contains("1 of 2 files could not be scanned"));
    }

    // SARIF carries the same information as an unsuccessful invocation.
    let out = run_in(scratch.path(), &["src", "-f", "sarif", "-q"], &[]);
    let sarif = parse_json(&stdout(&out));
    let invocation = &sarif["runs"][0]["invocations"][0];
    assert_eq!(invocation["executionSuccessful"], false);
    assert_eq!(
        invocation["toolExecutionNotifications"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn single_unscannable_file_yields_error_document_not_empty_stdout() {
    let scratch = Scratch::new("single-bad");
    scratch.write("Blob.sol", [0u8, 159, 146, 150, 0, 0, 1, 2]);
    let out = run_in(scratch.path(), &["Blob.sol", "-f", "json", "-q"], &[]);
    assert_no_crash(&out);
    assert_eq!(exit_code(&out), 10);
    let json = parse_json(&stdout(&out));
    assert_eq!(json["scan_complete"], false);
    assert_eq!(json["files_scanned"], 0);
    assert_eq!(json["errors"].as_array().unwrap().len(), 1);
}

#[test]
fn analyzer_panic_is_contained_to_the_one_file() {
    let scratch = Scratch::new("panic");
    scratch.write("src/Vault.sol", VULNERABLE);
    scratch.write("src/IClean.sol", CLEAN);
    scratch.write("src/Boom.sol", VULNERABLE);
    let inject = [("SWARA_TEST_INJECT_PANIC", "Boom.sol")];

    let out = run_in(scratch.path(), &["src", "-f", "json", "-q"], &inject);
    let json = parse_json(&stdout(&out));
    assert_ne!(
        exit_code(&out),
        101,
        "the panic must not take the process down"
    );
    assert_ne!(exit_code(&out), 0);
    assert_eq!(json["files_scanned"], 2);
    assert_eq!(json["errors"][0]["kind"], "panic");
    assert!(json["errors"][0]["file"]
        .as_str()
        .unwrap()
        .ends_with("Boom.sol"));
    let files: Vec<&str> = json["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["file"].as_str().unwrap())
        .collect();
    assert!(
        files.iter().any(|f| f.ends_with("Vault.sol")),
        "other files keep their findings: {files:?}"
    );

    // A scan whose only problem is the crashed file must still not exit 0.
    fs::remove_file(scratch.path().join("src/Vault.sol")).unwrap();
    let out = run_in(
        scratch.path(),
        &["src", "-q", "--fail-on", "critical"],
        &inject,
    );
    assert_eq!(exit_code(&out), 10);

    // Single-file mode too.
    let out = run_in(
        scratch.path(),
        &["src/Boom.sol", "-f", "json", "-q"],
        &inject,
    );
    assert_eq!(exit_code(&out), 10);
    assert_eq!(parse_json(&stdout(&out))["errors"][0]["kind"], "panic");
}

// ---------------------------------------------------------------------------------------
// Encodings and line endings
// ---------------------------------------------------------------------------------------

#[test]
fn stray_non_utf8_byte_does_not_make_the_scanner_skip_the_contract() {
    let scratch = Scratch::new("latin1");
    let mut source = b"// caf\xe9 - Latin-1 byte in a comment\n".to_vec();
    source.extend_from_slice(VULNERABLE.as_bytes());
    scratch.write("Vault.sol", source);
    scratch.write("Reference.sol", VULNERABLE);

    let out = run_in(scratch.path(), &["Vault.sol", "-f", "json", "-q"], &[]);
    assert_no_crash(&out);
    let reference = run_in(scratch.path(), &["Reference.sol", "-f", "json", "-q"], &[]);
    assert_eq!(
        total(&parse_json(&stdout(&out))),
        total(&parse_json(&stdout(&reference))),
        "same findings as the clean-encoded file"
    );
    assert!(stderr(&out).contains("not valid UTF-8"));
}

#[test]
fn decode_source_normalises_bom_and_lone_cr_and_rejects_binaries() {
    use solidity_scanner::parser::decode_source;

    let (text, lossy) = decode_source(b"\xef\xbb\xbfpragma solidity ^0.8.0;\n").unwrap();
    assert!(text.starts_with("pragma"), "BOM must be stripped");
    assert!(!lossy);

    let (text, _) = decode_source(b"a // c\rb\r\nc\r").unwrap();
    assert_eq!(
        text, "a // c\nb\r\nc\n",
        "lone CR becomes LF, CRLF is untouched"
    );

    let (text, lossy) = decode_source(b"uint x; // \xe9\n").unwrap();
    assert!(lossy && text.contains('\u{FFFD}'));

    assert!(decode_source(b"\xff\xfec\x00o\x00n\x00").is_err(), "UTF-16");
    assert!(
        decode_source(&[0x7f, b'E', b'L', b'F', 0, 0, 0, 0xff]).is_err(),
        "binary"
    );
    assert!(decode_source(&[0xff; 64]).is_err(), "undecodable");
    assert_eq!(decode_source(b"").unwrap().0, "", "empty file is fine");
}

#[test]
fn classic_mac_line_endings_find_the_same_issues_as_unix_ones() {
    let scratch = Scratch::new("cr");
    scratch.write("Unix.sol", VULNERABLE);
    scratch.write("Mac.sol", VULNERABLE.replace('\n', "\r"));
    scratch.write("Dos.sol", VULNERABLE.replace('\n', "\r\n"));

    let count = |file: &str| {
        let out = run_in(scratch.path(), &[file, "-f", "json", "-q"], &[]);
        assert_no_crash(&out);
        total(&parse_json(&stdout(&out)))
    };
    let unix = count("Unix.sol");
    assert!(unix > 0);
    // Used to be 2 vs 6: a lone-CR file was one line, swallowed by its first `//` comment.
    assert_eq!(count("Mac.sol"), unix);
    assert_eq!(count("Dos.sol"), unix);
}

#[test]
fn hostile_inputs_never_crash_the_scanner() {
    let scratch = Scratch::new("hostile");
    let emoji_line = format!(
        "contract L {{ function f(address t) external {{ (bool ok,) = t.call{{value: 1}}(\"{}\"); /* {} */ }} }}\n",
        "🚀".repeat(90),
        "漢".repeat(130)
    );
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty.sol", Vec::new()),
        ("comments.sol", b"// only\n/* comments */\n".to_vec()),
        ("open.sol", VULNERABLE.replace("}\n}\n", "\n").into_bytes()),
        ("close.sol", format!("{VULNERABLE}}}}}}}}}\n)\n]\n").into_bytes()),
        ("string.sol", VULNERABLE.replace("\"insufficient\"", "\"insufficient").into_bytes()),
        ("comment.sol", VULNERABLE.replace("function kill", "/* open\n function kill").into_bytes()),
        ("eof1.sol", b"contract C { function".to_vec()),
        ("eof2.sol", b"pragma solidity ^0.8.0;\ncontract C {\n    function f(uint a".to_vec()),
        ("pragma1.sol", b"pragma solidity ^^^;\ncontract C {}\n".to_vec()),
        ("pragma2.sol", b"pragma solidity >=0.8.0 <0.9.0 || ^0.7;\ncontract C {}\n".to_vec()),
        ("pragma3.sol", b"pragma solidity *;\ncontract C {}\n".to_vec()),
        ("pragma4.sol", b"pragma solidity ^99999999999999999999999.9999999999999999999.9;\ncontract C {}\n".to_vec()),
        ("pragma5.sol", b"pragma solidity 0.8.255;\ncontract C {}\n".to_vec()),
        ("pragma6.sol", b"pragma solidity".to_vec()),
        ("emoji.sol", emoji_line.into_bytes()),
        ("unicode.sol", "contract Ünï多 { string s = unicode\"こんにちは 🌍\"; function 日本語() external {} } // 💣\n".as_bytes().to_vec()),
        ("vyper.sol", b"# @version ^0.3.7\n@external\ndef withdraw(amount: uint256):\n    raw_call(msg.sender, b\"\", value=amount)\n".to_vec()),
        ("yul.sol", b"object \"T\" { code { sstore(0, caller()) } }\n".to_vec()),
        ("nested.sol", format!("contract D {{ function f() external {{ {} x = 1; {} }} }}\n", "{".repeat(10_000), "}".repeat(10_000)).into_bytes()),
        ("parens.sol", format!("contract D {{ function f() external {{ uint x = {}1{}; }} }}\n", "(".repeat(10_000), ")".repeat(10_000)).into_bytes()),
        ("nul.sol", VULNERABLE.replace("owner;", "owner;\0\0").into_bytes()),
        ("cycle.sol", b"contract A is B {}\ncontract B is A {}\ncontract S is S {}\nimport \"./cycle.sol\";\nimport \"\";\n".to_vec()),
    ];
    for (name, bytes) in &cases {
        scratch.write(&format!("src/{name}"), bytes);
    }
    fs::create_dir_all(scratch.path().join("src/dir_named.sol")).unwrap();
    scratch.write("src/dir_named.sol/Inner.sol", VULNERABLE);
    scratch.write("src/spaced dir 日本/has space & ünï.sol", VULNERABLE);

    for format in ["text", "json", "sarif"] {
        let out = run_in(scratch.path(), &["src", "-f", format, "-q"], &[]);
        assert_no_crash(&out);
        assert!(
            [0, 1, 2, 3].contains(&exit_code(&out)),
            "format {format}: {}",
            stderr(&out)
        );
        if format != "text" {
            let json = parse_json(&stdout(&out));
            if format == "json" {
                assert_eq!(json["files_errored"], 0, "{}", json["errors"]);
                assert_eq!(json["files_discovered"], cases.len() + 2);
            }
        }
    }
    for mode in [
        &["--report"][..],
        &["--audit"][..],
        &["--project-analysis"][..],
    ] {
        let mut args = vec!["src", "-q"];
        args.extend_from_slice(mode);
        assert_no_crash(&run_in(scratch.path(), &args, &[]));
    }
}

// ---------------------------------------------------------------------------------------
// Machine-readable output is always parseable and deterministic
// ---------------------------------------------------------------------------------------

#[test]
fn verbose_flag_does_not_corrupt_json_or_sarif_on_stdout() {
    let scratch = Scratch::new("verbose");
    scratch.write("src/Vault.sol", VULNERABLE);
    scratch.write("src/IClean.sol", CLEAN);
    for format in ["json", "sarif"] {
        // Used to interleave "Analyzing ..." progress lines with the document.
        let out = run_in(scratch.path(), &["src", "-f", format, "-v"], &[]);
        assert_no_crash(&out);
        parse_json(&stdout(&out));
        let out = run_in(scratch.path(), &["src/Vault.sol", "-f", format, "-v"], &[]);
        parse_json(&stdout(&out));
    }
}

#[test]
fn nothing_to_scan_still_yields_a_valid_document() {
    let scratch = Scratch::new("empty");
    fs::create_dir_all(scratch.path().join("src")).unwrap();
    scratch.write("src/readme.txt", "no contracts here\n");

    let out = run_in(scratch.path(), &["src", "-f", "json"], &[]);
    assert_eq!(exit_code(&out), 0);
    let json = parse_json(&stdout(&out)); // used to be empty stdout
    assert_eq!(json["files_scanned"], 0);
    assert_eq!(json["scan_complete"], true);

    let out = run_in(scratch.path(), &["src", "-f", "sarif"], &[]);
    let sarif = parse_json(&stdout(&out));
    assert!(sarif["runs"][0]["results"].as_array().unwrap().is_empty());
}

#[test]
fn output_is_byte_identical_across_runs_and_thread_counts() {
    let corpus = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus");
    let scratch = Scratch::new("determinism");
    // These fixtures used to flip between runs: a HashSet-ordered variable name in
    // "State Check After External Call" and a HashMap-ordered "Nested External Calls".
    let mut copied = 0;
    for sub in ["vuln", "clean"] {
        for entry in fs::read_dir(corpus.join(sub)).unwrap().flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if ["04_", "06_", "08_", "10_"]
                .iter()
                .any(|p| name.starts_with(p))
            {
                fs::create_dir_all(scratch.path().join("src").join(sub)).unwrap();
                fs::copy(
                    entry.path(),
                    scratch.path().join("src").join(sub).join(&name),
                )
                .unwrap();
                copied += 1;
            }
        }
    }
    assert!(copied >= 4, "corpus fixtures moved? copied {copied}");

    for format in ["json", "sarif"] {
        let reference = stdout(&run_in(scratch.path(), &["src", "-f", format, "-q"], &[]));
        parse_json(&reference);
        for threads in ["1", "2", "0", "1", "3"] {
            let again = stdout(&run_in(
                scratch.path(),
                &["src", "-f", format, "-q", "--threads", threads],
                &[],
            ));
            assert_eq!(
                reference, again,
                "{format} differs with --threads {threads}"
            );
        }
    }
}

#[test]
fn baseline_round_trip_suppresses_every_finding() {
    let corpus = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/vuln");
    let corpus = corpus.to_string_lossy().to_string();
    let scratch = Scratch::new("baseline");

    let out = run_in(
        scratch.path(),
        &[
            &corpus,
            "-f",
            "json",
            "-q",
            "--export-baseline",
            "baseline.json",
        ],
        &[],
    );
    assert!(total(&parse_json(&stdout(&out))) > 0);
    // Used to leave a couple of findings behind: their titles changed from run to run.
    let out = run_in(
        scratch.path(),
        &[&corpus, "-f", "json", "-q", "--baseline", "baseline.json"],
        &[],
    );
    assert_eq!(total(&parse_json(&stdout(&out))), 0);
    assert_eq!(exit_code(&out), 0);

    // A corrupt or missing baseline is a warning, not a crash, and suppresses nothing.
    scratch.write("corrupt.json", "not json");
    for baseline in ["corrupt.json", "missing.json"] {
        let out = run_in(
            scratch.path(),
            &[&corpus, "-f", "json", "-q", "--baseline", baseline],
            &[],
        );
        assert_no_crash(&out);
        assert!(total(&parse_json(&stdout(&out))) > 0);
        assert!(stderr(&out).contains("baseline"));
    }
}

#[test]
fn sarif_is_structurally_valid_with_relative_encoded_uris_and_one_based_lines() {
    let scratch = Scratch::new("sarif");
    scratch.write("src/my vault ü.sol", VULNERABLE);
    scratch.write("src/Plain.sol", VULNERABLE);

    let out = run_in(scratch.path(), &["src", "-f", "sarif", "-q"], &[]);
    assert_no_crash(&out);
    let sarif = parse_json(&stdout(&out));
    assert_eq!(sarif["version"], "2.1.0");
    assert!(sarif["$schema"]
        .as_str()
        .unwrap()
        .contains("sarif-schema-2.1.0"));
    let run = &sarif["runs"][0];
    assert!(run["tool"]["driver"]["name"].is_string());
    assert_eq!(run["tool"]["driver"]["version"], env!("CARGO_PKG_VERSION"));
    let rule_ids: Vec<&str> = run["tool"]["driver"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    let mut unique = rule_ids.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), rule_ids.len(), "rule ids are unique");

    let results = run["results"].as_array().unwrap();
    assert!(!results.is_empty());
    let mut uris = std::collections::BTreeSet::new();
    for result in results {
        assert!(rule_ids.contains(&result["ruleId"].as_str().unwrap()));
        assert!(["note", "warning", "error"].contains(&result["level"].as_str().unwrap()));
        assert!(!result["message"]["text"].as_str().unwrap().is_empty());
        let location = &result["locations"][0]["physicalLocation"];
        let region = &location["region"];
        assert!(region["startLine"].as_u64().unwrap() >= 1);
        if let Some(end) = region["endLine"].as_u64() {
            assert!(end >= region["startLine"].as_u64().unwrap());
        }
        uris.insert(
            location["artifactLocation"]["uri"]
                .as_str()
                .unwrap()
                .to_string(),
        );
    }
    // Used to be raw absolute paths: invalid as URIs and unusable for code scanning.
    assert_eq!(
        uris.into_iter().collect::<Vec<_>>(),
        vec![
            "src/Plain.sol".to_string(),
            "src/my%20vault%20%C3%BC.sol".to_string()
        ]
    );
}

// ---------------------------------------------------------------------------------------
// CLI edge cases: clean errors, correct exit codes, no hangs
// ---------------------------------------------------------------------------------------

#[test]
fn exit_codes_distinguish_clean_findings_and_errors() {
    let scratch = Scratch::new("exit");
    scratch.write("clean/IClean.sol", CLEAN);
    scratch.write("vuln/Vault.sol", VULNERABLE);

    let code = |args: &[&str]| {
        let out = run_in(scratch.path(), args, &[]);
        assert_no_crash(&out);
        exit_code(&out)
    };
    assert_eq!(code(&["clean", "-q", "--fail-on", "low"]), 0);
    assert_eq!(code(&["clean/IClean.sol", "-q", "--fail-on", "low"]), 0);
    assert_eq!(code(&["vuln", "-q", "--fail-on", "high"]), 1);
    assert_eq!(code(&["vuln/Vault.sol", "-q", "--fail-on", "critical"]), 1);
    assert_eq!(code(&["does/not/exist", "-q"]), 10);
    assert_eq!(
        code(&["vuln", "-q", "--confidence-threshold", "101"]),
        2,
        "clap usage error"
    );
    assert_eq!(code(&["vuln", "-q", "--confidence-threshold", "0"]), 1);
    assert_eq!(
        code(&[
            "vuln",
            "-q",
            "--confidence-threshold",
            "100",
            "--fail-on",
            "critical"
        ]) & !1,
        0
    );
    // Not in a git repository: a scan error (10), not "critical findings" (1).
    assert_eq!(code(&["vuln", "-q", "--git-diff"]), 10);
}

#[test]
fn absurd_thread_count_is_capped_instead_of_hanging() {
    let scratch = Scratch::new("threads");
    scratch.write("Vault.sol", VULNERABLE);
    // Used to try to spawn 100000 OS threads and never finish (run_in panics on a hang).
    let out = run_in(
        scratch.path(),
        &["Vault.sol", "-f", "json", "-q", "--threads", "100000"],
        &[],
    );
    assert_no_crash(&out);
    assert!(total(&parse_json(&stdout(&out))) > 0);
    assert!(stderr(&out).contains("capped"));
}

#[test]
fn malformed_config_is_a_clean_fatal_error_and_bad_rule_regex_is_a_warning() {
    let scratch = Scratch::new("config");
    scratch.write("Vault.sol", VULNERABLE);
    scratch.write("bad.toml", "this is [[[ not toml\n");
    scratch.write(
        "badregex.toml",
        "[[rules]]\nid = \"X-1\"\ntitle = \"t\"\ndescription = \"d\"\nrecommendation = \"r\"\nseverity = \"high\"\npattern = \"(unclosed[\"\n",
    );

    // Used to print the error twice and then scan without the user's policy.
    let out = run_in(
        scratch.path(),
        &["Vault.sol", "-f", "json", "-q", "--config", "bad.toml"],
        &[],
    );
    assert_no_crash(&out);
    assert_eq!(exit_code(&out), 10);
    assert_eq!(
        stderr(&out).matches("Config error").count(),
        1,
        "{}",
        stderr(&out)
    );
    assert!(stdout(&out).trim().is_empty());

    let out = run_in(
        scratch.path(),
        &["Vault.sol", "-f", "json", "-q", "--config", "missing.toml"],
        &[],
    );
    assert_eq!(exit_code(&out), 10);

    let out = run_in(
        scratch.path(),
        &["Vault.sol", "-f", "json", "-q", "--config", "badregex.toml"],
        &[],
    );
    assert_no_crash(&out);
    assert!(
        stderr(&out).contains("Skipping custom rule 'X-1'"),
        "{}",
        stderr(&out)
    );
    assert!(total(&parse_json(&stdout(&out))) > 0);
}

#[test]
fn malformed_abi_is_a_clean_error_and_abi_json_output_is_parseable() {
    let scratch = Scratch::new("abi");
    scratch.write("truncated.json", "{\"abi\": [");
    scratch.write("object.json", "{\"foo\": 1}");
    scratch.write("binary.json", [0xffu8, 0x00, 0xfe, 0x12]);
    scratch.write(
        "weird.json",
        r#"[{"type":"function"},{"name":"f","type":"function","inputs":[{"type":"uint256"}],"stateMutability":"payable"}]"#,
    );

    for bad in ["truncated.json", "object.json", "binary.json"] {
        let out = run_in(scratch.path(), &[bad, "--abi", "-f", "json"], &[]);
        assert_no_crash(&out);
        // Used to be exit(1), i.e. indistinguishable from "critical findings".
        assert_eq!(exit_code(&out), 10, "{bad}: {}", stderr(&out));
        assert!(stderr(&out).contains("Error"));
    }

    // Used to print "Scanning ABI: ..." before the JSON document.
    let out = run_in(scratch.path(), &["weird.json", "--abi", "-f", "json"], &[]);
    assert_no_crash(&out);
    // Since the ABI envelope fix the document is the same object shape as a source scan.
    let abi = parse_json(&stdout(&out));
    assert!(abi["results"][0]["vulnerabilities"].is_array());

    let out = run_in(scratch.path(), &["weird.json", "--abi", "-f", "sarif"], &[]);
    let sarif = parse_json(&stdout(&out));
    for result in sarif["runs"][0]["results"].as_array().unwrap() {
        let line = &result["locations"][0]["physicalLocation"]["region"]["startLine"];
        assert!(
            line.as_u64().unwrap() >= 1,
            "ABI findings have no line; SARIF needs >= 1"
        );
    }
}

#[test]
fn cache_is_transparent_and_tolerates_corruption_and_unwritable_directories() {
    let scratch = Scratch::new("cache");
    scratch.write("src/Vault.sol", VULNERABLE);
    scratch.write("src/IClean.sol", CLEAN);

    let plain = stdout(&run_in(scratch.path(), &["src", "-f", "json", "-q"], &[]));
    let cached = |dir: &str| {
        let out = run_in(
            scratch.path(),
            &["src", "-f", "json", "-q", "--cache", "--cache-dir", dir],
            &[],
        );
        assert_no_crash(&out);
        stdout(&out)
    };
    assert_eq!(cached("cache"), plain, "cold cache");
    assert_eq!(cached("cache"), plain, "warm cache");

    for entry in fs::read_dir(scratch.path().join("cache"))
        .unwrap()
        .flatten()
    {
        fs::write(entry.path(), "{\"garbage\": tru").unwrap();
    }
    assert_eq!(cached("cache"), plain, "corrupt cache file");

    scratch.write("not-a-dir", "x");
    assert_eq!(cached("not-a-dir"), plain, "cache dir is a file");
    assert_eq!(
        cached("/dev/null/cache"),
        plain,
        "cache dir cannot be created"
    );

    // ...and an unusable cache is said out loud instead of silently rescanning forever.
    let out = run_in(
        scratch.path(),
        &[
            "src",
            "-f",
            "json",
            "-q",
            "--cache",
            "--cache-dir",
            "not-a-dir",
        ],
        &[],
    );
    assert!(
        stderr(&out).contains("scan cache could not be saved"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn report_and_audit_modes_are_deterministic_and_use_the_error_exit_code() {
    let scratch = Scratch::new("modes");
    for name in ["A.sol", "B.sol", "C.sol", "D.sol", "E.sol", "F.sol"] {
        scratch.write(&format!("src/{name}"), VULNERABLE);
    }
    scratch.write("Blob.sol", [0u8, 1, 2, 0xff, 0, 0]);

    // Section order used to follow HashMap / rayon completion order.
    let strip_dates = |text: String| -> String {
        text.lines()
            .filter(|l| !l.contains("Date") && !l.contains("Generated") && !l.contains("Period"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    for mode in ["--report", "--audit"] {
        let first = strip_dates(stdout(&run_in(scratch.path(), &["src", mode, "-q"], &[])));
        assert!(first.contains("A.sol") && first.contains("F.sol"));
        for _ in 0..3 {
            let again = strip_dates(stdout(&run_in(scratch.path(), &["src", mode, "-q"], &[])));
            assert_eq!(first, again, "{mode} output differs between runs");
        }
        // A file that cannot be scanned is a scan error (10), not "critical findings" (1).
        let out = run_in(scratch.path(), &["Blob.sol", mode, "-q"], &[]);
        assert_eq!(exit_code(&out), 10, "{mode}: {}", stderr(&out));
    }
}
