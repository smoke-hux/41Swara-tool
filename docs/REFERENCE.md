# Usage reference

[Back to the README](../README.md) · [Installation](INSTALLATION.md) · [Reporting guide](REPORTING.md)

Commands that use repository files assume you are in the checkout root.

## Use as a library

The crate is a library as well as a pair of binaries, so a scan can be embedded directly:

```rust
use solidity_scanner::scanner::{ContractScanner, ScannerConfig};

let scanner = ContractScanner::with_config(false, ScannerConfig::default());
let result = scanner.scan_file(std::path::Path::new("MyContract.sol"))?;
for v in &result.vulnerabilities {
    println!("{:?} {} at line {}", v.severity, v.title, v.line_number);
}
```

`41swara` and `41` are thin wrappers around `solidity_scanner::cli::run()`, so the CLI has
exactly one implementation.

---

## Cross-file analysis

Imports and inheritance are resolved across files, honouring Foundry/Hardhat remappings
(`remappings.txt`, `foundry.toml`, `lib/`, `node_modules/`). This is what lets the scanner
see that `contract Vault is Ownable` really does have `onlyOwner` when `Ownable` lives in
another file, instead of reporting missing access control. It also computes storage layout
across the inheritance chain, which is how proxy/implementation slot collisions are found.

An unresolved dependency is never fatal: resolution degrades to the previous single-file
heuristics.

`--project-analysis` uses the same custom rules, analysis switches, library-trust settings,
and file-size limit as an ordinary scan. Its project report and exit status reflect those
settings.

`--watch` rebuilds the analysis state for each rescan, including imported modifiers and
storage layouts. It watches the enclosing project for source edits, additions, removals,
and remapping changes, including imported files with nonstandard extensions and dependencies
excluded from the report. Scanner configuration and baseline changes are reloaded too.
During a watch session, an invalid policy or unreadable source is reported as an incomplete
scan; repairing it triggers another scan. Rescans currently analyze the full selected directory.
Ongoing writes to unrelated files, such as build logs, do not delay a queued source rescan.

---

## Optional network features

Both are strictly opt-in. Nothing is contacted unless you pass the flag.

```bash
# Fetch verified source for a deployed contract, then scan it
41 --fetch 0xABC... --chain base

# Optional AI review pass to help triage findings
41 contracts/ --ai                      # Claude (needs ANTHROPIC_API_KEY)
41 contracts/ --ai --provider ollama    # local, fully offline
41 contracts/ --ai --ai-deep            # also hunt business-logic bugs, one file at a time
41 contracts/ --ai --ai-deep --ai-scope protocol --ai-rounds 3
                                        # whole protocol in one prompt: context pass,
                                        # 3 hunting rounds, then an AI judge (costs more)
```

The AI layer is additive: if it fails for any reason, the offline findings are returned
unchanged. It has a hard spend cap (`--ai-max-cost`, default $1.00; a negative value is
rejected rather than treated as uncapped), caches verdicts, and records every finding it
removed — including under `-q`, where AI errors still go to stderr so an INCOMPLETE review
is never mistaken for a clean one. The verdict cache lives under the user's cache directory
(normally `~/.cache/41swara`), outside the scanned checkout; disable it with `--no-ai-cache`.
`--ai-scope protocol` re-sends every scanned file once per round plus a
context pass and judge calls, so it costs several times a per-file deep pass; the cost estimate
it prints is a worst case, and the `--ai-max-cost` cap still stops it. See `docs/AI_REVIEW.md`.

---

## Accuracy benchmarking

Rule changes are guarded by an accuracy-regression harness, since the dominant failure mode
for a scanner is false-positive drift:

```bash
scripts/benchmark.sh                    # compare against tests/corpus/baseline.json
scripts/benchmark.sh --update-baseline  # deliberate, reviewed baseline change
```

It scans a clean corpus (every finding is a suspected false positive) and a vulnerable
corpus (a missing finding is a false negative), and fails on regression. See
`docs/BENCHMARKING.md`.

## Hunting with Immunefi research

The default scan now checks for arbitrary spending of a user's token approvals
(`41S-108`) and extends calldata-forwarding coverage to checked call wrappers and
call options. These checks were informed by Immunefi's Beanstalk and Zapper bugfix
reviews. Both AI deep-review modes also use an impact-focused research checklist.

See [the Immunefi hunting workflow](../docs/IMMUNEFI_WORKFLOW.md) for commands,
source references, supported patterns, limitations, and how to turn a candidate
into a reproducible finding. Static findings remain review candidates; more
findings alone do not establish better recall or confirmed exploitability.

---

## Usage Reference

```bash
41 contracts/                         # Scan a directory
41 MyContract.sol                     # Scan a single file
41 . -v --stats                       # Verbose with performance stats
41 . --min-severity high              # Only critical + high
41 . --confidence-threshold 70        # Only 70%+ confidence
41 . --defi-analysis                  # Enable DeFi analyzers
41 . --git-diff                       # Scan only modified files
41 . --watch                          # Rescan on file changes
41 . -f json -o results.json          # JSON output with CVSS
41 . -f sarif -o results.sarif        # SARIF for GitHub Code Scanning
41 . --audit --project "MyDApp"       # Professional audit report
41 . --fail-on high -q                # Exit 1 if high/critical found (CI)
41 . -j 8 --fast                      # 8 threads, regex-only (fastest; FP filter stays on)
41 . --show-threat-model              # Include STRIDE threat model findings
41 . --no-fp-filter                   # Disable false positive filtering
41 . --no-eip-analysis                # Disable EIP-specific checks
41 . --config rules.toml              # Load custom rules from TOML
41 . --baseline prev.json             # Suppress findings already in the baseline
41 . --baseline prev.json --diff-output   # Label [NEW]/[KNOWN] and list [RESOLVED]
41 . --generate-poc --poc-out ../pocs # Foundry PoCs, written outside the scanned tree
41 --dynamic-list-tools               # Show supported fuzz/symbolic/formal/monitoring tools
41 . --dynamic-analysis --dynamic-dry-run
41 . --dynamic-analysis --dynamic-tool echidna,forge-fuzz,halmos
41 . --dynamic-analysis --dynamic-tool forge-fork --dynamic-fork-url "$RPC_URL"
41 . --dynamic-analysis --dynamic-tool diffusc --dynamic-diff-target contracts/V2.sol
```

Run `41 --help` for the full CLI reference.

---

## Dynamic Analysis Orchestration

41Swara can now coordinate external dynamic-analysis tools so the workflow is not limited to static scanning. It does not vendor or reimplement these systems; it discovers local CLIs, runs selected tools, captures stdout/stderr summaries, and reports missing or service-only tools cleanly.

Supported tool families:

| Family | Tools |
|--------|-------|
| Fuzzing | Echidna, Foundry forge fuzz, Medusa, Ityfuzz |
| Symbolic execution | Manticore, Halmos, hevm |
| Formal verification | Certora Prover, K Framework / KEVM |
| Runtime monitoring | Tenderly, OpenZeppelin Defender, Forta, BlockSec Phalcon |
| Differential testing | Diffusc |
| Exploit simulation | Foundry fork tests, Ape Framework |

Common commands:

```bash
41 --dynamic-list-tools
41 --dynamic-list-tools -f json
41 . --dynamic-analysis --dynamic-dry-run
41 . --dynamic-analysis --dynamic-tool all --dynamic-dry-run
41 . --dynamic-analysis --dynamic-tool echidna,medusa,halmos
41 . --dynamic-analysis --dynamic-tool forge-fork --dynamic-fork-url "$RPC_URL"
```

Service integrations such as Tenderly, Defender, Forta, and Phalcon are reported as configuration-required because they need provider-side setup, API keys, bots, or watch rules. Formal tools are similarly skipped until required spec files are present.

---

## Output Formats

All formats present candidates for review. Severity describes potential impact,
confidence expresses the detector's assessment, and priority orders investigation.
The report status is `needs_review`; scores, AI verdicts, and attack narratives do
not assert an executed reproduction. See [the reporting guide](../docs/REPORTING.md)
for the triage formula and interpretation limits.

### Terminal (default)

```
[Critical] CVSS 10.0 (P1) — State Change After External Call
  Line 15: (bool success,) = msg.sender.call{value: balance}("");
  Exploits: The DAO ($60M, 2016), Curve ($62M, 2023)
  Recommendation: Move all state changes before external calls
```

### JSON

Abbreviated output from scanning the included reporting example with
`--include-swc 41S-109 -f json`. Additional evidence fields, context limitations,
and full incident records are omitted here.

```json
{
  "version": "0.14.0",
  "files_discovered": 1,
  "files_scanned": 1,
  "files_with_findings": 1,
  "files_errored": 0,
  "errors": [],
  "scan_complete": true,
  "total_vulnerabilities": 1,
  "min_severity_filter": "Info",
  "report_context": {
    "schema_version": 1,
    "incident_snapshot_reviewed_on": "2026-12-28",
    "incident_count": 6,
    "finding_status": "needs_review"
  },
  "results": [{
    "file": "examples/reporting/ReviewCandidates.sol",
    "vulnerabilities": [{
      "severity": "Medium",
      "category": "UnboundedReturndataCopy",
      "title": "Return Bomb Risk - Unbounded Return Data",
      "cvss_score": 5.9,
      "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H",
      "line_number": 15,
      "code_snippet": "(bool ok, bytes memory response) = callback.call{gas: 50000}(payload);",
      "swc_id": {"id": "41S-109", "title": "Unbounded External Return Data Copy", "cwe_id": "CWE-400"},
      "confidence": "High",
      "confidence_percent": 100,
      "review": {
        "status": "needs_review",
        "priority": "P1 - Immediate",
        "risk_score": 7.08,
        "confidence_percent": 100,
        "weakness_id": "41S-109",
        "cwe_id": "CWE-400",
        "verification_steps": [
          "Confirm target trust and bound return data before allocation or copying. Test oversized callback responses and whether failure blocks settlement or liquidation.",
          "Reproduce the suspected invariant violation in an authorized local test, with a guarded or corrected control case; record prerequisites and observed impact.",
          "Apply the mitigation and rerun the reproduction and regression tests before marking the finding resolved."
        ]
      }
    }]
  }]
}
```

`report_context.schema_version` versions the review annotations. Each finding's
`review.recent_incidents[]` contains mapped incident records, source URLs, and
coverage limits; existing `exploit_references[]` strings remain available.
`review.verification_steps[]` describes follow-up checks. These additions are
shared by source-file, directory, and ABI scans.

`compiler_info` is reported per entry in `results[]` (single-file scans also keep it at the
top level for compatibility). With `--diff-output` a `diff` object reports `new`, `known`
and `resolved`. Requested dynamic runs appear in `dynamic_analysis` with tool
status and captured execution details.

Check `scan_complete`, `errors`, and the process exit code before interpreting an
empty findings list. No reported findings means no candidates matched the selected
checks and filters; it does not certify the contract's security.

> **Breaking change in 0.14.0 — `--abi -f json`.** ABI scans now emit the same envelope as
> a source scan (`version`, `files_scanned`, `scan_complete`, `errors[]`,
> `total_vulnerabilities`, `results[{file, vulnerabilities}]`, plus an `abi` block with the
> detected `contract_type`, function/event counts and security score) instead of a bare
> array of findings, and they exit 1/2/3 on findings like every other mode instead of
> always 0. A consumer that indexed the top-level array must read
> `results[0].vulnerabilities` instead. The bare array could not distinguish "no findings"
> from "the scan never ran".

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | Scan completed with no findings, or no findings at/above an explicit `--fail-on` threshold |
| 1 | Critical/High findings, or any finding at or above `--fail-on` |
| 2 | Highest finding is Medium, without `--fail-on` |
| 3 | Highest finding is Low/Info, without `--fail-on` |
| 10 | The scan did not complete: a file was skipped/unreadable/crashed an analyzer, an output or baseline path was unwritable, a `--config`/`--baseline` file failed to load, an exclude glob or SWC id was invalid, or `--fetch` failed |

With `--fail-on`, a completed static scan returns 1 when the threshold is met and
0 otherwise; lower-severity findings can still appear in its report. Exit code 10
takes precedence over finding codes. Also check stderr: preflight failures, such
as a nonexistent target, can stop the scan before it produces a report.

### SARIF 2.1.0

CVSS scores are reported per result in `properties.security-severity` (the rule-level value
describes the whole category), rule ids are the finding's SWC/41S id or a stable
`category/<name>` key, each result carries `ruleIndex` and
`partialFingerprints.primaryLocationLineHash`, and `$schema` points at the published
(errata01) SARIF 2.1.0 schema.

Run metadata lives in `runs[].properties.reportContext`; each finding's
`properties.review` carries its review status, confidence, priority, structured
incident comparisons, and verification steps. Existing severity, locations,
fingerprints, and unsuccessful-invocation notifications remain available.

### Audit Report (`--audit`)

An automated Markdown report with an executive summary, priority matrix, source
locations and snippets, CVSS, confidence, incident sources and coverage limits,
verification steps, and remediation guidance. The summary retains the highest
included severity; mean CVSS is descriptive. Potential attack paths require
validation, and the report generator does not claim to have executed a PoC.

Try the included synthetic example:

```bash
cargo run --locked -- examples/reporting/ReviewCandidates.sol \
  --audit --project "Reporting example" --include-swc 41S-108,41S-109 \
  -o example-audit.md
```

This intentionally unsafe input produces review candidates and a finding exit
code. View the [generated example](../docs/examples/reporting-audit.md) or the
[reporting guide](../docs/REPORTING.md) for JSON, SARIF, and ABI-only commands.

---

## Custom Rules

Create a `.41swara.toml` in your project root:

```toml
[[rules]]
id = "PROJ-001"
title = "Hardcoded Admin Address"
description = "Admin address should not be hardcoded"
severity = "High"
pattern = "address\\s+admin\\s*=\\s*0x[0-9a-fA-F]{40}"
recommendation = "Use constructor parameter or upgradeable pattern"

[[overrides]]
rule_id = "SWC-107"
severity = "Medium"      # Downgrade reentrancy for this project

[[overrides]]
rule_id = "41S-058"
enabled = false           # Disable .transfer() gas warning
```

`[[overrides]]` are applied to the finished finding list, keyed by the id the finding
reports (`swc_id.id`) — so they also reach analyzer and version-specific findings, which
never pass through the regex rule table. A custom `[[rules]]` entry is matched by its own
`id`, and a finding's title is used only as a last-resort fallback. A severity override
recomputes the CVSS score and the P1/P2/P3 priority. Ids that match nothing in a scan are
reported on stderr, so a stale config is visible rather than silently inert.

A custom rule's `id`, `swc_id` and `confidence` are carried into its findings, so
`--include-swc PROJ-001` selects them and `[[overrides]] rule_id = "PROJ-001"` applies to
them.

`[settings] exclude` globs are matched against both the walked path and the path relative
to the scan root, so `test/**` works as well as `**/test/**`.

---

## CI/CD

### GitHub Actions

```yaml
name: Security Scan
on: [push, pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - run: cargo install --git https://github.com/smoke-hux/41Swara-tool
      # --cache stores entries under the user cache dir (~/.cache/41swara), keyed by the
      # scanned path; persist it across runs or drop the flag.
      - uses: actions/cache@v4
        with:
          path: ~/.cache/41swara
          key: 41swara-${{ hashFiles('contracts/**/*.sol') }}
      - run: 41 contracts/ --fail-on high -f sarif --cache -o results.sarif
      # Upload the SARIF even when the gate failed (exit 1) or the scan was incomplete (10).
      - if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif
```

### GitLab CI

```yaml
security-scan:
  stage: test
  script:
    - cargo install --git https://github.com/smoke-hux/41Swara-tool
    - 41 contracts/ --fail-on critical -f json -o results.json
  cache:
    # --cache writes to the user cache dir, never into the scanned tree.
    paths: [.cache/41swara]
  variables:
    XDG_CACHE_HOME: "$CI_PROJECT_DIR/.cache"
```
