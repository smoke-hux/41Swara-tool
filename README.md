<p align="center">
  <strong>41Swara</strong><br>
  Smart Contract Security Scanner
</p>

<p align="center">
  <a href="https://opensource.org/licenses/MIT"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License: MIT"></a>
  <a href="https://rustup.rs"><img src="https://img.shields.io/badge/rust-1.87%2B-orange.svg" alt="Rust 1.87 or later"></a>
  <img src="https://img.shields.io/badge/version-0.14.0-blue.svg" alt="Version 0.14.0">
  <img src="https://img.shields.io/badge/offline-default-green.svg" alt="Offline by default">
</p>

Scan Solidity contracts locally and turn potential security issues into reports
with source evidence, severity, confidence, and verification steps. Built for
security researchers, audit reviewers, and developers working with DeFi,
EVM contracts, and cross-chain applications.

[Install](#install) · [First scan](#quick-start) · [Reports](#reports) ·
[Recent coverage](#recent-incident-coverage) · [Documentation](#documentation)

## Install

### Already have Rust and Cargo?

Install directly from GitHub; no manual clone is needed:

```bash
cargo install --locked --git https://github.com/smoke-hux/41Swara-tool.git solidity_scanner
41 --version
```

This builds and installs both **`41`** and **`41swara`**. They run the same scanner.
Installation requires **Rust 1.87+**, a C compiler, and internet access for source
and dependencies. The first build can take several minutes; ordinary scans run
offline afterward. The command installs the version currently on GitHub.

### First installation on Linux, macOS, or WSL

Install your system's [build prerequisites](docs/INSTALLATION.md#prerequisites),
then run:

```bash
git clone --depth 1 https://github.com/smoke-hux/41Swara-tool.git
cd 41Swara-tool
bash install.sh --install-rust
```

The installer checks prerequisites, sets up Rust through the official rustup
installer when needed, builds both commands, and checks that they start.
It uses your user account, without sudo or shell-profile edits. The default
binary directory is `~/.cargo/bin`; follow the printed PATH instruction if needed.
If Rust is already available, `bash install.sh` is enough.

**Windows:** use the Cargo command above after installing Rust and the MSVC build
tools, or use the installer inside WSL. See the
[installation guide](docs/INSTALLATION.md) for setup, custom directories, offline
installation, and troubleshooting.

## Quick Start

Open your Solidity project's directory, then scan a file or folder:

```bash
41 contracts/MyContract.sol
41 contracts/
```

Useful next steps:

```bash
# Focus on High and Critical findings.
41 contracts/ --min-severity high

# Review a whole project, including cross-file relationships.
41 contracts/ --project-analysis

# Rescan when source files change.
41 contracts/ --watch

# Show every available option.
41 --help
```

Findings are **review candidates**, not confirmed exploits. Check the source,
reachable behavior, and effective guards before treating a finding as a bug.
A completed scan can return a nonzero [finding exit code](#exit-codes).

## Reports

| Need | Command |
| --- | --- |
| Short Markdown report | `41 contracts/ --report -o security-report.md` |
| Audit-style Markdown | `41 contracts/ --audit --project MyProtocol -o security-audit.md` |
| JSON for scripts | `41 contracts/ -f json -o results.json` |
| SARIF for code-scanning tools | `41 contracts/ -f sarif -o results.sarif` |

Reports include source locations and evidence, CVSS where available, confidence,
P1/P2/P3 priority, a `needs_review` status, and verification steps. Mapped incident
comparisons include source links and coverage limits. Audit summaries retain the
highest included severity; generated narratives do not claim an executed PoC.

See the [reporting guide](docs/REPORTING.md),
[JSON and SARIF reference](docs/REFERENCE.md#output-formats), or
[example audit report](docs/examples/reporting-audit.md).
To generate that example from a checkout:

```bash
cargo run --locked -- examples/reporting/ReviewCandidates.sol \
  --audit --project "Reporting example" --include-swc 41S-108,41S-109 \
  -o example-audit.md
```

The synthetic example intentionally produces findings. A finding exit code can
accompany a successfully written report.

## What it checks

- **Solidity code:** pattern matching, AST, control-flow, and taint analysis.
- **Project context:** imports, inheritance, modifiers, and storage relationships.
- **DeFi behavior:** token approvals, callbacks, oracles, lending, vaults, and multicalls.
- **EVM integrations:** EIP-specific checks, L2 assumptions, bridges, and cross-chain validation.
- **Triage:** version-aware false-positive filtering, confidence, CVSS, and incident references.

Optional AI review, verified-source fetching, and external dynamic-analysis tools
are enabled explicitly. They can require network access or additional software.
See [AI review](docs/AI_REVIEW.md) and the
[advanced usage reference](docs/REFERENCE.md).

## Recent incident coverage

The build includes **six curated incidents reviewed December 28, 2026**. This is
an offline snapshot embedded from [data/recent-incidents.json](data/recent-incidents.json);
rebuild or reinstall after catalog changes.

| Incident comparison | Coverage |
| --- | --- |
| Sifi Diamond and Butter Network Router | Related approval-spending patterns, `41S-108`; exact exploits are not reproduced. Sifi's assembly memory-write root cause is outside this detector. |
| Superfluid Celo | Unbounded return-data copying, `41S-109`; a local pattern does not establish liquidation impact. |
| Superfluid Optimism | Context for manual callback and solvency review; no detector mapping. |
| PoolTogether legacy Pods and Hegic | Credential-compromise context; no source-level detector mapping. |

The [incident guide](docs/RECENT_INCIDENTS.md) includes sources, dates, uncertainty,
and detection limits. Return-data copy findings now use `UnboundedReturndataCopy`
(`41S-109`), replacing their earlier `LowLevelCalls` classification.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Completed with no findings, or none at/above an explicit `--fail-on` threshold. |
| `1` | High/Critical findings, or the configured `--fail-on` threshold was met. |
| `2` | Highest finding is Medium, without `--fail-on`. |
| `3` | Highest finding is Low/Info, without `--fail-on`. |
| `10` | Scan or output failure; check stderr and error metadata. |

For a CI gate that fails on High or Critical findings:

```bash
41 contracts/ --fail-on high -f sarif -o results.sarif
```

An incomplete scan takes precedence over finding codes. For automation, inspect
`scan_complete`, `errors`, and the exit status. An empty report does not certify
security. See [CI examples](docs/REFERENCE.md#cicd).

## Update or uninstall

For an installation from GitHub, repeat the install command to pick up changes:

```bash
cargo install --locked --git https://github.com/smoke-hux/41Swara-tool.git solidity_scanner
```

For an installation from a local checkout:

```bash
git pull --ff-only
bash install.sh
```

Remove the Cargo-installed commands with:

```bash
cargo uninstall solidity_scanner
```

If you chose a custom installation root, pass the same `--root` to uninstall.
See [installation options](docs/INSTALLATION.md#installer-options).

## Documentation

| Guide | Contents |
| --- | --- |
| [Installation](docs/INSTALLATION.md) | Prerequisites, Windows, PATH, updates, and troubleshooting |
| [Usage reference](docs/REFERENCE.md) | CLI options, JSON/SARIF fields, custom rules, library API, and CI |
| [Reporting](docs/REPORTING.md) | Review status, scoring, verification, and report examples |
| [Recent incidents](docs/RECENT_INCIDENTS.md) | Sources, supported patterns, and coverage gaps |
| [Immunefi workflow](docs/IMMUNEFI_WORKFLOW.md) | Turning candidates into reproducible findings |
| [AI review](docs/AI_REVIEW.md) | Optional providers, cost controls, and review modes |
| [Accuracy benchmarks](docs/BENCHMARKING.md) | Clean/vulnerable corpora and regression checks |
| [Architecture](ARCHITECTURE.md) | Scanner internals |
| [Release notes](docs/RELEASE_NOTES.md) | Detailed changes and compatibility history |

## Contributing

From a checkout:

```bash
cargo build --locked
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
python3 -m unittest discover -s scripts -p 'test_*.py'
```

Run [accuracy benchmarking](docs/BENCHMARKING.md) after detector changes and review
baseline differences before updating them.

Playwright MCP artifacts and browser-test output are ignored. New files under
`tests/` are also ignored except shared `tests/corpus/` and `tests/contracts/`
fixtures. Already tracked or staged files stay tracked or staged. Include an
intended new regression test explicitly, for example
`git add -f tests/my_regression_tests.rs`.

## License

MIT, as declared in [Cargo.toml](Cargo.toml).

Built by **41Swara Security Team**.
