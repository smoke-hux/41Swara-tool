<p align="center">
  <strong>41Swara</strong><br>
  Smart Contract Security Scanner
</p>

<p align="center">
  <a href="https://opensource.org/licenses/MIT"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License: MIT"></a>
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/rust-1.87%2B-orange.svg" alt="Rust"></a>
  <img src="https://img.shields.io/badge/version-0.14.0-blue.svg" alt="Version">
  <img src="https://img.shields.io/badge/offline-default-green.svg" alt="Offline by default">
  <img src="https://img.shields.io/badge/CVSS_3.1-scoring-blueviolet.svg" alt="CVSS 3.1">
</p>

---

Static analysis for Solidity smart contracts, built for bug bounty hunters, audit contestants, and security researchers. Findings include CVSS 3.1 scores and, where mapped, incident references and potential attack paths that require validation.

- **Solidity analysis** &mdash; pattern matching, AST, control-flow, and taint checks
- **CVSS 3.1** base scoring on every finding (official formula)
- **Real-world exploit references** &mdash; historical incidents plus a sourced [recent incident snapshot](docs/RECENT_INCIDENTS.md), reviewed December 28, 2026, with explicit detection limits
- **Attack path narratives** &mdash; potential paths requiring validation
- **30+ EIP-specific** detectors (ERC-20 through ERC-4337, EIP-7702 Pectra readiness)
- **DeFi-aware** &mdash; AMM, lending, oracle, MEV, vault, and multicall analysis
- **L2 & cross-chain** &mdash; sequencer uptime, bridge validation, PUSH0 compatibility
- **False-positive filtering** &mdash; version-aware checks and recognition of OpenZeppelin/Solmate/Solady
- **Priority-based triage** &mdash; P1/P2/P3 priorities using CVSS, confidence, and incident references
- **Offline-first** &mdash; static analysis is local; optional dynamic integrations run external tools/services only when requested

Findings are review candidates. Reports include confidence, priority, verification
steps, and sourced incident comparisons where mapped. Start with the
[reporting guide](docs/REPORTING.md), [example audit report](docs/examples/reporting-audit.md),
or [recent incident coverage](#recent-incident-coverage).

---

## Install

Requires Rust 1.87 or later and Cargo.

```bash
git clone https://github.com/41swara/smart-contract-scanner
cd smart-contract-scanner
cargo install --path .
```

This installs both `41` and `41swara` to `~/.cargo/bin/`.

To update:

```bash
git pull origin main && cargo install --path . --force
```

---

## Quick Start

```bash
# Scan a contract
41 MyContract.sol

# Scan a directory
41 contracts/

# Only critical and high severity
41 . --min-severity high

# Short Markdown report
41 contracts/ --report -o security-report.md

# Audit-style Markdown with executive summary and priority matrix
41 contracts/ --audit --project "MyDApp" -o security-audit.md

# JSON output with scores, review status, and incident comparisons
41 . -f json -o results.json

# SARIF for GitHub Code Scanning
41 . -f sarif -o results.sarif

# CI gate: fail if high/critical found
41 . --fail-on high -q

# Plan a fuzzing/symbolic pipeline without executing tools
41 . --dynamic-analysis --dynamic-dry-run

# Run selected dynamic tools when installed locally
41 . --dynamic-analysis --dynamic-tool echidna,forge-fuzz,halmos
```

Finding exit codes can be nonzero even when a report was written successfully.
See [exit codes](#exit-codes) before using scans in scripts.

---

## Recent incident coverage

The executable includes a **six-incident snapshot reviewed December 28, 2026**,
stored in [data/recent-incidents.json](data/recent-incidents.json). It is embedded
at build time and does not fetch new incidents during a scan. Rebuild or reinstall
after updating the catalog.

| Incident comparison | Coverage in this scanner |
| --- | --- |
| Sifi Diamond and Butter Network Router | Related approval-spending patterns (`41S-108`); the original exploits are not reproduced. Sifi's reported assembly memory-write root cause is not detected. |
| Superfluid Celo | Unbounded return-data copying (`41S-109`), including full low-level call captures and supported assembly copies. Local pattern detection does not establish liquidation impact. |
| Superfluid Optimism | Context for manual callback and solvency review; no detector mapping. |
| PoolTogether legacy Pods and Hegic | Credential-compromise context; no source-level detector mapping. |

The [incident guide](docs/RECENT_INCIDENTS.md) records dates, source links,
reported-loss uncertainty, and detection limits. Only supported pattern mappings
enrich findings; a comparison does not establish the same exploit or loss exposure.

```bash
# Focus a scan on approval spending and unbounded return-data copies.
41 contracts/ --include-swc 41S-108,41S-109 --report -o incident-review.md
```

Return-data copy findings now use category `UnboundedReturndataCopy` and rule
`41S-109`, replacing the earlier `LowLevelCalls` return-bomb classification.
Consumers that filter by category should account for this change.

---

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

See [the Immunefi hunting workflow](docs/IMMUNEFI_WORKFLOW.md) for commands,
source references, supported patterns, limitations, and how to turn a candidate
into a reproducible finding. Static findings remain review candidates; more
findings alone do not establish better recall or confirmed exploitability.

---

## What's New in v0.14.0

A verified audit of the whole codebase (three read-only tracks: engine, rule catalogue,
CLI) found 94 defects; this release fixes them. The headline is that the scanner no longer
hides findings from you.

### The engine no longer suppresses real findings

Every "is this already mitigated?" judgement used to be made by searching the **raw** file,
comments included, and usually across the **whole** file. That produced silent false
negatives that were invisible in the output:

| What used to happen | Now |
| --- | --- |
| A comment saying "this contract is Tested by CI", or `contract Vault is Testable`, or a commented-out `hardhat/console.sol` import, produced **zero findings** for the file | Test detection is word-boundaried and reads stripped code; a test file loses only Low/Info and 40 points of confidence |
| A NatSpec mention of `ERC1967`, `_disableInitializers()`, `SafeCast`, `Pausable` or a Governor timelock silenced Critical findings | Mitigations are read from stripped code, scoped to the finding's own contract |
| Reachability **deleted** findings it could not reach: callees used only from a modifier, multi-line headers, `fallback(bytes calldata)`, abstract bases, bodies over 100 lines, a `}` in a comment, and every library-internal finding | Unreachable costs 25 confidence points and nothing more; modifiers, all fallback/receive forms and abstract/library members are entry points |
| Any modifier in the file counted as access control, so `validAddr(o)` on `setOwner` hid the Critical, and a no-op `modifier onlyOwner() { _; }` was credited by name | A modifier counts only if its body actually checks the caller |
| Lookahead windows of 15-30 lines ran into the next function, so a `deposit()` below `withdrawFees()` hid the latter's Critical | Windows stop at the end of the enclosing function |
| Deduplication merged unrelated bugs, and a contract-level finding could swallow one 15 lines away | Merging requires the same function and an explicit equivalence table |

### Rules that were wrong about Solidity

Sixteen rules were deleted because the thing they assert is not true: a fabricated
"0.6.x Array Bounds Check Bypass" that flagged **every** array index at Critical, seven
sibling invented compiler bugs, right-shift "overflow", Chainlink `latestRoundData()` as
flash-manipulable, advice to track nonces inside a `view` EIP-1271 function, metamorphic
contracts after EIP-6780, and eight rules whose pattern could never match. Twenty more were
reshaped (access control no longer flags every `transferFrom`; `require(block.timestamp <=
deadline)` is no longer "time dependency"; flash-loan callbacks identify the initiator by
parameter position per standard). Ten clusters that reported the same thing two or three
times on one line were collapsed.

### Flags that did nothing

`--diff-output` never printed a label; `--show-fixes` was never read; `[[overrides]]` in
`.41swara.toml` matched rule *titles* that never contain an id, so severity overrides never
applied; `--fast` silently disabled the false-positive filter and reported **more** than a
default scan; `--audit`, `--report` and `--project-analysis` always exited 0 and bypassed
every filter. All fixed.

### Security

The Etherscan API key could reach stderr inside a transport error's URL. The AI verdict
cache lived in the working directory with attacker-computable keys, so a committed
`.41swara_ai_cache.json` could mark every finding a false positive and mute the report
without a single request; it now lives under `~/.cache/41swara`, is ignored unless owned by
you and not world-writable, and its values are range-checked. `x-api-key` no longer follows
redirects, a key is never sent over cleartext HTTP to a remote host, a remote
`--ai-base-url` now counts as off-site, `--fetch-out` refuses to follow symlinks, and
redaction covers bearer tokens, JWTs, credentialed URLs, PEM blocks and your home path.

### Performance and robustness

A file with many external calls made the CFG emit a finding per (call, write) pair: 26 KB
took 28 s and 80 KB never finished. It is one finding per call now (1,500 pairs: 4.9 s).
A non-ASCII character near an import crashed the file's scan silently. Taint findings
differed between runs. A Critical pragma finding scored CVSS 0.0 and sorted last.

### On the numbers

On OpenZeppelin Contracts 5.4.0, Critical+High on production code drops from 20 to 18.
Findings inside `mocks/` rise, because mock files are no longer zeroed out — they carry
35-75 confidence against 85-100 for production code, so `--confidence-threshold 80`
separates them. Info rises because the per-file compiler-advisory list (the only place
`SOL-*` ids appear) and the PUSH0 note no longer swallow each other.

### Breaking changes

- `--abi -f json` emits the standard scan envelope instead of a bare array, and exits
  1/2/3 on findings instead of always 0.
- Exit code 10 (scan error) now wins over finding codes; `--fetch` failures moved from 2
  to 10; a bad `--baseline`, `--export-baseline`, exclude glob or SWC id is now 10.
- `--cache` defaults to `~/.cache/41swara/<key>` instead of a directory inside the scanned
  tree; `--generate-poc` writes to `./41swara-poc/` instead of `<target>/test/poc/`.
- Baseline files are v2 (they now carry the file path); v1 files still load.
- SARIF rule ids for unmapped categories changed from `41S-<Category>` to
  `category/<slug>`, which no longer collide with the real `41S-0xx` namespace.

---

## What's New in v0.13.0

A four-track overhaul: precision, coverage of 2026-era standards, robustness and speed.
Every change was measured on OpenZeppelin Contracts 5.4.0 (audited code, so every
Critical/High there is a suspected false positive) and on the vulnerable corpora.

### Precision: 484 &rarr; 269 findings on OpenZeppelin 5.4.0 (Critical+High 89 &rarr; 47; 20 outside `mocks/`)

No planted bug in `tests/corpus/vuln`, `tests/contracts` or `test_contracts` was lost, and
several that had been hidden are now reported.

| Cluster | Root cause | Fix |
|---|---|---|
| "Missing Access Control" on `transfer`/`burn`/`approve` | Name-based rule | Caller-scoped authorization: the caller's own balance/allowance is debited, or the caller is compared to something other than `address(0)` |
| Floating pragma on every library file (255) | Rule ignored what the file declares | Reported only for files with a concrete `contract`; libraries, interfaces and abstract contracts are pinned by their importer |
| "Storage Collision in Upgradeable Contracts" (Critical &times;12) | `contract X is ...Initializable` alone | Requires sequential state variables in the contract and no `__gap`; ERC-7201 namespaced storage passes; now Medium |
| ERC-721/1155 receiver hooks (&times;8) | Bare identifier match, hit `.selector` and pass-through hooks | Only hooks that write state or make calls |
| Signature replay on `ECDSA.sol` / view helpers | `_useNonce`/`_useCheckedNonce` unrecognised; pure helpers can't hold a nonce | Obligation moves to the state-changing caller |
| Findings merged across adjacent functions | Dedup used "within 15 lines" as "same function" | Real brace-matched function spans (surfaces distinct bugs that used to be swallowed) |
| **A guard anywhere in the file silenced every finding in it** | Whole-file `onlyOwner`/`nonReentrant`/`SafeERC20`/`ECDSA` shortcuts in three layers | Evidence must be local to the flagged function (header modifiers, body, in-file helpers it invokes). "Four setters have `onlyOwner`, the fifth forgot it" is now reported |
| `CFG-Confirmed`/`Taint Flow` line numbers | Off-by-one in the AST statement parser | Findings point at the call, not the line after it |
| "Nested External Calls: f -> f" | Function header read as a self-call | Self-edges ignored |

### Coverage: ten detections for the 2026 landscape (41S-095 .. 41S-104, `src/detections_2026.rs`)

| ID | Detection | Severity |
|---|---|---|
| 41S-095 | Uniswap v4 `unlockCallback()` without a PoolManager caller check | Critical |
| 41S-096 | EIP-7951 / RIP-7212 P-256 precompile (`0x100`) result accepted on `success` alone &mdash; it never reverts, empty return means invalid | Critical |
| 41S-097 | Pyth `getPriceUnsafe()` without `publishTime` staleness check; price used without `conf` | High / Medium |
| 41S-098 | ERC-2612 `permit()` not wrapped in `try/catch` before a pull &mdash; front-run DoS | Medium |
| 41S-099 | LayerZero v2 `lzCompose()` without endpoint check / without originating-OApp `_from` check | Critical / High |
| 41S-100 | ERC-7540 `requestDeposit`/`requestRedeem` spends `owner` funds without owner/operator authorization | Critical |
| 41S-101 | ERC-1363 `onTransferReceived`/`onApprovalReceived` credits state without authenticating the token | High |
| 41S-102 | ERC-7201 slot constant does not match the annotated namespace (recomputed with built-in Keccak-256); incomplete formula | High / Medium |
| 41S-103 | Solidity `transient` state variable / lock set but never cleared &mdash; leaks across calls in one transaction | Medium |
| 41S-104 | EIP-7825 (Fusaka) per-transaction gas cap: `gasleft()` guard above 2^24 is unsatisfiable; gas forward above 2^24 | High / Low |

Each rule needs local structural evidence (the callback exists AND the guard is absent from
its modifiers, body and in-file callees), matches on comment/string-masked source, and adds
zero findings on OpenZeppelin 5.4.0. Every rule ships with a vulnerable fixture that fires
and a safe twin that stays silent.

### Coverage: state-relationship detections (41S-105 .. 41S-107, `src/state_relations.rs`)

Most bugs auditors report are about how several functions treat the same state, not about
one dangerous line. These rules compare functions against each other. Each one was
missing from the SecondSwap recall benchmark (`scripts/recall_benchmark.py`).

| ID | Detection | Severity |
|---|---|---|
| 41S-105 | Admin allowlist (`mapping(K => bool)` gating a `require`) that is only ever set to `true`: a bad entry can never be withdrawn | Medium |
| 41S-106 | A derived field (`releaseRate`) recomputed from a strict subset of the inputs another computation of it uses: a forgotten term | Medium |
| 41S-107 | Settling a timestamped record (a listing) charges a fee read from mutable config now, and the record stores no fee snapshot | Medium |

They add zero findings on OpenZeppelin v5.0.2, solmate v7, solady v0.0.201 and the in-repo corpora.

### Robustness

- **Deterministic output.** Identical runs used to differ (`HashMap` iteration order); output
  is now byte-identical across runs and thread counts, so baselines and CI diffs are stable.
- `-o/--output` honours `--format`: `-f json -o out.json` writes JSON (it used to write a
  Markdown report stamped "v0.8.1"). Machine formats write nothing else: `-f json` / `-f sarif`
  no longer auto-save a Markdown report under `reports/` (only the text format does).
- One file can no longer take down a scan: analyzer panics are contained per file, reported
  on stderr and in the JSON `errors[]`, and reflected in the exit code (see
  [Exit codes](#exit-codes)).
- Every mode derives its exit code the same way. `--audit`, `--report` and
  `--project-analysis` used to return 0 unconditionally and to bypass `--min-severity`,
  `--include-swc`/`--exclude-swc`, the baseline and the threat-model suppression; they now
  apply the same filters and honour `-o`, `-q` and `--fail-on`.
- Non-UTF-8 bytes, BOMs and lone-CR line endings are decoded instead of dropping the file;
  binaries and UTF-16 are refused with a reason. `files_scanned` now counts every scanned
  file; `files_with_findings`, `files_errored` and `errors[]` are new (additive) JSON fields.
- `-f json -v` no longer mixes log lines into stdout; SARIF URIs are relative and
  percent-encoded, line numbers are &ge; 1; `--threads` is capped at 256; a broken
  `--config` is a clean fatal error instead of a silent fallback; malformed `import {`
  lines no longer panic `--project-analysis`.

### Speed

- Regexes that were compiled per file in the DeFi analyzers (a fixed ~2 ms per file) are
  compiled once; the rule set compiles in parallel at start-up; single-line rules are
  skipped for files they cannot match (provably equivalent whole-file prefilter).
- The AST bridge was quadratic in the number of contracts per file: 800 chained contracts
  in one file went from 13.8 s to 1.8 s, and 20 000 functions in one contract from 64 s to
  2.7 s.
- Net on OpenZeppelin 5.4.0 (319 files): about 25% less CPU than v0.12.0 with more analysis
  running.

### Benchmark

`tests/corpus/baseline.json` was regenerated (a deliberate act, see `docs/BENCHMARKING.md`):
the v0.11.0 baseline recorded a `CompilerBug` finding on every `0.8.24` file from version
membership alone; v0.12.0 reserves that category for an exact pin plus a recognised source
trigger, and `tests/corpus/vuln/20_compiler_bug_trigger.sol` now pins the category with a
real detection. `scripts/benchmark.sh` was updated for the new `--output` semantics.

---

## What's New in v0.8.1

### False Positive Reduction

29 false positives removed across 7 distinct patterns (207 &rarr; 178 findings on test suite, &minus;14%):

| FP Pattern | Root Cause | Fix |
|-----------|------------|-----|
| **"Calldata Parameter Detected"** (Critical) | Flagged every `calldata` param | Removed &mdash; standard param location, not a vuln |
| **"DeFi Function Without Pause Check"** (&times;15) | Regex rule fired per-function | Removed duplicate &mdash; advanced analyzer already reports once per contract |
| **"Missing Slippage on deposit()"** | `deposit`/`stake` matched swap pattern | Restricted to `swap`, `addLiquidity`, `removeLiquidity`, `zap` |
| **"Insufficient Balance Validation"** on `withdraw` | Flagged all withdraw functions | Restricted to `removeLiquidity` &mdash; Solidity 0.8+ underflow protects |
| **CFG reentrancy at wrong lines** | `parse_statements` hardcoded `base_line=0` | Pass actual file-level line offset |
| **"State Check After External Call"** | Included safe `.transfer()`/`.send()`, never reset | Only `.call()`; skip `require(success`; break after first |
| **Calldata in advanced analyzer** | Flagged any `calldata` without validation | Only flag `bytes calldata` (arbitrary raw data) |

### Reports Directory

Scan reports are now saved to `reports/` by default (gitignored). Previously they accumulated in the project root.

---

## What's New in v0.8.0

### Professional-Grade Output

Every finding now includes:

| Field | Description |
|-------|-------------|
| **CVSS 3.1 Score** | Official base score (0.0&ndash;10.0) with full vector string |
| **Exploit References** | Real-world incidents with loss amounts (e.g., "Cetus DEX, $223M, 2025") |
| **Attack Path** | 5-step narrative showing how the vulnerability can be exploited |
| **Priority** | P1 (immediate), P2 (short-term), P3 (monitor) based on CVSS &times; confidence |

### Audit Report Enhancements

The `--audit` report now generates:
- **Executive Summary** with overall risk rating and average CVSS
- **Remediation Priority Matrix** sorted by CVSS &times; confidence
- **Exploit Reference Boxes** linking findings to real losses
- **Attack Path Sections** with step-by-step exploitation details

### Credibility Fixes

- **FP filter and EIP analysis enabled by default** (opt out with `--no-fp-filter` / `--no-eip-analysis`)
- **Compiler findings consolidated** &mdash; 11 CVEs per version &rarr; 1 finding per file
- **Function-scope deduplication** across 6 category groups (reentrancy, access control, oracle, compiler, signature, math)
- **Threat model suppression** &mdash; architectural findings hidden by default (show with `--show-threat-model`)
- **Multi-line signature parsing** &mdash; detects `nonReentrant`, `onlyOwner`, `whenNotPaused` across line breaks
- **Inheritance-aware modifiers** &mdash; resolves Ownable, ReentrancyGuard, Pausable, AccessControl
- **.transfer()/.send() excluded from reentrancy** &mdash; 2300 gas stipend is safe
- **Inter-procedural taint analysis** &mdash; tracks taint propagation across internal function calls

### v0.7.0 &mdash; 2025&ndash;2026 Exploit Patterns

18 new detections from $400M+ in real-world exploits:

| Exploit | Loss | What it catches |
|---------|------|-----------------|
| Cetus CLMM | $223M | Bit-shift overflow in concentrated liquidity math |
| Balancer | $128M | Inconsistent rounding (mulDown + divUp mismatch) |
| Atlas Chain | $112M | Unvalidated cross-chain receiver |
| GMX | $42M | Receiver callback before state update |
| Abracadabra | $14.7M | Multicall batch resets solvency flag |
| Yearn | $9M | Inconsistent state reset |
| zkSync | $5M | Unprotected admin sweep |
| Thirdweb | &mdash; | ERC-2771 `_msgSender()` spoofed via multicall |
| EigenLayer | &mdash; | AVS slashing without dispute period |

**Ethereum Pectra (EIP-7702) readiness:**
- `tx.origin == msg.sender` no longer reliable for EOA checks
- `extcodesize` / `isContract()` unreliable for smart wallets
- `.transfer()` / `.send()` gas assumptions changed by transient storage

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
not assert an executed reproduction. See [the reporting guide](docs/REPORTING.md)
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
code. View the [generated example](docs/examples/reporting-audit.md) or the
[reporting guide](docs/REPORTING.md) for JSON, SARIF, and ABI-only commands.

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
      - run: cargo install --git https://github.com/41swara/smart-contract-scanner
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
    - cargo install --git https://github.com/41swara/smart-contract-scanner
    - 41 contracts/ --fail-on critical -f json -o results.json
  cache:
    # --cache writes to the user cache dir, never into the scanned tree.
    paths: [.cache/41swara]
  variables:
    XDG_CACHE_HOME: "$CI_PROJECT_DIR/.cache"
```

---

## Contributing

```bash
git clone https://github.com/41swara/smart-contract-scanner
cd smart-contract-scanner
cargo build --locked --release
cargo run --locked -- path/to/contracts/ -v --stats

# Format, lint, and run the available Rust tests.
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked

# Check the accuracy benchmark comparator.
python3 -m unittest discover -s scripts -p 'test_*.py'
```

Run [accuracy benchmarking](#accuracy-benchmarking) after detector changes and
review any baseline differences before updating the baseline.

`.gitignore` excludes Playwright MCP snapshots (`.playwright-mcp/`), browser state
(`.playwright/`), Playwright caches, and generated `playwright-report/`,
`test-results/`, and `blob-report/` output. New files under `tests/` are ignored
except the shared `tests/corpus/` and `tests/contracts/` fixtures. Already tracked
tests still participate in builds and CI; ignore rules do not untrack files or
remove files from the staging area. Deliberately including a new regression test
requires force-adding that specific file, for example
`git add -f tests/my_regression_tests.rs`.

See [ARCHITECTURE.md](ARCHITECTURE.md) for internals and
[docs/REPORTING.md](docs/REPORTING.md) for report metadata and compatibility.

---

## License

MIT, as declared in [Cargo.toml](Cargo.toml).

Built by **41Swara Security Team**.
