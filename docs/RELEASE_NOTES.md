# Release notes

[Back to the README](../README.md). These notes describe changes at the time of each release.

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
  [Exit codes](../README.md#exit-codes)).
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
