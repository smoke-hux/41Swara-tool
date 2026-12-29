# Accuracy Benchmarking

The 41Swara scanner's dominant failure mode is **false-positive drift**: a rule
gets added or loosened, the test suite still passes because no test asserts
"this file should produce *nothing*", and findings on known-good code quietly
multiply until reviewers stop reading the output.

`scripts/benchmark.sh` exists to make that visible. It scans two small vendored
corpora, records finding counts by file, category, and severity, and compares
them against a committed baseline. A run that produces more noise than the baseline allows —
or that loses a detection it used to have — fails.

It is wired into CI as the `benchmark` job, which gates merges.

The accuracy edge-case suite complements the corpus totals:

```bash
cargo test --test accuracy_edge_cases_tests --test immunefi_patterns_tests
```

These tests pair safe and vulnerable variants for aliases, reassignment, conditional
guards, helper/modifier argument binding, inherited no-op guards, and internal call
paths. They also distinguish actual oracle reads from interface prototypes and
validate the returned timestamp variable and comparison direction. Pull-payment
tests require the same caller balance to be cleared before payment; unrelated,
conditional and late debits must remain findings.

Noise reduction must come from evidence about the operation, not a lower global
severity threshold or a keyword anywhere in the file. Raw bytes and library call
primitives alone are not vulnerabilities. The generic value-call warning can be
excluded for a narrowly proven pull-payment idiom; separate structural reentrancy
findings remain eligible. The AST's flat statement ordering is described as source
ordering, not a proof that both operations execute on the same path.

---

## The two corpora

Both live under `tests/corpus/` and are checked into the repository. (Note that
`.gitignore` excludes `tests/*` but explicitly re-includes `tests/corpus/` —
without that the harness has nothing to scan in a fresh checkout.)

### `tests/corpus/clean/` — the false-positive corpus

Solidity that is believed **correct**. **Every finding reported on a file in
this directory is a suspected false positive.** The goal is not zero findings
today; it is that the number never grows without someone noticing.

The files deliberately exercise the patterns the scanner is documented to handle
safely, so that a regression in the suppression logic shows up here first:

| File | Pattern under test |
| --- | --- |
| `01_ownable_two_step.sol` | OpenZeppelin `Ownable` / `Ownable2Step` |
| `02_access_control_roles.sol` | Role-based `AccessControl`, `onlyRole`, `grantRole` |
| `03_reentrancy_guard.sol` | `ReentrancyGuard` + checks-effects-interactions |
| `04_safe_erc20.sol` | `SafeERC20` wrapper, `Address.functionCall`, library assembly |
| `05_checked_arithmetic.sol` | Solidity 0.8 checked math, guarded `unchecked` block |
| `06_pull_payment.sol` | Pull-payment withdrawal (no push loop, no DoS surface) |
| `07_twap_oracle.sol` | TWAP + Chainlink with staleness and deviation bounds |
| `08_transfer_2300_gas.sol` | `.transfer` / `.send` — 2300 gas stipend, safe by design |
| `09_view_pure_library.sol` | `pure` math library, `view` accessors, bit shifts |
| `10_interfaces.sol` | Pure interface declarations (no bodies, no bugs possible) |
| `11_pausable_erc20.sol` | Conforming pausable ERC-20 |
| `12_merkle_claim.sol` | Merkle claim using `abi.encode` (not `encodePacked`) |
| `13_timelock.sol` | `block.timestamp` as a coarse multi-day deadline |
| `14_bounded_loop_registry.sol` | Length-validated batch, paginated reads |

### `tests/corpus/vuln/` — the false-negative corpus

Solidity with **unmistakable, classic planted bugs**. A finding that disappears
from here is a false negative and fails the run.

Each file declares what it expects (see the next section). The set covers
reentrancy, missing access control, `tx.origin` auth, on-chain randomness,
unchecked return values, arbitrary `delegatecall`, pre-0.8 overflow, floating
pragma, unbounded loops / push payments, timestamp dependence, spot-price
oracle use, `abi.encodePacked` collisions plus signature replay, an unprotected
initializer, unprotected `selfdestruct` and arbitrary call, and a swap with no
slippage bound.

---

## Expectation format

Every file in `tests/corpus/vuln/` must carry a machine-readable expectation in
its **leading comment block** (the first 15 lines of the file):

```solidity
// SPDX-License-Identifier: MIT
// EXPECT: Reentrancy
// VULN CORPUS CASE — classic single-function reentrancy.
pragma solidity 0.8.24;
```

Rules:

- The marker is `// EXPECT:` followed by one or more category names.
- Several categories go on one line, comma-separated: `// EXPECT: Reentrancy, AccessControl`.
  Repeating the `// EXPECT:` line on several lines also works; all of them are collected.
- The names must match the `VulnerabilityCategory` variants in
  `src/vulnerabilities.rs` **exactly** (they are serialised verbatim into the
  scanner's JSON output). For example the delegatecall category is spelled
  `DelegateCalls`, not `DelegatecallIssues`.
- `// EXPECT:` names the category **the scanner assigns**, which is often more
  specific than the textbook SWC name. `tx.origin` auth lands in `TxOriginAuth`
  rather than `AccessControl`; a dropped return value lands in
  `UncheckedReturnValues` rather than `UnhandledExceptions`; a re-callable
  initializer lands in `DoubleInitialization`. Write the textbook name in the
  prose comment and the scanner's name in the `EXPECT` line.
- The marker is only read from the first 15 lines, so an `EXPECT` appearing
  inside a contract body cannot accidentally become an assertion.
- A vuln-corpus file with **no** `// EXPECT:` line is itself a failure. This is
  intentional: it prevents a case from being added and then silently asserting
  nothing.

The harness checks the expectation **per file**: category `X` declared in
`07_integer_overflow_unchecked.sol` must be reported *on that file*, not merely
somewhere in the corpus.

---

## Running the harness

```bash
# Default: build, scan both corpora, compare against the committed baseline.
scripts/benchmark.sh

# Machine-readable result on stdout (the table goes to stderr).
scripts/benchmark.sh --json

# Reuse an existing release binary instead of rebuilding.
scripts/benchmark.sh --no-build

# Deliberately rewrite the baseline (see "Updating the baseline" below).
scripts/benchmark.sh --update-baseline
```

Full option list: `scripts/benchmark.sh --help`.

| Option | Meaning |
| --- | --- |
| `--update-baseline` | Rewrite `tests/corpus/baseline.json` from this run. |
| `--json` | Emit a result document on stdout; narration goes to stderr. |
| `--with-upstream` | Additionally benchmark pinned upstream libraries. Off by default; advisory only. |
| `--min-severity S` | `info`/`low`/`medium`/`high`/`critical`. Default `low`. Must match the baseline. |
| `--tolerance N` | Non-negative allowance for **total** clean-corpus findings. Defaults to the baseline's stored value; does not relax the local gates. |
| `--baseline PATH` | Compare against a different baseline file. |
| `--no-build` | Skip `cargo build --release`. |

Exit codes: **0** no regression, **1** regression detected, **2** usage or
setup error.

The harness respects `CARGO_TARGET_DIR`, and runs the scanner from a temporary
working directory as a precaution (since 0.13.0 the JSON runs it performs write
only their `--output` document; the text format still auto-saves a markdown
report under `reports/`).

### The `--min-severity` lock

The baseline records the `--min-severity` it was generated at. Running the
comparison at a *different* severity is rejected rather than reported as a
regression, because the two sets of counts simply are not comparable. If you
want to change the severity floor, change it and regenerate the baseline in the
same commit.

---

## Reading the output

```
========================================================================
41Swara accuracy regression report
========================================================================
scanner version : 0.11.0
baseline        : tests/corpus/baseline.json
baseline taken  : 2026-08-30T10:09:27Z
min-severity    : low
clean tolerance : +0 total findings

CLEAN CORPUS  (every finding is a suspected FALSE POSITIVE)   total 55 -> 58
  CATEGORY                  BASE  CURRENT   DELTA
  ----------------------  ------  -------  ------
  AccessControl                3        3       0
  CompilerBug                 13       13       0
  Reentrancy                   3        6      +3 ^
  ...

CLEAN CORPUS -- files whose count changed
  CATEGORY                BASE  CURRENT   DELTA
  --------------------  ------  -------  ------
  03_reentrancy_guard.sol    4        7      +3 ^

REGRESSIONS
  x FALSE POSITIVE DRIFT: clean corpus went from 55 to 58 findings (+3,
    tolerance +0). Every finding on the clean corpus is a suspected false
    positive.

RESULT: FAIL
```

- **CLEAN CORPUS table** — the one that matters most. Any `^` here is new noise
  on code that is believed correct. A `v` is a false-positive fix.
- **VULN CORPUS table** — a `v` here may be a lost detection. Dropping a
  category to zero is always a failure.
- **files whose count changed** — printed only when a clean-corpus file's count
  moved, so you can jump straight to the file that regressed.
- **WARNINGS** — movement that did not breach a threshold. Worth reading; not
  fatal. A clean-corpus *decrease* is reported here as a prompt to lock the
  improvement into the baseline.
- **REGRESSIONS** — the reasons the run failed.

### What makes a run fail

1. **False-positive drift.** Total clean-corpus findings exceed
   `baseline.clean.total + tolerance`, or findings increase in any individual
   file/category/severity band. A removed false positive cannot pay for a new
   one elsewhere, even when the total decreases.
2. **False negative.** A `// EXPECT:` category is not reported on its own file.
3. **Lost detection.** A category that had a non-zero count on the vuln corpus
   in the baseline now has zero.
4. **Non-comparable options.** The run's `--min-severity` differs from the
   baseline's.
5. **Removed corpus files.** A file recorded in either baseline corpus has
   disappeared. Removing a fixture must be an explicit corpus review, not a
   way to remove its expectation or make the clean count fall.

Incomplete scans are setup errors (exit 2), including a false `scan_complete`,
reported file errors, or a `files_scanned` count that differs from the number
of `.sol` corpus files. Files without findings are absent from the scanner's
`results` array, so that count is necessary to distinguish clean files from
silently skipped files. Duplicate and out-of-corpus result paths are rejected.

Severity bands are cumulative: Critical, Critical+High, through all severities.
Escalating one Medium finding to High fails even when the finding count is
unchanged; downgrading Critical to High passes. The check applies independently
to each file/category combination, so a downgrade in one file cannot conceal
an escalation in another. The JSON result includes `severities` and
`per_file_category_severities` for inspection.

New baselines use schema 2 and include the joint counts. Schema 1 baselines
remain readable: when joint counts are absent, the harness checks separate
file counts, category counts, category presence per file, and aggregate severity
bands, and prints a warning about the missing detail. It never reconstructs
historical severity allocation from current output. A reviewed
`--update-baseline` run writes the full schema. These checks still measure
regression, not precision or root-cause recall; category-presence expectations
do not prove that the intended defect was identified. Different findings in
the same file/category/severity band can still offset each other; detecting
those substitutions requires expectations for specific detectors and locations.

The committed schema-1 baseline includes clean-corpus joint counts added from a
verified release run. These are reviewed current limits, not a reconstruction
of the historical report. Every older summary and threshold is preserved;
the detailed severity limits are tighter after earlier severity downgrades.

A change in the scanner's own version is a warning, not a failure.

The comparator itself has offline regression tests, including offsetting false
positives, severity escalation and downgrade, skipped or deleted files, legacy
baselines, and refused baseline updates:

```bash
python3 scripts/test_bench_compare.py
```

---

## What the count harness cannot see: rule liveness

Everything above compares **counts** against a committed baseline. That makes
regressions in what the scanner already detects visible, and it is structurally
blind to what the scanner *never* detected.

Consider a rule whose regex cannot match Solidity, or whose category is always
suppressed by a filter, or which a better sibling finding always dedups away.
It reports nothing, on any file, ever:

- the **clean corpus** total does not move — the rule adds no false positive;
- the **vuln corpus** total does not move either, because the corpus contains no
  instance of the shape;
- the **`// EXPECT:` markers** do not help. They assert that a *category* is
  reported on a file, and a dead rule's category is almost always still produced
  by some other rule, so the marker stays green.

A rule that never fires is indistinguishable from a clean codebase. Eleven of
them reached v0.14.0 in exactly that state — a regex that could never match, a
category whose filter always suppressed it, a guard that treated the rule's own
premise as its excuse — and not one of them moved a single number in this
harness.

### The liveness test

`src/scanner.rs`, test module `rule_liveness_tests`, test
`every_declared_rule_fires_on_something`. It runs on every `cargo test`.

It lives in-crate rather than under `tests/` because the catalogue is built by a
private function; only an in-crate test can enumerate it alongside the scanner
that consumes it. It sits next to `line_prefilter_tests`, which walks the same
fixtures for a different invariant.

What it does:

1. **Enumerates the catalogue** — `create_vulnerability_rules()` plus
   `create_version_specific_rules()` for all five compiler generations. Rules are
   grouped by title for the report and the allowlist, and each also carries its
   `RuleId`: the catalogue it came from and its index within it. 144 rules at the
   time of writing.
2. **Scans every `.sol` file** under `tests/corpus/vuln/`, `tests/corpus/clean/`,
   `tests/contracts/` (recursively) and `test_contracts/` — close to 300 files —
   with the scanner in its **default configuration**. The full pipeline, not the
   raw regexes: a rule that matches and is then filtered, reachability-dropped or
   merged away has not fired, and that is the point.
3. **Records the `RuleId` carried by every finding that survived**, and requires
   each declared title to have at least one of its positions among them. A title
   declared in several rule sets is alive if any of them fired — a rule gated to
   0.4 is not dead merely because the 0.8 corpus cannot reach it.

Liveness is keyed on that `RuleId`, not on the finding's title, because titles are
not unique across subsystems. `Unchecked Low-Level Call` and `Flash Loan Price
Manipulation Vector` are each declared by a regex rule in `src/vulnerabilities.rs`
**and** emitted independently by `src/advanced_analysis.rs`. For as long as the
sweep matched on the title string, either regex rule could have been broken
without the sweep noticing, because the analyzer's same-named finding kept
answering for it — the exact failure this module exists to catch, occurring inside
the module itself.

Keying on the identity the finding carries also removed a step. Reported titles
are not always the rule's title verbatim: an analyzer layer can prefix a bracketed
tag (`[EIP-3156] `, `[Threat Model] `, `[Slither] `) and some findings append the
contract or function they were found in after a colon
(`Unprotected Critical Function: withdraw`). The sweep used to strip both forms
back off before comparing, and skipping that was not a small error — its first run
reported 18 dead rules, all 18 of them prefixes. A `RuleId` is unaffected by
decoration, so that normalisation is gone.

Two properties hold the scheme up, and the sweep cannot notice losing either, so
`catalogue_ids_are_distinct_and_stable_across_builds` asserts them directly.
**Distinct**: every catalogue position must stamp a different id, because ids
shared between rules would let one rule's firing mark every rule sharing it alive
— green while guarding nothing. **Stable**: both builders must produce the same
rules in the same order on every call, because the sweep and the scanner each
build their own copy and compare ids across them.

### The allowlist

Some rules are legitimately unexercised — the corpus simply has no instance of
the shape. `UNEXERCISED_RULES` in the same module lists them, **each with a
one-line reason**, and it is as much the deliverable as the test is. It converts
an invisible hole into a reviewed list: every entry is a rule that nothing in the
suite guards, stated out loud, with a standing invitation to write the fixture
and delete the line.

The test asserts the list in **both directions**, so it cannot rot:

| Failure | Meaning | What to do |
| --- | --- | --- |
| A declared rule fired on nothing and is not listed | The rule is dead, or the corpus lacks its shape | Fix the rule, add a fixture, or add an entry with a reason |
| A listed rule fired | The rule is alive again | Delete the entry — while it is listed, the test does not guard that rule |
| A listed title is not in the catalogue | The rule was renamed or deleted | Drop the entry, or correct the title |

Entries marked `// pending: pre-0.8 corpus` are gated to compiler generations the
corpus barely contains; they are expected to disappear as pre-0.8 fixtures land.

### Reading a failure

Each dead rule is reported with its category, whether it is single-line or
multiline, which rule sets declare it, and a diagnosis that separates the two
causes you must tell apart:

```
  * Withdrawal Balance Update Logic
      category LogicError | multiline | applies to: base
      pattern matches NOTHING in the corpus -> the corpus lacks the shape, or the
      pattern cannot match Solidity at all

  * Unprotected Selfdestruct
      category AccessControl | single-line | applies to: 0.6, 0.7, 0.8
      pattern matches 4 file(s) but no finding survived -> a filter, a dedup group,
      or a version gate removed it; first match at
      tests/contracts/modern/phase6_modern_vulnerabilities.sol:38 selfdestruct(payable(msg.sender));
```

The first form means **write a fixture** (or the pattern is broken — check it
against real Solidity). The second means the shape *is* in the corpus and
something downstream removed the finding: usually a false-positive filter or a
deduplication group, occasionally a rule that can never outrank its sibling. The
second form is the more interesting failure; it is where the eleven dead rules of
v0.14.0 were hiding.

The diagnosis pass only runs when the test is failing, so a green run pays
nothing for it.

### Cost and scope

The sweep scans the whole fixture set in parallel and takes roughly 10–13 seconds
in a debug build. That is the price of the guarantee — a subset would leave the
un-sampled fixtures unable to keep any rule alive — and it is paid once per
`cargo test`, not per test.

The sweep covers the regex rule catalogue in `src/vulnerabilities.rs`. The EIP
analyzer keeps its own catalogue of titled patterns in `src/eip_analyzer.rs`
(`EIPAnalyzer::create_eip_vulnerabilities`), which is private to that module and
therefore out of reach; extending the sweep to it needs that constructor, or the
`eip_vulnerabilities` field, made `pub(crate)`. The same applies to the titled
detections in `advanced_analysis.rs`, `detections_2026.rs` and the DeFi
analyzers, which build findings inline rather than from an enumerable list. Their
findings carry no `RuleId`, which is also what stops them vouching for a catalogue
rule that happens to share their title.

---

## Updating the baseline

**Updating the baseline is a deliberate, reviewed act. It is not a way to
silence a regression.**

If the harness fails, the first question is always *"is the new finding real?"*
Only two answers justify touching `tests/corpus/baseline.json`:

- **The new findings are genuine.** The corpus file really did contain a bug, or
  a legitimately-detectable pattern was added to it. Fix the corpus file if it
  was meant to be clean; if the finding is correct and the file should keep it,
  update the baseline.
- **A false positive was fixed and the count went *down*.** Locking the lower
  number in is exactly the point — otherwise the improvement can silently
  regress later.

The procedure:

```bash
scripts/benchmark.sh --update-baseline
git diff tests/corpus/baseline.json      # read every changed number
```

Then, in the pull request description, state **which category moved, by how
much, and why**. A baseline diff with no explanation should not be approved.

Two guardrails are built in:

- `--update-baseline` **refuses to write** while any `// EXPECT:` in the vuln
  corpus is unmet. You cannot bake a false negative into the baseline.
- The baseline records the scanner version, the timestamp, and the scan options
  it was produced under, so a stale or mismatched baseline is visible in review.

The committed baseline was generated by an actual run of this harness, not
written by hand. Keep it that way.

---

## Adding a new corpus case

### Adding a clean case (a false positive you just fixed)

1. Write a `.sol` file into `tests/corpus/clean/` named `NN_short_name.sol`.
   Keep it small, self-contained (no imports — the corpus has no dependency
   resolution), and deterministic.
2. Open with a comment block naming the pattern under test and stating that
   every finding on the file is a suspected false positive.
3. Run `scripts/benchmark.sh`. It will fail, because the new file adds findings
   over the baseline total — that is expected for a new file.
4. Inspect those findings. If any remain, they are the false positives your
   change is *supposed* to remove; fix the rule first.
5. Regenerate the baseline with `--update-baseline` and explain the delta in
   the PR.

### Adding a vuln case (a detection you want to keep)

1. Write a `.sol` file into `tests/corpus/vuln/` named `NN_short_name.sol`.
2. Add `// EXPECT: <Category>` to the leading comment block, using the exact
   `VulnerabilityCategory` variant name from `src/vulnerabilities.rs`.
3. Comment the vulnerable line itself with `// VULNERABLE:` and one sentence
   explaining the bug, so a reviewer does not have to reverse-engineer intent.
4. Run `scripts/benchmark.sh --update-baseline`. If the scanner does not
   actually detect the bug, the update is refused and you are told which
   category is missing — that is a genuine false negative to fix before the case
   can be committed.

### Choosing the right corpus

If you are unsure whether a pattern is safe: it belongs in the **clean** corpus
only if you would be comfortable telling a user that a finding on it is a bug in
the scanner. Otherwise leave it out. The clean corpus is only useful while every
file in it is genuinely, defensibly correct.

---

## Scanner gaps found while building this corpus

Writing the vuln corpus surfaced real detection gaps. They are recorded here
rather than papered over, and the corpus was written around them so that the
baseline reflects honest current behaviour:

- **Unbounded `>=` pragmas are not detected.** `pragma solidity >=0.4.0;`
  produces no `PragmaIssues` finding, while `^0.7.6` and `^0.8.0` both do.
  `>=` with no upper bound is *strictly worse* than a caret range, so this is
  the more dangerous of the two going unreported.
  `08_floating_pragma.sol` therefore uses `^0.8.0`, which is detected.
- **`block.timestamp` is only flagged when directly compared.** The rule is
  `block\.timestamp\s*[<>=!]+`, so `block.timestamp % 15 == 0` and
  `block.timestamp - lastPlay < 3` slip past it — a modulo of the timestamp is
  a *textbook* manipulation primitive. `10_timestamp_dependence.sol` keeps the
  modulo case (as documentation of the gap) and adds a direct comparison so the
  file has a detectable expectation.
- **A swap that delegates to an external router is not flagged.** The
  `FrontRunning` / `MissingSwapDeadline` rules match on a `swap*` function
  declaration, but the original `15_front_running.sol` — which forwarded to a
  Uniswap-style router with `amountOutMin = 0` and `deadline = block.timestamp`
  — produced neither. The file now performs the swap in-contract so that it is
  detected. The router-forwarding pattern is extremely common in real
  integrations and is worth a rule.

None of these are fixed by this harness; they are candidates for follow-up work
in `src/vulnerabilities.rs`.

---

## Optional: benchmarking against upstream libraries

```bash
scripts/benchmark.sh --with-upstream
```

This clones three widely-audited Solidity libraries at **pinned tags** into a
gitignored `.bench-cache/` and reports their finding counts:

| Repository | Tag | Scanned subdirectory |
| --- | --- | --- |
| `OpenZeppelin/openzeppelin-contracts` | `v5.0.2` | `contracts` |
| `transmissions11/solmate` | `v7` | `src` |
| `Vectorized/solady` | `v0.0.201` | `src` |

These are large, heavily reviewed bodies of code, so a finding on them is
*probably* a false positive — which makes them a good sanity check on absolute
noise levels alongside the small vendored corpus. Observed at v0.11.0,
`--min-severity low`:

| Repository | Findings | Files | Largest category |
| --- | ---: | ---: | --- |
| openzeppelin-contracts v5.0.2 | 257 | 217 | `PragmaIssues` (125) |
| solmate v7 | 82 | 63 | `CallbackReentrancy` (19) |
| solady v0.0.201 | 261 | 54 | `AssemblyUsage` (111) |

Those three headline numbers are worth a look on their own: 125 `PragmaIssues`
on OpenZeppelin is one finding per two files for a library that deliberately
ships caret pragmas, and 111 `AssemblyUsage` findings on solady is one per
half-file for a library whose entire purpose is hand-written assembly.

Important properties of this mode:

- It is **off by default** and is **never run in the default CI path**. CI must
  not depend on a third party's repository being reachable.
- It is **advisory**: the upstream numbers are printed but do not affect the
  exit code.
- It **fails gracefully when offline**. A failed clone prints a clear message
  and the run continues on the vendored corpora.
- The tags are pinned. Bump them deliberately in their own commit — a moving
  target destroys the numbers' value as a regression signal.

`.bench-cache/` is gitignored. Delete it to force a fresh clone.

---

## Recall: does it find real audit bugs?

Everything above measures *noise* on small, planted cases. It cannot tell you
whether the scanner finds the bugs professional auditors find in real code.
`scripts/recall_benchmark.py` measures that: it scans a real protocol whose
confirmed bugs are public and counts how many of them the scanner reports.

```bash
scripts/recall_benchmark.py                        # build, fetch, scan, score
scripts/recall_benchmark.py --no-build --json      # scored result on stdout
scripts/recall_benchmark.py --verify-only          # check the ground truth against the source
scripts/recall_benchmark.py --from-json report.json --ground-truth benchmarks/recall/secondswap.json
scripts/recall_benchmark.py -- --ai --ai-deep      # everything after `--` goes to the scanner
```

Arguments after `--` go to the scanner unchanged, so the same benchmark
compares offline mode with the AI passes. **Runs with `--ai` make paid API
calls.** Use `--save-report` to keep the raw report and re-score it later with
`--from-json` without paying again.

### Ground truth

Each file in `benchmarks/recall/` pins an upstream repository at the audited
commit and lists every confirmed High and Medium from the published report,
with the line ranges the report cites. Only the scanned directory is fetched
(sparse, blob-filtered) into `.bench-cache/recall/<name>/`; the upstream code
is never vendored. Before scoring, the script checks that every cited location
exists in the fetched source, and refuses to score if one does not.

| Benchmark | Source | Bugs |
| --- | --- | --- |
| `secondswap` | Code4rena 2024-12, commit `214849c3` | 3 High, 20 Medium |

Observed on `secondswap`, offline mode, 0.14.0 plus the SecondSwap false-positive
fixes: 0 `MATCH`, 1 `LOCATION`, 22 `MISS`, a weighted recall of **2.2%**. The one
`LOCATION` is a Low "Missing Event Emission" finding that happens to sit on M-04's
lines. It does not describe M-04. Of the 39 findings, 7 are Medium or above and
none is Critical or High. That is roughly what a pattern scanner should score on
a business-logic contest, and it is the baseline the `--ai-scope protocol` passes
(see `docs/AI_REVIEW.md`) are meant to raise. No AI run has been scored yet.

### Scoring

For each ground-truth bug the strongest finding wins:

| Tier | Meaning | Weight |
| --- | --- | ---: |
| `MATCH` | Same file, within `--tolerance` lines (default 3) of a cited location, and the finding's title or description matches one of the bug's root-cause keywords. | 1 |
| `LOCATION` | Right place, but the finding does not name the defect. | 0.5 |
| `MISS` | Nothing near any cited location. | 0 |

A `MATCH` two or more severity levels below the bug is demoted to `LOCATION`.
One finding may `MATCH` several bugs, since it names each defect, but it earns
at most one `LOCATION` credit: several bugs cite overlapping ranges in the same
function, and a finding that names none of them should not count three times.
A finding that already `MATCH`es a bug earns no `LOCATION` credit elsewhere.
Keywords are matched only against what the finding *says* (title and
description), never its code snippet: the snippet quotes the source, which
would hand a keyword hit to any finding that merely sits on the right line.

This is an automated **proxy** for grading by root cause and fix, and it leans
generous: a keyword hit does not prove that the finding describes the same
defect. Every hit is printed next to the finding that earned it. Read them
before quoting a number, and treat the result as a trend line between
versions, not an accuracy claim. The run also prints how many Medium+ findings
sit near no known bug. That count is not proof of false positives (reports are
not exhaustive), but it is the cheapest noise signal available.

The benchmark is **advisory** and not part of CI: it needs the network and, in
AI mode, an API budget. `--min-recall 0.25` turns it into a gate for local or
scheduled use (exit 1 below the threshold).

### Adding a benchmark

Copy `benchmarks/recall/secondswap.json`. Pin the exact commit the contest
audited, list out-of-scope files under `exclude`, give every bug the report's
line ranges, and choose keywords that a correct finding would have to mention
(the variable or concept at the heart of the bug, not generic words like
"fee" when a sharper term exists). Then run `--verify-only`.

---

## Files

| Path | Role |
| --- | --- |
| `scripts/benchmark.sh` | Entry point: builds, scans, orchestrates. |
| `scripts/bench_compare.py` | Aggregation, baseline comparison, diff table (stdlib only). |
| `scripts/test_bench_compare.py` | Offline end-to-end tests of the comparison and baseline safeguards. |
| `tests/corpus/clean/` | False-positive corpus. |
| `tests/corpus/vuln/` | False-negative corpus, with `// EXPECT:` declarations. |
| `tests/corpus/baseline.json` | Committed baseline, generated by a real run. |
| `src/scanner.rs` | `rule_liveness_tests` — the dead-rule sweep, its allowlist, and the catalogue-id invariants the sweep rests on. |
| `.github/workflows/ci.yml` | The `benchmark` job that gates merges. |
| `scripts/recall_benchmark.py` | Recall against real audit findings (advisory, stdlib only). |
| `benchmarks/recall/*.json` | Pinned ground truth for the recall benchmark. |
