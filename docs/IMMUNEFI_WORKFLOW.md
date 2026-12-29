# Finding and validating more smart-contract vulnerabilities

Use [Immunefi Learn](https://immunefi.com/learn/) as a research index: its linked
library and bugfix reviews supply concrete failure mechanisms and fixes. This
integration uses those mechanisms to guide local analysis. It does not crawl the
website during a scan or send contracts to Immunefi.

## What changed

| Research case | Scanner improvement | Boundary |
| --- | --- | --- |
| [Beanstalk approval theft](https://immunefi.com/blog/bug-fix-reviews/beanstalk-logic-error-bugfix-review/) | `41S-108`, Arbitrary Token Approval Spend: an external/public function passes a caller-selected owner and recipient to a three-argument `transferFrom` or `safeTransferFrom` | Follows local aliases, branches and bounded in-contract helper calls; the original incident's library chain still requires manual/protocol review |
| [Zapper arbitrary calldata](https://immunefi.com/blog/bug-fix-reviews/zapper-arbitrary-call-data-bugfix-review/) | Arbitrary External Call follows input into `.call`, `functionCall`, `functionCallWithValue`, and calls with options | The previous blanket Critical `.call(data)` regex is replaced by local flow evidence; fixed typed actions and recognized privileged paths are excluded |
| [Immunefi Top 10](https://immunefi.com/immunefi-top-10/) | Both AI deep modes investigate authorization, accounting, rounding, callbacks, replay, initialization, oracle assumptions and governance | Findings still need reachable steps, prerequisites, a violated invariant and concrete impact; prompt changes have no measured recall claim |

The approval-spending rule distinguishes the token owner, the contract acting as
spender, and the external caller. A victim's approval of the contract is not an
authorization for every caller to choose where their tokens go. Findings include
the research reference, the relevant source line and remediation guidance.

These checks mask comments and string literals and isolate each contract. They
recognize owner/caller equality checks, local aliases, branch-specific guards,
read-only authorization helpers, modifier arguments and in-file inherited guards.
`nonReentrant`, a nonzero address check, and sufficient token allowance do not
authorize an unrelated caller. Caller-funded transfers, self-transfers and
fixed-recipient deposits are outside this narrow approval-spending rule.

## Run a useful first pass

Build the edited checkout, then scan the protocol's source directory with the
default analysis enabled. Keep Medium findings available during discovery.

```bash
cargo build --release --bin 41swara
./target/release/41swara /path/to/protocol/contracts --min-severity medium \
  --format json --output /tmp/protocol-findings.json

# Separate cross-contract overview (text report)
./target/release/41swara /path/to/protocol/contracts --project-analysis
```

Include dependencies/remappings so the scanner can resolve inherited guards.
Review configuration exclusions and rule overrides. Avoid `--fast` during a
thorough hunt because it disables several analysis passes. Disabling the false
positive filter can help diagnose a suspected missed finding, but is not a
general method for improving accuracy.

## Investigate business logic across the protocol

For a configured local Ollama model:

```bash
./target/release/41swara /path/to/protocol/contracts \
  --ai --provider ollama --ai-deep --ai-scope protocol --ai-rounds 3 \
  --ai-fp-policy annotate --min-severity medium
```

`annotate` preserves the original findings during investigation. With a hosted
provider, omit `--provider ollama`, configure its API key and set an appropriate
`--ai-max-cost`; that mode sends redacted source to the provider and incurs usage
costs. See [AI review](AI_REVIEW.md) for limits and incomplete-review reporting.
Neither a model's verdict nor a generated attack narrative proves exploitability.

## Turn candidates into evidence

1. Identify the entry point, actors, assets and exact invariant. For approval
   spending, distinguish approval to the router from permission granted to its caller.
2. Trace modifiers, inherited functions, helpers and all relevant branches. Check
   signed actions, operator permissions, internal allowance accounting and deployment
   configuration before accepting or rejecting the candidate.
3. Write a local Foundry test with an independent victim and caller. Establish
   the victim's balance and approval, exercise the candidate path and assert the
   unauthorized balance changes. Repeat against the guarded version; it must revert
   or preserve the victim's assets. For arithmetic candidates, test boundary values
   and conservation properties, not just whether a transaction succeeds.
4. Use the existing dynamic integration to run your prepared tests/fuzz harnesses:

   ```bash
   ./target/release/41swara /path/to/protocol --dynamic-analysis --dynamic-dry-run
   ./target/release/41swara /path/to/protocol --dynamic-analysis --dynamic-tool forge-fuzz
   ```

   Dynamic tools must be installed and the project must have meaningful tests.
   `--generate-poc` produces scaffolds that need implementation; it does not supply
   a validated exploit automatically.
5. Record the affected revision, source lines, prerequisites, demonstrated impact,
   reproduction command, output and proposed fix. Check the program's current scope
   and impact rules before submitting. Scanner severity/CVSS is an initial triage
   signal, not an Immunefi payout or severity determination.

## Coverage and validation limits

The pass starts at public/external contract functions and follows up to four call
frames within that contract. Library primitives require caller context and are
skipped by this pass. It does not resolve arbitrary struct-field flows, assembly,
cross-file action authorization or complete Solidity semantics. Loop/assembly/try
blocks invalidate local proof rather than being credited as protection. Guard
helpers are limited to three summary levels, and ambiguous overloads do not prove
authorization. In-file base definitions are included for guard checks; sinks in
inherited helper bodies are not expanded into derived callers.

Custom signature/operator guards and payload validation may need manual dismissal.
Known inherited guard names are provisionally trusted only when their definitions
are unavailable to this local pass. Branches and expressions have parsing budgets;
exceeding a budget loses proof instead of silently declaring the code safe.

Do not interpret a clean result as proof that approvals or funds are safe. The
rules model patterns inspired by the disclosures, not full replays of either
historical incident. The integration tests exercise vulnerable/safe source pairs
through the scanner; they are not EVM exploit executions.

```bash
cargo test --test immunefi_patterns_tests
cargo test --test accuracy_edge_cases_tests
cargo test --all-targets
scripts/benchmark.sh
```

The existing corpus benchmark gates false-positive growth and lost detections.
Keep the baseline unchanged when checking a rule change. A broader real-protocol
recall claim needs a labeled dataset and independently reproduced findings.
