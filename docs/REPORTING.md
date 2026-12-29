# Reading and generating reports

41Swara reports **review candidates**, with evidence and steps for validating
them. Severity describes potential impact; confidence describes the detector's
assessment; priority ranks investigation and remediation. None of these means
an exploit was executed or a vulnerability was independently confirmed.

The existing triage calculation is `min(10, CVSS × (0.5 + 0.5 × confidence/100)
× reference factor)`, with a reference factor of `1.2` when incident references
are present and `1.0` otherwise. If CVSS is unavailable, the scanner uses its
severity fallback. P1 starts at 7, P2 at 4, and P3 is below 4. This explains why
priority can differ from severity; the score is not an exploit probability.

## Choose an output

These commands use the source in this checkout. Installed `41` / `41swara`
binaries support the same flags after rebuilding/installing the updated version.

```bash
# Read findings and a scan summary in the terminal.
cargo run --locked -- contracts/

# Short Markdown report, including confidence, evidence, and incident comparisons.
cargo run --locked -- contracts/ --report -o security-report.md

# Audit-style Markdown: executive summary, priority matrix, and detailed findings.
cargo run --locked -- contracts/ --audit --project MyProtocol -o security-audit.md

# Structured findings for automation.
cargo run --locked -- contracts/ -f json -o security-report.json

# SARIF for code-scanning tools.
cargo run --locked -- contracts/ -f sarif -o security-report.sarif

# ABI-only review (without source-level evidence).
cargo run --locked -- Contract.abi.json --abi -f json -o abi-report.json

# Fail CI on reported High/Critical findings, using the same selection policy.
cargo run --locked -- contracts/ -f sarif -o security-report.sarif --fail-on high
```

Reporting filters, severity overrides, baselines, quiet mode, and exit-code
behavior remain in effect. A filtered-out finding is absent from the report;
changing the report presentation does not change detection or CI policy.
`--show-fixes` adds available suggestions to the terminal and short report.

## What a finding contains

- **Source evidence:** file/line, the reported operation, its snippet, and the
  detector's explanation. Unknown function names are not invented.
- **Triage:** reported severity, CVSS where available, confidence, priority,
  and weakness/CWE identifiers when mapped. Risk score is a ranking aid.
- **Validation status:** `needs_review`. High confidence, AI review, an attack
  narrative, or a historical incident is not an executed reproduction.
- **Incident comparison:** incident date, reported loss estimate, source links,
  and the detector's actual coverage. A similar pattern is explicitly distinct
  from detecting the original exploit. Historical losses are not estimates of
  funds at risk in the scanned contract.
- **Verification and remediation:** inspect prerequisites and reachable behavior,
  reproduce the invariant violation in an authorized local test with a control
  case, apply a fix, and rerun the relevant tests.

For approval-spending candidates (`41S-108`), reports include the Sifi and Butter
Network comparisons, with the limitations from the incident catalog. Return-data
copy candidates (`41S-109`) include the Superfluid Celo report. Credential
compromises and incidents without a supported source-level mapping do not become
per-finding evidence. See [the incident snapshot](RECENT_INCIDENTS.md).

Audit-style reports no longer manufacture generic “working” PoCs. They provide
verification steps instead. An example supplied through the library API is
labeled as not executed by the report generator. Attack narratives are labeled
as potential paths requiring validation.

The executive summary reports the **highest included severity** and a descriptive
mean CVSS. Adding informational findings cannot lower the highest severity.
Repository metadata is retained, but a repository-root URL is not presented as
a fabricated link to a source line.

## JSON and SARIF additions

Existing finding fields, including `exploit_references`, remain available.
The additions are:

| Meaning | JSON | SARIF |
| --- | --- | --- |
| Report context and snapshot date | `report_context` | `runs[].properties.reportContext` |
| Review status and triage | `results[].vulnerabilities[].review` | `runs[].results[].properties.review` |
| Structured incident sources and coverage | `review.recent_incidents[]` | `properties.review.recent_incidents[]` |
| Review steps | `review.verification_steps[]` | `properties.review.verification_steps[]` |
| Existing reference strings | `exploit_references[]` | `properties.exploit_references[]` |

`report_context.schema_version` versions these presentation annotations, starting
at `1`. The context records the incident snapshot's review date separately from
the report generation time. It is also present for empty and failed machine-readable
scans. JSON source-file, directory, and ABI scans share these annotations.
Library callers serializing raw `Vulnerability` objects can use
`reporting::findings_json()` to add the same review fields.

SARIF rule IDs, locations, severity, fingerprints, and unsuccessful-invocation
notifications are preserved. JSON `scan_complete`, errors, counts, and existing
finding fields are preserved. Consumers should continue to check completeness
before interpreting an empty results list.
Preflight errors such as invalid arguments or a nonexistent target can terminate
before a document is produced; also check the process exit code and stderr.

## Empty or incomplete results

An empty report means no findings matched the selected checks and filters. It
does not certify security or imply a complete audit. Unreadable or skipped files,
missing dependencies, and disabled checks limit the conclusions. Scan failures
retain their existing error metadata and exit behavior.

The incident catalog is an offline, curated snapshot, not a live incident feed.
It does not provide coverage of compromised keys, malicious frontends, or every
protocol-specific accounting failure.

## Try the reporting example

[`ReviewCandidates.sol`](../examples/reporting/ReviewCandidates.sol) is an
intentionally unsafe, synthetic input containing an approval-spending candidate
and an unbounded return-data capture. It has no deployed target.
An [example generated audit report](examples/reporting-audit.md) is included for review.

```bash
cargo run --locked -- examples/reporting/ReviewCandidates.sol \
  --audit --project "Reporting example" --include-swc 41S-108,41S-109 \
  -o example-audit.md
```

The example intentionally produces findings, so its scan can return a nonzero
finding exit code while successfully writing the report.

Regression checks:

```bash
cargo test --locked --test report_context_tests --test reporting_policy_tests
```
