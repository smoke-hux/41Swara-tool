#!/usr/bin/env python3
"""Accuracy-regression comparison for the 41Swara scanner benchmark harness.

Invoked by ``scripts/benchmark.sh``; not intended to be run directly.

Reads the raw JSON the scanner emitted for each corpus, aggregates per-category
and per-file finding counts, compares them against the committed baseline, and
decides whether the run is a regression.

Exit codes
----------
0   no regression
1   regression detected (false-positive drift, or a lost detection)
2   usage / input error

Only the Python standard library is used -- the harness must not add a
dependency to the project.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone
from typing import Any

SCHEMA_VERSION = 2
SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")

# ``// EXPECT: Category`` or ``// EXPECT: CatA, CatB`` in a vuln-corpus file.
EXPECT_RE = re.compile(r"^\s*//\s*EXPECT:\s*(.+?)\s*$")


# ---------------------------------------------------------------------------
# Parsing the scanner's output
# ---------------------------------------------------------------------------


def extract_json_object(raw: str) -> dict[str, Any]:
    """Pull the first complete JSON object out of the scanner's stdout.

    The scanner prints its JSON report to stdout, but banners or warnings may
    precede it depending on flags, so we locate the first ``{`` that begins a
    decodable object rather than assuming the stream is pure JSON.
    """
    decoder = json.JSONDecoder()
    for index, char in enumerate(raw):
        if char != "{":
            continue
        try:
            obj, _ = decoder.raw_decode(raw[index:])
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            return obj
    raise ValueError("no JSON object found in scanner output")


def summarise(raw_path: str, corpus_dir: str) -> dict[str, Any]:
    """Aggregate one scanner JSON report into category / per-file counts."""
    with open(raw_path, "r", encoding="utf-8") as handle:
        report = extract_json_object(handle.read())

    files = sorted(
        name for name in os.listdir(corpus_dir)
        if name.endswith(".sol") and os.path.isfile(os.path.join(corpus_dir, name))
    )
    if not files:
        raise ValueError(f"corpus contains no Solidity files: {corpus_dir}")
    # Clean files are intentionally omitted from `results`. The explicit scan count
    # is what distinguishes that from silently skipping a file with no findings.
    scanned = report.get("files_scanned")
    if type(scanned) is not int or scanned != len(files):
        raise ValueError(
            f"{corpus_dir}: expected {len(files)} scanned files, got {scanned!r}"
        )
    entries = report.get("results")
    if not isinstance(entries, list):
        raise ValueError("scanner report must contain a results array")

    categories: dict[str, int] = {}
    per_file: dict[str, int] = dict.fromkeys(files, 0)
    per_file_categories: dict[str, list[str]] = {name: [] for name in files}
    per_file_category_severities: dict[str, dict[str, dict[str, int]]] = {
        name: {} for name in files
    }
    severities: dict[str, int] = {}
    total = 0
    reported: set[str] = set()

    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("file"), str):
            raise ValueError("scanner result must name its source file")
        rel = os.path.relpath(entry["file"], corpus_dir)
        if rel not in per_file:
            raise ValueError(f"scanner reported a file outside this corpus: {entry['file']}")
        if rel in reported:
            raise ValueError(f"scanner reported the same file twice: {rel}")
        reported.add(rel)
        vulns = entry.get("vulnerabilities")
        if vulns is None:
            vulns = []
        if not isinstance(vulns, list):
            raise ValueError(f"{rel}: vulnerabilities must be an array")
        per_file[rel] = len(vulns)
        seen: set[str] = set()
        for vuln in vulns:
            if not isinstance(vuln, dict):
                raise ValueError(f"{rel}: finding must be an object")
            category = category_name(vuln.get("category"))
            categories[category] = categories.get(category, 0) + 1
            severity = vuln.get("severity")
            if severity not in SEVERITIES:
                raise ValueError(f"{rel}: unknown finding severity {severity!r}")
            severities[severity] = severities.get(severity, 0) + 1
            counts = per_file_category_severities[rel].setdefault(category, {})
            counts[severity] = counts.get(severity, 0) + 1
            seen.add(category)
            total += 1
        per_file_categories[rel] = sorted(seen)

    # An incomplete scan invalidates the comparison: a file the scanner skipped or
    # crashed on contributes zero findings, which reads as an improvement on the clean
    # corpus and as a regression on the vuln corpus. Carried through so `main()` can
    # refuse to compare (the harness used to ignore both fields entirely).
    errors = report.get("errors")
    if errors is None:
        errors = []
    if not isinstance(errors, list) or any(not isinstance(entry, dict) for entry in errors):
        raise ValueError("scanner report errors must be an array of objects")
    scan_errors = [
        {
            "file": entry.get("file", "?"),
            "kind": entry.get("kind", "?"),
            "error": entry.get("error", ""),
        }
        for entry in errors
    ]

    return {
        "scan_complete": report.get("scan_complete") is True and not scan_errors,
        "scan_errors": scan_errors,
        "files": len(per_file),
        "total": total,
        "categories": dict(sorted(categories.items())),
        "severities": dict(sorted(severities.items())),
        "per_file": dict(sorted(per_file.items())),
        "per_file_categories": dict(sorted(per_file_categories.items())),
        "per_file_category_severities": {
            name: {
                category: dict(sorted(counts.items()))
                for category, counts in sorted(by_category.items())
            }
            for name, by_category in sorted(per_file_category_severities.items())
        },
    }


def category_name(category: Any) -> str:
    """Normalise a serialised ``VulnerabilityCategory`` to a plain string.

    Unit-like variants serialise as a bare string; if a variant ever gains
    fields it would serialise as a single-key object, so handle that too rather
    than silently bucketing everything under ``Unknown``.
    """
    if isinstance(category, str):
        return category
    if isinstance(category, dict) and len(category) == 1:
        return next(iter(category))
    return "Unknown"


def read_expectations(corpus_dir: str) -> dict[str, list[str]]:
    """Read the ``// EXPECT: <Category>`` declarations from a vuln corpus.

    The marker must appear in the file's leading comment block (the first 15
    lines), so that a stray ``EXPECT`` deeper in a contract body cannot
    accidentally become a test expectation.
    """
    expectations: dict[str, list[str]] = {}
    for name in sorted(os.listdir(corpus_dir)):
        if not name.endswith(".sol"):
            continue
        found: list[str] = []
        with open(os.path.join(corpus_dir, name), "r", encoding="utf-8") as handle:
            for lineno, line in enumerate(handle):
                if lineno >= 15:
                    break
                match = EXPECT_RE.match(line)
                if match:
                    found.extend(
                        part.strip() for part in match.group(1).split(",") if part.strip()
                    )
        expectations[name] = found
    return expectations


# ---------------------------------------------------------------------------
# Comparison
# ---------------------------------------------------------------------------


def diff_rows(baseline: dict[str, int], current: dict[str, int]) -> list[tuple[str, int, int, int]]:
    rows = []
    for key in sorted(set(baseline) | set(current)):
        before = baseline.get(key, 0)
        after = current.get(key, 0)
        rows.append((key, before, after, after - before))
    return rows


def severity_increases(before: dict[str, int], after: dict[str, int]) -> list[str]:
    """Compare cumulative severity bands, so a downgrade is not new noise.

    Comparing High alone would call Critical -> High a regression. Comparing
    Critical, then Critical+High, and so on catches escalation while allowing
    genuine downgrades and removals.
    """
    old_count = new_count = 0
    increases = []
    for severity in SEVERITIES:
        old_count += before.get(severity, 0)
        new_count += after.get(severity, 0)
        if new_count > old_count:
            increases.append(f"{severity}+ {old_count} -> {new_count}")
    return increases


def clean_bucket_regressions(baseline: dict[str, Any], current: dict[str, Any]) -> list[str]:
    """Do not let a removed false positive pay for new noise elsewhere."""
    failures = []
    old_details = baseline.get("per_file_category_severities")
    if old_details is not None:
        for name, categories in current["per_file_category_severities"].items():
            for category, counts in categories.items():
                before = old_details.get(name, {}).get(category, {})
                increases = severity_increases(before, counts)
                if increases:
                    failures.append(
                        f"FALSE POSITIVE DRIFT: {name} / {category}: " + "; ".join(increases)
                    )
        return failures

    # Schema 1 did not record joint file/category/severity counts. Preserve all
    # the checks its information supports, and warn in main about the remaining
    # blind spot rather than inventing historical detail from today's findings.
    for label, key in (("file", "per_file"), ("category", "categories")):
        for name, before, after, delta in diff_rows(baseline.get(key, {}), current[key]):
            if delta > 0:
                failures.append(f"FALSE POSITIVE DRIFT: {label} {name}: {before} -> {after}")
    for name, categories in current["per_file_categories"].items():
        new_categories = set(categories) - set(baseline.get("per_file_categories", {}).get(name, []))
        for category in sorted(new_categories):
            failures.append(f"FALSE POSITIVE DRIFT: {name} newly reports {category}")
    increases = severity_increases(baseline.get("severities", {}), current["severities"])
    if increases:
        failures.append("FALSE POSITIVE SEVERITY DRIFT: " + "; ".join(increases))
    return failures


def validate_baseline(baseline: Any) -> None:
    """Reject malformed/unknown baselines instead of silently weakening a gate."""
    if not isinstance(baseline, dict) or baseline.get("schema_version") not in (1, SCHEMA_VERSION):
        raise ValueError("baseline schema_version must be 1 or 2")
    tolerance = baseline.get("tolerance", {})
    if not isinstance(tolerance, dict):
        raise ValueError("baseline tolerance must be an object")
    limit = tolerance.get("clean_total_increase", 0)
    if type(limit) is not int or limit < 0:
        raise ValueError("baseline clean_total_increase must be a non-negative integer")
    if not isinstance(baseline.get("scan_options", {}), dict):
        raise ValueError("baseline scan_options must be an object")

    def counts(value: Any, label: str) -> None:
        if not isinstance(value, dict) or any(
            not isinstance(key, str) or type(count) is not int or count < 0
            for key, count in value.items()
        ):
            raise ValueError(f"{label} must map names to non-negative integer counts")

    for label in ("clean", "vuln"):
        summary = baseline.get(label)
        if not isinstance(summary, dict):
            raise ValueError(f"baseline has no {label} summary")
        for key in ("categories", "severities", "per_file"):
            counts(summary.get(key), f"{label}.{key}")
        total = summary.get("total")
        if type(total) is not int or total < 0 or any(
            sum(summary[key].values()) != total
            for key in ("categories", "severities", "per_file")
        ):
            raise ValueError(f"{label}: file, category and severity counts must agree with total")
        categories = summary.get("per_file_categories")
        if not isinstance(categories, dict) or any(
            not isinstance(names, list) or any(not isinstance(name, str) for name in names)
            for names in categories.values()
        ):
            raise ValueError(f"{label}.per_file_categories must map files to category arrays")
        if set(categories) != set(summary["per_file"]):
            raise ValueError(f"{label} file inventories disagree")
        details = summary.get("per_file_category_severities")
        if details is None and baseline["schema_version"] == 1:
            continue
        if not isinstance(details, dict) or set(details) != set(summary["per_file"]):
            raise ValueError(f"{label}.per_file_category_severities must cover every corpus file")
        for name, by_category in details.items():
            if not isinstance(by_category, dict):
                raise ValueError(f"{label}.{name}: expected category counts")
            if set(by_category) != set(categories[name]):
                raise ValueError(f"{label}.{name}: detailed categories disagree with the file categories")
            for category, by_severity in by_category.items():
                counts(by_severity, f"{label}.{name}.{category}")
                if any(severity not in SEVERITIES for severity in by_severity):
                    raise ValueError(f"{label}.{name}.{category}: unknown severity")
            if sum(sum(values.values()) for values in by_category.values()) != summary["per_file"][name]:
                raise ValueError(f"{label}.{name}: detailed counts disagree with the file total")


def render_table(title: str, rows: list[tuple[str, int, int, int]], stream) -> None:
    print(f"\n{title}", file=stream)
    if not rows:
        print("  (no findings on either side)", file=stream)
        return
    width = max(len("CATEGORY"), max(len(r[0]) for r in rows))
    print(
        f"  {'CATEGORY'.ljust(width)}  {'BASE':>6}  {'CURRENT':>7}  {'DELTA':>6}",
        file=stream,
    )
    print(f"  {'-' * width}  {'-' * 6}  {'-' * 7}  {'-' * 6}", file=stream)
    for name, before, after, delta in rows:
        if delta == 0:
            marker = "   "
            shown = "0"
        elif delta > 0:
            marker = " ^ "
            shown = f"+{delta}"
        else:
            marker = " v "
            shown = str(delta)
        print(
            f"  {name.ljust(width)}  {before:>6}  {after:>7}  {shown:>6}{marker}",
            file=stream,
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clean-raw", required=True, help="scanner JSON for the clean corpus")
    parser.add_argument("--vuln-raw", required=True, help="scanner JSON for the vuln corpus")
    parser.add_argument("--clean-dir", required=True)
    parser.add_argument("--vuln-dir", required=True)
    parser.add_argument("--baseline", required=True, help="path to baseline.json")
    parser.add_argument("--scanner-version", default="unknown")
    parser.add_argument("--min-severity", default="low")
    parser.add_argument("--tolerance", type=int, default=None,
                        help="allowed increase in total clean-corpus findings")
    parser.add_argument("--update-baseline", action="store_true")
    parser.add_argument("--json", action="store_true", help="machine-readable output on stdout")
    args = parser.parse_args()
    if args.tolerance is not None and args.tolerance < 0:
        parser.error("--tolerance must be non-negative")

    # Human-readable narration goes to stderr in --json mode so that stdout
    # stays a single parseable document.
    out = sys.stderr if args.json else sys.stdout

    try:
        clean = summarise(args.clean_raw, args.clean_dir)
        vuln = summarise(args.vuln_raw, args.vuln_dir)
    except (OSError, ValueError) as exc:
        print(f"error: could not read scanner output: {exc}", file=sys.stderr)
        return 2

    # Refuse to compare an incomplete scan against the baseline.
    incomplete = [
        (label, summary)
        for label, summary in (("clean", clean), ("vuln", vuln))
        if not summary.get("scan_complete", True)
    ]
    if incomplete:
        for label, summary in incomplete:
            print(
                f"error: the {label} corpus scan did not complete "
                f"({len(summary.get('scan_errors', []))} file(s) not scanned); "
                f"the comparison would be meaningless",
                file=sys.stderr,
            )
            for entry in summary.get("scan_errors", [])[:10]:
                print(f"  [{entry['kind']}] {entry['file']}: {entry['error']}", file=sys.stderr)
        return 2

    try:
        expectations = read_expectations(args.vuln_dir)
    except OSError as exc:
        print(f"error: could not read corpus expectations: {exc}", file=sys.stderr)
        return 2

    # --- false negatives: an expected category vanished from its file --------
    false_negatives = []
    for name, expected in sorted(expectations.items()):
        if not expected:
            false_negatives.append({"file": name, "missing": ["<no EXPECT declared>"]})
            continue
        observed = set(vuln["per_file_categories"].get(name, []))
        missing = [category for category in expected if category not in observed]
        if missing:
            false_negatives.append({"file": name, "missing": missing})

    current = {
        "schema_version": SCHEMA_VERSION,
        "generated_by": "scripts/benchmark.sh",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "scanner_version": args.scanner_version,
        "scan_options": {"min_severity": args.min_severity},
        "tolerance": {"clean_total_increase": args.tolerance if args.tolerance is not None else 0},
        "clean": clean,
        "vuln": vuln,
    }

    if args.update_baseline:
        if false_negatives:
            print(
                "refusing to write a baseline while the vuln corpus has unmet "
                "expectations -- fix the EXPECT declarations or the detection first:",
                file=sys.stderr,
            )
            for item in false_negatives:
                print(f"  {item['file']}: missing {', '.join(item['missing'])}", file=sys.stderr)
            return 2
        os.makedirs(os.path.dirname(os.path.abspath(args.baseline)), exist_ok=True)
        with open(args.baseline, "w", encoding="utf-8") as handle:
            json.dump(current, handle, indent=2, sort_keys=False)
            handle.write("\n")
        print(f"baseline written: {args.baseline}", file=out)
        print(
            f"  clean: {clean['total']} findings over {clean['files']} files\n"
            f"  vuln:  {vuln['total']} findings over {vuln['files']} files",
            file=out,
        )
        if args.json:
            json.dump({"status": "baseline-updated", "baseline": current}, sys.stdout, indent=2)
            sys.stdout.write("\n")
        return 0

    try:
        with open(args.baseline, "r", encoding="utf-8") as handle:
            baseline = json.load(handle)
        validate_baseline(baseline)
    except OSError as exc:
        print(
            f"error: baseline not found at {args.baseline} ({exc}).\n"
            f"       Generate it deliberately with: scripts/benchmark.sh --update-baseline",
            file=sys.stderr,
        )
        return 2
    except json.JSONDecodeError as exc:
        print(f"error: baseline is not valid JSON: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"error: invalid baseline: {exc}", file=sys.stderr)
        return 2

    base_clean = baseline.get("clean", {})
    base_vuln = baseline.get("vuln", {})
    tolerance = args.tolerance
    if tolerance is None:
        tolerance = int(baseline.get("tolerance", {}).get("clean_total_increase", 0))
    if tolerance < 0:
        print("error: baseline clean_total_increase must be non-negative", file=sys.stderr)
        return 2

    failures: list[str] = []
    warnings: list[str] = []

    base_options = baseline.get("scan_options", {})
    if base_options.get("min_severity", args.min_severity) != args.min_severity:
        failures.append(
            f"scan options differ from the baseline: baseline was recorded at "
            f"--min-severity {base_options.get('min_severity')}, this run used "
            f"--min-severity {args.min_severity}. Counts are not comparable."
        )
    if baseline.get("scanner_version") != args.scanner_version:
        warnings.append(
            f"scanner version changed since the baseline "
            f"({baseline.get('scanner_version')} -> {args.scanner_version})"
        )
    if "per_file_category_severities" not in base_clean:
        warnings.append(
            "legacy baseline lacks joint file/category/severity counts; only separate "
            "file, category, and severity gates are available. Review a "
            "--update-baseline run to enable the full gate."
        )
    for label, before, after in (("clean", base_clean, clean), ("vuln", base_vuln, vuln)):
        for name in sorted(set(before["per_file"]) - set(after["per_file"])):
            failures.append(
                f"CORPUS FILE REMOVED: {label}/{name} was in the baseline; "
                "restore it or deliberately review the corpus change"
            )

    # --- rule 1: false-positive drift on the clean corpus ---------------------
    clean_base_total = int(base_clean.get("total", 0))
    clean_delta = clean["total"] - clean_base_total
    if clean_delta > tolerance:
        failures.append(
            f"FALSE POSITIVE DRIFT: clean corpus went from {clean_base_total} to "
            f"{clean['total']} findings (+{clean_delta}, tolerance +{tolerance}). "
            f"Every finding on the clean corpus is a suspected false positive."
        )
    elif clean_delta > 0:
        warnings.append(
            f"clean corpus findings rose by {clean_delta} (within the +{tolerance} tolerance)"
        )
    elif clean_delta < 0:
        warnings.append(
            f"clean corpus findings FELL by {-clean_delta} overall. Review per-file "
            "regressions before updating the baseline to lock in the improvement."
        )
    # The total tolerance never permits new local noise or severity escalation.
    failures.extend(clean_bucket_regressions(base_clean, clean))

    # --- rule 2: a planted vulnerability stopped being detected --------------
    for item in false_negatives:
        failures.append(
            f"FALSE NEGATIVE: {item['file']} expects {', '.join(item['missing'])} "
            f"but the scanner did not report it"
        )

    # --- rule 3: a category the baseline detected went to zero ---------------
    for category, count in sorted(base_vuln.get("categories", {}).items()):
        if count > 0 and vuln["categories"].get(category, 0) == 0:
            failures.append(
                f"LOST DETECTION: category {category} had {count} findings on the "
                f"vuln corpus in the baseline and now has 0"
            )

    vuln_delta = vuln["total"] - int(base_vuln.get("total", 0))
    if vuln_delta < 0:
        warnings.append(
            f"vuln corpus findings fell by {-vuln_delta} -- check this is intentional"
        )

    # --- report --------------------------------------------------------------
    print("=" * 72, file=out)
    print("41Swara accuracy regression report", file=out)
    print("=" * 72, file=out)
    print(f"scanner version : {args.scanner_version}", file=out)
    print(f"baseline        : {args.baseline}", file=out)
    print(f"baseline taken  : {baseline.get('generated_at', 'unknown')}", file=out)
    print(f"min-severity    : {args.min_severity}", file=out)
    print(f"clean tolerance : +{tolerance} total findings", file=out)
    print("local tolerance : +0 per file/category/severity band", file=out)

    render_table(
        f"CLEAN CORPUS  (every finding is a suspected FALSE POSITIVE)   "
        f"total {clean_base_total} -> {clean['total']}",
        diff_rows(base_clean.get("categories", {}), clean["categories"]),
        out,
    )
    render_table(
        f"VULN CORPUS   (a missing finding is a FALSE NEGATIVE)         "
        f"total {base_vuln.get('total', 0)} -> {vuln['total']}",
        diff_rows(base_vuln.get("categories", {}), vuln["categories"]),
        out,
    )

    clean_file_rows = [
        row
        for row in diff_rows(base_clean.get("per_file", {}), clean["per_file"])
        if row[3] != 0
    ]
    if clean_file_rows:
        render_table("CLEAN CORPUS -- files whose count changed", clean_file_rows, out)

    if warnings:
        print("\nWARNINGS", file=out)
        for warning in warnings:
            print(f"  ! {warning}", file=out)

    if failures:
        print("\nREGRESSIONS", file=out)
        for failure in failures:
            print(f"  x {failure}", file=out)
        print(
            "\nRESULT: FAIL\n"
            "  Fix the rule that caused the drift. Updating the baseline is a\n"
            "  deliberate, reviewed act -- never a way to silence a regression.\n"
            "  See docs/BENCHMARKING.md.",
            file=out,
        )
    else:
        print("\nRESULT: PASS -- no accuracy regression against the baseline.", file=out)

    if args.json:
        json.dump(
            {
                "status": "fail" if failures else "pass",
                "scanner_version": args.scanner_version,
                "min_severity": args.min_severity,
                "tolerance": tolerance,
                "failures": failures,
                "warnings": warnings,
                "false_negatives": false_negatives,
                "clean": {
                    "baseline_total": clean_base_total,
                    "current_total": clean["total"],
                    "delta": clean_delta,
                    "categories": clean["categories"],
                    "severities": clean["severities"],
                    "per_file": clean["per_file"],
                    "per_file_category_severities": clean["per_file_category_severities"],
                },
                "vuln": {
                    "baseline_total": base_vuln.get("total", 0),
                    "current_total": vuln["total"],
                    "delta": vuln_delta,
                    "categories": vuln["categories"],
                    "severities": vuln["severities"],
                    "per_file": vuln["per_file"],
                    "per_file_category_severities": vuln["per_file_category_severities"],
                },
            },
            sys.stdout,
            indent=2,
        )
        sys.stdout.write("\n")

    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
