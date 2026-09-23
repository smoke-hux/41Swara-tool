#!/usr/bin/env python3
"""Recall benchmark for the 41Swara scanner: how many *real* audit findings does it catch?

``scripts/benchmark.sh`` guards against false-positive drift on planted bugs. This
script answers the other question: pointed at a real protocol whose confirmed bugs are
public (a Code4rena contest with a published report), how many of those bugs does the
scanner report?

Each ground-truth file in ``benchmarks/recall/`` pins an upstream repository at the
audited commit and lists every confirmed High/Medium with the line ranges the report
cites. The upstream source is fetched into ``.bench-cache/recall/`` on demand and never
vendored.

Scoring (per ground-truth bug, strongest finding wins)
------------------------------------------------------
MATCH     a finding in the same file within ``--tolerance`` lines of a cited location
          whose title/description matches one of the bug's root-cause keywords.
LOCATION  a finding at the right place that does not name the defect.
MISS      nothing near any cited location.

A MATCH whose severity is two or more levels below the bug's is demoted to LOCATION,
mirroring the usual "severity gap" rule for partial credit. One finding may MATCH
several bugs, but may earn at most one LOCATION credit (ground-truth ranges overlap).

Weighted recall = (MATCH + 0.5 * LOCATION) / bugs.

This is an automated *proxy* for root-cause grading, and it errs generous: a keyword
hit is not proof the finding describes the same defect or proposes the same fix.
Every hit is printed with the finding that earned it so a reviewer can confirm it.
Treat the numbers as a trend line between versions, not a claim of accuracy.

Exit codes: 0 scored (or ``--min-recall`` met), 1 below ``--min-recall``, 2 usage/setup
error. Only the Python standard library is used.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
GT_DIR = REPO_ROOT / "benchmarks" / "recall"
CACHE_DIR = REPO_ROOT / ".bench-cache" / "recall"

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
TIER_SCORE = {"MATCH": 1.0, "LOCATION": 0.5, "MISS": 0.0}


def die(msg: str) -> None:
    print(f"recall_benchmark: {msg}", file=sys.stderr)
    sys.exit(2)


def log(msg: str) -> None:
    print(msg, file=sys.stderr)


# ---------------------------------------------------------------------------------
# Ground truth and upstream source
# ---------------------------------------------------------------------------------


def load_ground_truth(path: Path) -> dict[str, Any]:
    try:
        gt = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as err:
        die(f"cannot read ground truth {path}: {err}")
    for key in ("name", "repo", "commit", "scan_dir", "bugs"):
        if key not in gt:
            die(f"{path}: missing required key {key!r}")
    for bug in gt["bugs"]:
        if not bug.get("locations"):
            die(f"{path}: {bug.get('id')} has no locations")
        for kw in bug.get("keywords", []):
            try:
                re.compile(kw)
            except re.error as err:
                die(f"{path}: {bug['id']} keyword {kw!r} is not a valid regex: {err}")
    return gt


def git(args: list[str], cwd: Path) -> None:
    result = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)
    if result.returncode != 0:
        die(f"git {' '.join(args)} failed in {cwd}:\n{result.stderr.strip()}")


def fetch_source(gt: dict[str, Any]) -> Path:
    """Return the scan directory at the pinned commit, fetching it if needed.

    Only ``scan_dir`` is materialised (sparse, blob-filtered): contest repos commit
    their whole dependency tree, which makes a plain clone slow for no benefit.
    """
    dest = CACHE_DIR / gt["name"]
    scan = dest / gt["scan_dir"]
    marker = dest / ".recall-commit"
    if scan.is_dir() and marker.is_file() and marker.read_text().strip() == gt["commit"]:
        return scan

    log(f"==> fetching {gt['repo']} @ {gt['commit'][:12]} ({gt['scan_dir']}/ only)")
    dest.mkdir(parents=True, exist_ok=True)
    if not (dest / ".git").is_dir():
        git(["init", "--quiet"], dest)
        git(["remote", "add", "origin", gt["repo"]], dest)
    git(["sparse-checkout", "set", "--no-cone", f"/{gt['scan_dir']}/"], dest)
    git(["fetch", "--quiet", "--depth", "1", "--filter=blob:none", "origin", gt["commit"]], dest)
    git(["checkout", "--quiet", "--force", "FETCH_HEAD"], dest)
    if not scan.is_dir():
        die(f"{gt['scan_dir']}/ not present at {gt['commit']}")
    marker.write_text(gt["commit"] + "\n")
    return scan


def check_locations(gt: dict[str, Any], scan: Path) -> list[str]:
    """Every cited location must exist in the fetched source; returns problems."""
    problems = []
    files = {p.name: p for p in scan.rglob("*.sol")}
    for bug in gt["bugs"]:
        for loc in bug["locations"]:
            path = files.get(loc["file"])
            if path is None:
                problems.append(f"{bug['id']}: {loc['file']} not found under {gt['scan_dir']}/")
                continue
            n = len(path.read_text(encoding="utf-8", errors="replace").splitlines())
            lo, hi = loc["lines"]
            if not (1 <= lo <= hi <= n):
                problems.append(f"{bug['id']}: {loc['file']} lines {lo}-{hi} outside 1-{n}")
    return problems


# ---------------------------------------------------------------------------------
# Running the scanner
# ---------------------------------------------------------------------------------


def scanner_binary(explicit: str | None) -> Path:
    if explicit:
        return Path(explicit)
    target = Path(os.environ.get("CARGO_TARGET_DIR", REPO_ROOT / "target"))
    return target / "release" / "41swara"


def run_scanner(binary: Path, scan: Path, excludes: list[str], extra: list[str], out: Path) -> None:
    cmd = [str(binary), str(scan), "--format", "json", "-o", str(out)]
    for pattern in excludes:
        cmd += ["--exclude-pattern", f"**/{pattern}"]
    cmd += extra
    log(f"==> {' '.join(cmd)}")
    # Run from a scratch directory, as benchmark.sh does, so nothing is written
    # into the repository.
    with tempfile.TemporaryDirectory() as cwd:
        result = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    # Findings produce a non-zero exit by design; only a missing report is fatal.
    if not out.is_file() or out.stat().st_size == 0:
        die(f"scanner produced no report (exit {result.returncode}):\n{result.stderr[-2000:]}")


def load_findings(report: Path, excludes: list[str]) -> list[dict[str, Any]]:
    try:
        doc = json.loads(report.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as err:
        die(f"cannot read scanner report {report}: {err}")
    findings = []
    for result in doc.get("results", []):
        name = Path(result.get("file", "")).name
        # Filtered here as well as at scan time so --from-json reports score the same.
        if name in excludes:
            continue
        for v in result.get("vulnerabilities", []):
            findings.append(
                {
                    "file": name,
                    "line": int(v.get("line_number") or 0),
                    "end_line": int(v.get("end_line_number") or v.get("line_number") or 0),
                    "severity": str(v.get("severity", "")).lower(),
                    "title": str(v.get("title", "")),
                    "category": str(v.get("category", "")),
                    # Only what the finding *says*. The code snippet is excluded: it
                    # quotes the source, so it would hand a keyword hit to any finding
                    # that merely sits on the right line.
                    "text": " ".join(str(v.get(k) or "") for k in ("title", "description")),
                }
            )
    return findings


# ---------------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------------


def near(finding: dict[str, Any], loc: dict[str, Any], tolerance: int) -> bool:
    if finding["file"] != loc["file"]:
        return False
    lo, hi = loc["lines"]
    return finding["line"] <= hi + tolerance and finding["end_line"] >= lo - tolerance


def classify(bug: dict[str, Any], f: dict[str, Any], tolerance: int) -> str:
    """Tier one finding earns against one bug, ignoring every other bug."""
    if not any(near(f, loc, tolerance) for loc in bug["locations"]):
        return "MISS"
    if any(re.search(k, f["text"], re.IGNORECASE) for k in bug.get("keywords", [])):
        gap = SEVERITY_RANK.get(bug["severity"].lower(), 2) - SEVERITY_RANK.get(f["severity"], 0)
        return "LOCATION" if gap >= 2 else "MATCH"
    return "LOCATION"


def assign(bugs: list[dict[str, Any]], findings: list[dict[str, Any]], tolerance: int) -> list[dict[str, Any]]:
    """Pick each bug's strongest finding.

    A MATCH names the defect, so one finding may MATCH several bugs. A bare
    LOCATION hit proves nothing about which bug it is, and ground-truth ranges
    overlap (several bugs cite the same function), so each finding may earn at
    most one LOCATION credit. Those are handed out to the bugs with the fewest
    candidates first, so a contested finding goes where it is the only option.
    """
    tiers = [[classify(b, f, tolerance) for f in findings] for b in bugs]
    chosen: list[tuple[str, dict[str, Any] | None]] = [("MISS", None)] * len(bugs)
    for i, row in enumerate(tiers):
        if "MATCH" in row:
            chosen[i] = ("MATCH", findings[row.index("MATCH")])

    open_bugs = [i for i in range(len(bugs)) if chosen[i][0] != "MATCH"]
    open_bugs.sort(key=lambda i: sum(t == "LOCATION" for t in tiers[i]))
    # A finding that MATCHed a bug has been explained; it earns no extra LOCATION.
    used = {j for row in tiers for j, tier in enumerate(row) if tier == "MATCH"}
    for i in open_bugs:
        for j, tier in enumerate(tiers[i]):
            if tier == "LOCATION" and j not in used:
                used.add(j)
                chosen[i] = ("LOCATION", findings[j])
                break

    return [
        {"id": b["id"], "severity": b["severity"], "title": b["title"], "tier": tier, "finding": f}
        for b, (tier, f) in zip(bugs, chosen)
    ]


def score(gt: dict[str, Any], findings: list[dict[str, Any]], tolerance: int) -> dict[str, Any]:
    rows = assign(gt["bugs"], findings, tolerance)
    total = len(rows)
    counts = {t: sum(r["tier"] == t for r in rows) for t in TIER_SCORE}
    weighted = sum(TIER_SCORE[r["tier"]] for r in rows)
    # Medium+ findings that sit near no cited location at all. Not proof of a false
    # positive (the report is not exhaustive), but the closest cheap noise signal.
    far = [
        f for f in findings
        if SEVERITY_RANK.get(f["severity"], 0) >= SEVERITY_RANK["medium"]
        and not any(near(f, loc, tolerance) for b in gt["bugs"] for loc in b["locations"])
    ]
    return {
        "benchmark": gt["name"],
        "commit": gt["commit"],
        "tolerance": tolerance,
        "bugs": total,
        "counts": counts,
        "weighted_recall": round(weighted / total, 4) if total else 0.0,
        "findings_total": len(findings),
        "medium_plus_unmatched": len(far),
        "rows": rows,
    }


def print_table(res: dict[str, Any]) -> None:
    out = sys.stderr
    print("=" * 76, file=out)
    print(f"Recall benchmark: {res['benchmark']} @ {res['commit'][:12]}  (tolerance +/-{res['tolerance']} lines)", file=out)
    print("=" * 76, file=out)
    for r in res["rows"]:
        f = r["finding"]
        hit = f"  <- {f['file']}:{f['line']} [{f['severity']}] {f['title']}" if f else ""
        print(f"  {r['id']:<5} {r['tier']:<8} {r['title'][:52]:<52}{hit}", file=out)
    c = res["counts"]
    print("-" * 76, file=out)
    print(f"  MATCH {c['MATCH']}  LOCATION {c['LOCATION']}  MISS {c['MISS']}  of {res['bugs']}", file=out)
    print(f"  weighted recall: {res['weighted_recall'] * 100:.1f}%  "
          f"(MATCH=1, LOCATION=0.5; automated proxy, verify hits by hand)", file=out)
    print(f"  findings: {res['findings_total']} total, "
          f"{res['medium_plus_unmatched']} Medium+ near no known bug", file=out)


# ---------------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------------


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(
        description="Score 41Swara against real audit findings.",
        epilog="Arguments after `--` are passed to the scanner, e.g. "
               "`-- --ai --ai-deep`. Scanner runs with --ai make paid API calls.",
    )
    ap.add_argument("--ground-truth", type=Path, action="append",
                    help="ground-truth JSON (repeatable; default: every file in benchmarks/recall/)")
    ap.add_argument("--from-json", type=Path,
                    help="score an existing scanner JSON report instead of running the scanner "
                         "(requires exactly one ground truth)")
    ap.add_argument("--binary", help="scanner binary (default: $CARGO_TARGET_DIR/release/41swara)")
    ap.add_argument("--no-build", action="store_true", help="skip `cargo build --release`")
    ap.add_argument("--tolerance", type=int, default=3, help="line slack around cited locations (default 3)")
    ap.add_argument("--min-recall", type=float,
                    help="exit 1 if any benchmark's weighted recall (0-1) is below this")
    ap.add_argument("--save-report", type=Path, help="copy the raw scanner JSON here (single benchmark)")
    ap.add_argument("--json", action="store_true", help="print the scored result as JSON on stdout")
    ap.add_argument("--verify-only", action="store_true",
                    help="fetch sources and check every cited location exists, then exit")
    if "--" in argv:
        split = argv.index("--")
        argv, extra = argv[:split], argv[split + 1:]
    else:
        extra = []
    args = ap.parse_args(argv)

    gt_paths = args.ground_truth or sorted(GT_DIR.glob("*.json"))
    if not gt_paths:
        die(f"no ground-truth files in {GT_DIR}")
    if (args.from_json or args.save_report) and len(gt_paths) != 1:
        die("--from-json / --save-report need exactly one --ground-truth")
    truths = [load_ground_truth(p) for p in gt_paths]

    if args.verify_only:
        bad = 0
        for gt in truths:
            problems = check_locations(gt, fetch_source(gt))
            for p in problems:
                log(f"  x {gt['name']}: {p}")
            bad += len(problems)
            if not problems:
                log(f"  ok {gt['name']}: all {len(gt['bugs'])} bugs' locations exist")
        return 2 if bad else 0

    binary = scanner_binary(args.binary)
    if not args.from_json:
        if not args.no_build:
            log("==> cargo build --release --bin 41swara")
            if subprocess.run(["cargo", "build", "--release", "--bin", "41swara"], cwd=REPO_ROOT).returncode:
                die("cargo build failed")
        if not binary.is_file():
            die(f"scanner binary not found: {binary}")

    results = []
    for gt in truths:
        if args.from_json:
            findings = load_findings(args.from_json, gt.get("exclude", []))
        else:
            scan = fetch_source(gt)
            problems = check_locations(gt, scan)
            if problems:
                die(f"{gt['name']}: ground truth does not match the fetched source:\n  " + "\n  ".join(problems))
            with tempfile.TemporaryDirectory() as tmp:
                report = Path(tmp) / "report.json"
                run_scanner(binary, scan, gt.get("exclude", []), extra, report)
                if args.save_report:
                    args.save_report.write_bytes(report.read_bytes())
                findings = load_findings(report, gt.get("exclude", []))
        res = score(gt, findings, args.tolerance)
        res["scanner_args"] = extra
        print_table(res)
        results.append(res)

    if args.json:
        json.dump({"schema_version": 1, "results": results}, sys.stdout, indent=2)
        print()
    if args.min_recall is not None and any(r["weighted_recall"] < args.min_recall for r in results):
        log(f"RESULT: below --min-recall {args.min_recall}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
