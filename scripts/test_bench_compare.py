#!/usr/bin/env python3
"""Offline end-to-end tests for the accuracy gate (Python standard library only)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


COMPARE = Path(__file__).with_name("bench_compare.py")


def finding(category: str, severity: str) -> dict[str, str]:
    return {"category": category, "severity": severity}


class AccuracyGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="41swara-benchmark-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.clean = self.root / "clean"
        self.vuln = self.root / "vuln"
        self.clean.mkdir()
        self.vuln.mkdir()
        for name in ("A.sol", "B.sol"):
            (self.clean / name).write_text("contract Clean {}\n", encoding="utf-8")
        (self.vuln / "Bug.sol").write_text(
            "// EXPECT: Reentrancy\ncontract Bug {}\n", encoding="utf-8"
        )
        self.clean_raw = self.root / "clean.json"
        self.vuln_raw = self.root / "vuln.json"
        self.baseline = self.root / "baseline.json"
        self.write_report(self.clean_raw, self.clean, {
            "A.sol": [finding("AccessControl", "Medium")],
            "B.sol": [finding("Reentrancy", "Low")],
        })
        self.write_report(self.vuln_raw, self.vuln, {
            "Bug.sol": [finding("Reentrancy", "High")],
        })
        self.check_run(0, "--update-baseline")

    def write_report(self, path: Path, corpus: Path, rows: dict[str, list[dict]]) -> None:
        report = {
            "files_scanned": len(list(corpus.glob("*.sol"))),
            "scan_complete": True,
            "errors": [],
            "results": [
                {"file": str(corpus / name), "vulnerabilities": findings}
                for name, findings in rows.items() if findings
            ],
        }
        self.write_json(path, report)

    @staticmethod
    def write_json(path: Path, value: dict) -> None:
        path.write_text(json.dumps(value), encoding="utf-8")

    def check_run(self, code: int, *extra: str) -> subprocess.CompletedProcess:
        result = subprocess.run([
            sys.executable, str(COMPARE),
            "--clean-raw", str(self.clean_raw), "--vuln-raw", str(self.vuln_raw),
            "--clean-dir", str(self.clean), "--vuln-dir", str(self.vuln),
            "--baseline", str(self.baseline), "--scanner-version", "test",
            "--json", *extra,
        ], capture_output=True, text=True, timeout=10, check=False)
        self.assertEqual(code, result.returncode, result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        return result

    def test_unchanged_report_passes_and_records_joint_counts(self) -> None:
        report = json.loads(self.check_run(0).stdout)
        self.assertEqual("pass", report["status"])
        self.assertEqual(
            {"AccessControl": {"Medium": 1}},
            report["clean"]["per_file_category_severities"]["A.sol"],
        )

    def test_removed_false_positive_does_not_pay_for_new_file_noise(self) -> None:
        self.write_report(self.clean_raw, self.clean, {
            "B.sol": [finding("Reentrancy", "Low"), finding("AccessControl", "Medium")],
        })
        report = json.loads(self.check_run(1).stdout)
        self.assertEqual(0, report["clean"]["delta"])
        self.assertTrue(any("B.sol / AccessControl" in failure for failure in report["failures"]))

    def test_decreased_total_does_not_hide_new_category(self) -> None:
        self.write_report(self.clean_raw, self.clean, {
            "A.sol": [finding("OracleManipulation", "High")],
        })
        report = json.loads(self.check_run(1).stdout)
        self.assertEqual(-1, report["clean"]["delta"])
        self.assertTrue(any("OracleManipulation" in failure for failure in report["failures"]))

    def test_count_shift_between_existing_categories_in_one_file_fails(self) -> None:
        self.write_report(self.clean_raw, self.clean, {
            "A.sol": [finding("AccessControl", "Low")] * 2 + [finding("Reentrancy", "Low")],
        })
        self.check_run(0, "--update-baseline")
        self.write_report(self.clean_raw, self.clean, {
            "A.sol": [finding("AccessControl", "Low")] + [finding("Reentrancy", "Low")] * 2,
        })
        result = self.check_run(1)
        self.assertIn("A.sol / Reentrancy", result.stdout)

    def test_severity_escalation_fails_without_increasing_finding_count(self) -> None:
        report = json.loads(self.clean_raw.read_text())
        report["results"][0]["vulnerabilities"][0]["severity"] = "Critical"
        self.write_json(self.clean_raw, report)
        result = self.check_run(1)
        self.assertIn("Critical+ 0 -> 1", result.stdout)

    def test_severity_swaps_between_files_cannot_cancel_each_other(self) -> None:
        self.write_report(self.clean_raw, self.clean, {
            "A.sol": [finding("Reentrancy", "High")],
            "B.sol": [finding("Reentrancy", "Low")],
        })
        self.check_run(0, "--update-baseline")
        self.write_report(self.clean_raw, self.clean, {
            "A.sol": [finding("Reentrancy", "Low")],
            "B.sol": [finding("Reentrancy", "High")],
        })
        result = self.check_run(1)
        self.assertIn("B.sol / Reentrancy: High+ 0 -> 1", result.stdout)

    def test_genuine_downgrades_and_removals_pass(self) -> None:
        self.write_report(self.clean_raw, self.clean, {
            "A.sol": [finding("AccessControl", "Critical")],
            "B.sol": [finding("Reentrancy", "High")],
        })
        self.check_run(0, "--update-baseline")
        self.write_report(self.clean_raw, self.clean, {
            "A.sol": [finding("AccessControl", "High")],
        })
        self.check_run(0)

    def test_aggregate_tolerance_does_not_disable_local_gates(self) -> None:
        self.write_report(self.clean_raw, self.clean, {
            "A.sol": [finding("AccessControl", "Medium")] * 2,
            "B.sol": [finding("Reentrancy", "Low")],
        })
        self.assertIn("A.sol / AccessControl", self.check_run(1, "--tolerance", "10").stdout)

    def test_a_deleted_clean_file_is_not_an_improvement(self) -> None:
        (self.clean / "A.sol").unlink()
        self.write_report(self.clean_raw, self.clean, {
            "B.sol": [finding("Reentrancy", "Low")],
        })
        self.assertIn("CORPUS FILE REMOVED: clean/A.sol", self.check_run(1).stdout)

    def test_a_deleted_vulnerable_file_cannot_delete_its_expectation(self) -> None:
        (self.vuln / "Other.sol").write_text("// EXPECT: Reentrancy\ncontract Other {}\n")
        self.write_report(self.vuln_raw, self.vuln, {
            "Bug.sol": [finding("Reentrancy", "High")],
            "Other.sol": [finding("Reentrancy", "High")],
        })
        self.check_run(0, "--update-baseline")
        (self.vuln / "Bug.sol").unlink()
        self.write_report(self.vuln_raw, self.vuln, {
            "Other.sol": [finding("Reentrancy", "High")],
        })
        self.assertIn("CORPUS FILE REMOVED: vuln/Bug.sol", self.check_run(1).stdout)

    def test_new_clean_file_without_findings_passes(self) -> None:
        (self.clean / "New.sol").write_text("contract New {}\n")
        report = json.loads(self.clean_raw.read_text())
        report["files_scanned"] = 3
        self.write_json(self.clean_raw, report)
        self.check_run(0)

    def test_silently_skipped_clean_file_invalidates_comparison(self) -> None:
        report = json.loads(self.clean_raw.read_text())
        report["files_scanned"] = 1
        self.write_json(self.clean_raw, report)
        self.assertIn("expected 2 scanned files", self.check_run(2).stderr)

    def test_missing_scan_count_cannot_prove_completeness(self) -> None:
        report = json.loads(self.clean_raw.read_text())
        del report["files_scanned"]
        self.write_json(self.clean_raw, report)
        self.assertIn("expected 2 scanned files", self.check_run(2).stderr)

    def test_missing_or_non_boolean_completion_flag_is_not_a_complete_scan(self) -> None:
        original = json.loads(self.clean_raw.read_text())
        for complete in (None, "false", 1):
            with self.subTest(complete=complete):
                report = dict(original)
                report["scan_complete"] = complete
                self.write_json(self.clean_raw, report)
                self.assertIn("scan did not complete", self.check_run(2).stderr)

    def test_incomplete_or_error_scan_cannot_overwrite_baseline(self) -> None:
        baseline = self.baseline.read_bytes()
        for error in (False, True):
            with self.subTest(error=error):
                report = json.loads(self.clean_raw.read_text())
                report["scan_complete"] = error
                report["errors"] = [{"file": "A.sol", "kind": "panic", "error": "failed"}] if error else []
                self.write_json(self.clean_raw, report)
                self.check_run(2, "--update-baseline")
                self.assertEqual(baseline, self.baseline.read_bytes())

    def test_same_category_elsewhere_does_not_satisfy_missing_expected_file(self) -> None:
        (self.vuln / "Other.sol").write_text("// EXPECT: Reentrancy\ncontract Other {}\n")
        self.write_report(self.vuln_raw, self.vuln, {
            "Other.sol": [finding("Reentrancy", "High")],
        })
        self.assertIn("Bug.sol expects Reentrancy", self.check_run(1).stdout)

    def test_unmet_expectation_cannot_be_written_into_baseline(self) -> None:
        baseline = self.baseline.read_bytes()
        self.write_report(self.vuln_raw, self.vuln, {})
        self.assertIn("refusing to write a baseline", self.check_run(2, "--update-baseline").stderr)
        self.assertEqual(baseline, self.baseline.read_bytes())

    def test_file_without_expectation_cannot_be_written_into_baseline(self) -> None:
        (self.vuln / "Bug.sol").write_text("contract Bug {}\n")
        self.assertIn("<no EXPECT declared>", self.check_run(2, "--update-baseline").stderr)

    def test_scan_option_mismatch_is_rejected(self) -> None:
        self.assertIn("Counts are not comparable", self.check_run(1, "--min-severity", "high").stdout)

    def test_legacy_baseline_passes_with_explicit_limited_coverage_warning(self) -> None:
        baseline = json.loads(self.baseline.read_text())
        baseline["schema_version"] = 1
        for label in ("clean", "vuln"):
            del baseline[label]["per_file_category_severities"]
        self.write_json(self.baseline, baseline)
        self.assertIn("legacy baseline lacks joint", self.check_run(0).stdout)
        self.write_report(self.clean_raw, self.clean, {
            "B.sol": [finding("AccessControl", "Medium"), finding("Reentrancy", "Low")],
        })
        self.assertIn("file B.sol", self.check_run(1).stdout)

    def test_unknown_baseline_schema_is_an_input_error(self) -> None:
        baseline = json.loads(self.baseline.read_text())
        baseline["schema_version"] = 99
        self.write_json(self.baseline, baseline)
        self.assertIn("baseline schema_version", self.check_run(2).stderr)

    def test_legacy_baseline_with_additive_clean_detail_uses_full_gate(self) -> None:
        baseline = json.loads(self.baseline.read_text())
        baseline["schema_version"] = 1
        del baseline["vuln"]["per_file_category_severities"]
        # Existing aggregate severity history can be preserved while reviewed
        # detail locks in a newer, stricter severity allocation.
        baseline["clean"]["severities"] = {"Critical": 1, "Low": 1}
        self.write_json(self.baseline, baseline)
        report = json.loads(self.check_run(0).stdout)
        self.assertFalse(any("legacy baseline" in warning for warning in report["warnings"]))
        self.write_report(self.clean_raw, self.clean, {
            "A.sol": [finding("AccessControl", "High")],
            "B.sol": [finding("Reentrancy", "Low")],
        })
        self.assertIn("A.sol / AccessControl: High+ 0 -> 1", self.check_run(1).stdout)

    def test_v2_baseline_cannot_silently_omit_detail(self) -> None:
        baseline = json.loads(self.baseline.read_text())
        del baseline["clean"]["per_file_category_severities"]
        self.write_json(self.baseline, baseline)
        self.assertIn("must cover every corpus file", self.check_run(2).stderr)

    def test_inconsistent_baseline_counts_are_an_input_error(self) -> None:
        baseline = json.loads(self.baseline.read_text())
        baseline["clean"]["total"] = 100
        self.write_json(self.baseline, baseline)
        self.assertIn("must agree with total", self.check_run(2).stderr)

    def test_malformed_baseline_tolerance_is_an_input_error(self) -> None:
        baseline = json.loads(self.baseline.read_text())
        baseline["tolerance"]["clean_total_increase"] = "many"
        self.write_json(self.baseline, baseline)
        self.assertIn("must be a non-negative integer", self.check_run(2).stderr)

    def test_duplicate_or_foreign_file_results_are_input_errors(self) -> None:
        original = json.loads(self.clean_raw.read_text())
        for foreign in (False, True):
            with self.subTest(foreign=foreign):
                report = json.loads(json.dumps(original))
                duplicate = dict(report["results"][0])
                if foreign:
                    duplicate["file"] = str(self.root / "Foreign.sol")
                report["results"].append(duplicate)
                self.write_json(self.clean_raw, report)
                self.check_run(2)

    def test_unknown_severity_is_an_input_error(self) -> None:
        report = json.loads(self.clean_raw.read_text())
        report["results"][0]["vulnerabilities"][0]["severity"] = "Severe"
        self.write_json(self.clean_raw, report)
        self.assertIn("unknown finding severity", self.check_run(2).stderr)

    def test_negative_tolerance_is_an_input_error(self) -> None:
        self.assertIn("must be non-negative", self.check_run(2, "--tolerance", "-1").stderr)


if __name__ == "__main__":
    unittest.main()
