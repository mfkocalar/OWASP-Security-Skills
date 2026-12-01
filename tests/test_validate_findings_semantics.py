"""Semantic and evidence tests for the shipped findings validator."""

import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

from tests.test_validate_findings import (
    VALIDATOR,
    confirmed_finding,
    coverage_unit,
    needs_validation_finding,
    rejected_finding,
    valid_report,
)


REPO_ROOT = Path(__file__).resolve().parents[1]
SKILL_ROOT = REPO_ROOT / "skills" / "owasp-security-audit"
BENCHMARK_POLICY = REPO_ROOT / "benchmark" / "cwe-policy.json"
SKILL_POLICY = SKILL_ROOT / "assets" / "cwe-policy.json"


def run_validator(report, *, validator=VALIDATOR, root=None):
    with tempfile.TemporaryDirectory() as temporary:
        report_path = Path(temporary) / "report.json"
        report_path.write_text(json.dumps(report), encoding="utf-8")
        command = [sys.executable, "-I", str(validator), str(report_path)]
        if root is not None:
            command.extend(("--root", str(root)))
        completed = subprocess.run(command, capture_output=True, text=True, check=False)
    return completed, json.loads(completed.stdout)


def asvs_report(requirement="v5.0.0-1.2.1"):
    report = valid_report()
    report["standards"] = {"asvs": "5.0.0"}
    finding = confirmed_finding()
    finding["owasp"] = [requirement]
    report["findings"] = [finding]
    report["coverage"] = []
    for chapter in range(1, 18):
        unit = coverage_unit(f"V{chapter}", chapter)
        unit["standard"] = "asvs"
        report["coverage"].append(unit)
    report["coverage"][0]["status"] = "candidate"
    report["coverage"][0]["finding_ids"] = ["F-001"]
    return report


class PolicyTests(unittest.TestCase):
    def assert_invalid_code(self, report, code):
        completed, diagnostic = run_validator(report)
        self.assertEqual(completed.returncode, 1, completed.stdout + completed.stderr)
        self.assertIn(code, {item["code"] for item in diagnostic["errors"]})

    def test_indexed_owasp_and_discouraged_cwe_warn(self):
        report = valid_report()
        report["findings"][0]["cwe"] = ["CWE-20"]
        completed, diagnostic = run_validator(report)
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertTrue(diagnostic["valid"])
        self.assertIn("semantic.cwe.discouraged", {item["code"] for item in diagnostic["warnings"]})

    def test_unknown_owasp_and_wrong_edition_fail(self):
        for code, standard in (("A99:2025", {"top10_2025": "2025"}), ("A01:2025", {"top10_2025": "2021"})):
            with self.subTest(code=code, standard=standard):
                report = valid_report()
                report["standards"] = standard
                report["findings"][0]["owasp"] = [code]
                self.assert_invalid_code(report, "semantic.owasp")

    def test_asvs_id_must_be_well_formed_and_exist(self):
        for requirement in ("5.0.0-1.2.1", "v5.0.0-99.99.99"):
            with self.subTest(requirement=requirement):
                self.assert_invalid_code(asvs_report(requirement), "semantic.asvs")

    def test_deprecated_and_prohibited_cwe_fail(self):
        for cwe in ("CWE-1", "CWE-2"):
            with self.subTest(cwe=cwe):
                report = valid_report()
                report["findings"][0]["cwe"] = [cwe]
                self.assert_invalid_code(report, "semantic.cwe.denied")

    def test_warning_saturation_cannot_hide_a_later_error(self):
        policy = json.loads(SKILL_POLICY.read_text(encoding="utf-8"))
        discouraged = [
            f"CWE-{identifier}"
            for identifier, reason in policy["reason"].items()
            if reason == "discouraged"
        ]
        self.assertGreaterEqual(len(discouraged), 44)

        report = valid_report()
        first = report["findings"][0]
        first["cwe"] = discouraged
        second = copy.deepcopy(first)
        second["id"] = "F-002"
        second["cwe"] = [*discouraged[:6], "NOT-A-CWE"]
        report["findings"].append(second)
        report["coverage"][0]["finding_ids"].append("F-002")

        completed, diagnostic = run_validator(report)
        self.assertEqual(completed.returncode, 1, completed.stdout + completed.stderr)
        self.assertFalse(diagnostic["valid"])
        self.assertEqual(len(diagnostic["warnings"]), 50)
        self.assertIn("semantic.cwe", {item["code"] for item in diagnostic["errors"]})

    def test_skill_policy_matches_pinned_benchmark_inputs(self):
        benchmark = json.loads(BENCHMARK_POLICY.read_text(encoding="utf-8"))
        shipped = json.loads(SKILL_POLICY.read_text(encoding="utf-8"))
        self.assertEqual(shipped["cwe_version"], benchmark["cwe_version"])
        self.assertEqual(shipped["source_sha256"], benchmark["source_sha256"])
        self.assertEqual(shipped["reason"], benchmark["reason"])

    def test_semantics_work_from_standalone_skill_copy(self):
        with tempfile.TemporaryDirectory() as temporary:
            copied = Path(temporary) / "owasp-security-audit"
            shutil.copytree(SKILL_ROOT, copied)
            completed, diagnostic = run_validator(valid_report(), validator=copied / "scripts" / "validate_findings.py")
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertTrue(diagnostic["valid"])


class LedgerTests(unittest.TestCase):
    def assert_valid(self, report):
        completed, diagnostic = run_validator(report)
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertTrue(diagnostic["valid"])

    def assert_invalid_code(self, report, code):
        completed, diagnostic = run_validator(report)
        self.assertEqual(completed.returncode, 1, completed.stdout + completed.stderr)
        self.assertIn(code, {item["code"] for item in diagnostic["errors"]})

    def test_complete_top10_and_multiple_standard_ledgers_pass(self):
        self.assert_valid(valid_report())
        report = asvs_report()
        report["standards"]["top10_2025"] = "2025"
        report["coverage"].extend(
            coverage_unit(f"A{number:02d}:2025", number + 17)
            for number in range(1, 11)
        )
        self.assert_valid(report)

    def test_missing_surplus_and_duplicate_categories_fail(self):
        missing = valid_report()
        missing["coverage"].pop()
        self.assert_invalid_code(missing, "semantic.coverage.categories")

        surplus = valid_report()
        surplus["coverage"].append(coverage_unit("A99:2025", 99))
        self.assert_invalid_code(surplus, "semantic.coverage.categories")

        duplicate = valid_report()
        extra = copy.deepcopy(duplicate["coverage"][0])
        extra["unit_id"] = "U-099"
        duplicate["coverage"].append(extra)
        self.assert_invalid_code(duplicate, "semantic.coverage.duplicate")

    def test_dangling_finding_ids_and_duplicate_findings_fail(self):
        dangling = valid_report()
        unit = dangling["coverage"][0]
        unit["status"] = "candidate"
        unit["finding_ids"] = ["F-999"]
        self.assert_invalid_code(dangling, "semantic.coverage.finding")

        duplicated = valid_report()
        twin = copy.deepcopy(duplicated["findings"][0])
        twin["id"] = "F-002"
        duplicated["findings"].append(twin)
        self.assert_invalid_code(duplicated, "semantic.finding.duplicate")

    def test_finding_must_be_covered_by_matching_category_and_path(self):
        wrong_category = valid_report()
        wrong_category["findings"][0]["owasp"] = ["A02:2025"]
        wrong_category["coverage"][1]["paths"] = ["lib"]
        wrong_category["coverage"][1]["reviewed_paths"] = ["lib/example.py"]
        self.assert_invalid_code(wrong_category, "semantic.finding.coverage")

        wrong_path = valid_report()
        for unit in wrong_path["coverage"]:
            unit["paths"] = ["lib"]
            unit["reviewed_paths"] = ["lib/example.py"]
        self.assert_invalid_code(wrong_path, "semantic.finding.coverage")

    def test_every_finding_requires_a_matching_candidate_link(self):
        unlinked = valid_report()
        unlinked["coverage"][0]["status"] = "reviewed"
        unlinked["coverage"][0].pop("finding_ids")
        self.assert_invalid_code(unlinked, "semantic.finding.coverage")

        wrong_unit = valid_report()
        wrong_unit["coverage"][0]["status"] = "reviewed"
        wrong_unit["coverage"][0].pop("finding_ids")
        wrong_unit["coverage"][1]["status"] = "candidate"
        wrong_unit["coverage"][1]["finding_ids"] = ["F-001"]
        self.assert_invalid_code(wrong_unit, "semantic.coverage.finding")

    def test_reviewed_paths_must_stay_inside_unit_paths(self):
        report = valid_report()
        report["coverage"][0]["paths"] = ["src/api"]
        self.assert_invalid_code(report, "semantic.coverage.path")


class EvidenceTests(unittest.TestCase):
    def write_source(self, root, relative="src/view.py", line="return records[user_id]"):
        path = Path(root) / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(["# filler"] * 6 + [line, "# end"]) + "\n", encoding="utf-8")
        return path

    def assert_invalid_code(self, report, code, *, root=None):
        completed, diagnostic = run_validator(report, root=root)
        self.assertEqual(completed.returncode, 1, completed.stdout + completed.stderr)
        self.assertIn(code, {item["code"] for item in diagnostic["errors"]})

    def test_exact_line_quote_passes_with_root(self):
        with tempfile.TemporaryDirectory() as root:
            self.write_source(root)
            completed, diagnostic = run_validator(valid_report(), root=root)
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertTrue(diagnostic["valid"])

    def test_nested_path_and_null_finding_line_pass(self):
        with tempfile.TemporaryDirectory() as root:
            self.write_source(root, "src/nested/view.py")
            report = valid_report()
            finding = needs_validation_finding()
            finding["file"] = "src/nested/view.py"
            finding["evidence"] = {
                "file": "src/nested/view.py",
                "line": 7,
                "quote": "return records[user_id]",
            }
            report["findings"] = [finding]
            report["coverage"][0]["finding_ids"] = ["F-002"]
            report["coverage"][0]["paths"] = ["src/nested"]
            report["coverage"][0]["reviewed_paths"] = ["src/nested/view.py"]
            completed, diagnostic = run_validator(report, root=root)
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertTrue(diagnostic["valid"])

    def test_unsafe_paths_fail_even_without_root(self):
        for unsafe in ("../outside.py", "/etc/passwd", "src\\view.py", "src/./view.py", "src//view.py"):
            with self.subTest(path=unsafe):
                report = valid_report()
                report["findings"][0]["file"] = unsafe
                report["findings"][0]["evidence"]["file"] = unsafe
                report["coverage"][0]["reviewed_paths"] = [unsafe]
                self.assert_invalid_code(report, "semantic.path")

    def test_quote_and_line_must_match_exact_location(self):
        with tempfile.TemporaryDirectory() as root:
            self.write_source(root)
            wrong_quote = valid_report()
            wrong_quote["findings"][0]["evidence"]["quote"] = "different source text"
            self.assert_invalid_code(wrong_quote, "semantic.evidence.quote", root=root)

            wrong_line = valid_report()
            wrong_line["findings"][0]["evidence"]["line"] = 8
            self.assert_invalid_code(wrong_line, "semantic.evidence.location", root=root)

            past_eof = valid_report()
            past_eof["findings"][0]["line"] = 99
            past_eof["findings"][0]["evidence"]["line"] = 99
            self.assert_invalid_code(past_eof, "semantic.evidence.line", root=root)

    def test_symlink_parent_and_leaf_are_never_followed(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            root = base / "root"
            outside = base / "outside"
            root.mkdir()
            outside.mkdir()
            self.write_source(outside, "view.py")

            (root / "linked").symlink_to(outside, target_is_directory=True)
            parent_link = valid_report()
            parent_link["findings"][0]["file"] = "linked/view.py"
            parent_link["findings"][0]["evidence"]["file"] = "linked/view.py"
            parent_link["coverage"][0]["paths"] = ["linked"]
            parent_link["coverage"][0]["reviewed_paths"] = ["linked/view.py"]
            self.assert_invalid_code(parent_link, "semantic.evidence.io", root=root)

            (root / "src").mkdir()
            (root / "src" / "view.py").symlink_to(outside / "view.py")
            self.assert_invalid_code(valid_report(), "semantic.evidence.io", root=root)

    def test_missing_and_oversized_evidence_files_fail_cleanly(self):
        with tempfile.TemporaryDirectory() as root:
            self.assert_invalid_code(valid_report(), "semantic.evidence.io", root=root)
            source = Path(root) / "src" / "view.py"
            source.parent.mkdir(parents=True)
            source.write_bytes(b"x" * (512 * 1024 + 1))
            self.assert_invalid_code(valid_report(), "semantic.evidence.io", root=root)

    def test_counter_evidence_line_must_exist(self):
        with tempfile.TemporaryDirectory() as root:
            self.write_source(root, "src/routes.py", line="# ownership middleware")
            report = valid_report()
            finding = rejected_finding()
            finding["counter_evidence"]["line"] = 99
            report["findings"] = [finding]
            report["coverage"][0]["finding_ids"] = ["F-003"]
            self.assert_invalid_code(report, "semantic.evidence.line", root=root)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFO creation is unavailable")
    def test_special_files_are_rejected_without_blocking(self):
        with tempfile.TemporaryDirectory() as root:
            (Path(root) / "src").mkdir()
            os.mkfifo(Path(root) / "src" / "view.py")
            self.assert_invalid_code(valid_report(), "semantic.evidence.io", root=root)

    def test_missing_root_is_an_operational_error(self):
        with tempfile.TemporaryDirectory() as temporary:
            missing = Path(temporary) / "missing"
            completed, diagnostic = run_validator(valid_report(), root=missing)
        self.assertEqual(completed.returncode, 2, completed.stdout + completed.stderr)
        self.assertIn("input.root", {item["code"] for item in diagnostic["errors"]})


if __name__ == "__main__":
    unittest.main()
