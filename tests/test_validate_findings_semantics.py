"""Semantic and evidence tests for the shipped findings validator."""

import copy
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

from tests.test_validate_findings import VALIDATOR, confirmed_finding, coverage_unit, valid_report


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


if __name__ == "__main__":
    unittest.main()
