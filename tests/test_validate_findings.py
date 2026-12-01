"""Behavior tests for the shipped findings-contract validator."""

import copy
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[1]
SKILL_ROOT = REPO_ROOT / "skills" / "owasp-security-audit"
VALIDATOR = SKILL_ROOT / "scripts" / "validate_findings.py"


def confirmed_finding():
    return {
        "id": "F-001",
        "status": "confirmed",
        "title": "Authorization check is absent",
        "file": "src/view.py",
        "line": 7,
        "cwe": ["CWE-862"],
        "owasp": ["A01:2025"],
        "severity": "high",
        "detection_confidence": "high",
        "severity_rationale": "A remote user can read another account after authentication.",
        "evidence": {
            "file": "src/view.py",
            "line": 7,
            "quote": "return records[user_id]",
            "symbol": "view_record",
        },
        "why_vulnerable": "The record lookup has no ownership check.",
        "exploit_scenario": "An authenticated user could access another account's record.",
        "fix": "Authorize the requested record against the authenticated principal.",
        "refutation": {
            "attempts": ["Checked the route and caller for an ownership guard."],
            "outcome": "survived",
        },
    }


def coverage_unit(category="A01:2025", number=1):
    return {
        "unit_id": f"U-{number:03d}",
        "standard": "top10_2025",
        "category_id": category,
        "status": "reviewed",
        "paths": ["src"],
        "reviewed_paths": ["src/view.py"],
        "invariant": "Every record read is authorized.",
        "result": "One candidate remained after review.",
    }


def valid_report():
    return {
        "schema_version": 1,
        "target": "sample-service",
        "standards": {"top10_2025": "2025"},
        "mode": "full",
        "run_status": "complete",
        "findings": [confirmed_finding()],
        "coverage": [
            coverage_unit(f"A{number:02d}:2025", number)
            for number in range(1, 11)
        ],
    }


def run_validator(report, validator=VALIDATOR, cwd=None, extra_args=()):
    with tempfile.TemporaryDirectory() as tmp:
        report_path = Path(tmp) / "report.json"
        report_path.write_text(json.dumps(report), encoding="utf-8")
        return subprocess.run(
            [sys.executable, "-I", str(validator), str(report_path), *extra_args],
            cwd=cwd or tmp,
            capture_output=True,
            text=True,
            check=False,
        )


class TracerTests(unittest.TestCase):
    def test_valid_report_passes_public_cli(self):
        completed = run_validator(valid_report())
        self.assertEqual(completed.returncode, 0, completed.stderr or completed.stdout)
        diagnostic = json.loads(completed.stdout)
        self.assertEqual(diagnostic, {"errors": [], "valid": True, "warnings": []})

    def test_missing_confirmed_field_fails(self):
        report = valid_report()
        del report["findings"][0]["fix"]
        completed = run_validator(report)
        self.assertEqual(completed.returncode, 1)
        self.assertFalse(json.loads(completed.stdout)["valid"])

    def test_coverage_is_validated_by_its_own_schema(self):
        report = valid_report()
        del report["coverage"][0]["status"]
        completed = run_validator(report)
        self.assertEqual(completed.returncode, 1)
        errors = json.loads(completed.stdout)["errors"]
        self.assertTrue(any(error["path"].startswith("/coverage") for error in errors))

    def test_cli_works_from_copied_standalone_skill(self):
        with tempfile.TemporaryDirectory() as tmp:
            copied_skill = Path(tmp) / "installed-skill"
            unrelated = Path(tmp) / "unrelated"
            shutil.copytree(SKILL_ROOT, copied_skill)
            unrelated.mkdir()
            completed = run_validator(
                copy.deepcopy(valid_report()),
                validator=copied_skill / "scripts" / "validate_findings.py",
                cwd=unrelated,
            )
        self.assertEqual(completed.returncode, 0, completed.stderr or completed.stdout)


if __name__ == "__main__":
    unittest.main()
