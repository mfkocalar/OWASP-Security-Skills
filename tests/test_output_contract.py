"""Compatibility and documentation tests for the findings output contract."""

import copy
import importlib.util
import json
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

from tests.test_validate_findings import (
    needs_validation_finding,
    rejected_finding,
    run_validator,
    valid_report,
)


REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REFERENCE = (
    REPO_ROOT
    / "skills"
    / "owasp-security-audit"
    / "references"
    / "output-contract.md"
)
FINDINGS_SCHEMA = (
    REPO_ROOT
    / "skills"
    / "owasp-security-audit"
    / "assets"
    / "schemas"
    / "findings.schema.json"
)


def load_score_module():
    path = REPO_ROOT / "benchmark" / "score.py"
    spec = importlib.util.spec_from_file_location("benchmark_score_contract", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def report_with_all_verdicts():
    report = valid_report()
    needs_validation = needs_validation_finding()
    rejected = rejected_finding()
    rejected["line"] = 9
    report["findings"].extend((needs_validation, rejected))
    return report


class ProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.score = load_score_module()

    def test_contract_reference_documents_profile_and_schema_composition(self):
        self.assertTrue(CONTRACT_REFERENCE.is_file(), "contract reference must exist")
        text = CONTRACT_REFERENCE.read_text(encoding="utf-8")
        self.assertIn("file, line, cwe, owasp, status", text)
        self.assertIn("apply both independent schemas", text)
        self.assertIn("no cross-file `$ref`", text)

    def test_validated_report_projects_live_score_profile(self):
        report = report_with_all_verdicts()
        completed = run_validator(report)
        self.assertEqual(completed.returncode, 0, completed.stderr or completed.stdout)

        scoreable = [
            finding
            for finding in report["findings"]
            if finding["status"] in self.score.STATUSES
        ]
        projected = [
            {field: finding[field] for field in self.score.FINDING_FIELDS}
            for finding in scoreable
        ]
        payload = "```json\n" + json.dumps({"findings": projected}) + "\n```"
        extracted, reason = self.score.extract_findings(payload)

        self.assertEqual(reason, "ok")
        self.assertEqual(extracted, projected)
        self.assertEqual({item["status"] for item in extracted}, set(self.score.STATUSES))
        self.assertTrue(any(item["line"] is None for item in extracted))
        self.assertTrue(all(item["cwe"] and item["owasp"] for item in extracted))

    def test_rejected_must_be_filtered_before_scorer(self):
        rejected = rejected_finding()
        projected = {
            field: rejected[field]
            for field in self.score.FINDING_FIELDS
        }
        self.assertEqual(
            self.score.validate_findings([projected]),
            "item-0-fails-minimal-profile",
        )

    def test_scoreable_branches_require_live_profile(self):
        schema = json.loads(FINDINGS_SCHEMA.read_text(encoding="utf-8"))
        finding = schema["definitions"]["finding"]
        common_required = set(finding["required"])
        branches = {
            branch["properties"]["status"]["const"]: set(branch["required"])
            for branch in finding["oneOf"]
        }

        for status in self.score.STATUSES:
            with self.subTest(status=status):
                required = common_required | branches[status]
                self.assertTrue(set(self.score.FINDING_FIELDS) <= required)


if __name__ == "__main__":
    unittest.main()
