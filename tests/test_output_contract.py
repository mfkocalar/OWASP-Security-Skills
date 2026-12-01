"""Compatibility and documentation tests for the findings output contract."""

import importlib.util
import json
import re
import shutil
import subprocess
import sys
import tempfile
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
GUARD = REPO_ROOT / "scripts" / "check_output_contract.py"
SKILL = REPO_ROOT / "skills" / "owasp-security-audit" / "SKILL.md"
SARIF_MAPPING = (
    REPO_ROOT
    / "skills"
    / "owasp-security-audit"
    / "references"
    / "sarif-mapping.md"
)
DECLARATION_START = "<!-- output-contract-declarations:start -->"
DECLARATION_END = "<!-- output-contract-declarations:end -->"
PINNED_PROTECTED_BASE = "9d17f98985fd6fca97976ff90f087c2af409f78d"
BASELINE_SHA = "5c7f05e6b3f06269ab211364ac181c0ec7c38476"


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
    report["coverage"][0]["finding_ids"] = ["F-001", "F-002", "F-003"]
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


def run_guard(*args, root=REPO_ROOT):
    return subprocess.run(
        [sys.executable, "-B", str(GUARD), "--root", str(root), *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def copy_contract_tree(destination):
    paths = (
        "skills/owasp-security-audit/assets/schemas/findings.schema.json",
        "skills/owasp-security-audit/assets/schemas/coverage-ledger.schema.json",
        "skills/owasp-security-audit/references/output-contract.md",
        "skills/owasp-security-audit/SKILL.md",
    )
    for relative in paths:
        source = REPO_ROOT / relative
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)


def declaration_text():
    text = CONTRACT_REFERENCE.read_text(encoding="utf-8")
    block = text.split(DECLARATION_START, 1)[1].split(DECLARATION_END, 1)[0]
    return block.strip()


class SyncTests(unittest.TestCase):
    def test_baseline_guard_passes(self):
        self.assertTrue(GUARD.is_file(), "contract sync guard must exist")
        completed = run_guard("--format", "text")
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("RESULT: PASS", completed.stdout)

    def test_schema_enum_and_required_mutations_fail(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            copy_contract_tree(root)
            path = root / "skills/owasp-security-audit/assets/schemas/findings.schema.json"
            schema = json.loads(path.read_text(encoding="utf-8"))
            schema["definitions"]["finding"]["properties"]["severity"]["enum"].append("info")
            path.write_text(json.dumps(schema), encoding="utf-8")
            completed = run_guard("--format", "text", root=root)
            self.assertEqual(completed.returncode, 1)
            self.assertIn("/properties/severity/enum", completed.stdout)

            schema["definitions"]["finding"]["properties"]["severity"]["enum"].remove("info")
            schema["definitions"]["finding"]["oneOf"][0]["required"].remove("detection_confidence")
            path.write_text(json.dumps(schema), encoding="utf-8")
            completed = run_guard("--format", "text", root=root)
            self.assertEqual(completed.returncode, 1)
            self.assertIn("/oneOf/0/required", completed.stdout)

    def test_reference_and_current_skill_mutations_fail(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            copy_contract_tree(root)
            reference = root / "skills/owasp-security-audit/references/output-contract.md"
            reference.write_text(
                reference.read_text(encoding="utf-8").replace('"critical"', '"info"', 1),
                encoding="utf-8",
            )
            completed = run_guard("--format", "text", root=root)
            self.assertEqual(completed.returncode, 1)
            self.assertIn("severity", completed.stdout)

            copy_contract_tree(root)
            skill = root / "skills/owasp-security-audit/SKILL.md"
            skill.write_text(
                skill.read_text(encoding="utf-8").replace("**Critical**", "**Urgent**", 1),
                encoding="utf-8",
            )
            completed = run_guard("--format", "text", root=root)
            self.assertEqual(completed.returncode, 1)
            self.assertIn("severity", completed.stdout)

    def test_required_skill_declaration_accepts_exact_copy_and_rejects_drift(self):
        baseline = run_guard("--format", "text", "--require-skill-contract")
        self.assertEqual(baseline.returncode, 1)
        self.assertIn("skill contract declaration is required", baseline.stdout)

        with tempfile.TemporaryDirectory() as temporary:
            skill = Path(temporary) / "SKILL.md"
            original = SKILL.read_text(encoding="utf-8")
            block = declaration_text()
            skill.write_text(
                original + f"\n{DECLARATION_START}\n{block}\n{DECLARATION_END}\n",
                encoding="utf-8",
            )
            completed = run_guard(
                "--format", "text", "--require-skill-contract", "--skill", str(skill)
            )
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)

            skill.write_text(
                skill.read_text(encoding="utf-8").replace('"critical"', '"info"', 1),
                encoding="utf-8",
            )
            completed = run_guard(
                "--format", "text", "--require-skill-contract", "--skill", str(skill)
            )
            self.assertEqual(completed.returncode, 1)
            self.assertIn("skill contract declaration differs", completed.stdout)


def expected_mapping_fields():
    findings = json.loads(FINDINGS_SCHEMA.read_text(encoding="utf-8"))
    coverage = json.loads(
        (
            REPO_ROOT
            / "skills/owasp-security-audit/assets/schemas/coverage-ledger.schema.json"
        ).read_text(encoding="utf-8")
    )
    fields = {f"report.{name}" for name in findings["properties"]}
    fields.update(
        f"finding.{name}"
        for name in findings["definitions"]["finding"]["properties"]
    )
    for container in ("evidence", "counter_evidence", "refutation"):
        fields.update(
            f"finding.{container}.{name}"
            for name in findings["definitions"][container]["properties"]
        )
    fields.update(
        f"coverage.{name}"
        for name in coverage["definitions"]["coverage_unit"]["properties"]
    )
    return fields


class SarifMappingTests(unittest.TestCase):
    def test_every_contract_field_has_exactly_one_mapping_row(self):
        self.assertTrue(SARIF_MAPPING.is_file(), "SARIF mapping reference must exist")
        text = SARIF_MAPPING.read_text(encoding="utf-8")
        table = text.split("## Complete field mapping", 1)[1].split("## Export cautions", 1)[0]
        rows = re.findall(r"(?m)^\| `([^`]+)` \|", table)
        self.assertEqual(len(rows), len(set(rows)), "mapping rows must be unique")
        self.assertEqual(set(rows), expected_mapping_fields())

    def test_mapping_preserves_verdict_semantics_without_a_converter(self):
        text = SARIF_MAPPING.read_text(encoding="utf-8")
        self.assertIn("documentation only", text.lower())
        self.assertIn("no converter", text.lower())
        self.assertIn("artifactLocation.uri", text)
        self.assertIn("region.startLine", text)
        self.assertIn("relatedLocations", text)
        self.assertIn("kind: review", text)
        self.assertIn("kind: notApplicable", text)
        self.assertIn("properties.exact_severity", text)
        self.assertIn("https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html", text)

    def test_protected_phase_inputs_are_byte_identical_to_pinned_base(self):
        protected = (
            "skills/owasp-security-audit/SKILL.md",
            "skills/secure-coding-practices/SKILL.md",
            "docs/SKILL-STRUCTURE.md",
            "benchmark/score.py",
            "benchmark/prompts/harness-wrapper.md",
        )
        for relative in protected:
            with self.subTest(path=relative):
                baseline = subprocess.run(
                    ["git", "show", f"{PINNED_PROTECTED_BASE}:{relative}"],
                    cwd=REPO_ROOT,
                    capture_output=True,
                    check=True,
                ).stdout
                self.assertEqual((REPO_ROOT / relative).read_bytes(), baseline)

        state_path = REPO_ROOT / ".planning/STATE.md"
        if state_path.is_file():
            self.assertIn(BASELINE_SHA, state_path.read_text(encoding="utf-8"))
        results = (REPO_ROOT / "benchmark/RESULTS.md").read_text(encoding="utf-8")
        self.assertIn(BASELINE_SHA, results)


if __name__ == "__main__":
    unittest.main()
