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
    coverage = [
        coverage_unit(f"A{number:02d}:2025", number)
        for number in range(1, 11)
    ]
    coverage[0]["status"] = "candidate"
    coverage[0]["finding_ids"] = ["F-001"]
    return {
        "schema_version": 1,
        "target": "sample-service",
        "standards": {"top10_2025": "2025"},
        "mode": "full",
        "run_status": "complete",
        "findings": [confirmed_finding()],
        "coverage": coverage,
    }


def needs_validation_finding():
    finding = {
        "id": "F-002",
        "status": "needs_validation",
        "title": "Authorization may be delegated upstream",
        "file": "src/view.py",
        "line": None,
        "cwe": ["CWE-862"],
        "owasp": ["A01:2025"],
        "detection_confidence": "medium",
        "potential_impact": "An unguarded deployment could expose account records.",
        "open_question": "Does the gateway enforce record ownership for this route?",
        "refutation": {
            "attempts": ["Checked the visible route and middleware registrations."],
            "outcome": "inconclusive",
        },
    }
    return finding


def rejected_finding():
    return {
        "id": "F-003",
        "status": "rejected",
        "title": "Candidate is guarded by ownership middleware",
        "file": "src/view.py",
        "line": 7,
        "cwe": ["CWE-862"],
        "owasp": ["A01:2025"],
        "rejection_reason": "The route applies an ownership check before the lookup.",
        "counter_evidence": {"file": "src/routes.py", "line": 12},
        "refutation": {
            "attempts": ["Traced the route middleware chain."],
            "outcome": "refuted",
        },
    }


def coverage_for_status(status):
    unit = coverage_unit()
    unit["status"] = status
    if status == "candidate":
        unit["finding_ids"] = ["F-001"]
    elif status not in {"reviewed", "candidate"}:
        unit.pop("reviewed_paths")
        unit.pop("invariant")
        unit.pop("result")
        unit["reason_code"] = f"{status}-explained"
    return unit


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


def run_validator_bytes(payload, validator=VALIDATOR, cwd=None, extra_args=()):
    with tempfile.TemporaryDirectory() as tmp:
        report_path = Path(tmp) / "report.json"
        report_path.write_bytes(payload)
        return subprocess.run(
            [sys.executable, "-I", str(validator), str(report_path), *extra_args],
            cwd=cwd or tmp,
            capture_output=True,
            text=True,
            check=False,
        )


def run_with_schema_mutation(mutator):
    with tempfile.TemporaryDirectory() as tmp:
        copied_skill = Path(tmp) / "installed-skill"
        unrelated = Path(tmp) / "unrelated"
        shutil.copytree(SKILL_ROOT, copied_skill)
        unrelated.mkdir()
        schema_path = copied_skill / "assets" / "schemas" / "findings.schema.json"
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        mutator(schema)
        schema_path.write_text(json.dumps(schema), encoding="utf-8")
        return run_validator(
            valid_report(),
            validator=copied_skill / "scripts" / "validate_findings.py",
            cwd=unrelated,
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


class ContractBranchTests(unittest.TestCase):
    def assert_valid(self, report):
        completed = run_validator(report)
        self.assertEqual(completed.returncode, 0, completed.stderr or completed.stdout)

    def assert_invalid(self, report):
        completed = run_validator(report)
        self.assertEqual(completed.returncode, 1, completed.stderr or completed.stdout)

    def test_needs_validation_finding_is_valid(self):
        report = valid_report()
        report["findings"] = [needs_validation_finding()]
        report["coverage"][0]["finding_ids"] = ["F-002"]
        self.assert_valid(report)

    def test_all_finding_branches_are_valid(self):
        for finding in (confirmed_finding(), needs_validation_finding(), rejected_finding()):
            with self.subTest(status=finding["status"]):
                report = valid_report()
                report["findings"] = [finding]
                report["coverage"][0]["finding_ids"] = [finding["id"]]
                self.assert_valid(report)

    def test_all_six_coverage_states_are_valid(self):
        statuses = (
            "reviewed",
            "candidate",
            "blocked",
            "not_reviewed",
            "out_of_scope",
            "not_applicable",
        )
        for status in statuses:
            with self.subTest(status=status):
                report = valid_report()
                if status != "candidate":
                    report["findings"] = []
                report["coverage"][0] = coverage_for_status(status)
                self.assert_valid(report)

    def test_zero_findings_is_valid_for_real_accounted_scope(self):
        report = valid_report()
        report["findings"] = []
        report["coverage"][0]["status"] = "reviewed"
        report["coverage"][0].pop("finding_ids")
        self.assert_valid(report)

    def test_vacuous_scope_is_rejected(self):
        report = valid_report()
        report["standards"] = {}
        report["findings"] = []
        report["coverage"] = []
        self.assert_invalid(report)

    def test_cross_branch_and_missing_fields_are_rejected(self):
        mutations = []

        missing_confidence = confirmed_finding()
        del missing_confidence["detection_confidence"]
        mutations.append(missing_confidence)

        null_severity = confirmed_finding()
        null_severity["severity"] = None
        mutations.append(null_severity)

        nv_with_severity = needs_validation_finding()
        nv_with_severity["severity"] = "low"
        mutations.append(nv_with_severity)

        missing_refutation = needs_validation_finding()
        del missing_refutation["refutation"]
        mutations.append(missing_refutation)

        missing_counter = rejected_finding()
        del missing_counter["counter_evidence"]
        mutations.append(missing_counter)

        for finding in mutations:
            with self.subTest(status=finding["status"], fields=sorted(finding)):
                report = valid_report()
                report["findings"] = [finding]
                self.assert_invalid(report)

    def test_empty_citation_arrays_are_rejected(self):
        for field in ("cwe", "owasp"):
            with self.subTest(field=field):
                report = valid_report()
                report["findings"][0][field] = []
                self.assert_invalid(report)

    def test_unsupported_or_unexplained_ledger_states_are_rejected(self):
        report = valid_report()
        report["coverage"] = [coverage_for_status("reviewed")]
        report["coverage"][0]["status"] = "secure"
        self.assert_invalid(report)

        report = valid_report()
        report["coverage"] = [coverage_for_status("blocked")]
        del report["coverage"][0]["reason_code"]
        self.assert_invalid(report)

    def test_run_completion_rules_are_enforced(self):
        scoped = valid_report()
        scoped["mode"] = "scoped"
        self.assert_invalid(scoped)

        partial = valid_report()
        partial["run_status"] = "partial"
        self.assert_invalid(partial)

        complete_with_reason = valid_report()
        complete_with_reason["run_reason"] = "should not be present"
        self.assert_invalid(complete_with_reason)


class LoaderAndSchemaTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "Node.js is unavailable")
    def test_finding_id_pattern_is_ecmascript_compatible_and_exact(self):
        schema = json.loads((SKILL_ROOT / "assets" / "schemas" / "findings.schema.json").read_text(encoding="utf-8"))
        pattern = schema["definitions"]["finding"]["properties"]["id"]["pattern"]
        values = ["F-001", "AF-001Z", "xF-001y", "F-001\n", "F-001\r"]
        completed = subprocess.run(
            [
                shutil.which("node"),
                "-e",
                "const [p,...v]=process.argv.slice(1); process.stdout.write(JSON.stringify(v.map(x=>new RegExp(p).test(x))))",
                pattern,
                *values,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(json.loads(completed.stdout), [True, False, False, False, False])

    def test_unknown_schema_keyword_fails_closed_even_when_unused(self):
        def mutate(schema):
            schema["definitions"]["unused_branch"] = {
                "type": "string",
                "unsupportedKeyword": True,
            }

        completed = run_with_schema_mutation(mutate)
        self.assertEqual(completed.returncode, 2, completed.stderr or completed.stdout)
        self.assertEqual(json.loads(completed.stdout)["errors"][0]["code"], "resource.schema")

    def test_duplicate_keys_and_nonfinite_numbers_are_rejected(self):
        base = json.dumps(valid_report())
        duplicate = base.replace(
            '"target": "sample-service"',
            '"target": "first", "target": "do-not-echo-secret"',
            1,
        ).encode()
        completed = run_validator_bytes(duplicate)
        self.assertEqual(completed.returncode, 1)
        self.assertNotIn("do-not-echo-secret", completed.stdout + completed.stderr)

        for token in ("NaN", "Infinity", "1e400"):
            with self.subTest(token=token):
                payload = base.replace('"schema_version": 1', f'"schema_version": {token}', 1)
                completed = run_validator_bytes(payload.encode())
                self.assertEqual(completed.returncode, 1)

    def test_size_depth_utf8_and_integer_boundaries_are_enforced(self):
        oversized = b'{"padding":"' + (b"x" * (2 * 1024 * 1024)) + b'"}'
        self.assertEqual(run_validator_bytes(oversized).returncode, 1)

        overdeep = ("[" * 49 + "0" + "]" * 49).encode()
        self.assertEqual(run_validator_bytes(overdeep).returncode, 1)

        self.assertEqual(run_validator_bytes(b'{"target":"\xff"}').returncode, 1)

        report = valid_report()
        report["findings"][0]["line"] = True
        self.assertEqual(run_validator(report).returncode, 1)

        report = valid_report()
        report["findings"][0]["id"] = "F-001\n"
        self.assertEqual(run_validator(report).returncode, 1)

    def test_bad_refs_and_keyword_arguments_are_resource_errors(self):
        def external_ref(schema):
            schema["properties"]["target"] = {"$ref": "https://example.invalid/schema.json"}

        self.assertEqual(run_with_schema_mutation(external_ref).returncode, 2)

        def escaping_ref(schema):
            schema["properties"]["target"] = {"$ref": "#/definitions/../nonblank"}

        self.assertEqual(run_with_schema_mutation(escaping_ref).returncode, 2)

        def unresolved_ref(schema):
            schema["properties"]["target"] = {"$ref": "#/definitions/missing"}

        self.assertEqual(run_with_schema_mutation(unresolved_ref).returncode, 2)

        def circular_ref(schema):
            schema["definitions"]["loop"] = {"$ref": "#/definitions/loop"}

        self.assertEqual(run_with_schema_mutation(circular_ref).returncode, 2)

        def bad_argument(schema):
            schema["properties"]["findings"]["minItems"] = "one"

        self.assertEqual(run_with_schema_mutation(bad_argument).returncode, 2)

    def test_report_and_cli_failures_use_documented_exit_codes(self):
        malformed = run_validator_bytes(b'{"schema_version":')
        self.assertEqual(malformed.returncode, 1)
        self.assertEqual(json.loads(malformed.stdout)["errors"][0]["code"], "input.json")

        missing = subprocess.run(
            [sys.executable, "-I", str(VALIDATOR), "/definitely/missing/report.json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(missing.returncode, 2)

        usage = subprocess.run(
            [sys.executable, "-I", str(VALIDATOR)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(usage.returncode, 2)

        text_output = run_validator(valid_report(), extra_args=("--format", "text"))
        self.assertEqual(text_output.returncode, 0)
        self.assertEqual(text_output.stdout.strip(), "PASS: findings document is valid")


if __name__ == "__main__":
    unittest.main()
