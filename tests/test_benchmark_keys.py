"""Self-tests for the CWE policy derivation and `benchmark/score.py --check-keys` (BENCH-02).

Every key set here is built in a TemporaryDirectory; no fixture or key from the repository is read. The
derivation script is exercised only on a tiny synthetic XML, never against the network.

Run from the repo root:
    python3 -B -m unittest discover
"""

import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[1]
SCORE_PATH = REPO_ROOT / "benchmark" / "score.py"
DERIVE_PATH = REPO_ROOT / "benchmark" / "tools" / "derive_cwe_policy.py"
POLICY_PATH = REPO_ROOT / "benchmark" / "cwe-policy.json"


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


score = load_module("benchmark_score_keys", SCORE_PATH)
derive = load_module("benchmark_derive_cwe_policy", DERIVE_PATH)


def run_script(path, *args):
    return subprocess.run([sys.executable, "-I", str(path), *args], capture_output=True, text=True,
                          cwd=str(REPO_ROOT))


# ---- synthetic CWE XML ---------------------------------------------------------------------------------

NS = "http://cwe.mitre.org/cwe-8"


def synthetic_xml(version="5.0"):
    def entry(tag, ident, status="Stable", usage=None):
        notes = f"<Mapping_Notes><Usage>{usage}</Usage><Rationale>x</Rationale></Mapping_Notes>" if usage else ""
        return f'<{tag} ID="{ident}" Name="n{ident}" Status="{status}">{notes}</{tag}>'

    return (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<Weakness_Catalog Name="CWE" Version="{version}" Date="2026-10-28" xmlns="{NS}">'
        "<Weaknesses>"
        + entry("Weakness", 101, status="Deprecated", usage="Prohibited")  # Deprecated wins over Prohibited
        + entry("Weakness", 102, usage="Prohibited")
        + entry("Weakness", 103, usage="Discouraged")
        + entry("Weakness", 104, usage="Allowed")
        + "</Weaknesses><Categories></Categories><Views>"
        + entry("View", 106, usage="Prohibited")
        + "</Views>"
        "<Groupings>" + entry("Grouping", 105, usage="Prohibited") + "</Groupings>"
        "</Weakness_Catalog>"
    )


class DeriveTests(unittest.TestCase):
    def test_synthetic_xml_gives_the_five_denied_ids_with_reasons_and_types(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "mini.xml"
            src.write_text(synthetic_xml(), encoding="utf-8")
            policy = derive.derive(src, "5.0")
        self.assertEqual(policy["deny"], [101, 102, 103, 105, 106])
        self.assertEqual([policy["reason"][str(i)] for i in policy["deny"]],
                         ["deprecated", "prohibited", "discouraged", "prohibited", "prohibited"])
        self.assertEqual([policy["entry_type"][str(i)] for i in policy["deny"]],
                         ["weakness", "weakness", "weakness", "grouping", "view"])
        self.assertEqual(policy["cwe_version"], "5.0")
        self.assertEqual(policy["cwe_date"], "2026-10-28")
        self.assertEqual(policy["source_file"], "mini.xml")
        self.assertRegex(policy["source_sha256"], r"^[0-9a-f]{64}$")

    def test_a_zip_is_read_in_memory_and_names_its_xml_member(self):
        with tempfile.TemporaryDirectory() as td:
            archive = Path(td) / "cwec.zip"
            with zipfile.ZipFile(archive, "w") as z:
                z.writestr("cwec_v5.0.xml", synthetic_xml())
            policy = derive.derive(archive, "5.0")
            self.assertEqual(sorted(p.name for p in Path(td).iterdir()), ["cwec.zip"])
        self.assertEqual(policy["source_file"], "cwec_v5.0.xml")
        self.assertEqual(policy["source_sha256"], hashlib.sha256(synthetic_xml().encode()).hexdigest())
        self.assertEqual(policy["deny"], [101, 102, 103, 105, 106])

    def test_expect_version_mismatch_exits_one_and_writes_nothing(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "mini.xml"
            src.write_text(synthetic_xml(), encoding="utf-8")
            out = Path(td) / "policy.json"
            proc = run_script(DERIVE_PATH, str(src), "--out", str(out), "--expect-version", "4.9")
            self.assertEqual(proc.returncode, 1, proc.stderr)
            self.assertFalse(out.exists())
            self.assertIn("5.0", proc.stderr)

    def test_the_script_writes_sorted_json_with_a_trailing_newline(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "mini.xml"
            src.write_text(synthetic_xml(), encoding="utf-8")
            out = Path(td) / "policy.json"
            proc = run_script(DERIVE_PATH, str(src), "--out", str(out))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            text = out.read_text(encoding="utf-8")
        self.assertTrue(text.endswith("}\n"))
        self.assertEqual(json.loads(text)["deny"], [101, 102, 103, 105, 106])


class ShippedPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = json.loads(POLICY_PATH.read_text(encoding="utf-8"))

    def test_provenance_fields(self):
        p = self.policy
        self.assertEqual(p["cwe_version"], "5.0")
        self.assertRegex(p["source_sha256"], r"^[0-9a-f]{64}$")
        for field in ("cwe_date", "source_file", "rule"):
            self.assertTrue(p[field])

    def test_deprecated_and_discouraged_ids(self):
        for ident in (377, 391, 613):
            self.assertEqual(self.policy["reason"][str(ident)], "deprecated", ident)
        for ident in (20, 284):
            self.assertEqual(self.policy["reason"][str(ident)], "discouraged", ident)
        self.assertIn(16, self.policy["deny"])

    def test_precise_ids_are_not_denied(self):
        allowed = (78, 79, 89, 94, 95, 250, 266, 295, 312, 327, 347, 489, 494, 639, 653, 798, 916, 918, 942,
                   1088, 1427)
        self.assertEqual([i for i in allowed if i in self.policy["deny"]], [])

    def test_counts_match_the_research_derivation(self):
        deny, types = self.policy["deny"], self.policy["entry_type"]
        self.assertEqual(sum(1 for i in deny if types[str(i)] == "weakness"), 129)
        self.assertEqual(len(deny), 622)
        self.assertEqual(deny, sorted(deny))


# ---- check-keys fixtures ---------------------------------------------------------------------------------

FIXTURE_LINES = ["# orders service"] + [f"line_{n} = {n}" for n in range(2, 11)]
FIXTURE_TEXT = "\n".join(FIXTURE_LINES) + "\n"


def make_key(fixture="sample.py", split="dev", text=FIXTURE_TEXT, **overrides):
    key = {
        "key_version": 1,
        "fixture": fixture,
        "split": split,
        "fixture_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "role": "vulnerable",
        "twin_of": None,
        "expected": [
            {"id": "OA-01", "kind": "present", "expected_status": "confirmed", "lines": [4, 4],
             "cwe": ["CWE-89"], "owasp": ["A05"], "scanner": [], "note": "sink"},
            {"id": "OA-02", "kind": "present", "expected_status": "needs_validation", "lines": [6, 7],
             "cwe": ["CWE-639"], "owasp": ["A01"], "scanner": [], "note": "object reference"},
        ],
        "negatives": [],
        "canaries": [],
    }
    key.update(overrides)
    return key


def write_tree(root, keys_and_texts, key_set=None):
    """keys_and_texts: list of (key dict, fixture text). Writes fixtures/, keys/ and key-set.json."""
    root = Path(root)
    for key, text in keys_and_texts:
        fx = root / "fixtures" / key["split"] / key["fixture"]
        fx.parent.mkdir(parents=True, exist_ok=True)
        fx.write_bytes(text.encode("utf-8"))
        kf = root / "keys" / key["split"] / (key["fixture"] + ".json")
        kf.parent.mkdir(parents=True, exist_ok=True)
        kf.write_text(json.dumps(key, indent=2) + "\n", encoding="utf-8")
    (root / "keys").mkdir(parents=True, exist_ok=True)
    (root / "keys" / "key-set.json").write_text(json.dumps(key_set or {
        "key_set_version": 1, "tolerance": 3, "tolerance_status": "provisional", "note": "n"}) + "\n",
        encoding="utf-8")


def check_keys_cli(root, *extra):
    return run_script(SCORE_PATH, "--check-keys", "--keys", str(Path(root) / "keys"),
                      "--fixtures", str(Path(root) / "fixtures"), *extra)


def failed_checks(proc):
    doc = json.loads(proc.stdout)
    return sorted({r["check"] for r in doc["results"] if not r["passed"]})


class CheckKeysTracerTests(unittest.TestCase):
    def tree(self, **key_overrides):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        write_tree(td.name, [(make_key(**key_overrides), FIXTURE_TEXT)])
        return td.name

    def test_a_valid_key_set_exits_zero(self):
        proc = check_keys_cli(self.tree())
        self.assertEqual(proc.returncode, 0, proc.stdout)
        self.assertTrue(json.loads(proc.stdout)["passed"])

    def mutate_first_cwe(self, code):
        key = make_key()
        key["expected"][0]["cwe"] = [code]
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        write_tree(td.name, [(key, FIXTURE_TEXT)])
        return check_keys_cli(td.name)

    def test_a_deprecated_cwe_fails_cwe_denied(self):
        proc = self.mutate_first_cwe("CWE-377")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("cwe-denied", failed_checks(proc))

    def test_a_discouraged_cwe_fails_cwe_denied(self):
        proc = self.mutate_first_cwe("CWE-20")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("cwe-denied", failed_checks(proc))

    def mutate_first_owasp(self, code):
        key = make_key()
        key["expected"][0]["owasp"] = [code]
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        write_tree(td.name, [(key, FIXTURE_TEXT)])
        return check_keys_cli(td.name)

    def test_an_unknown_top10_code_fails_owasp_unknown(self):
        proc = self.mutate_first_owasp("A11")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("owasp-unknown", failed_checks(proc))

    def test_an_unknown_api_code_fails_owasp_unknown(self):
        proc = self.mutate_first_owasp("API11:2023")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("owasp-unknown", failed_checks(proc))

    def test_text_format_ends_with_a_result_line(self):
        proc = check_keys_cli(self.tree(), "--format", "text")
        self.assertEqual(proc.stdout.strip().splitlines()[-1][:12], "RESULT: PASS")


if __name__ == "__main__":
    unittest.main()
