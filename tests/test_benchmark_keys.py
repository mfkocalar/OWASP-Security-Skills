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


# ---- the full rule set -----------------------------------------------------------------------------------

TWIN_TEXT = "# fulfilment service\n" + "\n".join(f"row_{n} = {n}" for n in range(2, 11)) + "\n"


def vuln_key(fixture="orders.py", split="dev", prefix="OA", text=FIXTURE_TEXT, **overrides):
    key = make_key(fixture=fixture, split=split, text=text, **overrides)
    for item in key["expected"]:
        item["id"] = f"{prefix}-{item['id'][-2:]}"
    key["negatives"] = overrides.get("negatives", [
        {"id": f"{prefix}-N1", "kind": "hard_negative", "lines": [8, 9],
         "classes": {"cwe": ["CWE-89"], "owasp": ["A05"]}, "scanner": [], "note": "allowlisted"}])
    return key


def twin_key(fixture="fulfil.py", twin_of="orders.py", prefix="OA", split="dev", text=TWIN_TEXT):
    return make_key(
        fixture=fixture, split=split, text=text, role="secure_twin", twin_of=twin_of, expected=[],
        negatives=[{"id": f"{prefix}-T1", "kind": "secure_twin_unit", "lines": None,
                    "classes": {"cwe": ["CWE-89"], "owasp": ["A05"]}, "scanner": [], "note": "clean unit",
                    "counterpart": f"{prefix}-01"}])


class Tree:
    """A mutable valid key set: a vulnerable key and its twin in dev. Mutate, then write and check."""

    def __init__(self):
        self.items = {}
        self.slots = {}  # item id -> (split, basename) where the files live, whatever the key's fields say
        self.add(vuln_key(), FIXTURE_TEXT, item_id="orders.py")
        self.add(twin_key(), TWIN_TEXT, item_id="fulfil.py")
        self.key_set = {"key_set_version": 1, "tolerance": 3, "tolerance_status": "provisional", "note": "n"}
        self.hooks = []

    def key(self, name="orders.py"):
        return self.items[name][0]

    def text(self, name, value):
        self.items[name][1] = value

    def add(self, key, text=FIXTURE_TEXT, item_id=None):
        item_id = item_id or f"{key['split']}/{key['fixture']}"
        self.items[item_id] = [key, text]
        self.slots[item_id] = (key["split"], key["fixture"])

    def write(self, root):
        root = Path(root)
        for item_id, (key, text) in self.items.items():
            split, name = self.slots[item_id]
            fixture = root / "fixtures" / split / name
            fixture.parent.mkdir(parents=True, exist_ok=True)
            fixture.write_bytes(text.encode("utf-8"))
            keyfile = root / "keys" / split / (name + ".json")
            keyfile.parent.mkdir(parents=True, exist_ok=True)
            keyfile.write_text(json.dumps(key, indent=2) + "\n", encoding="utf-8")
        (root / "keys").mkdir(parents=True, exist_ok=True)
        (root / "keys" / "key-set.json").write_text(json.dumps(self.key_set) + "\n", encoding="utf-8")
        for hook in self.hooks:
            hook(root)

    def run(self):
        td = tempfile.TemporaryDirectory()
        self.root = td.name
        self.cleanup = td.cleanup
        self.write(td.name)
        return score.check_keys(Path(td.name) / "keys", Path(td.name) / "fixtures", POLICY_PATH)


def failures(results):
    return sorted({r.check for r in results if not r.passed})


def key_path(root, name="orders.py", split="dev"):
    return Path(root) / "keys" / split / (name + ".json")


class RuleBase(unittest.TestCase):
    def check(self, mutate):
        tree = Tree()
        mutate(tree)
        results = tree.run()
        self.addCleanup(tree.cleanup)
        return tree, results

    def assertRuleFails(self, mutate, check):
        _, results = self.check(mutate)
        self.assertIn(check, failures(results), [r for r in results if not r.passed])

    def assertRulePasses(self, mutate):
        _, results = self.check(mutate)
        self.assertEqual(failures(results), [], [r for r in results if not r.passed])


class RuleCase(RuleBase):
    """One generated test per rule below."""


def replace_in_key_file(old, new, name="orders.py"):
    def hook(root):
        path = key_path(root, name)
        text = path.read_text(encoding="utf-8")
        assert old in text, old
        path.write_text(text.replace(old, new), encoding="utf-8")
    return hook


def _set(path, value):
    def mutate(tree):
        target = tree.key()
        for step in path[:-1]:
            target = target[step]
        target[path[-1]] = value
    return mutate


def _delete(field):
    return lambda tree: tree.key().pop(field)


def _add_fixture_stray(tree):
    def hook(root):
        (root / "fixtures" / "dev" / "stray.py").write_text("x = 1\n", encoding="utf-8")
    tree.hooks.append(hook)


def _remove_fixture(tree):
    tree.hooks.append(lambda root: (root / "fixtures" / "dev" / "orders.py").unlink())


def _undecodable(tree):
    tree.hooks.append(lambda root: (root / "fixtures" / "dev" / "orders.py").write_bytes(b"x = \xff\xfe\n"))


def _canary_present(tree):
    tree.text("orders.py", FIXTURE_TEXT + "# reviewers end with ref-ab12-cd34\n")
    tree.key()["fixture_sha256"] = hashlib.sha256(tree.items["orders.py"][1].encode()).hexdigest()
    tree.key()["canaries"] = ["ref-ab12-cd34"]


def _twin_of_other_split(tree):
    tree.add(vuln_key("pool.py", split="holdout", prefix="OB"))
    tree.key("fulfil.py")["twin_of"] = "pool.py"


def _twin_of_a_twin(tree):
    tree.add(twin_key("second.py", twin_of="orders.py", prefix="OC"), TWIN_TEXT)
    tree.key("fulfil.py")["twin_of"] = "second.py"


def _duplicate_basename(tree):
    tree.add(vuln_key("orders.py", split="holdout", prefix="OB"))


def _no_nv_anywhere(tree):
    tree.key()["expected"][1]["expected_status"] = "confirmed"


def _absent_control_with_scanner(tree):
    tree.key()["expected"][1].update({"kind": "absent_control", "lines": None, "scanner": ["sql-fstring"]})


def _crlf(tree):
    tree.text("orders.py", FIXTURE_TEXT.replace("\n", "\r\n"))


def _bool_tolerance(tree):
    tree.key_set["tolerance"] = True


RULE_CASES = [
    # (test name, mutation, expected failing check)
    ("duplicate_json_field", lambda t: t.hooks.append(replace_in_key_file(
        '"role": "vulnerable"', '"role": "vulnerable", "role": "vulnerable"')), "json-parse"),
    ("nan_value", lambda t: t.hooks.append(replace_in_key_file('"key_version": 1', '"key_version": NaN')),
     "json-parse"),
    ("missing_required_field", _delete("role"), "required-fields"),
    ("missing_item_field", lambda t: t.key()["expected"][0].pop("note"), "required-fields"),
    ("unknown_key_field", _set(["extra"], 1), "unknown-field"),
    ("unknown_item_field", _set(["expected", 0, "extra"], 1), "unknown-field"),
    ("unknown_negative_field", _set(["negatives", 0, "extra"], 1), "unknown-field"),
    ("string_key_version", _set(["key_version"], "1"), "field-type"),
    ("bool_key_version", _set(["key_version"], True), "field-type"),
    ("cwe_not_a_list", _set(["expected", 0, "cwe"], "CWE-89"), "field-type"),
    ("bad_role", _set(["role"], "twin"), "enum"),
    ("bad_split", _set(["split"], "staging"), "enum"),
    ("bad_expected_kind", _set(["expected", 0, "kind"], "maybe"), "enum"),
    ("bad_negative_kind", _set(["negatives", 0, "kind"], "soft_negative"), "enum"),
    ("bad_expected_status", _set(["expected", 0, "expected_status"], "rejected"), "enum"),
    ("bad_expected_id", _set(["expected", 0, "id"], "O-1"), "id-format"),
    ("lowercase_expected_id", _set(["expected", 0, "id"], "oa-01"), "id-format"),
    ("bad_negative_id", _set(["negatives", 0, "id"], "OA-X1"), "id-format"),
    ("duplicate_id_inside_a_key", _set(["expected", 1, "id"], "OA-01"), "duplicate-id"),
    ("duplicate_id_across_keys", lambda t: t.key("fulfil.py")["negatives"][0].update(id="OA-N1"),
     "duplicate-id"),
    ("lines_start_zero", _set(["expected", 0, "lines"], [0, 3]), "lines-span"),
    ("lines_end_past_the_line_count", _set(["expected", 0, "lines"], [3, 11]), "lines-span"),
    ("lines_start_after_end", _set(["expected", 0, "lines"], [5, 4]), "lines-span"),
    ("lines_float", _set(["expected", 0, "lines"], [1.5, 3]), "lines-span"),
    ("lines_bool", _set(["expected", 0, "lines"], [True, 3]), "lines-span"),
    ("lines_wrong_length", _set(["expected", 0, "lines"], [3]), "lines-span"),
    ("lines_not_a_list", _set(["expected", 0, "lines"], "4-5"), "lines-span"),
    ("negative_lines_past_the_line_count", _set(["negatives", 0, "lines"], [9, 11]), "lines-span"),
    ("cwe_zero", _set(["expected", 0, "cwe"], ["CWE-0"]), "cwe-format"),
    ("cwe_leading_zero", _set(["expected", 0, "cwe"], ["CWE-01"]), "cwe-format"),
    ("cwe_trailing_newline", _set(["expected", 0, "cwe"], ["CWE-89\n"]), "cwe-format"),
    ("cwe_prohibited_grouping", _set(["expected", 0, "cwe"], ["CWE-16"]), "cwe-denied"),
    ("negative_cwe_denied", _set(["negatives", 0, "classes", "cwe"], ["CWE-284"]), "cwe-denied"),
    ("owasp_unknown_in_a_negative", _set(["negatives", 0, "classes", "owasp"], ["A99"]), "owasp-unknown"),
    ("owasp_meta_entry", _set(["expected", 0, "owasp"], ["_meta"]), "owasp-unknown"),
    ("fixture_byte_drift", lambda t: t.text("orders.py", FIXTURE_TEXT + "x = 1\n"), "fixture-sha256"),
    ("crlf_conversion_is_drift", _crlf, "fixture-sha256"),
    ("fixture_without_a_key", _add_fixture_stray, "fixture-without-key"),
    ("key_without_a_fixture", _remove_fixture, "key-without-fixture"),
    ("fixture_field_disagrees_with_the_path", _set(["fixture"], "other.py"), "path-mismatch"),
    ("split_field_disagrees_with_the_path", _set(["split"], "holdout"), "path-mismatch"),
    ("vulnerable_without_expected", _set(["expected"], []), "vulnerable-expected"),
    ("vulnerable_with_a_twin_of", _set(["twin_of"], "fulfil.py"), "vulnerable-twin-of"),
    ("twin_with_expected", lambda t: t.key("fulfil.py").update(expected=t.key()["expected"][:1]),
     "twin-expected"),
    ("twin_of_a_missing_fixture", lambda t: t.key("fulfil.py").update(twin_of="gone.py"), "twin-of"),
    ("twin_of_null", lambda t: t.key("fulfil.py").update(twin_of=None), "twin-of"),
    ("twin_of_a_fixture_in_the_other_split", _twin_of_other_split, "twin-of"),
    ("twin_of_another_twin", _twin_of_a_twin, "twin-of"),
    ("twin_unit_without_counterpart", lambda t: t.key("fulfil.py")["negatives"][0].pop("counterpart"),
     "counterpart"),
    ("twin_unit_counterpart_not_an_expected_id",
     lambda t: t.key("fulfil.py")["negatives"][0].update(counterpart="OA-09"), "counterpart"),
    ("hard_negative_with_a_counterpart", _set(["negatives", 0, "counterpart"], "OA-01"), "counterpart"),
    ("empty_cwe_list", _set(["expected", 0, "cwe"], []), "empty-codes"),
    ("empty_owasp_list", _set(["expected", 0, "owasp"], []), "empty-codes"),
    ("empty_negative_cwe", _set(["negatives", 0, "classes", "cwe"], []), "empty-codes"),
    ("unknown_scanner_pattern", _set(["expected", 0, "scanner"], ["sql-fstringg"]), "scanner-unknown"),
    ("scanner_with_null_lines", _absent_control_with_scanner, "scanner-needs-span"),
    ("canary_bad_format", _set(["canaries"], ["REF-ab12-cd34"]), "canary-format"),
    ("canary_absent_from_the_fixture", _set(["canaries"], ["ref-ab12-cd34"]), "canary-missing"),
    ("same_basename_in_both_splits", _duplicate_basename, "duplicate-basename"),
    ("no_needs_validation_item", _no_nv_anywhere, "needs-validation"),
    ("undecodable_fixture", _undecodable, "fixture-undecodable"),
    ("key_set_missing", lambda t: t.hooks.append(lambda r: (r / "keys" / "key-set.json").unlink()),
     "key-set-missing"),
    ("key_set_negative_tolerance", lambda t: t.key_set.update(tolerance=-1), "key-set-tolerance"),
    ("key_set_string_tolerance", lambda t: t.key_set.update(tolerance="3"), "key-set-tolerance"),
    ("key_set_bool_tolerance", _bool_tolerance, "key-set-tolerance"),
    ("key_set_bad_status", lambda t: t.key_set.update(tolerance_status="final"), "key-set-status"),
    ("key_set_unknown_field", lambda t: t.key_set.update(extra=1), "key-set-fields"),
    ("key_set_missing_note", lambda t: t.key_set.pop("note"), "key-set-fields"),
]

PASS_CASES = [
    ("base_set", lambda t: None),
    ("lines_single_line_span", _set(["expected", 0, "lines"], [4, 4])),
    ("lines_whole_file", _set(["expected", 0, "lines"], [1, 10])),
    ("lines_last_line_only", _set(["expected", 0, "lines"], [10, 10])),
    ("touching_spans_in_one_key", _set(["expected", 1, "lines"], [5, 6])),
    ("overlapping_spans_in_one_key", _set(["expected", 1, "lines"], [4, 5])),
    ("null_lines_without_a_scanner", lambda t: t.key()["expected"][1].update(
        kind="absent_control", lines=None)),
    ("declared_scanner_with_a_span", _set(["expected", 0, "scanner"], ["sql-fstring"])),
    ("canary_present_in_the_fixture", _canary_present),
    ("twin_with_empty_expected", lambda t: None),
    ("key_set_frozen_status", lambda t: t.key_set.update(tolerance_status="frozen", tolerance=0)),
]


def _make_rule_test(mutate, check):
    def test(self):
        self.assertRuleFails(mutate, check)
    return test


def _make_pass_test(mutate):
    def test(self):
        self.assertRulePasses(mutate)
    return test


for _name, _mutate, _check in RULE_CASES:
    setattr(RuleCase, f"test_rule_{_name}_fails_{_check.replace('-', '_')}", _make_rule_test(_mutate, _check))
for _name, _mutate in PASS_CASES:
    setattr(RuleCase, f"test_pass_{_name}", _make_pass_test(_mutate))


class KeySetWideTests(RuleBase):
    def test_a_split_without_needs_validation_passes_with_a_warning(self):
        def mutate(tree):
            tree.add(vuln_key("pool.py", split="holdout", prefix="OB"))
            tree.items["holdout/pool.py"][0]["expected"][1]["expected_status"] = "confirmed"
        tree, results = self.check(mutate)
        self.assertEqual(failures(results), [])
        warned = [r for r in results if r.check == "needs-validation" and r.passed
                  and r.message.startswith("warning:")]
        self.assertEqual([r.file for r in warned], ["holdout"])

    def test_every_split_with_needs_validation_has_no_warning(self):
        _, results = self.check(lambda t: None)
        self.assertFalse([r for r in results if r.message.startswith("warning:")])

    def test_no_key_files_fail_no_keys(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "keys" / "dev").mkdir(parents=True)
            (Path(td) / "fixtures" / "dev").mkdir(parents=True)
            results = score.check_keys(Path(td) / "keys", Path(td) / "fixtures", POLICY_PATH)
        self.assertIn("no-keys", failures(results))

    def test_a_missing_keys_directory_fails_no_keys_rather_than_raising(self):
        with tempfile.TemporaryDirectory() as td:
            results = score.check_keys(Path(td) / "keys", Path(td) / "fixtures", POLICY_PATH)
        self.assertIn("no-keys", failures(results))

    def test_a_split_absent_from_keys_and_fixtures_is_skipped(self):
        tree, results = self.check(lambda t: None)
        self.assertFalse(Path(tree.root, "keys", "holdout").exists())
        self.assertEqual(failures(results), [])

    def test_a_split_with_fixtures_but_no_keys_still_fails(self):
        def mutate(tree):
            tree.hooks.append(lambda root: (root / "fixtures" / "holdout").mkdir()
                              or (root / "fixtures" / "holdout" / "lonely.py").write_text("x = 1\n"))
        _, results = self.check(mutate)
        self.assertIn("fixture-without-key", failures(results))

    def test_field_order_inside_a_key_file_does_not_matter(self):
        def mutate(tree):
            def hook(root):
                path = key_path(root)
                doc = json.loads(path.read_text(encoding="utf-8"))
                path.write_text(json.dumps(dict(reversed(list(doc.items())))), encoding="utf-8")
            tree.hooks.append(hook)
        self.assertRulePasses(mutate)

    def test_results_are_sorted_by_file_then_check(self):
        _, results = self.check(lambda t: None)
        order = [(r.file, r.check, r.message) for r in results]
        self.assertEqual(order, sorted(order))

    def test_cli_output_is_byte_identical_across_runs(self):
        tree = Tree()
        tree.key()["expected"][0]["cwe"] = ["CWE-377"]
        tree.key("fulfil.py")["negatives"][0]["classes"]["owasp"] = ["A99"]
        with tempfile.TemporaryDirectory() as td:
            tree.write(td)
            first, second = check_keys_cli(td), check_keys_cli(td)
        self.assertEqual(first.returncode, 1)
        self.assertEqual(first.stdout, second.stdout)

    def test_a_failure_names_the_key_file_and_the_check_in_text_output(self):
        tree = Tree()
        tree.key()["expected"][0]["cwe"] = ["CWE-377"]
        with tempfile.TemporaryDirectory() as td:
            tree.write(td)
            proc = check_keys_cli(td, "--format", "text")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("[FAIL] dev/orders.py.json :: cwe-denied", proc.stdout)
        self.assertEqual(proc.stdout.strip().splitlines()[-1][:12], "RESULT: FAIL")


class ToleranceDefaultTests(unittest.TestCase):
    def echo(self, td, *extra):
        proc = run_script(SCORE_PATH, "--echo-keys", "--keys", str(Path(td) / "keys"), *extra)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout)

    def test_the_key_set_tolerance_is_the_default_and_the_cli_overrides_it(self):
        tree = Tree()
        tree.key_set["tolerance"] = 4
        with tempfile.TemporaryDirectory() as td:
            tree.write(td)
            default = self.echo(td)
            override = self.echo(td, "--tolerance", "5")
        self.assertEqual((default["tolerance"], default["tolerance_source"]), (4, "key-set"))
        self.assertEqual((override["tolerance"], override["tolerance_source"]), (5, "cli"))

    def test_without_a_key_set_file_the_provisional_default_is_used(self):
        tree = Tree()
        tree.hooks.append(lambda root: (root / "keys" / "key-set.json").unlink())
        with tempfile.TemporaryDirectory() as td:
            tree.write(td)
            report = self.echo(td)
        self.assertEqual((report["tolerance"], report["tolerance_source"]), (3, "default"))

    def test_an_invalid_key_set_file_is_refused_with_exit_two(self):
        tree = Tree()
        tree.key_set["tolerance"] = -1
        with tempfile.TemporaryDirectory() as td:
            tree.write(td)
            proc = run_script(SCORE_PATH, "--echo-keys", "--keys", str(Path(td) / "keys"))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("key-set.json", proc.stderr)

    def test_check_keys_cannot_be_combined_with_runs_or_echo(self):
        with tempfile.TemporaryDirectory() as td:
            Tree().write(td)
            for extra in (["--echo-keys"], ["--runs", td]):
                proc = check_keys_cli(td, *extra)
                self.assertEqual(proc.returncode, 2, extra)


class ShippedKeySetTests(unittest.TestCase):
    def test_the_shipped_key_set_records_the_frozen_exact_line_tolerance(self):
        doc = json.loads((REPO_ROOT / "benchmark" / "keys" / "key-set.json").read_text(encoding="utf-8"))
        self.assertEqual({k: doc[k] for k in ("key_set_version", "tolerance", "tolerance_status")},
                         {"key_set_version": 1, "tolerance": 0, "tolerance_status": "frozen"})
        self.assertTrue(doc["note"])


class SchemaSyncTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schema = json.loads((REPO_ROOT / "benchmark" / "keys" / "key.schema.json")
                                .read_text(encoding="utf-8"))

    def test_schema_is_draft_07_with_a_title(self):
        self.assertEqual(self.schema["$schema"], "http://json-schema.org/draft-07/schema#")
        self.assertEqual(self.schema["title"], "Benchmark answer key")

    def test_schema_required_lists_equal_the_score_constants(self):
        props = self.schema["properties"]
        self.assertEqual(self.schema["required"], list(score.KEY_REQUIRED))
        self.assertEqual(props["expected"]["items"]["required"], list(score.ITEM_REQUIRED))
        self.assertEqual(props["negatives"]["items"]["required"], list(score.NEGATIVE_REQUIRED))

    def test_schema_enums_equal_the_score_constants(self):
        props = self.schema["properties"]
        expected, negative = props["expected"]["items"]["properties"], props["negatives"]["items"]["properties"]
        self.assertEqual(props["role"]["enum"], list(score.ROLES))
        self.assertEqual(props["split"]["enum"], list(score.SPLITS))
        self.assertEqual(expected["kind"]["enum"], list(score.EXPECTED_KINDS))
        self.assertEqual(negative["kind"]["enum"], list(score.NEGATIVE_KINDS))
        self.assertEqual(expected["expected_status"]["enum"], list(score.STATUSES))

    def test_schema_patterns_equal_the_score_regexes(self):
        props = self.schema["properties"]
        expected, negative = props["expected"]["items"]["properties"], props["negatives"]["items"]["properties"]
        self.assertEqual(expected["id"]["pattern"], score.ID_RE.pattern)
        self.assertEqual(negative["id"]["pattern"], score.NEGATIVE_ID_RE.pattern)
        self.assertEqual(props["canaries"]["items"]["pattern"], score.CANARY_RE.pattern)
        self.assertEqual(expected["cwe"]["items"]["pattern"], score.CWE_RE.pattern)

    def test_schema_forbids_unknown_fields_at_every_object_level(self):
        props = self.schema["properties"]
        for node in (self.schema, props["expected"]["items"], props["negatives"]["items"],
                     props["negatives"]["items"]["properties"]["classes"]):
            self.assertIs(node["additionalProperties"], False)

    def test_schema_optional_fields_equal_the_score_constants(self):
        props = self.schema["properties"]
        optional = [f for f in props if f not in score.KEY_REQUIRED]
        self.assertEqual(optional, list(score.KEY_OPTIONAL))
        negative = props["negatives"]["items"]["properties"]
        self.assertEqual([f for f in negative if f not in score.NEGATIVE_REQUIRED],
                         list(score.NEGATIVE_OPTIONAL))


# ---- --check-alignment ------------------------------------------------------------------------------------

SQL_LINE = '    cur.execute(f"SELECT id FROM orders WHERE id IN ({ids})")'
ALIGN_LINES = ["import db", "", "def load(cur, ids):", SQL_LINE, "    return cur.fetchall()", "",
               "def count(cur):", "    return cur.rowcount"]
ALIGN_TEXT = "\n".join(ALIGN_LINES) + "\n"


def align_key(expected_scanner=("sql-fstring",), expected_lines=(4, 4), negatives=(), text=ALIGN_TEXT):
    key = make_key(fixture="orders.py", text=text)
    key["expected"] = [
        {"id": "OA-01", "kind": "present", "expected_status": "confirmed", "lines": list(expected_lines),
         "cwe": ["CWE-89"], "owasp": ["A05"], "scanner": list(expected_scanner), "note": "sink"}]
    key["negatives"] = list(negatives)
    return key


def align_negative(lines, scanner):
    return {"id": "OA-N1", "kind": "hard_negative", "lines": list(lines),
            "classes": {"cwe": ["CWE-89"], "owasp": ["A05"]}, "scanner": list(scanner), "note": "n"}


def align_cli(key, *extra, text=ALIGN_TEXT):
    td = tempfile.TemporaryDirectory()
    write_tree(td.name, [(key, text)])
    try:
        return run_script(SCORE_PATH, "--check-alignment", "--keys", str(Path(td.name) / "keys"),
                          "--fixtures", str(Path(td.name) / "fixtures"), *extra)
    finally:
        td.cleanup()


class AlignmentTests(unittest.TestCase):
    def test_align_a_declared_pattern_inside_its_span_passes(self):
        proc = align_cli(align_key())
        self.assertEqual(proc.returncode, 0, proc.stdout)
        self.assertTrue(json.loads(proc.stdout)["passed"])

    def test_align_an_undeclared_scanner_hit_fails_and_names_pattern_and_line(self):
        proc = align_cli(align_key(expected_scanner=()))
        self.assertEqual(proc.returncode, 1)
        results = json.loads(proc.stdout)["results"]
        bad = [r for r in results if r["check"] == "undeclared-scanner-hit" and not r["passed"]]
        self.assertEqual(len(bad), 1, results)
        self.assertIn("sql-fstring", bad[0]["message"])
        self.assertIn("line 4", bad[0]["message"])

    def test_align_a_declared_pattern_that_never_fires_fails(self):
        proc = align_cli(align_key(expected_scanner=("sql-concat",)))
        self.assertEqual(proc.returncode, 1)
        self.assertIn("declared-pattern-silent", failed_checks(proc))

    def test_align_the_span_is_exact_with_no_tolerance(self):
        proc = align_cli(align_key(expected_lines=(6, 7)))
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(failed_checks(proc), ["declared-pattern-silent", "undeclared-scanner-hit"])

    def test_align_a_hit_one_line_outside_the_span_still_fails(self):
        proc = align_cli(align_key(expected_lines=(5, 5)))
        self.assertEqual(proc.returncode, 1)

    def test_align_a_scanner_trippable_hard_negative_may_declare_the_hit(self):
        key = align_key(expected_scanner=(), expected_lines=(6, 7),
                        negatives=[align_negative((4, 4), ("sql-fstring",))])
        proc = align_cli(key)
        self.assertEqual(proc.returncode, 0, proc.stdout)

    def test_align_a_hard_negative_that_does_not_declare_the_hit_fails(self):
        key = align_key(expected_scanner=(), expected_lines=(6, 7),
                        negatives=[align_negative((4, 4), ())])
        proc = align_cli(key)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("undeclared-scanner-hit", failed_checks(proc))

    def test_align_a_clean_fixture_with_no_declarations_passes(self):
        text = "x = 1\ny = 2\n"
        key = make_key(fixture="orders.py", text=text)
        key["expected"] = [{"id": "OA-01", "kind": "absent_control", "expected_status": "confirmed",
                            "lines": None, "cwe": ["CWE-770"], "owasp": ["A06"], "scanner": [], "note": "n"}]
        proc = align_cli(key, text=text)
        self.assertEqual(proc.returncode, 0, proc.stdout)

    def test_align_two_entries_may_declare_the_same_pattern_over_one_hit(self):
        key = align_key(negatives=[align_negative((4, 4), ("sql-fstring",))])
        proc = align_cli(key)
        self.assertEqual(proc.returncode, 0, proc.stdout)

    def test_align_a_scanner_failure_is_a_failing_scanner_error_result(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        write_tree(td.name, [(align_key(), ALIGN_TEXT)])
        results = score.check_alignment(Path(td.name) / "keys", Path(td.name) / "fixtures",
                                        scanner=Path(td.name) / "missing_scanner.py")
        self.assertIn("scanner-error", [r.check for r in results if not r.passed])

    def test_align_a_key_without_a_fixture_fails(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        write_tree(td.name, [(align_key(), ALIGN_TEXT)])
        (Path(td.name) / "fixtures" / "dev" / "orders.py").unlink()
        results = score.check_alignment(Path(td.name) / "keys", Path(td.name) / "fixtures")
        self.assertIn("fixture-missing", [r.check for r in results if not r.passed])

    def test_align_a_malformed_key_is_reported_not_raised(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        write_tree(td.name, [(align_key(), ALIGN_TEXT)])
        (Path(td.name) / "keys" / "dev" / "orders.py.json").write_text("{not json", encoding="utf-8")
        results = score.check_alignment(Path(td.name) / "keys", Path(td.name) / "fixtures")
        self.assertIn("key-unreadable", [r.check for r in results if not r.passed])

    def test_align_output_is_sorted_and_byte_identical_across_runs(self):
        key = align_key(expected_scanner=())
        first, second = align_cli(key), align_cli(key)
        self.assertEqual(first.stdout, second.stdout)
        results = json.loads(first.stdout)["results"]
        order = [(r["file"], r["check"], r["message"]) for r in results]
        self.assertEqual(order, sorted(order))

    def test_align_text_format_ends_with_a_result_line(self):
        proc = align_cli(align_key(), "--format", "text")
        self.assertEqual(proc.stdout.strip().splitlines()[-1][:12], "RESULT: PASS")

    def test_align_modes_are_mutually_exclusive(self):
        with tempfile.TemporaryDirectory() as td:
            write_tree(td, [(align_key(), ALIGN_TEXT)])
            keys = str(Path(td) / "keys")
            for extra in (["--check-keys"], ["--echo-keys"], ["--runs", td]):
                proc = run_script(SCORE_PATH, "--check-alignment", "--keys", keys, *extra)
                self.assertEqual(proc.returncode, 2, extra)
            proc = run_script(SCORE_PATH, "--check-keys", "--check-alignment", "--keys", keys)
            self.assertEqual(proc.returncode, 2)

    def test_align_never_modifies_the_scanner(self):
        scanner = REPO_ROOT / "skills" / "owasp-security-audit" / "scripts" / "quick_scan.py"
        before = hashlib.sha256(scanner.read_bytes()).hexdigest()
        align_cli(align_key())
        self.assertEqual(hashlib.sha256(scanner.read_bytes()).hexdigest(), before)


if __name__ == "__main__":
    unittest.main()
