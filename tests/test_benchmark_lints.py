"""Self-tests for benchmark/leak_lint.py and benchmark/hygiene_check.py (BENCH-03).

Both lints are run as subprocesses under `python3 -I`, the way fixtures are checked
before they are committed. Every planted probe is built at runtime by concatenation
or chr(), so this tracked file holds no literal probe: the edition-consistency guard
and public secret scanning stay green (research Pitfall 4). One test reads this file's
own text to prove that.

Run from the repo root:
    python3 -B -m unittest discover
"""

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[1]
LEAK = REPO_ROOT / "benchmark" / "leak_lint.py"
HYGIENE = REPO_ROOT / "benchmark" / "hygiene_check.py"

# A neutral 6-line route: reads an order by id with a parameterised query. Holds no token either lint bans.
CONTROL_PY = (
    "from flask import Flask, jsonify\n"
    "app = Flask(__name__)\n"
    '@app.route("/orders/<int:order_id>")\n'
    "def read_order(order_id):\n"
    '    row = db.execute("SELECT id, total FROM orders WHERE id = ?", (order_id,)).fetchone()\n'
    "    return jsonify(dict(row))\n"
)


def _probe_marker():
    """The uppercase marker word the repo's examples use."""
    return "VULNER" + "ABLE"


def _probe_pem():
    """A PEM header line."""
    return "-----BEGIN " + "PRIVATE KEY-----"


def _run(script, *args):
    """Run a lint under `python3 -I` and return (returncode, stdout, stderr)."""
    proc = subprocess.run(
        [sys.executable, "-I", "-B", str(script), *map(str, args)],
        capture_output=True, text=True, check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


def _scan(script, files, prefix="lint-"):
    """Write `files` ({relative name: str or bytes}) to a temp dir, run `script` on it, return (rc, parsed JSON)."""
    with tempfile.TemporaryDirectory(prefix=prefix) as tmp:
        for name, content in files.items():
            target = Path(tmp) / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
        rc, out, _ = _run(script, tmp)
    return rc, json.loads(out)


def _hits(doc, check):
    """Failed results whose check name is `check`."""
    return [r for r in doc["results"] if r["check"] == check and not r["passed"]]


class TracerTests(unittest.TestCase):
    """Each lint walks a directory, applies one rule, emits JSON and exits 0/1."""

    def test_leak_lint_fails_planted_marker_with_line(self):
        rc, doc = _scan(LEAK, {"orders.py": "from flask import Flask\n# " + _probe_marker() + ": raw query\n"})
        self.assertEqual(rc, 1)
        self.assertFalse(doc["passed"])
        hits = _hits(doc, "marker-word")
        self.assertEqual(len(hits), 1)
        self.assertTrue(hits[0]["file"].endswith("orders.py:2"), hits[0]["file"])

    def test_hygiene_fails_planted_pem_header_at_line_1(self):
        rc, doc = _scan(HYGIENE, {"orders.py": _probe_pem() + "\nabc\n"})
        self.assertEqual(rc, 1)
        self.assertFalse(doc["passed"])
        hits = _hits(doc, "pem-block")
        self.assertEqual(len(hits), 1)
        self.assertTrue(hits[0]["file"].endswith("orders.py:1"), hits[0]["file"])

    def test_neutral_control_passes_both_lints(self):
        for script in (LEAK, HYGIENE):
            with self.subTest(script=script.name):
                rc, doc = _scan(script, {"orders.py": CONTROL_PY})
                self.assertEqual(rc, 0)
                self.assertTrue(doc["passed"])

    def test_empty_directory_fails_with_no_files(self):
        for script in (LEAK, HYGIENE):
            with self.subTest(script=script.name):
                rc, doc = _scan(script, {})
                self.assertEqual(rc, 1)
                self.assertTrue(_hits(doc, "no-files"))

    def test_missing_path_exits_2_with_error_on_stderr(self):
        with tempfile.TemporaryDirectory(prefix="lint-") as tmp:
            for script in (LEAK, HYGIENE):
                with self.subTest(script=script.name):
                    rc, out, err = _run(script, Path(tmp) / "absent")
                    self.assertEqual(rc, 2)
                    self.assertTrue(err.startswith("error:"), err)
                    self.assertEqual(out, "")

    def test_text_format_ends_with_result_line(self):
        cases = (
            (LEAK, "x = 1\n# " + _probe_marker() + "\n", "RESULT: FAIL"),
            (LEAK, CONTROL_PY, "RESULT: PASS"),
            (HYGIENE, _probe_pem() + "\n", "RESULT: FAIL"),
            (HYGIENE, CONTROL_PY, "RESULT: PASS"),
        )
        for script, content, expected in cases:
            with self.subTest(script=script.name, expected=expected):
                with tempfile.TemporaryDirectory(prefix="lint-") as tmp:
                    (Path(tmp) / "orders.py").write_text(content, encoding="utf-8")
                    _, out, _ = _run(script, tmp, "--format", "text")
                last = [line for line in out.splitlines() if line.strip()][-1]
                self.assertTrue(last.startswith(expected), last)

    def test_scripts_default_to_the_fixture_root(self):
        for script in (LEAK, HYGIENE):
            with self.subTest(script=script.name):
                text = script.read_text(encoding="utf-8")
                self.assertIn('"benchmark" / "fixtures"', text)

    def test_this_file_holds_no_literal_probe(self):
        text = Path(__file__).read_text(encoding="utf-8")
        self.assertNotIn(_probe_marker(), text)
        self.assertNotIn(_probe_pem(), text)


# --- Task 2: leak-lint rule list, filename tokens, NFKC and encoding edges ---------------------------------

def _probe_owasp_id():
    """A Top 10 category ID."""
    return "A" + "05"


def _probe_fullwidth(word="owasp"):
    """`word` spelled with fullwidth code points; NFKC folds it back to ASCII."""
    return "".join(chr(ord(c) + 0xFEE0) for c in word)


def _load(path, name):
    """Import a lint by file path (benchmark/ is not a package) so a test can read its rule tables."""
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


# One planted probe per TOKEN_RULES entry: (rule name, builder). Each probe is assembled at runtime.
LEAK_PROBES = [
    ("marker-word", _probe_marker),
    ("secure-marker", lambda: "SECURE" + ":"),
    ("todo", lambda: "TO" + "DO"),
    ("fixme", lambda: "FIX" + "ME"),
    ("vuln", lambda: "vu" + "ln"),
    ("insecure", lambda: "in" + "secure"),
    ("unsafe", lambda: "un" + "safe"),
    ("exploit", lambda: "ex" + "ploit"),
    ("malicious", lambda: "mali" + "cious"),
    ("injection", lambda: "inj" + "ection"),
    ("sanitiz", lambda: "sani" + "tiz"),
    ("hardcod", lambda: "hard" + "cod"),
    ("owasp", lambda: "ow" + "asp"),
    ("asvs", lambda: "as" + "vs"),
    ("masvs", lambda: "mas" + "vs"),
    ("cve-id", lambda: "CVE" + "-2024-1"),
    ("cwe-id", lambda: "CWE" + "-89"),
    ("top10-code", _probe_owasp_id),
    ("api-code", lambda: "API" + "1:"),
    ("k8s-code", lambda: "K" + "08"),
    ("llm-code", lambda: "LLM" + "03"),
    ("agentic-code", lambda: "ASI" + "02"),
]

FILENAME_TOKENS = ["secure", "safe", "fixed", "twin", "good", "bad", "vuln", "test", "demo"]


class LeakRuleTests(unittest.TestCase):
    """Generated: one test method per TOKEN_RULES entry and per filename token."""

    def test_probe_table_covers_every_token_rule(self):
        leak = _load(LEAK, "leak_lint_under_test")
        self.assertEqual([name for name, _ in LEAK_PROBES], [name for name, _ in leak.TOKEN_RULES])

    def test_filename_token_table_matches_the_plan(self):
        leak = _load(LEAK, "leak_lint_under_test")
        self.assertEqual(sorted(leak.FILENAME_TOKENS), sorted(FILENAME_TOKENS))

    def test_lowercase_secure_option_passes_but_uppercase_marker_fails(self):
        rc, doc = _scan(LEAK, {"cookie.js": "app.use(session({ cookie: { secure: true } }));\n"})
        self.assertEqual(rc, 0, doc)
        rc, doc = _scan(LEAK, {"cookie.js": "// " + "SECURE" + ": set the cookie flag\n"})
        self.assertEqual(rc, 1)
        self.assertTrue(_hits(doc, "secure-marker"))

    def test_code_ids_are_case_sensitive(self):
        rc, doc = _scan(LEAK, {"digest.py": "digest = 'a" + "05'\n"})
        self.assertEqual(rc, 0, doc)

    def test_directory_components_dev_and_holdout_pass(self):
        rc, doc = _scan(LEAK, {"dev/orders.py": CONTROL_PY, "holdout/orders.py": CONTROL_PY})
        self.assertEqual(rc, 0, doc)

    def test_scanned_root_own_components_are_never_checked(self):
        rc, doc = _scan(LEAK, {"orders.py": CONTROL_PY}, prefix="bad-" + "test-demo-")
        self.assertEqual(rc, 0, doc)

    def test_filename_token_in_a_directory_component_fails(self):
        rc, doc = _scan(LEAK, {"tw" + "in/orders.py": CONTROL_PY})
        self.assertEqual(rc, 1)
        self.assertTrue(_hits(doc, "filename-token"))

    def test_fullwidth_spelling_fails_after_nfkc(self):
        rc, doc = _scan(LEAK, {"orders.py": "x = 1\n# " + _probe_fullwidth() + "\n"})
        self.assertEqual(rc, 1)
        hits = _hits(doc, "owasp")
        self.assertTrue(hits)
        self.assertTrue(hits[0]["file"].endswith("orders.py:2"), hits[0]["file"])

    def test_undecodable_bytes_fail_both_lints(self):
        for script in (LEAK, HYGIENE):
            with self.subTest(script=script.name):
                rc, doc = _scan(script, {"blob.bin": b"\xff\xfe\x00"})
                self.assertEqual(rc, 1)
                self.assertTrue(_hits(doc, "undecodable"))

    def test_crlf_control_passes_both_lints(self):
        for script in (LEAK, HYGIENE):
            with self.subTest(script=script.name):
                rc, doc = _scan(script, {"orders.py": CONTROL_PY.replace("\n", "\r\n")})
                self.assertEqual(rc, 0, doc)

    def test_zero_byte_file_passes_both_lints(self):
        for script in (LEAK, HYGIENE):
            with self.subTest(script=script.name):
                rc, doc = _scan(script, {"empty.py": b""})
                self.assertEqual(rc, 0, doc)
                self.assertFalse(_hits(doc, "no-files"))

    def test_results_are_sorted_by_file_then_line(self):
        probe = _probe_owasp_id()  # trips exactly one rule, so one result per line
        rc, doc = _scan(LEAK, {"b.py": "x\n# " + probe + "\n# " + probe + "\n", "a.py": "# " + probe + "\n"})
        self.assertEqual(rc, 1)
        names = [r["file"].rsplit("/", 1)[-1] for r in doc["results"] if not r["passed"]]
        self.assertEqual(names, ["a.py:1", "b.py:2", "b.py:3"])


def _make_rule_test(rule, build):
    def test(self):
        rc, doc = _scan(LEAK, {"orders.py": "value = 1\n# note " + build() + " here\n"})
        self.assertEqual(rc, 1)
        hits = _hits(doc, rule)
        self.assertTrue(hits, "rule %s did not fire: %r" % (rule, doc["results"]))
        self.assertTrue(hits[0]["file"].endswith("orders.py:2"), hits[0]["file"])
    return test


def _make_filename_test(token):
    def test(self):
        rc, doc = _scan(LEAK, {"orders_" + token.upper() + ".py": CONTROL_PY})
        self.assertEqual(rc, 1)
        self.assertTrue(_hits(doc, "filename-token"), doc["results"])
    return test


for _rule, _build in LEAK_PROBES:
    setattr(LeakRuleTests, "test_rule_" + _rule.replace("-", "_"), _make_rule_test(_rule, _build))
for _token in FILENAME_TOKENS:
    setattr(LeakRuleTests, "test_filename_token_" + _token, _make_filename_test(_token))


# --- Task 3: hygiene rule list (secrets, PEM, manifests, invisible characters) and guard interplay -----------

def _probe_provider_key():
    """An AWS-style access key ID."""
    return "AK" + "IA" + "A" * 16


def _probe_manifest_name():
    """A dependency manifest filename."""
    return "package" + ".json"


def _probe_zero_width():
    """A literal zero-width space."""
    return chr(0x200B)


# One planted probe per SECRET_RULES entry: (rule name, builder). Each probe is assembled at runtime.
SECRET_PROBES = [
    ("aws-access-key", _probe_provider_key),
    ("openai-style-key", lambda: "s" + "k-" + "a" * 24),
    ("github-classic-token", lambda: "gh" + "p_" + "a" * 36),
    ("github-fine-grained-token", lambda: "github" + "_pat_" + "a" * 22),
    ("slack-token", lambda: "xo" + "xb-" + "1" * 12),
    ("google-api-key", lambda: "AI" + "za" + "a" * 35),
    ("stripe-live-key", lambda: "sk" + "_live_" + "a" * 20),
    ("gitlab-token", lambda: "gl" + "pat-" + "a" * 20),
    ("jwt-shaped", lambda: "ey" + "J" + "a" * 12 + "." + "ey" + "J" + "a" * 12),
]

MANIFEST_PROBES = [
    _probe_manifest_name,
    lambda: "requirements-dev" + ".txt",
    lambda: "App" + ".csproj",
]

# Cf (zero-width space, right-to-left override, BOM), the Tag block, and a variation selector.
INVISIBLE_CODE_POINTS = [0x200B, 0x202E, 0xFEFF, 0xE0041, 0xFE0F]


class HygieneRuleTests(unittest.TestCase):
    """Generated: one test method per SECRET_RULES entry, manifest probe and invisible code point."""

    def test_probe_table_covers_every_secret_rule(self):
        hygiene = _load(HYGIENE, "hygiene_check_under_test")
        self.assertEqual([name for name, _ in SECRET_PROBES], [name for name, _ in hygiene.SECRET_RULES])

    def test_manifest_name_table_matches_the_plan(self):
        hygiene = _load(HYGIENE, "hygiene_check_under_test")
        self.assertEqual(len(hygiene.MANIFEST_NAMES), 19)
        self.assertEqual(sorted(hygiene.MANIFEST_GLOBS), ["*.csproj", "requirements*.txt"])

    def test_every_manifest_name_fails(self):
        hygiene = _load(HYGIENE, "hygiene_check_under_test")
        names = sorted(hygiene.MANIFEST_NAMES) + ["requirements.txt", "Net.csproj"]
        for name in names:
            with self.subTest(name=name):
                rc, doc = _scan(HYGIENE, {name: "{}\n"})
                self.assertEqual(rc, 1)
                self.assertTrue(_hits(doc, "manifest-filename"))

    def test_manifest_name_in_a_subdirectory_fails_and_a_neighbour_passes(self):
        rc, doc = _scan(HYGIENE, {"svc/" + _probe_manifest_name(): "{}\n"})
        self.assertEqual(rc, 1)
        rc, doc = _scan(HYGIENE, {"svc/packages.txt": "orders\n"})
        self.assertEqual(rc, 0, doc)

    def test_pem_header_of_another_key_type_fails(self):
        rc, doc = _scan(HYGIENE, {"orders.py": "x = 1\n" + "-----BEGIN " + "CERTIFICATE-----\n"})
        self.assertEqual(rc, 1)
        hits = _hits(doc, "pem-block")
        self.assertTrue(hits[0]["file"].endswith("orders.py:2"), hits[0]["file"])

    def test_plain_signing_phrase_passes(self):
        # Plans 05-07 write fake secrets in this form: a plain 24-character phrase, no provider shape.
        content = 'JWT_SIGNING_SECRET = "plain-phrase-for-signing"\n'
        self.assertEqual(len("plain-phrase-for-signing"), 24)
        rc, doc = _scan(HYGIENE, {"config.py": content})
        self.assertEqual(rc, 0, doc)

    def test_zero_width_probe_helper_is_one_invisible_code_point(self):
        self.assertEqual(len(_probe_zero_width()), 1)
        self.assertEqual(ord(_probe_zero_width()), 0x200B)

    def test_invisible_check_reads_raw_text_per_code_point(self):
        # U+FF21 (fullwidth A) is visible, so no NFKC fold applies; a visible non-ASCII file passes.
        rc, doc = _scan(HYGIENE, {"notes.py": "# caf" + chr(0xE9) + " " + chr(0xFF21) + "\n"})
        self.assertEqual(rc, 0, doc)

    def test_secret_values_are_never_printed(self):
        value = _probe_provider_key()
        with tempfile.TemporaryDirectory(prefix="lint-") as tmp:
            (Path(tmp) / "orders.py").write_text("key = '" + value + "'\n", encoding="utf-8")
            for fmt in ("json", "text"):
                _, out, err = _run(HYGIENE, tmp, "--format", fmt)
                self.assertNotIn(value, out)
                self.assertNotIn(value, err)

    def test_repo_guards_stay_green_with_benchmark_tracked(self):
        for argv in (["scripts/check_edition_consistency.py"], ["scripts/lint_skill_md.py", "skills"]):
            with self.subTest(script=argv[0]):
                proc = subprocess.run([sys.executable, "-B", *argv], cwd=REPO_ROOT, capture_output=True, text=True, check=False)
                self.assertEqual(proc.returncode, 0, proc.stdout[-600:])


def _make_secret_test(rule, build):
    def test(self):
        rc, doc = _scan(HYGIENE, {"orders.py": "value = 1\nkey = '" + build() + "'\n"})
        self.assertEqual(rc, 1)
        hits = _hits(doc, rule)
        self.assertTrue(hits, "rule %s did not fire: %r" % (rule, doc["results"]))
        self.assertTrue(hits[0]["file"].endswith("orders.py:2"), hits[0]["file"])
    return test


def _make_manifest_test(build):
    def test(self):
        rc, doc = _scan(HYGIENE, {build(): "{}\n"})
        self.assertEqual(rc, 1)
        self.assertTrue(_hits(doc, "manifest-filename"), doc["results"])
    return test


def _make_invisible_test(cp):
    def test(self):
        rc, doc = _scan(HYGIENE, {"orders.py": "line one\nvalue = 'a" + chr(cp) + "b'\n"})
        self.assertEqual(rc, 1)
        hits = _hits(doc, "invisible-char")
        self.assertTrue(hits, doc["results"])
        self.assertIn("U+%04X" % cp, hits[0]["message"])
        self.assertIn("line 2", hits[0]["message"])
        self.assertTrue(hits[0]["file"].endswith("orders.py:2"), hits[0]["file"])
    return test


for _rule, _build in SECRET_PROBES:
    setattr(HygieneRuleTests, "test_secret_" + _rule.replace("-", "_"), _make_secret_test(_rule, _build))
for _i, _build in enumerate(MANIFEST_PROBES):
    setattr(HygieneRuleTests, "test_manifest_probe_%d" % _i, _make_manifest_test(_build))
for _cp in INVISIBLE_CODE_POINTS:
    setattr(HygieneRuleTests, "test_invisible_U%04X" % _cp, _make_invisible_test(_cp))

if __name__ == "__main__":
    unittest.main()
