"""Self-tests for benchmark/leak_lint.py and benchmark/hygiene_check.py (BENCH-03).

Both lints are run as subprocesses under `python3 -I`, the way fixtures are checked
before they are committed. Every planted probe is built at runtime by concatenation
or chr(), so this tracked file holds no literal probe: the edition-consistency guard
and public secret scanning stay green (research Pitfall 4). One test reads this file's
own text to prove that.

Run from the repo root:
    python3 -B -m unittest discover
"""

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


if __name__ == "__main__":
    unittest.main()
