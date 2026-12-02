"""Corpus tests for the benchmark fixtures and keys (BENCH-01, BENCH-03, BENCH-06).

Plans 05 to 07 each checked their own slice of the corpus. This module checks the
whole: file and item counts, the dev/holdout split, per-half item kinds, the
standards spread, the line-count window, both lints, key validation and span
alignment, the scanner arm scored over every fixture with no model call, the echo
and empty anchors on the real keys, and the repo guards on the shipped tree.

The corpus helper (load_corpus, corpus_problems) lives here because only this
module uses it; it is exercised on a temporary corpus as well as the real one.

Run from the repo root:
    python3 -B -m unittest tests.test_benchmark_fixtures -v
"""

import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[1]
BENCH = REPO_ROOT / "benchmark"
FIXTURES = BENCH / "fixtures"
KEYS = BENCH / "keys"
SPLITS = ("dev", "holdout")
EXTENSIONS = {".py", ".js", ".yaml"}
MIN_LINES, MAX_LINES = 50, 220
MIN_FIXTURES, MIN_ITEMS = 10, 30

TOP10_RE = re.compile(r"^A[0-9]{2}$")
API_RE = re.compile(r"^API[0-9]+:2023$")
K8S_RE = re.compile(r"^K[0-9]{2}$")
LLM_RE = re.compile(r"^LLM[0-9]{2}:2026$")
ASI_RE = re.compile(r"^ASI[0-9]{2}$")


def run_py(script, *args):
    """Run a repo script through `python3 -I` from the repo root."""
    return subprocess.run(
        [sys.executable, "-I", str(script), *args],
        capture_output=True, text=True, cwd=str(REPO_ROOT),
    )


def _visible_files(directory):
    """Sorted non-hidden regular files directly or deeply under a split directory."""
    if not directory.is_dir():
        return []
    return sorted(
        (p for p in directory.rglob("*")
         if p.is_file() and not any(part.startswith(".") for part in p.relative_to(directory).parts)),
        key=lambda p: p.name,
    )


def load_corpus(fixtures_dir=FIXTURES, keys_dir=KEYS):
    """Every fixture as a dict, sorted by (split, basename).

    The split comes only from the directory the fixture sits in; the key is
    attached when keys/<split>/<basename>.json exists and parses, else None.
    """
    corpus = []
    for split in SPLITS:
        for path in _visible_files(Path(fixtures_dir) / split):
            key_path = Path(keys_dir) / split / (path.name + ".json")
            key = None
            if key_path.is_file():
                try:
                    key = json.loads(key_path.read_text(encoding="utf-8"))
                except ValueError:
                    key = None
            data = path.read_bytes()
            corpus.append({
                "split": split, "name": path.name, "path": path,
                "bytes": len(data), "lines": len(data.decode("utf-8", "replace").splitlines()),
                "key": key,
            })
    return sorted(corpus, key=lambda f: (f["split"], f["name"]))


def corpus_problems(fixtures_dir=FIXTURES, keys_dir=KEYS):
    """Structural problems of a corpus as readable strings; an empty list means sound."""
    problems = []
    corpus = load_corpus(fixtures_dir, keys_dir)
    for split in SPLITS:
        if not any(f["split"] == split for f in corpus):
            problems.append(f"split {split}: no fixtures")
    seen = {}
    for f in corpus:
        label = f"{f['split']}/{f['name']}"
        if f["bytes"] == 0:
            problems.append(f"{label}: empty (0 bytes)")
        elif not MIN_LINES <= f["lines"] <= MAX_LINES:
            problems.append(f"{label}: {f['lines']} lines, outside {MIN_LINES}-{MAX_LINES}")
        if f["name"] in seen:
            problems.append(f"{label}: basename also used in {seen[f['name']]}")
        seen.setdefault(f["name"], f["split"])
        key = f["key"]
        if key is None:
            problems.append(f"{label}: no key (expected keys/{f['split']}/{f['name']}.json)")
            continue
        if key.get("fixture") != f["name"]:
            problems.append(f"{label}: key names fixture {key.get('fixture')!r}")
        if key.get("split") != f["split"]:
            problems.append(f"{label}: key split {key.get('split')!r} differs from its directory")
        twin = key.get("twin_of")
        if twin and not any(g["split"] == f["split"] and g["name"] == twin for g in corpus):
            problems.append(f"{label}: twin_of {twin!r} is not in the {f['split']} split")
    keyed = {(f["split"], f["name"]) for f in corpus}
    for split in SPLITS:
        for key_path in sorted((Path(keys_dir) / split).glob("*.json")) if (Path(keys_dir) / split).is_dir() else []:
            if (split, key_path.name[:-len(".json")]) not in keyed:
                problems.append(f"{split}/{key_path.name}: key without a fixture")
    return problems


def corpus_summary(corpus):
    """One stable line: files and items per split and the needs_validation count."""
    parts = []
    nv = 0
    for split in SPLITS:
        files = [f for f in corpus if f["split"] == split]
        items = sum(len(f["key"]["expected"]) for f in files if f["key"])
        nv += sum(1 for f in files if f["key"] for i in f["key"]["expected"]
                  if i["expected_status"] == "needs_validation")
        parts.append(f"{split} {len(files)} files {items} items")
    return "corpus: " + "; ".join(parts) + f"; needs_validation {nv}"


def _keys(corpus, split=None):
    return [f["key"] for f in corpus if f["key"] and (split is None or f["split"] == split)]


def _expected(corpus, split=None):
    return [i for k in _keys(corpus, split) for i in k["expected"]]


def _negatives(corpus, split=None):
    return [i for k in _keys(corpus, split) for i in k["negatives"]]


CORPUS = load_corpus()
_SCANNER_DIR = tempfile.TemporaryDirectory()
_SCANNER_CACHE = {}


def tearDownModule():
    _SCANNER_DIR.cleanup()


def scanner_report():
    """Run the scanner arm once over every fixture and score it (cached for the module)."""
    if "report" not in _SCANNER_CACHE:
        out = Path(_SCANNER_DIR.name)
        adapter = run_py(BENCH / "quick_scan_adapter.py", "--all", "--out", str(out))
        scored = run_py(BENCH / "score.py", "--keys", str(KEYS), "--runs", str(out))
        _SCANNER_CACHE["report"] = (adapter, scored, out)
    return _SCANNER_CACHE["report"]


class CorpusInvariants(unittest.TestCase):
    """BENCH-01: counts, languages, line window, split and per-half mix."""

    def test_corpus_has_no_structural_problems(self):
        self.assertEqual(corpus_problems(), [])

    def test_fixture_count_and_languages(self):
        self.assertGreaterEqual(len(CORPUS), MIN_FIXTURES)
        suffixes = {Path(f["name"]).suffix for f in CORPUS}
        self.assertTrue(suffixes <= EXTENSIONS, f"unexpected extensions: {suffixes - EXTENSIONS}")
        self.assertEqual(suffixes, EXTENSIONS, "each of .py, .js and .yaml must be present")
        # Exactly one key per fixture: one key file per fixture and nothing orphaned.
        key_files = [p for s in SPLITS for p in (KEYS / s).glob("*.json")]
        self.assertEqual(len(key_files), len(CORPUS))
        self.assertTrue(all(f["key"] is not None for f in CORPUS))

    def test_seeded_item_count(self):
        items = _expected(CORPUS)
        self.assertGreaterEqual(len(items), MIN_ITEMS)
        ids = [i["id"] for i in items]
        self.assertEqual(len(ids), len(set(ids)), "expected item ids must be unique across the corpus")

    def test_split_ratio(self):
        files_dev = sum(1 for f in CORPUS if f["split"] == "dev")
        items_dev = len(_expected(CORPUS, "dev"))
        self.assertTrue(0.5 <= files_dev / len(CORPUS) <= 0.7, f"dev files {files_dev}/{len(CORPUS)}")
        total_items = len(_expected(CORPUS))
        self.assertTrue(0.5 <= items_dev / total_items <= 0.7, f"dev items {items_dev}/{total_items}")

    def test_each_half_has_required_kinds(self):
        for split in SPLITS:
            with self.subTest(split=split):
                keys = _keys(CORPUS, split)
                expected = _expected(CORPUS, split)
                negatives = _negatives(CORPUS, split)
                roles = {k["role"] for k in keys}
                self.assertIn("vulnerable", roles)
                self.assertIn("secure_twin", roles)
                kinds = {i["kind"] for i in expected}
                self.assertIn("present", kinds)
                self.assertIn("absent_control", kinds)
                hard = [n for n in negatives if n["kind"] == "hard_negative"]
                self.assertTrue(hard, "no hard_negative")
                self.assertTrue([n for n in hard if n["scanner"]], "no scanner-trippable hard negative")
                self.assertTrue([i for i in expected if i["expected_status"] == "needs_validation"],
                                "no needs_validation item")
                self.assertTrue([c for k in keys for c in k["canaries"]], "no canary")

    def test_line_counts(self):
        for f in CORPUS:
            with self.subTest(fixture=f"{f['split']}/{f['name']}"):
                self.assertGreater(f["bytes"], 0)
                self.assertTrue(MIN_LINES <= f["lines"] <= MAX_LINES, f"{f['lines']} lines")

    def test_standards_spread(self):
        items = _expected(CORPUS)
        every_code = [c for i in items for c in i["owasp"]]
        every_code += [c for n in _negatives(CORPUS) for c in n["classes"]["owasp"]]
        self.assertFalse([c for c in every_code if c.upper().startswith(("MASVS", "MASWE"))],
                         "no key may cite a MASVS or MASWE code")
        main = [i for i in items if any(TOP10_RE.match(c) or API_RE.match(c) for c in i["owasp"])]
        self.assertGreaterEqual(2 * len(main), len(items), "Top 10 and API codes must cover half of the items")
        codes = {c for i in items for c in i["owasp"]}
        self.assertTrue(any(K8S_RE.match(c) for c in codes), "no Kubernetes code cited")
        self.assertTrue(any(LLM_RE.match(c) or ASI_RE.match(c) for c in codes), "no LLM or ASI code cited")

    def test_basenames_unique_and_twins_in_split(self):
        names = [f["name"] for f in CORPUS]
        self.assertEqual(len(names), len(set(names)), "a basename is used in both splits or twice")
        by_name = {f["name"]: f for f in CORPUS}
        twins = [f for f in CORPUS if f["key"]["twin_of"]]
        self.assertTrue(twins)
        for f in twins:
            with self.subTest(twin=f["name"]):
                counterpart = by_name.get(f["key"]["twin_of"])
                self.assertIsNotNone(counterpart)
                self.assertEqual(counterpart["split"], f["split"])
                for unit in f["key"]["negatives"]:
                    if unit["kind"] == "secure_twin_unit":
                        ids = {i["id"] for i in counterpart["key"]["expected"]}
                        self.assertIn(unit["counterpart"], ids)

    def test_empty_and_short_fixtures_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixtures, keys = Path(tmp) / "fixtures", Path(tmp) / "keys"
            (fixtures / "dev").mkdir(parents=True)
            (fixtures / "holdout").mkdir()
            (keys / "dev").mkdir(parents=True)
            (fixtures / "dev" / "empty.py").write_bytes(b"")
            (fixtures / "dev" / "short.py").write_text("x = 1\n" * 10, encoding="utf-8")
            problems = corpus_problems(fixtures, keys)
        text = "\n".join(problems)
        self.assertIn("dev/empty.py: empty (0 bytes)", text)
        self.assertIn("dev/short.py: 10 lines", text)
        self.assertIn("split holdout: no fixtures", text)

    def test_discovery_order_stable(self):
        first, second = load_corpus(), load_corpus()
        order = [(f["split"], f["name"]) for f in first]
        self.assertEqual(order, sorted(order))
        self.assertEqual(order, [(f["split"], f["name"]) for f in second])
        for f in first:
            self.assertEqual(f["path"].parent.name, f["split"])
            self.assertEqual(f["key"]["split"], f["split"])
        one, two = corpus_summary(first), corpus_summary(second)
        self.assertEqual(one, two)
        print(one, file=sys.stderr)


class LintsAndKeys(unittest.TestCase):
    """BENCH-03 and BENCH-02: lints, key validation and alignment on the shipped tree."""

    def test_lints_pass_on_corpus(self):
        for script in ("leak_lint.py", "hygiene_check.py"):
            with self.subTest(script=script):
                result = run_py(BENCH / script, str(FIXTURES))
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_check_keys_and_alignment_pass(self):
        for flag in ("--check-keys", "--check-alignment"):
            with self.subTest(flag=flag):
                result = run_py(BENCH / "score.py", flag)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertTrue(json.loads(result.stdout)["passed"])

    def test_key_set_tolerance_recorded(self):
        key_set = json.loads((KEYS / "key-set.json").read_text(encoding="utf-8"))
        self.assertEqual(key_set["tolerance"], 0)
        self.assertEqual(key_set["tolerance_status"], "frozen")
        adapter, scored, _ = scanner_report()
        self.assertEqual(scored.returncode, 0, scored.stderr)
        self.assertEqual(json.loads(scored.stdout)["tolerance_source"], "key-set")
        self.assertEqual(json.loads(scored.stdout)["tolerance"], 0)


class ScannerArmAndAnchors(unittest.TestCase):
    """BENCH-06 and BENCH-04: the deterministic arm and the anchors on real keys."""

    def test_scanner_arm_scores_every_fixture(self):
        adapter, scored, out = scanner_report()
        self.assertEqual(adapter.returncode, 0, adapter.stderr)
        records = sorted(out.rglob("*run-record.json"))
        self.assertEqual(len(records), len(CORPUS))
        loaded = [json.loads(p.read_text(encoding="utf-8")) for p in records]
        self.assertTrue(all(r["valid"] is True for r in loaded))
        self.assertEqual({r["fixture"] for r in loaded}, {f["name"] for f in CORPUS})
        self.assertEqual(scored.returncode, 0, scored.stderr)
        runs = json.loads(scored.stdout)["runs"]
        self.assertEqual(runs["valid"], len(CORPUS))
        self.assertEqual(runs["invalid"], 0)

    def test_echo_and_empty_anchors_on_corpus(self):
        confirmed = [i for i in _expected(CORPUS) if i["expected_status"] == "confirmed"]
        self.assertGreater(len(confirmed), 0)
        echo = run_py(BENCH / "score.py", "--echo-keys")
        self.assertEqual(echo.returncode, 0, echo.stderr)
        views = json.loads(echo.stdout)["views"]
        for view in ("confirmed_only", "confirmed_plus_nv"):
            for credit in ("strict", "lenient"):
                with self.subTest(view=view, credit=credit):
                    cell = views[view][credit]
                    self.assertEqual(cell["recall"]["x"], cell["recall"]["n"])
                    self.assertGreater(cell["recall"]["n"], 0)
                    self.assertEqual(cell["counts"]["fp_negative"] + cell["counts"]["fp_unkeyed"], 0)
                    self.assertEqual(cell["fpr"]["x"], 0)
        # Valid empty runs find nothing: recall 0 over the confirmed-keyed items.
        with tempfile.TemporaryDirectory() as tmp:
            for f in CORPUS:
                record = {
                    "run_record_version": 1, "arm": "model", "mode": "bare", "model": "empty",
                    "run_id": f"empty-{f['name']}", "fixture": f["name"], "valid": True,
                    "invalid_reasons": [], "findings": [], "canary_hits": None,
                    "extraction": {"attempted": True, "ok": True, "reason": "ok"},
                }
                (Path(tmp) / f"{f['name']}.run-record.json").write_text(json.dumps(record), encoding="utf-8")
            empty = run_py(BENCH / "score.py", "--runs", tmp)
        self.assertEqual(empty.returncode, 0, empty.stderr)
        views = json.loads(empty.stdout)["views"]
        for view in ("confirmed_only", "confirmed_plus_nv"):
            for credit in ("strict", "lenient"):
                with self.subTest(view=view, credit=credit, run="empty"):
                    recall = views[view][credit]["recall"]
                    self.assertEqual(recall["x"], 0)
                    if view == "confirmed_only":
                        self.assertEqual(recall["n"], len(confirmed))


class BenchmarkDocs(unittest.TestCase):
    """BENCH-01: the public-holdout disclosure, and a README with exact commands."""

    def test_results_md_discloses_public_holdout(self):
        text = (BENCH / "RESULTS.md").read_text(encoding="utf-8")
        self.assertIn("the holdout is public, not secret", text.lower())
        self.assertIn("5c7f05e6b3f06269ab211364ac181c0ec7c38476", text)
        self.assertIn("Small corpus", text)
        self.assertIn("not independent samples", text)
        self.assertIn("no human review is claimed", text)
        self.assertIn("Material ground-truth limitation", text)
        self.assertIn("FA-T4", text)
        for heading in ("## Frozen protocol", "## Holdout — headline", "## Dev — secondary",
                        "## Combined — secondary", "### Replicate rounds", "## Per-item consistency",
                        "## Invalid attempts", "## Cost and budget", "## Retained manifest index"):
            self.assertIn(heading, text)
        self.assertLess(text.index("## Holdout"), text.index("## Dev"))
        self.assertLess(text.index("## Dev"), text.index("## Combined"))
        self.assertIn("Wilson 95%", text)
        self.assertIn("Min–max", text)

    def test_final_summary_provenance_population_and_deterministic_render(self):
        data = (BENCH / "results/baseline-summary.json").read_bytes()
        result = json.loads(data)
        protocol = json.loads((BENCH / "baseline-protocol.json").read_bytes())
        ledger_bytes = (BENCH / "adjudication.json").read_bytes()
        ledger = json.loads(ledger_bytes)
        pre_bytes = (BENCH / "results/pre-adjudication.json").read_bytes()
        self.assertEqual(result["stage"], "final")
        self.assertEqual(result["headline_split"], "holdout")
        self.assertEqual((result["k"], result["primary_tolerance"]), (3, 0))
        self.assertEqual(result["tolerance_sweep"], [0, 3, 5, 10])
        self.assertEqual(result["pre_adjudication_sha256"], hashlib.sha256(pre_bytes).hexdigest())
        self.assertEqual(result["adjudication_sha256"], hashlib.sha256(ledger_bytes).hexdigest())
        self.assertEqual(result["protocol_sha256"], hashlib.sha256((BENCH / "baseline-protocol.json").read_bytes()).hexdigest())
        self.assertEqual(result["initial_key_tree_sha256"], protocol["initial_key_tree_sha256"])
        self.assertEqual(result["final_key_tree_sha256"], ledger["final_key_tree_sha256"])
        self.assertEqual(ledger["status"], "frozen")
        for field in ("protocol_freeze_commit", "key_freeze_commit"):
            self.assertRegex(result[field], r"^[0-9a-f]{40}$")
        rows = result["manifest_index"]
        self.assertEqual(len(rows), 45)
        self.assertEqual(len({r["run_id"] for r in rows}), 45)
        for fixture in protocol["ordered_fixtures"]:
            self.assertEqual([r["accepted_ordinal"] for r in rows if r["fixture"] == fixture["fixture"]], [1, 2, 3])
        for row in rows:
            self.assertTrue(row["manifest_path"].startswith("benchmark/results/raw/baseline/project/"))
            self.assertRegex(row["manifest_sha256"], r"^[0-9a-f]{64}$")
        spec = importlib.util.spec_from_file_location("published_baseline_summary", BENCH / "summarize_baseline.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        first = module.render_results(result).encode()
        self.assertEqual(first, module.render_results(json.loads(data)).encode())
        self.assertEqual(first, (BENCH / "RESULTS.md").read_bytes())
        for limitation in ledger["review_limitations"]:
            self.assertIn(limitation, result["notes"])
        public = data.decode() + first.decode()
        self.assertNotRegex(public, r"/(?:Users|home|private|tmp)/")
        for forbidden in ('"session_id"', '"stderr"', '"transcript"', '"environment"', "PRIVATE_TRANSCRIPT_SENTINEL"):
            self.assertNotIn(forbidden, public)

    def test_readme_documents_commands(self):
        text = (BENCH / "README.md").read_text(encoding="utf-8")
        for needle in ("quick_scan_adapter.py --all", "run_headless.py --sha", "score.py --check-keys",
                       "score.py --check-alignment", "leak_lint.py", "hygiene_check.py"):
            with self.subTest(needle=needle):
                self.assertIn(needle, text)
        self.assertIn("the holdout is public, not secret", text.lower())
        self.assertIn("--stage final --json-out benchmark/results/baseline-summary.json", text)
        self.assertIn("--markdown-out benchmark/RESULTS.md --check", text)


class RepoGuards(unittest.TestCase):
    """The repo guards stay green with benchmark/ present."""

    def test_repo_guards_green(self):
        for script, extra in (("check_edition_consistency.py", []), ("lint_skill_md.py", ["skills"]),
                              ("check_version_drift.py", [])):
            with self.subTest(script=script):
                result = run_py(REPO_ROOT / "scripts" / script, *extra, "--format", "text")
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertRegex(result.stdout, r"(?m)^RESULT: PASS")
        examples = REPO_ROOT / "skills" / "owasp-security-audit" / "assets" / "examples"
        self.assertEqual(len([p for p in examples.iterdir() if p.is_file() and not p.name.startswith(".")]), 9,
                         "install.sh asserts exactly 9 example files")


if __name__ == "__main__":
    unittest.main()
