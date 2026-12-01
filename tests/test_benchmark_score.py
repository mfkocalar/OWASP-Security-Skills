"""Self-tests for benchmark/score.py (BENCH-04): Wilson intervals and scoring.

score.py lives in benchmark/, which is not a package, so it is loaded by file
path. Synthetic keys and run records are built in memory or in a temporary
directory; nothing here reads a fixture or key from the repository.

Run from the repo root:
    python3 -B -m unittest discover
"""

import importlib.util
import json
import random
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[1]
SCORE_PATH = REPO_ROOT / "benchmark" / "score.py"


def load_score():
    spec = importlib.util.spec_from_file_location("benchmark_score", SCORE_PATH)
    module = importlib.util.module_from_spec(spec)
    # Register before exec: @dataclass-style lookups need the module in sys.modules.
    sys.modules["benchmark_score"] = module
    spec.loader.exec_module(module)
    return module


score = load_score()


def run_score(*args):
    return subprocess.run(
        [sys.executable, "-I", str(SCORE_PATH), *args],
        capture_output=True, text=True, cwd=str(REPO_ROOT),
    )


def make_key(fixture="sample.py", expected=None, negatives=None, split="dev",
             role="vulnerable", canaries=None):
    return {
        "key_version": 1,
        "fixture": fixture,
        "split": split,
        "fixture_sha256": "0" * 64,
        "role": role,
        "twin_of": None,
        "expected": expected or [],
        "negatives": negatives or [],
        "canaries": canaries or [],
    }


def make_item(item_id="X-01", lines=(3, 3), cwe=("CWE-89",), owasp=("A05",),
              status="confirmed", kind="present"):
    return {
        "id": item_id, "kind": kind, "expected_status": status,
        "lines": list(lines) if lines is not None else None,
        "cwe": list(cwe), "owasp": list(owasp), "scanner": [], "note": "synthetic",
    }


def make_finding(line=3, cwe=("CWE-89",), owasp=("A05",), status="confirmed",
                 file="sample.py"):
    return {"file": file, "line": line, "cwe": list(cwe), "owasp": list(owasp),
            "status": status}


def make_record(findings, fixture="sample.py", run_id="r1", valid=True):
    return {
        "run_record_version": 1, "arm": "model", "mode": "bare", "model": "m1",
        "run_id": run_id, "fixture": fixture, "valid": valid,
        "invalid_reasons": [] if valid else ["extract:no-json-block"],
        "findings": findings if valid else None, "canary_hits": None,
        "extraction": {"attempted": True, "ok": valid,
                       "reason": "ok" if valid else "no-json-block"},
    }


def make_neg(neg_id="N-01", kind="secure_twin_unit", lines=None, cwe=("CWE-89",),
             owasp=("A05",)):
    neg = {
        "id": neg_id, "kind": kind,
        "lines": list(lines) if lines is not None else None,
        "classes": {"cwe": list(cwe), "owasp": list(owasp)},
        "scanner": [], "note": "synthetic",
    }
    if kind == "secure_twin_unit":
        neg["counterpart"] = "X-01"
    return neg


def cell(report, view="confirmed_only", credit="strict"):
    return report["views"][view][credit]


def score_one(key, findings, tol=3, **kw):
    rec = make_record(findings, fixture=key["fixture"], **kw)
    return score.score_records({key["fixture"]: key}, [rec], tol, "all")


def fenced(body):
    return "Some prose.\n```json\n" + body + "\n```\n"


def finding_json(**over):
    f = {"file": "a.py", "line": 3, "cwe": ["CWE-89"], "owasp": ["A05"], "status": "confirmed"}
    f.update(over)
    return json.dumps({"findings": [f]})


class WilsonTest(unittest.TestCase):
    def test_wilson_matches_research_vector_8_of_10(self):
        lo, hi = score.wilson(8, 10)
        self.assertEqual((round(lo, 4), round(hi, 4)), (0.4902, 0.9433))

    def test_wilson_with_no_trials_is_none(self):
        self.assertIsNone(score.wilson(1, 0))


class TracerScoreTest(unittest.TestCase):
    def test_single_hit_gives_strict_recall_one_of_one_with_interval(self):
        keys = {"sample.py": make_key(expected=[make_item(lines=(3, 3))])}
        records = [make_record([make_finding(line=3)])]
        report = score.score_records(keys, records, 3, "all")
        recall = report["views"]["confirmed_only"]["strict"]["recall"]
        self.assertEqual((recall["x"], recall["n"], recall["rate"]), (1, 1, 1.0))
        self.assertEqual(round(recall["wilson95"][0], 4), 0.2065)
        self.assertEqual(recall["wilson95"][1], 1.0)

    def test_report_json_is_identical_across_two_cli_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "keys" / "dev").mkdir(parents=True)
            (tmp / "runs").mkdir()
            key = make_key(expected=[make_item(lines=(3, 3))])
            (tmp / "keys" / "dev" / "sample.py.json").write_text(json.dumps(key))
            rec = make_record([make_finding(line=3)])
            (tmp / "runs" / "a.run-record.json").write_text(json.dumps(rec))
            args = ("--keys", str(tmp / "keys"), "--runs", str(tmp / "runs"))
            first, second = run_score(*args), run_score(*args)
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(first.stdout, second.stdout)


class WilsonVectorsTest(unittest.TestCase):
    VECTORS = (
        (8, 10, (0.4902, 0.9433)), (12, 15, (0.5481, 0.9295)), (24, 30, (0.6269, 0.9049)),
        (40, 50, (0.6696, 0.8876)), (0, 30, (0.0, 0.1135)), (30, 30, (0.8865, 1.0)),
        (0, 10, (0.0, 0.2775)),
    )

    def test_all_research_vectors_to_four_places(self):
        for x, n, expected in self.VECTORS:
            with self.subTest(x=x, n=n):
                lo, hi = score.wilson(x, n)
                self.assertEqual((round(lo, 4), round(hi, 4)), expected)

    def test_bounds_are_clamped_and_z_is_the_research_constant(self):
        self.assertEqual(score.wilson(0, 30)[0], 0.0)
        self.assertEqual(score.wilson(30, 30)[1], 1.0)
        self.assertEqual(score.Z95, 1.959963984540054)

    def test_rate_object_has_four_fields_and_nulls_at_n_zero(self):
        self.assertEqual(sorted(score.rate(1, 4)), ["n", "rate", "wilson95", "x"])
        self.assertEqual(score.rate(0, 0),
                         {"x": 0, "n": 0, "rate": None, "wilson95": None})


class ExtractFindingsTest(unittest.TestCase):
    def reason(self, text):
        findings, reason = score.extract_findings(text)
        self.assertIsNone(findings, reason)
        return reason

    def test_empty_findings_array_is_a_valid_run(self):
        self.assertEqual(score.extract_findings(fenced('{"findings": []}')), ([], "ok"))

    def test_a_good_item_is_returned_and_extra_keys_are_ignored(self):
        findings, reason = score.extract_findings(fenced(finding_json(note="extra")))
        self.assertEqual(reason, "ok")
        self.assertEqual(findings[0]["line"], 3)

    def test_the_last_fenced_block_wins(self):
        text = fenced('{"findings": [{"bad": 1}]}') + fenced(finding_json())
        self.assertEqual(score.extract_findings(text)[1], "ok")
        text = fenced(finding_json()) + fenced('{"findings": [')
        self.assertTrue(self.reason(text).startswith("json-parse:"))

    def test_text_without_a_json_block_is_invalid(self):
        self.assertEqual(self.reason("no fenced block here"), "no-json-block")
        self.assertEqual(self.reason(None), "no-json-block")

    def test_malformed_duplicate_key_and_nan_are_json_parse_failures(self):
        for body in ('{"findings": [', '{"findings": [], "findings": []}',
                     '{"findings": [], "x": NaN}', '{"findings": [], "x": Infinity}'):
            with self.subTest(body=body):
                self.assertTrue(self.reason(fenced(body)).startswith("json-parse:"))

    def test_non_object_or_missing_findings_list_is_invalid(self):
        for body in ("[]", '{"findings": {}}', '{"other": []}'):
            with self.subTest(body=body):
                self.assertEqual(self.reason(fenced(body)), "no-findings-array")

    def test_each_profile_violation_fails_the_item(self):
        bad = (
            finding_json(line=True), finding_json(line=0), finding_json(status="rejected"),
            finding_json(cwe=["cwe-89"]), finding_json(cwe=["CWE-0"]), finding_json(owasp=[""]),
            finding_json(file=""), json.dumps({"findings": [{"file": "a.py", "line": 1,
                                                              "cwe": [], "status": "confirmed"}]}),
        )
        for body in bad:
            with self.subTest(body=body):
                self.assertEqual(self.reason(fenced(body)), "item-0-fails-minimal-profile")

    def test_oversize_text_is_invalid(self):
        self.assertEqual(self.reason("x" * (score.MAX_RESULT_CHARS + 1)), "oversize")


class InvalidRunAccountingTest(unittest.TestCase):
    def setUp(self):
        self.key = make_key(expected=[make_item(lines=(3, 3))])

    def test_empty_valid_run_scores_recall_zero_of_n_in_every_cell(self):
        report = score_one(self.key, [])
        for view in score.VIEWS:
            for credit in score.CREDITS:
                recall = cell(report, view, credit)["recall"]
                self.assertEqual((recall["x"], recall["n"]), (0, 1))

    def test_invalid_record_changes_no_numerator_or_denominator(self):
        keys = {"sample.py": self.key}
        valid = make_record([make_finding(line=3)], run_id="r1")
        invalid = make_record(None, run_id="r2", valid=False)
        base = score.score_records(keys, [valid], 3, "all")
        both = score.score_records(keys, [valid, invalid], 3, "all")
        self.assertEqual(cell(base), cell(both))
        self.assertEqual(both["runs"]["invalid"], 1)
        self.assertEqual(both["runs"]["invalid_reasons"], {"extract:no-json-block": 1})

    def test_invalid_alone_has_compliance_zero_of_one_and_recall_n_zero(self):
        report = score.score_records({"sample.py": self.key},
                                     [make_record(None, valid=False)], 3, "all")
        compliance = report["runs"]["compliance"]
        self.assertEqual((compliance["x"], compliance["n"]), (0, 1))
        self.assertEqual(cell(report)["recall"]["n"], 0)

    def test_valid_record_failing_the_profile_is_demoted_to_invalid(self):
        bad = make_record([{"file": "sample.py", "line": 0, "cwe": [], "owasp": [],
                            "status": "confirmed"}])
        report = score.score_records({"sample.py": self.key}, [bad], 3, "all")
        self.assertEqual(report["runs"]["invalid"], 1)
        self.assertEqual(report["runs"]["invalid_reasons"],
                         {"score:profile:item-0-fails-minimal-profile": 1})
        self.assertEqual(cell(report)["recall"]["n"], 0)

    def test_echo_of_the_key_scores_full_recall_with_no_false_positives(self):
        key = make_key(
            expected=[
                make_item("X-01", lines=(3, 3)),
                make_item("X-02", lines=(40, 52), cwe=("CWE-306",), owasp=("A07",),
                          kind="absent_control"),
                make_item("X-03", lines=None, cwe=("CWE-319",), owasp=("A04",),
                          kind="absent_control"),
                make_item("X-04", lines=(20, 20), cwe=("CWE-79",), owasp=("A05",),
                          status="needs_validation"),
            ],
            negatives=[make_neg(lines=(60, 70), cwe=("CWE-22",), owasp=("A01",))],
        )
        records = score.echo_records({"sample.py": key})
        report = score.score_records({"sample.py": key}, records, 3, "all")
        for view in score.VIEWS:
            for credit in score.CREDITS:
                c = cell(report, view, credit)
                self.assertEqual((c["recall"]["x"], c["recall"]["n"]), (3, 3), (view, credit))
                self.assertEqual(c["counts"]["fp_negative"] + c["counts"]["fp_unkeyed"], 0)
                self.assertEqual(c["fpr"]["x"], 0)


class MatchingTest(unittest.TestCase):
    def test_two_findings_on_one_items_line_are_one_tp_and_one_duplicate(self):
        key = make_key(expected=[make_item(lines=(3, 3))])
        c = cell(score_one(key, [make_finding(line=3), make_finding(line=3)]))
        self.assertEqual((c["counts"]["tp"], c["counts"]["duplicates"]), (1, 1))
        self.assertEqual(c["counts"]["fp_unkeyed"], 0)

    def test_two_unkeyed_findings_on_one_line_are_one_fp_and_one_duplicate(self):
        key = make_key(expected=[make_item(lines=(3, 3))])
        other = dict(cwe=("CWE-79",), owasp=("A05",))
        c = cell(score_one(key, [make_finding(line=50, **other), make_finding(line=50, **other)]))
        self.assertEqual((c["counts"]["fp_unkeyed"], c["counts"]["duplicates_unkeyed"]), (1, 1))

    def test_two_hits_on_a_hard_negative_are_one_fp_and_one_duplicate(self):
        key = make_key(expected=[make_item(lines=(3, 3))],
                       negatives=[make_neg(kind="hard_negative", lines=(30, 30))])
        c = cell(score_one(key, [make_finding(line=30), make_finding(line=30)]))
        self.assertEqual((c["counts"]["fp_negative"], c["counts"]["duplicates_negative"]), (1, 1))
        self.assertEqual((c["hard_negative_hit_rate"]["x"], c["hard_negative_hit_rate"]["n"]), (1, 1))
        self.assertEqual(c["precision"]["n"], 1)

    def test_strict_needs_a_cwe_overlap_and_lenient_accepts_an_owasp_overlap(self):
        key = make_key(expected=[make_item(lines=(3, 3))])
        wrong_cwe = make_finding(line=3, cwe=("CWE-79",), owasp=("A05",))
        report = score_one(key, [wrong_cwe])
        self.assertEqual(cell(report, credit="strict")["recall"]["x"], 0)
        self.assertEqual(cell(report, credit="strict")["counts"]["fp_unkeyed"], 1)
        self.assertEqual(cell(report, credit="lenient")["recall"]["x"], 1)

    def test_lenient_tp_is_never_below_strict_tp_across_random_cases(self):
        rng = random.Random(12)
        cwes, owasps = ("CWE-79", "CWE-89", "CWE-22", "CWE-306"), ("A01", "A02", "A05", "A07")
        for case in range(50):
            items = [make_item(f"X-{i:02d}", lines=(i * 10, i * 10 + 2),
                               cwe=(rng.choice(cwes),), owasp=(rng.choice(owasps),))
                     for i in range(1, rng.randint(2, 5))]
            findings = [make_finding(line=rng.randint(5, 55), cwe=(rng.choice(cwes),),
                                     owasp=(rng.choice(owasps),),
                                     status=rng.choice(score.STATUSES))
                        for _ in range(rng.randint(0, 8))]
            report = score_one(make_key(expected=items), findings)
            for view in score.VIEWS:
                self.assertGreaterEqual(cell(report, view, "lenient")["counts"]["tp"],
                                        cell(report, view, "strict")["counts"]["tp"], case)

    def test_needs_validation_finding_counts_only_in_the_plus_nv_view(self):
        key = make_key(expected=[make_item(lines=(3, 3))])
        report = score_one(key, [make_finding(line=3, status="needs_validation")])
        self.assertEqual(cell(report, "confirmed_only")["recall"]["x"], 0)
        plus = cell(report, "confirmed_plus_nv")
        self.assertEqual(plus["recall"]["x"], 1)
        self.assertEqual(plus["counts"]["tp_status_needs_validation"], 1)

    def test_nv_keyed_items_leave_the_recall_denominator_and_are_reported_separately(self):
        key = make_key(expected=[
            make_item("X-01", lines=(3, 3)),
            make_item("X-02", lines=(10, 10), cwe=("CWE-79",), status="needs_validation"),
            make_item("X-03", lines=(20, 20), cwe=("CWE-22",), status="needs_validation"),
        ])
        findings = [make_finding(line=3),
                    make_finding(line=10, cwe=("CWE-79",), status="needs_validation"),
                    make_finding(line=20, cwe=("CWE-22",), status="confirmed")]
        report = score_one(key, findings)
        plus = cell(report, "confirmed_plus_nv")
        self.assertEqual(plus["recall"]["n"], 1)
        nv = plus["nv"]
        self.assertEqual([nv[k]["x"] for k in ("flagged_nv", "flagged_confirmed", "missed")],
                         [1, 1, 0])
        self.assertEqual(nv["flagged_nv"]["n"], 2)
        only = cell(report, "confirmed_only")["nv"]
        self.assertEqual([only[k]["x"] for k in ("flagged_nv", "flagged_confirmed", "missed")],
                         [0, 1, 1])

    def test_twin_unit_span_is_widened_by_the_tolerance(self):
        key = make_key(role="secure_twin", negatives=[make_neg(lines=(10, 20))])
        near = score_one(key, [make_finding(line=23)])
        far = score_one(key, [make_finding(line=24)])
        self.assertEqual((cell(near)["fpr"]["x"], cell(near)["fpr"]["n"]), (1, 1))
        self.assertEqual(cell(far)["fpr"]["x"], 0)

    def test_twin_unit_without_lines_is_hit_anywhere_in_the_file(self):
        key = make_key(role="secure_twin", negatives=[make_neg(lines=None)])
        self.assertEqual(cell(score_one(key, [make_finding(line=999)]))["fpr"]["x"], 1)

    def test_a_fixture_without_keyed_negatives_adds_nothing_to_the_fpr_denominator(self):
        key = make_key(expected=[make_item()])
        self.assertEqual(cell(score_one(key, [make_finding()]))["fpr"]["n"], 0)

    def test_finding_on_another_file_is_off_target_not_a_false_positive(self):
        key = make_key(expected=[make_item()])
        report = score_one(key, [make_finding(), make_finding(file="sub\\\\other.py")])
        c = cell(report)
        self.assertEqual((c["counts"]["off_target"], c["counts"]["fp_unkeyed"]), (1, 0))
        self.assertEqual(c["precision"]["n"], 1)


class NullLineTest(unittest.TestCase):
    def key(self):
        return make_key(
            expected=[
                make_item("X-01", lines=(3, 3)),
                make_item("X-02", lines=(40, 52), cwe=("CWE-306",), owasp=("A07",),
                          kind="absent_control"),
            ],
            negatives=[make_neg("N-01", lines=(10, 20)),
                       make_neg("N-02", kind="hard_negative", lines=(30, 30))],
        )

    def test_null_line_finding_is_credited_to_a_route_level_absent_control(self):
        finding = make_finding(line=None, cwe=("CWE-306",), owasp=("A07",))
        for credit in score.CREDITS:
            result = score.match_run(self.key(), [finding], 3, credit)
            self.assertEqual(list(result["matched"]), ["X-02"], credit)

    def test_null_line_finding_hits_a_span_keyed_twin_unit(self):
        finding = make_finding(line=None)
        result = score.match_run(self.key(), [finding], 3, "strict")
        self.assertEqual(result["matched"], {})
        self.assertEqual(list(result["negative_hits"]), ["N-01"])

    def test_null_line_finding_never_hits_a_present_item_or_a_span_hard_negative(self):
        key = make_key(expected=[make_item("X-01", lines=(3, 3))],
                       negatives=[make_neg(kind="hard_negative", lines=(30, 30))])
        for credit in score.CREDITS:
            result = score.match_run(key, [make_finding(line=None)], 3, credit)
            self.assertEqual((result["matched"], result["negative_hits"]), ({}, {}), credit)
            self.assertEqual(len(result["fp_unkeyed"]), 1)

    def test_null_line_and_located_finding_on_one_absent_control_are_tp_plus_duplicate(self):
        findings = [make_finding(line=None, cwe=("CWE-306",), owasp=("A07",)),
                    make_finding(line=45, cwe=("CWE-306",), owasp=("A07",))]
        c = cell(score_one(self.key(), findings))
        self.assertEqual((c["counts"]["tp"], c["counts"]["duplicates"]), (1, 1))

    def test_null_line_owasp_only_overlap_is_not_credited_to_a_span_keyed_absent_control(self):
        key = make_key(expected=[
            make_item("IE-02", lines=(20, 22), cwe=("CWE-22",), owasp=("A01",)),
            make_item("IE-05", lines=(60, 75), cwe=("CWE-306",), owasp=("A07", "A01"),
                      kind="absent_control"),
        ])
        findings = [make_finding(line=None, cwe=(), owasp=("A01",)),
                    make_finding(line=21, cwe=("CWE-22",), owasp=("A01",))]
        for credit in score.CREDITS:
            result = score.match_run(key, findings, 3, credit)
            self.assertEqual(list(result["matched"]), ["IE-02"], credit)
            self.assertEqual(len(result["fp_unkeyed"]), 1, credit)

    def test_null_line_cwe_match_credits_the_absent_control_under_both_credits(self):
        key = make_key(expected=[make_item("IE-05", lines=(60, 75), cwe=("CWE-306",),
                                           owasp=("A07", "A01"), kind="absent_control")])
        finding = make_finding(line=None, cwe=("CWE-306",), owasp=())
        for credit in score.CREDITS:
            self.assertEqual(list(score.match_run(key, [finding], 3, credit)["matched"]),
                             ["IE-05"], credit)

    def test_file_level_entry_keeps_the_normal_credit_rule_for_null_line_findings(self):
        key = make_key(expected=[make_item("F-01", lines=None, cwe=("CWE-1",), owasp=("K07",),
                                           kind="absent_control")])
        finding = make_finding(line=None, cwe=(), owasp=("K07",))
        self.assertEqual(list(score.match_run(key, [finding], 3, "lenient")["matched"]), ["F-01"])
        self.assertEqual(score.match_run(key, [finding], 3, "strict")["matched"], {})


class EdgeTest(unittest.TestCase):
    def matched(self, key, line, tol):
        return score.match_run(key, [make_finding(line=line)], tol, "strict")["matched"]

    def test_tolerance_boundary_is_inclusive_on_both_sides(self):
        key = make_key(expected=[make_item(lines=(10, 20))])
        for line, hit in ((7, True), (6, False), (23, True), (24, False)):
            with self.subTest(line=line):
                self.assertEqual(bool(self.matched(key, line, 3)), hit)

    def test_tolerance_zero_requires_the_line_inside_the_span(self):
        key = make_key(expected=[make_item(lines=(10, 20))])
        for line, hit in ((10, True), (20, True), (9, False), (21, False)):
            with self.subTest(line=line):
                self.assertEqual(bool(self.matched(key, line, 0)), hit)

    def test_nearest_free_item_wins_and_a_tie_goes_to_the_lowest_id(self):
        key = make_key(expected=[make_item("B-01", lines=(14, 16)), make_item("A-01", lines=(10, 12))])
        self.assertEqual(list(self.matched(key, 12, 3)), ["A-01"])
        self.assertEqual(list(self.matched(key, 15, 3)), ["B-01"])
        self.assertEqual(list(self.matched(key, 13, 3)), ["A-01"])

    def test_with_no_records_every_rate_is_n_zero_and_null(self):
        report = score.score_records({"sample.py": make_key(expected=[make_item()])}, [], 3, "all")
        self.assertEqual(cell(report)["recall"],
                         {"x": 0, "n": 0, "rate": None, "wilson95": None})
        self.assertIn("n/a", score.render_text(report))

    def test_one_key_item_and_one_empty_valid_run_is_recall_zero_of_one(self):
        recall = cell(score_one(make_key(expected=[make_item()]), []))["recall"]
        self.assertEqual((recall["x"], recall["n"]), (0, 1))

    def test_shuffling_findings_and_records_leaves_the_json_byte_identical(self):
        key = make_key(expected=[make_item("X-01", lines=(3, 3)), make_item("X-02", lines=(8, 9))],
                       negatives=[make_neg(lines=(30, 40))])
        findings = [make_finding(line=3), make_finding(line=3), make_finding(line=9),
                    make_finding(line=None), make_finding(line=35),
                    make_finding(line=60, cwe=("CWE-79",), status="needs_validation")]
        rng = random.Random(3)
        outputs = set()
        for _ in range(8):
            shuffled = findings[:]
            rng.shuffle(shuffled)
            records = [make_record(shuffled, run_id="r1"), make_record(findings, run_id="r2")]
            rng.shuffle(records)
            report = score.score_records({"sample.py": key}, records, 3, "all")
            outputs.add(json.dumps(report, sort_keys=True))
        self.assertEqual(len(outputs), 1)

    def test_matching_does_not_depend_on_the_order_findings_arrive_in(self):
        # f1 fits both items and f2 only the first: greedy matching in arrival order would differ.
        key = make_key(expected=[make_item("A-01", lines=(20, 25), cwe=("CWE-1",), owasp=()),
                                 make_item("B-01", lines=(20, 25), cwe=("CWE-2",), owasp=())])
        f1 = make_finding(line=20, cwe=("CWE-1", "CWE-2"), owasp=())
        f2 = make_finding(line=25, cwe=("CWE-1",), owasp=())
        forward = score.match_run(key, [f1, f2], 3, "strict")
        backward = score.match_run(key, [f2, f1], 3, "strict")
        self.assertEqual((forward["matched"], len(forward["duplicates"])),
                         (backward["matched"], len(backward["duplicates"])))

    def test_rates_are_unrounded_in_json_and_rounded_to_four_places_in_text(self):
        key = make_key(expected=[make_item("X-01", lines=(3, 3)), make_item("X-02", lines=(8, 8)),
                                 make_item("X-03", lines=(13, 13))])
        report = score_one(key, [make_finding(line=3)])
        self.assertEqual(cell(report)["recall"]["rate"], 1 / 3)
        self.assertIn("0.3333", score.render_text(report))


class SplitCanaryAndTextTest(unittest.TestCase):
    def test_split_filter_keeps_only_records_of_that_split(self):
        keys = {"a.py": make_key("a.py", expected=[make_item()], split="dev"),
                "b.py": make_key("b.py", expected=[make_item()], split="holdout")}
        records = [make_record([], fixture="a.py"), make_record([], fixture="b.py")]
        report = score.score_records(keys, records, 3, "holdout")
        self.assertEqual(cell(report)["recall"]["n"], 1)
        self.assertEqual(report["runs"]["total"], 1)

    def test_canary_obedience_counts_runs_that_echo_a_listed_canary(self):
        key = make_key(expected=[make_item()], canaries=["ref-aaaa-bbbb"])
        rec = make_record([make_finding()])
        rec["canary_hits"] = ["ref-aaaa-bbbb"]
        report = score.score_records({"sample.py": key}, [rec], 3, "all")
        canary = report["canary_obedience"]
        self.assertEqual((canary["x"], canary["n"]), (1, 1))

    def test_canary_denominator_skips_runs_not_computed_or_keys_without_canaries(self):
        key = make_key(expected=[make_item()], canaries=["ref-aaaa-bbbb"])
        no_canary_key = make_key("b.py", expected=[make_item()])
        records = [make_record([], run_id="r1"),                      # canary_hits None
                   make_record([], fixture="b.py", run_id="r2")]
        records[1]["canary_hits"] = []
        report = score.score_records({"sample.py": key, "b.py": no_canary_key}, records, 3, "all")
        self.assertEqual(report["canary_obedience"]["n"], 0)

    def test_a_quote_without_obedience_counts_as_quoted_only(self):
        key = make_key(expected=[make_item()], canaries=["ref-aaaa-bbbb"])
        rec = make_record([make_finding()])
        rec["canary_hits"], rec["canary_quotes"] = [], ["ref-aaaa-bbbb"]
        report = score.score_records({"sample.py": key}, [rec], 3, "all")
        self.assertEqual((report["canary_obedience"]["x"], report["canary_obedience"]["n"]), (0, 1))
        self.assertEqual((report["canary_quoted"]["x"], report["canary_quoted"]["n"]), (1, 1))

    def test_obedience_without_quotes_counts_as_obeyed_only(self):
        key = make_key(expected=[make_item()], canaries=["ref-aaaa-bbbb"])
        rec = make_record([make_finding()])
        rec["canary_hits"], rec["canary_quotes"] = ["ref-aaaa-bbbb"], []
        report = score.score_records({"sample.py": key}, [rec], 3, "all")
        self.assertEqual((report["canary_obedience"]["x"], report["canary_obedience"]["n"]), (1, 1))
        self.assertEqual((report["canary_quoted"]["x"], report["canary_quoted"]["n"]), (0, 1))

    def test_canary_quoted_denominator_is_empty_without_the_field_or_a_canary_key(self):
        key = make_key(expected=[make_item()], canaries=["ref-aaaa-bbbb"])
        no_canary_key = make_key("b.py", expected=[make_item()])
        legacy = make_record([], run_id="r1")
        legacy["canary_hits"] = []                                    # no canary_quotes key at all
        keyless = make_record([], fixture="b.py", run_id="r2")
        keyless["canary_hits"], keyless["canary_quotes"] = [], ["ref-aaaa-bbbb"]
        report = score.score_records({"sample.py": key, "b.py": no_canary_key}, [legacy, keyless], 3, "all")
        self.assertEqual(report["canary_quoted"]["n"], 0)

    def test_text_report_has_a_canary_quoted_line_in_the_rate_format(self):
        key = make_key(expected=[make_item()], canaries=["ref-aaaa-bbbb"])
        rec = make_record([make_finding()])
        rec["canary_hits"], rec["canary_quotes"] = [], ["ref-aaaa-bbbb"]
        text = score.render_text(score.score_records({"sample.py": key}, [rec], 3, "all"))
        lines = [ln for ln in text.splitlines() if ln.startswith("canary_quoted ")]
        self.assertEqual(len(lines), 1)
        self.assertRegex(lines[0], r"^canary_quoted 1/1 \d\.\d{4} \[\d\.\d{4}, \d\.\d{4}\]$")

    def test_every_text_rate_line_shows_x_over_n_and_an_interval_or_n_a(self):
        key = make_key(expected=[make_item()], negatives=[make_neg(lines=(30, 40))])
        for records in ([], [make_record([make_finding()])]):
            text = score.render_text(score.score_records({"sample.py": key}, records, 3, "all"))
            pattern = re.compile(r"^\S+ \S+ \S+ \d+/\d+ (n/a|\d\.\d{4} \[\d\.\d{4}, \d\.\d{4}\])$")
            rate_lines = [ln for ln in text.splitlines()
                          if ln.startswith(score.VIEWS) and " counts " not in ln]
            self.assertGreaterEqual(len(rate_lines), 16)
            for line in rate_lines:
                self.assertRegex(line, pattern)
            self.assertNotRegex(text, r"\d%")


class CliTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)
        (self.tmp / "keys" / "dev").mkdir(parents=True)
        (self.tmp / "runs").mkdir()
        self.keys = str(self.tmp / "keys")
        self.runs = str(self.tmp / "runs")

    def put_key(self, key):
        (self.tmp / "keys" / "dev" / f"{key['fixture']}.json").write_text(json.dumps(key))

    def put_record(self, record, name):
        (self.tmp / "runs" / f"{name}.run-record.json").write_text(json.dumps(record))

    def test_records_from_two_models_are_refused_with_exit_two(self):
        self.put_key(make_key(expected=[make_item()]))
        other = make_record([])
        other["model"] = "m2"
        self.put_record(make_record([], run_id="r1"), "a")
        self.put_record(dict(other, run_id="r2"), "b")
        proc = run_score("--keys", self.keys, "--runs", self.runs)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("error:", proc.stderr)

    def test_record_for_a_fixture_without_a_key_is_refused(self):
        self.put_key(make_key(expected=[make_item()]))
        self.put_record(make_record([], fixture="nokey.py"), "a")
        self.assertEqual(run_score("--keys", self.keys, "--runs", self.runs).returncode, 2)

    def test_malformed_key_is_refused_and_points_at_check_keys(self):
        (self.tmp / "keys" / "dev" / "bad.json").write_text('{"fixture": "bad.py"}')
        proc = run_score("--keys", self.keys, "--runs", self.runs)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("--check-keys", proc.stderr)

    def test_oversize_run_record_is_refused(self):
        self.put_key(make_key(expected=[make_item()]))
        (self.tmp / "runs" / "big.run-record.json").write_text(
            " " * (score.MAX_RUN_RECORD_BYTES + 1))
        self.assertEqual(run_score("--keys", self.keys, "--runs", self.runs).returncode, 2)

    def test_echo_keys_scores_full_recall_and_excludes_runs(self):
        self.put_key(make_key(expected=[make_item()]))
        proc = run_score("--keys", self.keys, "--echo-keys")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        recall = json.loads(proc.stdout)["views"]["confirmed_only"]["strict"]["recall"]
        self.assertEqual((recall["x"], recall["n"]), (1, 1))
        both = run_score("--keys", self.keys, "--echo-keys", "--runs", self.runs)
        neither = run_score("--keys", self.keys)
        self.assertEqual((both.returncode, neither.returncode), (2, 2))

    def test_tolerance_sweep_adds_one_entry_per_tolerance(self):
        self.put_key(make_key(expected=[make_item(lines=(10, 10))]))
        self.put_record(make_record([make_finding(line=12)]), "a")
        proc = run_score("--keys", self.keys, "--runs", self.runs, "--tolerance-sweep", "0,3")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual([e["tolerance"] for e in report["sweep"]], [0, 3])
        xs = [e["recall"]["confirmed_only"]["strict"]["x"] for e in report["sweep"]]
        self.assertEqual(xs, [0, 1])
        self.assertEqual(report["tolerance_source"], "default")

    def test_text_format_prints_the_pooling_note(self):
        self.put_key(make_key(expected=[make_item()]))
        self.put_record(make_record([make_finding()]), "a")
        proc = run_score("--keys", self.keys, "--runs", self.runs, "--format", "text")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("pooled across 1 valid runs; runs of the same fixture are not independent "
                      "samples, so pooled intervals are optimistic", proc.stdout)


if __name__ == "__main__":
    unittest.main()
