"""Scorer-backed summaries use only synthetic, private-artifact fixtures."""
import copy
import json
from unittest import mock

from tests.test_benchmark_campaign import CampaignCase, campaign, load_module, encoded, digest, make_finding

summary = load_module("summary_test", "summarize_baseline.py")


class SummaryTracerTests(CampaignCase):
    def test_one_attempt_scores_and_renders_deterministically(self):
        self.assertIsNotNone(summary, "scorer-backed summary is required")
        self.setup_campaign()
        self.accept()
        attempts = summary.load_attempts(self.protocol, self.index, self.root)
        result = summary.build_summary(self.protocol, self.index, attempts, self.keys, stage="pre")
        self.assertEqual(result["splits"]["holdout"]["views"]["confirmed_only"]["strict"]["recall"]["x"], 1)
        first = summary.render_results(result)
        self.assertEqual(first, summary.render_results(result))
        self.assertNotIn("PRIVATE_TRANSCRIPT_SENTINEL", first + encoded(result).decode())

    def test_incomplete_campaign_cannot_publish(self):
        self.assertIsNotNone(summary, "scorer-backed summary is required")
        self.setup_campaign(k=3)
        self.accept()
        attempts = summary.load_attempts(self.protocol, self.index, self.root)
        with self.assertRaises(summary.SummaryError):
            summary.build_summary(self.protocol, self.index, attempts, self.keys, stage="pre")


class SummaryViewsTests(CampaignCase):
    def complete_attempts(self):
        self.setup_campaign(k=3, names=(("holdout", "sample.py"), ("dev", "second.py")))
        for fixture in self.keys:
            for i, status in enumerate(("confirmed", "needs_validation", None)):
                findings = [make_finding(file=fixture, status=status)] if status else []
                self.accept(fixture=fixture, run_id=f"{fixture}-{i}", findings=findings)
        return summary.load_attempts(self.protocol, self.index, self.root)

    def test_rounds_spread_consistency_and_sweep_reuse_scorer(self):
        attempts = self.complete_attempts()
        result = summary.build_summary(self.protocol, self.index, attempts, self.keys, stage="pre")
        self.assertTrue("replicate_rounds" in result, "ordinal rounds are required")
        recall = [r for r in result["replicate_rounds"] if r["split"] == "holdout" and
                  r["view"] == "confirmed_only" and r["credit"] == "strict" and r["metric"] == "recall"]
        self.assertEqual([r["x"] for r in recall], [1, 0, 0])
        for r in recall:
            self.assertEqual(r["wilson95"], summary.score.rate(r["x"], r["n"])["wilson95"])
        spread = next(r for r in result["spread"] if r["split"] == "holdout" and r["view"] == "confirmed_only"
                      and r["credit"] == "strict" and r["metric"] == "recall")
        self.assertEqual((spread["mean"], spread["min"], spread["max"]), (1 / 3, 0, 1))
        item = result["item_consistency"][0]
        self.assertEqual(item["confirmed_only"]["strict"]["x"], 1)
        self.assertEqual(item["confirmed_plus_nv"]["strict"]["x"], 2)
        self.assertEqual(item["confirmed_only"]["strict"]["n"], 3)
        self.assertEqual(len(result["splits"]["holdout"]["sweep"]), 4)

    def test_invalid_is_excluded_and_costs_and_private_index_remain_complete(self):
        self.setup_campaign(k=3)
        self.accept(run_id="invalid-known", valid=False, cost=0.1)
        self.accept(run_id="invalid-unknown", valid=False, cost=None)
        for i in range(3):
            self.accept(run_id=f"valid-{i}")
        attempts = summary.load_attempts(self.protocol, self.index, self.root)
        result = summary.build_summary(self.protocol, self.index, attempts, self.keys, stage="pre")
        self.assertTrue("invalid_attempts" in result, "invalid and cost accounting are required")
        self.assertEqual(result["invalid_attempts"]["total"], 2)
        self.assertEqual(result["costs"]["accepted_known_usd"], 0.75)
        self.assertEqual(result["costs"]["invalid_known_usd"], 0.1)
        self.assertEqual(result["costs"]["invalid_unknown_count"], 1)
        self.assertEqual(result["budget"]["conservative_debit_usd"], 1.85)
        self.assertEqual(len(result["manifest_index"]), 5)
        self.assertEqual(result["splits"]["holdout"]["views"]["confirmed_only"]["strict"]["recall"]["n"], 3)
        text = summary.render_results(result)
        self.assertLess(text.index("Holdout"), text.index("Dev"))
        self.assertIn("not independent", text)
        self.assertIn("public", text)
        self.assertNotIn(str(self.root), text + encoded(result).decode())
        self.assertNotIn("PRIVATE_TRANSCRIPT_SENTINEL", text + encoded(result).decode())
        self.assertEqual(text.encode(), summary.render_results(result).encode())

    def test_wrong_ordinal_or_key_inventory_cannot_publish(self):
        attempts = self.complete_attempts()
        attempts[0]["event"]["accepted_ordinal"] = 2
        with self.assertRaises(summary.SummaryError):
            summary.build_summary(self.protocol, self.index, attempts, self.keys, stage="pre")


class AdjudicationTests(CampaignCase):
    def proposal(self):
        self.setup_campaign()
        key_path = "benchmark/keys/holdout/sample.py.json"
        self.initial = {key_path: (self.root / key_path).read_bytes()}
        self.original = copy.deepcopy(self.keys["sample.py"])
        return dict(adjudication_version=1, status="draft", initial_key_tree_sha256=self.protocol["initial_key_tree_sha256"],
            final_key_tree_sha256=None, proposals=[dict(proposal_id="P-01", key_path=key_path, item_id="AA-01", field="lines",
                before=[3, 3], after=[2, 3], before_key_sha256=digest(self.initial[key_path]), after_key_sha256=None,
                fixture_evidence=dict(path="benchmark/fixtures/holdout/sample.py", lines=[2, 3], sha256=digest(b"two\nquery\n")),
                authority_evidence=None, reason="span: include the query construction statement", proposer=None,
                proposed_at="2026-12-02T00:00:00Z", confirmation=None)])

    def reviewed(self, ledger):
        ledger["proposals"][0]["proposer"] = {"identity": "Human One", "rationale": "Source lines establish the span."}
        ledger["proposals"][0]["confirmation"] = dict(reviewer="Human Two", disposition="accepted",
            rationale="Independently checked the source lines.", confirmed_at="2026-12-02T01:00:00Z")
        return ledger

    def test_unconfirmed_and_self_confirmed_never_change_a_key(self):
        ledger = self.proposal()
        self.assertTrue(callable(getattr(summary, "apply_adjudication", None)), "review-gated key application is required")
        key_path = self.root / ledger["proposals"][0]["key_path"]
        for changed in (ledger, self.reviewed(copy.deepcopy(ledger))):
            if changed["proposals"][0]["confirmation"]:
                changed["proposals"][0]["confirmation"]["reviewer"] = " human  one "
            with self.assertRaises(summary.SummaryError):
                summary.apply_adjudication(changed, self.protocol, self.root, initial_bytes=self.initial)
            self.assertEqual(key_path.read_bytes(), self.initial[str(key_path.relative_to(self.root))])

    def test_confirmed_changes_only_the_named_field_and_retains_rejected(self):
        ledger = self.reviewed(self.proposal())
        self.assertTrue(callable(getattr(summary, "apply_adjudication", None)), "review-gated key application is required")
        rejected = copy.deepcopy(ledger["proposals"][0])
        rejected.update(proposal_id="P-02", field="expected_status", before="confirmed", after="needs_validation", reason="status: control context is explicit")
        rejected["confirmation"]["disposition"] = "rejected"
        ledger["proposals"].append(rejected)
        with mock.patch.object(summary, "check_key_guards"):
            changed = summary.apply_adjudication(ledger, self.protocol, self.root, initial_bytes=self.initial)
        expected = copy.deepcopy(self.original)
        expected["expected"][0]["lines"] = [2, 3]
        self.assertEqual(json.loads((self.root / rejected["key_path"]).read_bytes()), expected)
        self.assertEqual(changed["status"], "reviewed")
        self.assertIsNone(changed["final_key_tree_sha256"])
        self.assertEqual(changed["proposals"][1]["confirmation"]["disposition"], "rejected")
        self.assertIsNone(changed["proposals"][1]["after_key_sha256"])

    def test_bad_evidence_stale_hash_unsafe_path_and_subjective_reason_refused(self):
        ledger = self.reviewed(self.proposal())
        self.assertTrue(callable(getattr(summary, "validate_adjudication", None)), "closed adjudication validation is required")
        for field, value in (("before_key_sha256", "f" * 64), ("before", [1, 1]),
                             ("key_path", "../outside.json"), ("field", "note"),
                             ("reason", "span: the model disagrees and recall improves"),
                             ("fixture_evidence", None)):
            changed = copy.deepcopy(ledger)
            changed["proposals"][0][field] = value
            with self.subTest(field=field), self.assertRaises(summary.SummaryError):
                summary.validate_adjudication(changed, self.protocol, self.root, initial_bytes=self.initial)

    def test_guard_failure_rolls_back_only_attempted_key_edits(self):
        ledger = self.reviewed(self.proposal())
        self.assertTrue(callable(getattr(summary, "apply_adjudication", None)), "guarded key application is required")
        with mock.patch.object(summary, "check_key_guards", side_effect=summary.SummaryError("alignment failed")):
            with self.assertRaises(summary.SummaryError):
                summary.apply_adjudication(ledger, self.protocol, self.root, initial_bytes=self.initial)
        for path, data in self.initial.items():
            self.assertEqual((self.root / path).read_bytes(), data)

    def test_final_freeze_refuses_failed_guards(self):
        self.setup_campaign()
        self.assertTrue(callable(getattr(summary, "freeze_adjudication", None)), "final key freeze gate is required")
        ledger = dict(adjudication_version=1, status="reviewed", initial_key_tree_sha256=self.protocol["initial_key_tree_sha256"],
                      final_key_tree_sha256=None, proposals=[])
        with mock.patch.object(summary, "check_key_guards", side_effect=summary.SummaryError("guard failed")):
            with self.assertRaises(summary.SummaryError):
                summary.freeze_adjudication(ledger, self.protocol, self.root)
        self.assertEqual(ledger["status"], "reviewed")
