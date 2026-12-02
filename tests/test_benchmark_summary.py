"""Scorer-backed summaries use only synthetic, private-artifact fixtures."""
import copy
import contextlib
import io
import json
from unittest import mock

from tests.test_benchmark_campaign import CampaignCase, campaign, load_module, encoded, digest, make_finding
from tests.test_benchmark_runner import git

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
        self.assertEqual(text.count("Secondary pooled observations (intervals are optimistic):"), 3)
        self.assertIn("public", text)
        self.assertNotIn(str(self.root), text + encoded(result).decode())
        self.assertNotIn("PRIVATE_TRANSCRIPT_SENTINEL", text + encoded(result).decode())
        self.assertEqual(text.encode(), summary.render_results(result).encode())
        self.assertEqual(text, summary.render_results(json.loads(encoded(result))))

    def test_wrong_ordinal_or_key_inventory_cannot_publish(self):
        attempts = self.complete_attempts()
        attempts[0]["event"]["accepted_ordinal"] = 2
        with self.assertRaises(summary.SummaryError):
            summary.build_summary(self.protocol, self.index, attempts, self.keys, stage="pre")


class AdjudicationTests(CampaignCase):
    def test_cli_ledger_write_failure_restores_keys_and_allows_retry(self):
        ledger = self.reviewed(self.proposal())
        protocol_path = self.root / "benchmark/baseline-protocol.json"
        protocol_path.write_bytes(encoded(self.protocol))
        ledger_path = self.root / "benchmark/adjudication.json"
        ledger_path.write_bytes(encoded(ledger))
        before_ledger = ledger_path.read_bytes()
        original_write = summary.campaign.write_atomic
        def fail_ledger(path, data):
            if path == ledger_path:
                raise OSError("injected ledger persistence failure")
            return original_write(path, data)
        with mock.patch.object(summary.campaign, "REPO_ROOT", self.root), \
             mock.patch.object(summary, "snapshot_context", return_value=(self.index, [])), \
             mock.patch.object(summary, "preserve_pre_snapshot", return_value="e" * 64), \
             mock.patch.object(summary, "initial_key_bytes", return_value=self.initial), \
             mock.patch.object(summary, "check_key_guards"), \
             contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            for flags in (["--markdown-out", "benchmark/RESULTS.md"], ["--json-out", "../outside.json"],
                          ["--check"], ["--ready-to-freeze"]):
                self.assertEqual(summary.main(["--apply-adjudication", *flags]), 2)
                self.assertEqual(ledger_path.read_bytes(), before_ledger)
                for name, original in self.initial.items():
                    self.assertEqual((self.root / name).read_bytes(), original)
            with mock.patch.object(summary.campaign, "write_atomic", side_effect=fail_ledger):
                self.assertEqual(summary.main(["--apply-adjudication"]), 2)
            self.assertEqual(ledger_path.read_bytes(), before_ledger)
            for name, original in self.initial.items():
                self.assertEqual((self.root / name).read_bytes(), original,
                                 "failed ledger persistence must roll back applied keys")
            self.assertEqual(summary.main(["--apply-adjudication"]), 0)
        applied = json.loads(ledger_path.read_bytes())
        self.assertEqual(applied["status"], "reviewed")
        for proposal in applied["proposals"]:
            self.assertEqual(proposal["after_key_sha256"], digest((self.root / proposal["key_path"]).read_bytes()))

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


class AiAdjudicationTests(CampaignCase):
    proposal = AdjudicationTests.proposal

    def ai_ledger(self):
        ledger = AdjudicationTests.reviewed(self, self.proposal())
        ledger.update(adjudication_version=2, review_mode="ai_independent", review_limitations=[])
        ledger["proposals"][0]["proposer"]["identity"] = "AI agent /proposal"
        ledger["proposals"][0]["confirmation"]["reviewer"] = "AI agent /independent"
        return ledger

    def test_explicit_ai_review_applies_and_preserves_provenance(self):
        ledger = self.ai_ledger()
        with mock.patch.object(summary, "check_key_guards"):
            try:
                result = summary.apply_adjudication(ledger, self.protocol, self.root, initial_bytes=self.initial)
            except summary.SummaryError as exc:
                self.fail(f"Explicit independent AI review must be supported: {exc}")
        self.assertEqual(result["adjudication_version"], 2)
        self.assertEqual(result["review_mode"], "ai_independent")
        self.assertEqual(result["review_limitations"], [])
        self.assertEqual(result["status"], "reviewed")
        self.assertIsNone(result["final_key_tree_sha256"])
        key = json.loads((self.root / ledger["proposals"][0]["key_path"]).read_bytes())
        self.assertEqual(key["expected"][0]["lines"], [2, 3])

    def test_ai_review_is_closed_and_cannot_relabel_legacy_human_ledger(self):
        ledger = self.ai_ledger()
        variants = [{k: v for k, v in ledger.items() if k != "review_mode"},
                    dict(ledger, review_mode="human"), dict(ledger, review_mode=None),
                    dict(ledger, adjudication_version=1), dict(ledger, extra=True)]
        variants.extend(dict(ledger, review_limitations=value) for value in
                        (None, "not a list", [""], ["control\ntext"], ["x" * 2001], ["limit"] * 11))
        variants.append({k: v for k, v in ledger.items() if k != "review_limitations"})
        for variant in variants:
            with self.subTest(variant=variant), self.assertRaises(summary.SummaryError):
                summary.validate_adjudication(variant, self.protocol, self.root, initial_bytes=self.initial)

    def test_ai_review_rejects_missing_review_and_normalized_self_confirmation(self):
        ledger = self.ai_ledger()
        for disposition in ("accepted", "rejected"):
            changed = copy.deepcopy(ledger)
            changed["proposals"][0]["confirmation"].update(
                reviewer=" ai  AGENT /proposal ", disposition=disposition)
            with self.subTest(disposition=disposition), self.assertRaisesRegex(summary.SummaryError, "proposer cannot"):
                summary.apply_adjudication(changed, self.protocol, self.root, initial_bytes=self.initial)
        ledger["proposals"][0]["confirmation"] = None
        with self.assertRaisesRegex(summary.SummaryError, "unconfirmed proposal"):
            summary.apply_adjudication(ledger, self.protocol, self.root, initial_bytes=self.initial)
        for path, data in self.initial.items():
            self.assertEqual((self.root / path).read_bytes(), data)


class PilotSummaryTests(CampaignCase):
    def test_revised_summary_discloses_invalid_cost_without_scoring_it(self):
        from tests.test_benchmark_campaign import PilotRevisionTests
        PilotRevisionTests.revised_pilot(self)
        self.assertTrue(callable(getattr(campaign, "load_pilot_revision", None)), "audited revision loader required")
        self.pair(fixture=campaign.PILOT_FIXTURES[1], run_id="replacement", cost=0.7)
        self.pair(fixture=campaign.PILOT_FIXTURES[2], run_id="agent", cost=0.8)
        result = summary.build_pilot_summary(self.root, "benchmark/results/raw/pilot")
        self.assertEqual(result["pilot_summary_version"], 2)
        self.assertEqual(len(result["attempts"]), 3)
        self.assertEqual(result["excluded_invalid_attempts"], self.revision["excluded_invalid_attempts"])
        self.assertEqual(result["actual_total_cost_usd"], 2.5080358)
        self.assertEqual(result["maximum_authorized_usd"], 4.5)
        self.assertEqual(result["per_attempt_cap_usd"], 1.5)
        self.assertEqual(result["authorization_revision_sha256"], digest(encoded(self.revision)))
        self.assertEqual((result["per_run_cap_usd"], result["total_ceiling_usd"]), (1.2, 64.8))
        altered = copy.deepcopy(result)
        altered["actual_total_cost_usd"] -= 0.5619918
        with self.assertRaises(campaign.ProtocolError):
            campaign.validate_pilot_summary(altered)
        self.assertNotIn("PRIVATE_TRANSCRIPT_SENTINEL", encoded(result).decode())

    def pilot_setup(self):
        names = tuple(("dev", n) for n in campaign.PILOT_FIXTURES)
        self.setup_campaign(names=names)
        pins = {k: self.protocol[k] for k in ("baseline_sha", "runner_commit", "runner_sha256", "wrapper_sha256",
                "cli_version_full", "model_requested", "model_resolved", "initial_key_tree_sha256", "ordered_fixtures")}
        selection = dict(model=self.protocol["model_requested"], cli_version_full=self.protocol["cli_version_full"],
                         consent=f"authorize pilot model {self.protocol['model_requested']} ceiling USD 1.50", pins=pins)
        pilot_root = self.root / "benchmark/results/raw/pilot"
        pilot_root.mkdir(parents=True)
        (pilot_root / "pilot-selection.json").write_bytes(encoded(selection))
        self.pilot_dirs = []
        for i, fixture in enumerate(campaign.PILOT_FIXTURES):
            path = self.pair(fixture=fixture, run_id=f"pilot-{i}", cost=(0.1, 0.2, 0.25)[i])
            dest = pilot_root / "project" / path.name
            dest.parent.mkdir(exist_ok=True)
            path.rename(dest)
            self.pilot_dirs.append(dest)
        return pilot_root

    def test_exact_cost_only_summary_and_decimal_ceil(self):
        self.pilot_setup()
        result = summary.build_pilot_summary(self.root, "benchmark/results/raw/pilot")
        self.assertEqual((result["per_run_cap_usd"], result["total_ceiling_usd"]), (0.4, 21.6))
        self.assertEqual(result["status"], "cost-only-excluded-from-baseline")
        self.assertEqual([a["fixture"] for a in result["attempts"]], list(campaign.PILOT_FIXTURES))
        self.assertNotIn("findings", encoded(result).decode())
        self.assertNotIn("PRIVATE_TRANSCRIPT_SENTINEL", encoded(result).decode())
        self.assertEqual(encoded(result), encoded(summary.build_pilot_summary(self.root, "benchmark/results/raw/pilot")))
        self.assertEqual(campaign.pilot_limits([0.2, 0.1, 0.1]), (0.3, 16.2))

    def test_unknown_overcap_and_mixed_identity_pilot_fail(self):
        self.pilot_setup()
        path = self.pilot_dirs[0] / "manifest.json"
        original = path.read_bytes()
        for field, value in (("total_cost_usd", None), ("total_cost_usd", 0.51),
                             ("model_resolved", "claude-other-20261201"), ("claude_version", "different")):
            doc = json.loads(original)
            doc[field] = value
            path.write_bytes(encoded(doc))
            with self.subTest(field=field), self.assertRaises((campaign.ProtocolError, summary.campaign.ProtocolError, summary.SummaryError)):
                summary.build_pilot_summary(self.root, "benchmark/results/raw/pilot")
        path.write_bytes(original)
        (self.pilot_dirs[0] / "run-record.json").unlink()
        with self.assertRaises((summary.campaign.ProtocolError, summary.SummaryError)):
            summary.build_pilot_summary(self.root, "benchmark/results/raw/pilot")


class SnapshotCliTests(CampaignCase):
    proposal = AdjudicationTests.proposal
    reviewed = AdjudicationTests.reviewed

    def test_pre_final_cli_preserves_initial_bytes_and_detects_tampering(self):
        ledger = self.reviewed(self.proposal())
        self.protocol.update(k=3, accepted_target=3, max_attempts=12, total_ceiling_usd=12.0)
        self.index["protocol_sha256"] = digest(encoded(self.protocol))
        protocol_path = self.root / "benchmark/baseline-protocol.json"
        protocol_path.write_bytes(encoded(self.protocol))
        (self.root / ".gitignore").write_text("benchmark/results/raw/\n")
        git(self.root, "init", "-q", "-b", "main")
        git(self.root, "add", ".gitignore", "benchmark")
        git(self.root, "commit", "-qm", "protocol freeze")
        self.index["protocol_freeze_commit"] = git(self.root, "rev-parse", "HEAD")
        for i in range(3):
            self.accept(run_id=f"r{i}")
        index_path = self.root / "benchmark/results/raw/baseline/campaign-index.json"
        index_path.write_bytes(encoded(self.index))
        pre_rel = "benchmark/results/pre-adjudication.json"
        final_rel = "benchmark/results/baseline-summary.json"
        with mock.patch.object(summary.campaign, "REPO_ROOT", self.root), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(summary.main(["--stage", "pre", "--json-out", pre_rel]), 0)
            before = (self.root / pre_rel).read_bytes()
            git(self.root, "add", pre_rel)
            git(self.root, "commit", "-qm", "pre snapshot")
            ledger["proposals"][0]["after"] = [2, 2]
            with mock.patch.object(summary, "check_key_guards"):
                ledger = summary.apply_adjudication(ledger, self.protocol, self.root)
                ledger = summary.freeze_adjudication(ledger, self.protocol, self.root)
            ledger_path = self.root / "benchmark/adjudication.json"
            ledger_path.write_bytes(encoded(ledger))
            git(self.root, "add", "benchmark/adjudication.json", "benchmark/keys")
            git(self.root, "commit", "-qm", "final key freeze")
            args = ["--stage", "final", "--json-out", final_rel, "--markdown-out", "benchmark/RESULTS.md"]
            self.assertEqual(summary.main(args), 0)
            result = json.loads((self.root / final_rel).read_bytes())
            self.assertEqual(result["pre_adjudication_sha256"], digest(before))
            if ledger.get("review_mode") == "ai_independent":
                self.assertIn("Independent AI technical adjudication; no human review is claimed.", result["notes"])
                self.assertIn("no human review is claimed", (self.root / "benchmark/RESULTS.md").read_text())
                self.assertIn("Synthetic ground-truth limitation.", result["notes"])
                self.assertIn("Synthetic ground-truth limitation.", (self.root / "benchmark/RESULTS.md").read_text())
            self.assertNotEqual(result["initial_key_tree_sha256"], result["final_key_tree_sha256"])
            self.assertEqual(result["splits"]["holdout"]["views"]["confirmed_only"]["strict"]["recall"]["x"], 0)
            self.assertEqual(summary.main([*args, "--check"]), 0)
            self.assertEqual((self.root / pre_rel).read_bytes(), before)
            (self.root / pre_rel).write_bytes(before + b" ")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(summary.main(args), 2)


class AiSnapshotCliTests(SnapshotCliTests):
    def reviewed(self, ledger):
        ledger = super().reviewed(ledger)
        ledger.update(adjudication_version=2, review_mode="ai_independent",
                      review_limitations=["Synthetic ground-truth limitation."])
        ledger["proposals"][0]["proposer"]["identity"] = "AI agent /proposal"
        ledger["proposals"][0]["confirmation"]["reviewer"] = "AI agent /independent"
        return ledger
