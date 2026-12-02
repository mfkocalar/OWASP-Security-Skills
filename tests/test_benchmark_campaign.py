"""Offline campaign tests: no test may launch the real Claude binary."""
import copy
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests.test_benchmark_score import make_finding, make_item, make_key, make_record
from tests.test_benchmark_runner import make_repo, git, FAKE_PATH, WRAPPER_PATH, RUNNER_PATH

ROOT = Path(__file__).resolve().parents[1]


def load_module(name, filename):
    """Keep the initial tracer failure an assertion, not a discovery failure."""
    path = ROOT / "benchmark" / filename
    if not path.exists():
        return None
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


campaign = load_module("campaign_test", "run_campaign.py")


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def digest(value):
    return hashlib.sha256(value).hexdigest()


class CampaignCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()

    def setup_campaign(self, k=1, names=(("holdout", "sample.py"),)):
        """Build the exact on-disk fixture/key/artifact boundary under a temp root."""
        self.assertIsNotNone(campaign, "campaign coordinator is required")
        self.keys = {}
        pins = []
        for split, name in names:
            data = b"one\ntwo\nquery\nfour\n"
            fixture = self.root / "benchmark/fixtures" / split / name
            fixture.parent.mkdir(parents=True, exist_ok=True)
            fixture.write_bytes(data)
            key = make_key(name, expected=[make_item(item_id="AA-01")], split=split)
            key["fixture_sha256"] = digest(data)
            self.keys[name] = key
            rel = f"benchmark/keys/{split}/{name}.json"
            path = self.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(encoded(key))
            pins.append(dict(fixture=name, split=split, fixture_sha256=digest(data),
                             key_path=rel, key_sha256=digest(encoded(key))))
        key_set = {"key_set_version": 1, "tolerance": 0, "tolerance_status": "frozen", "note": "test"}
        (self.root / "benchmark/keys/key-set.json").write_bytes(encoded(key_set))
        self.protocol = dict(protocol_version=1, status="frozen", pilot_summary_sha256="1" * 64,
            baseline_sha="a" * 40, runner_commit="b" * 40, runner_sha256="2" * 64,
            wrapper_sha256="3" * 64, cli_version_full="2.1.333 (Claude Code)",
            model_requested="claude-test-20261201", model_resolved="claude-test-20261201",
            k=k, primary_tolerance=0, tolerance_sweep=[0, 3, 5, 10], ordered_fixtures=pins,
            initial_key_tree_sha256=campaign.key_tree_hash(self.root / "benchmark/keys"),
            per_run_cap_usd=1.0, cap_rounding_usd=0.1, accepted_target=k * len(pins),
            invalid_reserve=9, max_attempts=k * len(pins) + 9,
            total_ceiling_usd=float(k * len(pins) + 9),
            pilot_output_root="benchmark/results/raw/pilot", baseline_output_root="benchmark/results/raw/baseline")
        self.index = dict(campaign_index_version=1, campaign_id="baseline", protocol_sha256=digest(encoded(self.protocol)),
                          protocol_freeze_commit="c" * 40, events=[])

    def pair(self, fixture="sample.py", run_id="run-1", valid=True, findings=None, cost=0.25):
        """Create runner-shaped siblings without reading or invoking a model."""
        pin = next(p for p in self.protocol["ordered_fixtures"] if p["fixture"] == fixture)
        manifest = dict.fromkeys(campaign.runner.MANIFEST_FIELDS)
        reasons = [] if valid else ["process:interrupted"]
        manifest.update(manifest_version=campaign.runner.MANIFEST_VERSION, run_id=run_id,
            started_utc="2026-12-02T00:00:00Z", mode="project", sha=self.protocol["baseline_sha"],
            fixture=fixture, split=pin["split"], fixture_sha256=pin["fixture_sha256"],
            wrapper_sha256=self.protocol["wrapper_sha256"], model_requested=self.protocol["model_requested"],
            model_resolved=self.protocol["model_resolved"], model_is_alias=False,
            claude_version=self.protocol["cli_version_full"], total_cost_usd=cost, valid=valid, invalid_reasons=reasons)
        rec = make_record(findings if findings is not None else [make_finding(file=fixture)],
                          fixture=fixture, run_id=run_id, valid=valid)
        rec.update(run_record_version=campaign.runner.MODEL_RUN_RECORD_VERSION, mode="project",
                   model=self.protocol["model_requested"], canary_quotes=None, invalid_reasons=reasons)
        path = self.root / self.protocol["baseline_output_root"] / "project" / run_id
        path.mkdir(parents=True)
        (path / "manifest.json").write_bytes(encoded(manifest))
        (path / "run-record.json").write_bytes(encoded(rec))
        (path / "transcript.jsonl").write_text("PRIVATE_TRANSCRIPT_SENTINEL")
        return path

    def accept(self, **kwargs):
        path = self.pair(**kwargs)
        event = campaign.append_attempt(self.protocol, self.index, path / "manifest.json", self.root)
        return event


class CampaignTracerTests(CampaignCase):
    def test_protocol_to_one_accepted_event(self):
        self.setup_campaign()
        self.assertEqual(campaign.validate_protocol(self.protocol), self.protocol)
        event = self.accept()
        state = campaign.rebuild_campaign_state(self.protocol, self.index, self.root)
        self.assertEqual(event["accepted_ordinal"], 1)
        self.assertEqual(state["accepted"], {"sample.py": 1})
        self.assertEqual(event["run_record_sha256"], digest((self.root / event["run_record_path"]).read_bytes()))

    def test_closed_protocol_rejects_bad_fields(self):
        self.setup_campaign()
        for changed in ({**self.protocol, "unexpected": True}, {**self.protocol, "k": True},
                        {k: v for k, v in self.protocol.items() if k != "runner_sha256"}):
            with self.assertRaises(campaign.ProtocolError):
                campaign.validate_protocol(changed)

    def test_mixed_sibling_never_enters_state(self):
        self.setup_campaign()
        path = self.pair()
        record = json.loads((path / "run-record.json").read_text())
        record["run_id"] = "other"
        (path / "run-record.json").write_bytes(encoded(record))
        with self.assertRaises(campaign.ProtocolError):
            campaign.append_attempt(self.protocol, self.index, path / "manifest.json", self.root)
        self.assertEqual(self.index["events"], [])


class PinAndResumeTests(CampaignCase):
    def test_every_pin_drift_blocks_before_runner(self):
        self.setup_campaign()
        self.assertTrue(callable(getattr(campaign, "run_attempt", None)), "pin-gated launch is required")
        facts = {k: self.protocol[k] for k in ("baseline_sha", "runner_commit", "runner_sha256", "wrapper_sha256",
                 "cli_version_full", "model_requested", "model_resolved", "initial_key_tree_sha256", "ordered_fixtures")}
        for field in facts:
            drift = copy.deepcopy(facts)
            if field == "ordered_fixtures":
                for pin_field in ("fixture_sha256", "key_sha256"):
                    changed = copy.deepcopy(facts)
                    changed[field][0][pin_field] = "f" * 64
                    with mock.patch.object(campaign, "runtime_pins", return_value=changed), \
                         mock.patch.object(campaign, "invoke_runner") as launch:
                        with self.assertRaises(campaign.ProtocolError):
                            campaign.run_attempt(self.protocol, self.index, self.root, "fake")
                        launch.assert_not_called()
                continue
            drift[field] = "drift"
            with self.subTest(field=field), mock.patch.object(campaign, "runtime_pins", return_value=drift), \
                 mock.patch.object(campaign, "invoke_runner") as launch:
                with self.assertRaises(campaign.ProtocolError):
                    campaign.run_attempt(self.protocol, self.index, self.root, "fake")
                launch.assert_not_called()

    def test_invalid_stays_on_fixture_and_ordinals_survive_resume(self):
        self.setup_campaign(k=3, names=(("holdout", "sample.py"), ("dev", "second.py")))
        self.accept(run_id="z-first")
        self.accept(run_id="a-invalid", valid=False, cost=None)
        self.accept(run_id="b-second")
        state = campaign.rebuild_campaign_state(self.protocol, self.index, self.root)
        self.assertEqual(campaign.next_fixture(self.protocol, state), "sample.py")
        self.assertEqual([e["accepted_ordinal"] for e in self.index["events"]], [1, None, 2])
        self.assertEqual(state["debit"], 1.5)
        self.accept(run_id="a-third")
        state = campaign.rebuild_campaign_state(self.protocol, self.index, self.root)
        self.assertEqual(campaign.next_fixture(self.protocol, state), "second.py")

    def test_ninth_invalid_is_retained_and_tenth_launch_refused(self):
        self.setup_campaign(k=3)
        self.assertTrue(callable(getattr(campaign, "may_launch", None)), "launch reserve enforcement is required")
        for i in range(9):
            state = campaign.rebuild_campaign_state(self.protocol, self.index, self.root)
            self.assertTrue(campaign.may_launch(self.protocol, state)[0])
            self.accept(run_id=f"invalid-{i}", valid=False, cost=None)
        state = campaign.rebuild_campaign_state(self.protocol, self.index, self.root)
        self.assertEqual(state["invalid"], 9)
        self.assertEqual(state["debit"], 9)
        self.assertEqual(campaign.may_launch(self.protocol, state), (False, "invalid-reserve-exhausted"))

    def test_less_than_full_cap_remaining_refuses_launch(self):
        self.setup_campaign(k=3)
        self.assertTrue(callable(getattr(campaign, "may_launch", None)), "budget enforcement is required")
        state = campaign.rebuild_campaign_state(self.protocol, self.index, self.root)
        state["debit"] = self.protocol["total_ceiling_usd"] - 0.99
        self.assertEqual(campaign.may_launch(self.protocol, state), (False, "campaign-budget-exhausted"))

    def test_pilot_paths_and_symlink_parents_cannot_be_joined(self):
        self.setup_campaign()
        path = self.pair()
        pilot = self.root / self.protocol["pilot_output_root"] / "project" / path.name
        pilot.parent.mkdir(parents=True)
        path.rename(pilot)
        path.symlink_to(pilot, target_is_directory=True)
        for target in (path / "manifest.json", pilot / "manifest.json"):
            with self.assertRaises(campaign.ProtocolError):
                campaign.append_attempt(self.protocol, self.index, target, self.root)

    def test_tampered_duplicate_and_missing_artifacts_fail(self):
        self.setup_campaign(k=3)
        self.accept()
        altered = copy.deepcopy(self.index)
        altered["events"].append(copy.deepcopy(altered["events"][0]))
        with self.assertRaises(campaign.ProtocolError):
            campaign.rebuild_campaign_state(self.protocol, altered, self.root)
        path = self.root / self.index["events"][0]["run_record_path"]
        path.write_bytes(path.read_bytes() + b" ")
        with self.assertRaises(campaign.ProtocolError):
            campaign.rebuild_campaign_state(self.protocol, self.index, self.root)
        path.unlink()
        with self.assertRaises(campaign.ProtocolError):
            campaign.rebuild_campaign_state(self.protocol, self.index, self.root)

    def test_json_duplicate_nonfinite_oversize_and_tree_order(self):
        self.setup_campaign()
        path = self.root / "input.json"
        for text in ('{"k":1,"k":2}', '{"k":NaN}', '{"k":Infinity}', ' ' * (campaign.MAX_JSON_BYTES + 1)):
            path.write_text(text)
            with self.assertRaises(campaign.ProtocolError):
                campaign.read_json(path)
        before = campaign.key_tree_hash(self.root / "benchmark/keys")
        key = self.root / "benchmark/keys/holdout/sample.py.json"
        key.rename(key.with_name("renamed.json"))
        self.assertNotEqual(before, campaign.key_tree_hash(self.root / "benchmark/keys"))


class PilotSelectionTests(CampaignCase):
    def test_no_default_or_alias_model_and_exact_consent(self):
        self.assertTrue(callable(getattr(campaign, "validate_pilot_selection", None)), "explicit pilot selection is required")
        for model in (None, "", "haiku", "sonnet", "claude-sonnet-latest"):
            with self.assertRaises(campaign.ProtocolError):
                campaign.validate_pilot_selection(model, "2.1.333 (Claude Code)", None)
        model = "claude-test-20261201"
        response = f"authorize pilot model {model} ceiling USD 1.50"
        self.assertEqual(campaign.validate_pilot_selection(model, "2.1.333 (Claude Code)", response), model)
        for response in ("approved", "authorize pilot model other ceiling USD 1.50", None):
            with self.assertRaises(campaign.ProtocolError):
                campaign.validate_pilot_selection(model, "2.1.333 (Claude Code)", response)

    def test_pilot_dry_run_never_invokes_runner_or_creates_output(self):
        self.assertTrue(callable(getattr(campaign, "main", None)), "pilot CLI is required")
        with mock.patch.object(campaign.runner, "claude_version", return_value="2.1.333 (Claude Code)"), \
             mock.patch.object(campaign, "invoke_runner") as launch, mock.patch.object(campaign, "REPO_ROOT", self.root):
            rc = campaign.main(["pilot", "--dry-run", "--model", "claude-test-20261201",
                                "--cli-version-full", "2.1.333 (Claude Code)"])
        self.assertEqual(rc, 0)
        launch.assert_not_called()
        self.assertFalse((self.root / "benchmark/results/raw").exists())

    def test_pilot_cli_drift_stops_before_launch(self):
        self.assertTrue(callable(getattr(campaign, "main", None)), "pilot CLI is required")
        with mock.patch.object(campaign.runner, "claude_version", return_value="different"), \
             mock.patch.object(campaign, "invoke_runner") as launch:
            rc = campaign.main(["pilot", "--dry-run", "--model", "claude-test-20261201",
                                "--cli-version-full", "2.1.333 (Claude Code)"])
        self.assertEqual(rc, 2)
        launch.assert_not_called()

    def test_resolved_model_mismatch_cannot_be_accepted(self):
        self.setup_campaign()
        path = self.pair()
        manifest = json.loads((path / "manifest.json").read_text())
        manifest["model_resolved"] = "claude-other-20261201"
        (path / "manifest.json").write_bytes(encoded(manifest))
        with self.assertRaises(campaign.ProtocolError):
            campaign.append_attempt(self.protocol, self.index, path / "manifest.json", self.root)


class PilotRevisionTests(CampaignCase):
    def revised_pilot(self):
        """One accepted pilot plus explicitly reviewed budget-invalid retained evidence."""
        self.setup_campaign(names=tuple(("dev", n) for n in campaign.PILOT_FIXTURES))
        self.protocol["baseline_sha"] = campaign.BASELINE_SHA
        self.protocol["baseline_output_root"] = "benchmark/results/raw/pilot"
        self.protocol["pilot_output_root"] = "benchmark/results/raw/baseline"
        fields = ("baseline_sha", "runner_commit", "runner_sha256", "wrapper_sha256", "cli_version_full",
                  "model_requested", "model_resolved", "initial_key_tree_sha256", "ordered_fixtures")
        self.pins = {k: self.protocol[k] for k in fields}
        self.selection = dict(model=self.protocol["model_requested"], cli_version_full=self.protocol["cli_version_full"],
            consent=f"authorize pilot model {self.protocol['model_requested']} ceiling USD 1.50", pins=self.pins)
        root = self.root / "benchmark/results/raw/pilot"
        root.mkdir(parents=True)
        (root / "pilot-selection.json").write_bytes(encoded(self.selection))
        self.pair(fixture=campaign.PILOT_FIXTURES[0], run_id="original-valid", cost=0.446044)
        self.failed = self.pair(fixture=campaign.PILOT_FIXTURES[1], run_id="original-invalid", valid=False, cost=0.5619918)
        for name in ("manifest.json", "run-record.json"):
            path = self.failed / name
            data = json.loads(path.read_text())
            data["invalid_reasons"] = ["result:error_max_budget_usd", "result:is-error"]
            path.write_bytes(encoded(data))
        m, _, paths = campaign.read_pair(self.protocol, self.failed / "manifest.json", self.root)
        self.revision = dict(revision_version=1, model=self.selection["model"], cli_version_full=self.selection["cli_version_full"],
            previous_selection_sha256=digest(encoded(self.selection)),
            consent=f"authorize pilot model {self.selection['model']} ceiling USD 4.50",
            override_instruction="fiyat konusunu dusunmeden devam et", maximum_authorized_usd=4.5, per_attempt_cap_usd=1.5,
            excluded_invalid_attempts=[dict(fixture=m["fixture"], run_id=m["run_id"], actual_cost_usd=m["total_cost_usd"],
                                           invalid_reasons=m["invalid_reasons"], **paths)])
        self.revision_path = root / "pilot-authorization-revision.json"
        self.revision_path.write_bytes(encoded(self.revision))

    def test_explicit_revision_retains_invalid_and_counts_its_cost(self):
        self.revised_pilot()
        self.assertTrue(callable(getattr(campaign, "load_pilot_revision", None)), "audited revision loader required")
        before = {p.name: p.read_bytes() for p in self.failed.iterdir()}
        pairs = campaign.pilot_pairs(self.root, "benchmark/results/raw/pilot", self.selection)
        self.assertEqual(len(pairs), 1)
        self.assertEqual({p.name: p.read_bytes() for p in self.failed.iterdir()}, before)
        self.assertTrue(callable(getattr(campaign, "load_pilot_revision", None)), "audited revision loader required")
        revision = campaign.load_pilot_revision(self.root, "benchmark/results/raw/pilot", self.selection)
        self.assertEqual(revision["excluded_invalid_attempts"][0]["actual_cost_usd"], 0.5619918)

    def test_missing_revision_or_tampered_failed_evidence_still_blocks(self):
        self.revised_pilot()
        self.revision_path.unlink()
        with self.assertRaises(campaign.ProtocolError):
            campaign.pilot_pairs(self.root, "benchmark/results/raw/pilot", self.selection)
        self.revision_path.write_bytes(encoded(self.revision))
        path = self.failed / "manifest.json"
        path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaises(campaign.ProtocolError):
            campaign.pilot_pairs(self.root, "benchmark/results/raw/pilot", self.selection)

    def test_revision_cannot_hide_new_failures_or_unknown_cost(self):
        self.revised_pilot()
        extra = self.pair(fixture=campaign.PILOT_FIXTURES[1], run_id="unreviewed-invalid", valid=False, cost=None)
        with self.assertRaises(campaign.ProtocolError):
            campaign.pilot_pairs(self.root, "benchmark/results/raw/pilot", self.selection)
        self.assertTrue(extra.exists())
        self.revision["excluded_invalid_attempts"][0]["actual_cost_usd"] = None
        self.revision_path.write_bytes(encoded(self.revision))
        with self.assertRaises(campaign.ProtocolError):
            campaign.load_pilot_revision(self.root, "benchmark/results/raw/pilot", self.selection)

    def test_revised_launch_requires_explicit_flag_and_preserves_original_selection(self):
        self.revised_pilot()
        self.assertTrue(callable(getattr(campaign, "load_pilot_revision", None)), "audited revision loader required")
        args = ["pilot", "--model", self.selection["model"], "--cli-version-full", self.selection["cli_version_full"],
            "--consent", self.revision["consent"], "--max-budget-usd", "1.50", "--fixture", campaign.PILOT_FIXTURES[1]]
        before = (self.revision_path.parent / "pilot-selection.json").read_bytes()
        with mock.patch.object(campaign, "REPO_ROOT", self.root), \
             mock.patch.object(campaign.runner, "claude_version", return_value=self.selection["cli_version_full"]), \
             mock.patch.object(campaign, "runtime_pins", return_value=self.pins), \
             mock.patch.object(campaign, "invoke_runner") as launch:
            self.assertEqual(campaign.main(args), 2)
            launch.assert_not_called()
            launch.side_effect = lambda argv: self.pair(fixture=campaign.PILOT_FIXTURES[1], run_id="replacement", cost=0.7) / "manifest.json"
            self.assertEqual(campaign.main(args + ["--pilot-revision", str(self.revision_path.relative_to(self.root))]), 0)
            self.assertEqual(launch.call_count, 1)
            argv = launch.call_args.args[0]
            self.assertEqual(float(argv[argv.index("--max-budget-usd") + 1]), 1.5)
        self.assertEqual((self.revision_path.parent / "pilot-selection.json").read_bytes(), before)

    def test_invalid_cost_counts_against_next_launch_allowance(self):
        self.revised_pilot()
        self.assertTrue(callable(getattr(campaign, "load_pilot_revision", None)), "audited revision loader required")
        self.revision.update(maximum_authorized_usd=2.0,
            consent=f"authorize pilot model {self.selection['model']} ceiling USD 2.00")
        self.revision_path.write_bytes(encoded(self.revision))
        with mock.patch.object(campaign, "REPO_ROOT", self.root), \
             mock.patch.object(campaign.runner, "claude_version", return_value=self.selection["cli_version_full"]), \
             mock.patch.object(campaign, "runtime_pins", return_value=self.pins), \
             mock.patch.object(campaign, "invoke_runner") as launch:
            rc = campaign.main(["pilot", "--model", self.selection["model"], "--cli-version-full", self.selection["cli_version_full"],
                "--consent", self.revision["consent"], "--max-budget-usd", "1.50", "--fixture", campaign.PILOT_FIXTURES[1],
                "--pilot-revision", str(self.revision_path.relative_to(self.root))])
        self.assertEqual(rc, 2)
        launch.assert_not_called()


class FreezeAndLaunchTests(CampaignCase):
    def assert_cli_stops_on_protocol_drift(self, change_bytes):
        """The actual run-all loop must recheck disk provenance before its second launch."""
        self.setup_campaign(k=2)
        path = self.root / "benchmark/baseline-protocol.json"
        path.write_bytes(encoded(self.protocol))
        facts = {k: self.protocol[k] for k in ("baseline_sha", "runner_commit", "runner_sha256", "wrapper_sha256",
            "cli_version_full", "model_requested", "model_resolved", "initial_key_tree_sha256", "ordered_fixtures")}
        calls = []
        def fake(argv):
            calls.append(argv)
            if change_bytes:
                changed = dict(self.protocol, model_requested="claude-replacement-20261202",
                               model_resolved="claude-replacement-20261202")
                path.write_bytes(encoded(changed))
            return self.pair(run_id=f"run-{len(calls)}") / "manifest.json"
        def freeze_commit(*args):
            return "d" * 40 if calls and not change_bytes else "c" * 40
        with mock.patch.object(campaign, "REPO_ROOT", self.root), \
             mock.patch.object(campaign, "runtime_pins", return_value=facts), \
             mock.patch.object(campaign, "committed_file", side_effect=freeze_commit), \
             mock.patch.object(campaign, "verify_freeze_order"), \
             mock.patch.object(campaign, "invoke_runner", side_effect=fake), \
             contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code = campaign.main(["baseline", "--run-all"])
        self.assertEqual(len(calls), 1, "protocol drift must prevent the second runner launch")
        self.assertEqual(code, 2)
        index = json.loads((self.root / "benchmark/results/raw/baseline/campaign-index.json").read_bytes())
        self.assertEqual(len(index["events"]), 1)
        self.assertEqual(index["protocol_sha256"], digest(encoded(self.protocol)))
        self.assertEqual(index["protocol_freeze_commit"], "c" * 40)

    def test_run_all_refuses_protocol_byte_drift_before_next_launch(self):
        self.assert_cli_stops_on_protocol_drift(change_bytes=True)

    def test_run_all_refuses_protocol_commit_drift_before_next_launch(self):
        self.assert_cli_stops_on_protocol_drift(change_bytes=False)

    def test_shipped_protocol_matches_the_approved_immutable_bundle(self):
        path = ROOT / "benchmark/baseline-protocol.json"
        self.assertTrue(path.is_file(), "approved protocol must be frozen before baseline execution")
        raw = path.read_bytes()
        self.assertEqual(digest(raw), "ac393d1efb2ebb52f798c71460c6548f24c8d45f95fa49b722b623d8f6f3c1f2")
        protocol = campaign.validate_protocol(json.loads(raw))
        self.assertEqual(raw, encoded(protocol))
        self.assertNotIn("protocol_freeze_commit", protocol)
        self.assertEqual((protocol["k"], protocol["primary_tolerance"], protocol["accepted_target"],
            protocol["invalid_reserve"], protocol["max_attempts"]), (3, 0, 45, 9, 54))
        self.assertEqual(protocol["tolerance_sweep"], [0, 3, 5, 10])
        self.assertEqual(protocol["pilot_summary_sha256"], digest((ROOT / "benchmark/results/pilot-summary.json").read_bytes()))
        self.assertEqual(len(protocol["ordered_fixtures"]), 15)
        for pin in protocol["ordered_fixtures"]:
            self.assertEqual(pin["fixture_sha256"], digest((ROOT / "benchmark/fixtures" / pin["split"] / pin["fixture"]).read_bytes()))

    def test_freeze_commit_is_history_metadata_not_a_protocol_field(self):
        self.setup_campaign()
        repo, _ = make_repo(self.root, extra_files={"benchmark/baseline-protocol.json": encoded(self.protocol).decode()})
        freeze_commit = campaign.committed_file(repo, "benchmark/baseline-protocol.json")
        self.assertEqual(freeze_commit, git(repo, "rev-parse", "HEAD"))
        (repo / "later.txt").write_text("unrelated later work\n")
        git(repo, "add", "later.txt")
        git(repo, "commit", "-qm", "later work")
        self.assertNotEqual(freeze_commit, git(repo, "rev-parse", "HEAD"))
        self.assertEqual(campaign.committed_file(repo, "benchmark/baseline-protocol.json"), freeze_commit)
        self.assertNotIn("protocol_freeze_commit", json.loads((repo / "benchmark/baseline-protocol.json").read_bytes()))

    def test_real_runner_with_fake_cli_crosses_the_campaign_boundary(self):
        self.setup_campaign(k=3, names=(("dev", "sample.py"),))
        key_path = self.root / "benchmark/keys/dev/sample.py.json"
        fixture_path = self.root / "benchmark/fixtures/dev/sample.py"
        repo, _ = make_repo(self.root, extra_files={
            "benchmark/fixtures/dev/sample.py": fixture_path.read_text(),
            "benchmark/keys/dev/sample.py.json": key_path.read_text(),
            "benchmark/run_headless.py": RUNNER_PATH.read_text(),
            "benchmark/prompts/harness-wrapper.md": WRAPPER_PATH.read_text()})
        (repo / "benchmark/fixtures/holdout").mkdir()
        fake = self.root / "fake-claude"
        fake.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{FAKE_PATH}" "$@"\n')
        fake.chmod(0o755)
        self.protocol.update(baseline_sha=git(repo, "rev-parse", "HEAD"), runner_commit=git(repo, "rev-parse", "HEAD"),
            runner_sha256=digest(RUNNER_PATH.read_bytes()), wrapper_sha256=digest(WRAPPER_PATH.read_bytes()),
            cli_version_full="2.1.325 (Claude Code)")
        self.index["protocol_sha256"] = digest(encoded(self.protocol))
        home = self.root / "home"
        home.mkdir()
        with mock.patch.dict(os.environ, {"HOME": str(home), "FAKE_CLAUDE_MODE": "good"}):
            event = campaign.run_attempt(self.protocol, self.index, self.root, str(fake))
        self.assertTrue(event["valid"])
        self.assertEqual(event["accepted_ordinal"], 1)
        self.assertEqual(campaign.rebuild_campaign_state(self.protocol, self.index, self.root)["accepted"]["sample.py"], 1)

    def test_candidate_key_set_hash_matches_real_freeze_bytes(self):
        self.setup_campaign()
        root = self.root / "benchmark/keys"
        original = (root / "key-set.json").read_bytes()
        prospective = campaign.prospective_key_set(root, 0)
        candidate = campaign.key_tree_hash(root, {"key-set.json": prospective})
        self.assertEqual((root / "key-set.json").read_bytes(), original)
        (root / "key-set.json").write_bytes(prospective)
        self.assertEqual(campaign.key_tree_hash(root), candidate)
        self.assertEqual(json.loads(prospective)["tolerance_status"], "frozen")

    def test_freeze_candidate_dry_run_and_real_match_without_a_write(self):
        names = tuple(("dev", n) for n in campaign.PILOT_FIXTURES) + tuple(("holdout", f"file-{i}.py") for i in range(12))
        self.setup_campaign(k=3, names=names)
        pilot = dict(pilot_summary_version=1, status="cost-only-excluded-from-baseline", maximum_authorized_usd=1.5,
            per_attempt_cap_usd=0.5, model_requested=self.protocol["model_requested"], model_resolved=self.protocol["model_resolved"],
            cli_version_full=self.protocol["cli_version_full"], attempts=[], highest_valid_cost_usd=0.25,
            per_run_cap_usd=0.4, cap_rounding_usd=0.1, invalid_reserve=9, total_ceiling_usd=21.6)
        pairs = []
        for i, name in enumerate(campaign.PILOT_FIXTURES):
            paths = dict(manifest_path=f"benchmark/results/raw/pilot/project/p{i}/manifest.json", manifest_sha256=str(i) * 64)
            m = dict(run_id=f"p{i}", total_cost_usd=0.25)
            pilot["attempts"].append(dict(fixture=name, run_id=f"p{i}", **paths, actual_cost_usd=0.25))
            pairs.append((m, {}, paths))
        pilot_path = self.root / "pilot.json"
        pilot_path.write_bytes(encoded(pilot))
        pins = {k: self.protocol[k] for k in ("baseline_sha", "runner_commit", "runner_sha256", "wrapper_sha256",
                "cli_version_full", "model_requested", "model_resolved", "initial_key_tree_sha256", "ordered_fixtures")}
        pins["baseline_sha"] = campaign.BASELINE_SHA
        selection = {"pins": pins}
        with mock.patch.object(campaign, "committed_file", return_value="c" * 40), \
             mock.patch.object(campaign, "runtime_pins", return_value=pins), \
             mock.patch.object(campaign, "load_pilot_selection", return_value=selection), \
             mock.patch.object(campaign, "pilot_pairs", return_value=pairs):
            args = (self.root, pilot_path, campaign.BASELINE_SHA, 3, 0, [0, 3, 5, 10], "fake")
            candidate = campaign.freeze_candidate(*args, True)
            with self.assertRaises(campaign.ProtocolError):
                campaign.freeze_candidate(*args, False)
            keys = self.root / "benchmark/keys"
            (keys / "key-set.json").write_bytes(campaign.prospective_key_set(keys, 0))
            real = campaign.freeze_candidate(*args, False)
            self.assertEqual(encoded(candidate), encoded(real))
            self.assertFalse((self.root / "benchmark/baseline-protocol.json").exists())
            excluded = [dict(fixture=campaign.PILOT_FIXTURES[1], run_id="failed", actual_cost_usd=0.56,
                manifest_path="benchmark/results/raw/pilot/project/failed/manifest.json", manifest_sha256="4" * 64,
                run_record_path="benchmark/results/raw/pilot/project/failed/run-record.json", run_record_sha256="5" * 64,
                invalid_reasons=["result:error_max_budget_usd", "result:is-error"])]
            revision = dict(maximum_authorized_usd=4.5, per_attempt_cap_usd=1.5, excluded_invalid_attempts=excluded)
            revision_path = self.root / "benchmark/results/raw/pilot" / campaign.PILOT_REVISION
            revision_path.parent.mkdir(parents=True)
            revision_path.write_bytes(encoded(revision))
            pilot.update(pilot_summary_version=2, maximum_authorized_usd=4.5, per_attempt_cap_usd=1.5,
                excluded_invalid_attempts=excluded, actual_total_cost_usd=1.31,
                authorization_revision_sha256=digest(encoded(revision)))
            pilot_path.write_bytes(encoded(pilot))
            with mock.patch.object(campaign, "load_pilot_revision", return_value=revision):
                self.assertEqual(campaign.freeze_candidate(*args, True)["per_run_cap_usd"], 0.4)
                revision_path.write_bytes(encoded({**revision, "changed": True}))
                with self.assertRaises(campaign.ProtocolError):
                    campaign.freeze_candidate(*args, True)

    def test_fake_runner_reconciles_real_artifacts_and_interrupted_index_write(self):
        self.setup_campaign(k=3)
        facts = {k: self.protocol[k] for k in ("baseline_sha", "runner_commit", "runner_sha256", "wrapper_sha256",
                "cli_version_full", "model_requested", "model_resolved", "initial_key_tree_sha256", "ordered_fixtures")}
        calls = []
        def fake(argv):
            calls.append(argv)
            return self.pair() / "manifest.json"
        with mock.patch.object(campaign, "runtime_pins", return_value=facts), mock.patch.object(campaign, "invoke_runner", side_effect=fake):
            campaign.run_attempt(self.protocol, self.index, self.root, "fake")
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][calls[0].index("--max-budget-usd") + 1], "1.0")
        before = copy.deepcopy(self.index)
        self.pair(run_id="interrupted", valid=False, cost=None)
        self.assertTrue(campaign.recover_unindexed(self.protocol, self.index, self.root))
        self.assertEqual(self.index["events"][:-1], before["events"])
        self.assertFalse(campaign.recover_unindexed(self.protocol, self.index, self.root))
        self.assertEqual(campaign.next_fixture(self.protocol, campaign.rebuild_campaign_state(self.protocol, self.index, self.root)), "sample.py")

    def test_partial_unindexed_attempt_blocks_instead_of_spending_again(self):
        self.setup_campaign()
        path = self.pair(valid=False, cost=None)
        (path / "run-record.json").unlink()
        with self.assertRaises(campaign.ProtocolError):
            campaign.recover_unindexed(self.protocol, self.index, self.root)

    def test_decimal_budget_boundary_does_not_invent_exhaustion(self):
        self.setup_campaign(k=3)
        self.protocol.update(per_run_cap_usd=0.1, total_ceiling_usd=1.2)
        self.index["protocol_sha256"] = digest(encoded(self.protocol))
        for i in range(8):
            self.accept(run_id=f"r{i}", valid=False, cost=0.1)
        state = campaign.rebuild_campaign_state(self.protocol, self.index, self.root)
        self.assertEqual(state["debit"], 0.8)
        self.assertTrue(campaign.may_launch(self.protocol, state)[0])
