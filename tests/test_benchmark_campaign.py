"""Offline campaign tests: no test may launch the real Claude binary."""
import copy
import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests.test_benchmark_score import make_finding, make_item, make_key, make_record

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
