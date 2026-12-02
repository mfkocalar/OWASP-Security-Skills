#!/usr/bin/env python3
"""Deterministic scorer-backed reports. Transcripts and stderr are never inputs."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

sys.dont_write_bytecode = True
_SPEC = importlib.util.spec_from_file_location("summary_campaign", Path(__file__).with_name("run_campaign.py"))
campaign = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = campaign
_SPEC.loader.exec_module(campaign)
score = campaign.score


class SummaryError(ValueError):
    """Incomplete or inconsistent evidence is not publishable."""


def load_attempts(protocol, index, root):
    """Join the explicit index only; never recursively discover private evidence."""
    try:
        state = campaign.rebuild_campaign_state(protocol, index, root)
    except campaign.ProtocolError as exc:
        raise SummaryError(str(exc)) from exc
    return [dict(event=e, manifest=m, record=r) for e, m, r in
            zip(index["events"], state["manifests"], state["records"])]


def build_summary(protocol, index, attempts, keys, stage="pre"):
    """Use score_records for every metric; completeness is checked before publication."""
    accepted = [a["record"] for a in attempts if a["event"]["valid"]]
    for pin in protocol["ordered_fixtures"]:
        if sum(r["fixture"] == pin["fixture"] for r in accepted) != protocol["k"]:
            raise SummaryError("incomplete campaign cannot be published")
    return {"summary_version": 1, "stage": stage, "headline_split": "holdout",
            "baseline_sha": protocol["baseline_sha"], "k": protocol["k"],
            "splits": {s: score.score_records(keys, accepted, protocol["primary_tolerance"], s, "protocol")
                       for s in ("holdout", "dev", "all")},
            "notes": ["Repeated runs of the same fixture are not independent samples; pooled intervals are optimistic."]}


def render_results(summary):
    """Render aggregate counts only, never raw model text."""
    out = ["# Benchmark results", "", f"Baseline SHA: {summary['baseline_sha']}", ""]
    for split in ("holdout", "dev", "all"):
        out += [f"## {split.title()}", "", "| View | Credit | Recall x/n | Rate | Wilson 95% |",
                "|---|---|---|---|---|"]
        for view in score.VIEWS:
            for credit in score.CREDITS:
                cell = summary["splits"][split]["views"][view][credit]["recall"]
                out.append(f"| {view} | {credit} | {cell['x']}/{cell['n']} | {cell['rate']} | {cell['wilson95']} |")
        out.append("")
    return "\n".join([*out, *summary["notes"], ""])
