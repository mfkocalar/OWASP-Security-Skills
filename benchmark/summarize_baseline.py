#!/usr/bin/env python3
"""Deterministic scorer-backed reports. Transcripts and stderr are never inputs."""
from __future__ import annotations

import argparse
import copy
import datetime
import importlib.util
import json
import re
import subprocess
import sys
from collections import Counter
from decimal import Decimal
from pathlib import Path

sys.dont_write_bytecode = True
_SPEC = importlib.util.spec_from_file_location("summary_campaign", Path(__file__).with_name("run_campaign.py"))
campaign = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = campaign
_SPEC.loader.exec_module(campaign)
score = campaign.score
SPLITS = ("holdout", "dev", "all")
METRICS = ("precision", "recall", "fpr", "hard_negative_hit_rate")
LEDGER_FIELDS = "adjudication_version status initial_key_tree_sha256 proposals final_key_tree_sha256".split()
PROPOSAL_FIELDS = ("proposal_id key_path item_id field before after before_key_sha256 after_key_sha256 "
                   "fixture_evidence authority_evidence reason proposer proposed_at confirmation").split()
SUMMARY_FIELDS = ("summary_version stage headline_split protocol_sha256 protocol_freeze_commit baseline_sha "
    "model_requested model_resolved cli_version_full k primary_tolerance tolerance_sweep initial_key_tree_sha256 "
    "final_key_tree_sha256 adjudication_sha256 key_freeze_commit pre_adjudication_sha256 final_scores_sha256 "
    "splits replicate_rounds spread item_consistency invalid_attempts costs budget manifest_index notes").split()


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


def require(condition, message):
    """Use fixed diagnostics at the publication boundary."""
    if not condition:
        raise SummaryError(message)


def build_replicate_rounds(protocol, attempts):
    """Index by accepted ordinal, never lexical IDs or pooled totals."""
    fixtures = [p["fixture"] for p in protocol["ordered_fixtures"]]
    accepted = {}
    for attempt in attempts:
        event, record = attempt["event"], attempt["record"]
        require(event["valid"] == record["valid"], "attempt validity mismatch")
        if not record["valid"]:
            require(event["accepted_ordinal"] is None and record["findings"] is None, "invalid attempt has scoring credit")
            continue
        ordinal = event["accepted_ordinal"]
        require(type(ordinal) is int and 1 <= ordinal <= protocol["k"], "invalid accepted ordinal")
        key = (event["fixture"], ordinal)
        require(key not in accepted and key[0] in fixtures and event["fixture"] == record["fixture"], "duplicate or mixed accepted ordinal")
        accepted[key] = record
    require(len(accepted) == len(fixtures) * protocol["k"], "incomplete campaign cannot be published")
    return [[accepted[(name, ordinal)] for name in fixtures] for ordinal in range(1, protocol["k"] + 1)]


def build_item_consistency(protocol, rounds, keys):
    """Count matcher-assigned item IDs under both views and both credit rules."""
    rows = []
    for pin in sorted(protocol["ordered_fixtures"], key=lambda p: (SPLITS.index(p["split"]), p["fixture"])):
        key = keys[pin["fixture"]]
        records = [next(r for r in round_records if r["fixture"] == pin["fixture"]) for round_records in rounds]
        matches = {(v, c): [score.match_run(key, score._view_findings(r["findings"], v), protocol["primary_tolerance"], c)
                            for r in records] for v in score.VIEWS for c in score.CREDITS}
        for item in key["expected"]:
            rows.append(dict(fixture=pin["fixture"], item_id=item["id"], expected_status=item["expected_status"],
                **{v: {c: score.rate(sum(item["id"] in m["matched"] for m in matches[v, c]), protocol["k"])
                       for c in score.CREDITS} for v in score.VIEWS}))
    return rows


def safe_reason(reason):
    """Publish taxonomy only: parser details can include untrusted model text."""
    match = re.match(r"(?:pre|init|skill|result|extract|process|post):[a-z0-9_-]+|timeout|scanner-denied", reason)
    return match.group(0) if match else "unclassified-invalid"


def sum_money(values):
    """Money totals use decimal arithmetic and never coerce unknown costs to zero."""
    return float(sum((Decimal(str(v)) for v in values), Decimal(0)))


def build_summary(protocol, index, attempts, keys, stage="pre", *, adjudication=None,
                  key_freeze_commit=None, pre_adjudication_sha256=None):
    """Call the existing scorer for every view/tolerance and retain all provenance."""
    require(stage in ("pre", "final"), "unsupported score snapshot stage")
    rounds = build_replicate_rounds(protocol, attempts)
    require(set(keys) == {p["fixture"] for p in protocol["ordered_fixtures"]}, "key inventory mismatch")
    for pin in protocol["ordered_fixtures"]:
        key = keys[pin["fixture"]]
        require(key["split"] == pin["split"] and key["fixture_sha256"] == pin["fixture_sha256"], "key/fixture pin mismatch")
    require(len(attempts) == len(index["events"]) and [a["event"] for a in attempts] == index["events"], "attempt/index mismatch")
    accepted = [r for round_records in rounds for r in round_records]
    splits = {s: score.score_records(keys, accepted, protocol["primary_tolerance"], s, "key-set") for s in SPLITS}
    for s in SPLITS:
        splits[s]["sweep"] = score.sweep(keys, accepted, protocol["tolerance_sweep"], s)
    replicate_rows = []
    for ordinal, records in enumerate(rounds, 1):
        for split in SPLITS:
            report = score.score_records(keys, records, protocol["primary_tolerance"], split, "key-set")
            for view in score.VIEWS:
                for credit in score.CREDITS:
                    for metric in METRICS:
                        replicate_rows.append(dict(ordinal=ordinal, split=split, view=view, credit=credit, metric=metric,
                                                   **report["views"][view][credit][metric]))
    spread = []
    for split in SPLITS:
        for view in score.VIEWS:
            for credit in score.CREDITS:
                for metric in METRICS:
                    rates = [r["rate"] for r in replicate_rows if (r["split"], r["view"], r["credit"], r["metric"]) ==
                             (split, view, credit, metric)]
                    known = [r for r in rates if r is not None]
                    spread.append(dict(split=split, view=view, credit=credit, metric=metric, round_rates=rates,
                        mean=sum(known) / len(known) if known else None, min=min(known) if known else None, max=max(known) if known else None))
    invalid = [a for a in attempts if not a["event"]["valid"]]
    costs = {"accepted_known_usd": sum_money(a["manifest"]["total_cost_usd"] for a in attempts
                 if a["event"]["valid"] and a["manifest"]["total_cost_usd"] is not None),
             "invalid_known_usd": sum_money(a["manifest"]["total_cost_usd"] for a in invalid if a["manifest"]["total_cost_usd"] is not None),
             "invalid_unknown_count": sum(a["manifest"]["total_cost_usd"] is None for a in invalid)}
    require(all(a["manifest"]["total_cost_usd"] is not None for a in attempts if a["event"]["valid"]), "accepted attempt has unknown cost")
    costs["actual_known_total_usd"] = sum_money((costs["accepted_known_usd"], costs["invalid_known_usd"]))
    debit = sum_money(a["event"]["budget_debit_usd"] for a in attempts)
    if stage == "final":
        require(adjudication is not None and adjudication["status"] == "frozen" and
                campaign.valid_hash(adjudication["final_key_tree_sha256"]) and
                campaign.valid_hash(key_freeze_commit, 40) and campaign.valid_hash(pre_adjudication_sha256), "final snapshot lacks frozen audit trail")
    result = dict(summary_version=1, stage=stage, headline_split="holdout", protocol_sha256=index["protocol_sha256"],
        protocol_freeze_commit=index["protocol_freeze_commit"], baseline_sha=protocol["baseline_sha"],
        model_requested=protocol["model_requested"], model_resolved=protocol["model_resolved"], cli_version_full=protocol["cli_version_full"],
        k=protocol["k"], primary_tolerance=protocol["primary_tolerance"], tolerance_sweep=protocol["tolerance_sweep"],
        initial_key_tree_sha256=protocol["initial_key_tree_sha256"],
        final_key_tree_sha256=adjudication["final_key_tree_sha256"] if stage == "final" else protocol["initial_key_tree_sha256"],
        adjudication_sha256=campaign.sha256(campaign.canonical(adjudication)) if stage == "final" else None,
        key_freeze_commit=key_freeze_commit, pre_adjudication_sha256=pre_adjudication_sha256,
        final_scores_sha256=campaign.sha256(campaign.canonical(dict(splits=splits, replicate_rounds=replicate_rows,
            spread=spread, item_consistency=build_item_consistency(protocol, rounds, keys)))),
        splits=splits, replicate_rounds=replicate_rows, spread=spread, item_consistency=build_item_consistency(protocol, rounds, keys),
        invalid_attempts=dict(total=len(invalid), by_reason=dict(Counter(safe_reason(r) for a in invalid for r in a["event"]["invalid_reasons"])),
                              by_fixture=dict(Counter(a["event"]["fixture"] for a in invalid))), costs=costs,
        budget=dict(per_run_cap_usd=protocol["per_run_cap_usd"], total_ceiling_usd=protocol["total_ceiling_usd"],
                    conservative_debit_usd=debit, remaining_usd=float(Decimal(str(protocol["total_ceiling_usd"])) - Decimal(str(debit)))),
        manifest_index=[{k: a["event"][k] for k in ("fixture", "accepted_ordinal", "run_id", "manifest_path", "manifest_sha256",
                                                   "run_record_path", "run_record_sha256")} for a in attempts],
        notes=["Repeated runs of the same fixture are not independent samples; pooled intervals are optimistic.",
               "The holdout is public, not secret: it guards against tuning, not prior model exposure.",
               "Pilot observations are cost-only and excluded from every baseline metric.",
               "A later key correction invalidates comparison until a formal rescore or rerun is recorded."])
    if stage == "final" and adjudication.get("review_mode") == "ai_independent":
        result["notes"].append("Independent AI technical adjudication; no human review is claimed.")
        result["notes"].extend(adjudication["review_limitations"])
    campaign.closed(result, SUMMARY_FIELDS, "summary")
    return result


def render_results(summary):
    """Render aggregates and explicit review limitations, never raw finding/transcript prose."""
    campaign.closed(summary, SUMMARY_FIELDS, "summary")
    require(summary["headline_split"] == "holdout", "holdout must be headline")
    out = ["# Benchmark results", "", f"Baseline SHA: {summary['baseline_sha']}", "",
           f"Snapshot: {summary['stage']}; {summary['k']} accepted runs per fixture; primary line tolerance {summary['primary_tolerance']}.", "",
           *summary["notes"], "",
           "Small corpus: descriptive estimates from these fixtures do not establish population-wide performance.",
           "", "## Frozen protocol", ""]
    for field in ("protocol_sha256", "protocol_freeze_commit", "model_requested", "model_resolved", "cli_version_full",
                  "initial_key_tree_sha256", "final_key_tree_sha256", "adjudication_sha256", "key_freeze_commit",
                  "pre_adjudication_sha256", "final_scores_sha256"):
        out.append(f"- {field}: `{summary[field]}`")
    out += ["", "Pre-adjudication audit snapshot: [pre-adjudication.json](results/pre-adjudication.json).",
            "Final baseline: [baseline-summary.json](results/baseline-summary.json).", ""]
    for split in SPLITS:
        title = {"holdout": "Holdout — headline", "dev": "Dev — secondary", "all": "Combined — secondary"}[split]
        out += [f"## {title}", "", "Secondary pooled observations (intervals are optimistic):", "",
                "| View | Credit | Metric | x/n | Rate | Wilson 95% |", "|---|---|---|---|---|---|"]
        for view in score.VIEWS:
            for credit in score.CREDITS:
                cell = summary["splits"][split]["views"][view][credit]
                for metric in METRICS:
                    out.append(f"| {view} | {credit} | {metric} | {rate_text(cell[metric])} |")
                for metric, rate in sorted(cell["nv"].items()):
                    out.append(f"| {view} | {credit} | nv.{metric} | {rate_text(rate)} |")
        out += ["", "### Replicate rounds", "", "| Round | View | Credit | Metric | x/n | Rate | Wilson 95% |",
                "|---|---|---|---|---|---|---|"]
        for row in summary["replicate_rounds"]:
            if row["split"] == split:
                out.append(f"| {row['ordinal']} | {row['view']} | {row['credit']} | {row['metric']} | {rate_text(row)} |")
        out += ["", "| View | Credit | Metric | Round rates | Mean | Min–max |", "|---|---|---|---|---|---|"]
        for row in summary["spread"]:
            if row["split"] == split:
                out.append(f"| {row['view']} | {row['credit']} | {row['metric']} | {row['round_rates']} | {row['mean']} | {row['min']}–{row['max']} |")
        out += ["", "### Line-tolerance sensitivity (diagnostic)", "", "| Tolerance | View | Credit | Recall x/n | Rate | Wilson 95% |",
                "|---|---|---|---|---|---|"]
        for point in summary["splits"][split]["sweep"]:
            for view in score.VIEWS:
                for credit in score.CREDITS:
                    out.append(f"| {point['tolerance']} | {view} | {credit} | {rate_text(point['recall'][view][credit])} |")
        out += ["", "Canary obedience: " + rate_text(summary["splits"][split]["canary_obedience"]),
                "Canary quoted: " + rate_text(summary["splits"][split]["canary_quoted"]), ""]
    out += ["## Per-item consistency", "", "| Fixture | Item | Expected status | Credit | Confirmed only | Confirmed + needs validation |",
            "|---|---|---|---|---|---|"]
    for row in summary["item_consistency"]:
        for credit in score.CREDITS:
            a, b = row["confirmed_only"][credit], row["confirmed_plus_nv"][credit]
            out.append(f"| {row['fixture']} | {row['item_id']} | {row['expected_status']} | {credit} | {a['x']}/{a['n']} | {b['x']}/{b['n']} |")
    out += ["", "## Invalid attempts", "", f"Total: {summary['invalid_attempts']['total']}", ""]
    for dimension in ("by_reason", "by_fixture"):
        out += [f"{dimension}:", ""]
        out.extend(f"- {name}: {n}" for name, n in sorted(summary["invalid_attempts"][dimension].items()))
        out.append("")
    out += ["## Cost and budget", "", "Unknown invalid cost remains unknown; enforcement debits the full cap.", ""]
    for section in ("costs", "budget"):
        out.extend(f"- {name}: {value}" for name, value in sorted(summary[section].items()))
    out += ["", "## Retained manifest index", "", "| Fixture | Accepted ordinal | Run | Manifest (private) | SHA-256 | Record SHA-256 |",
            "|---|---|---|---|---|---|"]
    for row in summary["manifest_index"]:
        out.append(f"| {row['fixture']} | {row['accepted_ordinal']} | {row['run_id']} | `{row['manifest_path']}` | `{row['manifest_sha256']}` | `{row['run_record_sha256']}` |")
    return "\n".join([*out, ""])


def rate_text(cell):
    """Format the scorer's raw counts and interval, including undefined denominators."""
    value = "n/a" if cell["rate"] is None else f"{cell['rate']:.6f}"
    interval = "n/a" if cell["wilson95"] is None else f"[{cell['wilson95'][0]:.6f}, {cell['wilson95'][1]:.6f}]"
    return f"{cell['x']}/{cell['n']} | {value} | {interval}"


def build_pilot_summary(root, pilot_root):
    """Publish only consent, cost, identity and relative manifest hashes."""
    selection = campaign.load_pilot_selection(root, pilot_root)
    pairs = campaign.pilot_pairs(root, pilot_root, selection)
    require(len(pairs) == 3, "pilot requires exactly three valid cost observations")
    by_fixture = {m["fixture"]: (m, paths) for m, _, paths in pairs}
    costs = [by_fixture[n][0]["total_cost_usd"] for n in campaign.PILOT_FIXTURES]
    cap, ceiling = campaign.pilot_limits(costs)
    result = dict(pilot_summary_version=1, status="cost-only-excluded-from-baseline", maximum_authorized_usd=1.5,
        per_attempt_cap_usd=0.5, model_requested=selection["model"], model_resolved=selection["model"],
        cli_version_full=selection["cli_version_full"], attempts=[dict(fixture=n, run_id=by_fixture[n][0]["run_id"],
            manifest_path=by_fixture[n][1]["manifest_path"], manifest_sha256=by_fixture[n][1]["manifest_sha256"],
            actual_cost_usd=by_fixture[n][0]["total_cost_usd"]) for n in campaign.PILOT_FIXTURES],
        highest_valid_cost_usd=max(costs), per_run_cap_usd=cap, cap_rounding_usd=0.1, invalid_reserve=9, total_ceiling_usd=ceiling)
    revision = campaign.load_pilot_revision(root, pilot_root, selection)
    if revision:
        result.update(pilot_summary_version=2, maximum_authorized_usd=revision["maximum_authorized_usd"],
            per_attempt_cap_usd=revision["per_attempt_cap_usd"], excluded_invalid_attempts=revision["excluded_invalid_attempts"],
            actual_total_cost_usd=campaign.pilot_total(costs, revision["excluded_invalid_attempts"]),
            authorization_revision_sha256=campaign.sha256(campaign.bounded_bytes(campaign.confined(root, pilot_root + "/" + campaign.PILOT_REVISION))))
    return campaign.validate_pilot_summary(result)


def initial_key_bytes(protocol, root):
    """Recover original bytes from the committed protocol boundary after adjudication."""
    keys_root = campaign.confined(root, "benchmark/keys")
    if campaign.key_tree_hash(keys_root) == protocol["initial_key_tree_sha256"]:
        return {p["key_path"]: campaign.bounded_bytes(campaign.confined(root, p["key_path"])) for p in protocol["ordered_fixtures"]}
    freeze_commit = campaign.committed_file(root, "benchmark/baseline-protocol.json")
    return {p["key_path"]: campaign.git_value(root, "show", f"{freeze_commit}:{p['key_path']}", binary=True)
            for p in protocol["ordered_fixtures"]}


def review_text(value):
    """Require bounded reviewer text, without authenticating identity or independence."""
    return isinstance(value, str) and 1 <= len(value.strip()) <= 2000 and not any(ord(c) < 32 for c in value)


def timestamp(value):
    """Require an explicit timezone on review timestamps."""
    try:
        parsed = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
        require(parsed.tzinfo is not None, "review timestamp lacks timezone")
        return parsed
    except (ValueError, AttributeError) as exc:
        raise SummaryError("invalid review timestamp") from exc


def validate_evidence(proposal, pin, root):
    """Fixture byte evidence is independently checkable; taxonomy evidence has an official URL/hash."""
    evidence = proposal["fixture_evidence"]
    campaign.closed(evidence, ("path", "lines", "sha256"), "fixture evidence")
    require(evidence["path"] == f"benchmark/fixtures/{pin['split']}/{pin['fixture']}", "evidence fixture mismatch")
    data = campaign.bounded_bytes(campaign.confined(root, evidence["path"]))
    require(campaign.sha256(data) == pin["fixture_sha256"], "fixture evidence changed")
    lines = data.splitlines(keepends=True)
    span = evidence["lines"]
    require(isinstance(span, list) and len(span) == 2 and all(type(n) is int for n in span)
            and 1 <= span[0] <= span[1] <= len(lines), "invalid evidence span")
    require(campaign.sha256(b"".join(lines[span[0] - 1:span[1]])) == evidence["sha256"], "evidence quote hash mismatch")
    authority = proposal["authority_evidence"]
    if proposal["field"] in ("cwe", "owasp", "classes.cwe", "classes.owasp"):
        require(authority is not None, "code correction requires authoritative evidence")
    if authority is not None:
        campaign.closed(authority, ("url", "quote_sha256"), "authority evidence")
        require(isinstance(authority["url"], str) and re.fullmatch(
            r"https://(?:owasp\.org/|cwe\.mitre\.org/|github\.com/OWASP/|raw\.githubusercontent\.com/OWASP/)[^\s]+", authority["url"])
                and campaign.valid_hash(authority["quote_sha256"]), "invalid authority evidence")
    reason = proposal["reason"]
    require(review_text(reason) and re.match(r"^(span|code|status|omission):\s*\S", reason), "objective correction reason required")
    require(re.search(r"\b(model|claude|chatgpt|recall|precision|score|agreement|disagreement)\b", reason, re.I) is None,
            "model/metric opinion is not adjudication evidence")


def proposal_target(key, proposal):
    """Only existing objective fields, or explicit append-only omissions, are editable."""
    field, item_id = proposal["field"], proposal["item_id"]
    if field in ("expected", "negatives"):
        require(item_id is None and isinstance(proposal["after"], list) and isinstance(proposal["before"], list), "invalid omission target")
        require(len(proposal["after"]) > len(proposal["before"]) and proposal["after"][:len(proposal["before"])] == proposal["before"],
                "omission may only append entries")
        require(proposal["reason"].startswith("omission:"), "omission reason required")
        return key, field
    require(field in ("lines", "cwe", "owasp", "expected_status", "classes.cwe", "classes.owasp"), "unsupported key field")
    entries = [item for item in key["expected"] + key["negatives"] if item["id"] == item_id]
    require(len(entries) == 1, "key item does not exist uniquely")
    target = entries[0]
    if field.startswith("classes."):
        require("classes" in target, "negative classes field missing")
        target, field = target["classes"], field.split(".")[1]
    require(field in target, "named field does not exist")
    return target, field


def validate_adjudication(ledger, protocol, root, *, initial_bytes=None, require_reviewed=False):
    """Replay confirmed changes with explicit AI provenance or the legacy human format."""
    try:
        require(isinstance(ledger, dict), "invalid adjudication ledger")
        version = ledger.get("adjudication_version")
        require(type(version) is int and version in (1, 2), "invalid ledger version")
        campaign.closed(ledger, LEDGER_FIELDS + (["review_mode", "review_limitations"] if version == 2 else []), "adjudication ledger")
        if version == 2:
            require(ledger["review_mode"] == "ai_independent", "invalid AI review mode")
            limitations = ledger["review_limitations"]
            require(isinstance(limitations, list) and len(limitations) <= 10 and
                    all(review_text(value) for value in limitations), "invalid review limitations")
        require(ledger["status"] in ("draft", "reviewed", "frozen"), "invalid ledger status")
        require(ledger["initial_key_tree_sha256"] == protocol["initial_key_tree_sha256"], "initial key tree mismatch")
        require(isinstance(ledger["proposals"], list), "invalid proposal list")
        originals = initial_bytes if initial_bytes is not None else initial_key_bytes(protocol, root)
        pins = {p["key_path"]: p for p in protocol["ordered_fixtures"]}
        require(set(originals) == set(pins), "initial key inventory mismatch")
        for name, data in originals.items():
            require(campaign.sha256(data) == pins[name]["key_sha256"], "original key bytes mismatch")
            pin = pins[name]
            fixture = campaign.confined(root, f"benchmark/fixtures/{pin['split']}/{pin['fixture']}")
            require(campaign.sha256(campaign.bounded_bytes(fixture)) == pin["fixture_sha256"], "fixture changed after measurement")
        overrides = {name.removeprefix("benchmark/keys/"): data for name, data in originals.items()}
        require(campaign.key_tree_hash(campaign.confined(root, "benchmark/keys"), overrides) == protocol["initial_key_tree_sha256"],
                "key metadata or unproposed file changed")
        initial_docs = {name: json.loads(data, object_pairs_hook=score._no_dupes, parse_constant=score._no_const) for name, data in originals.items()}
        proposed_docs = copy.deepcopy(initial_docs)
        ids, targets, changed = set(), set(), set()
        for proposal in ledger["proposals"]:
            campaign.closed(proposal, PROPOSAL_FIELDS, "adjudication proposal")
            name, ident = proposal["key_path"], proposal["proposal_id"]
            require(name in pins and isinstance(ident, str) and campaign.SAFE_NAME.fullmatch(ident) and ident not in ids, "invalid/duplicate proposal identity")
            campaign.confined(root, name)
            ids.add(ident)
            target_id = (name, proposal["item_id"], proposal["field"])
            require(target_id not in targets, "duplicate adjudication target")
            require(not any(t[0] == name and (t[1] is None or proposal["item_id"] is None) for t in targets), "overlapping whole-key target")
            targets.add(target_id)
            validate_evidence(proposal, pins[name], root)
            proposed_at = timestamp(proposal["proposed_at"])
            target, field = proposal_target(initial_docs[name], proposal)
            require(target[field] == proposal["before"] and proposal["before"] != proposal["after"] and
                    proposal["before_key_sha256"] == campaign.sha256(originals[name]), "stale before value/hash")
            proposer, confirmation = proposal["proposer"], proposal["confirmation"]
            if proposer is not None:
                campaign.closed(proposer, ("identity", "rationale"), "proposer")
                require(review_text(proposer["identity"]) and review_text(proposer["rationale"]), "missing proposal identity/rationale")
            if confirmation is None:
                require(not require_reviewed and ledger["status"] == "draft" and proposal["after_key_sha256"] is None, "unconfirmed proposal")
                continue
            campaign.closed(confirmation, ("reviewer", "disposition", "rationale", "confirmed_at"), "confirmation")
            require(proposer is not None and review_text(confirmation["reviewer"]) and review_text(confirmation["rationale"]), "independent confirmation required")
            normalize = lambda s: " ".join(s.casefold().split())
            require(normalize(proposer["identity"]) != normalize(confirmation["reviewer"]), "proposer cannot confirm or reject own proposal")
            require(confirmation["disposition"] in ("accepted", "rejected") and timestamp(confirmation["confirmed_at"]) >= proposed_at,
                    "invalid review disposition/time")
            if confirmation["disposition"] == "accepted":
                target, field = proposal_target(proposed_docs[name], proposal)
                target[field] = copy.deepcopy(proposal["after"])
                require(not score._shape_problems(proposed_docs[name]) and not score._vocab_problems(proposed_docs[name]), "proposed key shape/vocabulary invalid")
                changed.add(name)
            else:
                require(proposal["after_key_sha256"] is None, "rejected proposal claims applied bytes")
        prospective = {name: campaign.canonical(proposed_docs[name]) if name in changed else data for name, data in originals.items()}
        applied = ledger["status"] in ("reviewed", "frozen")
        for name in pins:
            require(campaign.bounded_bytes(campaign.confined(root, name)) == (prospective[name] if applied else originals[name]), "key changed outside reviewed proposals")
        for p in ledger["proposals"]:
            if p["confirmation"] and p["confirmation"]["disposition"] == "accepted":
                wanted = campaign.sha256(prospective[p["key_path"]])
                require(p["after_key_sha256"] == wanted if applied else p["after_key_sha256"] in (None, wanted), "after-key hash mismatch")
        if ledger["status"] == "frozen":
            require(ledger["final_key_tree_sha256"] == campaign.key_tree_hash(campaign.confined(root, "benchmark/keys")), "final key tree mismatch")
        else:
            require(ledger["final_key_tree_sha256"] is None, "premature final key hash")
        return prospective
    except (campaign.ProtocolError, KeyError, TypeError, ValueError) as exc:
        if isinstance(exc, SummaryError):
            raise
        raise SummaryError("malformed or inconsistent adjudication evidence") from exc


def check_key_guards(root):
    """Use existing key/alignment/leak/hygiene guards; never weaken them for a proposal."""
    keys = campaign.confined(root, "benchmark/keys")
    fixtures = campaign.confined(root, "benchmark/fixtures")
    checks = score.check_keys(keys, fixtures, campaign.confined(root, "benchmark/cwe-policy.json"))
    require(checks and all(r.passed for r in checks), "key validation failed")
    checks = score.check_alignment(keys, fixtures)
    require(checks and all(r.passed for r in checks), "key alignment failed")
    for script in ("leak_lint.py", "hygiene_check.py"):
        done = subprocess.run([sys.executable, "-I", str(Path(__file__).with_name(script)), str(fixtures)],
                              capture_output=True, stdin=subprocess.DEVNULL, timeout=60, check=False)
        require(done.returncode == 0, "fixture hygiene/leak guard failed")


def apply_adjudication(ledger, protocol, root, *, initial_bytes=None, ledger_path=None):
    """Guard key edits and optional ledger persistence together; roll back only our bytes."""
    require(ledger["status"] == "draft", "adjudication is already applied or frozen")
    proposed = validate_adjudication(ledger, protocol, root, initial_bytes=initial_bytes, require_reviewed=True)
    originals = {name: campaign.bounded_bytes(campaign.confined(root, name)) for name in proposed}
    ledger_before = None
    if ledger_path is not None:
        ledger_path = campaign.confined(root, Path(ledger_path).relative_to(root).as_posix())
        ledger_before = campaign.bounded_bytes(ledger_path)
        require(campaign.read_json(ledger_path) == ledger, "adjudication ledger changed")
    result = copy.deepcopy(ledger)
    result["status"] = "reviewed"
    for proposal in result["proposals"]:
        if proposal["confirmation"]["disposition"] == "accepted":
            proposal["after_key_sha256"] = campaign.sha256(proposed[proposal["key_path"]])
    written = []
    try:
        for name, data in proposed.items():
            if data != originals[name]:
                require(campaign.bounded_bytes(campaign.confined(root, name)) == originals[name], "key changed during application")
                campaign.write_atomic(campaign.confined(root, name), data)
                written.append(name)
        check_key_guards(root)
        validate_adjudication(result, protocol, root, initial_bytes=initial_bytes or originals, require_reviewed=True)
        if ledger_path is not None:
            require(campaign.bounded_bytes(ledger_path) == ledger_before, "adjudication ledger changed")
            campaign.write_atomic(ledger_path, result)
    except Exception:
        for name in written:
            path = campaign.confined(root, name)
            if campaign.bounded_bytes(path) == proposed[name]:
                campaign.write_atomic(path, originals[name])
        if ledger_path is not None and campaign.bounded_bytes(ledger_path) == campaign.canonical(result):
            campaign.write_atomic(ledger_path, ledger_before)
        raise
    return result


def freeze_adjudication(ledger, protocol, root, *, initial_bytes=None, dry_run=False):
    """The final tree is frozen only after every review and existing guard passes."""
    require(ledger["status"] == "reviewed", "only a reviewed, unfrozen ledger is ready to freeze")
    validate_adjudication(ledger, protocol, root, initial_bytes=initial_bytes, require_reviewed=True)
    check_key_guards(root)
    result = copy.deepcopy(ledger)
    result.update(status="frozen", final_key_tree_sha256=campaign.key_tree_hash(campaign.confined(root, "benchmark/keys")))
    return result


def load_scoring_keys(protocol, root, original=False):
    """Bound and validate the explicit pinned inventory before scorer use."""
    if original:
        raw = initial_key_bytes(protocol, root)
        return {p["fixture"]: json.loads(raw[p["key_path"]]) for p in protocol["ordered_fixtures"]}
    for p in protocol["ordered_fixtures"]:
        campaign.read_json(campaign.confined(root, p["key_path"]))
    campaign.key_tree_hash(campaign.confined(root, "benchmark/keys"))
    return score.load_keys(campaign.confined(root, "benchmark/keys"))


def snapshot_context(protocol, root, index_path):
    """Retained raw outputs are pinned to the original protocol, even after key correction."""
    index = campaign.load_campaign_index(index_path, protocol)
    require(index["protocol_freeze_commit"] == campaign.committed_file(root, "benchmark/baseline-protocol.json"), "protocol commit drift")
    attempts = load_attempts(protocol, index, root)
    campaign.verify_freeze_order(root, index["protocol_freeze_commit"], [a["manifest"] for a in attempts])
    return index, attempts


def preserve_pre_snapshot(protocol, root, index, attempts):
    """Recompute the original score set and compare committed bytes before final scoring."""
    path = campaign.confined(root, "benchmark/results/pre-adjudication.json")
    campaign.committed_file(root, "benchmark/results/pre-adjudication.json")
    original = build_summary(protocol, index, attempts, load_scoring_keys(protocol, root, original=True), stage="pre")
    require(campaign.bounded_bytes(path) == campaign.canonical(original), "pre-adjudication snapshot changed")
    return campaign.sha256(campaign.bounded_bytes(path))


def main(argv=None):
    """Generate/check snapshots or perform explicitly selected review/freeze operations."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", choices=("pilot", "pre", "final"))
    parser.add_argument("--protocol", default="benchmark/baseline-protocol.json")
    parser.add_argument("--pilot-root", default="benchmark/results/raw/pilot")
    parser.add_argument("--index", default="benchmark/results/raw/baseline/campaign-index.json")
    parser.add_argument("--keys", default="benchmark/keys")
    parser.add_argument("--adjudication", default="benchmark/adjudication.json")
    parser.add_argument("--json-out")
    parser.add_argument("--markdown-out")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--check-adjudication")
    parser.add_argument("--apply-adjudication", action="store_true")
    parser.add_argument("--ready-to-freeze", action="store_true")
    parser.add_argument("--freeze-adjudication", action="store_true")
    args = parser.parse_args(argv)
    root = campaign.REPO_ROOT
    try:
        require(args.keys == "benchmark/keys", "key root must match the pinned inventory")
        require(sum(bool(v) for v in (args.stage, args.check_adjudication, args.apply_adjudication, args.freeze_adjudication)) == 1,
                "select exactly one summary or adjudication operation")
        if args.apply_adjudication:
            require(not (args.json_out or args.markdown_out or args.check or args.ready_to_freeze),
                    "apply writes only the adjudication ledger and keys")
        if args.stage == "pilot":
            require(args.pilot_root == "benchmark/results/raw/pilot", "pilot root is fixed")
            result = build_pilot_summary(root, args.pilot_root)
        else:
            protocol_path = campaign.confined(root, args.protocol)
            protocol = campaign.load_protocol(protocol_path)
            require(campaign.bounded_bytes(protocol_path) == campaign.canonical(protocol), "noncanonical protocol")
            index, attempts = snapshot_context(protocol, root, campaign.confined(root, args.index))
            if args.stage == "pre":
                require(campaign.key_tree_hash(campaign.confined(root, args.keys)) == protocol["initial_key_tree_sha256"], "pre snapshot needs original keys")
                result = build_summary(protocol, index, attempts, load_scoring_keys(protocol, root), stage="pre")
            else:
                pre_hash = preserve_pre_snapshot(protocol, root, index, attempts)
                ledger_path = campaign.confined(root, args.check_adjudication or args.adjudication)
                ledger = campaign.read_json(ledger_path)
                validate_adjudication(ledger, protocol, root)
                if args.apply_adjudication:
                    result = apply_adjudication(ledger, protocol, root, ledger_path=ledger_path)
                elif args.ready_to_freeze or args.freeze_adjudication:
                    result = freeze_adjudication(ledger, protocol, root)
                    if args.freeze_adjudication:
                        campaign.write_atomic(ledger_path, result)
                elif args.check_adjudication:
                    result = dict(valid=True, status=ledger["status"], proposals=len(ledger["proposals"]))
                else:
                    require(ledger["status"] == "frozen", "final summary requires frozen adjudication")
                    require(campaign.bounded_bytes(ledger_path) == campaign.canonical(ledger), "noncanonical frozen adjudication")
                    commit = campaign.committed_file(root, args.adjudication)
                    for pin in protocol["ordered_fixtures"]:
                        campaign.committed_file(root, pin["key_path"])
                    result = build_summary(protocol, index, attempts, load_scoring_keys(protocol, root), stage="final",
                        adjudication=ledger, key_freeze_commit=commit, pre_adjudication_sha256=pre_hash)
        outputs = []
        if args.json_out:
            outputs.append((args.json_out, campaign.canonical(result)))
        if args.markdown_out:
            require(args.stage in ("pre", "final"), "only score snapshots render Markdown")
            outputs.append((args.markdown_out, render_results(result).encode()))
        for name, data in outputs:
            path = campaign.confined(root, name)
            require(name.startswith("benchmark/") and not name.startswith(("benchmark/keys/", "benchmark/fixtures/", "benchmark/results/raw/")), "unsafe publication output")
            if args.check:
                require(campaign.bounded_bytes(path) == data, "generated artifact differs from retained bytes")
            else:
                require(not path.exists() or campaign.bounded_bytes(path) == data or name == "benchmark/RESULTS.md",
                        "immutable snapshot already exists with different bytes")
                campaign.write_atomic(path, data)
        print(campaign.canonical(result).decode(), end="")
        return 0
    except (SummaryError, campaign.ProtocolError, score.ScoreError, OSError, ValueError, KeyError, TypeError) as exc:
        print(f"error: {exc if isinstance(exc, (SummaryError, campaign.ProtocolError)) else 'summary input check failed'}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
