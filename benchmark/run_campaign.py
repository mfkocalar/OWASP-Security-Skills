#!/usr/bin/env python3
"""Pinned, append-only baseline campaigns. Stdlib only; raw evidence stays private."""
from __future__ import annotations

import argparse
import contextlib
import datetime
import hashlib
import importlib.util
import io
import json
import math
import os
import re
import sys
import tempfile
from decimal import Decimal, ROUND_CEILING
from pathlib import Path, PurePosixPath

sys.dont_write_bytecode = True
REPO_ROOT = Path(__file__).resolve().parents[1]
MAX_JSON_BYTES = 5_000_000
PROTOCOL_FIELDS = ("protocol_version status pilot_summary_sha256 baseline_sha runner_commit runner_sha256 "
    "wrapper_sha256 cli_version_full model_requested model_resolved k primary_tolerance tolerance_sweep "
    "ordered_fixtures initial_key_tree_sha256 per_run_cap_usd cap_rounding_usd accepted_target invalid_reserve "
    "max_attempts total_ceiling_usd pilot_output_root baseline_output_root").split()
PIN_FIELDS = "fixture split fixture_sha256 key_path key_sha256".split()
INDEX_FIELDS = "campaign_index_version campaign_id protocol_sha256 protocol_freeze_commit events".split()
EVENT_FIELDS = ("sequence fixture run_id manifest_path manifest_sha256 run_record_path run_record_sha256 "
                "valid invalid_reasons accepted_ordinal actual_cost_usd budget_debit_usd").split()
SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,180}\Z")
BASELINE_SHA = "5c7f05e6b3f06269ab211364ac181c0ec7c38476"
PILOT_FIXTURES = ("orders-api.py", "storefront-deployment.yaml", "agent-tool-runner.py")
PILOT_FIELDS = ("pilot_summary_version status maximum_authorized_usd per_attempt_cap_usd model_requested "
    "model_resolved cli_version_full attempts highest_valid_cost_usd per_run_cap_usd cap_rounding_usd "
    "invalid_reserve total_ceiling_usd").split()
PILOT_REVISION = "pilot-authorization-revision.json"
PILOT_V2_FIELDS = "authorization_revision_sha256 excluded_invalid_attempts actual_total_cost_usd".split()


class ProtocolError(ValueError):
    """Malformed or inconsistent evidence must never authorize a launch."""


def load_sibling(name, filename):
    """Load local stdlib tooling in isolated Python mode as well as in tests."""
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(filename))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


runner = load_sibling("campaign_runner", "run_headless.py")
score = runner.score


def require(condition, message):
    """Use fixed diagnostics: untrusted artifact values never reach error output."""
    if not condition:
        raise ProtocolError(message)


def closed(doc, fields, label):
    """Reject omitted and unknown fields before interpreting a document."""
    require(isinstance(doc, dict) and set(doc) == set(fields), f"invalid {label} fields")


def canonical(doc):
    """Stable JSON bytes are the sole serialization used for hashes and outputs."""
    return (json.dumps(doc, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")


def sha256(data):
    """Hash bytes, never a re-serialized approximation of retained artifacts."""
    return hashlib.sha256(data).hexdigest()


def bounded_bytes(path):
    """Reject symlink leaves and bound reads even if the file grows during reading."""
    path = Path(path)
    try:
        require(not path.is_symlink() and path.is_file(), "not a regular input file")
        with path.open("rb") as handle:
            data = handle.read(MAX_JSON_BYTES + 1)
        require(len(data) <= MAX_JSON_BYTES, "input exceeds byte limit")
        return data
    except OSError as exc:
        raise ProtocolError("cannot read input") from exc


def read_json(path):
    """Reject duplicates, NaN, infinity, excess nesting and malformed UTF-8."""
    try:
        data = json.loads(bounded_bytes(path), object_pairs_hook=score._no_dupes,
                          parse_constant=score._no_const)
        json.dumps(data, allow_nan=False)  # also rejects overflowed numeric literals such as 1e999
        return data
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise ProtocolError("invalid JSON input") from exc


def relative_path(value):
    """Accept only canonical relative POSIX paths without traversal or controls."""
    require(isinstance(value, str) and value != "" and "\\" not in value, "invalid relative path")
    parts = value.split("/")
    require(all(SAFE_NAME.fullmatch(p) and p not in (".", "..") for p in parts), "unsafe relative path")
    return PurePosixPath(value)


def confined(root, relative):
    """Check every component, not only the leaf, before accessing private evidence."""
    relative_path(relative)
    root = Path(root).resolve()
    path = root
    for part in PurePosixPath(relative).parts:
        path /= part
        require(not path.is_symlink(), "symlink input/output is forbidden")
    require(path.resolve().is_relative_to(root), "path escapes configured root")
    return path


def write_atomic(path, data):
    """Canonical sibling-temp replacement; never follow an output symlink."""
    path = Path(path)
    require(not path.is_symlink(), "symlink output is forbidden")
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = data if isinstance(data, bytes) else canonical(data)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def valid_hash(value, length=64):
    """Hashes are canonical lowercase hex strings, never Git revision expressions."""
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{%d}" % length, value) is not None


def money(value, positive=False):
    """Reject bool, non-finite, negative and otherwise unusable dollar values."""
    require(type(value) in (int, float) and (type(value) is int or math.isfinite(value)) and
            (value > 0 if positive else value >= 0), "invalid money amount")
    return value


def exact_model(value):
    """Campaigns require explicit model IDs; moving aliases are never reproducible."""
    require(isinstance(value, str) and re.fullmatch(r"claude-[a-z0-9]+(?:-[a-z0-9]+)+", value)
            and not value.endswith("-latest"), "an exact non-alias model ID is required")
    return value


def validate_protocol(doc):
    """Validate the closed protocol and its arithmetic before consulting the runner."""
    closed(doc, PROTOCOL_FIELDS, "protocol")
    require(type(doc["protocol_version"]) is int and doc["protocol_version"] == 1, "invalid protocol version")
    require(doc["status"] == "frozen", "protocol must be frozen")
    for name in ("baseline_sha", "runner_commit"):
        require(valid_hash(doc[name], 40), "invalid commit pin")
    for name in ("pilot_summary_sha256", "runner_sha256", "wrapper_sha256", "initial_key_tree_sha256"):
        require(valid_hash(doc[name]), "invalid hash pin")
    exact_model(doc["model_requested"])
    require(doc["model_resolved"] == doc["model_requested"], "requested/resolved model mismatch")
    require(isinstance(doc["cli_version_full"], str) and doc["cli_version_full"].strip(), "missing CLI version")
    for name in ("k", "accepted_target", "max_attempts", "invalid_reserve", "primary_tolerance"):
        require(type(doc[name]) is int and doc[name] >= (1 if name in ("k", "accepted_target", "max_attempts") else 0),
                "invalid protocol count")
    sweep = doc["tolerance_sweep"]
    require(isinstance(sweep, list) and sweep and all(type(t) is int and t >= 0 for t in sweep)
            and sweep == sorted(set(sweep)) and doc["primary_tolerance"] in sweep, "invalid tolerance sweep")
    pins = doc["ordered_fixtures"]
    require(isinstance(pins, list) and pins, "empty fixture inventory")
    names = set()
    for pin in pins:
        closed(pin, PIN_FIELDS, "fixture pin")
        require(isinstance(pin["fixture"], str) and SAFE_NAME.fullmatch(pin["fixture"]), "invalid fixture name")
        require(pin["fixture"] not in names and pin["split"] in ("dev", "holdout"), "duplicate or invalid fixture")
        names.add(pin["fixture"])
        require(pin["key_path"] == f"benchmark/keys/{pin['split']}/{pin['fixture']}.json", "invalid key path")
        require(valid_hash(pin["fixture_sha256"]) and valid_hash(pin["key_sha256"]), "invalid fixture/key hash")
    require(doc["accepted_target"] == len(pins) * doc["k"], "accepted target mismatch")
    require(doc["max_attempts"] == doc["accepted_target"] + doc["invalid_reserve"], "attempt limit mismatch")
    for name in ("per_run_cap_usd", "cap_rounding_usd", "total_ceiling_usd"):
        money(doc[name], positive=True)
    require(Decimal(str(doc["total_ceiling_usd"])) == Decimal(doc["max_attempts"]) * Decimal(str(doc["per_run_cap_usd"])),
            "campaign ceiling mismatch")
    for name in ("pilot_output_root", "baseline_output_root"):
        relative_path(doc[name])
        require(doc[name].startswith("benchmark/results/raw/"), "raw root must be private")
    pilot, baseline = map(PurePosixPath, (doc["pilot_output_root"], doc["baseline_output_root"]))
    require(not pilot.is_relative_to(baseline) and not baseline.is_relative_to(pilot), "pilot/baseline roots overlap")
    return doc


def load_protocol(path):
    """Load and validate before any potentially paid operation."""
    return validate_protocol(read_json(path))


def key_tree_hash(keys_root, overrides=None):
    """SHA256(sorted UTF-8 path + NUL + lowercase file SHA256 + LF), including metadata."""
    root = Path(keys_root)
    require(root.is_dir() and not root.is_symlink(), "missing key tree")
    hashes = []
    for path in sorted(root.rglob("*")):
        require(not path.is_symlink(), "symlink in key tree")
        if path.is_file() and path.suffix == ".json":
            name = path.relative_to(root).as_posix()
            data = overrides[name] if overrides and name in overrides else bounded_bytes(path)
            hashes.append(name.encode() + b"\0" + sha256(data).encode() + b"\n")
    require(bool(hashes), "empty key tree")
    return sha256(b"".join(hashes))


def load_campaign_index(path, protocol):
    """A campaign index is explicit; never discover runs from a shared raw parent."""
    doc = read_json(path)
    closed(doc, INDEX_FIELDS, "campaign index")
    require(type(doc["campaign_index_version"]) is int and doc["campaign_index_version"] == 1, "invalid index version")
    require(doc["campaign_id"] == "baseline" and isinstance(doc["events"], list), "invalid campaign index")
    require(doc["protocol_sha256"] == sha256(canonical(protocol)), "index protocol hash mismatch")
    require(valid_hash(doc["protocol_freeze_commit"], 40), "missing protocol freeze commit")
    return doc


def read_pair(protocol, manifest_path, root):
    """Join only siblings inside the baseline root; compare identities and raw byte hashes."""
    try:
        rel = Path(manifest_path).relative_to(Path(root)).as_posix() if Path(manifest_path).is_absolute() else str(manifest_path)
    except ValueError as exc:
        raise ProtocolError("manifest outside repository") from exc
    path = confined(root, rel)
    base = confined(root, protocol["baseline_output_root"])
    require(path.is_relative_to(base) and path.name == "manifest.json", "manifest outside baseline")
    require(path.parent.parent == base / "project", "unexpected run directory layout")
    manifest = read_json(path)
    record_path = path.with_name("run-record.json")
    record = read_json(record_path)
    closed(manifest, runner.MANIFEST_FIELDS, "manifest")
    closed(record, (*score.RUN_RECORD_FIELDS, "canary_quotes"), "run record")
    require(manifest["manifest_version"] == runner.MANIFEST_VERSION and
            record["run_record_version"] == runner.MODEL_RUN_RECORD_VERSION, "artifact version mismatch")
    require(manifest["run_id"] == record["run_id"] == path.parent.name, "run ID mismatch")
    require(SAFE_NAME.fullmatch(manifest["run_id"]) is not None, "invalid run ID")
    pins = {p["fixture"]: p for p in protocol["ordered_fixtures"]}
    require(isinstance(manifest["fixture"], str) and manifest["fixture"] in pins and manifest["fixture"] == record["fixture"], "fixture mismatch")
    pin = pins[manifest["fixture"]]
    for field, expected in (("sha", protocol["baseline_sha"]), ("fixture_sha256", pin["fixture_sha256"]),
                            ("split", pin["split"]), ("wrapper_sha256", protocol["wrapper_sha256"]),
                            ("claude_version", protocol["cli_version_full"]),
                            ("model_requested", protocol["model_requested"])):
        require(manifest[field] == expected, "manifest pin mismatch")
    require(record["model"] == protocol["model_requested"] and record["arm"] == "model" and
            manifest["mode"] == record["mode"] == "project" and manifest["model_is_alias"] is False, "run mode/model mismatch")
    require(type(manifest["valid"]) is bool and manifest["valid"] == record["valid"], "validity mismatch")
    require(manifest["invalid_reasons"] == record["invalid_reasons"] and
            isinstance(record["invalid_reasons"], list), "reason mismatch")
    if record["valid"]:
        require(manifest["model_resolved"] == protocol["model_resolved"], "resolved model mismatch")
        require(not record["invalid_reasons"] and score.validate_findings(record["findings"]) is None,
                "invalid accepted findings")
    else:
        require(record["findings"] is None and bool(record["invalid_reasons"]), "invalid attempt has findings/no reason")
    for reason in record["invalid_reasons"]:
        require(isinstance(reason, str) and 0 < len(reason) <= 1000 and
                reason.startswith(runner.INVALID_PREFIXES), "invalid reason taxonomy")
    cost = manifest["total_cost_usd"]
    if cost is not None:
        money(cost)
    return manifest, record, dict(manifest_path=rel, manifest_sha256=sha256(bounded_bytes(path)),
        run_record_path=record_path.relative_to(root).as_posix(), run_record_sha256=sha256(bounded_bytes(record_path)))


def next_fixture(protocol, state):
    """Only the first fixture lacking its accepted count can run next."""
    return next((p["fixture"] for p in protocol["ordered_fixtures"]
                 if state["accepted"][p["fixture"]] < protocol["k"]), None)


def rebuild_campaign_state(protocol, index, root):
    """Re-derive counts from validated siblings and reject altered or reordered events."""
    validate_protocol(protocol)
    closed(index, INDEX_FIELDS, "campaign index")
    require(type(index["campaign_index_version"]) is int and index["campaign_index_version"] == 1 and
            index["campaign_id"] == "baseline" and valid_hash(index["protocol_freeze_commit"], 40), "invalid campaign identity")
    require(index["protocol_sha256"] == sha256(canonical(protocol)), "index protocol hash mismatch")
    require(isinstance(index["events"], list), "invalid event list")
    state = {"accepted": {p["fixture"]: 0 for p in protocol["ordered_fixtures"]}, "invalid": 0,
             "attempts": 0, "debit": 0.0, "records": [], "manifests": []}
    seen = set()
    for event in index["events"]:
        require(may_launch(protocol, state)[0], "event exceeds campaign limits")
        closed(event, EVENT_FIELDS, "event")
        require(type(event["valid"]) is bool and (event["accepted_ordinal"] is None or
                type(event["accepted_ordinal"]) is int), "invalid event scalar types")
        require(isinstance(event["run_id"], str) and isinstance(event["fixture"], str), "invalid event identity types")
        money(event["budget_debit_usd"])
        if event["actual_cost_usd"] is not None:
            money(event["actual_cost_usd"])
        require(event["sequence"] == state["attempts"] + 1 and type(event["sequence"]) is int, "sequence mismatch")
        require(event["run_id"] not in seen and event["fixture"] == next_fixture(protocol, state), "duplicate or out-of-order attempt")
        manifest, record, paths = read_pair(protocol, event["manifest_path"], root)
        require(all(event[k] == v for k, v in paths.items()), "artifact hash/path mismatch")
        require(all(event[k] == record[k] for k in ("fixture", "run_id", "valid", "invalid_reasons")), "event identity mismatch")
        ordinal = state["accepted"][record["fixture"]] + 1 if record["valid"] else None
        cost = manifest["total_cost_usd"]
        debit = protocol["per_run_cap_usd"] if cost is None else cost
        require(event["accepted_ordinal"] == ordinal and event["actual_cost_usd"] == cost and event["budget_debit_usd"] == debit,
                "event accounting mismatch")
        seen.add(record["run_id"])
        state["attempts"] += 1
        state["invalid"] += not record["valid"]
        state["debit"] = float(Decimal(str(state["debit"])) + Decimal(str(debit)))
        state["accepted"][record["fixture"]] += record["valid"]
        state["records"].append(record)
        state["manifests"].append(manifest)
    return state


def append_attempt(protocol, index, manifest_path, root):
    """Append exactly one validated attempt; a failed join never mutates the ledger."""
    state = rebuild_campaign_state(protocol, index, root)
    manifest, record, paths = read_pair(protocol, manifest_path, root)
    require(record["fixture"] == next_fixture(protocol, state), "attempt belongs to wrong fixture")
    cost = manifest["total_cost_usd"]
    event = dict(sequence=state["attempts"] + 1, fixture=record["fixture"], run_id=record["run_id"],
        **paths, valid=record["valid"], invalid_reasons=record["invalid_reasons"],
        accepted_ordinal=state["accepted"][record["fixture"]] + 1 if record["valid"] else None,
        actual_cost_usd=cost, budget_debit_usd=protocol["per_run_cap_usd"] if cost is None else cost)
    candidate = dict(index, events=[*index["events"], event])
    rebuild_campaign_state(protocol, candidate, root)
    index["events"].append(event)
    return event


def may_launch(protocol, state):
    """Reserve one full cap before launch; unknown actual cost has already been debited."""
    if next_fixture(protocol, state) is None:
        return False, "complete"
    if state["invalid"] >= protocol["invalid_reserve"]:
        return False, "invalid-reserve-exhausted"
    if state["attempts"] >= protocol["max_attempts"]:
        return False, "attempt-limit-exhausted"
    if Decimal(str(state["debit"])) + Decimal(str(protocol["per_run_cap_usd"])) > Decimal(str(protocol["total_ceiling_usd"])):
        return False, "campaign-budget-exhausted"
    return True, None


def git_value(root, *args, binary=False):
    """Read Git with list argv and fail closed on missing history."""
    done = runner._git(root, *args, text=not binary)
    require(done.returncode == 0, "Git provenance is unavailable")
    return done.stdout if binary else done.stdout.strip()


def committed_file(root, relative):
    """Return the reachable last-change commit only when working bytes equal HEAD."""
    path = confined(root, relative)
    data = bounded_bytes(path)
    require(data == git_value(root, "show", f"HEAD:{relative}", binary=True), "uncommitted pin input")
    commit = git_value(root, "log", "-1", "--format=%H", "--", relative)
    require(valid_hash(commit, 40), "missing pin commit")
    return commit


def fixture_pins(root):
    """Inventory fixture/key pairs deterministically, without importing fixture code."""
    pins = []
    for split in ("dev", "holdout"):
        directory = confined(root, f"benchmark/fixtures/{split}")
        for path in sorted(directory.iterdir()):
            if not path.is_file():
                continue
            require(SAFE_NAME.fullmatch(path.name), "invalid fixture name")
            key_rel = f"benchmark/keys/{split}/{path.name}.json"
            key_path = confined(root, key_rel)
            key = read_json(key_path)
            fixture_hash = sha256(bounded_bytes(path))
            require(key.get("fixture") == path.name and key.get("split") == split and
                    key.get("fixture_sha256") == fixture_hash, "fixture/key identity mismatch")
            pins.append(dict(fixture=path.name, split=split, fixture_sha256=fixture_hash,
                             key_path=key_rel, key_sha256=sha256(bounded_bytes(key_path))))
    require(pins, "empty fixture inventory")
    return pins


def runtime_pins(protocol, root, claude_bin):
    """Observe every frozen input afresh immediately before each launch."""
    runner.validate_sha(root, protocol["baseline_sha"])
    runner_rel = "benchmark/run_headless.py"
    return dict(baseline_sha=protocol["baseline_sha"], runner_commit=committed_file(root, runner_rel),
        runner_sha256=sha256(bounded_bytes(confined(root, runner_rel))),
        wrapper_sha256=sha256(bounded_bytes(confined(root, "benchmark/prompts/harness-wrapper.md"))),
        cli_version_full=runner.claude_version(claude_bin), model_requested=exact_model(protocol["model_requested"]),
        model_resolved=protocol["model_resolved"], ordered_fixtures=fixture_pins(root),
        initial_key_tree_sha256=key_tree_hash(confined(root, "benchmark/keys")))


def preflight(protocol, root, claude_bin="claude"):
    """No mismatch can reach the paid-attempt primitive."""
    validate_protocol(protocol)
    facts = runtime_pins(protocol, root, claude_bin)
    for field, value in facts.items():
        require(value == protocol[field], f"frozen pin mismatch: {field}")
    require(set(facts) == {"baseline_sha", "runner_commit", "runner_sha256", "wrapper_sha256",
            "cli_version_full", "model_requested", "model_resolved", "ordered_fixtures", "initial_key_tree_sha256"},
            "incomplete runtime pin observation")
    return facts


def invoke_runner(argv):
    """One paid primitive only; capture its tiny result, never the private stream."""
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        code = runner.main(argv)
    lines = output.getvalue().splitlines()
    require(code in (0, 1) and lines, "runner did not produce retained evidence; inspect before retrying")
    try:
        result = json.loads(lines[-1])
        require(isinstance(result, dict) and isinstance(result.get("run_dir"), str), "missing retained run path")
        return Path(result["run_dir"]) / "manifest.json"
    except (ValueError, KeyError) as exc:
        raise ProtocolError("runner result is malformed; inspect before retrying") from exc


def run_attempt(protocol, index, root, claude_bin="claude", *, protocol_path=None):
    """Launch only after pin/budget checks; accept only after sibling verification."""
    state = rebuild_campaign_state(protocol, index, root)
    preflight(protocol, root, claude_bin)
    allowed, reason = may_launch(protocol, state)
    require(allowed, reason or "launch refused")
    fixture = next_fixture(protocol, state)
    pin = next(p for p in protocol["ordered_fixtures"] if p["fixture"] == fixture)
    if protocol_path is not None:
        path = confined(root, protocol_path)
        observed = load_protocol(path)
        data = bounded_bytes(path)
        require(data == canonical(observed) and observed == protocol and
                sha256(data) == index["protocol_sha256"], "frozen protocol bytes changed")
        require(committed_file(root, protocol_path) == index["protocol_freeze_commit"],
                "protocol freeze commit changed")
    path = invoke_runner(["--repo", str(root), "--sha", protocol["baseline_sha"],
        "--fixture", str(confined(root, f"benchmark/fixtures/{pin['split']}/{fixture}")),
        "--model", protocol["model_requested"], "--max-budget-usd", str(protocol["per_run_cap_usd"]),
        "--claude-bin", claude_bin, "--out", str(confined(root, protocol["baseline_output_root"])), "--mode", "project"])
    return append_attempt(protocol, index, path, root)


def recover_unindexed(protocol, index, root):
    """Reconcile a single interrupted index write; ambiguous/missing evidence halts."""
    base = confined(root, protocol["baseline_output_root"]) / "project"
    if not base.exists():
        return False
    known = {e["run_id"] for e in index["events"]}
    extras = [p for p in base.iterdir() if p.name not in known]
    require(len(extras) <= 1, "multiple unindexed attempts; manual reconciliation required")
    if extras:
        require(extras[0].is_dir() and not extras[0].is_symlink(), "invalid unindexed run directory")
        append_attempt(protocol, index, extras[0] / "manifest.json", root)
        return True
    return False


def validate_pilot_selection(model, cli_version, consent, dry_run=False):
    """Consent is exact, has no default, and is separate from general phase approval."""
    exact_model(model)
    require(isinstance(cli_version, str) and runner.claude_version_token(cli_version) is not None, "full consent-time CLI output required")
    require(dry_run or consent == f"authorize pilot model {model} ceiling USD 1.50", "exact pilot model and USD 1.50 consent required")
    return model


def prospective_key_set(keys_root, tolerance):
    """The dry-run and real freeze share the exact same prospective bytes."""
    doc = read_json(Path(keys_root) / "key-set.json")
    require(not score._key_set_problems(doc), "invalid key-set metadata")
    doc.update(tolerance=tolerance, tolerance_status="frozen",
               note=f"Frozen primary line tolerance {tolerance}; sensitivity 0,3,5,10 is diagnostic only.")
    return canonical(doc)


def pilot_limits(costs):
    """Decimal ceiling avoids a float rounding accident changing the approved budget."""
    for cost in costs:
        money(cost)
    cap = (max(Decimal(str(c)) for c in costs) * Decimal("1.5") / Decimal("0.10")).to_integral_value(rounding=ROUND_CEILING) * Decimal("0.10")
    require(cap > 0, "zero-cost pilot cannot establish a positive cap")
    return float(cap), float(cap * 54)


def validate_pilot_summary(doc):
    """Pilot artifacts are cost-only, exactly three, and never baseline observations."""
    revised = isinstance(doc, dict) and doc.get("pilot_summary_version") == 2
    closed(doc, PILOT_FIELDS + (PILOT_V2_FIELDS if revised else []), "pilot summary")
    require(type(doc["pilot_summary_version"]) is int and doc["pilot_summary_version"] in (1, 2) and
            doc["status"] == "cost-only-excluded-from-baseline", "invalid pilot status")
    validate_pilot_selection(doc["model_requested"], doc["cli_version_full"], None, dry_run=True)
    require(doc["model_requested"] == doc["model_resolved"], "pilot model mismatch")
    cap_limit, total_limit = money(doc["per_attempt_cap_usd"], True), money(doc["maximum_authorized_usd"], True)
    require((revised or (total_limit == 1.5 and cap_limit == 0.5)) and cap_limit <= total_limit and
            doc["cap_rounding_usd"] == 0.1 and doc["invalid_reserve"] == 9, "pilot limit mismatch")
    excluded = doc["excluded_invalid_attempts"] if revised else []
    if revised:
        require(valid_hash(doc["authorization_revision_sha256"]), "invalid revision hash")
        validate_pilot_exclusions(excluded)
    attempts = doc["attempts"]
    require(isinstance(attempts, list) and len(attempts) == 3, "pilot needs exactly three attempts")
    for attempt in attempts:
        closed(attempt, "fixture run_id manifest_path manifest_sha256 actual_cost_usd".split(), "pilot attempt")
        require(valid_hash(attempt["manifest_sha256"]), "invalid pilot manifest hash")
        relative_path(attempt["manifest_path"])
        require(SAFE_NAME.fullmatch(attempt["run_id"]), "invalid pilot run ID")
        money(attempt["actual_cost_usd"])
        require(attempt["actual_cost_usd"] <= cap_limit, "pilot attempt exceeds cap")
    require([a["fixture"] for a in attempts] == list(PILOT_FIXTURES) and len({a["run_id"] for a in attempts}) == 3,
            "pilot fixture set/order mismatch")
    costs = [a["actual_cost_usd"] for a in attempts]
    require(not {a["run_id"] for a in attempts}.intersection(a["run_id"] for a in excluded), "excluded pilot counted as accepted")
    actual_total = pilot_total(costs, excluded)
    if revised:
        money(doc["actual_total_cost_usd"])
        require(doc["actual_total_cost_usd"] == actual_total, "pilot total omits retained cost")
    cap, ceiling = pilot_limits(costs)
    require(actual_total <= total_limit and doc["highest_valid_cost_usd"] == max(costs) and
            doc["per_run_cap_usd"] == cap and doc["total_ceiling_usd"] == ceiling, "pilot calculation mismatch")
    return doc


def pilot_total(valid_costs, excluded):
    """Include every retained known invalid charge without binary rounding drift."""
    return float(sum((Decimal(str(c)) for c in [*valid_costs, *(e["actual_cost_usd"] for e in excluded)]), Decimal(0)))


def validate_pilot_exclusions(entries):
    """Only explicitly recorded budget-invalid attempts can be replaced."""
    require(isinstance(entries, list) and 0 < len(entries) <= 3, "invalid pilot exclusion list")
    for entry in entries:
        closed(entry, "fixture run_id manifest_path manifest_sha256 run_record_path run_record_sha256 actual_cost_usd invalid_reasons".split(), "excluded pilot")
        require(entry["fixture"] in PILOT_FIXTURES and isinstance(entry["run_id"], str) and SAFE_NAME.fullmatch(entry["run_id"]), "invalid excluded pilot identity")
        for field in ("manifest_sha256", "run_record_sha256"):
            require(valid_hash(entry[field]), "invalid excluded pilot hash")
        for field in ("manifest_path", "run_record_path"):
            relative_path(entry[field])
        money(entry["actual_cost_usd"])
        require(entry["invalid_reasons"] == ["result:error_max_budget_usd", "result:is-error"], "only reviewed budget failures may be excluded")
    require(len({e["run_id"] for e in entries}) == len(entries), "duplicate excluded pilot")


def load_pilot_revision(root, pilot_root, selection):
    """Validate the immutable original selection and exact failed evidence against explicit revised authorization."""
    path = confined(root, pilot_root + "/" + PILOT_REVISION)
    if not path.exists():
        return None
    revision = read_json(path)
    closed(revision, ("revision_version model cli_version_full previous_selection_sha256 consent override_instruction "
        "maximum_authorized_usd per_attempt_cap_usd excluded_invalid_attempts").split(), "pilot revision")
    require(type(revision["revision_version"]) is int and revision["revision_version"] == 1, "invalid pilot revision version")
    require(revision["model"] == selection["model"] and revision["cli_version_full"] == selection["cli_version_full"], "revision changes pilot identity")
    require(revision["previous_selection_sha256"] == sha256(bounded_bytes(confined(root, pilot_root + "/pilot-selection.json"))), "original pilot selection changed")
    total, cap = money(revision["maximum_authorized_usd"], True), money(revision["per_attempt_cap_usd"], True)
    require(cap <= total and revision["consent"] == f"authorize pilot model {selection['model']} ceiling USD {total:.2f}", "revised consent does not match limits")
    instruction = revision["override_instruction"]
    require(isinstance(instruction, str) and 1 <= len(instruction.strip()) <= 2000 and
            not any(ord(c) < 32 for c in instruction), "record the actual user override instruction")
    validate_pilot_exclusions(revision["excluded_invalid_attempts"])
    protocol = dict(selection["pins"], baseline_output_root=pilot_root)
    for entry in revision["excluded_invalid_attempts"]:
        manifest, record, paths = read_pair(protocol, confined(root, entry["manifest_path"]), root)
        expected = dict(fixture=manifest["fixture"], run_id=manifest["run_id"], **paths,
                        actual_cost_usd=manifest["total_cost_usd"], invalid_reasons=record["invalid_reasons"])
        require(not record["valid"] and manifest["model_resolved"] == selection["model"] and entry == expected,
                "excluded pilot evidence changed or is not invalid")
    return revision


def pilot_pairs(root, pilot_root, selection):
    """Inspect only direct pilot attempt directories, never a shared raw parent."""
    base = confined(root, pilot_root)
    revision = load_pilot_revision(root, pilot_root, selection)
    excluded = revision["excluded_invalid_attempts"] if revision else []
    cap = revision["per_attempt_cap_usd"] if revision else 0.5
    total = revision["maximum_authorized_usd"] if revision else 1.5
    project = base / "project"
    if not project.exists():
        return []
    pairs = []
    protocol = dict(selection["pins"], protocol_version=1, status="frozen", pilot_summary_sha256="0" * 64,
        k=1, primary_tolerance=0, tolerance_sweep=[0, 3, 5, 10], per_run_cap_usd=0.5,
        cap_rounding_usd=0.1, accepted_target=len(selection["pins"]["ordered_fixtures"]), invalid_reserve=9,
        max_attempts=len(selection["pins"]["ordered_fixtures"]) + 9,
        total_ceiling_usd=(len(selection["pins"]["ordered_fixtures"]) + 9) * 0.5,
        pilot_output_root="benchmark/results/raw/baseline", baseline_output_root=pilot_root)
    for directory in sorted(project.iterdir()):
        require(directory.is_dir() and not directory.is_symlink(), "unexpected pilot evidence")
        manifest, record, paths = read_pair(protocol, directory / "manifest.json", root)
        if manifest["run_id"] in {e["run_id"] for e in excluded}:
            continue  # Exact failed bytes were validated above; their cost remains in the total.
        require(record["valid"] and manifest["total_cost_usd"] is not None, "invalid or unknown-cost pilot; new decision required")
        require(manifest["fixture"] in PILOT_FIXTURES and manifest["total_cost_usd"] <= cap, "pilot fixture/cap mismatch")
        pairs.append((manifest, record, paths))
    require(len({m["fixture"] for m, _, _ in pairs}) == len(pairs) and len(pairs) <= 3, "duplicate/excess pilot attempts")
    require(pilot_total([m["total_cost_usd"] for m, _, _ in pairs], excluded) <= total, "pilot ceiling exceeded")
    return pairs


def load_pilot_selection(root, pilot_root):
    """Retain the consent-time runtime pins outside the public summary."""
    selection = read_json(confined(root, pilot_root + "/pilot-selection.json"))
    closed(selection, ("model", "cli_version_full", "consent", "pins"), "pilot selection")
    validate_pilot_selection(selection["model"], selection["cli_version_full"], selection["consent"])
    require(selection["pins"].get("model_requested") == selection["model"] and
            selection["pins"].get("cli_version_full") == selection["cli_version_full"], "selection pin mismatch")
    return selection


def verify_freeze_order(root, commit, manifests):
    """The committed protocol must predate every retained baseline attempt."""
    committed_at = int(git_value(root, "show", "-s", "--format=%ct", commit))
    for manifest in manifests:
        try:
            started = datetime.datetime.fromisoformat(manifest["started_utc"].replace("Z", "+00:00"))
            require(started.tzinfo is not None and started.timestamp() >= committed_at, "baseline attempt predates protocol freeze")
        except (ValueError, AttributeError) as exc:
            raise ProtocolError("invalid attempt start time") from exc


def freeze_candidate(root, pilot_path, baseline_sha, k, tolerance, sweep, claude_bin, dry_run):
    """Compute approved candidate bytes without writing or creating baseline evidence."""
    pilot = validate_pilot_summary(read_json(pilot_path))
    pilot_rel = Path(pilot_path).resolve().relative_to(Path(root).resolve()).as_posix()
    committed_file(root, pilot_rel)
    require(k == 3 and tolerance == 0 and sweep == [0, 3, 5, 10], "Phase 14 requires k=3 and exact-line primary")
    require(baseline_sha == BASELINE_SHA, "Phase 11 baseline SHA required")
    proto_seed = dict(baseline_sha=baseline_sha, model_requested=pilot["model_requested"], model_resolved=pilot["model_resolved"])
    pins = runtime_pins(proto_seed, root, claude_bin)
    require(len(pins["ordered_fixtures"]) == 15 and pins["cli_version_full"] == pilot["cli_version_full"], "pilot/runtime mismatch")
    selection = load_pilot_selection(root, "benchmark/results/raw/pilot")
    require(all(pins[f] == selection["pins"][f] for f in pins if f != "initial_key_tree_sha256"), "pilot pins changed")
    pairs = pilot_pairs(root, "benchmark/results/raw/pilot", selection)
    require(len(pairs) == 3, "missing pilot evidence")
    by_id = {m["run_id"]: (m, paths) for m, _, paths in pairs}
    for item in pilot["attempts"]:
        require(item["run_id"] in by_id, "pilot record absent")
        m, paths = by_id[item["run_id"]]
        require(item["manifest_path"] == paths["manifest_path"] and item["manifest_sha256"] == paths["manifest_sha256"] and
                item["actual_cost_usd"] == m["total_cost_usd"], "pilot summary/evidence mismatch")
    revision = load_pilot_revision(root, "benchmark/results/raw/pilot", selection)
    require(bool(revision) == (pilot["pilot_summary_version"] == 2), "pilot revision/summary mismatch")
    if revision:
        require(pilot["authorization_revision_sha256"] == sha256(bounded_bytes(confined(root, "benchmark/results/raw/pilot/" + PILOT_REVISION))) and
                all(pilot[f] == revision[f] for f in ("excluded_invalid_attempts", "maximum_authorized_usd", "per_attempt_cap_usd")),
                "pilot revision provenance mismatch")
    keys_root = confined(root, "benchmark/keys")
    prospective = prospective_key_set(keys_root, tolerance)
    if not dry_run:
        require(bounded_bytes(keys_root / "key-set.json") == prospective, "write prospective frozen key-set bytes before freeze")
    pins["initial_key_tree_sha256"] = key_tree_hash(keys_root, {"key-set.json": prospective})
    protocol = dict(pins, protocol_version=1, status="frozen", pilot_summary_sha256=sha256(bounded_bytes(pilot_path)),
        k=k, primary_tolerance=tolerance, tolerance_sweep=sweep, per_run_cap_usd=pilot["per_run_cap_usd"],
        cap_rounding_usd=0.1, accepted_target=45, invalid_reserve=9, max_attempts=54,
        total_ceiling_usd=pilot["total_ceiling_usd"], pilot_output_root="benchmark/results/raw/pilot",
        baseline_output_root="benchmark/results/raw/baseline")
    return validate_protocol(protocol)


def _pilot(args, root):
    """At most three authorized attempts; an invalid attempt blocks all automatic retries."""
    pilot_root = args.out or "benchmark/results/raw/pilot"
    require(pilot_root == "benchmark/results/raw/pilot", "pilot output root is fixed")
    revision = None
    if args.pilot_revision:
        require(args.pilot_revision == pilot_root + "/" + PILOT_REVISION, "fixed pilot revision path required")
        selection = load_pilot_selection(root, pilot_root)
        revision = load_pilot_revision(root, pilot_root, selection)
        require(revision is not None and args.model == selection["model"] and args.cli_version_full == selection["cli_version_full"] and
                args.consent == revision["consent"], "explicit revised pilot authorization required")
    else:
        validate_pilot_selection(args.model, args.cli_version_full, args.consent, args.dry_run)
        require(not confined(root, pilot_root + "/" + PILOT_REVISION).exists(), "explicit pilot revision flag required")
    cap = revision["per_attempt_cap_usd"] if revision else 0.5
    total = revision["maximum_authorized_usd"] if revision else 1.5
    require(runner.claude_version(args.claude_bin) == args.cli_version_full, "consent-time CLI version changed")
    require(args.max_budget_usd == cap, "pilot per-attempt cap differs from authorization")
    require(args.fixture is None or Path(args.fixture).name in PILOT_FIXTURES, "pilot fixture not authorized")
    if args.dry_run:
        return dict(model=args.model, cli_version_full=args.cli_version_full, maximum_authorized_usd=total,
                    per_attempt_cap_usd=cap, fixtures=[f"benchmark/fixtures/dev/{n}" for n in PILOT_FIXTURES])
    seed = dict(baseline_sha=args.baseline_sha, model_requested=args.model, model_resolved=args.model)
    require(args.baseline_sha == BASELINE_SHA, "pilot baseline SHA mismatch")
    pins = runtime_pins(seed, root, args.claude_bin)
    selection = dict(model=args.model, cli_version_full=args.cli_version_full,
                     consent=selection["consent"] if revision else args.consent, pins=pins)
    selection_path = confined(root, pilot_root + "/pilot-selection.json")
    if selection_path.exists():
        require(load_pilot_selection(root, pilot_root) == selection, "pilot selection/pins changed")
    else:
        require(not selection_path.parent.exists(), "unindexed pilot evidence; inspect before retrying")
        write_atomic(selection_path, selection)
    pairs = pilot_pairs(root, pilot_root, selection)
    seen = {m["fixture"] for m, _, _ in pairs}
    targets = [Path(args.fixture).name] if args.fixture else [n for n in PILOT_FIXTURES if n not in seen]
    for name in targets:
        require(name not in seen, "pilot fixture already attempted; no automatic retry")
        require(runtime_pins(seed, root, args.claude_bin) == pins, "pilot pin drift")
        excluded = revision["excluded_invalid_attempts"] if revision else []
        spent = pilot_total([m["total_cost_usd"] for m, _, _ in pairs], excluded)
        require(Decimal(str(spent)) + Decimal(str(cap)) <= Decimal(str(total)), "insufficient pilot allowance for another cap")
        invoke_runner(["--repo", str(root), "--sha", args.baseline_sha,
            "--fixture", str(confined(root, f"benchmark/fixtures/dev/{name}")), "--model", args.model,
            "--max-budget-usd", str(cap), "--out", str(confined(root, pilot_root)), "--claude-bin", args.claude_bin])
        pairs = pilot_pairs(root, pilot_root, selection)
        seen = {m["fixture"] for m, _, _ in pairs}
    return dict(valid_pilots=len(pairs), complete=len(pairs) == 3)


def parse_args(argv):
    """Public CLI has no model default and keeps paid operations explicit."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("pilot", "freeze", "check", "baseline"))
    parser.add_argument("--protocol", default="benchmark/baseline-protocol.json")
    parser.add_argument("--pilot-summary", default="benchmark/results/pilot-summary.json")
    parser.add_argument("--index", default="benchmark/results/raw/baseline/campaign-index.json")
    parser.add_argument("--fixture")
    parser.add_argument("--model")
    parser.add_argument("--cli-version-full")
    parser.add_argument("--consent")
    parser.add_argument("--pilot-revision")
    parser.add_argument("--max-budget-usd", type=float, default=0.5)
    parser.add_argument("--out")
    parser.add_argument("--runner", default="benchmark/run_headless.py")
    parser.add_argument("--claude-bin", default="claude")
    parser.add_argument("--baseline-sha", default=BASELINE_SHA)
    parser.add_argument("--k", type=int, default=3)
    parser.add_argument("--primary-tolerance", type=int, default=0)
    parser.add_argument("--tolerance-sweep", default="0,3,5,10")
    parser.add_argument("--run-all", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    return parser.parse_args(argv)


def main(argv=None):
    """0 complete/check, 1 retained incomplete campaign, 2 malformed input; never hide drift."""
    args = parse_args(argv)
    root = REPO_ROOT
    try:
        require(Path(args.runner).resolve() == (root / "benchmark/run_headless.py").resolve() or
                args.runner == "benchmark/run_headless.py", "runner override would change frozen implementation")
        if args.command == "pilot":
            print(canonical(_pilot(args, root)).decode(), end="")
            return 0
        if args.command == "freeze":
            result = freeze_candidate(root, confined(root, args.pilot_summary), args.baseline_sha, args.k,
                args.primary_tolerance, [int(t) for t in args.tolerance_sweep.split(",")], args.claude_bin, args.dry_run)
            if not args.dry_run:
                destination = confined(root, args.out or args.protocol)
                require(not destination.exists(), "protocol freeze is one-way; output already exists")
                require(not confined(root, result["baseline_output_root"]).exists(), "baseline evidence predates freeze")
                write_atomic(destination, result)
            print(canonical(result).decode(), end="")
            return 0
        protocol_path = confined(root, args.protocol)
        protocol = load_protocol(protocol_path)
        require(args.model is None or args.model == protocol["model_requested"], "requested model differs from frozen protocol")
        require(args.out is None or args.out == protocol["baseline_output_root"], "output root differs from frozen protocol")
        require(bounded_bytes(protocol_path) == canonical(protocol), "protocol bytes are not canonical")
        commit = committed_file(root, args.protocol)
        preflight(protocol, root, args.claude_bin)
        index_path = confined(root, args.index)
        require(index_path == confined(root, protocol["baseline_output_root"] + "/campaign-index.json"), "index root mismatch")
        if index_path.exists():
            index = load_campaign_index(index_path, protocol)
            require(index["protocol_freeze_commit"] == commit, "protocol freeze commit changed")
        else:
            require(not index_path.parent.exists(), "baseline raw evidence has no index")
            index = dict(campaign_index_version=1, campaign_id="baseline", protocol_sha256=sha256(canonical(protocol)),
                         protocol_freeze_commit=commit, events=[])
        recovered = recover_unindexed(protocol, index, root)
        state = rebuild_campaign_state(protocol, index, root)
        verify_freeze_order(root, commit, state["manifests"])
        if args.command == "baseline" and not args.dry_run:
            write_atomic(index_path, index)
            while may_launch(protocol, state)[0]:
                if args.fixture:
                    require(Path(args.fixture).name == next_fixture(protocol, state), "fixture violates fixture-major order")
                run_attempt(protocol, index, root, args.claude_bin, protocol_path=args.protocol)
                write_atomic(index_path, index)
                state = rebuild_campaign_state(protocol, index, root)
                verify_freeze_order(root, commit, state["manifests"])
                if not args.run_all:
                    break
        elif recovered and not args.dry_run:
            write_atomic(index_path, index)
        complete = next_fixture(protocol, state) is None
        print(canonical(dict(complete=complete, accepted=state["accepted"], invalid=state["invalid"],
            attempts=state["attempts"], conservative_debit_usd=state["debit"], next_fixture=next_fixture(protocol, state),
            launch=may_launch(protocol, state))).decode(), end="")
        return 0 if complete or args.command == "check" or args.dry_run else 1
    except (ProtocolError, runner.UsageError, OSError, ValueError) as exc:
        print(f"error: {exc if isinstance(exc, ProtocolError) else 'input/provenance check failed'}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
