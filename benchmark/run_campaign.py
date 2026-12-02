#!/usr/bin/env python3
"""Pinned, append-only baseline campaigns. Stdlib only; raw evidence stays private."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import math
import os
import re
import sys
import tempfile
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
        return json.loads(bounded_bytes(path), object_pairs_hook=score._no_dupes,
                          parse_constant=score._no_const)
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
    require(type(value) in (int, float) and math.isfinite(value) and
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
    require(math.isclose(doc["total_ceiling_usd"], doc["max_attempts"] * doc["per_run_cap_usd"], abs_tol=1e-8),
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
    rel = Path(manifest_path).relative_to(Path(root)).as_posix() if Path(manifest_path).is_absolute() else str(manifest_path)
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
    require(manifest["fixture"] in pins and manifest["fixture"] == record["fixture"], "fixture mismatch")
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
        require(isinstance(reason, str) and re.fullmatch(r"[a-z0-9:_-]{1,120}", reason), "unsafe invalid reason")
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
    require(index["protocol_sha256"] == sha256(canonical(protocol)), "index protocol hash mismatch")
    require(isinstance(index["events"], list), "invalid event list")
    state = {"accepted": {p["fixture"]: 0 for p in protocol["ordered_fixtures"]}, "invalid": 0,
             "attempts": 0, "debit": 0.0, "records": [], "manifests": []}
    seen = set()
    for event in index["events"]:
        closed(event, EVENT_FIELDS, "event")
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
        state["debit"] += debit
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
