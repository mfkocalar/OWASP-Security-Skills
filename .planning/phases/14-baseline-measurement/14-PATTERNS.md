# Phase 14: Baseline Measurement - Pattern Map

**Mapped:** 2026-12-01
**Files analyzed:** 13 file groups
**Analogs found:** 11 / 13

## File Classification

| New/Modified File | Role | Data Flow | Closest Analog | Match Quality |
|---|---|---|---|---|
| `benchmark/run_campaign.py` | controller / service | batch, subprocess orchestration | `benchmark/run_headless.py` | role + flow match |
| `benchmark/baseline-protocol.json` | config | batch input / immutable record | `benchmark/keys/key-set.json` | config-role match |
| `benchmark/summarize_baseline.py` | utility / service | batch transform, file-I/O | `benchmark/score.py` | exact flow match |
| `benchmark/adjudication.json` | model / audit record | append-only event record | none | no close analog |
| `benchmark/results/baseline-summary.json` | model / generated artifact | deterministic batch output | JSON output from `benchmark/score.py` | exact flow match |
| `benchmark/results/pre-adjudication.json` | model / audit snapshot | deterministic batch output | JSON output from `benchmark/score.py` | exact flow match |
| `benchmark/RESULTS.md` | generated documentation | deterministic render | `benchmark/RESULTS.md` + `benchmark/score.py` text renderer | role match |
| `benchmark/run_headless.py` | controller / utility | request-response subprocess | existing file itself | extension |
| `benchmark/keys/key-set.json` | config | immutable freeze metadata | existing file itself | extension |
| `benchmark/keys/{dev,holdout}/*.json` | model / answer keys | adjudicated CRUD, then frozen input | existing key files + `benchmark/score.py` validators | extension |
| `tests/test_benchmark_campaign.py` | test | batch / subprocess simulation | `tests/test_benchmark_runner.py` | role + flow match |
| `tests/test_benchmark_summary.py` | test | deterministic transform | `tests/test_benchmark_score.py` | role + flow match |
| `tests/test_benchmark_runner.py`, `tests/test_benchmark_keys.py`, `tests/test_benchmark_fixtures.py` | test | request-response / validation | existing files themselves | extension |

All named analogs are git-tracked. Raw campaign attempts remain under the already gitignored `benchmark/results/raw/` tree and are not an analog or a committed deliverable.

## Pattern Assignments

### `benchmark/run_campaign.py` (controller/service, batch orchestration)

**Primary analog:** `benchmark/run_headless.py`

**Imports and repository-root pattern** (`benchmark/run_headless.py:37-65`):

```python
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
REPO_ROOT = Path(__file__).resolve().parents[1]
```

Use the same stdlib-only, script-local style. Do not introduce a package or third-party dependency.

**Fail-closed input pattern** (`benchmark/run_headless.py:128-146`):

```python
def validate_sha(repo, sha):
    if not SHA_RE.match(sha):
        raise UsageError("--sha must be 40 lowercase hex characters")
    done = _git(repo, "rev-parse", "--verify", "--end-of-options", f"{sha}^{{commit}}")
    if done.returncode != 0 or done.stdout.strip() != sha:
        raise UsageError(f"--sha {sha} is not a commit in {repo}")
```

Apply this before every attempted launch to every frozen pin: baseline commit, runner last-change commit and file hash, wrapper hash, exact requested/resolved model IDs, full CLI version output, fixture/key hashes, and initial key-tree hash. A mismatch must produce exit 2/incomplete and must not invoke the runner.

**Attempt boundary and fixed invalid reasons** (`benchmark/run_headless.py:746-768`, `780-801`): create the run directory only immediately before launch; distinguish a pre-launch usage failure (nothing spent, no attempt) from a launched invalid attempt; accumulate stable reason codes, deduplicate while preserving order, and define acceptance as `not reasons`. The campaign should treat the child exit status as advisory and validate the sibling manifest and run record itself.

**Atomic state pattern** (`benchmark/run_headless.py:654-663`):

```python
def write_atomic(path, data):
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(data, encoding="utf-8")
    os.replace(tmp, path)

def _sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()
```

Use sorted, newline-terminated JSON through this helper pattern for the campaign index. Resume only from accepted entries after revalidating all current pins; never infer acceptance from directory existence.

**CLI/error contract** (`benchmark/run_headless.py:35`, `866-876`): preserve `0 = completed`, `1 = incomplete/invalid campaign`, `2 = usage or frozen-input error`; print sanitized `error: ...` messages to stderr. Campaign ordering is fixture-major and the next launch must always target the first fixture with fewer than three accepted attempts.

### `benchmark/baseline-protocol.json` (config, frozen batch input)

**Analog:** `benchmark/keys/key-set.json` and its closed validation in `benchmark/score.py:238-326`.

The current config is a small versioned object:

```json
{
  "key_set_version": 1,
  "note": "...",
  "tolerance": 3,
  "tolerance_status": "provisional"
}
```

Copy the conventions: explicit document version/status, exact required-field set, rejection of missing and unknown fields, type/value validation, and human-readable note. Extend the Phase 14 protocol with all locked pins and limits from CONTEXT D-01 through D-09. Serialize with `json.dumps(doc, indent=2, sort_keys=True) + "\n"` and hash bytes, not a parsed mapping.

Do not put the protocol file's own commit SHA inside the file. The campaign index and final summary should record the subsequent freeze commit.

### `benchmark/summarize_baseline.py` (utility/service, deterministic batch transform)

**Primary analog:** `benchmark/score.py`.

**Validation/load pattern** (`benchmark/score.py:58-62`, `179-204`): define a domain-specific `ValueError` subclass, bound input sizes, parse JSON with path-specific errors, validate shape before aggregation, and reject incompatible records rather than silently dropping them.

**Stable ordering pattern** (`benchmark/score.py:834-840`):

```python
scoped.sort(key=lambda r: (r["fixture"], r["run_id"], json.dumps(r, sort_keys=True)))
```

Sort all input attempts and all emitted tables explicitly. Never depend on filesystem enumeration or dictionary insertion order. Join `manifest.json` to `run-record.json` by exact `run_id`, rejecting a missing sibling or mismatch. Manifest is authoritative for split, costs, hashes, requested/resolved model, and validity; run record is authoritative for scorer findings.

**Existing scoring boundary** (`benchmark/score.py:898-908`, `975-1033`): call/import the existing scoring functions for tolerance 0 and sweep `[0, 3, 5, 10]`; do not reimplement matching. Preserve JSON output as `indent=2, sort_keys=True`, and return exit 2 on malformed inputs.

**Output model:** emit one aggregate object containing protocol/freeze hashes, accepted manifest index, invalid counts by stable reason and fixture, accepted/invalid cost totals and ceiling usage, three ordinal replicate rounds, raw `x/n` rates with mean and min-max, item-level `x/3` matrices for confirmed-only and confirmed-plus-needs-validation, and holdout/dev/combined views. Keep raw transcript text out of both aggregate JSON and Markdown.

### `benchmark/results/baseline-summary.json` and `benchmark/results/pre-adjudication.json`

**Analog:** the deterministic report object and JSON emission in `benchmark/score.py:834-908`, `1022-1033`.

Both files should be generated, never hand-maintained. Use the same normalized source order, sorted keys, two-space indentation, and trailing newline. The pre-adjudication file preserves the original score set and key-tree hash; the final summary preserves both pre/final identities and must not overwrite the audit snapshot.

### `benchmark/adjudication.json` (audit model, append-only record)

**No exact analog.** Use the closed-document conventions above, but model entries as ordered audit events rather than mutable current state. Each proposed correction should include stable item/key identity, before/after objective fields, evidence/reason, pass-1 and pass-2 reviewer decisions, timestamps, and hashes of the pre/final key bytes. Reject edits that change subjective labels or omit either review. Preserve rejected proposals as records. Once complete, freeze dev and holdout together and record the full key-tree hash.

### `benchmark/RESULTS.md` (deterministic human-readable publication)

**Analogs:** `benchmark/RESULTS.md:1-11` and `benchmark/score.py:927-965`.

Keep the existing baseline SHA and public-holdout disclosure. Generate the remainder from `baseline-summary.json`; never calculate independently inside the renderer. Match the scorer's reporting convention of raw `x/n` alongside rates and intervals/ranges. Present holdout first as the headline, then dev and combined, followed by replicate variability, item consistency, invalid attempts, spend/budget, and accepted manifest index. A repeated render from identical JSON must be byte-identical.

### `benchmark/run_headless.py` (existing controller extension)

The narrow required change is the version pin. Current `claude_version()` (`benchmark/run_headless.py:275-284`) splits stdout and returns only `parts[0]`; Phase 14 requires the complete `claude --version` output. Preserve the timeout/error wrapping but return the full normalized output (document the single trailing-newline rule). Update manifest assertions and replay expectations rather than adding a second competing version field.

### `benchmark/keys/key-set.json` and individual key files

**Analogs:** current key-set document, `benchmark/score.py:278-326`, and key tests at `tests/test_benchmark_keys.py:614-662`.

Change tolerance from provisional 3 to frozen 0 only after pilot adjudication. Add only the minimal freeze/adjudication metadata established by the protocol and update the closed field validators/schema in lockstep. Individual key changes must be objective corrections captured in `adjudication.json`; do not alter fixture text or tune findings from baseline output.

### `tests/test_benchmark_campaign.py` (test, batch/subprocess simulation)

**Primary analog:** `tests/test_benchmark_runner.py`.

**Harness pattern** (`tests/test_benchmark_runner.py:133-183`): use `unittest.TestCase`, `TemporaryDirectory`, cleanup registration, a fake executable placed first on `PATH`, `subprocess.run(..., capture_output=True, text=True, timeout=..., stdin=DEVNULL)`, and small result helpers that load JSON artifacts.

**No-spend assertions** (`tests/test_benchmark_runner.py:454-470`):

```python
self.assertEqual(res.proc.returncode, 2)
self.assertFalse((self.tmp / "out").exists())
self.assertEqual(res.calls(), [])
```

Cover exact fixture-major launch order, three accepted runs per fixture, immediate replacement of invalid attempts, cap/reserve/ceiling stop conditions, manifest/run-record mismatch rejection, every frozen-pin drift, resume idempotence, and revalidation on resume. Every preflight failure test must assert the fake runner call log is empty.

### `tests/test_benchmark_summary.py` (test, deterministic transform)

**Primary analog:** `tests/test_benchmark_score.py:592-666` plus deterministic checks in `tests/test_benchmark_keys.py:588-601`.

Build synthetic keys/manifests/run records inside temporary directories. Assert malformed or mixed-model artifacts exit 2, the tolerance sweep order is exactly `[0, 3, 5, 10]`, and computed `x/n` values are exact. Run the renderer twice and assert both JSON and Markdown bytes are identical, following:

```python
first, second = render_once(), render_once()
self.assertEqual(first.stdout, second.stdout)
```

Also assert holdout precedes dev/combined, three ordinal rounds are preserved, item matrices are `x/3`, invalid/cost totals reconcile with the manifest index, and no transcript content appears in committed output.

### Existing test extensions

- `tests/test_benchmark_runner.py`: update the full CLI version expectation and retain exact manifest field-set and secret-scrubbing guards (`798-857`).
- `tests/test_benchmark_keys.py`: update shipped key-set assertions (`655-660`), closed-field/schema synchronization, and byte-identical CLI output guard (`588-601`).
- `tests/test_benchmark_fixtures.py`: update the fixed-tolerance assertion and retain corpus/fixture immutability and documentation guards (`291-297`, `352-375`).

## Shared Patterns

### Fail closed before paid work

**Source:** `benchmark/run_headless.py:128-170`, `698-744`  
**Apply to:** campaign preflight, resume, protocol validation

Validate everything before constructing an accepted attempt. Unknown fields, hash drift, aliases, budget insufficiency, or ordering ambiguity stop without invoking Claude.

### Atomic, canonical artifacts

**Source:** `benchmark/run_headless.py:654-663`; `benchmark/score.py:1029`  
**Apply to:** campaign index, protocol, adjudication, aggregate JSON, Markdown

Write through a sibling temporary file and `os.replace`; JSON is sorted, indented, newline-terminated. Deterministic output is a tested contract.

### Stable reason taxonomy and sanitized errors

**Source:** `benchmark/run_headless.py:73-86`, `668-695`  
**Apply to:** campaign invalid-attempt records and summary

Use fixed machine-readable reason codes. Store exception classes/reason codes, not exception messages that may leak paths or transient detail. Never include API values, raw command secrets, session IDs, or transcript text.

### Existing scorer is authoritative

**Source:** `benchmark/score.py:691-908`  
**Apply to:** pre-adjudication and final summaries

The summary layer groups and renders scorer results; it does not duplicate hit matching, negative matching, invalid-run exclusion, or tolerance semantics.

## No Analog Found

| File | Role | Data Flow | Reason |
|---|---|---|---|
| `benchmark/adjudication.json` | audit model | append-only event record | Repository has no two-review correction ledger; use closed JSON and hash conventions without inventing a reusable framework. |
| `benchmark/baseline-protocol.json` freeze-commit linkage | config | immutable provenance | Existing configs are versioned but none handle the self-referential commit problem; record the protocol freeze commit in the first campaign event/final result, not inside its own commit. |

## Metadata

**Analog search scope:** `benchmark/`, `tests/`  
**Tracked analogs used:** `benchmark/run_headless.py`, `benchmark/score.py`, `benchmark/keys/key-set.json`, `benchmark/RESULTS.md`, `tests/test_benchmark_runner.py`, `tests/test_benchmark_score.py`, `tests/test_benchmark_keys.py`, `tests/test_benchmark_fixtures.py`  
**Pattern extraction date:** 2026-12-01
