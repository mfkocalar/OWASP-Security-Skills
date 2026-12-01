# Phase 14: Baseline Measurement - Research

**Researched:** 2026-12-01
**Domain:** Reproducible LLM benchmark campaign orchestration, adjudication, and statistical reporting
**Confidence:** HIGH for the existing harness and locked protocol; MEDIUM for the recommended new artifact layout

<user_constraints>
## User Constraints (from CONTEXT.md)

### Locked Decisions

### Cost pilot and frozen limits
- **D-01:** Estimate cost with three representative fixtures: one web/API fixture, one Kubernetes fixture, and one LLM/agent fixture.
- **D-02:** Freeze `k = 3` accepted runs per fixture. With 15 fixture files, the campaign requires 45 accepted runs. — **Reversibility:** one-way — changing `k` after the first baseline run would invalidate the frozen protocol and the Phase 16 comparison.
- **D-03:** Freeze the primary line tolerance at `0`. Keep the scorer's `0,3,5,10` tolerance sweep as a separately labeled sensitivity view; it does not replace the exact-line headline rule. — **Reversibility:** one-way — changing the primary tolerance after outputs are scored changes TP/FN assignment and requires a formal full re-score under a new protocol.
- **D-04:** Derive the per-run cap from the pilot: `1.5 ×` the highest valid pilot cost, rounded up to a simple operational value. Freeze a total campaign ceiling that covers 45 accepted runs plus a 20% invalid-attempt reserve. Both limits must be committed before the first baseline run.
- **D-05:** Pilot runs are cost measurements only and are excluded from baseline metrics.

### Run acceptance protocol
- **D-06:** Record every invalid attempt and its reason, then immediately replace it on the same fixture until that fixture has three accepted runs. Stop and mark the baseline incomplete if the invalid-attempt reserve or total budget is exhausted; never reinterpret an invalid attempt as zero findings.
- **D-07:** Use fixture-major ordering: finish all three accepted runs and any replacements for one fixture before moving to the next fixture.
- **D-08:** Fail closed before launch unless the exact model ID, full `claude --version`, baseline SHA, wrapper hash, runner commit, fixture hash, and key hash match the frozen protocol. — **Reversibility:** one-way — Phase 16 must reuse these pins for a defensible comparison; changing one creates a different experiment.
- **D-09:** After an interruption, retain accepted manifests, record the interruption, revalidate every frozen pin, and continue the same fixture. An interrupted attempt remains invalid and is replaced under D-06.

### Adjudication and key freeze
- **D-10:** Permit only objective, evidence-backed corrections to demonstrably wrong spans, codes, statuses, or omissions. A model's agreement or disagreement with a key is never sufficient reason to change it.
- **D-11:** Every proposed key correction requires two-pass review: one reviewer records fixture evidence and the proposed change; a second reviewer independently confirms it before the key changes.
- **D-12:** Preserve the pre-adjudication score set. After adjudication, re-score every stored raw output against the final keys; final-key scores are the headline baseline and the earlier scores remain an audit trail.
- **D-13:** Freeze dev and holdout together only after all corrections close, key and alignment guards pass, and a final key-tree hash is recorded. Any later correction invalidates the comparison until the repository records the required re-score or rerun. — **Reversibility:** one-way — Phase 15 tuning and Phase 16 comparison depend on this exact frozen key tree.

### Results presentation
- **D-14:** Headline precision, recall, and false-positive rate use holdout fixtures only. Dev and combined results remain clearly labeled secondary views.
- **D-15:** Align each fixture's first, second, and third accepted runs into three corpus-level replicate rounds. Report each round's raw counts and rates, then report mean and min–max spread across the three rounds. Keep the existing warning that repeated runs are not independent samples.
- **D-16:** Add a per-item `x/3` consistency matrix grouped by fixture, with separate confirmed-only and confirmed-plus-needs-validation columns.
- **D-17:** Report invalid-attempt counts by reason and fixture, accepted and invalid cost totals, total budget usage, and an index of retained manifest paths/hashes. Do not copy raw transcript content into `RESULTS.md`.

### Codex's Discretion
- Select the exact representative fixture IDs within the three user-chosen domains, while keeping them outside headline baseline metrics.
- Select the exact pinned model ID and CLI version used for the valid cost pilot, provided the same values are frozen for baseline and Phase 16.
- Choose the cap's rounding increment, protocol/result JSON layout, adjudication-log filename, and table ordering.
- Present all existing strict/lenient and confirmed-only/confirmed-plus-needs-validation scorer views; exact visual ordering is flexible as long as holdout remains the headline population.

### Deferred Ideas (OUT OF SCOPE)

None — discussion stayed within phase scope.
</user_constraints>

<phase_requirements>
## Phase Requirements

| ID | Description | Research Support |
|----|-------------|------------------|
| BASE-01 | Per-run cost is measured on 2–3 fixtures, then `k` (≥3), line tolerance and budget are frozen before any baseline run | Separate pilot and protocol-freeze plan; three named fixtures; formulae for the per-run cap, invalid reserve, and total ceiling; commit boundary that precedes baseline execution. |
| BASE-02 | The baseline runs the pre-core skill at the frozen post-debt SHA, ≥3 runs per fixture, back-to-back with a pinned model and CLI version; unparseable output counts as an invalid run, never as zero findings | Campaign coordinator design with pre-launch pin checks, fixture-major scheduling, append-only attempts, resume, replacement, and fail-closed incomplete state. |
| BASE-03 | `benchmark/RESULTS.md` records the baseline with SHA, model, CLI version, `k`, counts, intervals, run-to-run spread, per-fixture consistency and invalid-run count; key changes after adjudication are versioned with a reason | Two-pass adjudication log, pre/final score snapshots, key-tree freeze, replicate-round aggregation, per-item matrix, cost and manifest indexes, and Markdown rendering contract. |
</phase_requirements>

## Summary

Phase 14 should be planned as four strictly ordered boundaries: build free offline campaign/report tooling; run three paid pilot attempts and commit the frozen protocol; execute the paid 45-accepted-run campaign without changing code or protocol; then adjudicate objective key defects, freeze the final key tree, re-score, and publish. The protocol-freeze commit must exist before the first baseline attempt, so the pilot and campaign cannot be tasks in the same commit-producing boundary. [VERIFIED: `.planning/phases/14-baseline-measurement/14-CONTEXT.md:18-41`; `.planning/ROADMAP.md:154-164`]

The existing harness is a strong single-attempt primitive, not a campaign runner. It already stages a supplied SHA, requires a model, writes one immutable run directory, records cost and hashes, returns `0`/`1` for valid/invalid, and keeps invalid findings out of scoring. It does not enforce a cross-run protocol, fixture-major order, reserve or total budget, accepted ordinals, pin revalidation on resume, replicate rounds, adjudication, or result rendering. [VERIFIED: `benchmark/run_headless.py:107-120,698-859`; `benchmark/score.py:825-895`]

Two implementation gaps are planning-critical. First, `claude_version()` returns only the first whitespace-delimited token even though D-08 freezes the full command output: the current code says `parts = done.stdout.split()` and `return parts[0]`. Second, raw run records omit cost, hashes, split, and resolved model, so campaign accounting must join each `run-record.json` to its sibling `manifest.json` and validate matching run IDs rather than score records alone. [VERIFIED: `benchmark/run_headless.py:275-284,74-82,837-843`]

**Primary recommendation:** add a small stdlib campaign coordinator and deterministic summary renderer around the existing runner/scorer, freeze a committed protocol after a three-fixture pilot, and keep the live campaign and adjudication in later plans so no observed output can alter the experimental rules. [ASSUMED]

## Project Constraints (from AGENTS.md)

- Make the minimum surgical change, state assumptions, and tie each task to a verifiable success criterion; do not refactor adjacent code. [VERIFIED: `AGENTS.md`, sections 1-4]
- The repository is Markdown-first with optional Python and no heavy runtime dependencies; benchmark additions should remain Python standard-library only. [VERIFIED: `AGENTS.md`, Project Constraints and Technology Stack]
- Preserve existing examples, checklists, scanner behavior, and the two in-repo skills; Phase 14 must not change audit behavior under `skills/`. [VERIFIED: `AGENTS.md`, Project and scope note; `.planning/phases/14-baseline-measurement/14-CONTEXT.md:9-11`]
- Python uses four-space indentation, snake_case functions, uppercase module constants, explicit security comments, and syntax validation via `python3 -m py_compile`; existing benchmark tests use `unittest`. [VERIFIED: `AGENTS.md`, Conventions]
- Never log secrets or raw sensitive values. Raw benchmark artifacts remain under the gitignored `benchmark/results/raw/`; only scrubbed metadata and aggregate results are published. [VERIFIED: `AGENTS.md`, Logging; `.gitignore:43-44`; `benchmark/README.md:27`]
- Work must proceed through a GSD workflow. This research is running under `/gsd-plan-phase 14`; later implementation must use `/gsd-execute-phase`. [VERIFIED: `AGENTS.md`, GSD Workflow Enforcement]
- Every OWASP edition, category, and control ID must be verified against official OWASP material. Adjudication must therefore use the existing key guards and canonical OWASP reference data, not model opinion. [VERIFIED: `AGENTS.md`, Project Constraints; `benchmark/score.py:232-239,499-625`]

## Architectural Responsibility Map

| Capability | Primary Tier | Secondary Tier | Rationale |
|------------|-------------|----------------|-----------|
| Pilot and protocol freeze | Local benchmark tooling | Git repository | The coordinator calculates limits from manifests; the repository commit establishes the pre-run boundary. [VERIFIED: CONTEXT D-01-D-05] |
| Single paid attempt | Local process runner | Claude CLI | `run_headless.py` owns staging, isolation, invocation, judging, and raw artifacts. [VERIFIED: `benchmark/run_headless.py:698-863`] |
| Campaign scheduling/resume | Local benchmark tooling | Filesystem | A coordinator must derive state from retained manifests, enforce fixture-major order, and invoke one attempt at a time. [ASSUMED] |
| Scoring | Local deterministic scorer | Key tree | `score.py` owns matching, counts, Wilson intervals, status/credit views, and tolerance sweep. [VERIFIED: `benchmark/score.py:691-905`] |
| Adjudication | Human review + repository | Key guards | Reviewers decide only objective defects; code validates shape, vocabulary, fixture hashes, and alignment. [VERIFIED: CONTEXT D-10-D-13; `benchmark/score.py:499-677`] |
| Results publication | Repository documentation | Local summary renderer | Machine-generated JSON should feed a deterministic `RESULTS.md`; raw transcripts remain local. [ASSUMED] |

## Standard Stack

### Core

| Tool | Version | Purpose | Why Standard |
|------|---------|---------|--------------|
| Python standard library | 3.14.6 available | campaign coordinator, hashing, JSON, aggregation, Markdown rendering | Existing benchmark is explicitly stdlib-only. [VERIFIED: `python3 --version`, 2026-12-01; `benchmark/README.md:3-7`] |
| Existing `benchmark/run_headless.py` | manifest/run-record v3 | one isolated model attempt | It already handles staging, tool confinement, invalidity, scrubbing, and atomic artifact writes. The verbatim values are `MANIFEST_VERSION = 3` and `MODEL_RUN_RECORD_VERSION = 3`. [VERIFIED: `benchmark/run_headless.py:70-86`] |
| Existing `benchmark/score.py` | report v1 | deterministic matching and statistical cells | It already exposes `score_records`, `sweep`, `rate`, and Wilson intervals. The verbatim report value is `"report_version": 1`. [VERIFIED: `benchmark/score.py:62-83,834-905`] |
| Git | 2.53.0 available | immutable protocol and runner/key provenance | The baseline skill is identified by commit SHA and staged with Git. [VERIFIED: `git --version`, 2026-12-01; `benchmark/RESULTS.md:7`] |
| Claude Code CLI | 2.1.333 currently available | paid model execution | D-08 requires the pilot-selected full version to be frozen; environment availability is not permission to run it. [VERIFIED: `claude --version`, 2026-12-01; CONTEXT D-08] |

### Supporting

| Asset | Current identity | Purpose | When to use |
|-------|------------------|---------|-------------|
| Harness wrapper | SHA-256 `b28736867bb10c6855cb163774446f6cde267212b6e85a84686a26261ef64f4b` | identical prompt suffix and required reference-read evidence | Pilot, baseline, and later Phase 16 comparison. [VERIFIED: `benchmark/README.md:120-128`; `shasum -a 256 benchmark/prompts/harness-wrapper.md`, 2026-12-01] |
| Current single-run implementation | last-change commit `10d0e463ce86940cf1ba13b365b9e9475230e126`; file SHA-256 `62863c969bc4d42a5b29e4975a78f3dface1fe2a9dbc0f733bc4891dd168e03c` | candidate runner identity before Phase 14 changes | Plan 14-01 will necessarily create a new identity when it fixes full CLI-version capture; pilots must freeze that post-change identity, not this pre-change value. [VERIFIED: `git log -1 -- benchmark/run_headless.py` and `shasum -a 256 benchmark/run_headless.py`, 2026-12-01] |
| Key set | `{"key_set_version": 1, "tolerance": 3, "tolerance_status": "provisional", ...}` | current default scoring configuration | Change to tolerance `0` and status `frozen` in the protocol-freeze commit. [VERIFIED: `benchmark/keys/key-set.json:1`] |
| Baseline skill | `5c7f05e6b3f06269ab211364ac181c0ec7c38476` | pre-core skill tree | Every baseline attempt. [VERIFIED: `.planning/STATE.md:39`; `benchmark/RESULTS.md:7`] |

### Alternatives Considered

| Instead of | Could Use | Tradeoff |
|------------|-----------|----------|
| Separate coordinator | Extend `run_headless.py` into a campaign runner | Conflates one-attempt safety with mutable campaign state and increases regression risk; use a thin coordinator instead. [ASSUMED] |
| Deterministic local renderer | Manually edit all results tables | Manual transcription can drift from stored JSON and hashes; generate the metrics/tables, then review the Markdown. [ASSUMED] |
| Existing Wilson implementation | Add SciPy/statsmodels | Adds an unnecessary dependency and risks changing interval semantics already tested. [VERIFIED: `benchmark/score.py:62-83`] |

**Installation:** none. This phase should add no package dependency. [VERIFIED: `benchmark/README.md:3-7`]

## Package Legitimacy Audit

Not applicable: no external package installation is recommended. The existing Python standard library and already-installed CLIs are sufficient. [VERIFIED: `benchmark/README.md:3-7`]

## Recommended Plan Decomposition

1. **14-01 — Offline protocol/campaign/report tooling.** Add tests first, fix full CLI-version capture, add campaign preflight/state/aggregation helpers, freeze tolerance `0` in a testable candidate config, and run only mocked/free verification. Commit the runner/tooling boundary. [ASSUMED]
2. **14-02 — Paid pilot and protocol freeze.** After explicit cost authorization, run one valid cost-only attempt on each of `orders-api.py`, `storefront-deployment.yaml`, and `agent-tool-runner.py`; if a pilot is invalid, report and obtain a new decision rather than silently treating it as cost evidence. Calculate the cap as `ceil_to_$0.10(1.5 × max(valid pilot costs))`, reserve exactly `9` invalid attempts (`20% × 45`), set maximum attempts to `54`, and commit the completed protocol. No baseline attempt belongs in this plan. [VERIFIED: fixture identities and roles in `benchmark/keys/dev/orders-api.py.json:2-8`, `benchmark/keys/dev/storefront-deployment.yaml.json:2-8`, `benchmark/keys/dev/agent-tool-runner.py.json:2-8`; CONTEXT D-01-D-05] [ASSUMED: $0.10 rounding]
3. **14-03 — Baseline campaign.** Require a blocking cost-consent checkpoint for the frozen ceiling, run fixture-major until all 15 fixtures have three accepted attempts, and stop incomplete on the ninth invalid attempt being exceeded or when the next cap-sized launch would exceed the total ceiling. Resume only after complete pin revalidation. [VERIFIED: CONTEXT D-06-D-09]
4. **14-04 — Adjudication, freeze, re-score, publish.** Save pre-adjudication reports; perform proposal/confirmation review; apply only confirmed corrections; run key/alignment/lint guards; record the final key-tree hash and freeze commit; re-score all 45 accepted raw records; generate JSON and `RESULTS.md`; run the full suite. [VERIFIED: CONTEXT D-10-D-17]

The order is a correctness property: 14-02's commit must predate the first 14-03 run, and 14-04 must not mutate campaign acceptance or protocol pins. [VERIFIED: `.planning/ROADMAP.md:161-164`]

## Architecture Patterns

### System Architecture Diagram

```text
Three paid pilot fixtures
        |
        v
valid pilot manifests --derive--> per-run cap + 9-attempt reserve + total ceiling
        |                                      |
        +----------------> committed protocol freeze
                                               |
                      preflight every pin <----+
                                               |
fixture list --> fixture-major coordinator --> run_headless.py --> raw/<run-id>/
                    |             ^                  |              | manifest.json
                    | invalid ----+ same fixture     |              | run-record.json
                    | accepted ordinal 1..3          |              | transcript (private)
                    v                                v
              campaign index <---------------- manifest validation
                    |
                    +--> score.py at tolerance 0 + sensitivity 0/3/5/10
                    |          |
                    |          +--> pre-adjudication reports
                    v
        two-pass objective key adjudication --> final key guards + key-tree hash
                    |
                    v
        re-score all accepted raw records --> 3 replicate rounds + item x/3
                    |
                    v
              aggregate JSON --> benchmark/RESULTS.md
```

### Recommended Project Structure

```text
benchmark/
├── baseline-protocol.json       # committed frozen inputs/limits [ASSUMED new path]
├── adjudication.json            # append-only two-pass correction audit [ASSUMED new path]
├── run_campaign.py              # preflight, fixture-major orchestration, resume [ASSUMED new path]
├── summarize_baseline.py        # join artifacts, rounds, consistency, Markdown [ASSUMED new path]
├── score.py                     # existing matching/rates; keep authoritative
├── run_headless.py              # existing one-attempt primitive
├── results/
│   ├── baseline-summary.json    # committed aggregate + hashes [ASSUMED new path]
│   ├── pre-adjudication.json    # committed audit snapshot [ASSUMED new path]
│   └── raw/                     # gitignored retained attempts
└── RESULTS.md                   # canonical human-readable publication
tests/
├── test_benchmark_campaign.py   # new offline fake-runner tests [ASSUMED new path]
└── test_benchmark_summary.py    # new deterministic aggregation/render tests [ASSUMED new path]
```

### Pattern 1: Protocol as a closed, hashable document

The protocol should reject unknown/missing fields and contain at least: protocol version/status, pilot run IDs and costs, baseline SHA, runner last-change commit plus runner file SHA, wrapper SHA, full CLI output, requested and resolved exact model IDs, `k=3`, primary tolerance `0`, sweep `[0,3,5,10]`, ordered fixture list with split/fixture/key hashes, initial key-tree hash, per-run cap, accepted target `45`, invalid reserve `9`, maximum attempts `54`, total ceiling, output root, and freeze commit/time. [VERIFIED: locked values in CONTEXT D-01-D-09] [ASSUMED: exact JSON field names/layout]

Do not embed the protocol file's own commit SHA inside the same commit. Record the tooling/runner commit in the document, commit the protocol, then record the protocol-freeze commit in the campaign's first append-only event and final results. This avoids a self-referential hash. [ASSUMED]

### Pattern 2: Preflight before every launch

The coordinator must validate all pins before it invokes `run_headless.main` or a subprocess: exact requested model is not an alias; full CLI output is byte-equal after a documented newline normalization; resolved model from previous accepted manifests equals the pin; baseline SHA exists; wrapper and runner byte hashes match; runner last-change commit matches; fixture and corresponding key hashes match; global initial key-tree hash matches; current fixture is the first incomplete fixture; accepted/invalid counts and remaining dollars allow another cap-sized attempt. Any mismatch exits usage/incomplete without launching Claude. [VERIFIED: CONTEXT D-08-D-09] [ASSUMED: implementation mechanics]

Fix `claude_version()` first. Its current verbatim behavior is `parts = done.stdout.split()` followed by `return parts[0]`, which cannot satisfy “full `claude --version`.” Store a normalized full stdout string and make init comparison separately extract the semantic version token expected in the stream. [VERIFIED: `benchmark/run_headless.py:275-284,364-367`]

### Pattern 3: Artifact-derived, append-only resume

Never trust a mutable “accepted_count” alone. Rebuild campaign state by scanning run directories, bounding file sizes, rejecting duplicate run IDs or duplicate paths, joining sibling manifest/record pairs, verifying each pair's fixture/model/pins/validity, and sorting attempts by a campaign sequence recorded outside the random run ID. Accepted ordinal is the 1st/2nd/3rd valid attempt for a fixture; invalid attempts never consume an ordinal. [ASSUMED]

The runner's random ID contains timestamp, fixture stem, and random hex — verbatim: `return f"{stamp}-{stem}-{secrets.token_hex(4)}"` — so lexical run ID order is not a sufficient campaign ledger when interruption/recovery metadata matters. [VERIFIED: `benchmark/run_headless.py:647-651`]

### Pattern 4: Conservative budget accounting

Before each launch, require `known_spend + per_run_cap <= total_ceiling`. Sum accepted and invalid known costs separately from manifests; also report attempts with unknown cost. An interrupted or judge-failure attempt can have `total_cost_usd: null`, so an unknown must not be silently treated as `$0`; charge the frozen cap for enforcement while retaining “unknown actual cost” in reporting. [VERIFIED: `benchmark/run_headless.py:753-765,844-858`; CONTEXT D-17] [ASSUMED: cap-charging policy]

The invalid reserve is a count reserve, not a spending permission: the campaign stops incomplete after 9 invalid attempts are consumed or before any launch that could cross the total ceiling, whichever happens first. [VERIFIED: CONTEXT D-04,D-06]

### Pattern 5: Replicate rounds, not pooled pseudo-replication

For each fixture, label accepted attempts by ordinal 1..3. Round `r` is the set containing ordinal `r` from every fixture. Call the existing `score_records()` separately for holdout, dev, and all for each round, each view, and each credit. Report every round's x/n/rate/Wilson interval; compute arithmetic mean and min-max only over the three round rates. Keep pooled results secondary and preserve the existing warning that repeated runs of a fixture are not independent. [VERIFIED: CONTEXT D-14-D-15; `benchmark/score.py:883-895`]

### Pattern 6: Two-pass adjudication and dual key hashes

Record an initial campaign key-tree hash in the frozen protocol. During adjudication, keep proposal and confirmation separate: proposal includes key path/item ID, original value, proposed value, exact fixture evidence, authoritative code evidence where needed, reason, proposer identity, and timestamp; confirmation records a distinct human reviewer identity, accept/reject disposition, and evidence rationale. The proposer cannot confirm their own proposal. Apply only accepted proposals. Then run all guards and record a final dev+holdout key-tree hash. [VERIFIED: CONTEXT D-10-D-13] [RESOLVED: checker revision 1 for distinct identities]

The campaign's initial key hash and the final adjudicated key hash serve different purposes. A legitimate post-run objective correction changes the final hash but does not invalidate raw generation artifacts; D-12 explicitly requires re-scoring those same outputs. Results must publish both hashes and both score snapshot hashes. [VERIFIED: CONTEXT D-08,D-12,D-13]

Use a deterministic tree hash such as SHA-256 over sorted relative paths and raw file SHA-256 values for every JSON file under `benchmark/keys/`, including `key-set.json` and `key.schema.json`. Specify the byte framing (for example UTF-8 path, NUL, hex digest, newline) in the protocol and unit-test order/path sensitivity. [ASSUMED]

### Pattern 7: Per-item consistency from matching, not aggregate counts

The current scorer discards matched item IDs from its public per-run entry and retains only per-run `tp`, `fn`, and `fp`. `match_run()` does retain the `matched` map internally. The summary layer should reuse `match_run()` for each accepted record and derive `x/3` by key item ID for both `confirmed_only` and `confirmed_plus_nv`, grouped by fixture; do not reverse-engineer consistency from aggregate totals. [VERIFIED: `benchmark/score.py:726-757,862-881`]

### Anti-Patterns to Avoid

- **Baseline attempts before the freeze commit:** violates BASE-01 even if the file contents are later unchanged. [VERIFIED: `.planning/ROADMAP.md:161`]
- **Using run ID sort as accepted order:** random suffixes and resumed attempts make it an implicit, fragile ledger. [VERIFIED: `benchmark/run_headless.py:647-651`]
- **Letting the coordinator accept aliases:** the single-run runner only warns on aliases; the campaign must reject them because D-08 requires an exact model. [VERIFIED: `benchmark/run_headless.py:729-731`; CONTEXT D-08]
- **Counting null cost as zero:** an interrupted paid attempt may not have a terminal cost event. [VERIFIED: `benchmark/run_headless.py:753-765,856-858`]
- **Incrementing `key_version` to record an adjudication revision:** today it is a format version and must be exactly integer `1`; version the change in the adjudication log/commit unless the schema is deliberately redesigned. [VERIFIED: `benchmark/score.py:340-355`; `benchmark/keys/key.schema.json:8-13`]
- **Changing a key because the model disagrees:** model outputs may identify review candidates but are not evidence. [VERIFIED: CONTEXT D-10]
- **Reporting only pooled Wilson intervals:** the scorer itself warns these are optimistic for repeated fixtures. [VERIFIED: `benchmark/score.py:893-895`]
- **Publishing transcripts:** raw files may include local data and are explicitly gitignored. [VERIFIED: `.gitignore:43-44`; CONTEXT D-17]

## Don't Hand-Roll

| Problem | Don't Build | Use Instead | Why |
|---------|-------------|-------------|-----|
| Wilson intervals | another formula/library | `score.rate()` / `score.wilson()` | Boundary behavior is already pinned for `x=0` and `x=n`. [VERIFIED: `benchmark/score.py:62-83`] |
| Finding matching | a second summary matcher | `score.match_run()` | Existing deterministic file/line/code/duplicate semantics are the benchmark contract. [VERIFIED: `benchmark/score.py:691-757`] |
| Single-attempt isolation | another Claude invocation path | `run_headless.py` | It already owns staging, confinement, evidence, scrubbing, and invalid taxonomy. [VERIFIED: `benchmark/run_headless.py:698-863`] |
| Key validity | ad hoc review-only checks | `score.py --check-keys` and `--check-alignment` | They validate fixture hashes, vocabulary, shape, and exact scanner alignment. [VERIFIED: `benchmark/score.py:499-677,975-1009`] |
| Campaign state database | SQLite/server | retained JSON artifacts + deterministic campaign index | The corpus is 54 attempts maximum and the repo is stateless/stdlib-first. [VERIFIED: CONTEXT D-02,D-04] [ASSUMED: JSON index choice] |
| External statistics/dataframe stack | pandas/scipy | Python lists/dicts plus existing scorer | No dependency is required at this scale. [ASSUMED] |

**Key insight:** Phase 14's complexity is provenance and one-way ordering, not computation. Reuse the trusted single-run and scoring primitives; add only the state machine, hashes, and renderer needed to make the experiment auditable. [ASSUMED]

## Common Pitfalls

### Pitfall 1: Freeze artifact and runner commit form a circular reference

**What goes wrong:** a protocol tries to contain the commit that contains itself. [ASSUMED]

**How to avoid:** commit tooling first, run pilots with that runner, write a protocol referring to the runner's last-change commit/file hash, commit the protocol, then let campaign events/results record the separate freeze commit. [ASSUMED]

### Pitfall 2: “Full CLI version” is silently truncated

**What goes wrong:** the protocol records `2.1.333`, while the actual command output is `2.1.333 (Claude Code)`, so D-08 is not literally enforceable. [VERIFIED: `benchmark/run_headless.py:275-284`; `claude --version`, 2026-12-01]

**How to avoid:** record normalized complete stdout; keep semantic-token extraction only for comparing the stream init field. [ASSUMED]

### Pitfall 3: Pilot contamination

**What goes wrong:** pilot run directories are accidentally discovered by recursive scorer input and counted as baseline. `load_run_records()` recursively discovers `*run-record.json`. [VERIFIED: `benchmark/score.py:204-225`]

**How to avoid:** give pilots and baseline distinct output roots/campaign IDs and make the summary consume an explicit campaign index, never the whole `results/raw` parent. [ASSUMED]

### Pitfall 4: Resume skips the current fixture

**What goes wrong:** after an invalid or interrupted attempt, an operator moves on, violating fixture-major ordering and complicating replicate ordinals. [VERIFIED: CONTEXT D-06-D-09]

**How to avoid:** derive “current fixture” as the first ordered fixture with fewer than three accepted attempts; refuse a requested fixture that differs. [ASSUMED]

### Pitfall 5: Budget overrun despite actual-cost summation

**What goes wrong:** the last attempt launches while remaining budget is below the per-run cap, or an unknown-cost invalid is counted as zero. [ASSUMED]

**How to avoid:** reserve a whole cap before launch and conservatively debit the cap when actual cost is unknown. [ASSUMED]

### Pitfall 6: Key version semantics are confused

**What goes wrong:** a reviewer increments `key_version`, breaking `--check-keys`, because the current value is a format constant, not an edit revision. The verbatim rule is `key_version must be the integer 1`. [VERIFIED: `benchmark/score.py:353-354`]

**How to avoid:** version corrections in the adjudication artifact and Git history with before/after hashes; redesign the key schema only if per-file revisions are an explicit requirement. [ASSUMED]

### Pitfall 7: Headline population drifts

**What goes wrong:** combined/dev results appear before holdout or get labeled as the baseline headline. [VERIFIED: CONTEXT D-14]

**How to avoid:** renderer schema should have an explicit `headline_split: "holdout"` invariant and tests should assert Results section order/labels. [ASSUMED]

### Pitfall 8: Post-adjudication results lose the audit trail

**What goes wrong:** final scores overwrite pre-adjudication output, making it impossible to see the effect of corrections. [VERIFIED: CONTEXT D-12]

**How to avoid:** immutable pre-adjudication and final JSON snapshots with their own key hashes and report SHA-256 values; RESULTS links both and labels final keys as headline. [ASSUMED]

## Code Examples

### Conservative launch gate

```python
# Recommended skeleton; new names/paths are not yet in the repository. [ASSUMED]
def may_launch(state, protocol):
    if state.invalid_attempts >= protocol["invalid_reserve"]:
        return False, "invalid-reserve-exhausted"
    if state.accounted_spend + protocol["per_run_cap_usd"] > protocol["total_ceiling_usd"]:
        return False, "campaign-budget-exhausted"
    return True, None
```

This must run only after pin validation and before any Claude subprocess is created. [VERIFIED: CONTEXT D-06,D-08]

### Replicate round construction

```python
# Recommended skeleton. Accepted order must come from the campaign index. [ASSUMED]
rounds = []
for ordinal in range(1, protocol["k"] + 1):
    rounds.append([
        accepted_by_fixture[fixture][ordinal - 1]["run_record"]
        for fixture in protocol["fixtures"]
    ])
```

The verbatim locked `k` is `3`; all 15 fixtures must contribute to every round before publication. [VERIFIED: `.planning/phases/14-baseline-measurement/14-CONTEXT.md:20,39`]

### Existing scoring call to reuse

```python
# Existing public function signature. [VERIFIED: benchmark/score.py:834-895]
report = score.score_records(keys, round_records, tolerance=0, split="holdout",
                             tolerance_source="key-set")
```

The discrete split values are verbatim `SPLITS = ("dev", "holdout")`, while the function also accepts the CLI's aggregate selector `"all"`. [VERIFIED: `benchmark/score.py:47,839-840,981`]

### Item consistency

```python
# Recommended reuse of the existing matcher. [ASSUMED]
for view in score.VIEWS:
    findings = score._view_findings(record["findings"], view)
    matched = score.match_run(key, findings, tolerance=0, credit="strict")["matched"]
    for item in key["expected"]:
        consistency[view][item["id"]] += int(item["id"] in matched)
```

The verbatim views are `VIEWS = ("confirmed_only", "confirmed_plus_nv")`; the verbatim credits are `CREDITS = ("strict", "lenient")`. If private helper reuse is undesirable, promote `_view_findings` to a public helper rather than duplicate its semantics. [VERIFIED: `benchmark/score.py:53-54,762-765`]

## State of the Art

| Existing Approach | Phase 14 Approach | Impact |
|-------------------|-------------------|--------|
| One attempt per manual runner invocation | Frozen campaign state machine around the same runner | Enforces order, reserve, budget, and resume without changing isolation. [ASSUMED] |
| Provisional tolerance `3` | Primary exact-span tolerance `0`; sensitivity `0,3,5,10` | Headline is fixed before outputs; sensitivity remains diagnostic. [VERIFIED: `benchmark/keys/key-set.json:1`; CONTEXT D-03] |
| Pooled scoring across supplied records | Three corpus replicate rounds plus secondary pooled results | Shows run-to-run spread without claiming independent repetitions. [VERIFIED: CONTEXT D-15; `benchmark/score.py:893-895`] |
| Placeholder RESULTS | Deterministic holdout-first publication with hashes/audit trail | Satisfies BASE-03 and prepares Phase 16 comparison. [VERIFIED: `benchmark/RESULTS.md:1-11`; CONTEXT D-14-D-17] |

## Assumptions Log

| # | Claim | Section | Risk if Wrong |
|---|-------|---------|---------------|
| A1 | Use separate new `baseline-protocol.json`, `adjudication.json`, campaign, and summary modules rather than extending the single-run/scorer CLIs. | Structure/Plans | File layout changes; behavior requirements remain unchanged. |
| A2 | Round the pilot-derived cap upward to the next $0.10. | Plan 14-02 | A different simple increment changes the ceiling but not the formula. User discretion explicitly permits choosing it. |
| A3 | Charge the full frozen cap for budget enforcement when actual cost is unknown. | Budget | A less conservative policy could permit overspend or require provider-side billing reconciliation. |
| A4 | A versioned adjudication log plus Git before/after hashes satisfies “key changes are versioned”; `key_version` remains a format version. | Adjudication | If per-key revision fields are required, schema/scorer/tests need an intentional extension. |
| A5 | The coordinator should use a committed explicit campaign index rather than discover every raw directory recursively. | Resume | An alternative append-only event log could satisfy the same invariants. |
| A6 | Pilot fixture choices should be `orders-api.py`, `storefront-deployment.yaml`, and `agent-tool-runner.py`. | Pilot | Different representative fixtures alter the cost estimate; these are all vulnerable dev fixtures with multiple items. |

## Open Questions (RESOLVED)

1. **Which exact model and full CLI output will the valid pilots freeze?**
   - What we know: the latest valid smoke used resolved model `claude-sonnet-5-5` and CLI `Claude Code 2.1.332`; the current environment reports `2.1.333 (Claude Code)`. [VERIFIED: `.planning/phases/12-benchmark-harness/12-15-SUMMARY.md:15-23`; `claude --version`, 2026-12-01]
   - Resolution: treat model availability and complete CLI output as runtime facts, never as values inferred from the earlier smoke. At the Plan 14-02 blocking consent gate, obtain a current non-billing account/CLI model inventory when available; otherwise require the user to name and confirm one exact currently available non-alias model with no planner-selected default. Display that exact requested ID and the complete normalized `claude --version` output before authorization. The three authorized pilots must then record requested/resolved equality for that ID and one identical full CLI output. Plan 14-03 presents and globally freezes those observed runtime pins; any mismatch or inability to establish availability stops rather than substituting another model. [RESOLVED: checker revision 1; CONTEXT D-08]

2. **How should unknown actual cost be reconciled in public totals?**
   - What we know: interruption and post-judge paths can produce null cost while still retaining an invalid attempt. [VERIFIED: `benchmark/run_headless.py:753-765,844-858`]
   - Resolution: public machine and Markdown results separately report known accepted cost, known invalid cost, the count of unknown-cost invalid attempts, conservative cap debits used for enforcement, and total ceiling usage. An unknown actual cost remains `null`/unknown and is never reported or summed as zero; provider-side reconciliation may be documented later without mutating the recorded attempt. [RESOLVED: checker revision 1]

3. **Does “independent confirmation” require two people?**
   - Resolution: proposal and confirmation require two distinct recorded human reviewer identities; a proposer cannot confirm or reject their own proposal. The adjudication validator rejects equal proposer/confirmer identities, and the blocking human-verification checkpoint records the second identity and evidence rationale before application. [RESOLVED: checker revision 1; CONTEXT D-11]

## Environment Availability

| Dependency | Required By | Available | Version | Fallback |
|------------|-------------|-----------|---------|----------|
| Python | campaign/scoring/tests | ✓ | 3.14.6 | none needed [VERIFIED: `python3 --version`, 2026-12-01] |
| Git | baseline staging and commit/hash provenance | ✓ | 2.53.0 | none [VERIFIED: `git --version`, 2026-12-01] |
| Claude Code | paid pilot/baseline | ✓ | full output `2.1.333 (Claude Code)` | stop; do not substitute after freeze [VERIFIED: `claude --version`, 2026-12-01] |
| Baseline commit | staged skill | ✓ | object type `commit` | stop if missing [VERIFIED: `git cat-file -t 5c7f05e6b3f06269ab211364ac181c0ec7c38476`, 2026-12-01] |

**Missing dependencies with no fallback:** none observed. Availability does not authorize paid runs. [VERIFIED: environment probes above]

## Validation Architecture

### Test Framework

| Property | Value |
|----------|-------|
| Framework | Python `unittest` (stdlib) [VERIFIED: `tests/test_benchmark_runner.py`, `tests/test_benchmark_score.py`] |
| Config file | none |
| Quick run command | `python3 -B -m unittest tests.test_benchmark_campaign tests.test_benchmark_summary -v` [ASSUMED new test modules] |
| Existing focused command | `python3 -B -m unittest tests.test_benchmark_runner tests.test_benchmark_score tests.test_benchmark_keys tests.test_benchmark_fixtures -v` [VERIFIED: existing module paths] |
| Full suite command | `python3 -B -m unittest discover -s tests -p 'test_*.py'` [VERIFIED: AGENTS testing convention] |

### Phase Requirements → Test Map

| Req ID | Behavior | Test Type | Automated Command | File Exists? |
|--------|----------|-----------|-------------------|--------------|
| BASE-01 | pilot exclusion, cap formula/rounding, k/tolerance/reserve/ceiling, freeze-commit precondition | unit + protocol validation | `python3 -B -m unittest tests.test_benchmark_campaign -v` | ❌ Wave 0 |
| BASE-02 | exact preflight pins, fixture-major k=3, invalid replacement, reserve/budget stop, interruption resume | unit/integration with fake runner | `python3 -B -m unittest tests.test_benchmark_campaign -v` | ❌ Wave 0 |
| BASE-03 | rounds, Wilson/count preservation, item x/3, adjudication snapshots, holdout-first Markdown, cost/manifest indexes | unit/golden | `python3 -B -m unittest tests.test_benchmark_summary -v` | ❌ Wave 0 |
| BASE-03 | existing matching/tolerance/invalid semantics do not drift | regression | `python3 -B -m unittest tests.test_benchmark_score tests.test_benchmark_keys -v` | ✅ |

### Required Test Cases

- Full CLI output is retained while init semantic-version comparison still passes; an exact version mismatch blocks before launching the fake binary. [ASSUMED]
- Each of baseline SHA, wrapper hash, runner commit/hash, fixture hash, key hash, requested model, resolved model, and CLI mismatch independently blocks launch. [VERIFIED: required pins from CONTEXT D-08]
- Pilot directories can never enter baseline index/metrics. [VERIFIED: CONTEXT D-05]
- Fixtures complete in configured order; invalid attempt retries same fixture; accepted ordinals are stable after resume; interrupted attempt remains invalid. [VERIFIED: CONTEXT D-06-D-09]
- Ninth invalid is recorded; a tenth launch is refused; next launch is refused when less than one cap remains; null cost is not zero. [VERIFIED: CONTEXT D-04,D-06] [ASSUMED: exact boundary policy]
- Incomplete fixture count prevents summary publication. [VERIFIED: `14-CONTEXT.md:115`]
- Three constructed rounds yield expected raw x/n, rate, Wilson interval, mean, and min-max; repeated-run note is present. [VERIFIED: CONTEXT D-15]
- Per-item matrices differ correctly between verbatim views `confirmed_only` and `confirmed_plus_nv`. [VERIFIED: `benchmark/score.py:53,762-765`; CONTEXT D-16]
- Adjudication cannot apply an unconfirmed proposal; final freeze refuses failing key/alignment guards; both score snapshot hashes persist. [VERIFIED: CONTEXT D-11-D-13]
- Renderer puts holdout headline before dev/combined and contains no transcript content. [VERIFIED: CONTEXT D-14,D-17]

### Sampling Rate

- **Per task commit:** new focused tests plus existing scorer/runner module affected by the task. [ASSUMED]
- **Per plan/wave merge:** existing focused benchmark suite and repository guards. [ASSUMED]
- **Phase gate:** full unittest discovery, `score.py --check-keys`, `score.py --check-alignment`, lints/guards, 45 accepted indexed runs, final deterministic render byte-identical across two executions. [VERIFIED: existing commands in `benchmark/README.md:179-185`] [ASSUMED: new completeness/render checks]

### Wave 0 Gaps

- [ ] `tests/test_benchmark_campaign.py` — protocol validation, preflight pins, schedule, reserve, budget, resume.
- [ ] `tests/test_benchmark_summary.py` — rounds, consistency, adjudication snapshots, deterministic JSON/Markdown.
- [ ] Update existing runner tests for full CLI output capture.
- [ ] Update shipped key-set tests from verbatim `{"key_set_version": 1, "tolerance": 3, "tolerance_status": "provisional"}` to tolerance `0` and status `frozen` only in the freeze plan. [VERIFIED: `tests/test_benchmark_keys.py:655-660`; `tests/test_benchmark_fixtures.py:291-297`]

## Security Domain

Security enforcement is enabled at ASVS level 1 in `.planning/config.json`. [VERIFIED: `.planning/config.json`, `security_enforcement`]

### Applicable ASVS Categories

| ASVS Category | Applies | Standard Control |
|---------------|---------|-----------------|
| V2 Validation and Business Logic | yes | Strict closed JSON schemas, bounded numeric limits, and fail-closed campaign state. The repository's ASVS chapter name is verbatim `V2 | Validation and Business Logic`. [VERIFIED: `skills/owasp-security-audit/references/asvs.md:61-65`] |
| V5 File Handling | yes | Resolve paths beneath configured roots, reject symlinks/traversal where relevant, bound files, and hash raw bytes. The verbatim chapter is `V5 | File Handling`. [VERIFIED: `skills/owasp-security-audit/references/asvs.md:67`; existing runner archive guard in `tests/test_benchmark_runner.py:472`] |
| V6 Authentication | no | No user authentication surface. [VERIFIED: local CLI architecture in `benchmark/README.md:3-7`] |
| V7 Session Management | no | Runner uses `--no-session-persistence`; no application session is created. [VERIFIED: `benchmark/run_headless.py:265-272`] |
| V8 Authorization | no | No multi-user authorization boundary; local filesystem/tool permissions remain runner controls. [VERIFIED: `benchmark/run_headless.py:265-272`] |
| V11 Cryptography | limited | Use `hashlib.sha256`; do not invent cryptography. Hashes provide identity/integrity evidence, not signatures. [VERIFIED: `benchmark/run_headless.py:662-663`] |
| V14 Data Protection | yes | Keep transcripts/raw artifacts gitignored, scrub published metadata, and never publish environment values. The verbatim chapter is `V14 | Data Protection`. [VERIFIED: `skills/owasp-security-audit/references/asvs.md:73-76`; `.gitignore:43-44`; `benchmark/run_headless.py:685,827`] |

### Known Threat Patterns

| Pattern | STRIDE | Standard Mitigation |
|---------|--------|---------------------|
| Protocol/fixture/key tampering between attempts | Tampering | Preflight byte hashes and commits before every launch; stop on mismatch. [VERIFIED: CONTEXT D-08] |
| Forged or mixed raw artifacts | Spoofing/Tampering | Join manifest and record by sibling path/run ID; validate schema, pins, hash, and unique campaign sequence. [ASSUMED] |
| Paid run without explicit authorization or above ceiling | Elevation of privilege / financial abuse | Blocking cost-consent checkpoint, per-run cap, reserve and total ceiling checked prelaunch. [VERIFIED: CONTEXT D-04,D-06] |
| Transcript/local path disclosure | Information disclosure | Gitignored raw root, existing scrubbing, publish only hashes/relative paths and aggregates. [VERIFIED: `.gitignore:43-44`; `benchmark/run_headless.py:853-855`; CONTEXT D-17] |
| Post-hoc key fitting | Tampering/Repudiation | Objective evidence rule, independent two-pass confirmation, pre-score retention, initial/final tree hashes. [VERIFIED: CONTEXT D-10-D-13] |
| Invalid output counted as zero | Tampering/false assurance | Existing scorer excludes invalid attempts from numerators and denominators; campaign replaces them. [VERIFIED: `benchmark/score.py:825-869`; CONTEXT D-06] |

## Sources

### Primary (HIGH confidence)

- `.planning/phases/14-baseline-measurement/14-CONTEXT.md` — locked experiment, adjudication, and result decisions.
- `.planning/REQUIREMENTS.md:26-30` — BASE-01 through BASE-03.
- `.planning/ROADMAP.md:154-164` — goal and success criteria.
- `.planning/STATE.md:39,136-170` — baseline SHA and carried harness decisions.
- `benchmark/run_headless.py` — actual single-attempt behavior, manifest, version capture, cost and invalid paths.
- `benchmark/score.py` — actual matching, Wilson intervals, invalid accounting, sweep, and report shape.
- `benchmark/README.md` and `benchmark/RESULTS.md` — public harness contract and publication target.
- `benchmark/keys/*.json` and benchmark tests — actual corpus identities, provisional tolerance, and regression coverage.
- `.planning/phases/12-benchmark-harness/12-CONTEXT.md` and `12-15-SUMMARY.md` — inherited wrapper/model/cost semantics and the valid smoke evidence.

### Secondary (MEDIUM confidence)

- None required. Repository source and locked planning artifacts answer the phase-specific questions more authoritatively than general framework documentation.

### Tertiary (LOW confidence)

- Recommended new filenames, JSON field layouts, $0.10 rounding, unknown-cost debit rule, and plan split are design recommendations listed in the Assumptions Log.
- The research seam proposed Context7/web searches, but no applicable provider was available for the repository-specific questions; cache writes also failed with a sandbox `EPERM`. No external factual claim was substituted for source-code inspection.

## Metadata

**Confidence breakdown:**
- Standard stack: HIGH — no new packages; versions and existing primitives were inspected locally.
- Architecture: HIGH for current runner/scorer boundaries; MEDIUM for recommended new modules and artifact names.
- Pitfalls: HIGH where they follow directly from code/locked decisions; MEDIUM for proposed operational policies.
- Validation: HIGH for existing coverage/gaps; MEDIUM for exact new test-module names.

**Research date:** 2026-12-01
**Valid until:** 2026-12-08 for CLI/model availability; stable until code changes for repository architecture.
