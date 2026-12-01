# Phase 14: Baseline Measurement - Discussion Log

> **Audit trail only.** Do not use as input to planning, research, or execution agents.
> Decisions are captured in CONTEXT.md — this log preserves the alternatives considered.

**Date:** 2026-12-01
**Phase:** 14-baseline-measurement
**Areas discussed:** Cost pilot and frozen limits, Run acceptance protocol, Adjudication and key freeze, Results presentation

---

## Cost pilot and frozen limits

### Cost pilot fixtures

| Option | Description | Selected |
|--------|-------------|----------|
| Three representative fixtures | One web/API, one Kubernetes, and one LLM/agent fixture | ✓ |
| Two boundary fixtures | Cheapest/simple and most expensive/complex | |
| Three largest fixtures | Conservative worst-case estimate | |

**User's choice:** Three representative fixtures.

### Accepted runs per fixture

| Option | Description | Selected |
|--------|-------------|----------|
| `k = 3` | 45 accepted runs over 15 fixtures | ✓ |
| `k = 5` | 75 accepted runs with more variability evidence | |
| Budget-derived `k` | Largest value of at least 3 that fits a total budget | |

**User's choice:** `k = 3`.

### Primary line tolerance

| Option | Description | Selected |
|--------|-------------|----------|
| Tolerance `3` | Keep the provisional primary rule | |
| Alignment study | Choose from fixture spans and scanner alignment before model runs | |
| Tolerance `0` | Require exact cited lines | ✓ |

**User's choice:** Exact-line matching, with the existing sweep retained as sensitivity reporting.

### Budget freeze

| Option | Description | Selected |
|--------|-------------|----------|
| Data-derived cap | 1.5× highest valid pilot cost, rounded up; 20% invalid reserve | ✓ |
| Fixed `$1` | Simple cap with a `$60` total ceiling | |
| Provisional `$2` | Preserve the Phase 12 provisional cap | |

**User's choice:** Data-derived cap and total ceiling.

---

## Run acceptance protocol

### Invalid attempts

| Option | Description | Selected |
|--------|-------------|----------|
| Replace immediately | Record reason, retry same fixture, stop if reserve/budget is exhausted | ✓ |
| Replace after schedule | Finish other fixtures before retrying invalid attempts | |
| No replacement | Keep fewer accepted runs | |

**User's choice:** Immediate replacement.

### Run ordering

| Option | Description | Selected |
|--------|-------------|----------|
| Fixture-major | Complete three accepted runs for one fixture before the next | ✓ |
| Round-robin | Run every fixture once per round | |
| Seeded shuffle | Randomize from a recorded seed | |

**User's choice:** Fixture-major.

### Environment pins

| Option | Description | Selected |
|--------|-------------|----------|
| Fail closed on every pin | Exact model, CLI, SHAs, wrapper, runner, fixture and key hashes | ✓ |
| Model and CLI only | Warn on other differences | |
| Model only | Minimal pinning | |

**User's choice:** Fail closed on all protocol pins.

### Interruption recovery

| Option | Description | Selected |
|--------|-------------|----------|
| Resume accepted manifests | Record interruption, revalidate pins, continue same fixture | ✓ |
| Restart fixture | Discard earlier accepted runs for current fixture | |
| Restart campaign | Discard all earlier accepted runs | |

**User's choice:** Resume from accepted manifests.

---

## Adjudication and key freeze

### Permitted key changes

| Option | Description | Selected |
|--------|-------------|----------|
| Objective corrections only | Correct demonstrable key defects; never fit keys to model output | ✓ |
| Ambiguity cleanup | Also relax items judged ambiguous after seeing output | |
| No changes | Preserve defective keys and report limitations | |

**User's choice:** Objective corrections only.

### Approval

| Option | Description | Selected |
|--------|-------------|----------|
| Two-pass review | Evidence-backed proposal plus independent confirmation | ✓ |
| Single maintainer | One evidence-backed approval | |
| Automated checks only | Permit only script-proven changes | |

**User's choice:** Two-pass review.

### Score preservation

| Option | Description | Selected |
|--------|-------------|----------|
| Keep both score sets | Preserve pre-adjudication scores and publish final-key headline scores | ✓ |
| Replace with final scores | Retain only re-scored final tables | |
| Original headline | Keep original scores primary | |

**User's choice:** Keep both, with final-key scores as headline.

### Key freeze

| Option | Description | Selected |
|--------|-------------|----------|
| Global freeze | Freeze dev and holdout together with a recorded key-tree hash | ✓ |
| Split freeze | Freeze dev and holdout separately | |
| Phase 16 freeze | Permit Phase 15 key changes | |

**User's choice:** Global freeze before Phase 15.

---

## Results presentation

### Headline population

| Option | Description | Selected |
|--------|-------------|----------|
| Holdout only | Holdout drives headline; dev and combined are secondary | ✓ |
| All fixtures | Pool dev and holdout for headline | |
| Side by side | No single headline population | |

**User's choice:** Holdout-only headline.

### Run-to-run spread

| Option | Description | Selected |
|--------|-------------|----------|
| Replicate rounds | Three corpus rounds with raw counts, rates, mean and min–max | ✓ |
| Per-fixture only | No corpus-level round construction | |
| Pooled only | One aggregate without separate spread | |

**User's choice:** Three replicate-round metrics.

### Consistency detail

| Option | Description | Selected |
|--------|-------------|----------|
| Per-item matrix | `x/3` by item and fixture for both status views | ✓ |
| Fixture summary | Counts of items found in 0–3 runs | |
| Matrix and summary | Publish both forms | |

**User's choice:** Per-item matrix.

### Invalid attempts and cost

| Option | Description | Selected |
|--------|-------------|----------|
| Aggregates plus manifest index | Reason/fixture counts, cost totals, budget usage, manifest paths/hashes | ✓ |
| Every attempt inline | Full attempt list in `RESULTS.md` | |
| Totals only | Omit reason and fixture detail | |

**User's choice:** Aggregates plus manifest index; no raw transcript content.

## Claude's Discretion

- Exact pilot fixture IDs and exact pinned model/CLI selection.
- Budget rounding increment and results artifact layout.
- Table ordering and presentation of the scorer's existing strict/lenient views.

## Deferred Ideas

None.
