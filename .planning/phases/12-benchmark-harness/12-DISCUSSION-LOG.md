# Phase 12: Benchmark Harness - Discussion Log

> **Audit trail only.** Do not use as input to planning, research, or execution agents.
> Decisions are captured in CONTEXT.md — this log preserves the alternatives considered.

**Date:** 2026-11-14
**Phase:** 12-benchmark-harness
**Areas discussed:** Fixture corpus shape, Wrapper & output extraction, Headless runner limits, Scanner arm credit

---

## Fixture corpus shape

| Option | Description | Selected |
|--------|-------------|----------|
| Weighted spread | Mostly Top 10 + API, a few K8s and LLM/agent items | ✓ |
| Web + API only | Denser counts, routing unmeasured | |
| Even across all standards | Broadest, very few items per category | |

| Option | Description | Selected |
|--------|-------------|----------|
| Python + JS + YAML | Matches examples and quick_scan includes | ✓ |
| Add Go/Java too | Language-agnostic test, skews scanner arm | |
| You decide | Researcher picks | |

| Option | Description | Selected |
|--------|-------------|----------|
| Single realistic module | 60–200 lines, secure twin as separate file | ✓ |
| Small multi-file apps | Cross-file traces, costlier, harder keys | |
| Mix of both | Mostly single, 1–2 directory fixtures | |

| Option | Description | Selected |
|--------|-------------|----------|
| ~60/40 stratified | Balanced item types in both halves | ✓ |
| 50/50 stratified | Larger holdout, less dev tuning material | |
| 70/30 | More dev, wider holdout intervals | |

**User's choice:** All recommended options.

---

## Wrapper & output extraction

| Option | Description | Selected |
|--------|-------------|----------|
| Prompt suffix | Visible, identical across arms | ✓ |
| --append-system-prompt | Stronger, less visible | |
| Researcher decides | Pilot both | |

| Option | Description | Selected |
|--------|-------------|----------|
| Final fenced json block | No Write permission, works with markdown-only skill | ✓ |
| Write findings.json | Needs Write; pre-core may not comply | |
| File, fallback to block | Two extraction paths | |

| Option | Description | Selected |
|--------|-------------|----------|
| Separate cwe + owasp lists | Matches research #9; flags CTR-05 wording | ✓ |
| Single 'code' array, mixed | Literal CTR-05 names, alias step later | |
| You decide | | |

| Option | Description | Selected |
|--------|-------------|----------|
| confirmed / needs_validation | Minimal, identical for core | ✓ |
| All three incl. rejected | Likely noise for pre-core | |

**User's choice:** All recommended options.

---

## Headless runner limits

| Option | Description | Selected |
|--------|-------------|----------|
| Allow quick_scan only | Real skill behaviour, no arbitrary shell | ✓ |
| No Bash at all | Cripples the documented scan step | |
| Bash(python3 *) | Broad, injection-steerable | |

| Option | Description | Selected |
|--------|-------------|----------|
| One smoke run | Proves pipeline, first cost data point | ✓ |
| No live run | Mock only | |
| 2–3 pilot runs | Pulls BASE-01 into Phase 12 | |

| Option | Description | Selected |
|--------|-------------|----------|
| --max-budget-usd flag, default set | Provisional ~$2, Phase 14 freezes | ✓ |
| No cap in Phase 12 | | |

| Option | Description | Selected |
|--------|-------------|----------|
| Required --model arg | No silent default | ✓ |
| Default to current Opus | Drift risk | |

**User's choice:** All recommended options.

---

## Scanner arm credit

| Option | Description | Selected |
|--------|-------------|----------|
| Adapter-side pattern→CWE table | Both views scored, quick_scan untouched | ✓ |
| Lenient only | Strict view n/a for scanner | |
| Add CWE to quick_scan.py | Changes skill after baseline SHA | |

| Option | Description | Selected |
|--------|-------------|----------|
| All 'confirmed' | Exposes true FP rate | ✓ |
| All 'needs_validation' | Empty confirmed-only view | |
| Per-pattern table | Judgment table to defend | |

| Option | Description | Selected |
|--------|-------------|----------|
| Same rule as model arms | One matching rule (#21) | ✓ |
| Dedupe by line before scoring | Arm-specific preprocessing | |

**User's choice:** All recommended options.

---

## Claude's Discretion

- Key file format, wrapper wording, provisional line tolerance, results layout, lint internals, init/contamination check implementation, concrete pattern→CWE choices.

## Deferred Ideas

- CWE metadata in quick_scan.py itself (later milestone)
- Per-pattern scanner status table
- Dedicated MASVS/mobile fixtures
