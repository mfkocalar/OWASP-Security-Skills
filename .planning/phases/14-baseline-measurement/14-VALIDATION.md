---
phase: "14"
slug: "baseline-measurement"
status: draft
nyquist_compliant: false
wave_0_complete: false
created: "2026-12-01"
---

# Phase 14 — Validation Strategy

> Per-phase validation contract for feedback sampling during execution.

---

## Test Infrastructure

| Property | Value |
|----------|-------|
| **Framework** | Python `unittest` (stdlib) |
| **Config file** | none |
| **Quick run command** | `python3 -B -m unittest tests.test_benchmark_campaign tests.test_benchmark_summary -v` |
| **Existing focused command** | `python3 -B -m unittest tests.test_benchmark_runner tests.test_benchmark_score tests.test_benchmark_keys tests.test_benchmark_fixtures -v` |
| **Full suite command** | `python3 -B -m unittest discover -s tests -p 'test_*.py'` |
| **Estimated runtime** | ~45 seconds after Wave 0 |

---

## Sampling Rate

- **After every task commit:** Run the new focused campaign/summary tests plus any directly affected existing benchmark module.
- **After every plan wave:** Run the existing focused benchmark suite and the repository guards named by the plan.
- **Before `/gsd-verify-work`:** Full unittest discovery, key checks, alignment checks, and deterministic render checks must be green.
- **Max feedback latency:** 60 seconds for offline checks. Paid campaign runs are explicit execution checkpoints, not routine feedback tests.

---

## Per-Task Verification Map

| Task ID | Plan | Wave | Requirement | Threat Ref | Secure Behavior | Test Type | Automated Command | File Exists | Status |
|---------|------|------|-------------|------------|-----------------|-----------|-------------------|-------------|--------|
| 14-W0-01 | TBD | 0 | BASE-01, BASE-02 | T-14-01 / T-14-03 | Protocol pins, schedule, reserve, budget, and resume fail closed | unit + fake-runner integration | `python3 -B -m unittest tests.test_benchmark_campaign -v` | ❌ W0 | ⬜ pending |
| 14-W0-02 | TBD | 0 | BASE-03 | T-14-02 / T-14-04 | Rounds, consistency, adjudication snapshots, and Markdown are deterministic and scrubbed | unit + golden | `python3 -B -m unittest tests.test_benchmark_summary -v` | ❌ W0 | ⬜ pending |
| 14-R-01 | TBD | TBD | BASE-01, BASE-02 | T-14-01 | Full CLI output is retained while semantic version comparison and exact pin checks still pass | regression | `python3 -B -m unittest tests.test_benchmark_runner -v` | ✅ | ⬜ pending |
| 14-R-02 | TBD | TBD | BASE-03 | T-14-04 | Existing matching, tolerance, invalid-run, key, and fixture semantics do not drift | regression | `python3 -B -m unittest tests.test_benchmark_score tests.test_benchmark_keys tests.test_benchmark_fixtures -v` | ✅ | ⬜ pending |

*Status: ⬜ pending · ✅ green · ❌ red · ⚠️ flaky*

---

## Required Test Cases

- Every frozen pin mismatch blocks before launching the fake Claude binary.
- Pilot directories can never enter the baseline index or metrics.
- Invalid attempts retry the same fixture; accepted ordinals remain stable across resume.
- The ninth invalid attempt is recorded and a tenth launch is refused; unknown cost is never treated as zero.
- A fixture with fewer than three accepted runs prevents final publication.
- Three constructed corpus rounds preserve raw counts, rates, Wilson intervals, mean, and min–max.
- Per-item `x/3` differs correctly between `confirmed_only` and `confirmed_plus_nv`.
- An unconfirmed adjudication proposal cannot change keys; final freeze refuses failing key or alignment guards.
- Holdout headline sections precede dev/combined sections and published Markdown contains no transcript content.
- Two consecutive renders from identical inputs are byte-identical.

---

## Wave 0 Requirements

- [ ] `tests/test_benchmark_campaign.py` — protocol validation, preflight pins, schedule, reserve, budget, and resume.
- [ ] `tests/test_benchmark_summary.py` — replicate rounds, item consistency, adjudication snapshots, deterministic JSON and Markdown.
- [ ] Extend `tests/test_benchmark_runner.py` for full CLI output capture.
- [ ] Update existing key-set assertions from tolerance `3` / `provisional` to tolerance `0` / `frozen` only in the protocol-freeze plan.

---

## Manual-Only Verifications

| Behavior | Requirement | Why Manual | Test Instructions |
|----------|-------------|------------|-------------------|
| Cost pilot authorization and model selection | BASE-01 | Incurs paid external model calls and fixes the model/CLI pins | Confirm the three chosen pilot fixtures, exact model ID, full CLI version, and maximum authorized pilot spend before launching. |
| Baseline campaign authorization | BASE-02 | Incurs up to 54 paid attempts under the frozen ceiling | Confirm the protocol-freeze commit predates every baseline attempt and approve the frozen total budget before campaign launch. |
| Two-pass key adjudication | BASE-03 | Independent semantic confirmation cannot be proven solely by code | Record proposer evidence and independent confirmer identity/disposition for every objective key correction. |

---

## Validation Sign-Off

- [ ] All tasks have `<automated>` verification or Wave 0 dependencies.
- [ ] Sampling continuity: no three consecutive offline implementation tasks without automated verification.
- [ ] Wave 0 covers all missing test references.
- [ ] No watch-mode flags.
- [ ] Offline feedback latency stays under 60 seconds.
- [ ] Paid runs occur only behind explicit cost checkpoints.
- [ ] `nyquist_compliant: true` set after all required tests exist and pass.

**Approval:** pending
