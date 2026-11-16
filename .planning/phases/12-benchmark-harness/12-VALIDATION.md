---
phase: "12"
slug: "benchmark-harness"
# status lifecycle: draft (seeded by plan-phase) → validated (set by validate-phase §6)
# audit-milestone §5.5 distinguishes NOT-VALIDATED (draft) from PARTIAL (validated + nyquist_compliant: false) (#2117)
status: draft
nyquist_compliant: false
wave_0_complete: false
created: "2026-11-16"
---

# Phase 12 — Validation Strategy

> Per-phase validation contract for feedback sampling during execution.

---

## Test Infrastructure

| Property | Value |
|----------|-------|
| **Framework** | stdlib `unittest` (Python 3.9 floor) |
| **Config file** | none — existing `tests/__init__.py`, discovery by name |
| **Quick run command** | `python3 -B -m unittest discover -s tests -p "test_benchmark*.py"` |
| **Full suite command** | `python3 -B -m unittest discover` |
| **Estimated runtime** | ~10 seconds |

---

## Sampling Rate

- **After every task commit:** Run `python3 -B -m unittest discover -s tests -p "test_benchmark*.py"`
- **After every plan wave:** Run `python3 -B -m unittest discover` plus `python3 scripts/check_edition_consistency.py`, `python3 scripts/lint_skill_md.py skills`, `python3 scripts/check_version_drift.py`
- **Before `/gsd-verify-work`:** Full suite and the three guards green; `git status --porcelain` empty after the mocked runner test; the one live smoke run (D-10) recorded
- **Max feedback latency:** 30 seconds

---

## Per-Task Verification Map

Filled in by the planner/executor per plan. Requirement → test mapping (from 12-RESEARCH.md § Validation Architecture):

| Requirement | Test Type | Automated Command | File Exists | Status |
|-------------|-----------|-------------------|-------------|--------|
| BENCH-01 | unit | `python3 -B -m unittest tests.test_benchmark_fixtures -v` | ❌ W0 | ⬜ pending |
| BENCH-02 | unit | `python3 -B -m unittest tests.test_benchmark_keys -v` | ❌ W0 | ⬜ pending |
| BENCH-03 | unit + subprocess | `python3 -B -m unittest tests.test_benchmark_lints -v` | ❌ W0 | ⬜ pending |
| BENCH-04 | unit | `python3 -B -m unittest tests.test_benchmark_score -v` | ❌ W0 | ⬜ pending |
| BENCH-05 | unit (fake `claude` binary) | `python3 -B -m unittest tests.test_benchmark_runner -v` | ❌ W0 | ⬜ pending |
| BENCH-06 | unit | `python3 -B -m unittest tests.test_benchmark_adapter -v` | ❌ W0 | ⬜ pending |

*Status: ⬜ pending · ✅ green · ❌ red · ⚠️ flaky*

---

## Wave 0 Requirements

- [ ] `tests/test_benchmark_fixtures.py`, `tests/test_benchmark_keys.py`, `tests/test_benchmark_lints.py`, `tests/test_benchmark_score.py`, `tests/test_benchmark_runner.py`, `tests/test_benchmark_adapter.py` (load scripts by path like `tests/test_quick_scan.py`; `sys.dont_write_bytecode = True`)
- [ ] `tests/data/fake_claude.py` plus sanitized recorded stream-json samples (good run, init mutations, no block, malformed block, budget cap, non-success result)
- [ ] Shared helper that builds leak/hygiene probe strings at runtime (so tracked test files never contain the literal probes)

---

## Manual-Only Verifications

| Behavior | Requirement | Why Manual | Test Instructions |
|----------|-------------|------------|-------------------|
| One live headless smoke run at SHA `5c7f05e6b3f06269ab211364ac181c0ec7c38476` on one dev fixture passes the `system/init` assertion, `skill_invoked` evidence and extraction; cost recorded | BENCH-05 (D-10) | Paid model call | Run the documented `run_headless.py` command from the plan with an explicit `--model`; confirm manifest under gitignored `benchmark/results/raw/` and `git status --porcelain` empty |

---

## Validation Sign-Off

- [ ] All tasks have `<automated>` verify or Wave 0 dependencies
- [ ] Sampling continuity: no 3 consecutive tasks without automated verify
- [ ] Wave 0 covers all MISSING references
- [ ] No watch-mode flags
- [ ] Feedback latency < 30s
- [ ] `nyquist_compliant: true` set in frontmatter

**Approval:** pending
