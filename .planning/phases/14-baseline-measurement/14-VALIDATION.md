---
phase: "14"
slug: "baseline-measurement"
status: validated
nyquist_compliant: true
wave_0_complete: true
created: "2026-12-01"
validated: "2026-12-02"
validated_commit: "9020b22aa912ccf54e4939d404325c7dffb4193a"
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
| **Observed runtime** | Focused six-module suite: 369 tests in 27.424s; full suite: 532 tests in 37.860s |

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
| 14-W0-01 | 14-01 | 1 | BASE-01, BASE-02 | T-14-01 / T-14-03 | Protocol pins, schedule, reserve, budget, and resume fail closed | unit + fake-runner integration | `python3 -B -m unittest tests.test_benchmark_campaign -v` | ✅ | ✅ green |
| 14-W0-02 | 14-01 | 1 | BASE-03 | T-14-02 / T-14-04 | Rounds, consistency, adjudication snapshots, and Markdown are deterministic and scrubbed | unit + golden | `python3 -B -m unittest tests.test_benchmark_summary -v` | ✅ | ✅ green |
| 14-R-01 | 14-01 | 1 | BASE-01, BASE-02 | T-14-01 | Full CLI output is retained while semantic version comparison and exact pin checks still pass | regression | `python3 -B -m unittest tests.test_benchmark_runner -v` | ✅ | ✅ green |
| 14-R-02 | 14-01, 14-03, 14-06 | 1, 3, 6 | BASE-03 | T-14-04 | Matching, invalid-run, key and fixture semantics remain fixed; shipped tolerance intentionally freezes at 0 | regression | `python3 -B -m unittest tests.test_benchmark_score tests.test_benchmark_keys tests.test_benchmark_fixtures -v` | ✅ | ✅ green |

*Status: ⬜ pending · ✅ green · ❌ red · ⚠️ flaky*

### Executed task coverage

All 17 tasks have automated behavior checks or read-only artifact verification. Authorization and source-review judgments remain distinct from automated proof. Wave numbers follow the plans; Wave 0 denotes the tooling prerequisite delivered by Plan 14-01.

| Task | Wave | Requirements | Concrete verification evidence | Result |
|---|---|---|---|---|
| 14-01-1 | 1 | BASE-01/02/03 | `CampaignTracerTests`, `SummaryTracerTests`: protocol → joined attempt → score → render; incomplete publication refused | COVERED |
| 14-01-2 | 1 | BASE-01/02 | `PinAndResumeTests`, `PilotSelectionTests`, full CLI regression in `test_benchmark_runner.py` | COVERED |
| 14-01-3 | 1 | BASE-03 | `SummaryViewsTests`, `AdjudicationTests`, `SnapshotCliTests`; scorer/key/fixture regressions | COVERED |
| 14-02-1 | 2 | BASE-01 | `PilotSelectionTests`: exact selection, no-write/no-call dry-run, CLI/model drift refusal; actual consent recorded below | COVERED |
| 14-02-2 | 2 | BASE-01 | `PilotRevisionTests`; actual retained pilot validation: three valid observations plus one preserved budget-invalid attempt | COVERED |
| 14-02-3 | 2 | BASE-01 | `PilotSummaryTests`; canonical `--stage pilot --json-out benchmark/results/pilot-summary.json --check` passed in Plan 14-02 | COVERED |
| 14-03-1 | 3 | BASE-01/02 | `FreezeAndLaunchTests`: no-write candidate and real bytes match; actual approved candidate SHA ac393d1e… | COVERED |
| 14-03-2 | 3 | BASE-01/02 | `FreezeAndLaunchTests`, `ShippedKeySetTests`, `LintsAndKeys.test_key_set_tolerance_recorded`; 289 tests passed at protocol freeze | COVERED |
| 14-04-1 | 4 | BASE-02/03 | Actual `run_campaign.py check --dry-run` passed before calls; user override and frozen bundle authorization recorded below | COVERED |
| 14-04-2 | 4 | BASE-02 | Actual final campaign check: 45 accepted, three per fixture, zero invalid, complete/no next fixture; `PinAndResumeTests` cover invalid/resume branches | COVERED |
| 14-04-3 | 4 | BASE-03 | Actual pre generation/check byte equality; `SnapshotCliTests` covers committed original-key reconstruction and tamper refusal | COVERED |
| 14-05-1 | 5 | BASE-03 | `AdjudicationTests`: field/evidence/path/before-hash checks; actual ledger validation and all 15 fixture/key source reviews | COVERED |
| 14-05-2 | 5 | BASE-03 | `AiAdjudicationTests`: closed v2, distinct identities, no self-confirmation/rejection; retained independent review supports all three dispositions | COVERED |
| 14-05-3 | 5 | BASE-03 | `AiSnapshotCliTests`, guarded application/rollback tests; 166 summary/key/fixture tests and actual key/alignment/leak/hygiene passed | COVERED |
| 14-06-1 | 6 | BASE-03 | Actual ready-to-freeze bytes matched user-approved candidate SHA 88e5bfe2…; three accepted, zero unresolved; approval below | COVERED |
| 14-06-2 | 6 | BASE-03 | Separate freeze commit 34ce353 precedes publication 9020b22; 166 tests and approved whole-tree hash equality | COVERED |
| 14-06-3 | 6 | BASE-03 | `BenchmarkDocs`, full 532-test suite, focused 369-test suite, actual final repeated render and `--check`, all repository guards | COVERED |

### Requirement classification

| Requirement | Status | Test files and evidence |
|---|---|---|
| BASE-01 | COVERED | `test_benchmark_campaign.py` selection/revision/freeze tests; `test_benchmark_summary.py` pilot accounting; committed cost-only pilot and protocol |
| BASE-02 | COVERED | `test_benchmark_campaign.py` pin/resume/reserve/identity tests; `test_benchmark_runner.py` full CLI and evidence tests; actual complete 45-record index |
| BASE-03 | COVERED | `test_benchmark_summary.py` views/adjudication/snapshots/privacy; `test_benchmark_score.py` scoring/Wilson; `test_benchmark_keys.py` and `test_benchmark_fixtures.py` guards/publication; final reproducible artifacts |

Coverage audit found zero missing or partial automated requirement checks. No extra tests, source changes, paid calls or redundant test reruns were needed. This is a coverage conclusion, not a claim that schema checks authenticate reviewers or establish scientific ground-truth validity.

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
- User-authorized AI review uses closed ledger v2 with required `review_mode: ai_independent` and bounded `review_limitations`; legacy human v1 remains valid. Missing/unknown mode, malformed limitations and extra fields fail. Distinct-agent confirmation is required for accepted and rejected proposals; normalized self-confirmation cannot mutate keys. Final JSON/Markdown disclose AI review and recorded limitations while pre-snapshot bytes stay unchanged. `AiAdjudicationTests` and `AiSnapshotCliTests` cover these paths.
- Holdout headline sections precede dev/combined sections and published Markdown contains no transcript content.
- Two consecutive renders from identical inputs are byte-identical.

---

## Wave 0 Requirements

- [x] `tests/test_benchmark_campaign.py` — protocol validation, preflight pins, schedule, reserve, budget, and resume.
- [x] `tests/test_benchmark_summary.py` — replicate rounds, item consistency, adjudication snapshots, deterministic JSON and Markdown.
- [x] Extend `tests/test_benchmark_runner.py` for full CLI output capture.
- [x] Update existing key-set assertions from tolerance `3` / `provisional` to tolerance `0` / `frozen` only in the protocol-freeze plan.

---

## Manual-Only Verifications

| Behavior | Requirement | Why Not Fully Automated | Recorded disposition |
|----------|-------------|------------|-------------------|
| Cost pilot authorization and model selection | BASE-01 | Paid external calls require user authority | User supplied `authorize pilot model claude-opus-5-5 ceiling USD 1.50`, then `authorize pilot model claude-opus-5-5 ceiling USD 4.50` and `fiyat konusunu dusunmeden devam et`. Plan 14-02 records the stopped budget-invalid call, explicit replacement, original evidence retention and inclusive USD 2.3219472 cost. No invented consent phrase. |
| Scientific protocol freeze | BASE-01/02 | User chooses the experiment | Exact `approve-protocol-bundle` preceded freeze 5cb4359; committed SHA ac393d1efb2ebb52f798c71460c6548f24c8d45f95fa49b722b623d8f6f3c1f2 matched displayed candidate. Model claude-opus-5-5, CLI 2.1.334 (Claude Code), k=3, primary tolerance 0, USD 1 cap / USD 54 allowance. |
| Baseline campaign authorization | BASE-02 | Paid external calls require user authority | Existing `fiyat konusunu dusunmeden devam et` explicitly superseded redundant numeric confirmation; subsequent scientific bundle approval did not change frozen bounds. Actual campaign retained 45 accepted, zero invalid, USD 26.4685118; protocol commit preceded every attempt. |
| Two-pass key adjudication | BASE-03 | Semantic evidence and independent execution cannot be proven solely by schema validation | User `o zaman dedigin gibi yap` accepted the recommendation to replace two-human adjudication with independently reviewed AI technical adjudication. Proposer `AI:execute_14_01`; reviewer `AI:independent_adjudication`. All three proposals accepted after source-first review, persisted in `benchmark/adjudication-review.md` and ledger v2. No human adjudication is claimed. Ambiguous cases unchanged. |
| Global final-key freeze | BASE-03 | One-way comparison identity requires explicit user choice | Exact `approve-final-key-freeze` authorized tree 39159a349dd5caaad2832daf55169ee6719ef10f9ae483f34dbf71830fd36514. Candidate bytes rechecked; freeze 34ce353 precedes final publication 9020b22. Later key correction invalidates comparison until formal re-score/rerun. |

## Evidence and Interpretation Boundary

- Latest full run at publication source `9020b22`: 532 tests passed in 37.860s. Focused six-module run: 369 passed in 27.424s. Local captured logs are `/private/tmp/phase14-final-full-tests.log` and `/private/tmp/phase14-final-focused-tests.log`; durable result summaries are in `14-06-SUMMARY.md`. No source changes followed these runs.
- Final `--stage final --json-out benchmark/results/baseline-summary.json --markdown-out benchmark/RESULTS.md --check` passed, using exactly the same 45 indexed outputs. Repeated JSON/Markdown bytes matched. Key/alignment/leak/hygiene, edition consistency and version-drift guards passed.
- Original snapshot SHA remains `4eacdc0e2f11e0b7cbec95c18cc36b2e6bc0e299eb95ac3085acf7814d03a7da`. Final JSON SHA is `20b39a025babd4b44ec6e4fcf8709fda63f0c76c253a5d312eda6b531ec5056b`; Markdown SHA is `9b7c090f9b0c634d5b959684837ddbd0531871ce2b9a24e21366922afa64d8d4`.
- Pilot CLI budget overshoot is observed and disclosed; the parameter is a stop threshold, not an exact-charge guarantee. Tests cover inclusive invalid costs, explicit revision, immutable failed evidence, unknown/new failure refusal and downstream provenance.
- Material scientific limitation remains: fulfilment failed-attempt counter lost updates overlap FA-T4's secure-negative span. The frozen secure twin cannot represent that positive omission. Tests prove reproducibility against the approved keys, not unbiased superiority or defect-free twins. The limitation is retained in review, ledger, README and final report. A future corpus/protocol correction and re-evaluation is separate work, not an unresolved automation coverage gap.

---

## Validation Sign-Off

- [x] All tasks have `<automated>` verification or Wave 0 dependencies.
- [x] Sampling continuity: no three consecutive offline implementation tasks without automated verification; per-plan summaries retain checks and RED/GREEN evidence.
- [x] Wave 0 covers all missing test references.
- [x] No watch-mode flags.
- [x] Observed focused/full offline feedback latency is under 60 seconds.
- [x] Paid runs were authorized by explicit user consent and recorded overrides; scientific freeze gates remained separate.
- [x] `nyquist_compliant: true` set after all required tests exist and pass.

**Validation outcome:** validated; zero automated coverage gaps. Authorization and independent AI review evidence are recorded above; this audit is not human adjudication and does not mark the phase complete.

## Validation Audit 2026-12-02

| Metric | Count |
|---|---|
| Gaps found | 0 |
| Resolved | 0 |
| Escalated | 0 |

## Post-review regression update

At 056fb102, 48 focused campaign/summary tests and 535 full repository tests passed after CR-01/CR-02 and T-14-20 remediation. Existing prior-phase tests are included in full discovery; no source changes followed this run. Independent reviewer additionally reran the three critical regressions. All 234 frozen/private hashes are unchanged. No new automated coverage gaps.
