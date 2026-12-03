# Roadmap: OWASP Security Skills

## Overview

v1.0 made the repo an installable, spec-compliant Claude Code plugin, and v1.1 brought every cited OWASP edition current. v1.2 changes what an audit produces and measures whether the change helps. The audit skill gets a verifiable output contract: three finding verdicts, severity kept separate from detection confidence, OWASP and CWE IDs checked against the repo's own index, a coverage ledger that tells "reviewed" apart from "never looked at", and a recorded refutation step. A repo-root `benchmark/` scores the skill on in-repo fixtures before and after that change. The phase order follows from the measurement. Behaviour-changing debt lands first, so the baseline measures the fixed skill. The harness and the contract come next, and neither touches anything the baseline runs. The baseline is recorded before the skill changes, refutation is written against the baseline's observed errors, and the re-measurement reuses the same protocol, with headline numbers taken from the holdout only. Two items from the research plan are already on `main` and are not planned here: the WR-04..06 fixes (quick task 261114-qo3) and the CC BY-SA 4.0 license split (quick task 261114-qxw).

## Milestones

- ✅ **v1.0 — OWASP Security Skills Modernization** — Phases 1–5 (shipped 2026-07-29, PR #4)
- ✅ **v1.1 — OWASP Edition Refresh** — Phases 6–10 (shipped 2026-11-09, PRs #5–#7, plugin 1.1.0)
- 🚧 **v1.2 — Measured Audit Core** — Phases 11–16 (in progress)

## Phases

**Phase Numbering:**

- Integer phases (11, 12, 13): Planned milestone work
- Decimal phases (12.1, 12.2): Urgent insertions (marked with INSERTED)

Decimal phases appear between their surrounding integers in numeric order.

<details>
<summary>✅ v1.0 — OWASP Security Skills Modernization (Phases 1–5) — SHIPPED 2026-07-29</summary>

Full phase detail archived: [milestones/v1.0-ROADMAP.md](milestones/v1.0-ROADMAP.md) · requirements: [milestones/v1.0-REQUIREMENTS.md](milestones/v1.0-REQUIREMENTS.md)

- [x] Phase 1: Plugin/Marketplace Foundation (3/3 plans) — completed 2026-07-20
- [x] Phase 2: OWASP Top 10 Version Refresh (2/2 plans) — completed 2026-07-21
- [x] Phase 3: Remaining Standards Verification & Refresh (4/4 plans) — completed 2026-07-23
- [x] Phase 4: SKILL.md Conversion & Legacy Retirement (5/5 plans) — completed 2026-07-24
- [x] Phase 5: Packaging Validation & Credibility Polish (6/6 plans) — completed 2026-07-28

</details>

<details>
<summary>✅ v1.1 — OWASP Edition Refresh (Phases 6–10) — SHIPPED 2026-11-09</summary>

Full phase detail archived: [milestones/v1.1-ROADMAP.md](milestones/v1.1-ROADMAP.md) · requirements: [milestones/v1.1-REQUIREMENTS.md](milestones/v1.1-REQUIREMENTS.md) · phases: [milestones/v1.1-phases/](milestones/v1.1-phases/)

- [x] Phase 6: Kubernetes 2025 Crosswalk & Label Correction (2/2 plans) — completed 2026-09-20
- [x] Phase 7: LLM Top 10 2026 Refresh (3/3 plans) — completed 2026-10-04
- [x] Phase 8: ASVS 5.0.0 V-Series Remap (3/3 plans) — completed 2026-10-04
- [x] Phase 9: MASWE Companion Addition (1/1 plan) — completed 2026-11-09
- [x] Phase 10: Cross-Cutting Consistency Sweep (3/3 plans) — completed 2026-11-09

</details>

### v1.2 — Measured Audit Core

**Milestone Goal:** Turn the repo's OWASP knowledge into a verifiable, measurable audit-output layer that any auditor can consume, and prove each improvement against a baseline.

- [x] **Phase 11: Pre-Baseline Debt Paydown** - Finish the ASVS V10/V17 enumeration, scope SKILL.md's ASVS reading guidance to chapters, close the deferred wording nits and ship `tests/`, then record the post-debt SHA the baseline will measure (completed 2026-11-14)
- [x] **Phase 12: Benchmark Harness** - Neutral fixtures with answer keys, leak and hygiene lints, a stdlib scorer with intervals, a clean-room headless runner and a scored `quick_scan` arm, all under repo-root `benchmark/` (completed 2026-12-01)
- [x] **Phase 13: Findings & Coverage Contract** - Draft-07 findings and coverage-ledger schemas, a fail-closed stdlib validator with semantic checks, a schema-to-prose sync guard and a SARIF mapping table, with no `SKILL.md` edit (completed 2026-12-01)
- [x] **Phase 14: Baseline Measurement** - Freeze `k`, line tolerance and budget from pilot cost, run the pre-core skill at the post-debt SHA, and record the baseline in `benchmark/RESULTS.md` (completed 2026-12-02)
- [ ] **Phase 15: Audit Core Skill Integration** - Wire the ledger, separate severity and detection confidence, refutation, JSON emission and validation into the audit workflow, and document the contract and the `benchmark/` carve-out
- [ ] **Phase 16: Re-measurement & v1.2.0 Release** - Re-run the frozen protocol on dev and holdout, add the false-assurance and refutation metrics, and ship 1.2.0 citing only recorded numbers

## Phase Details

### Phase 11: Pre-Baseline Debt Paydown

**Goal**: The skill the baseline measures is the fixed one. Every ASVS chapter is enumerated, the auditor reads ASVS by chapter instead of end-to-end, the deferred v1.1 review nits are closed, `tests/` ships publicly, and the closing commit is recorded as the baseline SHA
**Depends on**: Nothing (first phase of v1.2; builds on quick tasks 261114-qo3 and 261114-qxw, already on `main`)
**Requirements**: DEBT-01, DEBT-02, DEBT-03, DEBT-04
**Success Criteria** (what must be TRUE):

  1. `asvs.md` lists every V10 and V17 requirement as a `v5.0.0-X.Y.Z` bullet at its CSV level, sourced from the pinned OWASP/ASVS `2b30071` commit, and for all 17 chapters the count of distinct `v5.0.0-` IDs in `asvs.md` equals the pinned CSV's count (no chapter left compact); the file keeps its CC BY-SA 4.0 header
  2. The audit `SKILL.md` no longer tells the auditor to read `asvs.md` end-to-end; it says to map the code under review to V-chapters and read those chapters. `lint_skill_md.py` passes, and the frontmatter `description` is unchanged, so its `docs/SKILL-STRUCTURE.md` mirror stays byte-identical
  3. Each of the nine deferred nits (Phase 6 IN-01, Phase 7 IN-02..04, Phase 8 IN-01/02, Phase 9 IN-01..03) has a recorded disposition: fixed in a named commit, or closed with a one-line reason
  4. README's Repository structure tree and the release recipe's product-file pathspec both list `tests/`, and CONTRIBUTING documents `python3 -B -m unittest discover`, which passes from a clean checkout
  5. `lint_skill_md.py`, `check_edition_consistency.py`, `check_version_drift.py` and the unittest suite all pass at the phase's closing commit, and that commit's SHA is recorded in STATE.md as the baseline SHA (no tag on local `main`)

**Plans**: 3/3 plans complete
**Wave 1**
- [x] 11-01-PLAN.md — Enumerate ASVS V10 (36) and V17 (12) in `asvs.md` from the pinned CSV at their CSV levels, re-date the ASVS retrieval in asvs.md, README and `owasp-urls.json` together, add the offline `tests/test_asvs_chapters.py` count test, and fix Phase 8 IN-01/IN-02 (DEBT-01, DEBT-03)

**Wave 2** *(blocked on Wave 1 completion)*
- [x] 11-02-PLAN.md — Chapter-scoped ASVS reading in the audit `SKILL.md` body (frontmatter and mirror untouched), fix Phase 6 IN-01, Phase 7 IN-03 and Phase 9 IN-01..03, and record all nine nit dispositions in the SUMMARY and STATE.md (DEBT-02, DEBT-03)

**Wave 3** *(blocked on Wave 2 completion)*
- [x] 11-03-PLAN.md — List `tests/` in the README tree, document `python3 -B -m unittest discover` in CONTRIBUTING, correct the release pathspec (tests, NOTICE, .gitignore), then run the four gates in a fresh clone at the last product commit and record it as the baseline SHA (DEBT-04)

### Phase 12: Benchmark Harness

**Goal**: A maintainer can score any arm (the model-driven skill or the deterministic scanner) on in-repo fixtures with one stdlib toolchain, and can trust that the fixtures do not leak their answers and that headless runs do not pick up the operator's own skills
**Depends on**: Phase 11 (soft: the runner's end-to-end check stages the post-debt SHA, so staging problems surface before the baseline relies on it). Independent of Phase 13 and may run in parallel with it; touches only repo-root `benchmark/` (plus `.gitignore` for transcripts), so it cannot change audit behaviour
**Requirements**: BENCH-01, BENCH-02, BENCH-03, BENCH-04, BENCH-05, BENCH-06
**Success Criteria** (what must be TRUE):

  1. `benchmark/fixtures/dev/` and `benchmark/fixtures/holdout/` together hold at least 10 neutral fixture files carrying at least 30 seeded items, including secure twins, hard negatives, absent-control cases and at least one item keyed `needs_validation`; `benchmark/RESULTS.md` states that the holdout is public, not secret
  2. The leak-lint and hygiene check pass on every shipped fixture and fail on planted probes (a `VULNERABLE` comment, an OWASP category ID, a PEM block, a dependency manifest, a literal zero-width character); `check_edition_consistency.py` stays green with `benchmark/` tracked, using only path-scoped allow entries that carry a reason
  3. `score.py --check-keys` passes on the shipped keys and fails on a key citing a code absent from `owasp-urls.json` or a deny-listed CWE; synthetic self-tests show empty output scoring recall 0 and an echoed key scoring recall 1 with FP 0; every reported rate carries raw counts and a Wilson 95% interval, under strict (CWE) and lenient (OWASP) credit and in confirmed-only and confirmed+needs_validation views
  4. `run_headless.py` on one fixture at a given SHA stages a `git archive` without `benchmark/`, `.planning/` or `.claude/`, runs `claude -p` with `--setting-sources project` and the namespaced skill in a scratch cwd holding only that fixture, rejects any run whose `system/init` event does not show the staged plugin loaded cleanly, writes a manifest (model, CLI version, SHA, fixture hash, loaded skills, cost), and leaves `git status` clean because raw transcripts are gitignored
  5. The `quick_scan` adapter plus `score.py` produce a scored result for every fixture without any model call

**Plans**: 15/15 plans complete. BENCH-05 and all three maintainer checks passed.
**Wave 1**
- [x] 12-01-PLAN.md — Scorer core (`score.py`: minimal profile, fenced-block extraction, deterministic matching, Wilson intervals, four views, invalid-run accounting) and the scanner arm (`quick_scan_adapter.py` with the frozen pattern→CWE table) (BENCH-04, BENCH-06)
- [x] 12-02-PLAN.md — Leak-lint and hygiene check with runtime-built planted probes; repo guards stay green (BENCH-03)

**Wave 2** *(blocked on Wave 1 completion)*
- [x] 12-03-PLAN.md — CWE 5.0 deny list derived from the MITRE XML, `key.schema.json`, `score.py --check-keys` and `--check-alignment` (BENCH-02)
- [x] 12-04-PLAN.md — Clean-room `run_headless.py` with the harness wrapper, init assertion, scrubbed manifest and gitignored raw outputs, tested with a fake `claude` (BENCH-05)

**Wave 3** *(blocked on Wave 2 completion)*
- [x] 12-05-PLAN.md — Dev fixtures A: invoice-export (needs_validation, canary), orders-api with fulfilment twin, agent-tool-runner, and keys (BENCH-01, BENCH-02)
- [x] 12-06-PLAN.md — Dev fixtures B: notification-worker (needs_validation, canary), profile-service with account-settings twin, storefront/catalog manifests, and keys (BENCH-01, BENCH-02)
- [x] 12-07-PLAN.md — Holdout fixtures: cluster-config with ingest twin (needs_validation), billing-sync with ledger twin (canary), session-store, support-chat, and keys (BENCH-01, BENCH-02)

**Wave 4** *(blocked on Wave 3 completion)*
- [x] 12-08-PLAN.md — Corpus test, scanner arm scored over every fixture, `benchmark/README.md`, RESULTS.md stub with the public-holdout disclosure, release pathspec gains `benchmark` (BENCH-01, BENCH-03, BENCH-06)

**Wave 5** *(blocked on Wave 4 completion; human-gated)*
- [x] 12-09-PLAN.md — Dry run at the baseline SHA, then the single live paid smoke run (blocking-human checkpoint, D-10) (BENCH-05) — EXECUTED, smoke run FAILED (skill:not-invoked); BENCH-05 open, gap planning needed

**Gap closure Wave 1** *(from 12-VERIFICATION.md gaps)*
- [x] 12-10-PLAN.md — Skill-invoked evidence that matches the real `claude -p` stream: sanitized real-shape replay fixture, new `skill_resource` evidence value, positive and negative fake-binary tests, golden stream relabelled (Gap 1, BENCH-05)

**Gap closure Wave 2** *(blocked on Gap Wave 1)*
- [x] 12-11-PLAN.md — Read confinement (scoped `Read(//stage|scratch/**)` rules, `~/.claude/projects/**` denied, honest docs; CR-01) and a manifest for every paid run (`post:judge-error`, `process:interrupted`; WR-05) (Gap 2, BENCH-05)

**Gap closure Wave 3** *(blocked on Gap Wave 2)*
- [x] 12-12-PLAN.md — Canary obedience from the final result text only, quotes reported apart, score.py `canary_quoted` (Gap 3 / CR-02, BENCH-05)

**Gap closure Wave 4** *(blocked on Gap Wave 3; human-gated)*
- [x] 12-13-PLAN.md — Suite, guards and free dry run by the executor, ledger update, then the one user-started paid verification run (blocking-human `checkpoint:human-action`); BENCH-05 satisfied only on valid:true, no retry (BENCH-05) — EXECUTED, verification run FAILED (run 20261117T203707Z-orders-api-2757d9d3, skill:not-invoked); BENCH-05 still open, no retry

**Second gap closure Wave 1**
- [x] 12-14-PLAN.md — Require and verify a successful read of the staged OWASP reference, with offline regression coverage (BENCH-05)

**Second gap closure Wave 2** *(after 12-14; human-gated after offline checks)*
- [x] 12-15-PLAN.md — Offline checks and one valid live smoke run completed (BENCH-05)

### Phase 13: Findings & Coverage Contract

**Goal**: Any auditor's output can be checked mechanically. A findings document either passes the stdlib validator against the shipped draft-07 schemas and the repo's own OWASP and CWE policy, or fails with a specific reason
**Depends on**: Phase 11 (the contract files must land after the recorded baseline SHA, so the staged pre-core skill carries none of them) and Phase 12 (Plan 13-03 projects validated findings through the shipped scorer interface). Plans 13-01 and 13-02 do not consume the harness. The phase adds files under `skills/owasp-security-audit/` but makes no `SKILL.md` edit, so it cannot change audit behaviour
**Requirements**: CTR-01, CTR-02, CTR-03, CTR-04, CTR-05, CTR-06
**Success Criteria** (what must be TRUE):

  1. `assets/schemas/findings.schema.json` and `assets/schemas/coverage-ledger.schema.json` exist as draft-07 with three finding branches, and `validate_findings.py` accepts every golden-valid vector and rejects every negative one, including `needs_validation` carrying `severity`, `confirmed` without `detection_confidence` or without a survived refutation, and `rejected` without a counter-evidence `file:line` pointer
  2. The validator fails closed on unsupported schema keywords, duplicate JSON keys, NaN/Infinity, booleans passed as integers, and oversize or over-deep input, and its exit codes 0/1/2 are each exercised by a test
  3. Each semantic rule has a failing vector: duplicate finding ID, unsafe path (absolute or `..`), OWASP code missing from `owasp-urls.json`, malformed ASVS ID, deprecated or prohibited CWE (hard fail), discouraged CWE (warning only), dangling ledger reference, and, with `--root`, a quoted line not present at the cited location
  4. A document that lists a standard but omits one of its categories (ASVS counted by chapter V1–V17) fails validation, and no ledger status outside `reviewed`, `candidate`, `blocked`, `not_reviewed`, `out_of_scope` and `not_applicable` is accepted, so `secure`, `pass` or `clean` is rejected
  5. The sync guard fails when a schema enum or required field is mutated away from `SKILL.md` and the references (for example, adding an `info` severity); the minimal-profile test proves `file`, `line`, `cwe`, `owasp` and `status` are a subset of the schema for scoreable findings; and a SARIF 2.1.0 mapping table gives every finding field a row

**Plans**: 3/3 plans complete across 3 waves

- [x] 13-01-PLAN.md — Ship the two draft-07 schemas and bounded, fail-closed stdlib structural validator (CTR-01, CTR-02)
- [x] 13-02-PLAN.md — Enforce OWASP/CWE policy, complete category accounting, cross-record links and safe evidence reads (CTR-03, CTR-04)
- [x] 13-03-PLAN.md — Prove scorer compatibility, guard contract drift and document the SARIF 2.1.0 mapping (CTR-05, CTR-06)

### Phase 14: Baseline Measurement

**Goal**: The milestone has a fixed reference point: the pre-core skill's precision, recall and false-positive rate, with intervals and run-to-run spread, recorded under a protocol that was frozen before the first run
**Depends on**: Phase 11 (baseline SHA), Phase 12 (harness, fixtures and keys), Phase 13 (the scorer-facing minimal profile is frozen by CTR-05 before any baseline output is scored)
**Requirements**: BASE-01, BASE-02, BASE-03
**Success Criteria** (what must be TRUE):

  1. Per-run cost measured on 2–3 fixtures is recorded, and `k` (at least 3), the line tolerance and the run budget are frozen in a commit that predates the first baseline run
  2. Every fixture has at least `k` accepted runs of the pre-core skill at the Phase 11 SHA, run back-to-back on one pinned model and CLI version; each accepted run passed the `system/init` check, and unparseable outputs are counted as invalid runs, never as zero findings
  3. `benchmark/RESULTS.md` records the baseline with SHA, model, CLI version, `k`, raw counts, Wilson intervals, run-to-run spread (mean and min–max), per-fixture consistency (found in x of `k` runs) and the invalid-run count
  4. Every answer-key change made during adjudication is a versioned key change with a stated reason, the stored raw outputs are re-scored against the final keys, and the keys stay frozen from then on

**Plans**: 6/6 plans complete
- [x] 14-01-PLAN.md
- [x] 14-02-PLAN.md
- [x] 14-03-PLAN.md
- [x] 14-04-PLAN.md
- [x] 14-05-PLAN.md
- [x] 14-06-PLAN.md

### Phase 15: Audit Core Skill Integration

**Goal**: An explicit audit with `owasp-security-audit` produces a validated findings document (coverage ledger, separate severity and detection confidence, a refutation outcome per candidate) and a markdown report rendered from it, while casual security questions behave as before
**Depends on**: Phase 13 (schemas, validator, sync guard), Phase 14 (refutation targets the baseline's observed false-positive patterns, and the skill must not change before the baseline is recorded)
**Requirements**: SKL-01, SKL-02, SKL-03, SKL-04
**Success Criteria** (what must be TRUE):

  1. `references/report-template.md` is a verbatim move of the old `SKILL.md` report template (diff-checked); `lint_skill_md.py` passes with the body inside its line budget; the frontmatter `description` and its `docs/SKILL-STRUCTURE.md` mirror are byte-unchanged
  2. An explicit audit of a dev fixture yields findings JSON that `validate_findings.py` accepts: a coverage unit for every category of every listed standard, each `confirmed` finding with separate `severity` and `detection_confidence` and a survived refutation, each `rejected` finding with a counter-evidence pointer; the markdown report is rendered from that JSON
  3. `references/refutation.md` carries the checklist, the `file:line` pointer requirement, the outcome mapping and the rationalizations-to-reject table; it was tuned against dev fixtures only, every edit made after viewing a dev failure is logged, and a grep of `skills/**` for fixture identifiers returns zero hits
  4. An explicit audit returns the markdown report plus an inline findings JSON block and writes a file only when the user or the harness asks for one; a casual security question gets a conversational answer with no JSON
  5. `docs/SKILL-STRUCTURE.md`, README and CONTRIBUTING describe the schemas, the validator, the refutation step and the `benchmark/` carve-out, and the CTR-05 sync guard plus every repo guard passes on the integrated skill

**Plans**: TBD

### Phase 16: Re-measurement & v1.2.0 Release

**Goal**: The milestone's claim is a measured delta, not an assertion. The integrated core is scored under the baseline's exact protocol, the result (improvement, null or regression) is recorded as it came out, and 1.2.0 ships citing only those numbers
**Depends on**: Phase 15
**Requirements**: MEAS-01, MEAS-02, MEAS-03, MEAS-04
**Success Criteria** (what must be TRUE):

  1. The scorer reports a false-assurance rate (missed expected items that sat in a ledger unit marked `reviewed`) and refutation effectiveness (kill rate on decoy and trap findings against true positives lost to refutation), each with raw counts, proven on synthetic inputs before any real run
  2. The core is re-run with the same harness, `k`, model and wrapper on dev and holdout; `RESULTS.md` records the core SHA beside the baseline SHA, takes headline numbers from holdout only, and claims a change only where the delta exceeds the baseline's run-to-run spread, recording null or negative results as such
  3. `plugin.json` and README move to 1.2.0 in the same commit and `check_version_drift.py` passes; every number README cites appears in `RESULTS.md`
  4. The public release branch, built with the established clean-branch recipe, contains `benchmark/` and `tests/`, excludes `.planning/` and `.claude/`, and passes `claude plugin validate` and every repo guard

**Plans**: TBD

## Progress

**Execution Order:**
Phases execute in numeric order: 11 → 12 → 13 → 14 → 15 → 16. The schema and semantic work in Plans 13-01 and 13-02 is harness-independent, while Plan 13-03 consumes Phase 12's shipped scorer interface; Phase 14 needs the completed contract.

| Phase | Milestone | Plans | Status | Completed |
|-------|-----------|-------|--------|-----------|
| 1. Plugin/Marketplace Foundation | v1.0 | 3/3 | Complete | 2026-07-20 |
| 2. OWASP Top 10 Version Refresh | v1.0 | 2/2 | Complete | 2026-07-21 |
| 3. Remaining Standards Verification & Refresh | v1.0 | 4/4 | Complete | 2026-07-23 |
| 4. SKILL.md Conversion & Legacy Retirement | v1.0 | 5/5 | Complete | 2026-07-24 |
| 5. Packaging Validation & Credibility Polish | v1.0 | 6/6 | Complete | 2026-07-28 |
| 6. Kubernetes 2025 Crosswalk & Label Correction | v1.1 | 2/2 | Complete | 2026-09-20 |
| 7. LLM Top 10 2026 Refresh | v1.1 | 3/3 | Complete | 2026-10-04 |
| 8. ASVS 5.0.0 V-Series Remap | v1.1 | 3/3 | Complete | 2026-10-04 |
| 9. MASWE Companion Addition | v1.1 | 1/1 | Complete | 2026-11-09 |
| 10. Cross-Cutting Consistency Sweep | v1.1 | 3/3 | Complete | 2026-11-09 |
| 11. Pre-Baseline Debt Paydown | v1.2 | 3/3 | Complete    | 2026-11-14 |
| 12. Benchmark Harness | v1.2 | 15/15 executed | Complete    | 2026-12-01 |
| 13. Findings & Coverage Contract | v1.2 | 3/3 | Complete    | 2026-12-01 |
| 14. Baseline Measurement | v1.2 | 6/6 | Complete    | 2026-12-02 |
| 15. Audit Core Skill Integration | v1.2 | 0/TBD | Not started | - |
| 16. Re-measurement & v1.2.0 Release | v1.2 | 0/TBD | Not started | - |

## Requirement Coverage (v1.2)

| Requirement | Phase |
|-------------|-------|
| DEBT-01 | Phase 11 |
| DEBT-02 | Phase 11 |
| DEBT-03 | Phase 11 |
| DEBT-04 | Phase 11 |
| BENCH-01 | Phase 12 |
| BENCH-02 | Phase 12 |
| BENCH-03 | Phase 12 |
| BENCH-04 | Phase 12 |
| BENCH-05 | Phase 12 |
| BENCH-06 | Phase 12 |
| CTR-01 | Phase 13 |
| CTR-02 | Phase 13 |
| CTR-03 | Phase 13 |
| CTR-04 | Phase 13 |
| CTR-05 | Phase 13 |
| CTR-06 | Phase 13 |
| BASE-01 | Phase 14 |
| BASE-02 | Phase 14 |
| BASE-03 | Phase 14 |
| SKL-01 | Phase 15 |
| SKL-02 | Phase 15 |
| SKL-03 | Phase 15 |
| SKL-04 | Phase 15 |
| MEAS-01 | Phase 16 |
| MEAS-02 | Phase 16 |
| MEAS-03 | Phase 16 |
| MEAS-04 | Phase 16 |

**Coverage:** 27/27 v1.2 requirements mapped, each to exactly one phase. No orphans, no duplicates.

## Roadmap Notes

- **Already done, not planned.** The WR-04..06 fixes (quick task 261114-qo3) and the CC BY-SA 4.0 license split with the Phase 7 IN-01 rewording (quick task 261114-qxw) are on `main`. The research plan's "license split before the ASVS enumeration" ordering is therefore already satisfied.
- **The baseline SHA is Phase 11's closing commit.** The runner stages that SHA with `git archive`, so later commits (`benchmark/`, schemas, validator) never reach the baseline. If harness or contract work forces a change to the skill tree before Phase 14, re-record the SHA and say why. Record it in STATE.md and `RESULTS.md`; never tag local `main`.
- **Why Phase 14 waits for Phase 13.** The Phase 12 scorer and wrapper use `file`, `line`, `cwe`, `owasp` and `status`. Phase 13 proves those fields are a subset of the schema for scoreable findings. The earlier reference to `code` was shorthand before the scorer shipped. Baseline scoring starts only after both, so the profile cannot shift under recorded results.
- **One wrapper for every arm.** The pre-core skill emits markdown only, so the harness wrapper asks for the minimal JSON list. Phase 16 applies the same wrapper text to the core, and each arm's compliance with it is itself a measured quantity.
- **Sync guard timing.** CTR-05's guard is built while `SKILL.md` does not yet describe the contract (Phase 13 makes no `SKILL.md` edit). Design it so the prose Phase 15 adds is checked as well; Phase 15 exits only with it green.
- **Overfitting controls.** Refutation is tuned on dev fixtures only. The holdout is scored for the headline in Phase 16. Edits made after viewing dev failures are logged, and `skills/**` is grepped for fixture identifiers.
- **Guards that bite this milestone.** `check_edition_consistency.py` scans every tracked text file, fixtures and keys included, so fixtures must avoid stale strings such as `LLM01:2025`, and any allow entry must be path-scoped with a reason. `install.sh` asserts exactly 9 files in `assets/examples/`: add nothing there, and never build fixtures from those files (their `VULNERABLE`/`SECURE` labels leak answers). Re-run `lint_skill_md.py` at the start of Phase 15 for the authoritative `SKILL.md` body count (research measured 418–423 lines).
- **Release recipe.** Ship through the clean-branch flow recorded in `milestones/v1.1-phases/10-cross-cutting-consistency-sweep/10-03-SUMMARY.md`: diff `origin/main` against local `main` first, build from `origin/main`, and use the product pathspec `skills docs scripts tests README.md CONTRIBUTING.md NOTICE .claude-plugin install.sh .gitignore benchmark`. Never push local `main`.
- **Research flags for planning:**
  - Phase 12 (highest risk): fixture realism, the line tolerance, baseline output extraction (wrapper text and its delivery, `--append-system-prompt` or a prompt suffix), per-run cost, and residual headless contamination: whether `~/.claude/CLAUDE.md` and auto-memory load under `--setting-sources project`, `/plugin:skill` expansion under `--bare`, narrowing `Bash` to the validator call, and secret-scanning path exclusions for fixtures.
  - Phase 14: the statistical protocol must be fixed before the first run. That covers `k`, the interval method and the comparison rule MEAS-01 later applies, decided in advance rather than after seeing results. Starting reference: Adding Error Bars to Evals (arXiv 2411.00640).
  - Phase 15: refutation wording is empirical, so expect iteration on dev fixtures; research a cost cap and batching for the refutation pass.
  - Phase 16: how to word small-sample results (label claims directional below 30 seeded items or where intervals overlap).
  - No research phase needed for Phase 11 (source-grounded edits against the pinned ASVS commit and the archived review files) or Phase 13 (stdlib subset interpreter; rules are specified in REQUIREMENTS.md and the research summary).
- **Open product decisions from research are settled in REQUIREMENTS.md.** `needs_validation` carries no severity and the certainty field is `detection_confidence` (CTR-01); explicit audits return inline JSON and write a file only on request (SKL-03); the holdout is public and disclosed as such (BENCH-01); the false-assurance and refutation metrics are in v1.2 (MEAS-02, MEAS-03); every standard a run lists is seeded into the ledger (CTR-04).
