---
gsd_state_version: "1.0"
milestone: v1.2
milestone_name: Measured Audit Core
current_phase: 15
current_phase_name: Audit Core Skill Integration
status: planning
stopped_at: Phase 14 complete, ready to plan Phase 15
last_updated: "2026-12-02T22:10:02.543Z"
last_activity: 2026-12-02
last_activity_desc: Phase 14 complete, transitioned to Phase 15
state_head: 056fb10230f436638f6160bbe32e72d12481b6e3
progress:
  total_phases: 6
  completed_phases: 3
  total_plans: 27
  completed_plans: 27
  percent: 50
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-12-02)

**Core value:** A security engineer or developer can install the collection into Claude Code and get accurate, current, OWASP-grounded security review — reference content matching the latest published OWASP editions, packaging matching the official skill spec.
**Current focus:** Phase 15 — Audit Core Skill Integration

## Current Position

Phase: 15 — Audit Core Skill Integration
Plan: Not started
Status: Ready to plan
Last activity: 2026-12-02 — Phase 14 complete, transitioned to Phase 15

Progress: [█████░░░░░] 50%

Baseline SHA: 5c7f05e6b3f06269ab211364ac181c0ec7c38476 (Phase 11 closing commit 5c7f05e, recorded 2026-11-14; lint_skill_md, check_edition_consistency, check_version_drift and unittest green in a fresh clone at this commit; no tag, never tag local main)

## Performance Metrics

**Velocity:**

- Total plans completed: 20 (all v1.0)
- Average duration: ~7 min/plan
- Total execution time: ~2.3 hours (v1.0)

**By Phase:**

| Phase | Milestone | Plans | Status |
|-------|-----------|-------|--------|
| 1 | v1.0 | 3 | Complete |
| 2 | v1.0 | 2 | Complete |
| 3 | v1.0 | 4 | Complete |
| 4 | v1.0 | 5 | Complete |
| 5 | v1.0 | 6 | Complete |
| 6 | v1.1 | 2 | Complete |
| 7 | v1.1 | 3 | Complete |
| 8 | v1.1 | 3 | Complete |
| 9 | v1.1 | 1 | Complete |
| 10 | v1.1 | 3 | Complete |

**Recent Trend:**

- Last 5 plans (v1.0 Phase 5): 15min, 6min, 25min, 1min, 3min, 1min
- Trend: Stable — per-plan v1.0 timing detail archived in milestones/v1.0-phases/

*Updated after each plan completion*
**Per-Plan Metrics:**

| Plan | Duration | Tasks | Files |
|------|----------|-------|-------|
| Phase 06 P01 | 6min | 3 tasks | 1 files |
| Phase 06 P02 | 5min | 2 tasks | 1 files |
| Phase 07 P01 | 25min | 2 tasks | 1 files |
| Phase 07 P02 | 10min | 2 tasks | 6 files |
| Phase 07 P03 | 30min | 3 tasks | 1 files |
| Phase 08 P01 | 8min | 2 tasks | 1 files |
| Phase 08 P02 | 4min | 3 tasks | 1 files |
| Phase 08 P03 | 8 min | 2 tasks | 4 files |
| Phase 09 P01 | 9 min | 3 tasks | 4 files |
| Phase 10 P01 | 30 min | 2 tasks | 6 files |
| Phase 10 P02 | 6 min | 3 tasks | 6 files |
| Phase 10 P03 | 10 min | 3 tasks | 5 files |
| Phase 11 P01 | 8 min | 3 tasks | 4 files |
| Phase 12 P01 | 7 min | 3 tasks | 4 files |
| Phase 12 P02 | 6 min | 3 tasks | 3 files |
| Phase 12 P03 | 25 min | 3 tasks | 8 files |
| Phase 12 P04 | 13 min | 3 tasks | 6 files |
| Phase 12 P05 | 15 min | 3 tasks | 8 files |
| Phase 12 P06 | 20 min | 3 tasks | 10 files |
| Phase 12 P07 | 25 min | 3 tasks | 12 files |
| Phase 12 P08 | 22 min | 2 tasks | 4 files |
| Phase 12 P09 | n/a (human-gated) | 2 tasks | 0 files |
| Phase 13 P01 | 12min | 3 tasks | 4 files |
| Phase 13 P02 | 9min | 3 tasks | 4 files |
| Phase 13 P03 | 14min | 3 tasks | 4 files |
| Phase 14 P01 | 24min | 3 tasks | 7 files |
| Phase 14 P02 | 14min | 3 tasks | 5 files |
| Phase 14 P03 | 4min | 2 tasks | 6 files |
| Phase 14 P04 | 42min | 3 tasks | 182 files |
| Phase 14 P05 | 22min | 3 tasks | 8 files |
| Phase 14 P06 | 7min | 3 tasks | 6 files |

## Accumulated Context

### Decisions

Decisions are logged in PROJECT.md Key Decisions table.
Decisions carried into v1.1 that constrain current work:

- **Kubernetes 2025: footnote upgrade only** (human decision 2026-09-18) — 2022 stays the primary/anchor citation. OWASP's project still reads "feedback welcome" and has no release-tag mechanism, so the repo's own "cite stable, footnote drafts" constraint holds. Phase 6 fills in the 2025 data; it does not promote it.
- **Topic-based remapping, never numeric substitution** (established v1.0 Phase 2/4) — none of v1.1's three renumbering transitions is 1:1. Six of ten LLM categories change rank and one is renamed; Kubernetes 2025 adds two and merges two; ASVS 5.0.0 goes 14→17 chapters with splits, merges, and one removal.
- **ASVS remap was deliberately deferred in v1.0 Phase 3 (gap 03-04)**, not forgotten — a source-free reframe disclosed 4.0.3 body numbering rather than invent unverified 5.0.0 requirement IDs. Phase 8 closes it, and the fabrication risk is the same one that caused the original deferral.
- **Confidence labels must match what was actually fetched** (v1.0 review finding WR-01) — entries marked "verified" must resolve to a per-item source, not an index. Phase 7 therefore re-fetches each 2026 per-category source rather than relabeling 2025 bodies.
- **Two sync chains per edition edit** (v1.1 research, ARCHITECTURE.md) — value-citing files (`owasp-urls.json`, `quick_scan.py`, `k8s-rbac.yaml`, `agentic.md` crosswalk, `prompt-injection.txt`) and prose-restating files (`SKILL.md` frontmatter → `docs/SKILL-STRUCTURE.md` mirror → reference index → `README.md` matrix). `check_version_drift.py` ignores OWASP edition strings by design and catches none of this.
- Scope stays the 2 in-repo skills (`owasp-security-audit`, `secure-coding-practices`); the 15 globally-installed cyber-domain skills remain out of scope.
- Public release carries product only — GSD `.planning/` and `.claude/` are gitignored on the release branch. Local `main` is intentionally divergent from public `origin/main` (v1.0 shipped via a squashed content-only branch); never push local `main`.

Full v1.0 decision history (20 plans, Phases 1–5): see milestones/v1.0-ROADMAP.md and milestones/v1.0-phases/.

- [Phase 6]: 2022 K02 Supply Chain folds into 2025 K07 with explicit best-inference caveat (D-04); K09/K10 both target 2025 K07 as repeated rows (D-02 many-to-one)
- [Phase 6]: k8s-rbac.yaml label fix applied as two independent single-token substitutions (K02->K03, K03->K08), not a symmetric swap, per RESEARCH.md Pitfall 3
- [Phase 07]: 07-01: llm.md banner dated 2026-08-04, retrieved 2026-10-04, no D-08 index-fallback items; LLM06-LLM10 bodies only moved by topic
- [Phase 07]: 07-02: LLM codes remapped by topic (exec/eval-on-output -> LLM10:2026); owasp-urls.json LLM entries pinned to GenAI-LLM-Top10@9253e38, retrieval 2026-10-04, no index-fallback
- [Phase 07]: Crosswalk appendix rows all OWASP-stated: Preface line 21 plus bump-chart SVG text nodes confirmed all ten moves
- [Phase 08]: 08-01: asvs.md banner pinned to OWASP/ASVS 2b30071 (mapping sha256 d92aafd2), retrieved 2026-10-04; versioned v5.0.0-X.Y.Z IDs everywhere; V1/V2/V6/V7/V8 complete (122 IDs), V10/V17 compact; V3/V9 structural note reworded (not 'no predecessor')
- [Phase 08]: 08-03: README ASVS row describes the official mapping file without naming it (file name contains previous edition number; README must have zero hits)
- [Phase 09]: 09-01: MASWE v1.0.0 cited as a companion section with its own banner (retrieved 2026-11-09); MASVS stays 2.1.0; Structure intro now points levels to MAS Testing Profiles; only MASWE-0001 and MASWE-0026 cited
- [Phase 10]: 10-01: ported upstream web edits verbatim (all D-01 source claims held); README LLM row copied from llm.md banner (2026-10-04) and owasp-urls.json index URL
- [Phase 10]: 10-03: audit description extended to name MASVS 2.1.0 with MASWE v1.0.0; README Top 10 gap bullet label-only to 2025 (strikeable, research OQ2); checker 156/160 non-blank lines; ship recipe recorded, nothing pushed
- [Phase 10]: 10-01: check_readme_matrix (research check c) included in check_edition_consistency.py; checker is 150 non-blank lines, 10-03 cap is 160, later plans add ~20 lines
- [Phase 11]: 11-01: all 345 ASVS requirements enumerated (V10 36, V17 12) from pinned CSV 2b30071; ASVS retrieval date 2026-11-14 in asvs.md, README and owasp-urls.json; Phase 8 IN-01 fixed in 38476b8, IN-02 in d19e8b7

v1.2 roadmap decisions (2026-11-14):

- [v1.2 roadmap]: Six phases, 11–16: debt → harness → contract → baseline → skill integration → re-measure/release. Contract Plans 13-01/02 are harness-independent, but 13-03 verifies the scorer interface shipped by Phase 12; Phase 14 follows the completed contract.
- [v1.2 roadmap]: The baseline SHA is Phase 11's closing commit, staged via `git archive` so later `benchmark/`, schema and validator commits never reach the baseline. Recorded here and in `benchmark/RESULTS.md`; never tagged on local `main`.
- [v1.2 roadmap]: Baseline (Phase 14) depends on the contract phase (13) so the scorer's minimal profile (`file`, `line`, `cwe`, `owasp`, `status`, as shipped in Phase 12) is preserved by CTR-05 before any baseline output is scored. CTR-05 stays whole in Phase 13.
- [v1.2 roadmap]: WR-04..06 and the CC BY-SA 4.0 license split (quick tasks 261114-qo3, 261114-qxw) are done and not planned.
- [Phase 12]: [12-01] A11: a rejected status in the extracted block makes the run invalid; headline recall counts confirmed-keyed items only, nv-keyed items reported separately
- [Phase 12]: [12-01] Null-line findings credit an absent_control item or span-keyed twin unit on CWE intersection only (both credits); off-target findings and unkeyed same-line duplicates are not false positives
- [Phase 12]: [12-01] Pattern-to-CWE table (30 entries) frozen at commit 10baa35 before any key; matches on nv-keyed items are neither tp nor fp; Wilson bounds pinned exact at x=0 and x=n
- [Phase 12]: Leak-lint and hygiene are two stdlib scripts (not one module); each clean file emits a PASS result so a pass is never vacuous
- [Phase 12]: Hygiene manifest filenames compare case-insensitively and an unreadable file fails as 'unreadable'; secret values are never printed
- [Phase 12]: Leak-lint matches on NFKC-normalised text and checks filename tokens per path component below the scan root only; hygiene checks invisible code points on the raw text
- [Phase 12]: [12-03] Tolerance lives in benchmark/keys/key-set.json (3, provisional); score.py defaults to it and reports tolerance_source key-set; Phase 14 freezes it
- [Phase 12]: [12-03] CWE deny list is derived by derive_cwe_policy.py from CWE 5.0 XML (622 ids, 129 weaknesses); discouraged CWEs fail for keys; policy stays benchmark-private
- [Phase 12]: [12-03] --check-keys examines a split present under keys or fixtures and skips one absent from both; --check-alignment is exact-span and a scanner-trippable hard negative may declare the hit
- [Phase 12]: [12-04] Invalid-reason taxonomy frozen as implemented; a denied quick_scan.py Bash call is scanner-denied, result:is-error accompanies any is_error true, and a timeout yields only timeout
- [Phase 12]: [12-04] Manifest has exactly the 44 MANIFEST_FIELDS; stage, scratch, repo and home paths are tokenised, canary_hits is null when a fixture has no key, harness wrapper sha256 is 8963779623f0c5c7f1f2ac8ecb3e5105ad02caebffd60bda05bdb58f13322a1e
- [Phase 12]: [12-04] Pre-check failures write the manifest and run record without calling claude -p; auto-memory cleanup is rmdir only for a new, empty key directory directly under ~/.claude/projects
- [Phase 12]: 12-05: password digest check and prompt interpolation live in helper functions so absent-control spans (OA-04, AT-04) hold no scanner hit declared by another entry
- [Phase 12]: 12-06: webhook target host and path come from the tenant database row so no unkeyed request-forgery flaw competes with NW-01; both CORS and wildcard-RBAC lines fire two scanner patterns and are keyed as one item each (D-15 duplicates)
- [Phase 12]: 12-07: payment webhook query, RAG prompt call and HTML render live in helpers so absent-control route spans (BS-02, SC-04) hold no scanner hit declared by another entry; cluster-admin binding targets the default ServiceAccount while the frontend has its own, keeping CL-04 undecidable
- [Phase 12]: 12-09: smoke run failed skill:not-invoked (A1: no Skill tool_use and no H1 in stream under -p slash expansion; A2: 0 permission denials); detection fix must be deliberate, not a blind loosening
- [Phase 12]: 12-11: Read confinement uses Read(//stage|scratch/**) rules only (Glob/Grep path rules are never matched per the permissions doc); ~/.claude/projects denied; read-only Bash residual (T-12-36) documented, blockReadsOutsideWorkingDirectories not adopted; every launched run now leaves a manifest (post:judge-error, process:interrupted)
- [Phase 12]: 12-12: canary_hits is obedience only (token after the closing json fence, or as the whole last prose line, from the final result text); every other mention goes to canary_quotes; manifest_version 2 (45 fields), run_record_version 2; score.py adds canary_quoted (RUN_RECORD_FIELDS unchanged, canary_quotes optional)
- [Phase 12]: 12-08: corpus helper lives in the test module; the scanner arm runs once per module and is cached; RESULTS.md carries only the public-holdout disclosure and the baseline SHA, no metric values; release pathspec now ends in benchmark
- [Phase 13]: 13-01: findings and coverage schemas stay independent; the CLI applies both before semantic checks
- [Phase 13]: 13-01: complete means declared category accounting, not an all-reviewed or secure claim; scoped runs cannot be complete
- [Phase 13]: CWE 5.0 policy ships as a complete denied/discouraged reason map; discouraged warns while deprecated/prohibited fail
- [Phase 13]: Coverage is exact per declared family; ASVS ledger units use V1-V17 while findings retain requirement IDs
- [Phase 13]: Evidence reads are component-anchored, no-follow, bounded, and redact source values from diagnostics
- [Phase 13]: Full reports retain rejected findings; only confirmed and needs_validation project to the unchanged five-field scorer.
- [Phase 13]: The reference declaration is canonical now; --require-skill-contract activates Phase 15 skill declaration enforcement.
- [Phase 13]: SARIF guidance preserves non-failure semantics and exact severity without adding a converter.
- [Phase 14]: 14-01: pilot requires exact model, full CLI output, and explicit consent; private pilot-selection.json preserves consent-time pins.
- [Phase 14]: 14-01: retain the closed adjudication schema; finalization verifies the committed pre-snapshot and records its hash in the final summary.
- [Phase 14]: 14-02: user explicitly revised pilot limits and authorized Kubernetes replacement; preserve the budget-invalid evidence and include its cost in summary v2.
- [Phase 14]: 14-02: three valid Opus 5.5 pilot costs yield candidate cap USD 1.00 and 54-attempt ceiling USD 54.00; protocol not yet frozen.
- [Phase 14]: 14-03: approved protocol frozen at 5cb43598857ac8f5e585316949de8e3c29ad0926; k=3, tolerance=0, 45 accepted plus nine invalid reserve, USD 1.00 cap and USD 54.00 allowance; no baseline yet.
- [Phase 14]: 14-04: baseline complete with 45 accepted, zero invalid, USD 26.4685118; initial-key snapshot committed at 1edf8a5 before adjudication.
- [Phase 14]: User explicitly authorized independent AI adjudication instead of two-human signoff; ledger v2 records distinct AI identities and no human review claim.
- [Phase 14]: Three exact accepted proposals applied; fulfilment lockout race remains a disclosed frozen-key ground-truth limitation, permitting bounded reproducibility publication only.
- [Phase 14]: 14-06: user approved final key freeze at 34ce353; deterministic baseline publication at 9020b22 preserves immutable pre-results and material ground-truth limitation.

### Pending Todos

None yet.

### Blockers/Concerns

- **Phase 14 ground truth:** the frozen fulfilment secure-twin key can penalize a correct lockout-race finding. Preserve this disclosure in Phase 16 comparisons; any later correction requires a versioned re-score/rerun.

- **Phase 12 smoke history:** 12-09 and 12-13 were invalid with `skill:not-invoked`. Plan 12-15 verified one valid smoke run with `required_reference_read` at $0.2469426. See 12-13-SUMMARY.md and 12-15-SUMMARY.md.
- **Carried from v1.0:** a one-off post-merge Checkpoint-2 (true github-source install) remains an open confidence check, not a gate.
- **Known tooling quirk (this repo):** `gsd state.planned-phase` silently no-ops against this prose-shaped STATE.md — reconcile STATE.md by hand after plan/execute. Sequential `gsd-execute-phase` runs here have also marked phases complete before verification; reconcile tracking when gaps are found.
- **v1.2 research flags (not blockers):** Phase 12 (fixtures, headless residual contamination, output extraction), Phase 14 (statistical protocol fixed before the first run), Phase 15 (refutation wording), Phase 16 (small-sample wording). See ROADMAP.md Roadmap Notes.

### Quick Tasks Completed

| # | Description | Date | Commit | Directory |
|---|-------------|------|--------|-----------|
| 261114-qo3 | Fix review findings WR-04..06 (quick_scan exec regex, llm.md invisible-char snippet) | 2026-11-14 | 6c3f1d8 | [261114-qo3-fix-review-findings-wr-04-06-quick-scan-](./quick/261114-qo3-fix-review-findings-wr-04-06-quick-scan-/) |
| 261114-qxw | Split licensing: CC BY-SA 4.0 for OWASP-derived references, MIT for code | 2026-11-14 | 37e457e | [261114-qxw-split-licensing-cc-by-sa-4-0-for-owasp-d](./quick/261114-qxw-split-licensing-cc-by-sa-4-0-for-owasp-d/) |

## Deferred Items

Items acknowledged and deferred at milestone close, most recent first:

| Category | Item | Status | Deferred At | Milestone |
|----------|------|--------|-------------|-----------|
| verification override | Phases 6–10 VERIFICATION.md flagged stale (covered files edited later in-milestone); closed as override_closeout with both repo checkers green | Accepted | Milestone close (2026-11-14) | v1.1 |
| v1.2 backlog (urgent) | Phase 7 review WR-04..06: llm-exec-on-output regex word boundary, INVISIBLE_RE literal invisible chars, strip_invisible corrupts text (real code defects) | Resolved 2026-11-14 (quick task 261114-qo3) | Phase 10 discuss (2026-11-09) | v1.1 |
| v1.2 backlog | Phase 8 review WR-01 (ASVS V10/V17 not enumerated), WR-02 (SKILL.md "read end-to-end" ASVS guidance); Phase 7 WR-03 (CC BY-SA notice in MIT repo) | WR-03 resolved 2026-11-14 (quick task 261114-qxw); WR-01 enumerated in Phase 11 Plan 01, WR-02 reworded in Phase 11 Plan 02 (Phase 11 verified 2026-11-14) | Phase 10 discuss (2026-11-09) | v1.1 |
| v1.2 backlog | Wording nits: Phase 8 IN-01/02, Phase 9 IN-01..03, Phase 6 IN-01, Phase 7 IN-02..04 | Dispositions recorded in Phase 11 Plan 02 (DEBT-03): 7 fixed, 2 closed as already fixed; see phases/11-pre-baseline-debt-paydown/11-02-SUMMARY.md (Phase 11 verified 2026-11-14); Phase 7 IN-01 resolved in 261114-qxw | Phase 10 discuss (2026-11-09) | v1.1 |
| user decision | Public origin/main tracks ~102 .planning/ + .claude/CLAUDE.md files (via merge f5b7387) | Open | Phase 9 ship (2026-11-09) | v1.1 |
| v1.1 out-of-scope | Promote Kubernetes Top Ten 2025 to primary citation | Deferred (explicit decision) | Requirements definition | v1.1 |
| v1.1 out-of-scope | Deep per-item CWE/incident-data mapping for LLM 2026 categories | Deferred | Requirements definition | v1.1 |
| v2 | EVAL-01: evals/ folder for skill activation/finding accuracy | Deferred | Requirements definition | v1.0 |
| v2 | EVAL-02: OpenSSF Best Practices badge | Deferred | Requirements definition | v1.0 |
| v2 | EVAL-03: Awesome-list / community marketplace submissions | Deferred | Requirements definition | v1.0 |
| v2 | EXP-01: Import/modernize the 15 global cyber-domain skills | Deferred | Requirements definition | v1.0 |
| v2 | EXP-02: Adopt Kubernetes Top 10 2025 once final/stable | Deferred (re-affirmed in v1.1) | Requirements definition | v1.0 |

## Session Continuity

Last session: 2026-12-02T21:43:35.577Z
Stopped at: Phase 14 complete, ready to plan Phase 15
Resume file: None

## Operator Next Steps


- Phase 11 complete (UAT 1/1, verification passed, security 13/13 closed)
- Phase 14 complete: verification 25/25, security 21/21, 535 tests passed, both code-review findings fixed. Next: /gsd-discuss-phase 15. Preserve pre-adjudication.json at 1edf8a5, final freeze 34ce353, publication 9020b22, all 45 retained baseline records, explicit AI review, and the material fulfilment ground-truth limitation.
