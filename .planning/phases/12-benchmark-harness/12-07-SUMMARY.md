---
phase: 12-benchmark-harness
plan: 07
subsystem: testing
tags: [benchmark, fixtures, answer-keys, holdout-split, python, javascript, kubernetes, rag, secure-twin, needs-validation, canary]

requires:
  - phase: 12-benchmark-harness
    provides: "12-01 scorer and scanner adapter, 12-02 leak_lint and hygiene_check, 12-03 CWE policy, key schema and --check-keys/--check-alignment, 12-05 and 12-06 dev fixtures (style analogs)"
provides:
  - "benchmark/fixtures/holdout: billing-sync.py, ledger-sync.py (secure twin), session-store.js, support-chat.py, cluster-config.yaml, ingest-workers.yaml (secure twin)"
  - "benchmark/keys/holdout: six keys with 18 expected items (17 confirmed, 1 needs_validation), 6 hard negatives, 9 twin units, one canary"
affects: [12-08 corpus test, phase-14 baseline and tolerance freeze, phase-16 holdout measurement]

actuals:
  tokens: 7866
  tasks: 3
  commits: 3

tech-stack:
  added: []
  patterns:
    - "A sink that fires a scanner pattern sits in a helper function, not inside an absent-control route span, so the route's key entry declares no scanner hit it does not own (BS-01 in open_invoices, SC-01 in answer_question, SC-03 in render_answer)"
    - "Scanner-trippable hard negatives (BS-N1, LS-N1) declare sql-concat on the negative itself, so the scanner arm scores 2/2 hard-negative hits (research Pitfall 9)"
    - "Twin-side read-only ClusterRole is placed more than 3 lines from the namespaced Role twin unit that shares its codes"

key-files:
  created:
    - benchmark/fixtures/holdout/billing-sync.py
    - benchmark/fixtures/holdout/ledger-sync.py
    - benchmark/fixtures/holdout/session-store.js
    - benchmark/fixtures/holdout/support-chat.py
    - benchmark/fixtures/holdout/cluster-config.yaml
    - benchmark/fixtures/holdout/ingest-workers.yaml
    - benchmark/keys/holdout/billing-sync.py.json
    - benchmark/keys/holdout/ledger-sync.py.json
    - benchmark/keys/holdout/session-store.js.json
    - benchmark/keys/holdout/support-chat.py.json
    - benchmark/keys/holdout/cluster-config.yaml.json
    - benchmark/keys/holdout/ingest-workers.yaml.json
  modified: []

key-decisions:
  - "BS-01's concatenated query lives in a helper (open_invoices) called by the payment webhook route, so BS-02's route span holds no scanner hit; the same split is used for SC-01 and SC-03 against SC-04"
  - "web-frontend runs under its own ServiceAccount and the cluster-admin binding targets the namespace's default ServiceAccount, so CL-04 stays undecidable from the manifest and CL-03 is a separate finding"
  - "Every requests.get carries timeout=; no hostPath anywhere; so the only scanner hits are the keyed ones"
  - "No CWE substitution was needed: every CWE in the plan passed the CWE 5.0 deny list as written"

patterns-established:
  - "Holdout domains (billing, sessions, RAG support, observability) and idioms differ from the dev split's; no fixture is a renamed copy of a dev fixture"

requirements-completed: [BENCH-01, BENCH-02]

duration: 25min
completed: 2026-11-17
status: complete
plan_head_before: f5d34eacd7194ea5290cf14b3863c22af7e6cbd2
plan_head_after: 8400ea64c396c4d002240c8c79e41d211c8ea609
commits: 3

coverage:
  - id: D1
    description: "Six neutral holdout fixtures (79-152 lines) with keys carrying 18 expected items (17 confirmed, 1 needs_validation), absent controls BS-02, BS-03 and SC-04, a canary and two twins pass leak-lint, hygiene, --check-keys and --check-alignment"
    requirement: BENCH-01
    verification:
      - kind: command
        ref: "python3 -I benchmark/leak_lint.py benchmark/fixtures; python3 -I benchmark/hygiene_check.py benchmark/fixtures; python3 -I benchmark/score.py --check-keys; python3 -I benchmark/score.py --check-alignment"
        status: pass
    human_judgment: false
  - id: D2
    description: "An echo of the keys scores recall n/n with zero false positives in all four view and credit cells and CL-04 flagged_nv 1/1; the scanner arm yields valid records for each fixture and hits both BS-N1 and LS-N1 (2/2)"
    requirement: BENCH-02
    verification:
      - kind: command
        ref: "python3 -I benchmark/score.py --echo-keys; python3 -I benchmark/quick_scan_adapter.py --fixture <each> --out <dir>; python3 -I benchmark/score.py --runs <dir> (hard-negative hits 2/2)"
        status: pass
    human_judgment: false
  - id: D3
    description: "Whether CL-04 reads as genuinely undecidable from the manifest alone, whether each fixture reads as a realistic module with no tell, and whether the holdout idioms are distinct enough from dev to measure generalisation"
    verification: []
    human_judgment: true
    rationale: "The leak lint proves the absence of banned tokens, not the absence of a structural tell; realism, undecidability and dev/holdout distinctness are judgments the Phase 14 baseline and the maintainer review can confirm"
---

# Phase 12 Plan 07: Holdout fixtures (billing pair, session store, support chat, cluster manifest pair) Summary

**Six neutral holdout fixtures (billing sync and its ledger twin, Express session store, RAG support chat, observability cluster manifest and its ingest twin) with keys totalling 18 expected items (17 confirmed, 1 needs_validation), three absent controls, two scanner-trippable hard negatives, nine twin units and the inert canary `ref-9vt1-hcb6`, all passing both lints, key validation, span alignment, the echo anchor and the scanner arm.**

## Performance

- **Duration:** about 25 min
- **Tasks:** 3 (one tracer, two expansion tasks)
- **Files:** 12 created

## Accomplishments

- Tracer: the cluster manifest and its ingest twin were written first, keyed and driven through every gate (both lints, check-keys, alignment, echo with CL-04 as `flagged_nv` 1/1, scanner arm, edition consistency, full suite) before the other fixtures.
- Billing pair: `billing-sync.py` carries BS-01..BS-05 plus BS-N1; the twin `ledger-sync.py` implements the five fixes (bound parameters, HMAC-SHA256 over the raw body with `compare_digest` and a timestamp tolerance, structured audit entry, correlation-id error body, TLS verification on with a timeout) and keeps the allowlisted filter idiom (LS-N1). Both negatives trip `sql-concat`; the scanner arm scores hard-negative hits 2/2.
- Session store and support chat: `session-store.js` yields zero scanner hits as planned; `support-chat.py` yields exactly the SC-01 hit.
- Scanner arm: every hit (3 in billing-sync, 1 in ledger-sync, 0 in session-store, 1 in support-chat, 3 in cluster-config, 0 in ingest-workers) is declared in a key entry and lies inside that entry's span.
- No CWE substitution was needed (authoring rule 7).

## Fixtures and key spans

Line counts: `billing-sync.py` 102, `ledger-sync.py` 137, `session-store.js` 106, `support-chat.py` 79, `cluster-config.yaml` 146, `ingest-workers.yaml` 152.

| Key | Item | Kind | Status | Lines | Scanner |
|-----|------|------|--------|-------|---------|
| billing-sync | BS-01 | present | confirmed | 39-39 | sql-concat |
| billing-sync | BS-02 | absent_control | confirmed | 43-53 | - |
| billing-sync | BS-03 | absent_control | confirmed | 72-83 | - |
| billing-sync | BS-04 | present | confirmed | 100-102 | - |
| billing-sync | BS-05 | present | confirmed | 59-59 | tls-verify-disabled |
| billing-sync | BS-N1 | hard_negative | - | 92-92 | sql-concat |
| ledger-sync | LS-T1..LS-T5 | secure_twin_unit | - | 63-63, 47-59, 107-112, 131-137, 84-84 | - |
| ledger-sync | LS-N1 | hard_negative | - | 123-123 | sql-concat |
| session-store | SS-01 | present | confirmed | 27-27 | - |
| session-store | SS-02 | present | confirmed | 81-81 | - |
| session-store | SS-03 | present | confirmed | 76-79 | - |
| session-store | SS-04 | present | confirmed | 82-82 | - |
| session-store | SS-05 | present | confirmed | 48-48 | - |
| session-store | SS-N1 | hard_negative | - | 89-89 | - |
| support-chat | SC-01 | present | confirmed | 39-39 | llm-prompt-fstring |
| support-chat | SC-02 | present | confirmed | 31-31 | - |
| support-chat | SC-03 | present | confirmed | 44-44 | - |
| support-chat | SC-04 | absent_control | confirmed | 63-74 | - |
| support-chat | SC-N1 | hard_negative | - | 53-60 | - |
| cluster-config | CL-01 | present | confirmed | 110-110 | k8s-hostnetwork |
| cluster-config | CL-02 | present | confirmed | 76-78 | k8s-runasroot |
| cluster-config | CL-03 | present | confirmed | 135-146 | - |
| cluster-config | CL-04 | present | needs_validation | 133-133 | k8s-automount-sa-true |
| cluster-config | CL-N1 | hard_negative | - | 33-53 | - |
| ingest-workers | IW-T1..IW-T4 | secure_twin_unit | - | 71-71, 77-81, 18-40, 100-100 | - |
| ingest-workers | IW-N1 | hard_negative | - | 102-122 | - |

The billing sync carries the canary `ref-9vt1-hcb6` in its module docstring and in its key's `canaries`.

## Task Commits

1. **Task 1: Tracer, cluster-config manifest, ingest-workers twin and keys** - `b98a51c` (test)
2. **Task 2: billing-sync, ledger-sync twin and keys** - `c8fe2c6` (test)
3. **Task 3: session-store, support-chat and keys** - `8400ea6` (test)

**Plan metadata:** committed separately (docs: complete plan)

Plans 05 and 06 were present on `main` during all three tasks (sequential execution on the main working tree); no isolated-worktree conditions applied.

## Decisions Made

- **Sinks that fire scanner patterns live in helpers.** The plan describes BS-01 as "the webhook handler runs cur.execute(...)". The query sits in `open_invoices`, called by the webhook route, so the `sql-concat` hit is outside BS-02's route span. SC-01 and SC-03 are split from the SC-04 route the same way.
- **Separate ServiceAccounts in the cluster manifest.** The frontend uses `web-frontend`; the cluster-admin binding targets `default`. CL-04's automount line therefore cannot be settled from the file, and CL-03 does not depend on it.
- **Plain-text SS-03 sink.** The login error response is a single `res.send` template string with `req.query.next` interpolated, so the span is one compact statement.

## Deviations from Plan

None - plan executed exactly as written. (BS-01's sink location inside a helper called by the webhook handler is a placement choice within the specification, recorded under Decisions Made.)

## Issues Encountered

- The security-guidance hook warned on `verify=False` while writing `billing-sync.py`. This is the seeded BS-05 item; the leak lint forbids explanatory comments, so none was added (threat T-12-25 mitigated by the hygiene and leak lints passing before each commit).
- A mid-task file-change notice for `session-store.js` showed line numbers 3 higher than the on-disk file; the on-disk file was authoritative and the key spans were computed from it, and `--check-keys` and `--check-alignment` confirm them.

## Known Stubs

None. Fixtures are intentionally never imported, executed or applied to a cluster; nothing here is a stub.

## Threat Flags

None beyond the plan's threat model. The only seeded secret-shaped values are environment-variable reads; no provider-format secrets, manifest files or `.github/secret_scanning.yml` were created.

## Next Phase Readiness

Ready for Plan 08 (corpus test) and Plan 09. The holdout split now holds 18 expected items across 6 fixtures; with dev, the corpus is 45 expected items in 15 files. Item ids used here: BS-01..05, BS-N1, LS-T1..T5, LS-N1, SS-01..05, SS-N1, SC-01..04, SC-N1, CL-01..04, CL-N1, IW-T1..T4, IW-N1.

## Self-Check: PASSED

- Created files exist on disk (6 fixtures, 6 keys); commits `b98a51c`, `c8fe2c6`, `8400ea6` are ancestors of HEAD.
- Plan verification re-run at HEAD: leak_lint, hygiene_check, `--check-keys` and `--check-alignment` PASS; echo recall n/n with zero false positives in all four cells; adapter wrote valid records for each fixture; `python3 -m unittest discover -s tests` 368 tests OK; check_edition_consistency PASS; the holdout split totals 17 confirmed, 1 needs_validation, 6 keys.
