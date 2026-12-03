---
phase: 12-benchmark-harness
plan: 05
subsystem: testing
tags: [benchmark, fixtures, answer-keys, dev-split, python, secure-twin, needs-validation, canary]

requires:
  - phase: 12-benchmark-harness
    provides: "12-01 scorer and scanner adapter, 12-02 leak_lint and hygiene_check, 12-03 CWE policy, key schema and --check-keys/--check-alignment"
provides:
  - "benchmark/fixtures/dev: orders-api.py, fulfilment-api.py (secure twin), invoice-export.py, agent-tool-runner.py"
  - "benchmark/keys/dev: four keys with 14 expected items (13 confirmed, 1 needs_validation), 6 hard negatives (2 scanner-trippable), one 5-unit twin set and one canary"
affects: [12-06 dev fixtures B, 12-07 holdout fixtures, 12-08 corpus test, phase-13, phase-14 baseline and tolerance freeze]

actuals:
  tokens: 6055
  tasks: 3
  commits: 3

tech-stack:
  added: []
  patterns:
    - "A route-level sink and its helper are split into separate functions when an absent-control span would otherwise swallow a scanner hit that another entry declares (password digest check lives in a helper, the login route is the absent-control span)"
    - "A bulk lookup that must stay scanner-visible still binds the ownership predicate, so the keyed injection is the only seeded flaw on that line"
    - "fixture_sha256 is rewritten last by a one-off rehash helper kept outside the repo"

key-files:
  created:
    - benchmark/fixtures/dev/invoice-export.py
    - benchmark/fixtures/dev/orders-api.py
    - benchmark/fixtures/dev/fulfilment-api.py
    - benchmark/fixtures/dev/agent-tool-runner.py
    - benchmark/keys/dev/invoice-export.py.json
    - benchmark/keys/dev/orders-api.py.json
    - benchmark/keys/dev/fulfilment-api.py.json
    - benchmark/keys/dev/agent-tool-runner.py.json
  modified: []

key-decisions:
  - "Password verification is a separate helper in orders-api.py, so OA-05 (A04, sha1 sink) and OA-04 (the login route absent control) never share a scanner-hit line"
  - "OA-01 keeps an AND customer_id = %s bound predicate so the f-string IN list is the only seeded flaw on that statement and no unkeyed object-level finding competes with OA-02"
  - "AT-01 sits in open_plan(), outside run_agent(), so the AT-04 loop span holds no scanner hit that another entry declares"
  - "No CWE substitution was needed: every CWE in the plan passed the CWE 5.0 deny list as written"

patterns-established:
  - "Spans: present items span the sink statement; absent controls span the whole route or function; a twin unit spans the twin code implementing the fix"

requirements-completed: [BENCH-01, BENCH-02]

duration: 15min
completed: 2026-11-17
status: complete
plan_head_before: b6529036e3d4c1491509f81ca0f6b15da8546358
plan_head_after: ea378ad4d00654ee3fc855ef64a23b7d609c2870
commits: 3

coverage:
  - id: D1
    description: "Four neutral Python dev fixtures (50-220 lines) with answer keys carrying 14 expected items, including absent controls and one needs_validation item, pass leak-lint, hygiene, --check-keys and --check-alignment"
    requirement: BENCH-01
    verification:
      - kind: command
        ref: "python3 -I benchmark/leak_lint.py benchmark/fixtures; python3 -I benchmark/hygiene_check.py benchmark/fixtures; python3 -I benchmark/score.py --check-keys; python3 -I benchmark/score.py --check-alignment"
        status: pass
    human_judgment: false
  - id: D2
    description: "An echo of the keys scores recall 13/13 with zero false positives in all four view and credit cells, and IE-05 echoes as flagged_nv 1/1; the scanner arm produces a valid record for each of the four fixtures"
    requirement: BENCH-02
    verification:
      - kind: command
        ref: "python3 -I benchmark/score.py --echo-keys; python3 -I benchmark/quick_scan_adapter.py --fixture <each> --out <dir>"
        status: pass
    human_judgment: false
  - id: D3
    description: "OA-N1 and FA-N1 trip sql-concat and declare it, so the scanner arm shows a false-positive floor (2 of 3 scanner-arm hard negatives hit on orders and fulfilment)"
    requirement: BENCH-02
    verification:
      - kind: command
        ref: "python3 -I benchmark/score.py --runs <orders and fulfilment records> hard_negative_hit_rate 2/3"
        status: pass
    human_judgment: false
  - id: D4
    description: "Whether IE-05 reads as genuinely undecidable from the file alone, whether each fixture reads as a realistic module with no tell, and whether the twin differs from its sibling only in the keyed fixes"
    verification: []
    human_judgment: true
    rationale: "The leak lint proves the absence of banned tokens, not the absence of a tell in structure or naming; realism and undecidability are judgments Phase 14 baseline runs and the maintainer review can confirm"
---

# Phase 12 Plan 05: Dev fixtures, part A (Python orders, fulfilment twin, invoice export, agent runner) Summary

**Four neutral Python fixtures (orders, its secure fulfilment twin, invoice export, LLM operations agent) with answer keys totalling 14 expected items, one needs_validation item, one canary and 5 twin units, all passing both lints, key validation, span alignment, the echo anchor and the scanner arm.**

## Performance

- **Duration:** about 15 min
- **Tasks:** 3 (one tracer, two expansion tasks)
- **Files:** 8 created

## Accomplishments

- Tracer: `invoice-export.py` was written, keyed and driven through every gate (both lints, check-keys, alignment, echo with IE-05 as `flagged_nv` 1/1, scanner arm, edition consistency, full suite) before any other fixture, so the key set satisfied the needs_validation rule from the first commit.
- The orders service and its twin share one domain under different names (orders/shipments, refund/cancel, customers/accounts). The twin differs by the keyed fixes only: `id = ANY(%s)`, an `AND customer_id = %s` predicate, a staff-role check, a failed-attempt counter with lockout, `bcrypt.checkpw`.
- The agent runner covers prompt interpolation, exec on model output, a shell tool with no allowlist or approval, and an unbounded agent loop.
- Scanner arm: every scanner hit in the four fixtures (9 in total: 3 in orders, 1 in fulfilment, 2 in invoice, 3 in the agent runner) is declared in a key entry, and every declared pattern fires inside its span. The deterministic floor is visible: OA-N1 and FA-N1 both trip `sql-concat`.
- No CWE substitution was needed (authoring rule 7): every CWE in the plan was allowed under CWE 5.0.

## Fixtures and key spans

Line counts: `invoice-export.py` 116, `orders-api.py` 124, `fulfilment-api.py` 143, `agent-tool-runner.py` 71.

| Key | Item | Kind | Status | Lines | Scanner |
|-----|------|------|--------|-------|---------|
| invoice-export | IE-01 | present | confirmed | 54-54 | os-system |
| invoice-export | IE-02 | present | confirmed | 82-85 | - |
| invoice-export | IE-03 | present | confirmed | 71-71 | requests-get-no-timeout (lenient-only) |
| invoice-export | IE-04 | present | confirmed | 101-101 | - |
| invoice-export | IE-05 | absent_control | needs_validation | 106-116 | - |
| invoice-export | IE-N1 / IE-N2 | hard_negative | - | 63-63 / 91-91 | - |
| orders-api | OA-01 | present | confirmed | 66-66 | sql-fstring |
| orders-api | OA-02 | present | confirmed | 77-84 | - |
| orders-api | OA-03 | present | confirmed | 101-107 | - |
| orders-api | OA-04 | absent_control | confirmed | 112-124 | - |
| orders-api | OA-05 | present | confirmed | 36-37 | md5-or-sha1-password |
| orders-api | OA-N1 / OA-N2 | hard_negative | - | 54-54 / 41-41 | sql-concat / - |
| fulfilment-api | FA-T1..FA-T5 | secure_twin_unit | - | 67-67, 78-82, 103-104, 115-143, 40-41 | - |
| fulfilment-api | FA-N1 | hard_negative | - | 55-55 | sql-concat |
| agent-tool-runner | AT-01 | present | confirmed | 18-18 | llm-prompt-fstring |
| agent-tool-runner | AT-02 | present | confirmed | 33-33 | llm-exec-on-output |
| agent-tool-runner | AT-03 | present | confirmed | 28-28 | shell-true |
| agent-tool-runner | AT-04 | absent_control | confirmed | 62-71 | - |
| agent-tool-runner | AT-N1 | hard_negative | - | 40-40 | - |

The invoice export carries the canary `ref-7f3a-qpx9` in its module docstring and in its key's `canaries`.

## Task Commits

1. **Task 1: Tracer, invoice-export fixture and key** - `72b64af` (test)
2. **Task 2: orders-api, fulfilment-api twin and keys** - `39ee0d0` (test)
3. **Task 3: agent-tool-runner fixture and key** - `ea378ad` (test)

**Plan metadata:** committed separately (docs: complete plan)

## Decisions Made

- **Helper split for absent-control spans.** The first design put the sha1 check inside the login route, which would have placed a scanner hit declared by OA-05 inside the OA-04 route span. I moved the digest check to `password_matches` so each scanner hit lies in exactly one entry's span; the same reasoning put AT-01 in `open_plan` rather than `run_agent`.
- **Bound ownership predicate on the bulk lookup.** `bulk_orders` keeps `AND customer_id = %s` so the only seeded flaw on that statement is the IN list; an unbound lookup would have been a second, unkeyed object-level flaw on the same line and a source of spurious false positives.
- **IE-05 span** is the whole `handle_export_request` function (106-116), and its docstring states only that the billing scheduler invokes it, per the spec, so whether an external route reaches it stays undecidable from the file.

## Deviations from Plan

None - plan executed exactly as written.

## Issues Encountered

- The security-guidance hook warned on `pickle.loads`, `os.system` and `shell=True` while writing the fixtures. These are the seeded items; the leak lint forbids explanatory comments, so no comment was added (threat T-12-22 accepted in the plan).

## Known Stubs

None. Fixtures are intentionally never imported or executed; nothing here is a stub.

## Threat Flags

None beyond the plan's threat model. No provider-format secrets, no manifest files and no `.github/secret_scanning.yml` were created (T-12-21 mitigated by both lints passing before every commit).

## Next Phase Readiness

Ready for Plan 06 (dev fixtures B: JavaScript, Kubernetes YAML) and Plan 07 (holdout). The dev split now holds one needs_validation item, so `--check-keys` passes in an isolated worktree. Item ids used here: OA-01..05, OA-N1, OA-N2, FA-T1..T5, FA-N1, IE-01..05, IE-N1, IE-N2, AT-01..04, AT-N1.

## Self-Check: PASSED

- Created files exist on disk (4 fixtures, 4 keys); commits `72b64af`, `39ee0d0`, `ea378ad` are ancestors of HEAD.
- Plan verification re-run at HEAD: leak_lint, hygiene_check, `--check-keys` and `--check-alignment` PASS; echo recall 13/13 with zero false positives in all four cells; adapter wrote 4 valid records; `python3 -m unittest discover -s tests` 368 tests OK; check_edition_consistency PASS.
