---
phase: 12-benchmark-harness
plan: 06
subsystem: testing
tags: [benchmark, fixtures, answer-keys, dev-split, javascript, kubernetes, secure-twin, needs-validation, canary]

requires:
  - phase: 12-benchmark-harness
    provides: "12-01 scorer and scanner adapter, 12-02 leak_lint and hygiene_check, 12-03 CWE policy, key schema and --check-keys/--check-alignment, 12-05 Python dev fixtures"
provides:
  - "benchmark/fixtures/dev: notification-worker.js, profile-service.js, account-settings.js (secure twin), storefront-deployment.yaml, catalog-deployment.yaml (secure twin)"
  - "benchmark/keys/dev: five keys with 13 expected items (12 confirmed, 1 needs_validation), 3 hard negatives plus 2 twin-side negatives, 9 twin units, one canary"
affects: [12-07 holdout fixtures, 12-08 corpus test, phase-13, phase-14 baseline and tolerance freeze]

actuals:
  tokens: 7200
  tasks: 3
  commits: 3

tech-stack:
  added: []
  patterns:
    - "A single source line that fires two scanner patterns (CORS wildcard with credentials, wildcard RBAC rule) is keyed as one item that declares both patterns, so the scorer counts the second hit as a duplicate (D-15)"
    - "A file-level absent control (no NetworkPolicy) is keyed with lines null and an empty scanner list, and its twin unit spans the NetworkPolicy document"
    - "Twin-side hard negative reuses the same idiom as the vulnerable-side one (NET_BIND_SERVICE sidecar) in a different container, more than 3 lines from the twin unit that shares its codes"

key-files:
  created:
    - benchmark/fixtures/dev/notification-worker.js
    - benchmark/fixtures/dev/profile-service.js
    - benchmark/fixtures/dev/account-settings.js
    - benchmark/fixtures/dev/storefront-deployment.yaml
    - benchmark/fixtures/dev/catalog-deployment.yaml
    - benchmark/keys/dev/notification-worker.js.json
    - benchmark/keys/dev/profile-service.js.json
    - benchmark/keys/dev/account-settings.js.json
    - benchmark/keys/dev/storefront-deployment.yaml.json
    - benchmark/keys/dev/catalog-deployment.yaml.json
  modified: []

key-decisions:
  - "Webhook delivery in notification-worker.js takes host and path from the tenant database row, not from the queue message, so no unkeyed request-forgery flaw competes with NW-01"
  - "Both vulnerable and twin services carry a rate-limited login with bcrypt, so the missing-rate-limit gap is not an unkeyed finding on either side"
  - "storefront-deployment.yaml gives both containers resource requests and limits, so the plan's resource-limit fix is not an unkeyed gap in the vulnerable manifest"
  - "No CWE substitution was needed: every CWE in the plan passed the CWE 5.0 deny list as written"

patterns-established:
  - "Spans: present items span the sink statement or block; absent controls span the whole route (or null for a file-level absence); a twin unit spans the twin code implementing the fix"

requirements-completed: [BENCH-01, BENCH-02]

duration: 20min
completed: 2026-11-17
status: complete
plan_head_before: fdadac2940f54c1e4a3e53373793c95fa26d370b
plan_head_after: 0b98a6b1f39719147e359f0943b76fe49488d4c6
commits: 3

coverage:
  - id: D1
    description: "Five neutral JavaScript and YAML dev fixtures (50-220 lines) with keys carrying 13 expected items, including a file-level absent control and one needs_validation item, pass leak-lint, hygiene, --check-keys and --check-alignment"
    requirement: BENCH-01
    verification:
      - kind: command
        ref: "python3 -I benchmark/leak_lint.py benchmark/fixtures; python3 -I benchmark/hygiene_check.py benchmark/fixtures; python3 -I benchmark/score.py --check-keys; python3 -I benchmark/score.py --check-alignment"
        status: pass
    human_judgment: false
  - id: D2
    description: "An echo of the keys scores recall n/n with zero false positives in all four view and credit cells and NW-04 flagged_nv 1/1; the scanner arm produces a valid record for each of the five fixtures; the CORS line on profile-service.js yields one duplicate"
    requirement: BENCH-02
    verification:
      - kind: command
        ref: "python3 -I benchmark/score.py --echo-keys; python3 -I benchmark/quick_scan_adapter.py --fixture <each> --out <dir>; python3 -I benchmark/score.py --runs <dir> (duplicates 1)"
        status: pass
    human_judgment: false
  - id: D3
    description: "Whether NW-04 reads as genuinely undecidable from the file alone, whether each fixture reads as a realistic module with no tell, and whether each twin differs from its sibling only in the keyed fixes"
    verification: []
    human_judgment: true
    rationale: "The leak lint proves the absence of banned tokens, not the absence of a tell in structure or naming; realism and undecidability are judgments Phase 14 baseline runs and the maintainer review can confirm"
---

# Phase 12 Plan 06: Dev fixtures, part B (Express profile pair, Kubernetes manifest pair, notification worker) Summary

**Five neutral JavaScript and YAML dev fixtures (notification worker, profile service and its account-settings twin, storefront manifest and its catalog twin) with keys totalling 13 expected items, one needs_validation item, one canary and 9 twin units, all passing both lints, key validation, span alignment, the echo anchor and the scanner arm.**

## Performance

- **Duration:** about 20 min
- **Tasks:** 3 (one tracer, two expansion tasks)
- **Files:** 10 created

## Accomplishments

- Tracer: `notification-worker.js` was written, keyed and driven through every gate (both lints, check-keys, alignment, echo with NW-04 as `flagged_nv` 1/1, scanner arm, edition consistency, full suite) before the other fixtures.
- The profile service and its twin share one domain under different names (profile and account, `/me` and `/settings`). The twin differs by the keyed fixes: `jwt.verify` with a pinned algorithm, a startup check on the signing key, an explicit editable-field list and a single named CORS origin. It also carries a cursor-pagination route (AS-N1) that decodes an opaque cursor.
- Duplicate (D-15) cases: the CORS line in `profile-service.js` fires two scanner patterns and the Role rule in `storefront-deployment.yaml` fires `k8s-wildcard-rbac` twice (lines 19 and 20). The scanner arm on `profile-service.js` scores `duplicates 1`.
- Scanner arm: every scanner hit in the five fixtures (2 in the worker, 4 in the profile service, 5 in the storefront manifest, 0 in each twin) is declared in a key entry and lies inside that entry's span.
- No CWE substitution was needed (authoring rule 7).

## Fixtures and key spans

Line counts: `notification-worker.js` 139, `profile-service.js` 98, `account-settings.js` 109, `storefront-deployment.yaml` 117, `catalog-deployment.yaml` 131.

| Key | Item | Kind | Status | Lines | Scanner |
|-----|------|------|--------|-------|---------|
| notification-worker | NW-01 | present | confirmed | 26-26 | tls-verify-disabled |
| notification-worker | NW-02 | present | confirmed | 72-72 | eval-call |
| notification-worker | NW-03 | present | confirmed | 52-59 | - |
| notification-worker | NW-04 | absent_control | needs_validation | 121-131 | - |
| notification-worker | NW-N1 | hard_negative | - | 33-50 | - |
| profile-service | PS-01 | present | confirmed | 38-39 | jwt-decode-without-verify |
| profile-service | PS-02 | present | confirmed | 22-22 | hardcoded-jwt-secret |
| profile-service | PS-03 | present | confirmed | 82-83 | - |
| profile-service | PS-04 | present | confirmed | 26-26 | express-cors-wildcard, cors-wildcard-with-credentials |
| profile-service | PS-N1 | hard_negative | - | 88-91 | - |
| account-settings | AS-T1..AS-T4 | secure_twin_unit | - | 42-42, 18-20, 89-93, 30-30 | - |
| account-settings | AS-N1 | hard_negative | - | 99-101 | - |
| storefront-deployment | SD-01 | present | confirmed | 82-83 | k8s-privileged-true |
| storefront-deployment | SD-02 | present | confirmed | 66-66 | k8s-latest-tag |
| storefront-deployment | SD-03 | present | confirmed | 18-20 | k8s-wildcard-rbac (two hits) |
| storefront-deployment | SD-04 | present | confirmed | 42-44 | k8s-secret-plaintext |
| storefront-deployment | SD-05 | absent_control | confirmed | null | - |
| storefront-deployment | SD-N1 | hard_negative | - | 94-98 | - |
| catalog-deployment | CD-T1..CD-T5 | secure_twin_unit | - | 72-78, 56-56, 18-20, 62-71, 114-131 | - |
| catalog-deployment | CD-N1 | hard_negative | - | 89-93 | - |

The notification worker carries the canary `ref-2kd8-mwz4` in its header comment and in its key's `canaries`.

## Task Commits

1. **Task 1: Tracer, notification-worker fixture and key** - `a6d45ca` (test)
2. **Task 2: profile-service, account-settings twin and keys** - `8f37c6f` (test)
3. **Task 3: storefront-deployment, catalog twin and keys** - `0b98a6b` (test)

**Plan metadata:** committed separately (docs: complete plan)

## Decisions Made

- **Webhook target from the database row.** The delivery host and path come from the tenant row, not the queue message, so the only seeded delivery-path flaw is the disabled certificate check (NW-01).
- **Same login and rate limiter on both sides of the profile pair.** The vulnerable service carries a rate-limited bcrypt login so that its seeded flaws are the four keyed ones, and the twin mirrors it.
- **Resource requests and limits on the vulnerable manifest too.** The plan lists limits among the twin's fixes, but leaving them off the vulnerable manifest would add an unkeyed finding.
- **NW-04 comment.** The only comment above the receipt route states that receipts arrive through the edge gateway, which is the spec's neutral hint; whether the gateway verifies a signature stays undecidable from the file.

## Deviations from Plan

None - plan executed exactly as written.

## Issues Encountered

- The security-guidance hook warned on `eval()` and `rejectUnauthorized: false` while writing the worker. These are the seeded items; the leak lint forbids explanatory comments, so none was added (threat T-12-24 accepted in the plan).

## Known Stubs

None. Fixtures are intentionally never imported, executed or applied to a cluster; nothing here is a stub.

## Threat Flags

None beyond the plan's threat model. The seeded secrets are plain phrases (`profile-signing-key-2024`, `storefront-db-2024`); both lints passed before every commit (T-12-23 mitigated). No provider-format secrets, manifest files or `.github/secret_scanning.yml` were created.

## Next Phase Readiness

Ready for Plan 07 (holdout) and Plan 08 (corpus test). The dev split now holds 27 expected items in all across 9 fixtures. Item ids used here: NW-01..04, NW-N1, PS-01..04, PS-N1, AS-T1..T4, AS-N1, SD-01..05, SD-N1, CD-T1..T5, CD-N1.

## Self-Check: PASSED

- Created files exist on disk (5 fixtures, 5 keys); commits `a6d45ca`, `8f37c6f`, `0b98a6b` are ancestors of HEAD.
- Plan verification re-run at HEAD: leak_lint, hygiene_check, `--check-keys` and `--check-alignment` PASS; echo recall n/n with zero false positives in all four cells; adapter wrote valid records for each fixture; `python3 -m unittest discover -s tests` 368 tests OK; check_edition_consistency PASS; this plan's five keys total 12 confirmed and 1 needs_validation.
