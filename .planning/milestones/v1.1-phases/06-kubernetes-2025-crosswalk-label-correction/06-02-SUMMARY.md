---
phase: 06-kubernetes-2025-crosswalk-label-correction
plan: 02
subsystem: docs
tags: [owasp, kubernetes, rbac, example-code, label-correction]

# Dependency graph
requires:
  - phase: 06-01
    provides: "Confirmation that kubernetes-top10.md's 2022 ## K0x: section headers were left unrenumbered by the crosswalk-appendix rewrite"
provides:
  - "k8s-rbac.yaml example comments agree with quick_scan.py's existing K8s:K03 (wildcard RBAC) and K8s:K08 (plaintext secret) tags"
  - "Cross-file proof that no read-only neighboring file (quick_scan.py, vulnerable-patterns.md, SKILL.md, docs/SKILL-STRUCTURE.md, README.md) drifted during the phase"
affects: [phase-10-cross-cutting-sweep]

# Actuals (#2632)
actuals:
  tokens: 291
  tasks: 2
  commits: 1

# Tech tracking
tech-stack:
  added: []
  patterns: []

key-files:
  created: []
  modified:
    - "skills/owasp-security-audit/assets/examples/k8s-rbac.yaml"

key-decisions:
  - "Treated the two label corrections as independent single-token substitutions (K02->K03 for wildcard RBAC, K03->K08 for plaintext secrets), not a symmetric swap, per RESEARCH.md Pitfall 3"
  - "Left the intentionally-vulnerable ClusterRole wildcard grant and plaintext Secret stringData block untouched — only comment text changed, preserving the file's VULNERABLE/SECURE teaching pair"

patterns-established: []

requirements-completed: [K8S-02]

coverage:
  - id: D1
    description: "k8s-rbac.yaml's wildcard-RBAC example relabeled from stale K02 to K03, and its plaintext-Secret example relabeled from stale K03 to K08, matching quick_scan.py's existing K8s:K03/K8s:K08 tags"
    requirement: "K8S-02"
    verification:
      - kind: other
        ref: "grep -c '^# - K03: Overly Permissive RBAC (wildcard permissions)$' k8s-rbac.yaml -> 1; grep -c '^# - K08: Secrets Management Failures (unencrypted secrets)$' k8s-rbac.yaml -> 1; grep -c '^# VULNERABLE: Service account with wildcard permissions (K03)$' -> 1; grep -c '^# VULNERABLE: Secret stored in plaintext YAML (K08)$' -> 1"
        status: pass
      - kind: other
        ref: "grep -n 'K02' k8s-rbac.yaml -> empty; grep -c 'K01' k8s-rbac.yaml -> 3 (unchanged)"
        status: pass
      - kind: other
        ref: "git diff --numstat 8208f1a -- k8s-rbac.yaml -> 4 added, 4 removed"
        status: pass
    human_judgment: false
  - id: D2
    description: "Both intentionally-vulnerable manifest bodies (wildcard ClusterRole verbs, plaintext Secret stringData) remain unhardened — only comment labels changed"
    requirement: "K8S-02"
    verification:
      - kind: other
        ref: "grep -c 'verbs: [\"*\"]' k8s-rbac.yaml -> 1; grep -c '^stringData:$' k8s-rbac.yaml -> 1"
        status: pass
    human_judgment: false
  - id: D3
    description: "Cross-file K-code agreement proven: quick_scan.py ground truth unchanged and still K8s:K03/K8s:K08; kubernetes-top10.md still carries live 2022 ## K03: and ## K08: section headers (proving Plan 01 did not renumber the anchor taxonomy); vulnerable-patterns.md's K01/K03/K08 row and SKILL.md/docs/SKILL-STRUCTURE.md's 2022-edition claims show zero drift"
    requirement: "K8S-02"
    verification:
      - kind: other
        ref: "grep -c 'K8s:K03\\|K8s:K08' quick_scan.py -> 2"
        status: pass
      - kind: other
        ref: "git diff --name-only 8208f1a -- quick_scan.py vulnerable-patterns.md SKILL.md docs/SKILL-STRUCTURE.md README.md -> empty"
        status: pass
      - kind: other
        ref: "grep -c '^## K03: Overly Permissive RBAC$' kubernetes-top10.md -> 1; grep -c '^## K08: Secrets Management Failures$' kubernetes-top10.md -> 1"
        status: pass
      - kind: other
        ref: "grep -c 'K01/K03/K08 K8s' vulnerable-patterns.md -> 1; grep -c 'Kubernetes Top 10 (2022)' SKILL.md docs/SKILL-STRUCTURE.md -> 1 each"
        status: pass
    human_judgment: false

duration: 5min
completed: 2026-09-20
status: complete
---

# Phase 6 Plan 2: k8s-rbac.yaml Label Correction Summary

**Corrected four stale Kubernetes Top Ten comment labels in `k8s-rbac.yaml` (wildcard RBAC: K02 -> K03; plaintext Secret: K03 -> K08) so the example agrees with `quick_scan.py`'s already-correct 2022 numbering, and proved via six cross-file grep gates that no neighboring file drifted.**

## Performance

- **Duration:** 5 min
- **Completed:** 2026-09-20
- **Tasks:** 2
- **Files modified:** 1

## Accomplishments
- Header comment block: wildcard-RBAC bullet corrected from `K02` to `K03`; secrets bullet corrected from `K03` to `K08`
- Inline tags: wildcard service-account comment corrected to `(K03)`; plaintext-Secret comment corrected to `(K08)`
- The stale `K02` code no longer appears anywhere in the file; all three already-correct `K01` references (header bullet, privileged-pod tag, hardened-pod tag) are byte-unchanged
- Both intentionally-vulnerable resources (wildcard `ClusterRole` verbs, plaintext `Secret` `stringData` block) remain fully insecure — only comment text changed
- Cross-file agreement proven: `quick_scan.py`'s `K8s:K03`/`K8s:K08` ground-truth tags are unchanged; `kubernetes-top10.md` still carries live `## K03:` and `## K08:` 2022 section headers (confirming Plan 01 did not renumber the anchor taxonomy); `vulnerable-patterns.md`'s `K01/K03/K08 K8s` row and the `SKILL.md`/`docs/SKILL-STRUCTURE.md` 2022-edition prose all show zero drift

## Task Commits

Each task was committed atomically:

1. **Task 1: Correct the four stale K-code labels in k8s-rbac.yaml** - `160ed86` (fix)
2. **Task 2: Prove cross-file K-code agreement and that no neighboring file drifted** - verification-only task, no file changes; all six cross-file gates were green using the state left by Task 1, so no additional commit was made for this task.

**Plan metadata:** pending (this SUMMARY + STATE.md/ROADMAP.md commit, see below)

## Files Created/Modified
- `skills/owasp-security-audit/assets/examples/k8s-rbac.yaml` - Four comment-label corrections (K02->K03 wildcard RBAC, K03->K08 plaintext secret); no manifest body changed

## Decisions Made
- Applied the two corrections as independent single-token substitutions rather than a symmetric swap, per RESEARCH.md Pitfall 3's explicit warning that pattern-matching this as a pair-exchange produces the wrong result
- Left both vulnerable manifest bodies untouched per prohibition 1 — the wildcard `ClusterRole` still grants `apiGroups`/`resources`/`verbs` all `["*"]`, and the `Secret` still carries its `stringData` block with plaintext values

## Deviations from Plan

None - plan executed exactly as written. Precondition check (file state at lines 5, 7, 10, 61) matched exactly what the plan was authored against; all nine Task 1 verification gates and all six Task 2 cross-file gates passed on the first run with no retries.

## Issues Encountered
None.

## User Setup Required

None - no external service configuration required.

## Next Phase Readiness
- Phase 6 (Kubernetes 2025 Crosswalk & Label Correction) is now fully complete: Plan 06-01 delivered the crosswalk appendix (K8S-01) and Plan 06-02 delivered this label fix (K8S-02)
- Phase 10's cross-cutting sweep should include this file's four corrected labels in its final consistency check, alongside re-verifying the 2025 edition's release status noted in Plan 01's SUMMARY

---
*Phase: 06-kubernetes-2025-crosswalk-label-correction*
*Completed: 2026-09-20*

## Self-Check: PASSED

- FOUND: `skills/owasp-security-audit/assets/examples/k8s-rbac.yaml`
- FOUND: `.planning/phases/06-kubernetes-2025-crosswalk-label-correction/06-02-SUMMARY.md`
- FOUND commit: `160ed86` (Task 1)
