---
phase: "6"
slug: "kubernetes-2025-crosswalk-label-correction"
status: draft
nyquist_compliant: false
wave_0_complete: false
created: "2026-09-19"
---

# Phase 6 — Validation Strategy

> Per-phase validation contract for feedback sampling during execution.

---

## Test Infrastructure

| Property | Value |
|----------|-------|
| **Framework** | None — grep-based content verification (repo has no test framework for Markdown/YAML content; see `.claude/CLAUDE.md`: "No automated formatter configured," "No build configuration") |
| **Config file** | none |
| **Quick run command** | `grep -n '\[?\]' skills/owasp-security-audit/references/kubernetes-top10.md` |
| **Full suite command** | All four commands in the Per-Task Verification Map below, run together |
| **Estimated runtime** | ~1 second |

---

## Sampling Rate

- **After every task commit:** Re-run the specific grep for whichever placeholder/label was just touched.
- **After every plan wave:** Run all four commands in the Per-Task Verification Map.
- **Before `/gsd-verify-work`:** All four roadmap success-criteria greps must be green.
- **Max feedback latency:** ~1 second (grep is near-instant; no build/compile step).

---

## Per-Task Verification Map

| Task ID | Plan | Wave | Requirement | Threat Ref | Secure Behavior | Test Type | Automated Command | File Exists | Status |
|---------|------|------|-------------|------------|-----------------|-----------|-------------------|-------------|--------|
| 06-01-01 | 01 | 1 | K8S-01 | — | All five `[?]` placeholders resolved | grep | `grep -n '\[?\]' skills/owasp-security-audit/references/kubernetes-top10.md` (expect zero hits) | ✅ | ⬜ pending |
| 06-01-02 | 01 | 1 | K8S-01 | — | Appendix names all ten 2025 categories incl. both net-new (K06, K08) | grep + manual | `grep -c '^| K0[0-9]' skills/owasp-security-audit/references/kubernetes-top10.md` (appendix section) + manual read confirming K06/K08 presence | ✅ | ⬜ pending |
| 06-01-03 | 01 | 1 | K8S-01 | — | 2022 stays primary; every 2025 K-code appears only inside the labeled appendix | grep + manual | `grep -n 'K0[0-9]' skills/owasp-security-audit/references/kubernetes-top10.md \| grep -v -E '^([0-9]+:)?(#\|Source:)'` — manual review that all 2025-tagged lines fall after the `## Appendix` heading | ✅ | ⬜ pending |
| 06-02-01 | 02 | 1 | K8S-02 | — | `k8s-rbac.yaml` and `quick_scan.py` K-code labels agree (wildcard RBAC → K03, plaintext secrets → K08) | grep | `grep -n 'K0[0-9]' skills/owasp-security-audit/assets/examples/k8s-rbac.yaml skills/owasp-security-audit/scripts/quick_scan.py` — manually diff wildcard-RBAC and plaintext-secret rows for matching codes | ✅ | ⬜ pending |

*Status: ⬜ pending · ✅ green · ❌ red · ⚠️ flaky*

*Task IDs above are provisional (assigned by this Nyquist pre-pass before the planner runs) — the planner's actual PLAN.md task IDs are the source of truth; reconcile this table against them at validate-phase time if numbering differs.*

---

## Wave 0 Requirements

*None — existing grep-based verification (already specified in ROADMAP.md's success criteria) covers both requirements. No test framework installation needed.*

---

## Manual-Only Verifications

*None — all phase behaviors have automated (grep-based) verification. The two research-flagged judgment-call rows (2022 K02→2025 K07 fold-in target; K06/K08 boundary) are content-accuracy decisions already resolved and cited in RESEARCH.md, not runtime behaviors requiring manual test steps.*

---

## Validation Sign-Off

- [ ] All tasks have `<automated>` verify or Wave 0 dependencies
- [ ] Sampling continuity: no 3 consecutive tasks without automated verify
- [ ] Wave 0 covers all MISSING references (N/A — none)
- [ ] No watch-mode flags
- [ ] Feedback latency < 5s
- [ ] `nyquist_compliant: true` set in frontmatter

**Approval:** pending
