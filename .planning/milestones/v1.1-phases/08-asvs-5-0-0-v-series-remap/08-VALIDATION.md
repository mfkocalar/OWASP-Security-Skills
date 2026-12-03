---
phase: "8"
slug: "asvs-5-0-0-v-series-remap"
status: draft
nyquist_compliant: false
wave_0_complete: false
created: "2026-10-04"
---

# Phase 8 — Validation Strategy

> Per-phase validation contract for feedback sampling during execution. Source: 08-RESEARCH.md § Validation Architecture (checks V1–V10, V5 script lives there).

---

## Test Infrastructure

| Property | Value |
|----------|-------|
| **Framework** | none (shell + python3 stdlib one-liners; repo forbids new scripts) |
| **Config file** | none |
| **Quick run command** | `grep -n '^## Chapter [0-9]' skills/owasp-security-audit/references/asvs.md` (expect no output) |
| **Full suite command** | V1–V10 from 08-RESEARCH.md |
| **Estimated runtime** | ~15 seconds (V5 needs network) |

---

## Sampling Rate

- **After every task commit:** V1, V3, V4a, V5 for asvs.md tasks; V7a/V7b/V7c/V8/V9 for the prose-sync task
- **After every plan wave:** V1–V10
- **Before `/gsd-verify-work`:** V1–V10 green
- **Max feedback latency:** 30 seconds

---

## Per-Task Verification Map

| Task ID | Plan | Wave | Requirement | Threat Ref | Secure Behavior | Test Type | Automated Command | File Exists | Status |
|---------|------|------|-------------|------------|-----------------|-----------|-------------------|-------------|--------|
| 8-xx-xx | — | — | ASVS-01 | — | 17 official V headers, no `## Chapter N` | grep/python | V1, V2, V3 | ✅ | ⬜ pending |
| 8-xx-xx | — | — | ASVS-02 | — | disclosure gone; prose files carry no live 4.0.3 claim | grep | V4a, V4b, V7a, V7b, V7c, V8, V9, V10 | ✅ | ⬜ pending |
| 8-xx-xx | — | — | ASVS-03 | T: fabricated/mis-leveled IDs | every cited ID is a key in pinned mapping; levels match CSV | python | V5, V6 | ❌ throwaway | ⬜ pending |

*Status: ⬜ pending · ✅ green · ❌ red · ⚠️ flaky. Planner replaces 8-xx-xx rows with real task IDs.*

---

## Wave 0 Requirements

Existing infrastructure covers all phase requirements.

---

## Manual-Only Verifications

| Behavior | Requirement | Why Manual | Test Instructions |
|----------|-------------|------------|-------------------|
| Bullet paraphrase faithful to cited requirement | ASVS-03 | ID gate proves existence/level, not meaning | Spot-check ≥10 bullets (V6, V7, V8 priority) against pinned CSV; check exemplar vs v5.0.0-7.5.3 |
| Banner and levels section carry no 4.0.x framing | ASVS-02 | Wording judgment | Read first 40 lines of asvs.md |

---

## Validation Sign-Off

- [ ] All tasks have `<automated>` verify or Wave 0 dependencies
- [ ] Sampling continuity: no 3 consecutive tasks without automated verify
- [ ] Wave 0 covers all MISSING references
- [ ] No watch-mode flags
- [ ] Feedback latency < 30s
- [ ] `nyquist_compliant: true` set in frontmatter

**Approval:** pending
