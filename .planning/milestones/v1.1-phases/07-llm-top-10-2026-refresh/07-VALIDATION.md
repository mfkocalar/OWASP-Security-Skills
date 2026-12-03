---
phase: "07"
slug: llm-top-10-2026-refresh
status: draft
nyquist_compliant: false
wave_0_complete: false
created: "2026-10-02"
---

# Phase 07 — Validation Strategy

> Per-phase validation contract for feedback sampling during execution.

---

## Test Infrastructure

| Property | Value |
|----------|-------|
| **Framework** | none (shell + python3 one-liners) |
| **Config file** | none |
| **Quick run command** | `grep -rn 'LLM0[0-9]:2025\|LLM10:2025' skills/` (expect no output) |
| **Full suite command** | checks V1–V10 from 07-RESEARCH.md § Validation Architecture |
| **Estimated runtime** | ~5 seconds |

---

## Sampling Rate

- **After every task commit:** V2 plus the V-checks relevant to the touched file
- **After every plan wave:** V1–V10
- **Before `/gsd-verify-work`:** V1–V10 green
- **Max feedback latency:** 10 seconds

---

## Per-Task Verification Map

| Req | Behavior | Test Type | Automated Command | Status |
|-----|----------|-----------|-------------------|--------|
| LLM-01 | Ten headers LLM01:2026–LLM10:2026, confirmed names/order (V1) | grep | `grep -n '^## LLM' skills/owasp-security-audit/references/llm.md` | ⬜ pending |
| LLM-02 | Each entry has Source, Detection signals, Mitigations (V9) | grep + manual | counts of `**Detection signals**`, `**Mitigations**`, `Source: ` = 10 each | ⬜ pending |
| LLM-03 | No 2025 codes; topic-correct remaps; JSON keys resolve; scanner compiles (V2–V7) | grep/python | see 07-RESEARCH.md V2–V7 | ⬜ pending |
| LLM-04 | Banner names 2026, 2026-08-04, official URL, retrieval date, 75%/25% (V8) | grep | see 07-RESEARCH.md V8 | ⬜ pending |

*Status: ⬜ pending · ✅ green · ❌ red · ⚠️ flaky*

---

## Wave 0 Requirements

Existing infrastructure covers all phase requirements. V7's scratch input file lives in the scratchpad, not the repo.

---

## Manual-Only Verifications

| Behavior | Requirement | Why Manual | Test Instructions |
|----------|-------------|------------|-------------------|
| 2026 entries are not the 2025 body relabeled | LLM-02 | Judgment call | Diff old vs new body; spot-check 2026-only terms (LLM01 "invisible"/"U+E0000"; LLM06 "denial of wallet"; LLM10 "ANSI"; LLM09 "inversion") |

---

## Validation Sign-Off

- [ ] All tasks have `<automated>` verify or Wave 0 dependencies
- [ ] Sampling continuity: no 3 consecutive tasks without automated verify
- [ ] Wave 0 covers all MISSING references
- [ ] No watch-mode flags
- [ ] Feedback latency < 10s
- [ ] `nyquist_compliant: true` set in frontmatter

**Approval:** pending
