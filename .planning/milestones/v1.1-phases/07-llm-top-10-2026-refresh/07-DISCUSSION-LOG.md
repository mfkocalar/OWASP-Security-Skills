# Phase 7: LLM Top 10 2026 Refresh - Discussion Log

> **Audit trail only.** Do not use as input to planning, research, or execution agents.
> Decisions are captured in CONTEXT.md — this log preserves the alternatives considered.

**Date:** 2026-10-02
**Phase:** 7-LLM Top 10 2026 Refresh
**Areas discussed:** Bare vs year-suffixed codes, 2025 history in llm.md, Per-item rewrite depth, owasp-urls.json handling

---

## Bare vs year-suffixed codes

| Option | Description | Selected |
|--------|-------------|----------|
| Always ':2026' suffix | Every citation becomes LLM0x:2026; unambiguous, greppable | ✓ |
| Suffix only in citations | Compact table cells keep bare codes | |
| Bare everywhere, year in headers | Smallest diff, highest ambiguity | |

**User's choice:** Always ':2026' suffix
**Notes:** Follow-ups: agentic.md crosswalk remapped by topic only (chosen over remap-and-revalidate); SKILL.md line ~175 example fixed now (chosen over deferring to Phase 10).

---

## 2025 history in llm.md

| Option | Description | Selected |
|--------|-------------|----------|
| Crosswalk appendix | 2025→2026 table by name and old rank, no LLM0x:2025 strings | ✓ |
| One-line banner note | Mention re-rank and LLM08 rename only | |
| No 2025 mentions | 2026-only file | |

**User's choice:** Crosswalk appendix
**Notes:** Provenance: per-row status column (OWASP-stated vs repo-inferred), chosen over a single provenance sentence.

---

## Per-item rewrite depth

| Option | Description | Selected |
|--------|-------------|----------|
| Re-verify, then keep what holds | Keep 2025 content the 2026 text supports | ✓ |
| Full rewrite from 2026 text | Fresh write, structure only retained | |

**User's choice:** Re-verify, then keep what holds
**Notes:** Thin/unreachable page fallback: use index/PDF and flag as lower-confidence (over stop-and-ask). LLM08: follow the full broadened 2026 scope (over keeping prompt-leak focus).

---

## owasp-urls.json handling

| Option | Description | Selected |
|--------|-------------|----------|
| Replace with :2026 keys | Delete all ten :2025 entries | ✓ |
| Keep 2025 under another key form | Retain history, adds clutter | |

**User's choice:** Replace with :2026 keys
**Notes:** URL rule: per-item URL only if verified, else 2026 index with confidence 'index-only' (over index URL for all ten).

---

## Claude's Discretion

- Section order in prompt-injection.txt; wording of appendix notes and LLM08 note; exact lower-confidence label spelling.

## Deferred Ideas

- Re-validating AG→LLM pairings against 2026 text (possible Phase 10 follow-up).
- Broader SKILL.md / SKILL-STRUCTURE.md / README edition prose sync (Phase 10).
