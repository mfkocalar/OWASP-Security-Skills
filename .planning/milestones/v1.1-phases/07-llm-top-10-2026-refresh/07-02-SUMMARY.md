---
phase: 07-llm-top-10-2026-refresh
plan: 02
subsystem: owasp-citing-files
tags: [owasp, llm-top-10, 2026, quick-scan, owasp-urls, agentic, remap-by-topic]
status: complete

requires:
  - phase: 07-llm-top-10-2026-refresh
    provides: 07-01 llm.md 2026 headers and pinned-source convention (SHA 9253e38)
provides:
  - quick_scan.py emits LLM01:2026 / LLM10:2026, both resolvable in owasp-urls.json
  - owasp-urls.json holds exactly ten LLM01:2026-LLM10:2026 entries pinned to GenAI-LLM-Top10@9253e38 plus an llm_top10_2026 index
  - SKILL.md line-175 example, agentic.md AG table, vulnerable-patterns.md index row, and prompt-injection.txt labels all cite topic-correct 2026 codes
affects: [07-03 LLM06-LLM10 rewrite and repo-wide sweep, Phase 10 SKILL.md edition prose]

actuals:
  tokens: 3700
  tasks: 2
  commits: 2
plan_head_before: bd88e700689dad8460303373e95a65b15b8a1458
plan_head_after: a4bfc295d6127030b2c9f3d58efc8e460f91e9f0

tech-stack:
  added: []
  patterns:
    - "Remap LLM codes by topic, never by index shift (exec/eval on output: old LLM05 -> LLM10:2026)"
    - "owasp-urls.json per-item URLs are pinned GitHub blob URLs; genai.owasp.org has no per-item 2026 pages"

key-files:
  created: []
  modified:
    - skills/owasp-security-audit/scripts/quick_scan.py
    - skills/owasp-security-audit/references/owasp-urls.json
    - skills/owasp-security-audit/SKILL.md
    - skills/owasp-security-audit/references/agentic.md
    - skills/owasp-security-audit/references/vulnerable-patterns.md
    - skills/owasp-security-audit/assets/examples/prompt-injection.txt

key-decisions:
  - "owasp-urls.json retrieval_date for all ten entries: 2026-10-04 (matches 07-01)"
  - "No index-fallback entries: all ten pinned per-item files confirmed via gh api blob SHAs at commit 9253e38"
  - "prompt-injection.txt section order kept (injection, output, agency, consumption); not re-sorted by number"

requirements-completed: []

duration: ~10min
completed: 2026-10-04
---

# Phase 7 Plan 02: Citing-File Sweep to LLM 2026 Summary

**The scanner, URL map, SKILL.md example, legacy AG table, example index row, and prompt-injection example labels now cite topic-correct `LLM0X:2026` codes, and every cited code resolves in `owasp-urls.json`.**

## Accomplishments

- quick_scan.py: `llm-prompt-fstring` now emits `LLM01:2026`, and `llm-exec-on-output` emits `LLM10:2026` (Improper Output Handling moved from #5 to #10; the old number now means Data and Model Poisoning). Diff against baseline 160ed86 is exactly 2/2 lines.
- owasp-urls.json: ten 2025 LLM entries replaced by `LLM01:2026`-`LLM10:2026` (canonical titles, edition 2026, pinned per-item GitHub URLs, confidence `verified`). `_indexes.llm_top10_2025` became `llm_top10_2026` pointing at the 2026 resource page. New `_meta.llm_2026_source` records why per-item URLs are GitHub (no per-item 2026 pages on genai.owasp.org).
- SKILL.md: only line 175's example changed (`LLM05:2025` to `LLM10:2026`). The two Phase-10 edition lines still say 2025 (count 2); `lint_skill_md.py` passes.
- agentic.md: AG01-AG10 table remapped by topic (AG09 unchanged, no rows added), intro range now `LLM01:2026`-`LLM10:2026`, closing prose `LLM0X:2026`.
- vulnerable-patterns.md index row and prompt-injection.txt (four headers plus Status line) updated; example bodies untouched.

## Task Commits

| Task | Name | Commit |
| ---- | ---- | ------ |
| 1 | Tracer: scanner, URL map, SKILL.md example | f571af8 |
| 2 | AG table, index row, prompt-injection labels | a4bfc29 |

## Verification

- Tracer gate (Task 1 verify re-run end-to-end before expanding): scanner smoke test on a mktemp fixture printed `scanner OK ['LLM01:2026', 'LLM10:2026']`; py_compile exit 0 with numstat `2 2`; JSON gate `owasp-urls.json OK`; SKILL.md gate `1`, `1 1`, `2`, lint rc 0.
- Task 2 gates: AG-table diff silent; agentic.md `1`, `1`, `11 11`; vulnerable-patterns.md `1`, `1 1`; prompt-injection.txt diff silent, `1`, `5 5`; six-file stale-code grep empty (exit 1); resolution check `all 10 cited LLM codes resolve`.
- Preconditions: commit 9253e38 reachable, ten 2025 keys present, rule heads at expected lines. All met.

## Retrieval Date and Fallbacks

- `retrieval_date` written to owasp-urls.json: **2026-10-04** for all ten LLM entries.
- Index-fallback entries: **none**. All ten pinned files returned blob SHAs at the pinned commit. 07-03 should align llm.md Source lines for LLM06:2026-LLM10:2026 to the same pinned URLs and date.

## Note for Phase 10: Data Leakage topic blur

prompt-injection.txt's section `## LLM10:2026 Improper Output Handling - Data Leakage` follows D-02 literally (the old Improper Output Handling topic maps to LLM10:2026), but the section body leans toward Sensitive Information Disclosure (`LLM02:2026`). Not re-scoped here, per plan (Research Open Question 2). Phase 10 can retitle or move the section if desired.

## Deviations from Plan

None - plan executed exactly as written.

## Known Stubs

None.

## Threat Flags

None. No new endpoints, auth paths, or trust-boundary schema changes. Threat T-07-04 through T-07-06 mitigations held (exact-string gates, scanner smoke test, 2/2 numstat guard).

## Self-Check: PASSED

- All six modified files exist and carry the 2026 codes (gates above).
- Commits f571af8 and a4bfc29 found on `main`.
- LLM-03 left open: 07-03 still contributes (llm.md LLM06:2026-LLM10:2026 and repo-wide sweep).
