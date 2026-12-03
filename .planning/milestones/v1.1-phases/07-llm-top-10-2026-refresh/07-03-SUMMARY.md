---
phase: 07-llm-top-10-2026-refresh
plan: 03
subsystem: owasp-reference-content
tags: [owasp, llm-top-10, 2026, llm08-rename, crosswalk, phase-gate, paraphrase]
status: complete

requires:
  - phase: 07-llm-top-10-2026-refresh
    provides: 07-01 llm.md banner, 2026 headers, LLM01-LLM05 rewrites; 07-02 scanner, URL map and citing-file sweep
provides:
  - LLM06:2026, LLM07:2026, LLM08:2026, LLM09:2026, LLM10:2026 rewritten from pinned official files (all ten llm.md entries are now 2026 content)
  - '"## Appendix: 2025 → 2026 crosswalk" with ten rows, predecessor by rank and title only, all OWASP-stated'
  - Every Phase 7 gate (ROADMAP SC#1-#4) evidenced green across the seven sweep-set files
affects: [07-verify-work, Phase 10 SKILL.md/README/SKILL-STRUCTURE edition prose]

actuals:
  tokens: 3770
  tasks: 3
  commits: 2
plan_head_before: a4bfc295d6127030b2c9f3d58efc8e460f91e9f0
plan_head_after: c65a4f6f1df1d51603237d385c6d0bd6a91813c7

tech-stack:
  added: []
  patterns:
    - "Appendix names 2025 predecessors as 'rank #N: Title' only; no 2025 code string anywhere"
    - "Source line = pinned GitHub blob URL of the per-item file (SHA 9253e38), identical to owasp-urls.json"

key-files:
  created: []
  modified:
    - skills/owasp-security-audit/references/llm.md

key-decisions:
  - "All ten crosswalk rows are OWASP-stated: Preface line 21 covers six rows, and the bump-chart SVG's own text labels (2025 column and 2026 column, dashed-red rename note) confirm the four Figure-1-only rows"
  - "No D-08 index-fallback: all six files fetched at the pinned commit; llm.md, owasp-urls.json and the banner agree (fallback count 0)"
  - "Retrieval date 2026-10-04 throughout, matching 07-01 and 07-02"
  - "The 'repeat your instructions' probe is kept only as this skill's own test advice, labeled as not an OWASP prescription"

requirements-completed: [LLM-02, LLM-03]

duration: ~30min
completed: 2026-10-04
---

# Phase 7 Plan 03: LLM06-LLM10 Rewrite, Crosswalk Appendix and Phase Gate Summary

**All ten `llm.md` entries now carry 2026 content from pinned official sources, LLM08:2026 reads as the broadened Hidden Context Exposure item, a ten-row evidence-labeled 2025-to-2026 crosswalk closes the file, and all seventeen Phase 7 gates pass across the seven sweep-set files.**

## Accomplishments

- **LLM08:2026 (tracer, Task 1).** The first paragraph states the rename from System Prompt Leakage and the broadened scope: developer instructions, retrieved policy text, tool and function schemas, and other assembled context. It states OWASP's stance that hidden context is discoverable and never a security boundary, and gives the informational-to-critical severity range. Detection signals add tool-schema and role exposure, refusal and format rules in prompts, prompt-only guardrails, and LLM-delegated authorization checks. Mitigations use the three official controls. The 2025 probe survives only as labeled skill-own advice.
- **Crosswalk appendix (Task 1).** One row per 2026 item, with the predecessor as `2025 #N: Title`, the Move, Status and an evidence Note. Shared source note names `LLM00_Preface.md` and the Bump Chart SVG at commit 9253e38. The SVG's text nodes were fetched and read: they label all ten 2025 and ten 2026 positions, so the four Figure-1-only rows (Supply Chain, Data and Model Poisoning, Misinformation, Vector and Embedding Weaknesses) are OWASP-stated, not repo-inferred (research assumption A4 resolved).
- **LLM06, LLM07, LLM09, LLM10 (Task 2).** Rewritten in the existing Source / summary / Detection signals / Mitigations shape. 2026-only content: denial of wallet, thinking-token exhaustion, hard spending caps, agent circuit breakers, inference-server hardening (LLM06); system-level framing, claim-check-act, precondition validation, cross-agent trust (LLM07); retrieval jamming, membership inference, semantic-cache poisoning, in-query tenant scoping, chunk ACLs (LLM09); ANSI/OSC sinks, auto-rendered Markdown images, CSRF, unreviewed generated code (LLM10). Kept snippets: `MAX_ITERS`, `cursor.execute`. The `exec`/`eval`/`shell=True` signal survives in LLM10:2026, so a `quick_scan.py` `llm-exec-on-output` hit lands on matching guidance.
- **Phase gate (Task 3).** All seventeen gates ran against the final tree. No fixes were required, so Task 3 produced no file change and no commit.

## Task Commits

| Task | Name | Commit |
| ---- | ---- | ------ |
| 1 | Tracer: LLM08:2026 rewrite and crosswalk appendix | 8d99af1 |
| 2 | Rewrite LLM06, LLM07, LLM09, LLM10 | c65a4f6 |
| 3 | Phase gate (verification only, no file change) | none |

## Task 3 Gate Output (final tree)

| Gate | Result |
| ---- | ------ |
| SC#1 header diff | silent, rc=0 |
| 2025-suffixed code grep over `skills/` | empty (grep rc=1) |
| Bare LLM code grep over `skills/` | empty (grep rc=1) |
| 2025-artifact grep over the sweep set | empty (grep rc=1) |
| SC#4 banner | `banner OK` |
| Structural count | `30` |
| All-ten entry checker | `entries OK` (LLM01-LLM10) |
| Similarity (baseline 160ed86) | `similarity OK`, all below 0.7: PI 0.28, SID 0.28, EA 0.45, SC 0.26, DMP 0.30, UC 0.27, MIS 0.26, HCE 0.23, VEW 0.25, IOH 0.45 |
| Paraphrase (Preface + LLM01-LLM10, 12-word runs) | `paraphrase OK`, zero runs in all 11 files |
| LLM08 first paragraph | `LLM08 OK` |
| Appendix | `appendix OK 10` |
| owasp-urls.json | `owasp-urls.json OK` |
| llm.md vs owasp-urls.json | `cross-file OK 10` |
| D-08 fallback consistency | `fallback consistency OK 0` |
| Resolution | `all 10 cited LLM codes resolve` |
| Scanner smoke test | `scanner OK ['LLM01:2026', 'LLM10:2026']` |
| Phase 10 boundary | README.md and docs/SKILL-STRUCTURE.md unchanged; SKILL.md edition-prose count `2`; exactly the seven sweep-set files differ from 160ed86 |

Diff against 160ed86 outside `.planning/`: seven files, 564 insertions, 202 deletions. Every hunk was reviewed and belongs to a sanctioned 07-01, 07-02 or 07-03 edit.

## Human Check (for /gsd-verify-work)

Pre-checked by the executor against the fetched sources, left open for the human spot-check recorded in VALIDATION.md:
1. LLM08:2026 reads as the broadened Hidden Context Exposure item (tool schemas, retrieved policy text, developer instructions), not the old system-prompt entry. Confirmed on a read of the rendered section.
2. LLM01:2026, LLM06:2026, LLM09:2026, LLM10:2026 visibly carry 2026-only material (invisible-Unicode smuggling and adaptive attackers; denial of wallet and hard spending caps; retrieval jamming and membership inference; ANSI/OSC sinks and auto-rendered Markdown images). Confirmed.
3. The appendix's Figure-1-only rows match the bump chart: the SVG's 2025-column and 2026-column label order places each topic at the ranks the Move cells state. Confirmed from the figure's text; a visual check of the `.png` sibling is optional.

## D-08 Index-Fallback

None. All six per-item and Preface files fetched at pinned commit 9253e38, matching 07-01 and 07-02. Retrieval date `2026-10-04`.

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 1 - Bug] Verbatim 12-word runs in LLM08:2026 and LLM09:2026**
- **Found during:** Task 1 and Task 2 paraphrase gate
- **Issue:** the LLM08 "security boundary for authorization, privilege separation, policy enforcement, or content filtering" phrase (2 runs), and in LLM09 the four-way poisoning/inversion/jamming/access-control contrast (one run) and the "client-supplied scope is a suggestion, not a control" sentence (one run), matched the CC BY-SA text.
- **Fix:** reworded each before commit; both stances survive in paraphrase.
- **Files modified:** `skills/owasp-security-audit/references/llm.md`
- **Commits:** 8d99af1, c65a4f6 (folded in before commit)

No 07-02 file needed a deviation fix. Otherwise: plan executed as written.

## Known Stubs

None.

## Threat Flags

None. Markdown-only edits; no new endpoints, auth paths or trust-boundary schema. Fetched official text and the SVG were written only to the scratchpad and treated as untrusted data (T-07-10).

## Notes

- A PostToolUse injection scan flagged `llm.md` on read (invisible-Unicode and "repeat your instructions" patterns). Both are the file's own documented content (the `INVISIBLE_RE` snippet and the labeled probe advice), not injected instructions.
- Phase 7 is deliberately not marked complete in STATE.md or ROADMAP.md; verification owns that. LLM-02 and LLM-03 are marked complete by this plan.

## Self-Check: PASSED

- `skills/owasp-security-audit/references/llm.md`: found, carries all ten 2026 entries and the appendix.
- Commits 8d99af1 and c65a4f6: found on `main`.
