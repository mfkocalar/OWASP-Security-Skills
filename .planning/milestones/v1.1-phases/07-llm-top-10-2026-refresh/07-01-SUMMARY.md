---
phase: 07-llm-top-10-2026-refresh
plan: 01
subsystem: owasp-reference-content
tags: [owasp, llm-top-10, 2026, references, banner, paraphrase]
status: complete

requires:
  - phase: 06-k8s-top-ten-appendix
    provides: established the pinned-source and colon-edition citation conventions
provides:
  - llm.md re-anchored to the OWASP Top 10 for LLM Applications 2026 (banner, ten LLM0X:2026 headers in rank order)
  - LLM01:2026 through LLM05:2026 rewritten from pinned official per-item files
affects: [07-02 citing-file sweep, 07-03 LLM06-LLM10 rewrite and 2025-to-2026 appendix, owasp-urls.json titles]

actuals:
  tokens: 4400
  tasks: 2
  commits: 2
plan_head_before: 168224071a9b44fa63ee43a59fd37e098c56db22
plan_head_after: bd88e700689dad8460303373e95a65b15b8a1458

tech-stack:
  added: []
  patterns:
    - "Source line = pinned GitHub blob URL of the per-item file fetched this run (SHA 9253e38)"
    - "Cross-references use the colon-2026 form only"

key-files:
  created: []
  modified:
    - skills/owasp-security-audit/references/llm.md

key-decisions:
  - "Banner publish date written as 2026-08-04 only (OWASP README); no US-timezone variant"
  - "Retrieval date stamped 2026-10-04 (day of fetch)"
  - "No D-08 index-fallback used: all six official files (LLM00-LLM05) and 2026/README.md fetched successfully at the pinned commit"
  - "Bodies for LLM06:2026-LLM10:2026 only moved by topic (System Prompt Leakage body under Hidden Context Exposure); rewriting is left to 07-03"

requirements-completed: [LLM-01, LLM-02, LLM-04]

duration: ~25min
completed: 2026-10-04
---

# Phase 7 Plan 01: llm.md 2026 Re-anchor Summary

**`llm.md` now cites the OWASP LLM Top 10 2026 edition with a sourced banner, ten `LLM0X:2026` headers in 2026 rank order, and LLM01:2026-LLM05:2026 paraphrased from the pinned official per-item files.**

## Accomplishments

- Replaced the stale "2025 is current, no 2026 edition" banner with a four-paragraph 2026 banner: publish date 2026-08-04, genai.owasp.org 2026 resource page, pinned canonical repository commit `9253e38ade58e959b531c0c5c9a4842272c9cd0e`, CC BY-SA 4.0 attribution, retrieval date 2026-10-04, hybrid ~75% vote / ~25% incident scoring (7,714 collected / 6,639 classified), and a note that Detection signals are this skill's readings of OWASP's Common Examples of Risk.
- Re-ranked the ten headers to 2026 order (Excessive Agency #3, Supply Chain #4, Unbounded Consumption #6, Hidden Context Exposure #8, Improper Output Handling #10). Each 2025 body moved under the header of the same topic, not the same rank number.
- Rewrote LLM01:2026 (invisible-Unicode, adaptive-attacker testing, MCP trusted-surface, memory-write, Rule of Two signals; new self-contained `INVISIBLE_RE` / `strip_invisible` snippet, executed and verified) and LLM02:2026-LLM05:2026 (classifier/logprob, circuit-breaker/ASI02, slopsquatting/`weights_only`, tokenizer/alignment content). Kept the role-separated messages, `SECRET_RE`, and `ALLOWED_TOOLS` snippets.

## Task Commits

| Task | Name | Commit |
| ---- | ---- | ------ |
| 1 | Tracer: banner, ten 2026 headers, LLM01:2026 rewrite | f658c16 |
| 2 | Rewrite LLM02:2026-LLM05:2026 | bd88e70 |

## Verification

- Header diff, banner, LLM01 element, and `strip_invisible` snippet checks all green. Structural marker count is 30.
- Entry checker green. Word-level similarity to the 2025 bodies (baseline 160ed86): 0.28 / 0.28 / 0.45 / 0.26 / 0.30 (all below 0.7).
- Paraphrase check: zero 12-word verbatim runs against official LLM00-LLM05 text. The first run found 2 runs in LLM02:2026; reworded and re-run clean before commit.
- `grep 'LLM0[0-9]:2025\|LLM10:2025'` over llm.md prints nothing.
- Tracer gate: Task 1's `<verify>` re-run end-to-end passed before expanding to Task 2.

## Deviations from Plan

### Process note

The pre-commit protected-branch guard halted the first commit attempt because `main` was protected and `git.allow_default_branch_commits` was unset. The user approved committing on `main` and set the config key; work resumed with no content change. Not a content deviation.

### Auto-fixed Issues

**1. [Rule 1 - Bug] Verbatim 12-word run in LLM02:2026**
- **Found during:** Task 2 paraphrase gate
- **Issue:** the authorize-before-retrieval bullet reproduced two overlapping 12-word runs from the official text.
- **Fix:** reworded the bullet before commit.
- **Commit:** bd88e70 (fix folded into the Task 2 commit)

Otherwise: plan executed as written.

## D-08 Index-Fallback

No item took the index-fallback path. Every Source line in LLM01:2026-LLM05:2026 is the pinned blob URL of the file fetched this run. 07-02 and 07-03 should agree: retrieval date `2026-10-04`, no fallback items.

## Known Stubs

None. LLM06:2026-LLM10:2026 still carry their 2025 bodies and 2025 genai.owasp.org per-risk Source lines by design; 07-03 rewrites them.

## Threat Flags

None. No new network endpoints, auth paths, or schema changes. A reading of untrusted fetched text was handled per T-07-02: fetch output went to the scratchpad only, and no embedded instructions were followed.

## Self-Check: PASSED

- `skills/owasp-security-audit/references/llm.md`: found
- Commits f658c16 and bd88e70: found on `main`
