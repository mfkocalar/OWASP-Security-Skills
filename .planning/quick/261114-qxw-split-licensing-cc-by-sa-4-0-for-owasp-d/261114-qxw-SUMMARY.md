---
phase: quick-261114-qxw
plan: 01
subsystem: licensing
tags: [license, cc-by-sa-4.0, notice, attribution, owasp]
requires: []
provides:
  - Directory-based license split (MIT default, CC BY-SA 4.0 for skills/*/references/)
  - Root NOTICE with per-work OWASP attribution
  - references/LICENSE.md in both skills
affects: [plugin.json, README.md, CONTRIBUTING.md, llm.md]
key-files:
  created:
    - NOTICE
    - skills/owasp-security-audit/references/LICENSE.md
    - skills/secure-coding-practices/references/LICENSE.md
  modified:
    - .claude-plugin/plugin.json
    - README.md
    - CONTRIBUTING.md
    - skills/owasp-security-audit/references/{agentic,api-top10,asvs,kubernetes-top10,llm,masvs,top10}.md
    - skills/secure-coding-practices/references/{scp-checklist,secure-patterns}.md
decisions:
  - "License split is by directory: MIT everywhere except skills/*/references/**, which is CC BY-SA 4.0"
  - "Root LICENSE left byte-identical so GitHub still detects MIT; scope note lives in NOTICE and README"
  - "vulnerable-patterns.md classed original but licensed CC BY-SA 4.0 with its directory (see below)"
metrics:
  tasks: 3
  completed: 2026-11-14
status: complete
commits: 3
plan_head_before: 8210911d7c291eb73cd6634c3eb320da5e70500c
plan_head_after: 37e457e65eff3d0e91d3afb20eda54f9606cad4d
actuals:
  tokens: 14000
  tasks: 3
  commits: 3
---

# Quick 261114-qxw: Split licensing (CC BY-SA 4.0 for OWASP-derived references) Summary

Directory-based license split: MIT for code and original content, CC BY-SA 4.0 for the OWASP-derived reference directories, backed by a root NOTICE, two directory LICENSE.md files, a one-line header on each derived reference, a compound SPDX value in plugin.json, and matching README and CONTRIBUTING text. Closes WR-03 and IN-01.

## Commits

| Task | Commit | Description |
|------|--------|-------------|
| 1 (tracer) | 149aa7d | NOTICE, both references/LICENSE.md, plugin.json license, asvs.md header |
| 2 | 1716d77 | Header on 8 more derived references, llm.md note unification and IN-01 rewording |
| 3 | 37e457e | README badge, tree, License section; CONTRIBUTING licensing section |

## File classification as applied

| File | Class | Header |
|------|-------|--------|
| owasp-security-audit/references/top10.md | derived | yes |
| owasp-security-audit/references/asvs.md | derived | yes (replaced inline license sentence) |
| owasp-security-audit/references/masvs.md | derived | yes |
| owasp-security-audit/references/api-top10.md | derived | yes |
| owasp-security-audit/references/kubernetes-top10.md | derived | yes |
| owasp-security-audit/references/llm.md | derived | yes (replaced inline license sentence) |
| owasp-security-audit/references/agentic.md | derived | yes |
| owasp-security-audit/references/vulnerable-patterns.md | ORIGINAL | no (covered by directory LICENSE.md and NOTICE) |
| owasp-security-audit/references/owasp-urls.json | derived (conservative) | n/a (JSON; covered by NOTICE and LICENSE.md) |
| secure-coding-practices/references/scp-checklist.md | derived | yes |
| secure-coding-practices/references/secure-patterns.md | derived (conservative) | yes |
| secure-coding-practices/references/owasp-urls.json | derived (conservative) | n/a (JSON; covered by NOTICE and LICENSE.md) |

## Decision to review: vulnerable-patterns.md folder license

`skills/owasp-security-audit/references/vulnerable-patterns.md` is project-written and adapts no OWASP prose, but it is licensed CC BY-SA 4.0 because the locked decision splits by directory and the whole references/ tree is one license. NOTICE and the directory LICENSE.md both say the same snippets remain MIT in `skills/owasp-security-audit/assets/examples/`.

**One-line exception option (to reverse):** add a carve-out line to NOTICE and to `skills/owasp-security-audit/references/LICENSE.md` stating that `vulnerable-patterns.md` is MIT. It was not chosen because it breaks the single directory rule.

## IN-01 overlap check

Ran: downloaded the three pinned OWASP per-item files (LLM02, LLM04, LLM09 at commit 9253e38a..., 2026/final) into a scratch directory and compared 8-word shingles against the matching llm.md sections (script run with `python3 -I`, nothing committed).

Initial matches (6 runs of 8+ words), all rewritten:

- LLM02 intro: list "the final answer, tool-call arguments, reasoning traces, retrieved chunks" (reordered and reworded).
- LLM02 Mitigations: "send only task-required fields to external providers" and "classify and redact reasoning traces as first-class output" (both reworded).
- LLM04 Mitigations: "treat scanners and safe-loader flags as defense-in-depth layers" (replaced with the planned paraphrase).
- LLM09 intro: "many succeed even when the retrieved content carries no (instructions)" and the four-way contrast sentence (both replaced; the contrast uses the planned paraphrase and keeps the OWASP credit).

Re-run after the rewrites: zero 8-word matches in LLM02, LLM04 and LLM09. The LLM02 "floor only" bullet and the LLM09 ASI06 sentence had no overlap and were left unchanged (the ASI06 sentence was only re-wrapped, wording identical). The LLM09 intro paragraph now wraps at 80 columns or less (IN-02, llm.md part). Zero Cf characters in any reference .md, and the INVISIBLE_RE escape text is intact.

## Deviations from Plan

**1. [Rule 1 - scope extension of planned step 4d] Extra overlap rewrites.** Step 3 reported 8-word matches beyond the two planned targets (three more runs in LLM02 and one in LLM09 intro); rewrote them per step 4(d). No other deviation.

Otherwise the plan was executed as written.

## Verification

- check_edition_consistency: PASS; lint_skill_md (skills): PASS; check_version_drift: PASS (1.1.0); unittest discover: OK; `claude plugin validate . --strict`: passed.
- LICENSE sha256 unchanged (725fdc38...e4d2); marketplace.json unchanged; plugin version still 1.1.0.
- `git diff --name-only 8210911 -- . ':(exclude).planning'` is exactly the 15 planned files.

## Known Stubs

None.

## Threat Flags

None.

## Notes

- STATE.md and ROADMAP.md were not touched (per orchestrator constraints); docs artifacts are uncommitted.

## Self-Check: PASSED

- NOTICE, both references/LICENSE.md: present.
- Commits 149aa7d, 1716d77, 37e457e: present in history.
