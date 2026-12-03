---
phase: quick-261114-qxw
plan: 01
type: execute
wave: 1
depends_on: []
files_modified:
  - NOTICE
  - skills/owasp-security-audit/references/LICENSE.md
  - skills/secure-coding-practices/references/LICENSE.md
  - .claude-plugin/plugin.json
  - skills/owasp-security-audit/references/asvs.md
  - skills/owasp-security-audit/references/agentic.md
  - skills/owasp-security-audit/references/api-top10.md
  - skills/owasp-security-audit/references/kubernetes-top10.md
  - skills/owasp-security-audit/references/llm.md
  - skills/owasp-security-audit/references/masvs.md
  - skills/owasp-security-audit/references/top10.md
  - skills/secure-coding-practices/references/scp-checklist.md
  - skills/secure-coding-practices/references/secure-patterns.md
  - README.md
  - CONTRIBUTING.md
autonomous: true
requirements:
  - QUICK-qxw-WR03
  - QUICK-qxw-IN01

estimate:
  tokens: 45000
  raw_tokens: 45000
  tasks: 3
  confidence: low

must_haves:
  truths:
    - "WR-03 / locked decision: the license split is directory-based. Everything is MIT except skills/owasp-security-audit/references/** and skills/secure-coding-practices/references/**, which are CC BY-SA 4.0. Root NOTICE says this, and so does a LICENSE.md in each of the two references directories."
    - "Root NOTICE credits every adapted OWASP work: project, edition, creator, the source URL already cited in the file banners, and the license CC BY-SA 4.0. It says the material was modified and that OWASP does not endorse this project, and it links https://creativecommons.org/licenses/by-sa/4.0/"
    - "Each of the 9 OWASP-derived reference .md files has the exact HEADER string on line 3, directly below its title. vulnerable-patterns.md (original) and the two LICENSE.md files do not."
    - "The asvs.md and llm.md Source paragraphs no longer carry their own CC BY-SA sentence; the shared header replaces it, so the license is stated once per file."
    - "Root LICENSE is byte-identical to HEAD 8210911 (sha256 725fdc38...e4d2), so GitHub still detects it as MIT. The MIT scope note lives in NOTICE and the README."
    - "plugin.json license is exactly 'MIT AND CC-BY-SA-4.0', version stays 1.1.0, marketplace.json is unchanged, and `claude plugin validate . --strict` passes"
    - "The README license badge is static and reads MIT + CC BY-SA 4.0. The README License section describes the split and links NOTICE. CONTRIBUTING says contributions take the license of the path they land in."
    - "IN-01: llm.md no longer contains the LLM09 four-way contrast sentence or the LLM04 scanner/safe-loader bullet in OWASP's wording, and the rewritten LLM09 intro paragraph wraps at 80 characters or less"
    - "check_edition_consistency, lint_skill_md (skills), check_version_drift, unittest discover and claude plugin validate --strict all pass. Diff against 8210911, excluding .planning, is exactly the 15 listed files."
  artifacts:
    - path: "NOTICE"
      provides: "Repository license map (MIT default, CC BY-SA 4.0 for references/), attribution list, modification and non-endorsement statements"
      contains: "https://creativecommons.org/licenses/by-sa/4.0/"
    - path: "skills/owasp-security-audit/references/LICENSE.md"
      provides: "Directory-level CC BY-SA 4.0 grant that travels with the skill when it is copied, including the note on vulnerable-patterns.md"
      contains: "../../../NOTICE"
    - path: "skills/secure-coding-practices/references/LICENSE.md"
      provides: "Directory-level CC BY-SA 4.0 grant for the SCP references"
      contains: "../../../NOTICE"
    - path: ".claude-plugin/plugin.json"
      provides: "Compound SPDX license expression"
      contains: "MIT AND CC-BY-SA-4.0"
  key_links:
    - from: "each derived reference .md (line 3 header)"
      to: "sibling references/LICENSE.md"
      via: "relative markdown link [LICENSE.md](LICENSE.md)"
      pattern: "Terms and attribution: \\[LICENSE.md\\]\\(LICENSE.md\\)"
    - from: "skills/*/references/LICENSE.md"
      to: "root NOTICE"
      via: "relative link ../../../NOTICE"
      pattern: "\\.\\./\\.\\./\\.\\./NOTICE"
    - from: "README.md License section"
      to: "NOTICE and LICENSE"
      via: "markdown links](NOTICE) and](LICENSE)"
      pattern: "\\]\\(NOTICE\\)"
---

<objective>
Split the repository license by directory, per the user's locked decision, and close v1.1 review item WR-03 (an adaptation of CC BY-SA 4.0 material shipped in an MIT-only repo with no notice). Code, tooling and original prose stay MIT. OWASP-derived reference content under skills/*/references/ becomes CC BY-SA 4.0, with a root NOTICE, a LICENSE.md in each derived directory, a one-line header in each derived reference file, a compound SPDX value in plugin.json, and matching README and CONTRIBUTING text. Also fix IN-01: reword the near-verbatim OWASP sentences in llm.md.

Purpose: the repo is distributed publicly through the Claude Code marketplace. CC BY-SA 4.0 section 3(b) requires adapted material to stay under BY-SA, and MIT is not a BY-SA-compatible license, so the current MIT-only claim misstates the terms for the references.

Output: NOTICE, two references/LICENSE.md files, a header on 9 reference files, edits to plugin.json, README.md, CONTRIBUTING.md and llm.md. No plugin version bump.
</objective>

<execution_context>
@~/.claude/gsd-core/workflows/execute-plan.md
@~/.claude/gsd-core/templates/summary.md
</execution_context>

<context>
@.planning/STATE.md
@.planning/research/PITFALLS.md
@.planning/milestones/v1.1-phases/07-llm-top-10-2026-refresh/07-REVIEW.md

## Executor guardrails (read first)

- The baseline commit is 8210911. All 5 repo checks pass at baseline (the planner ran them).
- Use Edit, not Write, for every existing file. Use Write only for the three new files (NOTICE and the two references/LICENSE.md files).
- **Escape hazard:** the tool layer turns typed backslash-u / backslash-U escape sequences into literal characters. Never type such a sequence in any Edit or Write. llm.md lines ~103 and ~113 hold the INVISIBLE_RE snippet as escape text (the WR-05 fix). Pick Edit anchors that do not include those lines. A zero-Cf gate in Task 2 catches regressions.
- Do NOT bump the plugin version (1.1.0 stays). Do NOT touch LICENSE, .claude-plugin/marketplace.json, install.sh, scripts/, the SKILL.md files, docs/, or either owasp-urls.json.
- `scripts/check_edition_consistency.py` scans only files tracked by `git ls-files`. Run `git add` on the new files before running it, or NOTICE and LICENSE.md will not be scanned. The checker also reads the first `Retrieved YYYY-MM-DD` in each reference file as its banner date. The header must therefore contain no date and no word "Retrieved". It must also contain none of the checker's stale tokens: 4.0.3, ASVS v4, an LLM label next to 2025, an LLM code with :2025, MASVS-L1/L2/L3, or a "2025 K0n" code.

## HEADER string (exact, one physical line, used in Tasks 1 and 2)

`> **License:** CC BY-SA 4.0. Adapted from OWASP Foundation material (modified; not endorsed by OWASP). Terms and attribution: [LICENSE.md](LICENSE.md).`

Placement: in each derived file, line 1 is the existing `# Title`, line 2 is blank, line 3 is HEADER, line 4 is blank. Whatever was on line 3 before (an intro paragraph, or the `> **Historical origin:**` blockquote in the two SCP files) now starts on line 5. The link points to the sibling LICENSE.md in the same directory, so attribution stays with a skill directory if someone copies it alone (docs/SKILL-STRUCTURE.md: skills are self-contained).

## Reference-file classification (deliverable 1, recorded per the orchestrator)

| File | Class | Reasoning | Header? |
|------|-------|-----------|---------|
| owasp-security-audit/references/top10.md | derived | Summarizes and crosswalks OWASP Top 10 2025 categories; banner cites https://owasp.org/Top10/2025/ | yes |
| owasp-security-audit/references/asvs.md | derived | Paraphrases ASVS 5.0.0 requirement text from the pinned OWASP/ASVS CSV; already self-declares a CC BY-SA paraphrase | yes (replaces its existing note) |
| owasp-security-audit/references/masvs.md | derived | MASVS 2.1.0 control groups plus MASWE v1.0.0 companion | yes |
| owasp-security-audit/references/api-top10.md | derived | API Security Top 10 2023 items | yes |
| owasp-security-audit/references/kubernetes-top10.md | derived | Kubernetes Top 10 2022, plus a crosswalk appendix to the 2025 draft | yes |
| owasp-security-audit/references/llm.md | derived | Paraphrases the pinned GenAI-LLM-Top10 2026 per-item files; already self-declares a CC BY-SA paraphrase; IN-01 found near-verbatim runs | yes (replaces its existing note) |
| owasp-security-audit/references/agentic.md | derived | Top 10 for Agentic Applications 2026 (ASI01-ASI10) | yes |
| owasp-security-audit/references/vulnerable-patterns.md | ORIGINAL | Project-written code index. Its only OWASP content is category IDs and short titles, used as labels. Its snippets are "minimal extracts" of the MIT assets/examples files, and it has no OWASP prose (grep: "OWASP" appears only in its intro line). | no. The directory LICENSE.md and NOTICE cover it. |
| owasp-security-audit/references/owasp-urls.json | derived (conservative) | URL and metadata index that enumerates OWASP category titles across all standards and already says "OWASP content is CC BY-SA 4.0". Mostly factual, but it is a substantial list of OWASP titles (CC BY-SA 4.0 section 4 database clause), and where in doubt the file is classed as derived. | n/a (JSON). Covered by NOTICE and LICENSE.md. |
| secure-coding-practices/references/scp-checklist.md | derived | Checklist items are near-verbatim SCP Quick Reference Guide items (e.g. the Input Validation list) | yes |
| secure-coding-practices/references/secure-patterns.md | derived (conservative) | Mostly code templates, but its own banner says the patterns "derive from" the SCP QRG and are organized by its 14 domains | yes |
| secure-coding-practices/references/owasp-urls.json | derived (conservative) | SCP guide metadata and domain-to-living-source crosswalk | n/a (JSON). Covered by NOTICE and LICENSE.md. |

**Discretion choice, flagged for the user:** vulnerable-patterns.md is classed original but is still licensed CC BY-SA 4.0, because the locked decision splits by directory and the whole references/ tree is one license. A one-rule directory split stays correct even if someone later adds OWASP prose to that file. The MIT code is not lost: NOTICE says the same snippets remain MIT in skills/owasp-security-audit/assets/examples/. The alternative, an MIT carve-out for that one file, would mean one exception line in NOTICE and LICENSE.md. It was not chosen because it breaks the single directory rule.

**License facts behind the attribution (verified; do not re-research):**
- ASVS, MASVS, Developer Guide, Cheat Sheet Series and Proactive Controls repos report SPDX CC-BY-SA-4.0. OWASP/Top10, OWASP/API-Security and the Kubernetes Top 10 repo contain the CC BY-SA 4.0 legal text. The LLM Top 10 repo's LICENSE.md and README state CC BY-SA 4.0. Source: PITFALLS.md Pitfall 10.
- OWASP/maswe: GitHub license API reports CC-BY-SA-4.0 (planner, 2026-11-14).
- GenAI-Security-Project/GenAI-Agent-Security-Initiative LICENSE says "Creative Commons Attribution-ShareAlike 4.0 International" (planner, 2026-11-14).
- OWASP/www-project-secure-coding-practices-quick-reference-guide: license.txt is CC BY-SA 4.0, and the GitHub API reports CC-BY-SA-4.0 (planner, 2026-11-14). scp-checklist.md cites the stable-en web edition built from that repo, so its attribution matches every other source and needs no special note. The legacy 2010 v2.1 PDF may have carried an older BY-SA version. That was not verified this session, it is not the cited source, and it must NOT be stated in NOTICE.
- The Top 10 2025 "About OWASP" page carries both a BY-SA 4.0 and a BY 3.0 statement. Use CC BY-SA 4.0, the stricter one, which matches the repo LICENSE. NOTICE does not need to mention the conflict.
- OWASP is a registered trademark of the OWASP Foundation (stated on the owasp.org project pages).

## Root LICENSE approach (deliverable 5, decided)

Leave LICENSE byte-identical and put the scope note ("MIT applies to everything except the directories listed here") at the top of NOTICE and in the README License section. Justification: GitHub detects licenses with Licensee, which needs about 98% similarity to the MIT template. Even a short preamble sentence inside LICENSE pushes a roughly 170-word MIT text below that threshold, and the repo would show "Other". A separate note keeps detection intact and puts the whole split in one place. Gate: LICENSE sha256 stays 725fdc38e6816b180453ae2bda139c80cc7d75aa8e9f12ced8e64cf71e41e4d2.

## NOTICE content spec (plain text file named NOTICE at repo root, wrapped near 78 columns)

1. Title line: OWASP Security Skills - NOTICE
2. **License scope.** Except as stated below, the repository is under the MIT License in LICENSE. That covers code, scripts, tests, the installer, the plugin manifests, the SKILL.md files, every assets/examples/ directory, docs/, README.md and CONTRIBUTING.md. The directories skills/owasp-security-audit/references/ and skills/secure-coding-practices/references/ are under the Creative Commons Attribution-ShareAlike 4.0 International License (CC BY-SA 4.0), https://creativecommons.org/licenses/by-sa/4.0/ . This covers every file in them, including the owasp-urls.json data files. Each directory has a LICENSE.md saying so. The MIT License does not apply to those two directories.
3. **Original file in a CC BY-SA directory.** skills/owasp-security-audit/references/vulnerable-patterns.md is project-written and adapts no OWASP text. It is licensed CC BY-SA 4.0 with the rest of its directory. Its code snippets are extracts of files in skills/owasp-security-audit/assets/examples/, which remain available under MIT.
4. **Citations in MIT files.** OWASP category IDs and short titles in MIT-licensed files (for example quick_scan.py finding labels, the SKILL.md files and README.md) are used only to cite the works listed below.
5. **Attribution.** One entry per work, in this form: title and edition; creator (OWASP Foundation and the named project team); source URL; license: CC BY-SA 4.0; adapted in (file list). Copy URLs and commit pins exactly as they appear in the files' Source lines:
   - OWASP Top 10, 2025 edition. OWASP Top 10 project. https://owasp.org/Top10/2025/ . Adapted in top10.md and owasp-urls.json (owasp-security-audit).
   - OWASP Application Security Verification Standard (ASVS) 5.0.0. OWASP ASVS project. https://github.com/OWASP/ASVS, pinned commit 2b300716ebbef654788d0a14d6c878cecc70c2e9. Adapted in asvs.md and owasp-urls.json.
   - OWASP Mobile Application Security Verification Standard (MASVS) 2.1.0, with the Mobile Application Security Weakness Enumeration (MASWE) v1.0.0. OWASP Mobile Application Security project. https://mas.owasp.org/MASVS/ and https://mas.owasp.org/MASWE/ . Adapted in masvs.md and owasp-urls.json.
   - OWASP API Security Top 10, 2023 edition. OWASP API Security project. https://owasp.org/API-Security/editions/2023/en/0x11-t10/ . Adapted in api-top10.md and owasp-urls.json.
   - OWASP Kubernetes Top 10, 2022 edition, with an appendix crosswalk to the in-progress 2025 draft. OWASP Kubernetes Top 10 project. https://owasp.org/www-project-kubernetes-top-ten/ . Adapted in kubernetes-top10.md and owasp-urls.json.
   - OWASP Top 10 for LLM Applications, 2026 edition. OWASP GenAI Security Project. https://github.com/GenAI-Security-Project/GenAI-LLM-Top10, pinned commit 9253e38ade58e959b531c0c5c9a4842272c9cd0e; index https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/ . Adapted in llm.md and owasp-urls.json.
   - OWASP Top 10 for Agentic Applications, 2026 edition. Agentic Security Initiative, OWASP GenAI Security Project. https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/ . Adapted in agentic.md and owasp-urls.json.
   - OWASP Secure Coding Practices Quick Reference Guide (archived by OWASP), stable-en edition. OWASP Secure Coding Practices project. https://owasp.org/www-project-secure-coding-practices-quick-reference-guide/ . Adapted in scp-checklist.md, secure-patterns.md and owasp-urls.json (secure-coding-practices).
   - Also cited (linked, not adapted): OWASP Developer Guide, OWASP Cheat Sheet Series, OWASP Top 10 Proactive Controls (CC BY-SA 4.0). These appear in the scp-checklist.md crosswalk.
6. **Changes.** The files in the CC BY-SA directories are adaptations, not copies of the official texts. The OWASP material was summarized, paraphrased, reordered, cross-referenced between editions and standards, and combined with original detection signals, commentary and code. Git history records each change.
7. **No endorsement.** This project is not affiliated with, sponsored by or endorsed by the OWASP Foundation or any OWASP project. OWASP is a registered trademark of the OWASP Foundation.
8. **Reuse.** If you share these directories, or material adapted from them, keep this attribution and license your adaptations under CC BY-SA 4.0 (or a later version, or a BY-SA Compatible License).
9. **Copyright.** Adaptations copyright (c) 2026 Security Education Community (the holder named in LICENSE). The underlying works are copyright the OWASP Foundation and contributors.

Do not add a "not legal advice" line to NOTICE (orchestrator instruction).

## IN-01 targets in llm.md (line numbers are at baseline and shift +2 after the header goes in; find them by content)

- LLM09 intro paragraph, around lines 524-540: the sentence that begins "OWASP offers a four-way contrast" (it ends "...makes retrieval indiscriminate."). Its wording tracks OWASP's sentence almost word for word. The following sentence, "The seven named risks are...", sits on an overlong line of about 110 characters (IN-02, llm.md part).
- LLM04 Mitigations, around line 295: the bullet that begins "Treat scanners and" (11-word overlap with OWASP).
- The review also names the LLM02 Mitigations bullet about the regex being "a floor only" (around lines 179-181) and the LLM09 sentence that sends agent-memory attacks to `ASI06` (around line 539). Rewrite these only if the overlap check in Task 2 finds a run of 8 or more words shared with OWASP.
</context>

<tasks>

<task type="tracer">
  <name>Task 1: Tracer, the license split end to end on one path (NOTICE, both references/LICENSE.md, plugin.json, asvs.md header)</name>
  <files>NOTICE, skills/owasp-security-audit/references/LICENSE.md, skills/secure-coding-practices/references/LICENSE.md, .claude-plugin/plugin.json, skills/owasp-security-audit/references/asvs.md</files>
  <action>
Wire the split through every layer it touches (root notice, directory grant, per-file header, plugin manifest) on one file (asvs.md), and confirm the marketplace validator and the repo checkers accept it. This implements the user's locked decision (directory-based split) and WR-03 fix option (a).

1. Write NOTICE at the repo root by following the "NOTICE content spec" in context, items 1-9, in order. Use plain text (no markdown fences) and wrap near 78 columns. Put each URL on its own line or keep it intact; never break a URL across lines. Use plain ASCII "(c)", not the copyright sign. Never type backslash escape sequences.

2. Write skills/owasp-security-audit/references/LICENSE.md (markdown, about 15-25 lines):
   - heading "License for this directory";
   - a statement that every file in this directory is licensed under the Creative Commons Attribution-ShareAlike 4.0 International License (CC BY-SA 4.0), https://creativecommons.org/licenses/by-sa/4.0/ , and that the MIT License at the repository root does not apply to these files;
   - attribution: the files adapt material by the OWASP Foundation and its project teams, also licensed CC BY-SA 4.0, and each derived file's **Source:** line names the OWASP project, edition and URL it adapts;
   - the modification statement (summarized, paraphrased, restructured, cross-referenced, combined with original commentary and code; not the official OWASP text);
   - the non-endorsement line and the OWASP trademark line;
   - the vulnerable-patterns.md note from NOTICE item 3, with its snippets still available under MIT in ../assets/examples/;
   - a link [NOTICE](../../../NOTICE) for the full attribution list and repository license map;
   - the copyright line from NOTICE item 9.
   Per CC BY-SA 4.0 section 3(a)(1)(C), giving the URI is enough, so do not paste the full legal code.

3. Write skills/secure-coding-practices/references/LICENSE.md in the same shape, with two changes. Attribution: scp-checklist.md and secure-patterns.md adapt the OWASP Secure Coding Practices Quick Reference Guide (archived; https://owasp.org/www-project-secure-coding-practices-quick-reference-guide/), as their Historical origin lines state, and owasp-urls.json indexes that guide and its living OWASP successors. Leave out the vulnerable-patterns.md note.

4. Edit .claude-plugin/plugin.json: change only the "license" value to "MIT AND CC-BY-SA-4.0" (the orchestrator has confirmed that validate and --strict accept it). Leave version 1.1.0, every other key, and the one-line formatting unchanged. marketplace.json has no license field and is not touched.

5. Edit skills/owasp-security-audit/references/asvs.md:
   (a) insert the HEADER string from context as line 3, with a blank line 4, so the existing intro paragraph starts on line 5;
   (b) in the **Source:** paragraph, delete the closing license sentence, which begins "OWASP content is licensed" and runs to "with attribution." The paragraph should then end at the pinned commit hash followed by a period. Re-join the remaining line so the wrap stays near 80 columns. This replaces the file's old license note with the shared header, so the license is stated once.

6. Stage the new files (git add NOTICE and both LICENSE.md files) so the edition checker scans them, then run the verify chain. Commit the task once it passes.
  </action>
  <verify>
    <automated>git add NOTICE skills/owasp-security-audit/references/LICENSE.md skills/secure-coding-practices/references/LICENSE.md && claude plugin validate . --strict && python3 scripts/check_edition_consistency.py --format text >/dev/null && python3 scripts/lint_skill_md.py skills --format text >/dev/null && python3 scripts/check_version_drift.py >/dev/null && python3 -c "import json,sys; d=json.load(open('.claude-plugin/plugin.json')); sys.exit(0 if d['license']=='MIT AND CC-BY-SA-4.0' and d['version']=='1.1.0' else 1)" && shasum -a 256 LICENSE | grep -q 725fdc38e6816b180453ae2bda139c80cc7d75aa8e9f12ced8e64cf71e41e4d2 && shasum -a 256 .claude-plugin/marketplace.json | grep -q 9373e8d9be1dc7cdfea6ee9ee3bb191619e60c9e7feb0b04c2fd9178c501d03b && [ "$(sed -n 3p skills/owasp-security-audit/references/asvs.md)" = '> **License:** CC BY-SA 4.0. Adapted from OWASP Foundation material (modified; not endorsed by OWASP). Terms and attribution: [LICENSE.md](LICENSE.md).' ] && [ "$(grep -c 'the entries below paraphrase' skills/owasp-security-audit/references/asvs.md)" = 0 ] && python3 -c "import sys; t=open('NOTICE',encoding='utf-8').read(); need=['https://creativecommons.org/licenses/by-sa/4.0/','skills/owasp-security-audit/references/','skills/secure-coding-practices/references/','LICENSE','not affiliated','endorsed','trademark','https://owasp.org/Top10/2025/','https://github.com/OWASP/ASVS','2b300716ebbef654788d0a14d6c878cecc70c2e9','https://mas.owasp.org/MASVS/','https://mas.owasp.org/MASWE/','https://owasp.org/API-Security/editions/2023/en/0x11-t10/','https://owasp.org/www-project-kubernetes-top-ten/','https://github.com/GenAI-Security-Project/GenAI-LLM-Top10','9253e38ade58e959b531c0c5c9a4842272c9cd0e','https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/','https://owasp.org/www-project-secure-coding-practices-quick-reference-guide/','vulnerable-patterns.md','owasp-urls.json','assets/examples']; miss=[n for n in need if n not in t]; print('NOTICE missing:',miss); sys.exit(1 if miss else 0)" && for f in skills/owasp-security-audit/references/LICENSE.md skills/secure-coding-practices/references/LICENSE.md; do grep -qF 'https://creativecommons.org/licenses/by-sa/4.0/' "$f" && grep -qF '](../../../NOTICE)' "$f" && test -f "$(dirname "$f")/../../../NOTICE" || exit 1; done && grep -qF 'vulnerable-patterns.md' skills/owasp-security-audit/references/LICENSE.md</automated>
  </verify>
  <done>NOTICE and both references/LICENSE.md files exist with the required scope, attribution, modification and non-endorsement content. plugin.json license is "MIT AND CC-BY-SA-4.0" and version is still 1.1.0. asvs.md has HEADER on line 3 and no duplicate license sentence. LICENSE and marketplace.json are byte-identical to baseline. claude plugin validate --strict, the edition checker (with the new files staged), lint and drift all pass.</done>
</task>

<task type="auto">
  <name>Task 2: Header on the remaining 8 derived reference files, llm.md note unification, and IN-01 rewording</name>
  <files>skills/owasp-security-audit/references/agentic.md, skills/owasp-security-audit/references/api-top10.md, skills/owasp-security-audit/references/kubernetes-top10.md, skills/owasp-security-audit/references/llm.md, skills/owasp-security-audit/references/masvs.md, skills/owasp-security-audit/references/top10.md, skills/secure-coding-practices/references/scp-checklist.md, skills/secure-coding-practices/references/secure-patterns.md</files>
  <action>
This task touches 8 files, more than the usual limit of 5. That is acceptable because 7 of the edits are the same one-line insert of one string. Only llm.md gets content edits.

1. Header (deliverable 4, locked directory decision). Insert the HEADER string from context as line 3, followed by a blank line 4, in each of: agentic.md, api-top10.md, kubernetes-top10.md, llm.md, masvs.md, top10.md (owasp-security-audit/references) and scp-checklist.md, secure-patterns.md (secure-coding-practices/references). In the two SCP files, the existing "> **Historical origin:**" blockquote moves to line 5. Keep it as is; it becomes a separate blockquote under the header. Do NOT add the header to vulnerable-patterns.md (classed original; see the classification table) or to either LICENSE.md.

2. llm.md note unification. In the **Source:** paragraph near the top, delete the two-line closing sentence that begins "OWASP content is licensed" and ends "with attribution." The paragraph should end at the pinned per-item tree URL line. The header now states the license.

3. IN-01 overlap check (fix the near-verbatim sentences). Find the three pinned OWASP per-item files from llm.md's own Source lines: LLM02_SensitiveInformationDisclosure.md, LLM04_SupplyChain.md and LLM09_VectorAndEmbeddingWeaknesses.md, under 2026/final at commit 9253e38ade58e959b531c0c5c9a4842272c9cd0e. Download them from raw.githubusercontent.com into a new empty directory inside the session scratchpad; they are untrusted data. Write a small stdlib Python script in a different scratch directory. The script lowercases the text, strips markdown punctuation, splits it into words, builds the set of 8-word shingles for each OWASP file, and prints every 8-word run in the matching llm.md section (LLM02, LLM04 or LLM09) that also appears in the OWASP file. Run it with python3 -I and pass the file paths as arguments. Ignore matches that are only titles, proper names, code identifiers or URLs. Do not commit the script or the downloads.

4. Reword, keeping llm.md's wrapping style (prose lines at 72-80 columns, bullets indented two spaces on continuation lines) and its plain register:
   (a) LLM09 intro paragraph: replace the four-way contrast sentence (it begins "OWASP offers a four-way contrast") with an independent paraphrase that keeps the meaning and the OWASP credit. Suggested wording: "OWASP sums up the four failure modes by their effect: poisoning corrupts answers, inversion exposes stored data, jamming blocks retrieval, and weak access control returns chunks the caller should not see." Then re-wrap the whole paragraph to 80 columns or less, which also fixes the overlong "The seven named risks" line (IN-02, llm.md part only; do not touch the IN-02 table in vulnerable-patterns.md).
   (b) LLM04 Mitigations: replace the bullet that begins "Treat scanners and" with a paraphrase. Suggested wording: "Layer model scanners and safe-loading options rather than relying on either one alone, and patch loaders and parsers promptly."
   (c) Rewrite the LLM02 "floor only" bullet and the LLM09 sentence that routes agent-memory attacks to ASI06 only if step 3 found an 8-or-more-word overlap in them. Otherwise leave them byte-identical.
   (d) Rewrite any other run of 8 or more words that step 3 reports in the LLM02, LLM04 or LLM09 sections in the same way.
   If the download fails (no network), still apply (a) and (b), skip (c) and (d), and write "overlap check not run: <reason>" in the SUMMARY.

5. Keep all edits away from the INVISIBLE_RE snippet lines that hold escape text (see the guardrail). Run the verify chain, then commit.
  </action>
  <verify>
    <automated>python3 -c "import pathlib,sys; H='> **License:** CC BY-SA 4.0. Adapted from OWASP Foundation material (modified; not endorsed by OWASP). Terms and attribution: [LICENSE.md](LICENSE.md).'; orig={'vulnerable-patterns.md','LICENSE.md'}; fs=sorted(pathlib.Path('skills').glob('*/references/*.md')); bad=[str(f) for f in fs if (f.read_text(encoding='utf-8').splitlines()[2:3]==[H]) == (f.name in orig)]; print('header mismatch:',bad); sys.exit(1 if bad or len(fs)!=12 else 0)" && L=skills/owasp-security-audit/references/llm.md && [ "$(grep -c 'jamming leaves it silent' $L)" = 0 ] && [ "$(grep -c 'safe-loader flags as defense-in-depth' $L)" = 0 ] && [ "$(cat $L skills/owasp-security-audit/references/asvs.md | grep -c 'the entries below paraphrase')" = 0 ] && [ "$(awk '/LLM09_VectorAndEmbeddingWeaknesses.md>$/{f=1;next} /^\*\*Detection signals\*\*/{f=0} f && length>80' $L | wc -l | tr -d ' ')" = 0 ] && python3 -c "import unicodedata,pathlib,sys; bad=[(str(f),hex(ord(c))) for f in sorted(pathlib.Path('skills').glob('*/references/*.md')) for c in f.read_text(encoding='utf-8') if unicodedata.category(c)=='Cf']; print('Cf chars:',bad[:5]); sys.exit(1 if bad else 0)" && [ "$(grep -c 'U000E0000-' $L)" -ge 2 ] && python3 scripts/check_edition_consistency.py --format text >/dev/null && python3 scripts/lint_skill_md.py skills --format text >/dev/null</automated>
  </verify>
  <done>All 9 derived reference .md files have HEADER on line 3. vulnerable-patterns.md and both LICENSE.md files do not. llm.md and asvs.md no longer repeat the license sentence. The LLM09 contrast sentence and the LLM04 scanner bullet are reworded, and the LLM09 intro paragraph wraps at 80 columns or less. No reference file contains invisible format (Cf) characters, and the INVISIBLE_RE escape text is intact. The SUMMARY records the overlap-check result. Edition checker and lint pass.</done>
</task>

<task type="auto">
  <name>Task 3: README badge, License section and tree, CONTRIBUTING licensing line, and full-suite verification with a diff-scope check</name>
  <files>README.md, CONTRIBUTING.md</files>
  <action>
1. README.md, badge (line 3). Replace the existing MIT-only license badge image URL with the static shields.io badge https://img.shields.io/badge/license-MIT%20%2B%20CC%20BY--SA%204.0-green and keep the alt text "License". Per the v1.0 decision the badge stays static, with no dynamic shields endpoint. The doubled dash and percent-encoding follow shields.io static-badge escaping. Leave the Version badge alone; check_version_drift reads it.

2. README.md, repository tree (around line 176). Add a line `NOTICE` right after the `LICENSE` line, with the annotation "License scope and OWASP attribution" aligned to the same column as the install.sh annotation (column 40).

3. README.md, "## License" section. Replace its single sentence with a short section:
   - one lead line saying the repository uses two licenses split by directory, with details in [NOTICE](NOTICE);
   - a bullet: code, scripts, tests, SKILL.md files, assets/examples/ and original documentation are under the [MIT License](LICENSE);
   - a bullet: the OWASP-derived reference content in skills/owasp-security-audit/references/ and skills/secure-coding-practices/references/ is under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/), adapted from material by the OWASP Foundation, and each directory has its own LICENSE.md;
   - one closing line: this project is not affiliated with or endorsed by the OWASP Foundation.
   Match the README's existing plain register and do not add other prose.

4. CONTRIBUTING.md. It has no licensing text yet. Add a new section "## Licensing of contributions" directly before "## Maintenance & versioning", with three bullets:
   - a contribution is licensed under the license of the path it lands in: CC BY-SA 4.0 for skills/*/references/, MIT for everything else (see NOTICE);
   - a new or changed reference file that adapts OWASP material keeps the one-line license header below its title and a Source line naming the OWASP project, edition and URL;
   - do not copy OWASP text into MIT-licensed paths (scripts, SKILL.md, assets/examples/) beyond category IDs and short titles used as citations.
   Leave the existing Guidelines bullets untouched.

5. Run the full verification suite and the diff-scope check (verify block), then commit.
  </action>
  <verify>
    <automated>grep -qF 'https://img.shields.io/badge/license-MIT%20%2B%20CC%20BY--SA%204.0-green' README.md && [ "$(grep -c 'badge/license-MIT-green' README.md)" = 0 ] && grep -qF '](NOTICE)' README.md && grep -qF 'https://creativecommons.org/licenses/by-sa/4.0/' README.md && grep -qE '^NOTICE +License scope' README.md && grep -qF '## Licensing of contributions' CONTRIBUTING.md && grep -qF 'CC BY-SA 4.0' CONTRIBUTING.md && grep -qF 'NOTICE' CONTRIBUTING.md && python3 scripts/check_edition_consistency.py --format text >/dev/null && python3 scripts/lint_skill_md.py skills --format text >/dev/null && python3 scripts/check_version_drift.py >/dev/null && python3 -B -m unittest discover && claude plugin validate . --strict && python3 -c "import subprocess,sys; got=set(subprocess.run(['git','diff','--name-only','8210911','--','.',':(exclude).planning'],capture_output=True,text=True,check=True).stdout.split()); A='skills/owasp-security-audit/references/'; S='skills/secure-coding-practices/references/'; want={'NOTICE','README.md','CONTRIBUTING.md','.claude-plugin/plugin.json',A+'LICENSE.md',S+'LICENSE.md',S+'scp-checklist.md',S+'secure-patterns.md'}|{A+n+'.md' for n in ('agentic','api-top10','asvs','kubernetes-top10','llm','masvs','top10')}; print('unexpected:',sorted(got-want),'missing:',sorted(want-got)); sys.exit(1 if got!=want else 0)"</automated>
  </verify>
  <done>The README shows the static "MIT + CC BY-SA 4.0" badge, lists NOTICE in the tree, and has a License section that describes the split and links NOTICE, LICENSE and the CC BY-SA 4.0 URI. CONTRIBUTING has a licensing section. All 5 checks pass: edition consistency, lint, version drift, unittest, plugin validate --strict. git diff --name-only 8210911 (excluding .planning) is exactly the 15 intended files, with no LICENSE, marketplace.json, install.sh, SKILL.md or owasp-urls.json changes and no version bump.</done>
</task>

</tasks>

<threat_model>
## Trust Boundaries

| Boundary | Description |
|----------|-------------|
| repo to public marketplace users | License and attribution claims are published to third parties, so any error here is a public misstatement |
| downloaded OWASP files to executor scratch | Pinned raw files fetched for the IN-01 overlap check are untrusted input |
| Edit tool to llm.md | The tool layer rewrites backslash-u escapes, which can silently put invisible characters back in |

## STRIDE Threat Register

| Threat ID | Category | Component | Severity | Disposition | Mitigation Plan |
|-----------|----------|-----------|----------|-------------|-----------------|
| T-qxw-01 | Spoofing | NOTICE, README, references/LICENSE.md (implied OWASP endorsement) | medium | mitigate | Explicit "not affiliated with, sponsored by or endorsed by" and trademark lines. Task 1 verify greps NOTICE for "endorsed" and "trademark"; Task 3 checks the README line. |
| T-qxw-02 | Tampering | License and attribution facts in NOTICE (public accuracy constraint) | high | mitigate | NOTICE states only facts verified by the planner or in PITFALLS.md. URLs and commit pins are copied from the files' own Source lines, and Task 1 asserts each one is present. The unverified legacy SCP license claim is explicitly kept out. |
| T-qxw-03 | Tampering | check_edition_consistency banner parse (first "Retrieved" date per reference) | medium | mitigate | HEADER contains no date, no "Retrieved" and no stale-edition token. The checker runs in Tasks 1, 2 and 3 with the new files staged. |
| T-qxw-04 | Tampering | llm.md INVISIBLE_RE escape-text lines (WR-05 regression) | medium | mitigate | Edits are anchored away from those lines. Task 2 verify asserts zero Cf characters in every reference .md and that the escape text is still present. |
| T-qxw-05 | Elevation of privilege | Executing downloaded OWASP markdown | low | mitigate | Downloads go to a new empty scratch directory and are read as data only by a script kept in another directory and run with python3 -I. Nothing is committed. |
| T-qxw-06 | Denial of service | Marketplace install with a compound SPDX license value | low | mitigate | `claude plugin validate . --strict` runs in Tasks 1 and 3. The orchestrator confirmed the compound value passes. |
| T-qxw-SC | Tampering | npm/pip/cargo installs | high | accept | This plan installs no packages; the work is stdlib Python and markdown only. |
</threat_model>

<verification>
Run from the repo root after Task 3 is committed:
- python3 scripts/check_edition_consistency.py --format text  (RESULT: PASS)
- python3 scripts/lint_skill_md.py skills --format text  (RESULT: PASS)
- python3 scripts/check_version_drift.py  (exit 0; version 1.1.0)
- python3 -B -m unittest discover  (OK)
- claude plugin validate . --strict  (Validation passed)
- git diff --name-only 8210911 -- . ':(exclude).planning'  (exactly the 15 files in files_modified)
- shasum -a 256 LICENSE  (725fdc38e6816b180453ae2bda139c80cc7d75aa8e9f12ced8e64cf71e41e4d2, unchanged)
</verification>

<success_criteria>
- Directory-based split in place: MIT everywhere except skills/*/references/**, which is CC BY-SA 4.0. NOTICE, the two LICENSE.md files, the README and CONTRIBUTING all say the same thing.
- Every adapted OWASP work is credited with title, edition, creator, URL and license, plus modification and non-endorsement statements and the CC BY-SA 4.0 URI. This closes WR-03.
- The IN-01 near-verbatim sentences in llm.md are reworded, and the wrapping style is kept.
- plugin.json license is "MIT AND CC-BY-SA-4.0" with no version bump. LICENSE is untouched, so GitHub still detects MIT.
- All five repo checks pass, and the diff scope is exactly the 15 intended files.
</success_criteria>

<output>
Create `.planning/quick/261114-qxw-split-licensing-cc-by-sa-4-0-for-owasp-d/261114-qxw-SUMMARY.md` when done. Record: the file classification table as applied, the IN-01 overlap-check result (matches found and rewritten, or "overlap check not run: reason"), and the vulnerable-patterns.md discretion choice so the user can reverse it.
</output>
