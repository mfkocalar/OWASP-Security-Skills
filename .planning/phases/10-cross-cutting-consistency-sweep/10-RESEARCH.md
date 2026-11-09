# Phase 10: Cross-Cutting Consistency Sweep - Research

**Researched:** 2026-11-09
**Domain:** Documentation/edition-consistency sweep over a Markdown-first Claude Code plugin (stdlib-Python tooling, git patch-based release)
**Confidence:** HIGH (every in-repo hit was read this session; the three upstream edits and the D-09/D-11/D-12 source claims were checked against primary sources today)

<user_constraints>
## User Constraints (from CONTEXT.md)

### Locked Decisions

**Upstream web-edit port.** Three edits were made directly on public `origin/main` after PR #5, and local `main` lacks them:
- `aed22b9`: SKILL.md description, "LLM Top 10 (2025)" → "(2026)".
- `5fb8919`: `kubernetes-top10.md` flannel/NetworkPolicy detection-signal wording.
- `d8f2e2b`: `asvs.md` "How to apply" step 2, "documented requirements … not always in the first section".

- **D-01:** Verify, then port. Check each edit against its OWASP source (or, for flannel, the CNI's own docs) before porting.
  - Port verbatim if the claim holds.
  - If it doesn't hold, port a corrected wording and record why.
  - Do not port blindly. The project accuracy constraint applies to the user's own edits too.
- **D-02:** Fix the stale LLM label at every occurrence, not just where the upstream edit touched. Known hits:
  - `skills/owasp-security-audit/SKILL.md:3`, the description.
  - `skills/owasp-security-audit/SKILL.md:396`, the `references/llm.md` index bullet "OWASP LLM Top 10 (2025)".
  - `docs/SKILL-STRUCTURE.md:41`, the mirror.
  - `README.md:45`, the coverage-matrix LLM row, which still says "2025 … retrieved 2026-07-22".
  - Retrieval dates in README rows must match the dates the reference banners actually carry.
- **D-03:** Ship Phase 10 the same way as Phase 9.
  - After verification passes, take `git diff <phase-10-base> main -- <product files>`.
  - Apply it as a patch on a fresh branch cut from `origin/main` (e.g. `release/v1.1-phase-10`), then open a PR.
  - Never push local `main`, and never use `read-tree main`, which would revert upstream edits.
  - PR #6 (Phase 9) should be merged first so the patch applies on top. If PR #6 is still open at ship time, branch from `origin/release/v1.1-phase-9` or ask.
  - Because D-01 brings the web edits into local `main`, the patch will contain no hunks for those lines once both sides agree. The planner must make sure the ported text is byte-identical to upstream wherever D-01 keeps it verbatim, so the patch applies cleanly. — **Reversibility:** costly — a PR to the public repo is outward-facing; re-shipping needs a follow-up PR.

**MASVS tier labels (Phase 9 review WR-01)**
- **D-04:** Rename masvs.md's per-group tier subheadings, so they can't be mistaken for OWASP MAS profiles or ASVS levels:
  - `**L1**` → `**Baseline**`
  - `**L2**` → `**Hardened**`
  - `**L3**` → `**High-assurance**`
  - Tier content stays as it is.
  - Currently in masvs.md: L1/L2 in 7 groups, L3 in CRYPTO, NETWORK, CODE and PRIVACY.
- **D-05:** Change `## MASVS-RESILIENCE — Anti-Tamper (L3 / R)` to `## MASVS-RESILIENCE — Anti-Tamper (MAS-R)`.
  - Keep the `MASVS-RESILIENCE` group code and the em-dash title.
  - Any anchors or links that reference the old header must be updated. Grep for `l3--r` and similar slugs.
- **D-06:** Update the last sentence of the `## Structure` intro to name the three tiers, keeping the meaning: they are this skill's own review-depth checklist, not MASVS levels and not the MAS-L1/MAS-L2 profiles.
  - Keep the intro's profile names and the MAS Testing Profiles link exactly as Phase 9 verified them.
  - Lines must stay ≤ 80 columns.
- **D-07:** Run a recorded repo-wide grep so that no other file describes MASVS as having L1/L2/L3 levels. Covers README, SKILL.md (both skills), `docs/`, `assets/examples/` and `quick_scan.py` messages; fix any hit.
  - ASVS L1/L2/L3 are real ASVS 5.0.0 levels and must NOT be touched.
  - The README example prompt "What ASVS L2 requirements apply…" is correct.

**Leftover review findings folded in (consistency/citation items only)**
- **D-08:** Phase 6 WR-01: `kubernetes-top10.md:18` "(see Sources)" points to a nonexistent `## Sources` section. Either point it at the real location of the sources (the appendix or banner) or add a minimal Sources heading. Prefer pointing at what exists.
- **D-09:** Phase 6 IN-02: reconcile the retrieval-date drift between the 2025-draft-status footnote and the 2022→2025 appendix in `kubernetes-top10.md`, so both carry one retrieval date. Re-fetch if needed.
- **D-10:** Phase 9 WR-03: add `"maswe": "https://mas.owasp.org/MASWE/"` to `_meta._indexes` in `skills/owasp-security-audit/references/owasp-urls.json`.
  - Optionally record the per-ID URL pattern `https://mas.owasp.org/MASWE/<MASVS-GROUP>/<ID>/` in `_meta`, marked `"confidence": "pattern"` per the file's own confidence policy.
  - JSON must stay valid, and no existing entry may change.
- **D-11:** Phase 9 IN-04: `skills/secure-coding-practices/references/owasp-urls.json`'s MASVS entry points to the legacy owasp.org project page. Repoint it to `https://mas.owasp.org/MASVS/`, matching the audit skill's map, and verify the URL resolves.
- **D-12:** Phase 8 WR-03: in `asvs.md`'s "Translating 4.0.3 IDs" section, the structural notes overstate how "new" V3, V9 and V10 are. Reword them to match OWASP's mapping file at the pinned commit `2b30071`. Do not invent IDs.

**Proof & drift guard**
- **D-13:** SC1 and SC4 are proven by recorded greps whose exact commands and zero-hit output go into VERIFICATION.md as evidence. They must cover at least:
  - `LLM[0-9]{2}:2025` codes.
  - "LLM Top 10 (2025)" / "LLM Top 10 2025" prose.
  - Live ASVS 4.0.3 chapter references. Intentional translation guidance in `asvs.md` § "Translating 4.0.3 IDs" and the mapping-file citation in `owasp-urls.json` are allowed and must be explicitly allow-listed, not silently skipped.
  - 2025 K-codes outside `kubernetes-top10.md`'s labeled appendix.
  - MASVS + L1/L2/L3 per D-07.
  - Byte-identity of each `SKILL.md` description against `docs/SKILL-STRUCTURE.md`.
  - All searches exclude `.planning/` and `.git/`.
- **D-14:** Add a small, stdlib-only Python checker, `scripts/check_edition_consistency.py`, so drift can't silently return. QUAL-01 already happened once.
  - It checks (a) each `skills/*/SKILL.md` frontmatter description appears byte-identically in `docs/SKILL-STRUCTURE.md`, and (b) the stale-pattern denylist from D-13, with an explicit, commented allow-list.
  - It exits non-zero with readable output on failure, prints `RESULT: PASS` on success, and matches the CLI and output style of the existing `scripts/lint_skill_md.py` and `scripts/check_version_drift.py`.
  - Do NOT fold this into `check_version_drift.py`, which ignores OWASP edition strings by design.
  - Mention the new script wherever the repo documents its scripts (README or CONTRIBUTING, if such a list exists).
  - Must pass at the end of the phase.
- **D-15:** `scripts/lint_skill_md.py` and `scripts/check_version_drift.py` must still pass at the end of the phase (ROADMAP SC3).

### Claude's Discretion
- Exact wording of the D-06 intro sentence, the D-08 cross-reference fix and the D-12 rewording, within the constraints above.
- Internal structure of `check_edition_consistency.py` (regex set, allow-list format), as long as D-14's contract holds.
- Plan/wave breakdown. A sensible order: port and verify upstream edits (D-01/D-02) → content fixes (D-04–D-12) → checker plus recorded greps (D-13/D-14) last, so it validates the final state.

### Deferred Ideas (OUT OF SCOPE)
These review findings are deliberately left out of Phase 10. They go to the backlog for the next milestone (v1.2) and are recorded in STATE.md's Deferred Items.

- **Scanner/snippet code bugs, most urgent because they are real defects:** Phase 7 WR-04 (`llm-exec-on-output` regex lacks a word boundary), WR-05 (literal invisible characters in the `INVISIBLE_RE` snippet), WR-06 (`strip_invisible` snippet corrupts legitimate text).
- **Larger content gaps:** Phase 8 WR-01 (ASVS V10 OAuth/OIDC and V17 WebRTC requirements not enumerated), Phase 8 WR-02 (SKILL.md tells readers to read the 1,288-line ASVS reference end-to-end), Phase 7 WR-03 (CC BY-SA 4.0 adaptation notice inside the MIT-licensed repo).
- **Wording/accuracy nits:** Phase 8 IN-01 ("about 70%" L1+L2 share) and IN-02 (80-column wraps); Phase 9 IN-01 (profile-list "namely" omits MAS-EUDIW), IN-02 (MASWE-0001's second MASVS-CRYPTO mapping), IN-03 ("catalogue" overstatement); Phase 6 IN-01 (K06/K08 omission note); Phase 7 IN-02 to IN-04.
- **Outside the milestone (not a review finding):** public `origin/main` already tracks about 102 `.planning/` and `.claude/CLAUDE.md` files, which arrived via merge `f5b7387`. Whether to remove them, or rewrite history, is a separate user decision, not Phase 10 scope.

Also out of scope (CONTEXT domain + REQUIREMENTS Out of Scope): renumbering K-codes to 2025 (human decision 2026-09-18, 2022 is the anchor); new content; scanner or snippet bug fixes.
</user_constraints>

<phase_requirements>
## Phase Requirements

| ID | Description | Research Support |
|----|-------------|------------------|
| SWEEP-01 | A repo-wide grep confirms zero stale references to the old LLM0x codes, old K0x codes, or 4.0.3 ASVS chapter numbers remain outside intentionally-archived history | Section "Current Hit Inventory" (exact commands + baseline output), the validated denylist/allow-list prototype in "Code Examples", and the `\b`-in-`git grep -E` false-zero pitfall |
| SWEEP-02 | `SKILL.md`'s frontmatter description, `docs/SKILL-STRUCTURE.md`'s verbatim mirror, and `README.md`'s coverage matrix are re-synced to the newly-refreshed editions | "Prose sync chain" inventory (SKILL.md:3, :396, SKILL-STRUCTURE.md:41, README.md:45), the README-matrix date table, byte-identity check design, and Open Question 1 on MASVS/MASWE in the description |
</phase_requirements>

## Summary

The repo's edition story is already almost consistent: a repo-wide scan (tracked files, `.planning/`, `.claude/` and `.git/` excluded) finds exactly **four stale LLM-2025 label hits** (SKILL.md:3, SKILL.md:396, docs/SKILL-STRUCTURE.md:41, README.md:45), zero `LLMxx:2025` codes, zero live ASVS 4.0.3 chapter references (the remaining `4.0.3` strings are all in `asvs.md` and `owasp-urls.json:16`, i.e. the allow-list), and every K0x label in the value chain already matches the 2022 anchor. The MASVS tier-label contradiction is confined to `masvs.md` (18 `**L#**` subheadings + the `(L3 / R)` header; 20 `\bL[123]\b` lines in total counting the legitimate `MAS-L1`/`MAS-L2` profile names). I also found **one stale-ID hit that is not in CONTEXT.md**: `README.md:55-58` still uses OWASP Top 10 **2021** labels ("A04 Insecure Design", "A06 Vulnerable & Outdated Components"), contradicting the 2025 anchor used by the README's own example table (A04 = Cryptographic Failures).

PR #6 (Phase 9) is **already merged** (merge `07a9bb9`, 2026-11-09T16:25Z), so D-03's precondition holds: cut the release branch from `origin/main`. `git diff main origin/main` over product paths is exactly the three upstream edits (3 files, 6 lines), so porting them makes the product trees identical. All three upstream edits verified against primary sources and can be ported verbatim (D-01), with one caveat: the ASVS line is 84 columns (a deferred nit, Phase 8 IN-02) and verbatim port wins because D-03 needs byte-identity.

The two existing scripts already enforce structure only (frontmatter limits, plugin version drift) and **neither checks edition strings or the SKILL-STRUCTURE mirror**; the new `check_edition_consistency.py` is genuinely additive. I prototyped its denylist/allow-list against the live repo: it reports exactly the four LLM hits plus the masvs.md tier hits and nothing else, once one over-broad rule (`MASVS ... levels`) was dropped.

**Primary recommendation:** Execute in three waves — (1) port the three upstream edits as a standalone commit and extend the LLM fix to all four hits, (2) content fixes D-04..D-12 plus the README Top-10 label fix, (3) write `check_edition_consistency.py`, run it red-to-green against the final tree, record the greps in VERIFICATION.md, then ship by `git diff <port-commit> main` applied to a branch cut from `origin/main`.

## Architectural Responsibility Map

This phase has no runtime tiers; "tier" here is the sync layer an edit lives in.

| Capability | Primary Tier | Secondary Tier | Rationale |
|------------|-------------|----------------|-----------|
| Edition/ID truth (codes, titles, banners, retrieval dates) | Reference files (`skills/*/references/*.md`) | `owasp-urls.json` (value chain) | Banners are the source of truth that README rows must copy |
| Activation description text | `skills/*/SKILL.md` frontmatter | `docs/SKILL-STRUCTURE.md` verbatim mirror | SKILL-STRUCTURE.md says SKILL.md is "the sole authoritative source" |
| Public edition matrix | `README.md` coverage table | — | Prose restatement; must be re-derived from banners, never independently edited |
| Drift detection | `scripts/check_edition_consistency.py` (new) | `lint_skill_md.py`, `check_version_drift.py` (unchanged) | Existing scripts do not inspect edition strings |
| Release | git patch onto `origin/main`-based branch | GitHub PR | Local `main` is intentionally divergent and must never be pushed |

## Standard Stack

### Core
| Tool | Version | Purpose | Why Standard |
|------|---------|---------|--------------|
| Python 3 stdlib (`re`, `json`, `argparse`, `pathlib`, `dataclasses`, `sys`) | 3.14.6 locally [VERIFIED: `python3 --version`] | The new checker | Project constraint: no heavy runtime deps; both sibling scripts are stdlib-only |
| git | 2.53.0 [VERIFIED: `git --version`] | Baseline/port/patch gates | Phase 9 gates already use `git show <base>:<file>` |
| `git grep -P` | same | Recorded SC1/SC4 greps | `-P` supports `\b`; `-E` does not (see Pitfall 1) |

### Supporting
| Tool | Purpose | When to Use |
|------|---------|-------------|
| `curl -s -o /dev/null -L -w '%{http_code}'` | Resolve-check URLs (D-11, README LLM link) | Before committing any new/changed URL |
| `gh` (authenticated as `mfksec`) [VERIFIED: `gh auth status`] | PR creation, upstream release/tag checks | Ship step |

### Alternatives Considered
| Instead of | Could Use | Tradeoff |
|------------|-----------|----------|
| New script | Fold into `check_version_drift.py` | Locked out by D-14: that script ignores OWASP strings by design |
| Python `re` walk | `git grep` inside the checker | `git grep` needs a git checkout; the checker should also work from a plugin-installed copy |

**Installation:** none. **Package Legitimacy Audit:** no external packages are installed by this phase (stdlib only), so the audit is not applicable. Packages removed (SLOP): none. Packages flagged (SUS): none.

## Architecture Patterns

### System Architecture Diagram

```
 OWASP primary sources (banners already pinned in references)
        │ (re-fetch only: K8s index.md for D-09, URL resolve for D-11)
        ▼
 skills/*/references/*.md  ──banner dates──►  README.md coverage matrix (lines 40-47)
        │                                            ▲
        │ codes/titles                               │ edition + date must match banner
        ▼                                            │
 owasp-urls.json (x2) , quick_scan.py , k8s-rbac.yaml , prompt-injection.txt , vulnerable-patterns.md
        │  (value chain: K0x = 2022, LLM0x:2026, A0x = 2025)
        │
 skills/*/SKILL.md frontmatter description ──byte-identical──► docs/SKILL-STRUCTURE.md quote blocks
        │
        ▼
 scripts/check_edition_consistency.py  ──► rc 0 + "RESULT: PASS"  /  rc 1 + per-hit file:line list
        │
 (+ lint_skill_md.py, check_version_drift.py unchanged, must still PASS)
        ▼
 ship: git diff <port-commit> main -- <product paths> ─► git apply on branch from origin/main ─► PR
```

### Recommended Project Structure (additions only)
```
scripts/
└── check_edition_consistency.py   # new; mode 100644 like its siblings; run via python3
```
README "Repository structure" block (lines 144-146) and CONTRIBUTING.md ("Cutting a release" step 3, "Keeping OWASP content current" steps 3-4) are the only places that list/describe scripts [VERIFIED: grep `lint_skill_md|check_version_drift`, CONTRIBUTING.md:57-94, README.md:145-146]; add the new script to both.

### Pattern 1: Result-list checker (mirror the siblings)
**What:** `@dataclass CheckResult(file, check, passed, message)`; every check appends a result, never raises; `--format json|text` (default `json`, as in both siblings); text mode prints `[PASS]/[FAIL] file :: check — message` lines then `RESULT: PASS — all checks passed.` or `RESULT: FAIL — one or more checks failed.`; exit 0/1 (2 for a missing path in lint). [VERIFIED: scripts/lint_skill_md.py main(), scripts/check_version_drift.py `_emit`]
**When to use:** the whole checker.
**Note:** D-14 says "prints `RESULT: PASS` on success". In the siblings that line is printed only in `--format text`; default JSON carries `"passed": true`. Mirror the siblings and invoke the checker with `--format text` in every verification command (Phase 9 gates already do `... --format text | grep -E '^RESULT: PASS'`).

### Pattern 2: Patch-based release with a recorded base
Detailed in "Release recipe" below.

### Anti-Patterns to Avoid
- **Blanket `4\.0\.3` or `2025` greps with no allow-list** — produces permanent false positives (asvs.md Translating section, llm.md crosswalk) that teach people to ignore the checker.
- **Line-number allow-lists** — they break on the next edit. Allow-list by (file, section heading) or (file, line regex).
- **Editing README matrix dates from memory** — copy them from the banners (the checker's job).
- **Renumbering any K-code to 2025** — explicitly out of scope; 2025 K-codes live only after `## Appendix: 2022 → 2025 cross-reference`.

## Don't Hand-Roll

| Problem | Don't Build | Use Instead | Why |
|---------|-------------|-------------|-----|
| Frontmatter extraction | A YAML parser / PyYAML | The `FRONTMATTER_RE` + `DESC_RE` regexes from `lint_skill_md.py` (copy, or import-free duplicate) | PyYAML is not installed in the target environment [CITED: lint_skill_md.py docstring]; description is a single physical line |
| Description mirror comparison | Fuzzy/normalized text diff | Exact substring test: `description_line in docs_text` | The requirement is byte-identity (SC4); normalization would hide the QUAL-01 failure mode |
| "Is this URL alive?" | A URL-validation library | `curl -L -w '%{http_code}'` during the task, recorded in the SUMMARY | The checker should stay offline and deterministic |
| ASVS mapping facts for D-12 | Reasoning from memory | Counts from the pinned mapping file (table below) | The accuracy constraint; numbers are reproducible |

**Key insight:** this phase's value is mechanical proof, not clever tooling. Keep the checker under ~150 lines.

## Current Hit Inventory (file-and-line, with exact commands)

All commands run from the repo root on local `main` @ `960876a`. Helper used for exclusion: `git grep <args> -- . ':!.planning' ':!.claude'` (tracked files only, so `.git/` can never match).

### Pitfall that shaped these commands
`git grep -E '\bL[123]\b'` returns **zero hits** on this machine (git 2.53.0, macOS) although 20 lines match; `git grep -P` and `grep -E` (BSD) honor `\b`. Also `grep -rn ... --exclude-dir=.git .` still printed `.git/logs/*` hits. [VERIFIED: ran all three; `git grep -cP '\bL[123]\b' -- skills/owasp-security-audit/references/masvs.md` → 20, same with `-E` → no output, rc=1]. Use `git grep -P` for every recorded grep, or let the Python checker do the matching.

### SC1-A: stale LLM codes and labels
```bash
git grep -nP 'LLM\d{2}:2025' -- . ':!.planning' ':!.claude'            # expect: (nothing)  [VERIFIED: 0 hits]
git grep -nPi 'LLM[^|]{0,80}2025|2025[^|]{0,40}LLM' -- . ':!.planning' ':!.claude'
```
Baseline output of the second command and disposition:

| File:line | Text (verbatim fragment) | Disposition |
|-----------|--------------------------|-------------|
| `skills/owasp-security-audit/SKILL.md:3` | `…and the OWASP LLM Top 10 (2025) plus Agentic Applications Top 10 (2026).` | FIX → `(2026)` (this is upstream `aed22b9`) |
| `skills/owasp-security-audit/SKILL.md:396` | ``- `references/llm.md` — OWASP LLM Top 10 (2025): prompt injection,`` | FIX → `(2026)` (NOT in upstream `aed22b9`; web-edit never touched it) |
| `docs/SKILL-STRUCTURE.md:41` | the same description line, `LLM Top 10 (2025)` | FIX with SKILL.md:3 (byte-identical mirror; upstream did not touch this file, so `origin/main` is drifted right now) |
| `README.md:45` | `\| **OWASP LLM Top 10** \| 2025 — [source](https://genai.owasp.org/llm-top-10/), retrieved 2026-07-22 \| …` | FIX → edition `2026`, source `https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/` (= `_meta._indexes.llm_top10_2026`, HTTP 200 [VERIFIED: curl]), `retrieved 2026-10-04` (= llm.md banner) |
| `skills/owasp-security-audit/references/agentic.md:13` | `released 2025-12-09 by the Agentic` | KEEP (Agentic release date, not an LLM edition) |
| `skills/owasp-security-audit/references/llm.md:634` | `` `2026/final/report/images/OWASP LLM Top10 2025-2026 Bump Chart.svg` `` | KEEP, allow-list (upstream file name) |
| `skills/owasp-security-audit/references/llm.md:624-649` | `## Appendix: 2025 → 2026 crosswalk` rows ("2025 #1: Prompt Injection" …) | KEEP: labeled historical appendix; "2025 codes are deliberately never" printed |

Value-chain LLM codes are all already `:2026` [VERIFIED: `git grep -nP 'LLM\d{2}:\d{4}' | grep -v ':2026'` → empty]: `quick_scan.py:171` (`LLM01:2026`), `:176` (`LLM10:2026`), `vulnerable-patterns.md:25` (`LLM01:2026/LLM02:2026/LLM03:2026/LLM06:2026`), `prompt-injection.txt:8,81,132,215` (`LLM01/02/03/06:2026`), `owasp-urls.json` (10 entries, all `"edition": "2026"`, `"retrieval_date": "2026-10-04"`), `agentic.md` crosswalk (10 hits), `SKILL.md:175` (`LLM10:2026`).

### SC1-B: live ASVS 4.0.3 chapter references
```bash
git grep -nF '4.0.3' -- . ':!.planning' ':!.claude'
git grep -nPi 'ASVS\s*v?4(\.\d)?\b' -- . ':!.planning' ':!.claude'      # expect: (nothing)  [VERIFIED: 0 hits]
```
All `4.0.3` hits [VERIFIED: grep output this session] and disposition (all ALLOW-LIST, none to fix):

| File:line | Context | Allow-list rule |
|-----------|---------|-----------------|
| `asvs.md:22` | banner: `file ``5.0/mappings/mapping_v5.0.0_to_v4.0.3.yml`` at that commit (sha256` | line regex on mapping file names |
| `asvs.md:1256` | `## Translating 4.0.3 IDs` | section-scoped |
| `asvs.md:1260, 1267, 1269, 1272, 1282` | `v4.0.3-2.1.1`, mapping URLs, `v4.0.3-3.2.1`, `v4.0.3-10.3.2` | section-scoped: from `## Translating 4.0.3 IDs` to EOF (it is the final section, [VERIFIED: Read asvs.md:1277-1289 ends the file]) |
| `owasp-urls.json:16` | `"asvs_5_0_0_source": "… mapping_v5.0.0_to_v4.0.3.yml …"` | (file, key `asvs_5_0_0_source`) |

README, SKILL.md, SKILL-STRUCTURE.md have **zero** `4.0.3` hits (STATE records this was deliberate: "README must have zero hits"). No bare, version-less ASVS requirement IDs exist in `asvs.md` [VERIFIED: PCRE for `V\d.\d.\d` not preceded by `v5.0.0-`/`v4.0.3-` → 0 hits; 307 `v5.0.0-` IDs].

### SC2: K0x labels (2022 anchor)
```bash
git grep -nP '\bK(0[1-9]|10)\b' -- . ':!.planning' ':!.claude' ':!skills/owasp-security-audit/references/kubernetes-top10.md'
git grep -nP '\b2025 K(0[1-9]|10)\b|\bK(0[1-9]|10):2025\b' -- . ':!.planning' ':!.claude'
```
Value chain is **already consistent with 2022** [VERIFIED: compared each label with the 2022 section headings at kubernetes-top10.md:30,92,124,175,213,246,310,391,461,530]:

| File:line | Label | 2022 title it must match | OK |
|-----------|-------|--------------------------|----|
| `quick_scan.py:144,147,150,153` | `K8s:K01` ×4 (privileged, runAsUser 0, hostPath, hostNetwork) | K01 Insecure Workload Configurations | yes |
| `quick_scan.py:156` | `K8s:K10` (image `:latest`) | K10 Vulnerable Components (`:latest` text at kubernetes-top10.md:544, inside K10) | yes |
| `quick_scan.py:159` | `K8s:K03` (wildcard RBAC) | K03 Overly Permissive RBAC | yes |
| `quick_scan.py:162` | `K8s:K06` (automountServiceAccountToken) | K06 Broken Authentication Mechanisms (text at kubernetes-top10.md:260-280) | yes |
| `quick_scan.py:165` | `K8s:K08` (plaintext secret) | K08 Secrets Management Failures | yes |
| `k8s-rbac.yaml:5-7,10,35,61,106` | K03 RBAC, K01 workload, K08 secrets | as above (K02→K03 and K03→K08 fixed in Phase 6) | yes |
| `vulnerable-patterns.md:24` | `K01/K03/K08 K8s` | as above | yes |
| `owasp-urls.json:42-51` | K01..K10, all `"edition": "2022"`, `"retrieval_date": "2026-07-22"`, 2022 URLs | 2022 | yes |
| `SKILL.md:176` | `` `K08` `` as a citation example | generic | yes |

2025 K-code occurrences: only the Appendix (`kubernetes-top10.md` after line 592 `## Appendix: 2022 → 2025 cross-reference`) uses `2025 K0x` strings; the file header (lines 12-18) says "2025 K0x codes" generically (literal `K0x`, not a code). The README K8s row and `owasp-urls.json` `_meta.kubernetes_2025_status` mention the 2025 draft without codes. Result: SC2 holds today; the sweep is verification, not repair, except D-08/D-09.

### SC3/SC4: edition + retrieval-date table (README matrix vs banners)
[VERIFIED: README.md:40-47 via Read; banners via `grep Retrieved`; owasp-urls.json via Python]

| Standard | README edition | README retrieved | Banner (first `Retrieved`) | owasp-urls.json | Status |
|----------|----------------|------------------|----------------------------|-----------------|--------|
| Top 10 | 2025 (Final) | 2026-07-21 | top10.md:9 → 2026-07-21 | A01-A10 2025 / 2026-07-21 | match |
| ASVS | 5.0.0 | 2026-10-04 | asvs.md:25 → 2026-10-04 | ASVS 5.0.0 / 2026-10-04 | match |
| MASVS | 2.1.0 | 2026-07-22 | masvs.md:14 → 2026-07-22 | MASVS 2.1.0 / 2026-07-22 | match |
| MASWE (companion) | v1.0.0 | 2026-11-09 | masvs.md:55 → 2026-11-09 | MASWE 1.0.0 / 2026-11-09 | match |
| API | 2023 | 2026-07-22 | api-top10.md:14 → 2026-07-22 | API1-10 2023 / 2026-07-22 | match |
| Kubernetes | 2022 (stable) | 2026-07-22 | kubernetes-top10.md:10 → 2026-07-22 (and :606-607 → 2026-09-19 for 2025 index) | K01-K10 2022 / 2026-07-22 | match for 2022; 2025 date drifts (D-09) |
| **LLM** | **2025** | **2026-07-22** | llm.md:25 → **2026-10-04**, edition **2026** | LLM01-10 2026 / 2026-10-04 | **STALE (D-02)** |
| Agentic | 2026 | 2026-07-22 | agentic.md:25 → 2026-07-22 | ASI01-10 2026 / 2026-07-22 | match |
| SCP | living source | 2026-07-22 | scp-checklist.md:15 → 2026-07-22 | scp urls | match |

So the only README row to change for edition/date is the LLM row. The README's K8s row ("retrieved 2026-07-22", "feedback-stage only as of retrieval") is dated by the **2022** banner and stays valid after D-09 as long as D-09 does not move the 2022 banner date.

### MASVS tier labels (D-04..D-07)
```bash
git grep -nwP 'L[123]' -- skills/owasp-security-audit/references/masvs.md
git grep -nwP 'L[123]' -- . ':!.planning' ':!.claude' ':!skills/owasp-security-audit/references/asvs.md' ':!skills/owasp-security-audit/references/masvs.md'
```
[VERIFIED: output this session] masvs.md hits (20): line 22 is the legitimate `MAS-L1` (and `MAS-L2` on 23-ish wrap: `namely the security profiles MAS-L1 (Essential Security), MAS-L2`, masvs.md:22) — KEEP. The 18 tier subheadings, each a lone `**L#**` line:
STORAGE 79 `**L1**`, 85 `**L2**`; CRYPTO 141, 147, 153 (`**L3**`); AUTH 168, 173; NETWORK 209, 214, 217 (`**L3**`); PLATFORM 250, 257; CODE 280, 284, 288 (`**L3**`); PRIVACY 340, 344, 348 (`**L3**`). Plus the header at **line 304**: `## MASVS-RESILIENCE — Anti-Tamper (L3 / R)`. RESILIENCE has no tier subheadings (its body says "Lower tiers may skip.", line 306-307 — still reads correctly after the rename).

Outside masvs.md the only non-ASVS-level hits are `README.md:123` (`What ASVS L2 requirements apply…`) and `SKILL.md:37` (`"what ASVS L2 requires…", "is this MASVS…"`) and `SKILL.md:403` (`L1/L2/L3 verification` for ASVS) — all legitimate ASVS levels. **False-positive hazard:** `SKILL.md:37` contains both `ASVS L2` and `MASVS` on one line, so a same-line "MASVS and L[123]" regex would wrongly flag it.

Anchor check for D-05: no link or anchor references the old header slug [VERIFIED: `git grep -niE 'l3--r|anti-tamper|MASVS-RESILIENCE'` → only masvs.md:36 (table row), :73 (How to apply), :304 (the header), and owasp-urls.json:83 (`"MASVS-RESILIENCE"` key, URL is the index)]. D-05 is a one-line edit with no link repair.

Collision to be aware of: `masvs.md:23-24` names the privacy profile **MAS-P (Baseline Privacy)**. The new `**Baseline**` tier (PRIVACY group, line 340) therefore shares a word with a real OWASP profile name. The D-06 sentence should say plainly the tiers are not MAS Testing Profiles.

Verified-width draft for D-06 (every line ≤ 80 columns; keep lines 19-24 of the intro untouched):
```
profile MAS-P (Baseline Privacy). The Baseline, Hardened and High-assurance
tier subheadings in the group sections below are this skill's own
review-depth checklist. They are not MASVS levels and not the MAS-L1 and
MAS-L2 profiles.
```
(The first line is 75 columns; the current line 24 reads `profile MAS-P (Baseline Privacy). The tier subheadings in the group`, so only lines 24-26 change.)

### Other stale-ID hit NOT in CONTEXT.md (recommend folding in)
`README.md:55-58` [VERIFIED: Read/grep]:
> `this release, no example demonstrates **A03 Software Supply Chain Failures**, **A04 Insecure Design**, **A06 Vulnerable & Outdated Components**, **A08 Software or Data Integrity Failures**, or **A10 Mishandling of Exceptional Conditions**.`

Against the repo's own 2025 map (`owasp-urls.json` A04 = "Cryptographic Failures", A06 = "Insecure Design"; README:166 itself labels cryptographic-failures.js as A04) "A04 Insecure Design" and "A06 Vulnerable & Outdated Components" are 2021-era labels. Fix: replace with 2025 labels, e.g. `A06 Insecure Design` and drop the standalone Vulnerable & Outdated Components item (2025 A03 is Software Supply Chain Failures, already in the list). The exact set of "uncovered" categories is a content judgment (A07 Authentication Failures is also not demonstrated by a Top-10 example file; `api-auth-bypass.js` is API-focused) — see Open Question 2. Add a checker rule so this class cannot recur: README must not contain `A04 Insecure Design` / `Vulnerable & Outdated`.

### Byte-identity (SC4) baseline
[VERIFIED: Python `-I` this session] For both skills, the frontmatter `description:` line occurs exactly once in `docs/SKILL-STRUCTURE.md` and the full `---\nname…\ndescription…\n---\n` block is a verbatim substring. They are in sync **today only because both are equally stale**. On `origin/main` they already disagree (upstream edited SKILL.md:3 only). Edits to the owasp-security-audit description must therefore touch `SKILL.md:3` and `SKILL-STRUCTURE.md:41` in the same commit. Description lengths (lint counts after the `description:` key) are 767 and 884 chars vs the 1024 limit [VERIFIED: lint_skill_md.py run], leaving ~250 chars headroom for the audit skill.

## What the existing scripts already enforce (reuse, do not re-derive)

| Script | Enforces | Does NOT enforce | Output / exit |
|--------|----------|------------------|---------------|
| `scripts/lint_skill_md.py <path>` | byte-0 `---`, UTF-8, frontmatter block, `name` present/≤64/charset/no reserved word/equals parent dir, description present/≤1024, no `<`/`>` in frontmatter, body ≤500 lines (advisory-but-counted), only `references|scripts|assets` subdirs | any edition/ID content; the SKILL-STRUCTURE mirror | JSON default; `--format text` ends with `RESULT: PASS — all checks passed.`; rc 0/1, 2 if path missing [VERIFIED: ran both skills → rc 0; bodies 418 and 252 lines] |
| `scripts/check_version_drift.py [targets…]` | `plugin.json` version canonical (1.0.0), `marketplace.json` has no version key, README badge `version-X.Y.Z` / `Version:` label equals canonical | OWASP edition strings (ignored by design) | same convention [VERIFIED: ran → rc 0] |
| Phase 9 gate style (`09-01-PLAN.md`) | inline `python3 -c` with `git show <base>:<file>`; a changed-files allow-list ("scope gate"); `... --format text \| grep -E '^RESULT: PASS'` | — | reusable pattern for Phase 10's scope gate |

SC3's "lint still passes" gate (exact command): `python3 scripts/lint_skill_md.py skills --format text | grep -E '^RESULT: PASS' && python3 scripts/check_version_drift.py --format text | grep -E '^RESULT: PASS'`. Note: a description change of the audit skill must keep the **no angle brackets** rule (FMT-05).

## Upstream web-edit verification (D-01)

PR #6 is merged, so `origin/main` = `07a9bb9`. `git diff --stat main origin/main -- . ':!.planning' ':!.claude'` lists exactly the three files and 6 changed lines [VERIFIED: ran]; there are no other product differences, so after the port local and origin product trees are identical.

| Commit | Change | Verification result | Disposition |
|--------|--------|---------------------|-------------|
| `aed22b9` SKILL.md:3 | `LLM Top 10 (2025)` → `(2026)` | llm.md banner confirms LLM 2026 edition published 2026-08-04, pinned commit `9253e38…`, retrieved 2026-10-04 [VERIFIED: Read llm.md:10-25 via sed; `_indexes.llm_top10_2026` resolves HTTP 200] | **Port verbatim** |
| `5fb8919` kubernetes-top10.md:318-326 | `Some CNIs (such as flannel) don't support NetworkPolicy; clusters using those CNIs silently ignore NetworkPolicies…` → `Some CNI configurations (for example, plain flannel without a policy plugin) don't enforce NetworkPolicy; verify that the deployed CNI or policy plugin enforces it.` | Flannel's own README says "While the `flanneld` binary does not natively enforce Network Policies" and lists pairing options (Helm `netpol.enabled`, Calico, Cilium) [CITED: github.com/flannel-io/flannel]. Kubernetes docs: "Creating a NetworkPolicy resource without a controller that implements it will have no effect." [CITED: kubernetes.io/docs/concepts/services-networking/network-policies/]. New wording is accurate and strictly more careful than the old. | **Port verbatim** |
| `d8f2e2b` asvs.md:1239-1240 | `check the documentation requirements (always its first section)` → `check documented requirements separately from implementation requirements; they are not always in the first section.` | Pinned CSV (sha256 of the mapping file matched `d92aafd2…`): sections named "…Documentation" exist only in V2, V3, V5, V6, V7, V8, V11, V13, V14, V15, V16 (always as `.1`); **V1, V4, V9, V10, V12, V17 have none**, and many requirements outside `.1` sections refer to documented behaviour (e.g. V6.2.11 "the documented list of context specific words", V13.2.6, V16.2.3). So the old "always its first section" was false and the new wording is true. | **Port verbatim.** Caveat: new line 1239 is 84 columns (>80). Re-wrapping would make the port non-byte-identical and break D-03's clean-apply property; 80-col wraps are already deferred (Phase 8 IN-02). Keep verbatim. |

**Port mechanics (so D-03 works).** Take the three upstream blobs byte-for-byte, e.g. `git checkout origin/main -- <3 files>` then amend nothing else in that commit. Gate: `git diff --exit-code main origin/main -- <3 files>` is empty after the port commit (after `git fetch origin`). Make this **one standalone commit** — it becomes the diff base for shipping.

## Release recipe (D-03), concrete

Precedent: Phase 9 shipped `git diff e2b3a63 main -- <files>` applied on `release/v1.1-phase-9` cut from `origin/main` (PR #6).

Hazard: if the diff base is the commit *before* the port, the patch contains the three upstream hunks whose "old" side is the pre-port text. On a branch cut from `origin/main` those lines already carry the new text, so `git apply` rejects those hunks. Therefore:

```bash
PORT=<sha of the standalone port commit>          # record it in the plan/SUMMARY
git fetch origin
# gate 0: product trees agree at PORT (expect empty)
git diff --stat $PORT origin/main -- . ':!.planning' ':!.claude'
# ... all Phase 10 work lands after $PORT ...
git switch -c release/v1.1-phase-10 origin/main
git diff $PORT main -- skills docs scripts README.md CONTRIBUTING.md > "$SCRATCH/phase10.patch"
git apply --check "$SCRATCH/phase10.patch" && git apply --index "$SCRATCH/phase10.patch"
# gate: branch product tree == local main product tree (expect empty)
git diff --stat HEAD main -- skills docs scripts README.md CONTRIBUTING.md .claude-plugin install.sh
git commit -m "<message>"  &&  git push -u origin release/v1.1-phase-10  &&  gh pr create ...
```
The last "expect empty" check is the strongest ship gate: it proves the public branch content equals the verified local content. Never push `main`; never `read-tree main`. New `scripts/check_edition_consistency.py` is mode 100644 like `check_version_drift.py` and `lint_skill_md.py` [VERIFIED: `git ls-files -s scripts`]. The pathspec must exclude `.planning/` and `.claude/` (public `origin/main` tracks 102 such files; deferred decision).

## Per-decision research notes

### D-08 / D-09 (kubernetes-top10.md)
- `(see Sources)` is at line 18 [VERIFIED: Read lines 8-19]. The real source location is the Appendix's shared `Source (shared, for all 2025 content in this Appendix): OWASP Kubernetes Top Ten project index, <…/main/index.md> (mirrored at <https://kubernetes-top10.owasp.org/>). Retrieved 2026-09-19.` (lines ~600-607). Prefer a pointer, e.g. `(see the Source line at the top of the Appendix)`, over a new heading.
- Footnote date vs appendix date: line 14-15 `as of 2026-07-22` vs line 606-607 `Retrieved 2026-09-19`. I re-fetched today: `index.md` still reads `2025 Top 10 Risks now available Feedback welcome. Please open issues or PRs for changes`, lists exactly the ten 2025 titles the appendix uses, and still links the 2022 edition [VERIFIED: WebFetch raw.githubusercontent.com/OWASP/www-project-kubernetes-top-ten/main/index.md, 2026-11-09]; the repo has 0 releases and 0 tags, last commit 2026-09-11 [VERIFIED: `gh api repos/OWASP/www-project-kubernetes-top-ten/{releases,tags,commits}`]. So "in progress, not final" still holds.
- Recommendation: set **one** date, the date of the re-fetch actually performed at execution time (2026-11-09 if executed today; do not hardcode), in (1) the footnote "as of …", (2) the Appendix shared-source `Retrieved …`, and (3) `owasp-urls.json` `_meta.kubernetes_2025_status` ("…as of 2026-07-22…"), which currently repeats the old footnote date. Do **not** change the line-10 banner (`Retrieved 2026-07-22`, dates the 2022 pages) or the README K8s row. Only the project index was re-fetched, not each per-item 2025 page; so reword nothing in "each mapping has been spot-checked against the 2025 per-item source pages" beyond the pointer, and do not claim a re-spot-check.

### D-10 (`owasp-urls.json` `_meta._indexes`)
`_indexes` currently ends with `"masvs": "https://mas.owasp.org/MASVS/"` at line 13 (no trailing comma) [VERIFIED: Read lines 1-16 via sed]. Add `"maswe": "https://mas.owasp.org/MASWE/"` (HTTP 200 [VERIFIED: curl]). If inserted after the `masvs` line the `masvs` line gains a comma (textual change, no entry change); inserting before it leaves the `masvs` line untouched. The optional per-ID pattern is supported by the two existing verified entries (`MASWE-0001` under `MASVS-STORAGE`, `MASWE-0026` under `MASVS-NETWORK`); `https://mas.owasp.org/MASWE/MASVS-STORAGE/MASWE-0001/` returns HTTP 200 [VERIFIED: curl]. If recorded, use a `_meta` key such as `"maswe_id_url_pattern"` whose value states `confidence: pattern`, not a new top-level entry. Gate: `json.load` succeeds and every key present before is present with an equal value (compare against `git show <port>:<file>`).

### D-11 (secure-coding-practices `owasp-urls.json`)
Lines 39-43: `"masvs": {"name": …, "url": "https://owasp.org/www-project-mobile-app-security/", "note": …}`. `https://mas.owasp.org/MASVS/` returns HTTP 200 [VERIFIED: curl]; the old URL 301/redirects to `https://owasp.org/projects/mobile-application-security` [VERIFIED: curl -L effective URL]. The old URL appears nowhere else [VERIFIED: grep]. The review's optional `"edition": "2.1.0"` is not required by D-11; adding it is harmless but is a schema addition in a file whose siblings carry no edition. Adjacent, **not** in D-11 (do not fix, optionally note): the same map's `llm_top_10` entry (`https://owasp.org/www-project-llm-top-10/`) and `top_10`/`api_security` entries are likewise legacy project pages.

### D-12 (asvs.md structural notes, lines 1283-1286)
Current text [VERIFIED: Read asvs.md:1283-1286]: "V3, V9, V10, V15 and V17 are new chapters. V10 and V17 hold wholly new content; V3 and V9 gather material that used to sit in other chapters (the token material was part of session management); V15 groups general practices that fitted no existing chapter."

Facts from the pinned mapping file (`mapping_v5.0.0_to_v4.0.3.yml`, sha256 `d92aafd2…` matches the banner; 345 entries) [VERIFIED: downloaded and counted with `python3 -I`]:

| 5.0.0 chapter | Entries | Pure `ADDED` | Entries carrying a 4.0.3 predecessor | Predecessor chapters (4.0.3) |
|---------------|---------|--------------|---------------------------------------|------------------------------|
| V3 Web Frontend Security | 31 | 11 | 20 | 14 (9), 3 (5), 5 (3), 13 (3), 1 (2), 4 (1), 12 (1) |
| V9 Self-contained Tokens | 7 | 6 | 1 (`v5.0.0-9.1.1` ← `v4.0.3-3.5.3`) | 3 (session management) |
| V10 OAuth and OIDC | 36 | 35 | 1 (`v5.0.0-10.4.9` ← `v4.0.3-3.5.1`) | 3 |
| V15 Secure Coding and Architecture | 21 | 9 | 12 | 14, 1, 5, 10, 11 |
| V17 WebRTC | 12 | 12 | 0 | — |

(Counts of predecessor references: a single entry can reference several old chapters; "entries carrying a predecessor" = 31-11 etc.) So: V17 is wholly new (true); V10 is **not** wholly new (1 of 36 carried); V9 is almost entirely new (1 of 7 carried), not a place that "gathers" much; V3 genuinely gathers (20 of 31). The "new chapters" wording is also off for V3 and V15 as *numbers*: in 4.0.3, V3 was Session Management, V15 did not exist (4.0.3 had 14 chapters), so "new chapter number" is true for V15 only. Draft (≤80 cols, adapt freely): "V9 and V10 are almost entirely new: V9 carries one requirement over from the old session-management chapter (`v4.0.3-3.5.3` is now `v5.0.0-9.1.1`) and V10 one (`v4.0.3-3.5.1` is now `v5.0.0-10.4.9`). V17 is wholly new. V3 reuses a number the old edition gave to session management; it gathers requirements from several old chapters. V15 is a new number grouping general practices." Both quoted ID pairs are keys in the pinned mapping (`v5.0.0-9.1.1`, `v5.0.0-10.4.9` shown above in the generated listing) — re-check them at execution time with the same download (`sha256` must equal `d92aafd2410526f6e62666cbb12bb4ae170c54de5021fd48bf0f481af955207f`). Do not add any ID that is not verified in that file.

Also confirmed while checking (no change needed): `v4.0.3-3.2.1` → `v5.0.0-7.2.4` (MOVED), `v4.0.3-10.3.2` → `v5.0.0-15.2.4` (MOVED), `v5.0.0-2.1.1` is ADDED (SPLIT FROM `v4.0.3-1.5.1`) and requires documented input-validation rules.

## Common Pitfalls

### Pitfall 1: False-zero recorded greps (`\b` under `git grep -E`)
**What goes wrong:** A "zero hits" proof that is actually a no-op regex. **Why:** ERE `\b` is unsupported by this git/regex build; it silently matches nothing. **Avoid:** record `git grep -P` (or the Python checker), and for every recorded zero-hit grep also record one positive control that must hit (e.g. `git grep -cP '\bL[123]\b' -- masvs.md` before the fix → 20, after → only `MAS-L1`/`MAS-L2`). **Warning sign:** a grep that finds nothing before the fix on a file you know is stale.

### Pitfall 2: `grep -r --exclude-dir=.git .` does not exclude `.git`
**What:** `.git/logs/*` matched in the first scan. **Avoid:** `git grep … -- . ':!.planning' ':!.claude'` (tracked files only) for evidence; in Python, prune `{.git, .planning, .claude}` by path component.

### Pitfall 3: Patch base before the port → `git apply` rejects hunks
See "Release recipe". Make the port a standalone commit and diff from it.

### Pitfall 4: Over-broad MASVS-levels rule
`MASVS[^.\n|]{0,40}\blevels?\b` hits `masvs.md:26` ("not MASVS-defined levels") and will also hit the new D-06 sentence ("not MASVS levels"). Both are correct negations. Use only `MASVS[ -]L[123]\b` and `\*\*L[123]\*\*`/`(L3 / R)` inside masvs.md. Also never use a same-line `MASVS … L[123]` rule globally (SKILL.md:37).

### Pitfall 5: Checker flags itself / the docs describing it
The checker's own regex literals contain `LLM\d{2}:2025` and `4.0.3`; README/CONTRIBUTING text about it must not contain the stale strings. Exclude `scripts/check_edition_consistency.py` by path and write its docs without quoting stale values.

### Pitfall 6: Mirror drift reintroduced by editing only SKILL.md
The upstream `aed22b9` shows how it happens (web edit hit SKILL.md only). The checker's (a) test is the guard; Wave 1 must edit SKILL.md:3 and SKILL-STRUCTURE.md:41 together.

### Pitfall 7: STATE tooling quirks (project memory)
`gsd state.planned-phase` no-ops on this STATE.md; executors in sequential runs have marked phases complete before verification. Reconcile STATE.md/ROADMAP/REQUIREMENTS by hand (path-limited `git commit -- <paths>`, not `git add`); mark SWEEP-01/02 complete only after VERIFICATION passes. [CITED: project MEMORY.md entries]

### Pitfall 8: K-code "fix" creep
A reviewer may be tempted to relabel quick_scan/k8s-rbac to 2025 codes. Do not. Assert instead that every K label in the value chain maps to the 2022 table above.

## Code Examples

### Checker skeleton (prototype validated against the live repo)
Design validated by a scratch prototype (`.../scratchpad/proto_check.py`, not a repo file). On the current tree it reported exactly 24 hits: the 4 LLM-prose hits (README:45, SKILL-STRUCTURE:41, SKILL.md:3, SKILL.md:396), 19 masvs.md tier hits (18 `**L#**` + the header), and 1 false positive (masvs.md:26) removed by dropping the over-broad rule. The planner should specify these rules and let the executor write the file:

```python
# Rules (apply per line; skip dirs: .git .planning .claude node_modules; skip the checker itself)
RULES = [
 ("llm-2025-code",   re.compile(r"LLM\d{2}:2025")),                         # no allow-list
 ("llm-2025-prose",  re.compile(r"LLM(?: Top ?10)?(?: \(|\s)2025\b")),      # allow: llm.md line containing 'Bump Chart.svg'
 ("llm-readme-row",  re.compile(r"LLM Top 10\*\*\s*\|\s*2025\b")),          # README matrix row form
 ("asvs-4.0.3",      re.compile(r"4\.0\.3")),                               # allow: see below
 ("asvs-4-edition",  re.compile(r"ASVS\s*v?4(?:\.\d)?\b")),                 # no allow-list
 ("k8s-2025-code",   re.compile(r"\b2025 K(?:0[1-9]|10)\b|\bK(?:0[1-9]|10):2025\b")),
                                                                            # allow: kubernetes-top10.md at/after '## Appendix: 2022'
 ("masvs-tier",      re.compile(r"\*\*L[123]\*\*|\(L3 ?/ ?R\)")),           # masvs.md only
 ("masvs-level",     re.compile(r"MASVS[ -]L[123]\b")),                     # all files (NOT the broad 'MASVS … levels' rule)
 ("top10-2021-label",re.compile(r"A04 Insecure Design|Vulnerable (?:&|and) Outdated")),  # README/SKILL/docs
]
# asvs-4.0.3 allow-list (explicit, commented, never silent):
#   asvs.md   : lines matching mapping_v(4.0.3_to_v5.0.0|5.0.0_to_v4.0.3).yml
#   asvs.md   : everything from the heading '## Translating 4.0.3 IDs' to EOF
#   owasp-urls.json (audit skill) : the line containing '"asvs_5_0_0_source"'
```
Check (a), byte-identity: for each `skills/*/SKILL.md`, `m = re.match(r"^---\n(.*?)\n---\n", text, re.S)`, `desc = re.search(r"^description:.*$", m.group(1), re.M).group(0)`, pass iff `docs_text.count(desc) == 1` (exact, case-sensitive). Source: same regexes as `scripts/lint_skill_md.py` (FRONTMATTER_RE/DESC_RE).

Recommended optional check (c), the only mechanical proof of SC3's "matching retrieval dates": parse README matrix rows (`^\| \*\*OWASP …\*\* \|`), take edition token and `retrieved YYYY-MM-DD`, and compare with the first `Retrieved YYYY-MM-DD` of the corresponding reference (Top 10 → top10.md, ASVS → asvs.md, MASVS → masvs.md first, MASWE → masvs.md second, API → api-top10.md, Kubernetes → kubernetes-top10.md first, LLM → llm.md, Agentic → agentic.md). This goes one step beyond D-14's minimum (a)+(b); it is table-driven and small, and it would have caught README:45. Expected edition per row: Top 10 `2025`, ASVS `5.0.0`, MASVS `2.1.0`, API `2023`, Kubernetes `2022`, LLM `2026`, Agentic `2026`.

### Recorded-evidence grep set for VERIFICATION.md (D-13), PCRE
```bash
X=(-- . ':!.planning' ':!.claude')
git grep -nP 'LLM\d{2}:2025' "${X[@]}"                                  # zero hits
git grep -nP 'LLM(?: Top ?10)?(?: \(|\s)2025\b' "${X[@]}"               # only llm.md Bump Chart file name (allow-listed)
git grep -nP 'LLM Top 10\*\*\s*\|\s*2025' "${X[@]}"                     # zero hits
git grep -nF '4.0.3' "${X[@]}"                                          # only asvs.md allow-list + owasp-urls.json:16
git grep -nP '\b2025 K(0[1-9]|10)\b|\bK(0[1-9]|10):2025\b' "${X[@]}"    # only kubernetes-top10.md after the Appendix heading
git grep -nP '\*\*L[123]\*\*|\(L3 ?/ ?R\)|MASVS[ -]L[123]\b' "${X[@]}"  # zero hits
git grep -nP 'A04 Insecure Design|Vulnerable (&|and) Outdated' "${X[@]}"   # zero hits
python3 scripts/check_edition_consistency.py --format text               # RESULT: PASS
```
Each "zero hits" line needs its positive-control twin from Pitfall 1 captured **before** the fix.

## Runtime State Inventory

String-replacement sweep, so all five categories answered:

| Category | Items Found | Action Required |
|----------|-------------|------------------|
| Stored data | None — repo holds no database or datastore; `owasp-urls.json` is a static file edited in git | none |
| Live service config | Public GitHub repo `mfkocalar/OWASP-Security-Skills` (`origin/main` @ `07a9bb9`, PR #6 merged) and the plugin marketplace listing, which resolve content from the repo | Ship via PR (D-03); marketplace needs no config change (`marketplace.json` has no version key) |
| OS-registered state | None — no tasks, services or plists reference these strings | none |
| Secrets/env vars | None — no env var or secret name contains an edition string | none |
| Build artifacts / installed packages | Plugin/skill copies already installed on user machines (including this environment's global `owasp-security-audit` skill listing, whose description still reads `LLM Top 10 (2025)`) are snapshots of the old text and do not update from a source edit | Not a repo edit; picks up the fix when users update the plugin after the PR is released. No egg-info/binaries in repo |

## State of the Art

| Old Approach | Current Approach | When Changed | Impact |
|--------------|------------------|--------------|--------|
| No automated edition-drift check; Phase-by-phase "two sync chains" by hand | Dedicated `check_edition_consistency.py` + recorded greps | This phase | Catches the QUAL-01-style "verbatim mirror gone stale" and README-vs-banner drift |
| `git grep -E '\b…'` as evidence | `git grep -P` or Python | Discovered this session | Avoids false-zero evidence |

**Deprecated/outdated:** the README sentence naming 2021 Top 10 labels (README:55-58); the legacy `owasp.org/www-project-mobile-app-security/` link (D-11).

## Assumptions Log

| # | Claim | Section | Risk if Wrong |
|---|-------|---------|---------------|
| A1 | The README LLM row's source link should become `https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/` (the `_indexes.llm_top10_2026` index) rather than the old `https://genai.owasp.org/llm-top-10/` landing page. llm.md says the landing page "still listed the 2025 edition on the retrieval date" [VERIFIED: llm.md banner], but I did not re-fetch the landing page today to see whether that changed | Current Hit Inventory (README:45) | Low: a link target choice; the index URL resolves (200) and is the one the rest of the repo cites |
| A2 | Adding "MASVS 2.1.0" and a MASWE mention to the SKILL.md description is what SC3 intends (see Open Question 1) | Open Questions | Medium: if the user wants the description untouched, an unnecessary description churn plus a longer description; if SC3 is read literally and we skip it, SC3 is arguable |
| A3 | The README sentence at lines 52-60 should list the 2025 uncovered categories as A03, A06, A08, A10 (+ possibly A07); I have not decided which set is right | Other stale-ID hit | Low-medium: a content judgment, flagged for the planner/user |
| A4 | `.claude-plugin/*.json` keyword lists need no edit | Inventory | Low |

## Open Questions (RESOLVED)

1. **Should the SKILL.md frontmatter description add the MASVS edition and MASWE companion?**
   - What we know: SC3 says the description, SKILL-STRUCTURE quote blocks and README "all name the same set of editions … MASVS 2.1.0 with MASWE v1.0.0 as companion". The current description says only "MASVS," (no edition), does not mention MASWE, and says "Kubernetes Top 10 (2022)" with no 2025 footnote. Phase 9 D-11 explicitly left the description untouched and assigned "frontmatter trio" to Phase 10 [CITED: 09-CONTEXT.md D-11]. Length headroom is ~250 chars (767/1024); no angle brackets allowed.
   - What's unclear: whether "name the same set of editions" requires the description to carry every edition number, or only not contradict.
   - Recommendation: add the MASVS edition and MASWE companion in the description (for example "MASVS 2.1.0 (with MASWE v1.0.0 as a companion weakness catalogue)"), keep "Kubernetes Top 10 (2022)" without a 2025 footnote (the footnote lives in README and kubernetes-top10.md), edit SKILL.md:3 and SKILL-STRUCTURE.md:41 in the same commit, then run lint and the checker. If the user prefers minimal churn, the fallback is LLM `(2026)` only (the upstream edit) and recording that SC3 is satisfied by non-contradiction; surface this choice at plan-check time.
   - RESOLVED: extend the description (Plan 10-03 Task 1, one commit with the docs/SKILL-STRUCTURE.md mirror). The wording is `MASVS 2.1.0 (with MASWE v1.0.0 as its companion weakness enumeration)`; "enumeration" replaces "catalogue" because Phase 9 IN-03 is deferred. `Kubernetes Top 10 (2022)` stays without a 2025 footnote.

2. **README lines 52-60: which Top-10 categories are really undemonstrated?**
   - What we know: the list uses 2021-era labels (A04 Insecure Design, A06 Vulnerable & Outdated Components).
   - What's unclear: the exact corrected set (A07 may count as uncovered by the Top 10 example files).
   - Recommendation: minimal, label-only fix: `A06 Insecure Design` replaces `A04 Insecure Design`; delete `A06 Vulnerable & Outdated Components`; leave the rest and note A07 in the SUMMARY. Do not expand the sentence into new claims.
   - RESOLVED: label-only fix as recommended (Plan 10-03 Task 2 Step A): A03, A06 Insecure Design, A08, A10. A07 goes in the SUMMARY, not the README. The new `top10-2021-label` checker rule guards it.

3. **Checker default output format.**
   - D-14 says it "prints `RESULT: PASS`"; siblings print that line only with `--format text` (default JSON).
   - Recommendation: mirror siblings; use `--format text` everywhere it is invoked (README, CONTRIBUTING, VERIFICATION).
   - RESOLVED: mirror the siblings (Plan 10-01 flagged assumption; Task 1 Step D). JSON is the default, `RESULT: PASS` prints with `--format text`, and every invocation uses `--format text`.

4. **How should `Baseline` (tier) vs `MAS-P (Baseline Privacy)` (profile) be handled?**
   - User fixed the tier names. Recommendation: keep the names; ensure the D-06 sentence states the tiers are not MAS Testing Profiles (draft above does).
   - RESOLVED: names kept (Plan 10-02 Task 1 Step C). The D-06 intro sentence says the Baseline, Hardened and High-assurance tiers are not MASVS levels, and not MAS Testing Profiles such as MAS-L1, MAS-L2 or MAS-P.

## Environment Availability

| Dependency | Required By | Available | Version | Fallback |
|------------|------------|-----------|---------|----------|
| python3 | checker, lint, drift, gates | yes | 3.14.6 | — |
| git | port, baseline, patch ship | yes | 2.53.0 | — |
| `git grep -P` (PCRE) | recorded greps | yes | built in | Python checker |
| curl | URL resolve checks (D-11, D-10, README LLM link) | yes | system | WebFetch |
| gh (authenticated, `mfksec`) | PR creation, upstream checks | yes | logged in | manual PR in browser |
| Network (github, owasp.org, mas.owasp.org, genai.owasp.org, kubernetes.io) | D-09 re-fetch, D-12 mapping re-download | yes (all fetched today) | — | none needed offline except these two gates |
| `claude` CLI | optional `claude plugin validate .` (CONTRIBUTING release step) | yes (`/Users/mkh/.local/bin/claude`) | — | skip; not a phase gate |

**Missing dependencies with no fallback:** none. **Missing with fallback:** none.

## Validation Architecture

> `workflow.nyquist_validation` is `true` in `.planning/config.json`. [VERIFIED: Read config this session]

### Test Framework
| Property | Value |
|----------|-------|
| Framework | No test framework. Validation is `python3 -I` stdlib scripts + `git grep -P` + the two existing repo scripts (same stance as Phase 9: "grep + python3 -I + lint + drift") |
| Config file | none |
| Quick run command | `python3 scripts/check_edition_consistency.py --format text` (once it exists; before that, the per-task grep from the table below) |
| Full suite command | `python3 scripts/check_edition_consistency.py --format text && python3 scripts/lint_skill_md.py skills --format text && python3 scripts/check_version_drift.py --format text` plus the scope and JSON gates below |

### Phase Requirements → Test Map
| Req ID | Behavior | Test Type | Automated Command | File Exists? |
|--------|----------|-----------|-------------------|--------------|
| SWEEP-01 | No `LLMxx:2025` codes | grep | `! git grep -qP 'LLM\d{2}:2025' -- . ':!.planning' ':!.claude'` | n/a (no file) |
| SWEEP-01 | No stale "LLM Top 10 (2025)" prose outside the allow-list | checker | `python3 scripts/check_edition_consistency.py --format text \| grep -E '^RESULT: PASS'` | Wave 0 gap (script) |
| SWEEP-01 | `4.0.3` only in allow-list | checker | same | Wave 0 gap |
| SWEEP-01 | 2025 K-codes only after the Appendix heading; value chain K-labels = 2022 | checker + the SC2 table | same | Wave 0 gap |
| SWEEP-01 | MASVS has no L1/L2/L3 tier labels | grep | `! git grep -qP '\*\*L[123]\*\*\|\(L3 ?/ ?R\)' -- skills` and `git grep -nwP 'L[123]' -- skills/owasp-security-audit/references/masvs.md` shows only `MAS-L1`/`MAS-L2` | n/a |
| SWEEP-02 | SKILL.md descriptions byte-identical in SKILL-STRUCTURE.md | checker (a) | `python3 scripts/check_edition_consistency.py --format text` | Wave 0 gap |
| SWEEP-02 | README matrix edition + retrieval date = reference banner | checker (c) (recommended) or a one-off `python3 -I -c` | as above | Wave 0 gap |
| SWEEP-02 | Description still lint-clean (≤1024, no `<`/`>`) | existing | `python3 scripts/lint_skill_md.py skills --format text \| grep -E '^RESULT: PASS'` | yes |
| D-01 | Product trees equal origin after port | git | `git fetch origin && git diff --exit-code main origin/main -- . ':!.planning' ':!.claude'` (run right after the port commit) | n/a |
| D-04/05/06 | Tier labels renamed; header `(MAS-R)`; intro ≤80 cols | python | `python3 -I -c` asserting `**Baseline**`/`**Hardened**` counts = 7 and `**High-assurance**` = 4, header string present, and `awk '!/^\|/ && length>80'` on the edited intro lines is empty | n/a |
| D-10/D-11 | JSON valid; no existing entry changed | python | `python3 -I -c` with `json.load` on both files and a key-by-key comparison with `git show <port>:<file>` | n/a |
| D-11 | New MASVS URL resolves | network | `curl -s -o /dev/null -L -w '%{http_code}' https://mas.owasp.org/MASVS/` → `200` | n/a |
| D-12 | Cited IDs exist in the pinned mapping | python/network | re-download pinned `mapping_v5.0.0_to_v4.0.3.yml`, assert sha256 `d92aafd2410526f6e62666cbb12bb4ae170c54de5021fd48bf0f481af955207f` and that every `v5.0.0-X.Y.Z` in the new text is a key | n/a |
| D-03 | Scope gate: only intended files changed since `$PORT` | git | `git diff --name-only $PORT main -- . ':!.planning' ':!.claude'` equals the planned file list (Phase 9 "scope gate" pattern) | n/a |

### Sampling Rate
- **Per task commit:** the grep/gate row(s) for the files that task touched (seconds).
- **Per wave merge:** full suite command above.
- **Phase gate:** full suite green + recorded greps (with positive controls) pasted into 10-VERIFICATION.md before `/gsd-verify-work`; ship gate = empty `git diff --stat HEAD main -- <product paths>` on the release branch.

### Wave 0 Gaps
- [ ] `scripts/check_edition_consistency.py` — covers SWEEP-01/SWEEP-02 mechanical proof (D-14); build **after** the content fixes so it is run red-to-green (before fixes it must report exactly the baseline hits above; after, zero).
- [ ] Recorded **positive controls** for each grep (Pitfall 1) — captured before fixing.
- Framework install: none.

## Security Domain

`security_enforcement` is enabled (absent/true) in config [VERIFIED: config.json]; ASVS level 1, block on high.

### Applicable ASVS Categories

| ASVS Category | Applies | Standard Control |
|---------------|---------|-----------------|
| V2 Authentication | no | no authentication surface in this phase |
| V3 Session Management | no | — |
| V4 Access Control | no | — |
| V5 Input Validation | limited | Checker reads repo files only; treat file content as data (regexes only, no `eval`/`exec`, no shelling out with file-derived strings) |
| V6 Cryptography | no | — |
| Supply chain / release integrity | yes | Patch applied via `git apply --check` onto a branch cut from `origin/main`; never push local `main`; product-path pathspec excludes `.planning/`, `.claude/` so no planning artifacts leak into the public PR |

### Known Threat Patterns for this stack

| Pattern | STRIDE | Standard Mitigation |
|---------|--------|---------------------|
| Leaking `.planning/` or `.claude/` into the public repo via a careless diff | Information disclosure | Path-limited `git diff … -- skills docs scripts README.md CONTRIBUTING.md`; ship-gate tree comparison |
| Pushing divergent local `main` to public origin | Tampering | Branch from `origin/main` + patch; never `git push origin main` |
| Fabricated or mis-cited OWASP IDs/URLs in a public security reference | Tampering / Repudiation (credibility) | Verify every ID against the pinned mapping, every URL by HTTP 200, per CLAUDE.md accuracy constraint |
| Untrusted downloaded data (mapping YAML, CSV) | Tampering | Download into an isolated scratch directory and parse with `python3 -I`; compare sha256 to the pinned value before use [done this session] |

## Sources

### Primary (HIGH confidence)
- Repo files read this session (line-cited): `README.md:38-60,125-165`, `skills/owasp-security-audit/SKILL.md:1-5,392-410`, `docs/SKILL-STRUCTURE.md`, `references/kubernetes-top10.md:8-19,592-650`, `references/masvs.md:17-90,300-350`, `references/asvs.md:1-40,1225-1289`, `references/owasp-urls.json`, `skills/secure-coding-practices/references/owasp-urls.json`, `scripts/lint_skill_md.py`, `scripts/check_version_drift.py`, `quick_scan.py:140-180`, `k8s-rbac.yaml:1-12`, `.planning/config.json`, phase 6/8/9 REVIEW files, 09-01-PLAN.md.
- OWASP/ASVS pinned commit `2b300716ebbef654788d0a14d6c878cecc70c2e9`: `5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv` and `5.0/mappings/mapping_v5.0.0_to_v4.0.3.yml` (sha256 matched `d92aafd2410526f6e62666cbb12bb4ae170c54de5021fd48bf0f481af955207f`).
- https://raw.githubusercontent.com/OWASP/www-project-kubernetes-top-ten/main/index.md (fetched 2026-11-09); `gh api` releases/tags/commits for that repo.
- https://mas.owasp.org/MASVS/, /MASWE/, /MASWE/MASVS-STORAGE/MASWE-0001/, /Profiles/ (HTTP 200, 2026-11-09).

### Secondary (MEDIUM confidence)
- https://github.com/flannel-io/flannel README (flanneld does not natively enforce Network Policies) [CITED].
- https://kubernetes.io/docs/concepts/services-networking/network-policies/ (NetworkPolicy needs a supporting plugin; a policy without a controller has no effect) [CITED]. Page was truncated at 100,000 of 122,934 characters in the fetch; the quoted sentences were returned verbatim from the read portion.

### Tertiary (LOW confidence)
- none.

## Metadata

**Confidence breakdown:**
- Standard stack: HIGH — stdlib only; sibling scripts read in full.
- Hit inventory: HIGH — every hit read and classified; baseline reproduced with a prototype.
- Architecture/release recipe: HIGH for tree equality and PR #6 state (verified by `git diff` and `gh pr list`); MEDIUM on the exact `git apply` outcome until `--check` is run at ship time.
- Pitfalls: HIGH — the `\b` false-zero and `.git` exclusion issues were reproduced.

**Research date:** 2026-11-09
**Valid until:** 2026-11-23 (the K8s 2025 status and `origin/main` head can move; re-run `git fetch origin` and the K8s index fetch at execution time)
