# Phase 9: MASWE Companion Addition - Research

**Researched:** 2026-10-31
**Domain:** OWASP MAS project documentation facts (MASVS / MASWE / MASTG / MAS Testing Profiles); Markdown + JSON reference-file edit. No code, no packages.
**Confidence:** HIGH. Every fact below was fetched this session from OWASP primary channels (mas.owasp.org, `OWASP/maswe` and `OWASP/masvs` GitHub repos and release API). Items I did not fetch are explicitly tagged `[CITED]` (stated by a fetched page, not independently re-checked) or `[ASSUMED]`.

<user_constraints>
## User Constraints (from CONTEXT.md)

### Locked Decisions

**Section placement & depth**
- **D-01:** The "Related: MASWE" section goes in `masvs.md` **between the `## Structure` table and `## How to apply`**, so the pipeline is explained before the per-group detail and the MASWE ID table sits directly under the MASVS-group table it mirrors.
- **D-02:** Depth is limited to: a short pipeline paragraph (MASVS = control, MASWE = weakness that indicates the control failed, MASTG = test that detects it) + a MASWE edition-verification banner + a 2-row ID table. **No** per-domain weakness counts, **no** new "how to cite MASWE in findings" guidance.
- **D-03:** The MASWE section carries its **own** bold `**Edition verification:**` paragraph in the same style as the top-of-file MASVS banner (version, release date, weakness count / 8 domains, `https://mas.owasp.org/MASWE/` URL, retrieval date). The existing top MASVS 2.1.0 banner (lines ~10-14) and all eight `## MASVS-*` group headers are **not** edited.

**MASWE IDs & sourcing**
- **D-04:** Cite exactly **2** MASWE IDs: one belonging to **MASVS-STORAGE** (ties to the Keychain/Keystore patterns in `vulnerable-patterns.md`) and one from a **different** MASVS group. The researcher picks the specific IDs.
- **D-05:** Each cited ID's number, title, and parent MASVS group must come from **its own per-ID page** (`mas.owasp.org/MASWE/...` or its file in `github.com/OWASP/maswe`), with a retrieval date. If an ID's page can't be fetched, pick a different ID; never cite an ID as "unverified". The research's example IDs (`MASWE-0005`, `MASWE-0066`) have no special status. **Why:** carried-forward rule that confidence labels must match what was actually fetched (v1.0 WR-01).
- **D-06:** **Primary-source Final gate before writing content.** The researcher confirms the v1.0.0 release date, the weakness count, and Final (not beta/RC) status from OWASP's own channels (the mas.owasp.org release announcement and/or the `OWASP/maswe` GitHub `v1.0.0` release/tag). The NowSecure blog may corroborate but must not be the source of record.
- **D-07:** If primary sources contradict the research (`.planning/research/FEATURES.md` §4: 2026-08-17, 78 weaknesses), **the primary source wins**. Write what OWASP states, record the discrepancy in the plan SUMMARY, and amend MASVS-01 / ROADMAP Phase 9 success criterion 1 wording to match.

**Propagation boundary (vs Phase 10)**
- **D-08:** `skills/owasp-security-audit/references/owasp-urls.json` gains a `"MASWE"` entry (title, edition `1.0.0`, URL, retrieval_date, confidence) **and** one key per cited `MASWE-00NN` with its per-ID URL and `"confidence": "verified"`, following the existing `MASVS` / `MASVS-*` entry shape.
- **D-09:** `skills/owasp-security-audit/SKILL.md` reference-file index entry for `references/masvs.md` (~line 389) gets a short "see also MASWE v1.0.0" clause, similar to how the LLM/agentic references point to each other.
- **D-10:** The `README.md` coverage-matrix **OWASP MASVS** row keeps `2.1.0` as the edition; only its Scope/caveat cell gains a MASWE companion note.
- **D-11 (scope exclusions):** The `SKILL.md` frontmatter `description:` and its `docs/SKILL-STRUCTURE.md` verbatim mirror are **not** touched (the description is length-linted and MASWE is a companion resource, not a covered standard). `skills/secure-coding-practices/references/owasp-urls.json` intentionally gets **no** MASWE entry. That divergence is deliberate and Phase 10 must not flag it as drift.

**Existing L1/L2/L3 level framing**
- **D-12:** The researcher verifies whether MASVS v2.x moved verification levels out of the standard into the MAS Testing Profiles (MAS-L1 / MAS-L2 / MAS-R), and whether "L3" ever existed (v1 used L1 / L2 / R). **If confirmed:** reword only the `## Structure` intro paragraph (`masvs.md` ~lines 18-22) so it no longer presents levels as MASVS-native and points to the testing profiles. The ~20 per-group `**L1**` / `**L2**` / `**L3**` subheadings are left untouched (see Deferred).
- **D-13:** **If the researcher finds the current framing is accurate** (MASVS 2.1.0 does define these levels), make **no** level edits and record in RESEARCH.md that the framing was checked and holds.

### Claude's Discretion
- Exact wording of the pipeline paragraph and the README/SKILL.md cross-mention clauses.
- Column set of the 2-row MASWE table, as long as it reads as the same shape as the MASVS-group table (e.g. `MASWE ID | Title | MASVS group`).
- Exact JSON key naming for per-ID entries in `owasp-urls.json` (e.g. `"MASWE-0006"`), consistent with existing keys.

### Deferred Ideas (OUT OF SCOPE)
- **Relabel per-group L1/L2/L3 subheadings in `masvs.md`** to MAS Testing Profile terminology (MAS-L1 / MAS-L2 / MAS-R), removing "L3". About 20 subheadings across all 8 groups. Only relevant if D-12's verification confirms the framing is outdated. Backlog item, not Phase 9 or 10 scope.
- **Unresolved Phase 8 review findings** (`08-REVIEW.md` WR-01..03, IN-01..02) remain open. They're unrelated to this phase and were noted at resume time.
</user_constraints>

<phase_requirements>
## Phase Requirements

| ID | Description | Research Support |
|----|-------------|------------------|
| MASVS-01 | `masvs.md` gets a proper "Related: MASWE" section naming the MASVS➡MASWE➡MASTG pipeline, the v1.0.0 release date, and the 78-weakness/8-domain structure; MASVS stays 2.1.0 | Facts F1-F6 below (all primary-sourced, no discrepancy with FEATURES.md); banner/section draft in Code Examples |
| MASVS-02 | 1-2 illustrative `MASWE-00NN` IDs cross-linked to existing MASVS groups, mirroring the MASVS-group table shape | Verified IDs MASWE-0001 (STORAGE) and MASWE-0026 (NETWORK), per-ID pages fetched (F7, F8) |
</phase_requirements>

## Summary

All three D-06 facts are confirmed from OWASP primary channels, with **no contradiction** of `.planning/research/FEATURES.md` §4: MASWE v1.0.0 was published **2026-08-17**, is a non-pre-release GitHub release described by OWASP as "the first stable release", and contains **78 weaknesses** (`MASWE-0001` to `MASWE-0078`, no gaps) across **8 categories** that are exactly the eight MASVS groups. The MASVS ➡ MASWE ➡ MASTG pipeline wording comes straight from the `OWASP/maswe` README. MASVS itself is still `v2.1.0` (2024-01-18) as the newest GitHub release/tag on 2026-10-31, so the existing banner stays correct.

**One material trap the prior research missed:** v1.0.0 **renumbered every weakness** (the release notes' own words). The example IDs in FEATURES.md (`MASWE-0005`, `MASWE-0066`) were beta-era numbering; any beta ID you recall from training or older blog posts is wrong against v1.0.0. This is why D-05's "fetch each ID's own page" rule matters. Recommended IDs, both fetched from their per-ID pages: **MASWE-0001 "Sensitive Data Stored Unencrypted in Private Storage" (MASVS-STORAGE)** and **MASWE-0026 "Network Traffic Not Encrypted" (MASVS-NETWORK)**.

D-12 is **confirmed**: MASVS v2.0.0 deliberately removed verification levels from the controls and moved them to the MAS Testing Profiles; MASVS v1.x defined exactly L1, L2 and R. "L3" never existed as a MASVS level. So the `## Structure` intro paragraph (current lines 19-22) is outdated and should be reworded per D-12. Note the MAS Profiles set has since grown: L1, L2, R, **P (Baseline Privacy)**, and a specialised EUDIW profile.

**Primary recommendation:** Insert the Related: MASWE section (pipeline paragraph + own Edition-verification banner dated 2026-10-31 + 2-row table for MASWE-0001 / MASWE-0026), reword only the Structure intro for levels, and propagate to `owasp-urls.json`, the SKILL.md index line and the README MASVS row. Do not use any beta-era MASWE ID.

## Discrepancy Report (D-07)

| Item | FEATURES.md §4 | Primary source | Verdict |
|------|---------------|----------------|---------|
| Release date | 2026-08-17 | GitHub release `published_at` `2026-08-17T10:02:28Z`; blog `<time datetime="2026-08-17 00:00:00+00:00">` | **Match.** No ROADMAP/MASVS-01 wording change needed for date. |
| Weakness count | 78 | Release notes: "Consolidation: 119 → 78 weaknesses"; index: MASWE-0001..0078 | **Match.** |
| Domains | 8 | Release notes category table: 8 MASVS categories | **Match.** |
| Final status | "first stable release" | Release notes: "The first stable release of the OWASP Mobile Application Security Weakness Enumeration"; `prerelease: False`, `draft: False` | **Match.** OWASP says "stable", not "Final"; do not write "Final" in the banner, write "stable (first stable release)". |
| Example IDs `MASWE-0005`, `MASWE-0066` | cited as examples | v1.0.0 **renumbered everything** | **Stale as beta IDs.** `MASWE-0066` exists in v1.0.0 but as "Inadequate Permission Management" (MASVS-PRIVACY), which is not what any beta-era source meant. Neither is used by this phase. |
| "NowSecure blog" as source | cited | Not needed | Primary sources suffice. |

**Minor OWASP-side inconsistency (record in SUMMARY, cite 08/17 only):** the GitHub v1.0.0 release notes link to the announcement at both `.../news/2026/08/17/maswe-v100-release/` (HTTP 200, title "MASWE v1.0.0 is Here") and `.../news/2026/08/04/maswe-v100-release/` (**HTTP 404** when fetched 2026-10-31). Use the 08/17 URL if the announcement is cited anywhere. [VERIFIED: curl, 2026-10-31]

**Net effect for the planner:** no amendment to MASVS-01 or ROADMAP Phase 9 success criterion 1 is required by facts. The only amendment worth considering is optional: success criterion 2 / MASVS-02 say "1-2 IDs", which D-04 already narrowed to exactly 2; no wording conflict.

## Architectural Responsibility Map

Not applicable (documentation-only phase; no runtime tiers). Capability ownership: all content lives in the Markdown/JSON reference layer (`skills/owasp-security-audit/references/`), routed by `SKILL.md`.

## Verified Facts (the planner's source of record)

Retrieval date for every row: **2026-10-31**. "Fetched" = I retrieved the raw page/API response this session.

| # | Fact | Verbatim quote | Source (fetched) | Tag |
|---|------|----------------|------------------|-----|
| F1 | v1.0.0 is a published, non-pre-release, non-draft release dated 2026-08-17 | `tag_name v1.0.0`, `draft False`, `prerelease False`, `published_at 2026-08-17T10:02:28Z` | `https://api.github.com/repos/OWASP/maswe/releases/tags/v1.0.0` (html: `https://github.com/OWASP/maswe/releases/tag/v1.0.0`) | [VERIFIED: GitHub release API] |
| F2 | Stable status | "**The first stable release of the OWASP Mobile Application Security Weakness Enumeration**" ... "There are no placeholders and no drafts left in the catalogue." | same release body | [VERIFIED: GitHub release API] |
| F3 | Announcement date and wording | `<time datetime="2026-08-17 00:00:00+00:00" ...>August 17, 2026</time>`; title "MASWE v1.0.0 is Here"; "We just released MASWE v1.0.0 , the first stable release of the Mobile Application Security Weakness Enumeration" | `https://mas.owasp.org/news/2026/08/17/maswe-v100-release/` | [VERIFIED: mas.owasp.org] |
| F4 | 78 weaknesses, 8 categories, ID ranges | "Consolidation: 119 → 78 weaknesses"; "IDs now run `MASWE-0001` through `MASWE-0078` with no gaps". Table: STORAGE 6 (0001-0006), CRYPTO 11 (0007-0017), AUTH 8 (0018-0025), NETWORK 3 (0026-0028), PLATFORM 12 (0029-0040), CODE 10 (0041-0050), RESILIENCE 15 (0051-0065), PRIVACY 13 (0066-0078) (sums to 78) | release body and blog | [VERIFIED: GitHub release API + mas.owasp.org] |
| F5 | Pipeline statement | "It acts as the bridge between the [OWASP Mobile Application Security Verification Standard (MASVS)] and the [OWASP Mobile Application Security Testing Guide (MASTG)]." and "OWASP MASVS ➡ OWASP MASWE ➡ OWASP MASTG" | `https://raw.githubusercontent.com/OWASP/maswe/v1.0.0/README.md` | [VERIFIED: OWASP/maswe README @ v1.0.0] |
| F6 | ID stability and renumbering | "**This release renumbers every weakness** ... This is a one-time event: from v1.0.0 onward, IDs are stable and are never reused, renumbered, or recycled." Also: "future IDs will not necessarily be consecutive." Beta-to-v1 mapping file: `https://github.com/OWASP/maswe/releases/download/v1.0.0/OWASP_MASWE.yaml` (`maswe-beta` key) | release body | [VERIFIED: GitHub release API] |
| F7 | MASWE-0001 | Title `MASWE-0001: Sensitive Data Stored Unencrypted in Private Storage`; page URL path `/MASWE/MASVS-STORAGE/MASWE-0001/`; "MASVS V2: MASVS-STORAGE-1 , MASVS-STORAGE-2 , MASVS-CRYPTO-2"; repo front matter `id: MASWE-0001`, `title: Sensitive Data Stored Unencrypted in Private Storage`, `masvs-v2: [MASVS-STORAGE-1, MASVS-STORAGE-2, MASVS-CRYPTO-2]`, `profiles: [L2]`; repo file `weaknesses/MASVS-STORAGE/MASWE-0001.md` | `https://mas.owasp.org/MASWE/MASVS-STORAGE/MASWE-0001/` (HTTP 200) and `https://raw.githubusercontent.com/OWASP/maswe/v1.0.0/weaknesses/MASVS-STORAGE/MASWE-0001.md` | [VERIFIED: per-ID page + repo file] |
| F8 | MASWE-0026 | Title `MASWE-0026: Network Traffic Not Encrypted`; URL path `/MASWE/MASVS-NETWORK/MASWE-0026/`; "MASVS V2: MASVS-NETWORK-1"; repo front matter `id: MASWE-0026`, `title: Network Traffic Not Encrypted`, `masvs-v2: [MASVS-NETWORK-1]`, `profiles: [L1, L2]`; repo file `weaknesses/MASVS-NETWORK/MASWE-0026.md` | `https://mas.owasp.org/MASWE/MASVS-NETWORK/MASWE-0026/` (HTTP 200) and `https://raw.githubusercontent.com/OWASP/maswe/v1.0.0/weaknesses/MASVS-NETWORK/MASWE-0026.md` | [VERIFIED: per-ID page + repo file] |
| F9 | MASVS is still 2.1.0 | releases list top entry `v2.1.0 v2.1.0 2024-01-18T11:15:29Z False False` (tag, name, published_at, prerelease, draft); tags list `['v2.1.0', 'v2.0.0', ...]` | `https://api.github.com/repos/OWASP/masvs/releases` and `/tags` | [VERIFIED: GitHub API] |
| F10 | MASVS site names MASWE as companion, not a version | "the OWASP MAS project also provides the OWASP Mobile Application Security Testing Guide (MASTG) and the OWASP Mobile Application Security Weakness Enumeration (MASWE) which together are the perfect companion for verifying the controls listed in the OWASP MASVS" | `https://mas.owasp.org/MASVS/` | [VERIFIED: mas.owasp.org] |
| F11 | MASTG does NOT yet have a test for every weakness (pipeline caveat) | "The MASTG does not yet provide dedicated tests for every MASWE." | `https://mas.owasp.org/Profiles/MAS-R/` and `/Profiles/MAS-P/` | [VERIFIED: mas.owasp.org] |
| F12 | MASTG v2.0.0 linked tests to weaknesses | "The MASTG v2.0.0 released in June 2026 shipped with every test linked to a specific MASWE weakness" | blog F3 URL | [CITED: mas.owasp.org/news/2026/08/17/maswe-v100-release/] (I did not independently check the MASTG release; do not put "June 2026" or "v2.0.0" for MASTG in masvs.md) |

### ID choice (D-04 / D-05)

| Role | ID | Title | Parent group | Why this one |
|------|----|-------|--------------|--------------|
| STORAGE (required) | **MASWE-0001** | Sensitive Data Stored Unencrypted in Private Storage | MASVS-STORAGE | First ID in the catalogue; directly anchors the Keychain / EncryptedSharedPreferences patterns (`vulnerable-patterns.md` lines 350 and 364, tagged MASVS-STORAGE). Page's MASVS v2 mapping lists STORAGE-1, STORAGE-2 and also CRYPTO-2, so parent group = STORAGE (per its URL path and OWASP's category block) and the secondary CRYPTO link is a bonus the table need not show. |
| Different group | **MASWE-0026** | Network Traffic Not Encrypted | MASVS-NETWORK | Maps to a single MASVS control (MASVS-NETWORK-1), so the "parent group" cell is unambiguous. Matches `masvs.md` `## MASVS-NETWORK` content ("TLS 1.2+ on all network traffic; no cleartext HTTP", line 178). Avoids the multi-group ambiguity that MASWE-0007 (CRYPTO-1 and CRYPTO-2 only, also single-group, acceptable alternate) or MASWE-0001 itself carry. |

Alternate if the planner wants a CRYPTO row: **MASWE-0007 "Improper Encryption"** (`MASVS-CRYPTO/MASWE-0007/`, fetched, HTTP 200, "MASVS V2: MASVS-CRYPTO-1 , MASVS-CRYPTO-2"). [VERIFIED: per-ID page 2026-10-31]

Per-ID URLs to record (D-08):
- `https://mas.owasp.org/MASWE/MASVS-STORAGE/MASWE-0001/`
- `https://mas.owasp.org/MASWE/MASVS-NETWORK/MASWE-0026/`

## D-12 / D-13 Verdict: Verification levels

**Verdict: D-12 CONFIRMED. Reword the `## Structure` intro; do not touch the per-group `**L1**`/`**L2**`/`**L3**` subheadings or the `## MASVS-RESILIENCE — Anti-Tamper (L3 / R)` header.** (D-13's "no edit" branch does not apply.)

Evidence (all fetched 2026-10-31):

1. **MASVS v1.x defined L1, L2 and R. L3 never existed.** `https://raw.githubusercontent.com/OWASP/masvs/v1.5.0/Document/0x03-Using_the_MASVS.md`: "The MASVS defines two security verification levels (MASVS-L1 and MASVS-L2), as well as a set of reverse engineering resiliency requirements (MASVS-R)." Section headings: "MASVS-L1: Standard Security", "MASVS-L2: Defense-in-Depth", "MASVS-R: Resiliency Against Reverse Engineering and Tampering". `grep -c 'MASVS-L3'` on that file returns `0`. [VERIFIED: OWASP/masvs v1.5.0 raw file]
   - Source of the "L3" confusion (so the planner can word the fix and warn reviewers): the MASTG's *crackme apps* are named "Android UnCrackable L1 / L2 / **L3**" (`MASTG-APP-0003/0004/0005`), which are apps, not MASVS levels. [VERIFIED: nav listing on mas.owasp.org/MASVS/ page]
2. **MASVS v2.0.0 removed levels from the standard and moved them to MAS Profiles.** `https://api.github.com/repos/OWASP/masvs/releases/tags/v2.0.0` (published 2023-04-01), section "Why are there no levels in the new MASVS controls?": "The Levels you already know (L1, L2 and R) will be fully reviewed and backed up with a corrected and well-documented threat model. **Enter MAS Profiles:** We are moving the levels to the MASTG tests so that we can evaluate different situations for the same control". [VERIFIED: GitHub release API]
3. **Current profile set** (`https://mas.owasp.org/Profiles/`, "MAS Testing Profiles"): "Security profiles (L1, L2, R) ... Privacy profile (P)"; pages MAS-L1 "Essential Security", MAS-L2 "Advanced Security", MAS-R "Resilient Security", MAS-P "Baseline Privacy", plus the specialised MAS-EUDIW "EU Digital Identity Wallet". Attacker model: MAS-L1 "Other applications installed on the device are adversaries."; MAS-L2 "The operating system cannot be trusted, and attackers may have physical access to the device."; MAS-R "The user of the device is an attacker, including reverse engineers and cheaters." [VERIFIED: mas.owasp.org/Profiles/]
4. MASVS v2.1.0 itself (F9, the control-group page F10) lists only the eight control groups; no level text is on the MASVS landing page.

**What is wrong with the current text (masvs.md lines 19-22):** "Each has verification levels L1 (baseline), L2 (defense-in-depth for apps handling sensitive data), and — for apps requiring resilience against tampering — L3 / R (resiliency) requirements." Problems: (a) presents levels as MASVS-native in a v2.1.0 file; (b) "L3" is a non-existent level; (c) omits MAS-P despite MASVS-PRIVACY being one of the 8 groups. Recommended reword (planner may adjust wording): MASVS 2.1.0 organizes its controls into 8 groups and does not itself define verification levels; since v2.0.0 those live in the MAS Testing Profiles (MAS-L1 baseline, MAS-L2 defense-in-depth, MAS-R resilience against reverse engineering and tampering, MAS-P baseline privacy), cited with `https://mas.owasp.org/Profiles/`. Keep prose wrapped at ~70-80 columns. The per-group `**L1**/**L2**/**L3**` subheadings remain as informal tiering (Deferred). Consider one clause noting they are this skill's own checklist tiers, not MASVS-native labels, so the Structure intro and subheadings do not contradict each other (planner discretion; D-12 only mandates the intro reword).

## Standard Stack

None. No packages are installed. Tooling is `grep`, `python3 -I` (JSON validity), and the repo's existing `scripts/lint_skill_md.py` / `scripts/check_version_drift.py`. Package Legitimacy Audit: not applicable (no external packages).

## Architecture Patterns

### Edit flow

```
OWASP primary sources (verified here)
        |
        v
masvs.md  --- insert "## Related: MASWE" between ## Structure table and ## How to apply (D-01)
   |   \--- reword ## Structure intro only (D-12); banner lines 11-15 and 8 group headers untouched
   |
   +--> owasp-urls.json  : add "MASWE" + "MASWE-0001" + "MASWE-0026" next to MASVS block (D-08)
   +--> SKILL.md ~line 389 : "see also MASWE v1.0.0" clause in references/masvs.md index entry (D-09)
   +--> README.md line 42  : MASVS row keeps "2.1.0"; Scope cell gains MASWE note (D-10)
```

### Pattern: native-looking section (same shape as the file's existing blocks)

Existing banner style [VERIFIED: skills/owasp-security-audit/references/masvs.md:11-15]:

```
**Edition verification:** MASVS 2.1.0 confirmed current — GitHub release tag
`v2.1.0`, published 2024-01-18, added the MASVS-PRIVACY category.
Source: <https://mas.owasp.org/MASVS/> (also see
<https://github.com/OWASP/masvs/releases/tag/v2.1.0>). Retrieved 2026-07-22.
No newer tag found.
```

Existing table shape [VERIFIED: masvs.md:24-33], fixed-width columns, first rows:

```
| Code         | Group             | Focus                                    |
| ------------ | ----------------- | ---------------------------------------- |
| MASVS-STORAGE | Storage          | Data at rest, backups, IPC leakage       |
```

Draft section (wording is Claude's discretion; every value below is from the Verified Facts table). Insert after the table (line 33) and before `## How to apply` (line 35):

```markdown
## Related: MASWE

MASVS controls are deliberately abstract. OWASP's companion project
**MASWE** (Mobile Application Security Weakness Enumeration) sits
between the standard and the tests: MASVS ➡ MASWE ➡ MASTG. A MASVS
control states what must hold, a MASWE weakness describes the
platform-agnostic flaw that indicates the control failed, and a MASTG
test is the platform-specific check that detects it. MASTG does not yet
have a dedicated test for every weakness. MASWE is a separate project
with its own versioning, not a new edition of MASVS.

**Edition verification:** MASWE v1.0.0 — the first stable release, GitHub
release tag `v1.0.0`, published 2026-08-17 — defines 78 weaknesses
(`MASWE-0001`–`MASWE-0078`) across the same 8 MASVS groups. Source:
<https://mas.owasp.org/MASWE/> (also see
<https://github.com/OWASP/maswe/releases/tag/v1.0.0>). Retrieved
2026-10-31. IDs were renumbered once at v1.0.0 and are stable from
there on; beta-era IDs no longer apply.

| MASWE ID   | Title                                          | MASVS group   |
| ---------- | ---------------------------------------------- | ------------- |
| MASWE-0001 | Sensitive Data Stored Unencrypted in Private Storage | MASVS-STORAGE |
| MASWE-0026 | Network Traffic Not Encrypted                  | MASVS-NETWORK |
```

Planner notes on the draft:
- Do NOT write "Final" for MASWE; OWASP's word is "stable". The Agentic reference uses "Final" for a different project; keep each project's own vocabulary.
- The "IDs were renumbered once... beta-era IDs no longer apply" sentence slightly exceeds D-02's minimum depth. It is one clause, not "how to cite" guidance, and it prevents the most likely real-world error (auditors citing beta IDs). Recommended to keep; the planner may drop it if strictly honoring D-02.
- The "MASTG does not yet have a dedicated test for every weakness" sentence is backed by F11. Keep it, because the unqualified "MASWE bridges to MASTG tests" claim would be overstated.
- Pad table columns to fixed width; widen the Title column (the longest title is 52 characters) and keep the `|` rule line the same width. Lines in the table may exceed 80 columns; the existing MASVS table is ~58. Alternative: shorten column set (e.g. drop padding) is discretionary, but fixed-width alignment is what makes it "native".
- Keep the heading text exactly `Related: MASWE` (success criterion 1; grep-checked).

### owasp-urls.json shape

Existing shapes [VERIFIED: owasp-urls.json:76-84]:
`"MASVS": {"title": "Mobile Application Security Verification Standard", "edition": "2.1.0", "url": "https://mas.owasp.org/MASVS/", "retrieval_date": "2026-07-22", "confidence": "verified"},`
`"MASVS-STORAGE": {"title": "Storage", "url": "https://mas.owasp.org/MASVS/", "confidence": "index-fallback"},`
The file is valid JSON today (`json.load` OK) and the last key `MASVS-PRIVACY` (line 84) has no trailing comma, so inserting after it requires adding a comma to line 84. Recommended additions (single-line style to match):

```json
  "MASWE": {"title": "Mobile Application Security Weakness Enumeration", "edition": "1.0.0", "url": "https://mas.owasp.org/MASWE/", "retrieval_date": "2026-10-31", "confidence": "verified"},
  "MASWE-0001": {"title": "Sensitive Data Stored Unencrypted in Private Storage", "url": "https://mas.owasp.org/MASWE/MASVS-STORAGE/MASWE-0001/", "retrieval_date": "2026-10-31", "confidence": "verified"},
  "MASWE-0026": {"title": "Network Traffic Not Encrypted", "url": "https://mas.owasp.org/MASWE/MASVS-NETWORK/MASWE-0026/", "retrieval_date": "2026-10-31", "confidence": "verified"}
```

Optional: add `"maswe": "https://mas.owasp.org/MASWE/"` to `_meta._indexes` (line ~13 holds `"masvs"`; it is the last key, so add a comma). Not required by D-08.

### Anti-Patterns to Avoid
- **Using a beta ID** (e.g. `MASWE-0005`, or the beta `MASWE-0118`): wrong against v1.0.0. Only cite IDs whose per-ID page was fetched.
- **Putting a MASWE version string in the top banner** (lines 11-15) or in any `## MASVS-*` header: fails success criterion 3.
- **Editing `## MASVS-RESILIENCE — Anti-Tamper (L3 / R)`** (line 272) to fix "L3": it is a group header; criterion 3 requires all eight `## MASVS-*` headers unchanged. L3 cleanup there is Deferred.
- **Adding MASWE to `skills/secure-coding-practices/references/owasp-urls.json`** or to the SKILL.md frontmatter / `docs/SKILL-STRUCTURE.md` (D-11).
- **Presenting MASWE as MASVS 2.2 / "MASVS 3"**: it is a sibling project.

## Don't Hand-Roll

| Problem | Don't Build | Use Instead | Why |
|---------|-------------|-------------|-----|
| Per-ID title/group verification | Memory or the FEATURES.md example IDs | Fetch `https://mas.owasp.org/MASWE/<MASVS-GROUP>/<ID>/` or the raw file at `OWASP/maswe@v1.0.0/weaknesses/<MASVS-GROUP>/<ID>.md` | v1.0.0 renumbered every ID |
| Beta-to-v1 mapping | Guessing | `https://github.com/OWASP/maswe/releases/download/v1.0.0/OWASP_MASWE.yaml` (`maswe-beta` key) | Only needed if a beta ID is ever encountered; not needed for this phase |
| Edition drift checking for MASWE | Extending `check_version_drift.py` | A grep recipe (Validation Architecture) | The script ignores OWASP edition strings by design (CONTEXT) |

## Common Pitfalls

### Pitfall 1: Beta-era ID numbering
**What goes wrong:** An ID such as `MASWE-0005` cited from the prior research or from 2024-2025 blog posts points at a different (or consolidated-away) weakness.
**Why:** v1.0.0 renumbered all 78 weaknesses ("72 renamed and rescoped, 47 absorbed, 6 new").
**Avoid:** Only the two IDs verified in F7/F8. Executor re-fetches both URLs and compares title strings before commit if more than a day passes.
**Warning sign:** Title in `masvs.md` differs from the page `<title>`.

### Pitfall 2: Banner collision
**What goes wrong:** A second `**Edition verification:**` paragraph confuses greps keyed on that phrase, or the MASWE version leaks into the MASVS banner.
**Avoid:** The file will legitimately have **two** `**Edition verification:**` lines after this phase (D-03). Success-criterion greps must target line ranges / the string `MASVS 2.1.0` rather than counting the phrase.

### Pitfall 3: Fixing "L3" in the wrong place
**What goes wrong:** Removing "L3" from the line-272 group header or the per-group subheadings breaks criterion 3 or exceeds scope.
**Avoid:** Reword only the Structure intro paragraph (D-12). `grep -c '^\*\*L3\*\*'` is currently 4 and `L3` appears at lines 22, 121, 185, 256, 272, 316; after the phase only line 22's occurrence should be gone (the others stay, Deferred).

### Pitfall 4: Over-claiming the pipeline
**What goes wrong:** Stating that every MASWE has a MASTG test. OWASP says it does not yet (F11).
**Avoid:** Use the qualified sentence in the draft.

### Pitfall 5: Line-wrap / style drift
Reference files wrap at ~70-80 columns. Prose lines in the new section and the reworded intro should stay within that. [VERIFIED: masvs.md currently has 1 line >80 columns.] Table rows may be wider.

### Pitfall 6: JSON comma
`owasp-urls.json` line 84 currently ends without a comma; inserting entries after it needs the comma added or `json.load` fails. Validate with `python3 -I -c "import json;json.load(open(...))"`.

## Code Examples

See the draft section and JSON snippets above (all values from the Verified Facts table).

### Draft SKILL.md index clause (D-09)
Current text [VERIFIED: SKILL.md:389-391]: "- `references/masvs.md` — OWASP MASVS v2.1.0: mobile controls across eight groups (Storage, Crypto, Auth, Network, Platform, Code, Resilience, Privacy)." Suggested ending: "... Resilience, Privacy). See also the Related: MASWE section (MASWE v1.0.0, companion weakness catalogue)." SKILL.md body is 417 lines (lint limit guidance 500) and `lint_skill_md.py` currently passes, so a clause or one extra line is safe. Do not touch the `description:` frontmatter (D-11).

### Draft README clause (D-10)
Current row [VERIFIED: README.md:42]: `| **OWASP MASVS** | 2.1.0 — [source](https://mas.owasp.org/MASVS/), retrieved 2026-07-22 | Mobile app security controls (iOS / Android) |`. Keep `2.1.0` and the first-cell retrieval date; change only the Scope cell, e.g. "Mobile app security controls (iOS / Android); companion MASWE v1.0.0 weakness catalogue noted in the reference". Model: the Agentic row's "tracked as its own standard, distinct from the LLM Top 10 row above".

## State of the Art

| Old | Current | When | Impact |
|-----|---------|------|--------|
| MASWE beta (119 entries, 89 of them placeholders, unstable IDs) | MASWE v1.0.0 (78 fully written, stable IDs) | 2026-08-17 | Beta IDs obsolete; cite only v1.0.0 IDs. Beta placeholder count (89 of 119) is from the blog [CITED] |
| MASVS v1 levels L1/L2/R in the standard | Levels moved to MAS Testing Profiles (MAS-L1, MAS-L2, MAS-R, MAS-P, MAS-EUDIW) | MASVS v2.0.0, 2023-04-01 | Structure intro in `masvs.md` is outdated |
| MASVS latest | still v2.1.0 | 2024-01-18 | Banner stays |

**Deprecated/outdated:** the "L3" notion in `masvs.md` (never a MASVS level).

## Runtime State Inventory

Not a rename/refactor/migration phase. None.

## Assumptions Log

| # | Claim | Section | Risk if Wrong |
|---|-------|---------|---------------|
| A1 | The OWASP per-ID web pages and the raw GitHub files will keep the same titles for MASWE-0001 / MASWE-0026 (OWASP states IDs are never reused or renumbered; titles could still be edited in a point release) | Verified Facts | Title in `masvs.md` drifts from OWASP wording; low risk, executor re-fetches before commit |
| A2 | Reviewers prefer keeping the one-clause "beta IDs no longer apply" note despite D-02's depth limit | Draft section | Planner/discuss may drop it; no accuracy impact |

All other claims in this document are `[VERIFIED]` or `[CITED]` as tagged.

## Open Questions (RESOLVED)

1. **Keep or drop the "beta IDs no longer apply" clause?** What we know: it is accurate (F6) and protects readers. What is unclear: whether it breaches D-02's "limited depth". Recommendation: keep as a single clause; flag in plan so the user can strike it.
   - **RESOLVED (2026-10-31): KEEP.** The MASWE banner keeps exactly one clause: "IDs were renumbered once at v1.0.0 and are stable from there on; beta-era IDs no longer apply." It is an edition fact (F6), not how-to-cite guidance, so it stays within D-02. Implemented in `09-01-PLAN.md` Task 1 Step A, paragraph 2. It is recorded in that plan's `flagged_assumptions`, so the user can strike it.
2. **Should the Structure-intro reword also mention that the per-group L1/L2/L3 subheadings are this skill's informal tiers?** D-12 forbids touching the subheadings but not explaining them. Recommendation: one clause in the intro; leave full relabelling Deferred.
   - **RESOLVED (2026-10-31): ADD one clause.** The reworded Structure intro ends: "The tier subheadings in the group sections below are this skill's own review-depth checklist, not MASVS-defined levels." The clause does not name the tier labels. The subheadings and the MASVS-RESILIENCE header stay byte-identical, and relabelling stays Deferred (D-12). Implemented in `09-01-PLAN.md` Task 3. It is recorded in that plan's `flagged_assumptions`.

## Environment Availability

| Dependency | Required By | Available | Version | Fallback |
|------------|------------|-----------|---------|----------|
| python3 | JSON validity check, lint/drift scripts | ✓ | 3.x (used with `-I` this session) | none needed |
| curl / network to mas.owasp.org, github.com, api.github.com | Executor re-verification of the two IDs before commit | ✓ (all returned HTTP 200 on 2026-10-31) | — | WebFetch |

No blocking dependencies.

## Validation Architecture

Nyquist validation is enabled (`workflow.nyquist_validation: true`). Framework: none needed beyond grep and the existing repo scripts. No test files to create (Wave 0 gaps: none).

### Test Framework
| Property | Value |
|----------|-------|
| Framework | grep + `python3 -I` + existing `scripts/lint_skill_md.py` and `scripts/check_version_drift.py` |
| Config file | none |
| Quick run command | the grep recipes below (each < 1s) |
| Full suite command | recipes below + `python3 -I scripts/lint_skill_md.py --format text skills/owasp-security-audit/SKILL.md` + `python3 -I scripts/check_version_drift.py --format text` |

Let `M=skills/owasp-security-audit/references/masvs.md` (run from repo root).

### Phase Requirements -> Test Map
| Req / Criterion | Behavior | Test Type | Automated Command (expect) | File Exists? |
|-----------------|----------|-----------|----------------------------|--------------|
| MASVS-01 / SC1 | Section heading present, exactly once | grep | `grep -c '^## Related: MASWE$' $M` (expect `1`) | masvs.md exists |
| MASVS-01 / SC1 | Section sits between `## Structure` and `## How to apply` | grep line order | `grep -n '^## Structure$\|^## Related: MASWE$\|^## How to apply$' $M` (expect three lines in that numeric order) | yes |
| MASVS-01 / SC1 | Pipeline named | grep | `grep -c 'MASVS ➡ MASWE ➡ MASTG' $M` (expect `>=1`) | yes |
| MASVS-01 / SC1 | Release date, version, counts, URL, retrieval date | grep | `grep -c '2026-08-17' $M` (>=1); `grep -c 'v1.0.0' $M` (>=1); `grep -c '78 weaknesses' $M` (>=1); `grep -c '8 MASVS groups\|8 groups\|eight' $M` (>=1); `grep -c 'https://mas.owasp.org/MASWE/' $M` (>=1); `grep -c 'Retrieved' $M` (expect `2`: MASVS banner + MASWE banner) | yes |
| MASVS-01 / SC1 | MASWE has its own banner | grep | `grep -c '^\*\*Edition verification:\*\*' $M` (expect `2`) | yes |
| MASVS-02 / SC2 | Two verified IDs in a table row, with parent group | grep | `grep -n '^| MASWE-0001 .*MASVS-STORAGE' $M` and `grep -n '^| MASWE-0026 .*MASVS-NETWORK' $M` (each expect 1 hit); `grep -c '^| MASWE-00' $M` (expect `2`) | yes |
| MASVS-02 / SC2 | Table header shape matches the MASVS table | grep | `grep -n '^| MASWE ID ' $M` (1 hit) and `grep -A1 '^| MASWE ID ' $M \| tail -1 \| grep -c '^| -'` (expect `1`) | yes |
| MASVS-02 / SC2 | Titles are exact OWASP strings | grep | `grep -c 'Sensitive Data Stored Unencrypted in Private Storage' $M` (>=1); `grep -c 'Network Traffic Not Encrypted' $M` (>=1) | yes |
| SC3 | MASVS banner unchanged, still 2.1.0 / 2024-01-18 | grep | `sed -n '11,15p' $M \| grep -c 'MASVS 2.1.0 confirmed current'` (expect `1`); `sed -n '11,15p' $M \| grep -c '2024-01-18'` (expect `1`); `sed -n '8,16p' $M \| grep -ci 'MASWE'` (expect `0`; adjust range if lines shift, but the top banner is above `## Structure`) | yes |
| SC3 | No MASWE version string inside the MASVS banner region | grep | `awk '/^## Structure/{exit} {print}' $M \| grep -ci 'MASWE'` (expect `0`) | yes |
| SC3 | All eight MASVS group headers byte-identical | grep | `grep -n '^## MASVS-' $M` must equal the baseline below | yes |
| D-12 | "L3" removed from the Structure intro only | grep | `awk '/^## Structure/{f=1} /^\| Code/{f=0} f' $M \| grep -c 'L3'` (expect `0`); `grep -c '^\*\*L3\*\*' $M` (expect `4`, unchanged); `grep -c 'MAS Testing Profiles\|MAS-L1' $M` (>=1) | yes |
| D-08 | JSON valid, entries present with verified confidence | python | `python3 -I -c "import json;d=json.load(open('skills/owasp-security-audit/references/owasp-urls.json'));assert d['MASWE']['edition']=='1.0.0';assert d['MASWE-0001']['confidence']=='verified';assert d['MASWE-0026']['confidence']=='verified';assert d['MASVS']['edition']=='2.1.0';print('ok')"` (expect `ok`) | yes |
| D-08 | Per-ID URLs match fetched pages | grep | `grep -c 'mas.owasp.org/MASWE/MASVS-STORAGE/MASWE-0001/' skills/owasp-security-audit/references/owasp-urls.json` (expect `1`); same for `MASVS-NETWORK/MASWE-0026/` | yes |
| D-09 | SKILL.md index mentions MASWE, frontmatter untouched | grep | `sed -n '385,400p' skills/owasp-security-audit/SKILL.md \| grep -c MASWE` (>=1); `sed -n '1,5p' skills/owasp-security-audit/SKILL.md \| grep -ci 'MASWE'` (expect `0`) | yes |
| D-10 | README MASVS row keeps 2.1.0 and gains MASWE | grep | `grep '^| \*\*OWASP MASVS\*\*' README.md \| grep -c '2.1.0'` (expect `1`); `grep '^| \*\*OWASP MASVS\*\*' README.md \| grep -c MASWE` (expect `1`) | yes |
| D-11 | Excluded files untouched | git | `git diff --stat -- docs/SKILL-STRUCTURE.md skills/secure-coding-practices/` (expect empty) | yes |
| Repo health | Lint and drift scripts still pass | script | `python3 -I scripts/lint_skill_md.py --format text skills/owasp-security-audit/SKILL.md` (RESULT: PASS); `python3 -I scripts/check_version_drift.py --format text` (RESULT: PASS) | yes |
| Accuracy | ID titles still match OWASP on the day of commit | manual-ish | `curl -sL https://mas.owasp.org/MASWE/MASVS-STORAGE/MASWE-0001/ \| grep -o '<title>[^<]*'` and same for 0026 (expect the titles above) | n/a |

**Baseline of the eight group headers (must be byte-identical after the phase)** [VERIFIED: grep this session, masvs.md pre-change]:
```
45:## MASVS-STORAGE — Data at Rest
107:## MASVS-CRYPTO — Cryptography
134:## MASVS-AUTH — Authentication
175:## MASVS-NETWORK — Transport Security
216:## MASVS-PLATFORM — OS Integration
246:## MASVS-CODE — Code & Dependency Hygiene
272:## MASVS-RESILIENCE — Anti-Tamper (L3 / R)
306:## MASVS-PRIVACY — Privacy
```
(Line numbers will shift after insertion; compare the header text. Capture with `grep '^## MASVS-' $M` before editing and `diff` afterward. Note: `## Related: MASWE` does not start with `## MASVS-`, so the count stays 8.)

### Sampling Rate
- **Per task commit:** the grep rows for the file touched by that task.
- **Per wave merge:** all rows above.
- **Phase gate:** all rows green before `/gsd-verify-work`.

### Wave 0 Gaps
None. Existing grep/Python/script tooling covers all requirements. The executor should capture `grep '^## MASVS-' $M` and `sed -n '11,15p' $M` to the scratchpad before any edit to diff against.

## Security Domain

`security_enforcement` is true (absent/true), ASVS level 1. This phase edits static reference Markdown/JSON only; no runtime code, input handling, auth or crypto.

| ASVS Category | Applies | Control |
|---------------|---------|---------|
| V2/V3/V4/V6 | no | no runtime surface |
| V5 Input Validation | no | no user input processed |
| V14 / content integrity | yes (documentation integrity) | Primary-source verification of every cited ID/URL/date; JSON validity check; no secrets involved |

| Threat | STRIDE | Mitigation |
|--------|--------|------------|
| Citing a wrong/obsolete MASWE ID in a public security reference (misinformation) | Tampering/Repudiation | Per-ID page fetch + exact-title grep + re-fetch before commit |
| Link rot / mistaken announcement URL (08/04 is a 404) | — | Cite `https://mas.owasp.org/MASWE/` and the `OWASP/maswe` v1.0.0 release URL; use the 08/17 announcement URL only |
| Licence | — | OWASP MASWE is CC BY-SA 4.0 per its README badge; only short factual titles and a table are reproduced (same posture as the repo's existing OWASP content) |

## Project Constraints (from CLAUDE.md)

- **Accuracy:** every OWASP version/category/ID verified against official OWASP sources (satisfied: primary sources only).
- **Format:** Agent Skills spec; SKILL.md body guidance <= 500 lines (currently 417), frontmatter description length-linted (do not edit; D-11).
- **Markdown-first, no heavy runtime deps; preserve existing content.**
- Doc conventions: reference files wrap at ~70-80 columns; `**Edition verification:**` banner style; fixed-width Markdown tables.
- GSD workflow enforcement: edits happen through a GSD execute command, not directly.
- Project memory: v1.0 shipped via a squashed content-only branch; local `main` is intentionally divergent from public `origin/main`. Never push or tag local `main` from this phase. Also, `gsd state.planned-phase` silently no-ops here, so reconcile `STATE.md` by hand after plan/execute.

## Sources

### Primary (HIGH confidence, fetched 2026-10-31)
- `https://api.github.com/repos/OWASP/maswe/releases/tags/v1.0.0` (release metadata and notes)
- `https://mas.owasp.org/news/2026/08/17/maswe-v100-release/` (announcement; 200)
- `https://mas.owasp.org/news/2026/08/04/maswe-v100-release/` (404, linked from release notes)
- `https://mas.owasp.org/MASWE/` (index) and per-ID pages `.../MASVS-STORAGE/MASWE-0001/`, `.../MASVS-NETWORK/MASWE-0026/`, `.../MASVS-CRYPTO/MASWE-0007/`
- `https://raw.githubusercontent.com/OWASP/maswe/v1.0.0/README.md`, `.../weaknesses/MASVS-STORAGE/MASWE-0001.md`, `.../weaknesses/MASVS-NETWORK/MASWE-0026.md`
- `https://mas.owasp.org/MASVS/`; `https://api.github.com/repos/OWASP/masvs/releases` and `/tags`; v2.0.0 release notes; `https://raw.githubusercontent.com/OWASP/masvs/v1.5.0/Document/0x03-Using_the_MASVS.md`
- `https://mas.owasp.org/Profiles/`, `/Profiles/Using-MAS-Profiles/`, `/Profiles/MAS-R/`, `/Profiles/MAS-P/`

### Secondary / Tertiary
- None used. NowSecure blog deliberately not consulted (D-06).

## Metadata

**Confidence breakdown:**
- MASWE release facts (date, count, stable, domains): HIGH, two independent OWASP channels agree.
- ID choice: HIGH, per-ID pages and repo files fetched and agree on title/group.
- Level-framing verdict: HIGH, MASVS v1.5.0 doc, v2.0.0 release notes and live Profiles pages agree.
- Local file shapes/line numbers: HIGH, read this session; line numbers shift after edits.

**Research date:** 2026-10-31
**Valid until:** 2026-11-30 for MASWE facts (a v1.0.x/v1.1 release would change the banner; re-check `https://api.github.com/repos/OWASP/maswe/releases` at execution time).
