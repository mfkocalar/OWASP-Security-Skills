# Phase 9: MASWE Companion Addition - Pattern Map

**Mapped:** 2026-10-31
**Files analyzed:** 4 modified (0 new)
**Analogs found:** 4 / 4 (all in-file or same-file-type; all git-tracked)

All edits are to tracked files. No new files. Paths verified with `git ls-files`.

## File Classification

| Modified File | Role | Data Flow | Closest Analog | Match Quality |
|---------------|------|-----------|----------------|---------------|
| `skills/owasp-security-audit/references/masvs.md` (new `## Related: MASWE` section + Structure intro reword) | reference doc | static lookup | same file: MASVS banner (lines 11-15) and group table (lines 24-33) | exact (in-file) |
| `skills/owasp-security-audit/references/owasp-urls.json` (add `MASWE`, `MASWE-0001`, `MASWE-0026`) | config / URL index | static lookup | same file: `MASVS` entry (line 77) | exact |
| `skills/owasp-security-audit/SKILL.md` (index clause ~line 389) | reference-index entry | static lookup | `references/agentic.md` and `references/llm.md` index entries (lines 395-402) | role-match |
| `README.md` (MASVS row, line 42, Scope cell) | doc table row | static lookup | Agentic row (line 46) | role-match |

## Pattern Assignments

### `masvs.md` - banner for the MASWE section

**Analog:** `masvs.md` lines 11-15 (top MASVS banner). Do NOT edit it.

```
**Edition verification:** MASVS 2.1.0 confirmed current — GitHub release tag
`v2.1.0`, published 2024-01-18, added the MASVS-PRIVACY category.
Source: <https://mas.owasp.org/MASVS/> (also see
<https://github.com/OWASP/masvs/releases/tag/v2.1.0>). Retrieved 2026-07-22.
No newer tag found.
```

Copy: bold `**Edition verification:**` lead, release tag in backticks, ISO date, `Source: <url>` angle-bracket autolinks, `Retrieved YYYY-MM-DD.`, hard wrap at about 70-80 columns. Use "stable" (OWASP's word), not "Final". Use the RESEARCH.md draft (lines 169-193), with Retrieved 2026-10-31.

### `masvs.md` - MASWE ID table

**Analog:** `masvs.md` lines 24-33 (fixed-width pipe table)

```
| Code         | Group             | Focus                                    |
| ------------ | ----------------- | ---------------------------------------- |
| MASVS-STORAGE | Storage          | Data at rest, backups, IPC leakage       |
```

Apply as `| MASWE ID | Title | MASVS group |`, a padded rule row, and exactly two rows: `MASWE-0001` / Sensitive Data Stored Unencrypted in Private Storage / MASVS-STORAGE, and `MASWE-0026` / Network Traffic Not Encrypted / MASVS-NETWORK. Rows must start with `| MASWE-00` (the validation greps depend on this). Widen the Title column to fit 52 characters.

### `masvs.md` - placement and Structure intro reword

**Insert point:** after the table's last row (line 33, `MASVS-PRIVACY`), blank line, then `## Related: MASWE`, then the existing `## How to apply` (line 35).

**Reword only** lines 19-22 (current text below). Per RESEARCH.md D-12 verdict, levels are not MASVS-native in v2.x and "L3" never existed:

```
MASVS organizes requirements into **8 control groups**. Each has
verification levels L1 (baseline), L2 (defense-in-depth for apps
handling sensitive data), and — for apps requiring resilience against
tampering — L3 / R (resiliency) requirements.
```

Keep the `**8 control groups**` phrase and the 70-80 column wrap. Point to the MAS Testing Profiles (`https://mas.owasp.org/Profiles/`) and name MAS-L1, MAS-L2, MAS-R, MAS-P. Optionally add a clause saying the per-group L1/L2/L3 subheadings are this skill's informal tiers.

Do not touch: lines 11-15, the eight `## MASVS-*` headers (including `## MASVS-RESILIENCE — Anti-Tamper (L3 / R)`), or the `**L1**/**L2**/**L3**` subheadings.

### `owasp-urls.json`

**Analog:** lines 77-85

```json
  "MASVS": {"title": "Mobile Application Security Verification Standard", "edition": "2.1.0", "url": "https://mas.owasp.org/MASVS/", "retrieval_date": "2026-07-22", "confidence": "verified"},
  ...
  "MASVS-PRIVACY": {"title": "Privacy", "url": "https://mas.owasp.org/MASVS/", "confidence": "index-fallback"}
}
```

Pattern: one flat top-level key per entry, single-line objects, 2-space indent. `MASVS-PRIVACY` is the last key and has **no trailing comma**, so add a comma to it before appending. Append `MASWE`, `MASWE-0001` and `MASWE-0026` using the RESEARCH.md lines 210-212 values, with `"confidence": "verified"` and `retrieval_date` 2026-10-31. The last new entry has no trailing comma. Per-ID entries carry `title`, `url`, `retrieval_date` and `confidence`. Only `MASWE` carries `edition`.

Optional: `_meta._indexes` (lines 10-13) ends with `"masvs": "https://mas.owasp.org/MASVS/"` and no trailing comma. A `"maswe"` key could be added there with a comma. D-08 does not require it.

Validate: `python3 -I -c "import json;json.load(open('skills/owasp-security-audit/references/owasp-urls.json'))"`.

### `SKILL.md` index entry

**Analog:** the cross-mentioning index entries, lines 395-402. Current target entry (lines 389-391):

```
- `references/masvs.md` — OWASP MASVS v2.1.0: mobile controls across
  eight groups (Storage, Crypto, Auth, Network, Platform, Code,
  Resilience, Privacy).
```

Style: a `- \`references/x.md\` — ...` bullet, hard-wrapped at about 70 columns with a 2-space continuation indent. Append a short clause to the same bullet, for example "See also the Related: MASWE section (MASWE v1.0.0, companion weakness catalogue)." Keep the body under 500 lines (currently 417). Do NOT touch the frontmatter `description:` or `docs/SKILL-STRUCTURE.md` (D-11).

### `README.md` MASVS row

**Analog:** the Agentic row (line 46), which uses the companion phrasing "tracked as its own standard, distinct from the LLM Top 10 row above".

Current row (line 42):

```
| **OWASP MASVS** | 2.1.0 — [source](https://mas.owasp.org/MASVS/), retrieved 2026-07-22 | Mobile app security controls (iOS / Android) |
```

Change only the third (Scope) cell. Keep `2.1.0` and the retrieval date in the second cell. Example: "Mobile app security controls (iOS / Android); companion MASWE v1.0.0 weakness catalogue noted in the reference, tracked separately from the MASVS edition".

## Shared Patterns

### Primary-source verification
**Source:** RESEARCH.md Verified Facts F1-F8.
**Apply to:** all four files. Every value (v1.0.0, 2026-08-17, 78 weaknesses, 8 groups, ID titles, URLs) comes from RESEARCH.md. Re-fetch the two per-ID pages before commit, and use only IDs whose page was fetched. Do not use beta-era IDs (e.g. `MASWE-0005`).

### Vocabulary
**Apply to:** masvs.md, SKILL.md, README.md. Write MASWE as a "companion" or sibling project, never as a MASVS version. Say "stable", not "Final". Qualify the pipeline: MASTG does not yet have a dedicated test for every weakness.

### Scope exclusions (D-11)
**Apply to:** the whole phase. Do not edit `docs/SKILL-STRUCTURE.md`, the SKILL.md frontmatter, or `skills/secure-coding-practices/`. Check with `git diff --stat -- docs/SKILL-STRUCTURE.md skills/secure-coding-practices/` (expect empty).

### Snapshot-before-edit
Before editing `masvs.md`, save `grep '^## MASVS-' <file>` and `sed -n '11,15p' <file>` to the scratchpad and diff afterward. This proves that the eight group headers and the MASVS banner are unchanged.

## No Analog Found

None. All edits mirror shapes already in the same files.

## Metadata

**Analog search scope:** `skills/owasp-security-audit/references/`, `skills/owasp-security-audit/SKILL.md`, `README.md`
**Files scanned:** 4 (plus CONTEXT.md and RESEARCH.md)
**Pattern extraction date:** 2026-10-31
