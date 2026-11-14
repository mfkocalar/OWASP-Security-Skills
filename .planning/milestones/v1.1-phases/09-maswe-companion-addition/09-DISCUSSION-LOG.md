# Phase 9: MASWE Companion Addition - Discussion Log

> **Audit trail only.** Do not use as input to planning, research, or execution agents.
> Decisions are captured in CONTEXT.md — this log preserves the alternatives considered.

**Date:** 2026-10-31
**Phase:** 09-maswe-companion-addition
**Areas discussed:** Section placement & depth, Which MASWE IDs + sourcing, Propagation boundary vs Phase 10, Existing L1/L2/L3 labels

---

## Section placement & depth

| Option | Description | Selected |
|--------|-------------|----------|
| After Structure table | Between the 8-group table and "How to apply"; MASWE table adjacent to the table it mirrors | ✓ |
| End of file | Appendix after MASVS-PRIVACY, like the K8s/LLM crosswalks | |
| Inside "How to apply" | Framed as workflow guidance | |

| Option | Description | Selected |
|--------|-------------|----------|
| Pipeline + facts + ID table | Exactly what MASVS-01/02 ask for | ✓ |
| Add per-domain counts | Extra verified counts per group; more fabrication risk | |
| Add "how to cite in findings" | Behavioural guidance; borders on new capability | |

| Option | Description | Selected |
|--------|-------------|----------|
| Same style, separate banner | Own Edition verification line; top MASVS banner untouched | ✓ |
| Merge into top banner | Risks blurring the MASVS edition | |

**User's choice:** All recommended options.

---

## Which MASWE IDs + sourcing

| Option | Description | Selected |
|--------|-------------|----------|
| 2 IDs: STORAGE + one other | Researcher picks; shows more than one group | ✓ |
| 1 ID: STORAGE only | Minimum for MASVS-02 | |
| Use research's example IDs | MASWE-0005 / MASWE-0066, unconfirmed groups | |

| Option | Description | Selected |
|--------|-------------|----------|
| Per-ID page or don't cite | Unfetchable ID → choose another | ✓ |
| Per-ID page, else mark unverified | Allow labeled unverified IDs | |

| Option | Description | Selected |
|--------|-------------|----------|
| Primary-source Final gate | Confirm date/count/Final via OWASP announcement or GitHub tag | ✓ |
| Accept current research | MEDIUM-HIGH confidence is enough | |

| Option | Description | Selected |
|--------|-------------|----------|
| Primary source wins, note it | Write OWASP's facts, record discrepancy, amend criterion wording | ✓ |
| Stop and ask me | Human checkpoint | |

**User's choice:** All recommended options.

---

## Propagation boundary vs Phase 10

| Option | Description | Selected |
|--------|-------------|----------|
| audit owasp-urls.json | MASWE key + per-ID keys | ✓ |
| SKILL.md index line | "see also MASWE v1.0.0" clause | ✓ |
| README MASVS row | Companion note in Scope/caveat cell | ✓ |
| secure-coding owasp-urls.json | Project-level MASWE entry in the second skill | |

| Option | Description | Selected |
|--------|-------------|----------|
| No, leave frontmatter alone | Length-linted; MASWE is a companion | ✓ |
| Yes, in Phase 9 | Edit description + SKILL-STRUCTURE mirror | |
| Defer the call to Phase 10 | | |

| Option | Description | Selected |
|--------|-------------|----------|
| Out of scope, no MASWE there | Intentional divergence; Phase 10 must not flag | ✓ |
| Defer to Phase 10 | | |

**User's choice:** Edit masvs.md + audit owasp-urls.json + SKILL.md index + README row; frontmatter and secure-coding URL file untouched.

---

## Existing L1/L2/L3 labels

| Option | Description | Selected |
|--------|-------------|----------|
| Fix intro only, defer the rest | Reword Structure intro if facts confirmed; per-group subheadings to backlog | ✓ |
| Defer entirely | Touch nothing outside the new section | |
| Full relabel in Phase 9 | All ~20 subheadings; scope creep | |

| Option | Description | Selected |
|--------|-------------|----------|
| No level edits at all | If framing is accurate, record and skip | ✓ |
| Ask me | Human decision | |

**User's choice:** Recommended options. The level claim was raised by Claude from memory and is unverified; researcher must confirm.

---

## Claude's Discretion

- Wording of pipeline paragraph and cross-mention clauses
- Exact column set of the 2-row MASWE table (same shape as MASVS-group table)
- JSON key naming for per-ID entries

## Deferred Ideas

- Relabel per-group L1/L2/L3 subheadings to MAS Testing Profile terminology (backlog, conditional on D-12 confirmation)
- Open Phase 8 review findings (WR-01..03, IN-01..02)
