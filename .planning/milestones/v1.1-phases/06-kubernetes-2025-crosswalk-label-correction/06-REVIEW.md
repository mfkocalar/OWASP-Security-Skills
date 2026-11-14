---
phase: 06-kubernetes-2025-crosswalk-label-correction
reviewed: 2026-09-20T00:00:00Z
depth: standard
files_reviewed: 2
files_reviewed_list:
  - skills/owasp-security-audit/assets/examples/k8s-rbac.yaml
  - skills/owasp-security-audit/references/kubernetes-top10.md
findings:
  critical: 0
  warning: 1
  info: 2
  total: 3
status: issues_found
---

# Phase 06: Code Review Report

**Reviewed:** 2026-09-20T00:00:00Z
**Depth:** standard
**Files Reviewed:** 2
**Status:** issues_found

## Summary

Reviewed the two files touched by this phase: the K-code label corrections in
`k8s-rbac.yaml` (commit `160ed86`) and the 2022→2025 crosswalk appendix plus
uncertainty-marker resolution in `kubernetes-top10.md` (commits `dfc3d4f`,
`ae6f80e`).

**k8s-rbac.yaml label corrections — verified correct.** The header comment
block and inline tags are now internally consistent (K03 wildcard RBAC, K01
privileged pod, K08 plaintext secret), and independently cross-checked
against `scripts/quick_scan.py`'s existing tags (`k8s-wildcard-rbac` →
`K8s:K03`, `k8s-secret-plaintext` → `K8s:K08`) — the fix's stated rationale
holds. No stale K02/K03 mislabels remain anywhere in the file. The
VULNERABLE sections' insecure content (wildcard verbs, plaintext
`stringData`) is unchanged and correctly still insecure — not flagged as a
defect, per this phase's explicit framing.

**kubernetes-top10.md — mostly sound, one real broken cross-reference.**
The new crosswalk table and "New in 2025" table are well-formed Markdown
(pipe counts verified consistent per row against their headers), cover all
ten 2025 codes between the two tables with no gaps or duplicate omissions,
and the K02→K07 "best-inference" row is honestly hedged relative to the
other "spot-checked" rows. All three previously-bracketed `[?]` uncertainty
markers are confirmed gone. However, the rewritten banner sentence
introduces a dangling reference to a "Sources" section that does not exist
anywhere in the document (see WR-01) — this is the kind of broken internal
cross-reference the phase was specifically asked to guard against
introducing, and it landed in the same commit that removed the old,
honest `[?]` marker.

## Warnings

### WR-01: Banner points readers to a nonexistent "Sources" section

**File:** `skills/owasp-security-audit/references/kubernetes-top10.md:18`
**Issue:** The rewritten 2025-edition-status footnote reads:

> "...use the crosswalk in the Appendix below — each mapping has been
> spot-checked against the 2025 per-item source pages (see Sources)."

There is no heading, anchor, or section named "Sources" anywhere in this
file (`grep -in sources` returns no matching heading — only the unrelated
word "resources" and one per-K0x `Source:` line and the Appendix's
`Source (shared, for all 2025 content...)` line, neither of which is a
section a reader can navigate to via "see Sources"). This replaced an
honest-but-unresolved `[?]` marker with a confident-sounding pointer that
doesn't resolve to anything, which is a regression in trustworthiness for
a document whose entire premise (per this project's Accuracy constraint)
is that every claim is sourced and navigable. A reader following the
parenthetical will not find what they're looking for.

**Fix:** Either add a `## Sources` section (e.g., a consolidated list of
the ten per-item URLs already scattered under each `## K0x` heading, plus
the Appendix's shared source URL), or reword to point at what actually
exists, e.g.:

```markdown
codes as authoritative; if reviewing against 2025 draft content, use
the crosswalk in the Appendix below — each mapping has been
spot-checked against the 2025 per-item source pages (see the `Source:`
line under each K0x section, and the shared source cited at the top of
the Appendix).
```

## Info

### IN-01: "2025 category descriptions" table silently omits K06/K08 without saying so

**File:** `skills/owasp-security-audit/references/kubernetes-top10.md:642-653`
**Issue:** The table under `### 2025 category descriptions` lists K01,
K02, K03, K04, K05, K07, K09, K10 — it skips K06 and K08. This is not a
data-loss bug (K06 and K08 already have descriptions in the "New in
2025" table two subsections above, at lines 628-629), and all ten codes
are covered somewhere in the Appendix. But the heading gives no indication
that two codes are intentionally handled elsewhere, so a reader who
jumps straight to this table (e.g. via a future anchor link, or a partial
read) will reasonably conclude K06 and K08 don't exist in the 2025 edition.

**Fix:** Add a one-line note under the heading, e.g.:

```markdown
### 2025 category descriptions

(K06 and K08 are net-new in 2025 and are described in the "New in 2025"
table above, not repeated here.)
```

### IN-02: Retrieval-date drift between the 2025-draft-status footnote and the Appendix

**File:** `skills/owasp-security-audit/references/kubernetes-top10.md:12-19,603-607`
**Issue:** The top-of-file footnote asserting the 2025 edition is "in
progress, not final" is dated "as of 2026-07-22" (line 15). The Appendix
crosswalk, added roughly two months later in a separate commit, cites a
retrieval date of "2026-09-19" (line 607) for the same 2025 project index
but doesn't reconfirm or update the finality claim from the older
footnote. The two dated claims aren't contradictory today, but the file
now carries two different "as of" timestamps for related facts about the
same OWASP project without the newer research note stating whether the
older claim still holds — a minor provenance/freshness inconsistency for
a document whose stated design goal is dated, sourced accuracy.

**Fix:** When the Appendix was (re)retrieved on 2026-09-19, add a short
clause confirming whether the "in progress, not final" status from
2026-07-22 was still accurate, e.g.: "as of this Appendix's 2026-09-19
retrieval, still no formal release — status unchanged from the note
above."

---

_Reviewed: 2026-09-20T00:00:00Z_
_Reviewer: Claude (gsd-code-reviewer)_
_Depth: standard_
