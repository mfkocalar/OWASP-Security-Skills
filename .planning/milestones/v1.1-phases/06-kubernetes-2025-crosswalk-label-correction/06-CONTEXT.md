# Phase 6: Kubernetes 2025 Crosswalk & Label Correction - Context

**Gathered:** 2026-09-19
**Status:** Ready for planning

<domain>
## Phase Boundary

This phase delivers two things inside `skills/owasp-security-audit/`:

1. A complete, honestly-labeled 2022→2025 Kubernetes Top Ten crosswalk in `references/kubernetes-top10.md`'s appendix, replacing all five `[?]` placeholders (lines 17, 321, 514, 589, 598 at roadmap time) — with 2022 remaining the file's primary/anchor citation throughout (category headers, edition-verification banner) and every 2025 K-code appearing only inside the labeled appendix.
2. A label fix in `assets/examples/k8s-rbac.yaml` so its comments agree with `scripts/quick_scan.py`'s existing (correct) 2022-numbering tags: wildcard RBAC → K03 (not K02), plaintext secret → K08 (not K03).

Nothing here promotes the 2025 edition to primary status — that is explicitly out of scope (see PROJECT.md/REQUIREMENTS.md Out of Scope: "Promoting Kubernetes Top Ten 2025 to primary/sole citation").

</domain>

<decisions>
## Implementation Decisions

### Crosswalk appendix format
- **D-01:** Replace the current loose-prose bullet list with a table: columns for 2022 code/title, 2025 code/title(s), status (`repo-inferred` / `spot-checked`), and a note column. A table matches the file's citation-hardened style elsewhere in the document and makes per-row provenance scannable.
- **D-02:** Categories that fold into a shared 2025 target (e.g. 2022 K09 and K10 both mapping toward 2025 K07) each get their own row repeating the same 2025 target — a many-to-one map is fine to show as repeated cells. Net-new 2025 categories with no 2022 predecessor (K06 Overly Exposed Kubernetes Components, K08 Cluster To Cloud Lateral Movement) get a short separate "New in 2025" mini-table below the main crosswalk table, rather than a blank/dashed 2022 column in the main table.

### 2025 category detail depth
- **D-03:** Every 2025 K-code cited in the appendix (both in the main table and the "New in 2025" mini-table) carries code + title + a 1-line description of what that category covers, sourced from the category's official per-item page. Bare code+title mappings would leave the file non-self-contained; full 2022-style per-item sections (detection signals, mitigations, checklists) are NOT required for 2025 codes — this is explicitly out of scope for this phase (see REQUIREMENTS.md Out of Scope: "Publishing a from-scratch... 2022→2025 Kubernetes crosswalk document" beyond what's repo-internal).

### Ambiguous-row resolution policy
- **D-04:** The two rows STATE.md flags as needing spot-check — (a) which 2025 category absorbs 2022 K02 Supply Chain Vulnerabilities, and (b) the exact K06/K08 net-new boundary — should be resolved against the official 2025 per-category source text during research/planning. If, after checking, one stays genuinely ambiguous, commit to the single most plausible mapping in the table with an explicit inline caveat (e.g. "best-inference; upstream text does not spell out this fold-in verbatim") rather than leaving the row unresolved. **Reversibility:** reversible — a table row can be corrected later without breaking any external contract; this only governs how confidently the row reads today.
  - **Why not "mark unresolved":** Success Criteria #1 for this phase requires zero `[?]` (placeholder) hits remaining in the file. An "unresolved — needs human review" row would reintroduce a placeholder-shaped gap and risk failing that grep check. A best-guess-plus-caveat row keeps the appendix fully populated while still being honest that it's repo-inferred.

### k8s-rbac.yaml fix scope
- **D-05:** Fix exactly the four stale label numbers and nothing else:
  - Header comment block line 5: `K02: Overly Permissive RBAC` → `K03: Overly Permissive RBAC`
  - Header comment block line 7: `K03: Secrets Management Failures` → `K08: Secrets Management Failures`
  - Inline comment line 10 (`VULNERABLE: Service account with wildcard permissions (K02)`) → `(K03)`
  - Inline comment line 61 (`VULNERABLE: Secret stored in plaintext YAML (K03)`) → `(K08)`
  - No wording changes, no restructuring of the file beyond these four label corrections — minimizes diff and keeps the fix trivially verifiable against the roadmap's grep-based success criterion (#4).
  - Note: line 35's `(K01)` and line 106's `(K01)` tags are already correct — do not touch them.

### Claude's Discretion
- Exact wording of the per-row inline caveat/note text for any spot-checked-but-still-inferred row (D-04) — as long as it clearly signals repo-inferred/spot-checked status per the table's status column.
- Whether the "New in 2025" mini-table sits immediately below the main crosswalk table or at the end of the appendix section — either placement satisfies the decisions above.

</decisions>

<canonical_refs>
## Canonical References

**Downstream agents MUST read these before planning or implementing.**

### Files this phase edits
- `skills/owasp-security-audit/references/kubernetes-top10.md` — the file whose appendix (lines ~587-601 at discussion time) gets the crosswalk table; K01-K10 2022 sections above it are the anchor content and must NOT be renumbered or have their headers touched.
- `skills/owasp-security-audit/assets/examples/k8s-rbac.yaml` — header comment block (lines 5-7) and two inline tags (lines 10, 61) need the four label corrections in D-05.

### Files that already show the correct 2022 labels (reference, not edit targets, for this phase)
- `skills/owasp-security-audit/scripts/quick_scan.py` (lines 144-165) — already tags `k8s-wildcard-rbac` as `K8s:K03` and `k8s-secret-plaintext` as `K8s:K08`. This is the ground truth D-05 aligns `k8s-rbac.yaml` to; do not change this file for K8S-02.
- `skills/owasp-security-audit/references/vulnerable-patterns.md` line 24 — already lists `K01/K03/K08 K8s` for `k8s-rbac.yaml`, consistent with the corrected labels. No change needed here.
- `skills/owasp-security-audit/references/owasp-urls.json` lines 40-49 — K01-K10 entries are all 2022-edition, `confidence: "verified"`. No 2025 K-code entries exist and none are required by this phase's requirements (K8S-01/K8S-02) — the 2025 crosswalk is appendix-only prose/table content, not a citation-index addition.

### Project-level context
- `.planning/PROJECT.md` — "Kubernetes 2025: footnote upgrade only" decision (2026-09-18): 2022 stays primary; this phase fills in the crosswalk, it does not promote 2025.
- `.planning/REQUIREMENTS.md` §"Kubernetes Top Ten" (K8S-01, K8S-02) and §Out of Scope — defines exactly what this phase must and must not do.
- `.planning/ROADMAP.md` Phase 6 section — the four numbered success criteria this phase's plan must satisfy verbatim (grep-checkable).
- `.planning/STATE.md` §Blockers/Concerns, Phase 6 bullet — names the two ambiguous rows this phase's research must specifically spot-check.

</canonical_refs>

<code_context>
## Existing Code Insights

### Reusable Assets
- The file's existing K01-K10 sections already establish a consistent per-category shape (Source line, Detection signals, Mitigation, Checklist) — the new appendix table does NOT need to match this shape (per D-03, full per-item depth is out of scope for 2025 codes), but the "Source & edition" banner style at the top of the file (lines 7-17) is the right model for how to phrase "repo-inferred, not OWASP-sourced" framing in the appendix.

### Established Patterns
- Citation-hardening pattern used throughout this milestone (v1.0 Phase 3, v1.1 Phases so far): every claimed edition/ID gets an explicit source URL + retrieval date + confidence label. The crosswalk table's "status" column (D-01) extends this pattern to inferred/derived content rather than direct citations.
- Two-sync-chain awareness (from STATE.md Accumulated Context): this phase only touches "value-citing" files (`kubernetes-top10.md`, `k8s-rbac.yaml`) — it does NOT need to touch `SKILL.md`/`docs/SKILL-STRUCTURE.md`/`README.md` prose-restating files, since K8s edition claims there already correctly say "2022" and nothing about the anchor edition changes in this phase. Confirm this remains true during planning (a quick grep for "Kubernetes" + "2022"/"2025" in those three files is cheap insurance).

### Integration Points
- `quick_scan.py`'s K8s pattern-to-code mapping (lines 144-165) is the ground truth this phase aligns `k8s-rbac.yaml` to — no code changes needed there, just confirm alignment after the yaml fix (roadmap success criterion #4 is a grep-based agreement check between the two files).

</code_context>

<specifics>
## Specific Ideas

No particular external examples or "I want it like X" references came up — the discussion focused entirely on format/depth/scope decisions for the crosswalk table and the RBAC label fix, all captured above.

</specifics>

<deferred>
## Deferred Ideas

None — discussion stayed within phase scope. No scope-creep suggestions arose during this discussion.

</deferred>

---

*Phase: 6-Kubernetes 2025 Crosswalk & Label Correction*
*Context gathered: 2026-09-19*
