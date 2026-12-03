# Phase 6: Kubernetes 2025 Crosswalk & Label Correction - Pattern Map

**Mapped:** 2026-09-19
**Files analyzed:** 2 (both existing-file edits, no new files)
**Analogs found:** 2 / 2 (self-analog — each file's own existing structure is the pattern to match; no sibling file has a comparable multi-edition appendix)

## File Classification

| Modified File | Role | Data Flow | Closest Analog | Match Quality |
|---|---|---|---|---|
| `skills/owasp-security-audit/references/kubernetes-top10.md` (Appendix section, lines 587-601) | reference/config (Markdown lookup-index content) | transform (prose bullet list → structured crosswalk table) | The file's own "Source & edition" banner (lines 7-17) and per-category sections (K01-K10, lines 29-583) | exact — no other reference file in `skills/owasp-security-audit/references/` has an "Appendix" or multi-edition crosswalk section; this file is both the target and its own best style analog |
| `skills/owasp-security-audit/assets/examples/k8s-rbac.yaml` (header block lines 5-7, inline tags lines 10, 61) | test/example (paired VULNERABLE/SECURE fixture) | CRUD (static label text substitution — 4 string edits) | `skills/owasp-security-audit/scripts/quick_scan.py` (lines 144-165, ground-truth K-code map) | exact — quick_scan.py is the explicit ground truth D-05 aligns the YAML to |

**No sibling-file pattern exists for the appendix format.** Checked all files in `skills/owasp-security-audit/references/` (`agentic.md`, `api-top10.md`, `asvs.md`, `llm.md`, `top10.md`, `masvs.md`, `vulnerable-patterns.md`, `owasp-urls.json`) — `kubernetes-top10.md` is the only one containing an "Appendix" heading or a multi-edition (2022 vs. 2025) crosswalk. The planner should treat this file's own banner/table conventions (below) as the style precedent, not import a pattern from elsewhere.

## Pattern Assignments

### `skills/owasp-security-audit/references/kubernetes-top10.md` (reference, transform)

**Analog:** self — the file's existing "Source & edition" banner and per-category "Source:" line convention (this IS the citation-hardened style D-01 says to match).

**Current banner pattern to echo in appendix intro** (lines 7-17, verbatim, unchanged by this phase — cite for tone/format only):
```
**Source & edition.** Content below is pinned to the **2022 edition**
of the OWASP Kubernetes Top 10, which remains the canonical project
page: <https://owasp.org/www-project-kubernetes-top-ten/> (2022 index
at `/2022/en/src/`). Retrieved 2026-07-22.

**2025 edition status (footnote):** OWASP's own project page/GitHub
README states only "2025 Top 10 Risks now available — Feedback welcome,"
with no version tag and no formal GitHub release published as of
2026-07-22 — this is **in progress, not final**. Do not cite 2025 K0x
codes as authoritative; if reviewing against 2025 draft content, verify
each mapping against the 2025 per-item pages first [?].
```
This is the "source URL + retrieval date + confidence/status framing" pattern (project-wide citation-hardening convention per CLAUDE.md and RESEARCH.md) — the appendix's new status column and per-row notes should read in this same voice (state confidence level explicitly, never imply OWASP-sourced when it's repo-inferred).

**Per-category "Source:" line convention** (repeated 10x through the file, e.g. line 31):
```
Source: <https://owasp.org/www-project-kubernetes-top-ten/2022/en/src/K01-insecure-workload-configurations>
```
The appendix's 2025 per-category descriptions (D-03) do NOT need a repeated inline `Source:` link per the file's per-category shape (D-03 explicitly says full per-item depth is out of scope) — a single shared note at the top of the appendix pointing to the 2025 index (`https://raw.githubusercontent.com/OWASP/www-project-kubernetes-top-ten/main/index.md` or `kubernetes-top10.owasp.org`) is sufficient, consistent with keeping 2025 content lightweight/footnote-only.

**Exact current appendix block to replace** (lines 587-601, current state — full text, this is the literal target range):
```markdown
## Appendix: 2022 → 2025 cross-reference

If you migrate this skill to the 2025 list, the rough mapping is [?]:

- 2022 K06 Broken Authentication ≈ 2025 K09 Broken Authentication
  Mechanisms.
- 2022 K07 Network Segmentation ≈ 2025 K05 Missing Network
  Segmentation Controls.
- 2022 K08 Secrets Management ≈ 2025 K03 Secrets Management Failures.
- 2022 K09 Misconfigured Cluster Components ≈ 2025 K07 Misconfigured
  and Vulnerable Cluster Components (merged with old K10).
- 2022 K10 Vulnerable Components ≈ folded into 2025 K07 [?].

Confirm against individual 2025 per-item pages before quoting codes.
```
Note this current version only covers 5 of 10 2022 rows (K06-K10) and omits K01-K05 entirely, plus omits both net-new 2025 categories (K06, K08). RESEARCH.md's "Architecture Patterns" section already contains the full 10-row main table + 2-row "New in 2025" mini-table + all descriptions ready to substitute in verbatim — the planner's `<action>` should cite RESEARCH.md lines 110-147 as the literal replacement content rather than re-deriving it.

**Other `[?]` placeholders in this same file requiring resolution (non-appendix, but same file, same grep gate — Success Criterion #1 requires zero `[?]` hits across the whole file):**
- Line 17 (banner, quoted above) — replace trailing `first [?].` clause; RESEARCH.md line 209 has ready replacement text.
- Line 320-321 (K07 section, Flannel claim) — replace `[?] — verify against the CNI's docs` with the now-confirmed OWASP-quoted fact; RESEARCH.md line 211 has ready replacement text.
- Line 513-514 (K09 section, kube-bench CronJob claim) — replace `kube-bench CronJob pattern\n[?]` with the now-confirmed reword; RESEARCH.md line 213 has ready replacement text.

**Structural guardrail (must NOT touch):** K01-K10 section headers (lines 29, 91, 123, 174, 212, 245, 309, 389, 459, 525) and their individual `Source:` lines must keep citing only 2022 codes/URLs — 2025 K-codes may only appear inside the Appendix section (after line 587's heading, or its replacement).

---

### `skills/owasp-security-audit/assets/examples/k8s-rbac.yaml` (test/example fixture, CRUD)

**Analog:** `skills/owasp-security-audit/scripts/quick_scan.py` (lines 144-165) — ground truth this file must agree with.

**Ground truth excerpt to match (quick_scan.py, paraphrased from RESEARCH.md's verified read):**
```
k8s-wildcard-rbac  → K8s:K03
k8s-secret-plaintext → K8s:K08
```

**Current k8s-rbac.yaml lines requiring the 4 edits (exact current text, from direct read this session):**
```yaml
# Line 5 (header block):
# - K02: Overly Permissive RBAC (wildcard permissions)
# Line 7 (header block):
# - K03: Secrets Management Failures (unencrypted secrets)
# Line 10 (inline):
# VULNERABLE: Service account with wildcard permissions (K02)
# Line 61 (inline):
# VULNERABLE: Secret stored in plaintext YAML (K03)
```

**Target text (D-05, verbatim):**
```yaml
# Line 5:
# - K03: Overly Permissive RBAC (wildcard permissions)
# Line 7:
# - K08: Secrets Management Failures (unencrypted secrets)
# Line 10:
# VULNERABLE: Service account with wildcard permissions (K03)
# Line 61:
# VULNERABLE: Secret stored in plaintext YAML (K08)
```

**Do-not-touch guardrail:** lines 6 (`# - K01: Insecure Workload Configurations...`), 35 (`(K01)`), and 106 (`(K01)`) are already correct — confirmed by direct read — no edit needed or wanted there.

**Cross-file agreement pattern (secondary reference):** `skills/owasp-security-audit/references/vulnerable-patterns.md` line 24 already lists `K01/K03/K08 K8s` for this same file — this line requires NO edit (already matches the post-fix state) but is worth a planner sanity-check read to confirm no drift.

---

## Shared Patterns

### Citation-hardening / confidence-labeling
**Source:** `kubernetes-top10.md` lines 7-17 (this file's own banner)
**Apply to:** The new appendix table's "status" column (`repo-inferred` / `spot-checked`) and inline caveat notes — same voice, explicit confidence framing, never implying OWASP-official provenance for repo-inferred rows (especially the 2022 K02 → 2025 K07 fold-in row, which RESEARCH.md flags as the clearest repo-inferred example).

### Ground-truth cross-file agreement
**Source:** `skills/owasp-security-audit/scripts/quick_scan.py` (K-code regex-to-label map, lines 144-165)
**Apply to:** `k8s-rbac.yaml`'s 4 label edits — this is the single source of truth for K8S-02; no other file needs to change to achieve agreement.

## No Analog Found

| File/Section | Role | Data Flow | Reason |
|---|---|---|---|
| Appendix table format (Markdown table with status/note columns) | reference | transform | No other file under `skills/owasp-security-audit/references/` contains a multi-edition crosswalk table or an "Appendix" section — this is a net-new sub-pattern within an existing file. Use RESEARCH.md's "Architecture Patterns" → "Pattern: Crosswalk table format (D-01/D-02)" section (lines 104-147) as the concrete content source instead of a codebase analog.

## Metadata

**Analog search scope:** `skills/owasp-security-audit/references/*.md`, `skills/owasp-security-audit/assets/examples/k8s-rbac.yaml`, `skills/owasp-security-audit/scripts/quick_scan.py`
**Files scanned:** 10 (8 reference files + 1 example + 1 script)
**Pattern extraction date:** 2026-09-19
