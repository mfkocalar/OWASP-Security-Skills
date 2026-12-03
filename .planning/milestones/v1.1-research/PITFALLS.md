# Pitfalls Research

**Domain:** Refreshing pinned OWASP standard-edition citations in a mature, public-facing reference skill repo (v1.1 OWASP Edition Refresh — LLM 2025→2026, Kubernetes 2022→2025, ASVS 4.0.3→5.0.0 V-series remap, MASVS+MASWE)
**Researched:** 2026-09-18
**Confidence:** HIGH (grounded in this repo's own v1.0 phase artifacts — REVIEW/VALIDATION/VERIFICATION/RESEARCH files — plus direct inspection of the current file state)

Every pitfall below traces to either (a) a specific incident/decision recorded in this repo's own `.planning/milestones/v1.0-phases/` history, or (b) a concrete, named risk verified by reading the actual target files (`asvs.md`, `kubernetes-top10.md`, `llm.md`, `masvs.md`, `SKILL.md`, `owasp-urls.json`) as they exist today, 2026-09-18.

## Critical Pitfalls

### Pitfall 1: Treating an OWASP edition as Final because it was *announced*, not because its own release channel says so

**What goes wrong:**
A researcher sees a wave of blog/social coverage describing a new OWASP edition ("Kubernetes Top 10 2025," "LLM Top 10 2026," "MASWE v1.0.0") and concludes it has shipped, when the *authoritative* status (GitHub release README, project's own "RELEASED"/"RC"/"Feedback welcome" label) still says draft/RC/in-progress.

**Why it happens:**
OWASP editions get pre-announced at conferences (e.g., Top 10:2025 RC1 was announced Nov 2025 at Global AppSec DC, months before the "(Final)" GitHub README label landed) and secondary sources index the announcement moment, not the finalization moment. Announcement-era content vastly outnumbers finalization-era content in any web search. This exact trap was documented and named in `02-RESEARCH.md` ("Pitfall 1: Conflating 'RC1 announced' with 'still RC'") during v1.0's own Top 10 refresh, and it is precisely the trap this milestone's Kubernetes and LLM work items reopen: as of the v1.0 Phase 3 pass, Kubernetes 2025 was captured verbatim as "2025 Top 10 Risks now available — Feedback welcome" with **no version tag and no formal GitHub release** (`kubernetes-top10.md:12-17`, `owasp-urls.json:_meta.kubernetes_2025_status`) — language that reads exactly like a pre-final "feedback welcome" state, not a Final release.

**How to avoid:**
For every edition this milestone touches (Kubernetes 2025, LLM 2026, MASWE v1.0.0), check the *project's own* status label — its GitHub repo README section headers ("RELEASED"/"(Final)"/"SUPERSEDED" vs. "RC"/"Feedback welcome"/no version tag) — via direct fetch, not a WebFetch-summarized or third-party-blog reading. Apply the same binary gate v1.0 used for Top 10 and Kubernetes 2022 (`02-CONTEXT.md` D-04, `03-CONTEXT.md` D-06): if still RC/draft/unversioned, **halt the relabel, keep the current cited edition, and footnote the draft** rather than adopting it as final. This is already codified as an explicit repo decision (PROJECT.md Out of Scope: "Adopting draft/release-candidate OWASP editions as if final … cite the current stable edition, footnote drafts only") — this milestone must re-run the check, not assume the passage of two months since v1.0 (2026-07 → 2026-09) settled it.

**Warning signs:**
- The only evidence for "Final" is a blog post, changelog aggregator, or LLM training-data recall dated near a conference announcement.
- The project's own page says "available for feedback," "preview," "RC," or omits a version tag entirely.
- No individual per-category page exists yet (only an index/landing page) — v1.0's Top 10 verdict relied on the *existence of full per-category pages* as one Final-vs-RC signal (`02-RESEARCH.md` Summary).

**Phase to address:**
A dedicated **edition-status verification gate**, run before any content is written for Kubernetes, LLM, or MASWE — logically Phase 1 (or a Wave-0 gate inside each standard's phase). This must happen *before* the topic-mapping work in Pitfall 2, because a topic-based remap against a draft is wasted/dangerous work.

---

### Pitfall 2: Remapping by number instead of by topic (the exact landmine v1.0 named and hit)

**What goes wrong:**
When an OWASP standard moves editions, category/chapter *numbers* are reassigned by rank or restructuring, not preserved by topic. A find-and-replace that maps "old number N → new number N" (or assumes same-slot continuity) silently attaches the wrong guidance to the wrong ID.

**Why it happens:**
IDs look like stable enumerations across editions but are not — only the *name* is a stable anchor within a single edition. v1.0's own Top 10 2021→2025 refresh named this explicitly as "the single most important planning implication" of that phase's research (`02-RESEARCH.md`, "Pitfall 2: Assuming numeric continuity across editions"): six of ten 2021 categories changed number *and* several changed topic-scope; a naive "A05→A02" substitution would have silently mislabeled Injection content as Security Misconfiguration. v1.0 explicitly rejected numeric substitution in favor of a topic-based mapping table sourced from OWASP's own "what changed" document.

**This same risk is live in both of this milestone's remap targets, and the repo already has a documented instance of drift even *without* a full renumbering:**
- **Kubernetes 2022→2025:** v1.0 Phase 3's code review (`03-REVIEW.md` WR-03) already found that even the *current, un-remapped* 2022 K-series titles disagree between `owasp-urls.json` and `kubernetes-top10.md`'s own markdown headers for K06, K07, K08, and that K10's title diverges from the *official* 2022 title — all while marked `"confidence": "verified"`. If titles already drift within one static edition, a 2025 remap that reassigns K-numbers by rank (as Top 10 did) will compound this: do not assume K01:2025 means what K01:2022 meant, and do not port the already-imprecise 2022 titles forward as if they were verified 2025 titles.
- **ASVS 4.0.3→5.0.0:** the remap is explicitly *non-sequential*, not an offset. The repo's own locked mapping fact (`asvs.md:17-26`, `03-04-PLAN.md`) states Authentication moves Chapter 2 → V6, Session Management Chapter 3 → V7, Authorization Chapter 4 → V8, Cryptography Chapter 6 → V11, Configuration → V13, and Validation *splits* into V1 (Encoding & Sanitization) and V2 (Validation & Business Logic) — a one-to-many mapping, not a one-to-one renumber. A script or agent that tries to "shift chapter numbers by a constant" or preserve old sub-item suffixes (e.g., assuming `V2.1.5` becomes `V6.1.5`) will produce a fabricated, unverifiable ID (see Pitfall 3).

**How to avoid:**
Build a topic-based mapping table *first*, sourced from OWASP's own official "what changed" / migration document for each standard (the way `02-RESEARCH.md` did for Top 10, quoting the official introduction doc verbatim), before touching any file. Verify every retained title/name against the *current* official source, not against this repo's existing (possibly already-stale, per K06/K07/K08/K10) text.

**Warning signs:**
- Any sweep script or find-and-replace operating on bare `K0[1-9]|K10` or `V[0-9]` tokens without also checking the surrounding topic name.
- A "renumber" task described as "just bump the version label" with no accompanying topic-verification step.
- Reused old titles/prose carried into new headers without a fresh source diff.

**Phase to address:**
The Kubernetes and ASVS phases each need their own "official mapping table" research/planning step before any file edit — analogous to what `02-RESEARCH.md` produced for Top 10. This is a planning-time (not merely execution-time) gate.

---

### Pitfall 3: Fabricating or hand-deriving new-edition control IDs instead of sourcing them from an official machine-readable export

**What goes wrong:**
To "complete" the ASVS 5.0.0 remap, an executor invents a plausible-looking V-series requirement ID (e.g., guessing `V6.1.5` corresponds to the old `V2.1.5`) instead of looking it up in OWASP's actual published 5.0.0 requirements list.

**Why it happens:**
The old ID and the new category number are both known, so pattern-completing a new ID feels like a natural inference — but ASVS requirement numbering is not a simple prefix swap; items were added, removed, split, and reordered within categories during the 4.0.3→5.0.0 rewrite. This is not a hypothetical: v1.0's own code review (`03-REVIEW.md` CR-01) evaluated exactly two fix paths for the ASVS contradiction it found, and explicitly rejected the "renumber the body to 5.0.0" path unless each new ID was "verified against the published 5.0.0 requirements CSV" — the repo's Key Decision (`PROJECT.md`, "ASVS 5.0.0 reference: disclose 4.0.3 body numbering, don't re-anchor to the 5.0.0 V-series") records that the full re-anchor was deferred specifically to avoid "inventing unverified 5.0.0 control IDs." This milestone's stated goal is to *finally do* that deferred remap — which means this exact fabrication risk, avoided once by deferral, is now squarely in scope and must be avoided by sourcing, not deferral.

**How to avoid:**
Obtain OWASP's official ASVS 5.0.0 requirements export (the project publishes a CSV/JSON of every requirement ID, description, and level under `github.com/OWASP/ASVS`) and map each retained or rewritten requirement ID against that export directly — never against a memory of the 4.0.3 ID plus an inferred category shift. Treat any V-series ID not found verbatim in the official export as unverifiable and flag it rather than ship it.

**Warning signs:**
- A new requirement ID appears in a diff with no corresponding citation to a fetched OWASP source URL/export in that task's research notes.
- The "mapping" was produced by asking an LLM to convert `V2.1.5`-style IDs to `V6.x.x`-style IDs "by pattern" rather than by lookup.

**Phase to address:**
The ASVS remap phase — gate the *writing* of any 5.0.0 requirement ID on having the official requirements export in hand (a research/Wave-0 prerequisite), not just the category-name mapping from Pitfall 2.

---

### Pitfall 4: A partial ASVS remap re-creates the exact self-contradiction v1.0 already found and fixed once

**What goes wrong:**
The remap updates some load-bearing surface (e.g., the edition-verification banner, or the chapter headers) but not all of them (e.g., leaves the reporting exemplar, or a cited requirement ID elsewhere, on the old numbering) — reproducing a "5.0.0 banner over unlabeled/mismatched body" contradiction.

**Why it happens:**
This is not a hypothetical risk — it already happened once in this exact file. v1.0 Phase 3's first pass hardened `asvs.md`'s edition claim to "ASVS 5.0.0 confirmed as the current stable release" while leaving the chapter taxonomy and the `V2.1.5` reporting exemplar on 4.0.3 numbering. The code review flagged this as the phase's sole **critical/blocker** finding (`03-REVIEW.md` CR-01: "`asvs.md` declares edition 5.0.0 but its content is the ASVS 4.0.3 taxonomy") and it required a dedicated gap-closure plan (`03-04-PLAN.md`) to fix by disclosure. Since this milestone explicitly resumes the *deferred* full remap, the same failure mode — updating the banner/description without updating every dependent surface, or vice versa — is the single most probable regression, precisely because the file currently reads as internally consistent (banner + explicit "4.0.3 disclosure" clause + labeled exemplar) and a remap that touches only *some* of those three coordinated pieces will reintroduce the inconsistency the disclosure was written to prevent.

**How to avoid:**
Treat `asvs.md`'s three coordinated surfaces — (1) the edition-verification note, (2) every chapter heading, (3) the reporting exemplar (`V2.1.5` / its replacement) — as a single atomic unit. When the remap lands, all three must agree on the *same* numbering scheme in the same commit; do not ship a state where the banner says 5.0.0-native but a chapter heading or the exemplar still says "4.0.3" (or the reverse). Re-run the same regression checks v1.0's gap-closure plan used (`grep -c '^## Chapter'` count consistency, `grep` for the edition string in the note, the exemplar, and the JSON entry) after the remap, not just before it.

**Warning signs:**
- A diff that touches the edition note but not the chapter headers (or vice versa) in the same commit.
- The "Numbering disclosure" clause (`asvs.md:17-26`) is deleted without the chapter headers actually being renumbered to match — leaving a bare 5.0.0 claim with no disclosure and no correction (worse than the original bug, since even the honesty caveat is now gone).
- `owasp-urls.json`'s `"ASVS": {"edition": "5.0.0"}` entry is left untouched (correct, per `03-04-PLAN.md`'s explicit scope note that this entry was never the source of the contradiction) while the markdown body changes — confirm this is still true post-remap, since a full V-series body rewrite may now warrant adding chapter-level entries to the JSON that didn't exist before.

**Phase to address:**
The ASVS remap phase's own verification/UAT step — must explicitly re-check all three surfaces together, and should reuse the exact grep-based regression pattern from `03-04-PLAN.md`'s `<verify>` block as a starting point.

---

### Pitfall 5: Underestimating the consistency-sweep surface — the edition string lives in more places than the reference file

**What goes wrong:**
The refresh updates `references/llm.md` and `references/kubernetes-top10.md` (and `asvs.md`) but misses the *other* places the same edition strings are duplicated, leaving a public-facing self-contradiction between the skill's own advertised description and its reference content.

**Why it happens:**
v1.0 encountered this repeatedly and had to build an explicit "Consistency-Sweep Surface" table before every content phase (`02-RESEARCH.md` §"Consistency-Sweep Surface (CONT-02)"; `03-VERIFICATION.md` re-sync of `docs/SKILL-STRUCTURE.md`'s quoted blocks under QUAL-01) because a duplicated citation with no automated sync guard was flagged as its own defect (`02-REVIEW.md` WR-02: "Byte-identical guidance files duplicated with no sync mechanism… the next edit… will silently drift them apart"). That guard was never built (it remained an informational, non-blocking warning through to ship). Direct inspection of the current repo (2026-09-18) confirms the exposure is real for *this* milestone's targets:

- `skills/owasp-security-audit/SKILL.md` frontmatter `description` field hardcodes **"Kubernetes Top 10 (2022)… the OWASP LLM Top 10 (2025)… 5.0.0 is the current edition"** verbatim.
- `docs/SKILL-STRUCTURE.md` carries a **quoted "verbatim" mirror** of that exact same description string (this is the file phase 5's QUAL-01 had to manually re-sync once already, per `03-VERIFICATION.md`/milestone summary).
- `skills/owasp-security-audit/references/owasp-urls.json`'s `_meta._indexes` block hardcodes `kubernetes_top10_2022` and `llm_top10_2025` as *key names*, plus a `_meta.kubernetes_2025_status` free-text note describing the 2025 draft as not-final — all of which become stale the moment either edition flips.
- `scripts/check_version_drift.py` (built in v1.0 to catch version-string drift) **explicitly ignores OWASP edition numbers by design** — it will not catch any of the above going stale. There is no automated guard for OWASP-edition consistency; it is a manual grep sweep every time, by design.

**How to avoid:**
Before editing any of the four target files, grep the *entire* loaded skill path (not just the reference file) for every edition-bearing string being changed — reproduce `02-RESEARCH.md`'s "Consistency-Sweep Surface" table method for this milestone's four targets. At minimum check: `SKILL.md` frontmatter description, `docs/SKILL-STRUCTURE.md`'s quoted mirror, both `owasp-urls.json` files' `_meta` blocks and per-code entries, `README.md`'s coverage matrix (if it cites specific editions), and `quick_scan.py`'s label strings (if any reference Kubernetes/LLM edition years). Re-sync the `docs/SKILL-STRUCTURE.md` quote block in the *same* commit as any `SKILL.md` description edit — do not let the "already had to do this once" lesson go unlearned twice.

**Warning signs:**
- A commit that edits `kubernetes-top10.md` or `llm.md` without a corresponding diff to `SKILL.md`'s frontmatter description.
- `grep -rn "2022" skills/ README.md docs/ | grep -i kubernet` or `grep -rn "2025" ... | grep -i llm` returning hits outside the files just edited.
- `docs/SKILL-STRUCTURE.md`'s quoted description block no longer matching `SKILL.md`'s live description (the exact drift WR-02 warned about, and QUAL-01 had to fix once already).

**Phase to address:**
A cross-cutting consistency-sweep task should close out *each* standard's own phase (do the sweep for Kubernetes when Kubernetes lands, not deferred to the end) — and a final repo-wide sweep phase (mirroring v1.0 Phase 5's QUAL-01) should re-verify all four targets together before the milestone ships.

---

### Pitfall 6: New edition-disclosure prose pushes `SKILL.md`'s frontmatter `description` over its spec-enforced character budget

**What goes wrong:**
`SKILL.md`'s frontmatter `description` field is already a single dense sentence juggling five standards and one edition-numbering caveat ("ASVS (4.0.3-numbered verification requirements; 5.0.0 is the current edition)"). Adding "LLM Top 10 (2026)," a Kubernetes 2025 status clause, and any MASWE mention to the *same* sentence risks exceeding the Anthropic Agent Skills spec's description length limit, which this repo enforces with its own lint tool.

**Why it happens:**
The description field is the one place this repo already compresses multiple edition caveats into prose (it survived v1.0 only because `lint_skill_md.py` was purpose-built to catch a length violation — `FMT-01`/`FMT-02` in the v1.0 requirements were specifically about the ≤64-char `name` / ≤1024-char `description` budget). Each new disclosure clause (Kubernetes draft-status caveat, ASVS-remap-complete language, an LLM 2026 mention, a MASWE aside) adds length to an already-dense field with no slack visibly documented.

**How to avoid:**
Run `scripts/lint_skill_md.py` (or an equivalent character count) against the *proposed* new description text before committing it, not after — treat the ≤1024-char budget as a hard constraint on how much edition nuance can live in the one-sentence description versus being pushed into the body/reference files where there's no length limit. Prefer terse edition labels in the description ("Kubernetes Top 10 (2025)") and put any disclosure nuance (draft caveats, remap-completeness notes) in the reference file's own edition-verification note, matching the pattern already used for ASVS's disclosure.

**Warning signs:**
- `lint_skill_md.py` (or a manual `wc -c` on the description field) fails or comes within a few characters of the limit after an edit.
- The description sentence grows a second parenthetical clause per standard touched this milestone, compounding density.

**Phase to address:**
Whichever phase makes the last frontmatter-description edit (likely the final consistency-sweep phase) should run the lint script as an explicit gate, not an afterthought.

---

### Pitfall 7: Copying the "verified" confidence label onto new index-only citations without re-resolving them

**What goes wrong:**
When adding `owasp-urls.json` entries for the new Kubernetes 2025 K-codes or the new LLM 2026 codes, the executor copies the existing entry shape (`edition`, `retrieval_date`, `"confidence": "verified"`) without checking whether the *new* per-item page actually resolves — and if it doesn't (only an index/landing page resolves), still labels it `"verified"`.

**Why it happens:**
This is an unresolved, carried-forward defect already sitting in the repo today: v1.0 Phase 3's review found that `LLM03/06/09/10` and all ten `ASI01`–`ASI10` entries resolve only to an index page yet carry the identical `"confidence": "verified"` label as entries with genuine per-item URLs (`03-REVIEW.md` WR-01), and this was never fixed — it shipped as a non-blocking, "fix before Phase 5's coverage-matrix work" warning that Phase 5 also didn't close (`03-VERIFICATION.md` "Anti-Patterns Found," carried forward to ship). The `_meta.confidence` legend itself is already documented as out of sync with the data in use (`03-REVIEW.md` WR-02: it describes tiers — `pattern` — that have zero entries, and omits `index-fallback`, which is actually used for MASVS sub-entries). An executor who copy-pastes the existing (already-imprecise) entry pattern for the new LLM 2026 and Kubernetes 2025 codes will extend this exact overstatement to fresh entries instead of fixing it.

**How to avoid:**
For every new-edition citation entry added this milestone, actually attempt to resolve the specific per-item URL (not the standard's index page) before writing `"confidence": "verified"`. If only an index page resolves, use the `index-fallback` tier the file's own MASVS entries already establish as precedent — don't perpetuate the LLM/ASI shortcut. While touching `_meta`, consider (not required, but low-cost) fixing the `_meta.confidence` legend text to describe the tiers actually in use, since this milestone is already editing the same file.

**Warning signs:**
- A new K0x:2025 or LLM0x:2026 entry with `"confidence": "verified"` where the `url` field is the standard's top-level index/landing page rather than a per-item page.
- Copy-pasting the *shape* of an existing entry (including its confidence tier) without independently re-checking that entry's own URL resolves to what it claims.

**Phase to address:**
Each standard's own phase, at the point new `owasp-urls.json` entries are written — this is cheap to get right the first time and expensive to sweep later (it already wasn't swept once).

## Technical Debt Patterns

| Shortcut | Immediate Benefit | Long-term Cost | When Acceptable |
|----------|-------------------|-----------------|------------------|
| Reusing old 2022/4.0.3 section prose under new 2025/5.0.0 headers without a fresh source diff | Faster rewrite, preserves existing detection signals | Silently mismatched content if the topic under that number/chapter changed (Pitfall 2) | Only after confirming via the official mapping table that the topic under the new ID is unchanged from the old one |
| Marking a new citation `"confidence": "verified"` because the *shape* matches existing verified entries | Keeps `owasp-urls.json` internally uniform-looking | Extends an already-flagged overstatement (Pitfall 7) to new data | Never — always independently resolve the specific URL first |
| Deferring the docs/SKILL-STRUCTURE.md quote re-sync to "later" | Ships the reference-file edit faster | Recreates the exact WR-02/QUAL-01 drift that already required a dedicated fix-up pass once | Never for a public-facing doc; do it in the same commit |

## Integration Gotchas

| Integration | Common Mistake | Correct Approach |
|--------------|-----------------|-------------------|
| Two separate `owasp-urls.json` files (`owasp-security-audit/references/` and `secure-coding-practices/references/`) | Updating the MASVS/MASWE citation in only one skill's file, deepening the already-documented divergence (`03-REVIEW.md` WR-06: the SCP map's MASVS URL already diverges from the audit map's canonical URL) | Update both files' MASVS-related entries together, and use this milestone's MASWE addition as the opportunity to close WR-06, not widen it |
| OWASP's own GitHub README status labels vs. its rendered project pages | Trusting the rendered `owasp.org`/`genai.owasp.org` page prose, which often doesn't state "Final" anywhere in its visible copy | Fetch the project's GitHub repo root `README.md` directly (unmediated, not WebFetch-summarized) — v1.0 found this is the one place with an explicit "RELEASED"/"(Final)"/"SUPERSEDED" label (`02-RESEARCH.md` "Don't Hand-Roll") |
| MASWE (new, distinct OWASP mobile project) vs. MASVS | Treating MASWE as a new MASVS version, or citing it without checking whether v1.0.0 is itself Final/RC | Cite MASWE as a *complementary, separate* resource (per this milestone's stated scope: "a short mention… as a complementary resource"), and run the same Final-vs-RC gate (Pitfall 1) on its v1.0.0 label before citing it as current |

## Security Mistakes

| Mistake | Risk | Prevention |
|---------|------|------------|
| Shipping a fabricated ASVS 5.0.0 requirement ID in the reporting exemplar | A user copies a non-existent control ID into a real compliance deliverable, undermining the report's credibility and the repo's stated accuracy constraint | Source every ID from the official ASVS 5.0.0 requirements export (Pitfall 3); never pattern-complete |
| Citing a draft Kubernetes/LLM/MASWE edition as Final | Users apply guidance that OWASP itself has not finalized and may still change, then find outdated K0x/LLM0x codes when the real Final ships | Run the Final-vs-RC gate (Pitfall 1) before any content lands; footnote drafts, never adopt them as primary |

## "Looks Done But Isn't" Checklist

- [ ] **Kubernetes 2025 refresh:** Edition note says "2025" — but verify the *K-number-to-topic* mapping was rebuilt from the official 2025 "what changed" doc, not carried over from the (already-imprecise, per WR-03) 2022 titles.
- [ ] **ASVS 5.0.0 remap:** Chapter headers say "V6/V7/V8/…" — but verify every cited requirement ID inside those sections was checked against the official 5.0.0 requirements export, not hand-derived from the old 4.0.3 ID (Pitfall 3).
- [ ] **LLM 2026 refresh:** `llm.md` edition note says "2026" — but verify `SKILL.md`'s frontmatter description, `docs/SKILL-STRUCTURE.md`'s quoted mirror, and `owasp-urls.json`'s `_meta._indexes.llm_top10_2025` key were all updated in the same pass (Pitfall 5).
- [ ] **MASWE mention:** `masvs.md` mentions MASWE v1.0.0 — but verify v1.0.0 is confirmed Final (not draft/beta) via MASWE's own release channel, and that both skills' `owasp-urls.json` files agree on the citation (Pitfall 1, Integration Gotchas).
- [ ] **Any new `owasp-urls.json` entry:** Carries `"confidence": "verified"` — but verify the `url` field actually resolves to a per-item page, not an index/landing page reused from an existing entry's shape (Pitfall 7).

## Recovery Strategies

| Pitfall | Recovery Cost | Recovery Steps |
|---------|-----------------|-----------------|
| Draft edition shipped as Final (Pitfall 1) | LOW | Revert the edition label to the last-verified stable edition and re-add the footnote; no downstream IDs to unwind if caught before the topic-remap work begins |
| Numeric (not topic) remap shipped (Pitfall 2) | HIGH | Requires re-deriving every affected section from the official mapping table from scratch — cheaper to prevent than to detect after content has been merged with the wrong topic under the wrong ID |
| Fabricated requirement ID shipped (Pitfall 3) | MEDIUM | Pull the official requirements export, find the correct ID for the intended control, and patch the exemplar/body; audit for other fabricated IDs introduced in the same commit |
| Partial ASVS remap contradiction reintroduced (Pitfall 4) | LOW–MEDIUM | Reuse `03-04-PLAN.md`'s own gap-closure pattern: reconcile the note, the chapters, and the exemplar back to one consistent numbering scheme in a single follow-up commit |
| Consistency-sweep miss (Pitfall 5) | LOW | Grep the whole loaded path for the stale string and fix in one follow-up commit — cheap if caught quickly, reputationally costly if it ships to the public plugin marketplace first |

## Pitfall-to-Phase Mapping

Suggested phase ownership for the roadmapper (four target files map naturally to per-standard phases, with two cross-cutting gates):

| Pitfall | Suggested Phase | Verification |
|---------|-------------------|----------------|
| 1. Draft-vs-Final status trap | **Gate before any content phase** (e.g., Phase 1, run once per standard: Kubernetes, LLM, MASWE) | Direct fetch of each project's own GitHub README/release page; confirm an explicit "RELEASED"/"Final" label (not a blog, not a rendered page's ambiguous prose) before that standard's content phase starts |
| 2. Numeric-vs-topic remap | Kubernetes phase + ASVS phase (each owns its own official mapping table, built before file edits) | Diff the final file's ID/topic pairs against the official "what changed"/migration doc, topic by topic — not by ID |
| 3. Fabricated new-edition IDs | ASVS phase specifically | Every new/changed requirement ID in the diff traces to a quoted line from the official ASVS 5.0.0 requirements export |
| 4. Partial ASVS remap contradiction | ASVS phase's own verification/UAT step | Re-run the `03-04-PLAN.md`-style grep set: edition note, chapter headers, and exemplar all agree on the same numbering scheme in the same commit |
| 5. Consistency-sweep surface | Each standard's own phase (immediate sweep) + a final cross-cutting sweep phase (mirrors v1.0 Phase 5 QUAL-01) | Grep `SKILL.md`, `docs/SKILL-STRUCTURE.md`, both `owasp-urls.json` files, `README.md`, and `quick_scan.py` for every changed edition string |
| 6. Description char-budget overflow | Final consistency-sweep phase (last frontmatter edit) | `scripts/lint_skill_md.py` (or char count) passes on the final `description` string |
| 7. Confidence-label overstatement on new entries | Each standard's own phase, at `owasp-urls.json` edit time | Every new `"confidence": "verified"` entry's `url` independently resolved to a per-item page, not copy-pasted from an existing entry's shape |

## Sources

- `.planning/milestones/v1.0-phases/02-owasp-top-10-version-refresh/02-RESEARCH.md` — Top 10 2021→2025 Final-vs-RC verdict, official topic-based mapping table, "Common Pitfalls" §1–3, consistency-sweep-surface table
- `.planning/milestones/v1.0-phases/02-owasp-top-10-version-refresh/02-REVIEW.md` — WR-02 (duplicated files, no sync guard)
- `.planning/milestones/v1.0-phases/02-owasp-top-10-version-refresh/02-VERIFICATION.md` — re-verification of the "What changed" consistency fix
- `.planning/milestones/v1.0-phases/03-remaining-standards-verification-refresh/03-CONTEXT.md` — D-04/D-05/D-06 locked decisions (Agentic Final-gate, Kubernetes minimal footnote, halt-and-flag policy)
- `.planning/milestones/v1.0-phases/03-remaining-standards-verification-refresh/03-REVIEW.md` — CR-01 (ASVS 5.0.0-banner-over-4.0.3-body blocker), WR-01/WR-03/WR-06 (confidence-label overstatement, Kubernetes title drift, MASVS URL divergence)
- `.planning/milestones/v1.0-phases/03-remaining-standards-verification-refresh/03-04-PLAN.md` — the actual gap-closure fix for CR-01; rejected fix-path (a) explicitly because it required unverified 5.0.0 CSV lookups
- `.planning/milestones/v1.0-phases/03-remaining-standards-verification-refresh/03-VERIFICATION.md` — confirms CR-01 fix scope discipline; confirms WR-01/WR-03/WR-06 carried forward unfixed to ship
- `.planning/PROJECT.md` — Key Decisions table (ASVS deferral rationale, Kubernetes footnote rationale), Out of Scope (draft-as-final prohibition)
- `.planning/MILESTONES.md` — v1.0 accomplishments list (docs/SKILL-STRUCTURE.md QUAL-01 re-sync, check_version_drift.py scope)
- Direct inspection, 2026-09-18: `skills/owasp-security-audit/references/asvs.md`, `kubernetes-top10.md`, `llm.md`, `masvs.md`, `SKILL.md` (frontmatter description), `docs/SKILL-STRUCTURE.md`, `skills/owasp-security-audit/references/owasp-urls.json` — confirmed the hardcoded "Kubernetes Top 10 (2022)"/"LLM Top 10 (2025)"/"5.0.0 is the current edition" strings exist in both `SKILL.md` and its `docs/SKILL-STRUCTURE.md` mirror today

---
*Pitfalls research for: OWASP Security Skills — v1.1 OWASP Edition Refresh*
*Researched: 2026-09-18*
