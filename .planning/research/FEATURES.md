# Feature Research: OWASP Edition Refresh (v1.1)

**Domain:** OWASP standards taxonomy refresh (reference-content accuracy, not product features)
**Researched:** 2026-09-18
**Confidence:** MEDIUM-HIGH overall (see per-claim confidence below — every claim is tagged, nothing is asserted without a source check)

This file answers the milestone's single load-bearing research question: **the exact, official category
IDs/names/mappings** the roadmap and phase plans need to correctly refresh four reference files. Because this
milestone is a taxonomy-accuracy refresh rather than a greenfield feature build, "features" here means "the four
target taxonomy updates," each broken into the exact content the phase plans will transcribe into
`skills/owasp-security-audit/references/*.md`.

---

## 1. OWASP Top 10 for LLM Applications — 2026 edition

**Official source:** <https://genai.owasp.org/llm-top-10/> (index) and
<https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/> (2026 resource/download page) and
<https://genai.owasp.org/initiatives/top-10-for-llm-and-genai/> (initiatives page).

**Primary-source-confirmed facts (HIGH confidence — directly fetched from genai.owasp.org):**
- The 2026 edition exists, is titled "OWASP GenAI LLM Top 10 2026," and was published **2026-08-04** (some
  secondary coverage says "announced 2026-08-03 / released 2026-08-04" — treat 2026-08-03/04 as the publish
  window). Source: `genai.owasp.org/resource/owasp-genai-llm-top-10-2026/`, fetched 2026-09-18.
- `genai.owasp.org/initiatives/top-10-for-llm-and-genai/` explicitly states the current/latest edition is 2026
  ("OWASP Top 10 for LLM Applications 2026 is the latest community-driven guide..."), with 2025 and 2023/24 kept
  as prior editions. Fetched 2026-09-18.
- **Caveat:** the `genai.owasp.org/llm-top-10/` index page, as fetched today, still displays 2025 content
  ("2025 Top 10 Risk & Mitigations for LLMs and Gen AI Apps") with no visible 2026 list — this looks like a
  page that hasn't been fully re-pointed to the new edition yet, or a caching artifact. The 2026 list itself did
  **not** render in a direct page fetch; the full ranked list below is corroborated via cross-checked secondary
  sources, not a direct primary-page quote of the numbered list.

**Full 2026 category list (MEDIUM confidence — cross-verified across 5+ independent secondary sources: Superblocks,
Cycode, HackerDNA, Aembit, Security Boulevard, all citing the same genai.owasp.org release; consistent with every
partial detail the milestone brief already knew):**

| ID | 2026 Name | 2025 rank/name it came from |
|----|-----------|------------------------------|
| LLM01:2026 | Prompt Injection | LLM01:2025 Prompt Injection (unchanged, #1) |
| LLM02:2026 | Sensitive Information Disclosure | LLM02:2025 Sensitive Information Disclosure (unchanged, #2) |
| LLM03:2026 | Excessive Agency | LLM06:2025 Excessive Agency (#6 → #3) |
| LLM04:2026 | Supply Chain | LLM03:2025 Supply Chain (#3 → #4) |
| LLM05:2026 | Data and Model Poisoning | LLM04:2025 Data and Model Poisoning (#4 → #5) |
| LLM06:2026 | Unbounded Consumption | LLM10:2025 Unbounded Consumption (#10 → #6) |
| LLM07:2026 | Misinformation | LLM09:2025 Misinformation (#9 → #7) |
| LLM08:2026 | Hidden Context Exposure | LLM07:2025 System Prompt Leakage — **renamed** (#7 → #8) |
| LLM09:2026 | Vector and Embedding Weaknesses | LLM08:2025 Vector and Embedding Weaknesses (#8 → #9) |
| LLM10:2026 | Improper Output Handling | LLM05:2025 Improper Output Handling (#5 → #10, largest drop) |

Every one of the milestone brief's partial facts checks out exactly: Prompt Injection stays #1 ✓, Sensitive
Information Disclosure stays #2 ✓, Excessive Agency moves 6th→3rd ✓, "System Prompt Leakage" is renamed to
"Hidden Context Exposure" ✓, "Improper Output Handling" moves 5th→10th ✓. No item was dropped outright; all ten
2025 categories survive into 2026 under a rename/reorder, so this is a pure re-ranking + one rename, not a
category replacement (unlike the 2021→2025 Top 10 refresh the repo already did, which added/dropped categories).

**Methodology change (MEDIUM confidence, corroborated across Superblocks / cybersecuritynews.com / PR Newswire):**
2026 is the first edition to blend a hybrid score — 75% practitioner-consensus voting + 25% weighted by 6,639
real-world incidents pulled from public vulnerability databases and an AI-harm database — rather than resting on
practitioner opinion alone. `LLM08:2026 Hidden Context Exposure`'s scope was explicitly broadened beyond system
prompts to any non-user-visible context (RAG schemas, tool schemas, hidden policy logic), per a targeted search
result quoting the item description directly (`genai.owasp.org` per-item page content, via cross-check).

**CWE/incident-data notes:** no primary-source CWE ID list per LLM01–LLM10 category was retrievable in this pass
(the per-item `genai.owasp.org/llmrisk/llm0X2026-...` pages were not individually fetched — the 2025 file already
in the repo cites source URLs per-item using that pattern, e.g.
`genai.owasp.org/llmrisk/llm01-prompt-injection/`; the phase-plan step for this file should fetch each 2026
per-item page individually the way the 2025 file already does, to pick up per-item CWE/detection detail). **Gap:**
flag this as a phase-time follow-up rather than a blocker — the ranked list and names are solid; the deep per-item
narrative content (detection signals, mitigations) will need the same per-item page fetch pattern the current
`llm.md` already uses for 2025.

**Recommendation for the phase:** Refresh `references/llm.md` to LLM01:2026–LLM10:2026 using the table above as
the authoritative ID/name/order source, re-fetch each `genai.owasp.org/llmrisk/llm0X2026-...`-style per-item page
to regenerate detection-signal/mitigation content (mirroring the existing 2025 structure), and keep an explicit
"renamed from System Prompt Leakage" note on LLM08 the way the current file notes "(Renamed from 'Insecure Output
Handling' in earlier editions)" on LLM05:2025.

---

## 2. OWASP Kubernetes Top Ten — 2025 edition (and Final vs RC resolution)

**Official sources:** <https://kubernetes-top10.owasp.org/> (canonical project site, redirected from both
`owasp.github.io/www-project-kubernetes-top-ten/` and `owasp.org/www-project-kubernetes-top-ten/...`),
<https://github.com/OWASP/www-project-kubernetes-top-ten> (source repo + README).

**Full 2025 K01–K10 list (HIGH confidence — directly fetched from the live project index, the GitHub README, and
an individual per-item page, all three agreeing verbatim):**

| Code | 2025 Name |
|------|-----------|
| K01 | Insecure Workload Configurations |
| K02 | Overly Permissive Authorization Configurations |
| K03 | Secrets Management Failures |
| K04 | Lack Of Cluster Level Policy Enforcement |
| K05 | Missing Network Segmentation Controls |
| K06 | Overly Exposed Kubernetes Components |
| K07 | Misconfigured And Vulnerable Cluster Components |
| K08 | Cluster To Cloud Lateral Movement |
| K09 | Broken Authentication Mechanisms |
| K10 | Inadequate Logging And Monitoring |

**Final vs RC status — explicitly resolved (HIGH confidence, directly quoted primary source):**

The project's own index/README states, verbatim: **"2025 Top 10 Risks now available. Feedback welcome. Please
open issues or PRs for changes."** (source: `github.com/OWASP/www-project-kubernetes-top-ten` README and the live
`kubernetes-top10.owasp.org` index, fetched 2026-09-18 — same wording found in the v1.0 research pass on
2026-07-22, i.e. unchanged over two months).

Three additional, independently-checked facts sharpen this:
1. **No GitHub Releases or tags exist for this project at all** — `github.com/OWASP/www-project-kubernetes-top-ten/releases`
   shows "There aren't any releases here." This is true for both the 2022 and 2025 content; the project has
   never used semantic version tags (unlike ASVS `v5.0.0`/`v4.0.3` or MASVS `v2.1.0`), so "Final" vs "RC" isn't a
   distinction OWASP marks with a version tag on this specific project.
2. **Individual 2025 per-item pages carry no draft/RC/final banner.** The `K01-Insecure-Workload-Configurations`
   page (fetched directly) has no status header beyond a standard page title and site footer.
3. **The 2025 edition is now materially more complete than it was in the v1.0 research pass** (2026-07-22): back
   then, only the index teaser existed ("2025 Top 10 Risks now available — Feedback welcome," no per-item pages
   found). As of 2026-09-18, full per-item pages exist for all ten 2025 categories (confirmed via the fetched K01
   page and the consistent K01–K10 list above appearing identically across the index, README, and per-item URL
   structure `kubernetes-top10.owasp.org/2025/en/src/K0X-...`).

**Resolution:** The 2025 edition is **published with full content but is not marked Final by any version-tag or
release mechanism** — the project simply doesn't use that mechanism, and its own header text ("Feedback welcome.
Please open issues or PRs for changes.") is an explicit, still-current invitation to change it. This is a
materially different situation from a "draft never fleshed out" (which is what v1.0's research found in July) —
the content is now complete and stable-looking, but OWASP has not retracted the "feedback welcome" language in
two months, and there is no dated "released" announcement equivalent to ASVS's Barcelona-AppSec-EU launch or
MASWE's blog announcement. **This milestone's own constraint** ("Adopting draft/RC OWASP editions as if final...
cite the current stable edition, footnote drafts only") means: treat 2025 as *available and citable with a
"feedback welcome" caveat*, not yet as a plain "current stable edition" replacing 2022. The roadmap should decide
explicitly whether "feedback welcome + no release tag + fully populated content for 2+ months" clears the bar to
promote 2025 to primary (this research recommends flagging it for a human/roadmap decision rather than
auto-deciding, per the milestone's own explicit constraint against treating drafts as final).

**2022 → 2025 mapping (MEDIUM confidence — no official OWASP-published crosswalk document was found; this is
inferred by matching detection-signal scope between the two lists, cross-checked against the exact category names
above):**

| 2022 code / name | → | 2025 code / name | Notes |
|---|---|---|---|
| K01 Insecure Workload Configurations | → | K01 Insecure Workload Configurations | Unchanged in name and position |
| K02 Supply Chain Vulnerabilities | → | *(no direct 2025 equivalent by that name)* | Supply-chain-specific language doesn't appear as a standalone 2025 category name; likely folded into K07 Misconfigured And Vulnerable Cluster Components (component/dependency risk) — **unconfirmed, flag for verification against the 2025 K07 per-item page text during phase execution** |
| K03 Overly Permissive RBAC | → | K02 Overly Permissive Authorization Configurations | Renamed/broadened from "RBAC" to "Authorization Configurations" (likely widens scope beyond native RBAC to admission/authz webhooks) |
| K04 Lack of Centralized Policy Enforcement | → | K04 Lack Of Cluster Level Policy Enforcement | Near-identical rename |
| K05 Inadequate Logging and Monitoring | → | K10 Inadequate Logging And Monitoring | Same topic, moved from #5 to #10 (deprioritized) |
| K06 Broken Authentication Mechanisms | → | K09 Broken Authentication Mechanisms | Same topic, moved from #6 to #9 (deprioritized) |
| K07 Missing Network Segmentation Controls | → | K05 Missing Network Segmentation Controls | Same topic, moved from #7 to #5 (higher priority) |
| K08 Secrets Management Failures | → | K03 Secrets Management Failures | Same topic, moved from #8 to #3 (higher priority) |
| K09 Misconfigured Cluster Components | → | K07 Misconfigured And Vulnerable Cluster Components | Merged with old K10, moved from #9 to #7 |
| K10 Vulnerable Components | → | K07 (merged) | Folded into the merged K07 name ("...And Vulnerable Cluster Components") |
| *(no 2022 equivalent)* | ← | K06 Overly Exposed Kubernetes Components | **Net-new 2025 category** — internet-exposed API server/kubelet/etcd risk, previously only a detection-signal subset of 2022's K09 |
| *(no 2022 equivalent)* | ← | K08 Cluster To Cloud Lateral Movement | **Net-new 2025 category** — cloud IAM pivot risk (e.g. stolen pod IAM credentials reaching the cloud control plane), not present as a standalone 2022 topic |

This mapping resolves the repo's own `Appendix: 2022 → 2025 cross-reference` placeholders (currently marked `[?]`)
with names now confirmed from the live 2025 page — but the K02/K10 fold-in and the exact boundary of K06/K08 as
"net-new" should be spot-checked against the 2025 K02, K06, K07, K08 per-item page bodies during phase execution,
since no official OWASP crosswalk document was found (this repo would be writing the first one).

---

## 3. OWASP ASVS 5.0.0 V-series taxonomy (full chapter list + 4.0.3 mapping)

**Official source:** <https://github.com/OWASP/ASVS> (tag `v5.0.0`, path `5.0/en/`) — chapter names taken directly
from the actual file names in the tagged directory listing, which is as close to primary-source-verified as a
taxonomy claim gets. Mapping cross-checked against `5.0/en/0x05-For-Users-Of-4.0.md` and the official mapping data
file `5.0/mappings/mapping_v5.0.0_to_v4.0.3.yml`.

**Full 5.0.0 chapter list — 17 chapters (HIGH confidence, direct GitHub directory listing at the `v5.0.0` tag):**

| V# | 5.0.0 Chapter Name |
|----|---------------------|
| V1 | Encoding and Sanitization |
| V2 | Validation and Business Logic |
| V3 | Web Frontend Security |
| V4 | API and Web Service |
| V5 | File Handling |
| V6 | Authentication |
| V7 | Session Management |
| V8 | Authorization |
| V9 | Self-contained Tokens |
| V10 | OAuth and OIDC |
| V11 | Cryptography |
| V12 | Secure Communication |
| V13 | Configuration |
| V14 | Data Protection |
| V15 | Secure Coding and Architecture |
| V16 | Security Logging and Error Handling |
| V17 | WebRTC |

This is a jump from 14 chapters (4.0.3) to 17 (5.0.0) and ~286 → ~345 requirements (MEDIUM confidence — requirement
counts corroborated by two independent secondary write-ups, `softwaremill.com/whats-new-in-asvs-5-0/` and
`sentrixhub.com`, not directly counted from the PDF in this pass).

**4.0.3 → 5.0.0 chapter mapping (the milestone's core deliverable) — MEDIUM-HIGH confidence, cross-checked between
the official `0x05-For-Users-Of-4.0.md` migration notes and the official `mapping_v5.0.0_to_v4.0.3.yml` requirement-level
mapping file (both fetched directly from `github.com/OWASP/ASVS`):**

| 4.0.3 Chapter (current repo's `asvs.md` numbering) | → | 5.0.0 V# | Confidence / note |
|---|---|---|---|
| V1 Architecture | → | *(removed)* | **Confirmed HIGH** — `0x05-For-Users-Of-4.0.md` states verbatim: "The former V1 Architecture chapter has been removed. Its initial section contained requirements that were out of scope, while subsequent sections have been redistributed to relevant chapters." Redistributed mainly into V11 Cryptography, V13 Configuration, V15 Secure Coding and Architecture per the mapping file's ID-prefix analysis. |
| **V2 Authentication** (repo's Chapter 2) | → | **V6 Authentication** | HIGH — direct 1:1 rename-preserving move, confirmed both by mapping-file ID prefixes and matches the milestone brief's known-partial fact |
| **V3 Session Management** (repo's Chapter 3) | → | **V7 Session Management** | HIGH — direct 1:1 move, matches milestone brief |
| **V4 Access Control** (repo's Chapter 4) | → | **V8 Authorization** | HIGH — direct 1:1 move **with a rename** ("Access Control" → "Authorization"); matches milestone brief |
| V5 Input Validation & Encoding (repo's Chapter 5) | → | **split into V1 Encoding and Sanitization + V2 Validation and Business Logic** | HIGH — confirmed both by directory-listing chapter names and mapping-file source-ID analysis (old V5 requirements map to new V1 and V2); matches milestone brief exactly |
| **V6 Cryptography** (repo's Chapter 6) | → | **V11 Cryptography** | HIGH — direct 1:1 move, matches milestone brief |
| V7 Error Handling & Logging (repo's Chapter 7) | → | **V16 Security Logging and Error Handling** | MEDIUM-HIGH — direct rename-preserving move, confirmed via mapping-file ID-prefix analysis |
| V8 Data Protection (repo's Chapter 8) | → | **V14 Data Protection** | MEDIUM-HIGH — direct 1:1 move |
| V9 Communications | → | **V12 Secure Communication** | MEDIUM — direct rename-preserving move per mapping-file analysis |
| V10 Malicious Code | → | **distributed, largely into V15 Secure Coding and Architecture** | MEDIUM — no standalone "Malicious Code" chapter survives in 5.0.0; mapping-file analysis shows old-V10 IDs landing mostly in V15 |
| V11 Business Logic | → | **merged into V2 Validation and Business Logic** | MEDIUM-HIGH — chapter name itself ("...and Business Logic") confirms the merge with old V5 |
| V12 Files and Resources | → | **V5 File Handling** | MEDIUM-HIGH — direct rename-preserving move |
| V13 API and Web Service | → | **V4 API and Web Service** | HIGH — direct 1:1 move, name unchanged |
| **V14 Configuration** (repo's likely-referenced chapter) | → | **V13 Configuration** | HIGH — direct 1:1 move, matches milestone brief exactly |

**Net-new 5.0.0 chapters with no 4.0.3 predecessor:** V3 Web Frontend Security, V9 Self-contained Tokens, V10 OAuth
and OIDC, V17 WebRTC. (HIGH confidence — these simply don't appear anywhere in the 4.0.3 chapter list, and the
mapping-file analysis for V17 shows "(all new additions)".)

This closes every gap the milestone brief flagged as "known partial": Authentication→V6 ✓, Session
Management→V7 ✓, Authorization (from Access Control)→V8 ✓, Cryptography→V11 ✓, Configuration→V13 ✓, Validation
split into V1/V2 ✓ — all confirmed, plus the full remaining mapping for every other 4.0.3 chapter the repo's
`asvs.md` currently documents (Data Protection, Error Handling & Logging).

**Caveat on requirement-ID-level precision:** this mapping is chapter-level (which is what the milestone needs to
re-anchor `asvs.md`'s chapter headers). It is **not** a verified requirement-ID-level crosswalk (e.g., exactly
which 5.0.0 `V6.2.x` corresponds to 4.0.3 `V2.1.5`) — the official `mapping_v5.0.0_to_v4.0.3.yml` file contains that
level of detail, but confirming individual requirement IDs was out of scope for this pass and should be spot-checked
at phase-plan time for any specific requirement ID the refreshed reference intends to cite (the current `asvs.md`
already disclaims this exact risk for `V2.1.5`).

---

## 4. OWASP MASWE v1.0.0

**Official sources:** <https://mas.owasp.org/MASWE/> (living reference), <https://mas.owasp.org/news/2026/08/17/maswe-v100-release/>
(release announcement), <https://github.com/OWASP/maswe> (source repo).

**What it is (HIGH confidence, from the project's own GitHub README, directly fetched):** MASWE = "Mobile
Application Security Weakness Enumeration" — "a list of common security and privacy weaknesses in mobile apps...
intended to be used as a reference for developers, security researchers, and security professionals." The README
states its role explicitly as a pipeline: **MASVS ➡ MASWE ➡ MASTG** — MASVS defines the required control, MASWE
catalogs the specific weakness that indicates the control failed, MASTG supplies the test that detects it.

**Version/release facts (MEDIUM-HIGH confidence, from the NowSecure blog post and the mas.owasp.org announcement
page title, cross-checked):**
- **v1.0.0 released 2026-08-17** — the first stable release, following ~2 years of beta.
- **78 weaknesses**, consolidated down from 119 beta-phase entries (near-duplicate weaknesses were merged — e.g.
  nine separate "unsafe data handling" beta variants were combined into one final entry).
- IDs are **stable and permanent** going forward (format `MASWE-00NN`, e.g. `MASWE-0005`, `MASWE-0066` cited as
  examples) — OWASP explicitly states these will not be renumbered or recycled, which matters for any reference
  file that cites specific IDs (they won't drift under future MASWE point releases the way MASVS chapter numbers
  did across major versions).
- Spans **all 8 MASVS domains**: Storage, Crypto, Auth, Network, Platform, Code, Resilience, Privacy — the same
  eight groups the repo's `masvs.md` already documents (`MASVS-STORAGE` through `MASVS-PRIVACY`), so MASWE slots in
  as a same-shaped companion table, not a competing taxonomy.
- Each weakness entry follows a **consistent four-part structure**: definition, introduction method, business
  impact, remediation guidance — a template the phase plan can mirror if it adds example MASWE entries.

**Is it substantial enough to warrant more than a one-line mention?** **Yes.** 78 stably-IDed, fully-documented
weaknesses spanning the entire MASVS taxonomy, explicitly positioned by OWASP as the missing link between MASVS
(what to verify) and MASTG (how to test it), is materially more than a passing cross-reference — it's a
citable, ID-bearing catalog the same way MASVS itself is. Recommendation: add a proper "Related: MASWE" section to
`masvs.md` (not just a footnote) that (a) names the MASVS↔MASWE↔MASTG pipeline, (b) cites the v1.0.0 date and
78-weakness/8-domain structure, and (c) shows 1-2 concrete `MASWE-00NN` example IDs mapped to the MASVS groups
already in the file (e.g., under `MASVS-STORAGE`, note the corresponding MASWE storage-weakness IDs) — mirroring
how the file already structures its MASVS-group table.

---

## Feature Landscape (template-shape summary)

### Table Stakes (the refresh must get these exactly right)

| Feature | Why Expected | Complexity | Notes |
|---------|--------------|------------|-------|
| LLM Top 10 refreshed to 2026 IDs/names/order | A public security reference citing a superseded 2025 edition next to genai.owasp.org's own "2026 is latest" banner is an immediate credibility fail | LOW | Table above is ready to transcribe; per-item detection/mitigation content needs a per-item page re-fetch pass |
| ASVS chapter headers re-anchored to 5.0.0 V-numbers | v1.0 shipped a disclosed but admittedly-deferred 4.0.3-numbered summary under a 5.0.0 banner; this milestone exists specifically to close that gap | MEDIUM | Chapter-level mapping is confirmed HIGH/MEDIUM-HIGH per row above; requirement-ID-level citations still need spot-checking |
| Kubernetes 2025 either promoted (with caveat) or footnote upgraded with the now-available full list | The 2022→2025 footnote in the repo is currently full of `[?]` placeholders; those can now be filled with an actual list even if 2025 isn't promoted to primary | LOW-MEDIUM | Full 2025 list confirmed HIGH; 2022→2025 crosswalk is MEDIUM (inferred, no official OWASP crosswalk doc exists) |
| MASWE added as a proper reference addition to masvs.md | 78-entry, ID-bearing, MASVS-domain-aligned catalog is squarely "reference-worthy," not a passing mention | LOW | Straightforward table addition mirroring existing MASVS-group table shape |

### Differentiators (what makes this refresh worth doing well, not just doing)

| Feature | Value Proposition | Complexity | Notes |
|---------|-------------------|------------|-------|
| Citing the 2026 LLM ranking's incident-data methodology (75%/25% hybrid score) | Signals this repo tracks *why* rankings moved, not just *that* they moved — differentiates from copy-paste OWASP summaries | LOW | One or two sentences in `llm.md`'s edition-verification banner, same style as existing file |
| Explicit, dated "Final vs feedback-welcome" resolution for K8s 2025 (rather than another `[?]`) | Most third-party summaries (Cycode, Superblocks-style blogs) don't do this kind of primary-source status verification — this repo's whole value prop is accuracy | LOW | Already resolved above; just needs transcription with the exact quoted banner text |
| MASWE cross-links to specific MASVS groups already in the file | Makes the addition actionable, not decorative | MEDIUM | Requires picking a few illustrative `MASWE-00NN` IDs per group — may need one more fetch pass at phase time |

### Anti-Features (avoid these during the refresh)

| Feature | Why Requested | Why Problematic | Alternative |
|---------|---------------|-----------------|-------------|
| Promoting K8s 2025 to sole/primary citation without addressing "feedback welcome" language | Tempting since the full list is now available and stable-looking | Directly violates this milestone's own constraint ("don't cite drafts as final") since OWASP's own page language hasn't changed in two months | Cite 2025 as available-with-caveat, keep 2022 as the anchor, or explicitly flag the promotion decision for the roadmap/human sign-off |
| Inventing precise 4.0.3↔5.0.0 requirement-ID pairs (e.g. exact `V2.1.5 == V6.2.1`) from secondary-source examples | Would make the reference feel more "complete" | The two example ID pairs surfaced in this research came from a WebFetch summarization of a mapping page and were not independently re-verified against the raw YAML; presenting them as fact risks a wrong control ID in a compliance-shaped answer | Cite chapter-level mapping (confirmed) as fact; explicitly disclaim requirement-ID-level precision as unverified, same pattern the current `asvs.md` already uses for `V2.1.5` |
| Presenting the 2022→2025 K8s crosswalk as OWASP-official | No official OWASP crosswalk document was found in this research | Would misattribute an inferred mapping as sourced, undermining the "every OWASP ID must be verified against official sources" constraint | Label the crosswalk as inferred/community-derived and flag the ambiguous rows (K02 Supply Chain fold-in, K06/K08 net-new boundary) for phase-time spot-check against the 2025 per-item pages |

## Feature Dependencies

```
[LLM 2026 ID/name/order table]
    └──required for──> [llm.md per-item content refresh]
                            └──enhances──> [LLM08 rename note, mirroring existing LLM05 rename-note pattern]

[K8s 2025 full K01-K10 list]
    └──required for──> [K8s 2022→2025 footnote upgrade]
                            └──depends on human/roadmap decision──> [whether to promote 2025 to primary citation]

[ASVS 5.0.0 chapter-level mapping]
    └──required for──> [asvs.md V-series re-anchor]
                            └──conflicts with──> [citing precise 4.0.3 requirement IDs without re-verification]

[MASWE v1.0.0 structure facts]
    └──enhances──> [masvs.md existing MASVS-group table] (independent, no hard dependency)
```

### Dependency Notes

- **LLM per-item content refresh depends on the 2026 ID/name/order table:** the phase can't correctly re-fetch
  `genai.owasp.org/llmrisk/llm0X2026-...` per-item pages without first locking in which ID maps to which name/rank.
- **Promoting K8s 2025 to primary depends on a roadmap/human decision, not just data availability:** the data is
  now available (full list), but the milestone's own "don't cite drafts as final" constraint means data
  availability alone doesn't resolve the promotion question — flag it explicitly rather than deciding silently.
- **ASVS requirement-ID citation conflicts with unverified precision:** don't let the confirmed chapter-level
  mapping tempt the phase plan into also asserting specific requirement-ID pairs that weren't independently
  re-verified in this pass.
- **MASWE addition has no hard dependency on the other three** — it's the most standalone, lowest-risk of the four
  target features and can be executed independently.

## MVP Definition

### Launch With (this milestone, v1.1)

- [ ] `llm.md` refreshed to LLM01:2026–LLM10:2026 (ID/name/order from the confirmed table; per-item content
      re-fetched per existing per-item-page pattern) — why essential: this is one of the milestone's four named
      target features and the data is fully confirmed
- [ ] `asvs.md` re-anchored to the 5.0.0 V-series using the chapter-level mapping table above — why essential:
      this closes a previously-documented, deliberately-deferred limitation from v1.0
- [ ] `kubernetes-top10.md`'s 2022→2025 appendix filled in with the now-confirmed 2025 K01–K10 list, replacing the
      `[?]`-riddled placeholder mapping — why essential: named target feature; data now exists to do this properly
- [ ] `masvs.md` gets a proper MASWE v1.0.0 section (not a one-line mention) — why essential: named target
      feature, and the research shows a one-liner would undersell a 78-entry, ID-bearing catalog

### Add After Validation (not blocking this milestone, but flagged)

- [ ] Per-item CWE/incident-data detail for each LLM 2026 category (requires fetching each
      `genai.owasp.org/llmrisk/llm0X2026-...` page individually) — trigger: if the phase plan wants richer
      per-item content than name/rank/description
- [ ] Requirement-ID-level (not just chapter-level) ASVS 4.0.3↔5.0.0 spot-checks for any specific ID the refreshed
      `asvs.md` decides to cite inline — trigger: only if the phase plan wants to cite a specific requirement ID
      example the way the current file cites `V2.1.5`

### Future Consideration (explicitly out of this milestone per PROJECT.md)

- [ ] Formal decision to promote K8s 2025 from footnote to primary citation — defer to a human/roadmap call,
      since the "Feedback welcome" language hasn't changed and no version-tag mechanism exists to signal
      "final" for this specific OWASP project
- [ ] A from-scratch, OWASP-official 2022→2025 K8s crosswalk document — doesn't exist upstream; this repo would be
      the first to publish one, which is a bigger commitment than this milestone's stated scope

## Feature Prioritization Matrix

| Feature | User Value | Implementation Cost | Priority |
|---------|------------|---------------------|----------|
| LLM 2026 refresh | HIGH | LOW (list confirmed; per-item content is a known fetch pattern) | P1 |
| ASVS 5.0.0 V-series re-anchor | HIGH | MEDIUM (chapter mapping confirmed; requirement-ID precision needs care) | P1 |
| K8s 2025 list + crosswalk footnote upgrade | MEDIUM | LOW (list confirmed; crosswalk is inferred, needs disclaimer) | P1 |
| MASWE v1.0.0 reference addition | MEDIUM | LOW (structure confirmed, straightforward table addition) | P1 |
| K8s 2025 promotion to primary | LOW (contested — may violate milestone constraint) | LOW (mechanically easy, but a judgment call) | P3 — explicitly flag, don't auto-do |
| Per-item LLM CWE/incident detail | MEDIUM | MEDIUM (10 more page fetches) | P2 |

**Priority key:**
- P1: Needed to satisfy this milestone's four named target features
- P2: Should have if time allows, improves depth without blocking the milestone
- P3: Explicitly flagged as a decision point, not a default action

## Sources

All URLs below were fetched directly (WebFetch) or searched (WebSearch) on 2026-09-18 as part of this research
pass. Confidence tags follow the project's `classify-confidence` seam: HIGH = official primary source, directly
fetched, unambiguous (e.g., GitHub file listing, README, live project page banner text). MEDIUM = cross-verified
across multiple independent secondary sources or a single verified web search aggregation. Any claim not backed by
at least one of these is explicitly flagged above as unconfirmed rather than asserted.

- <https://genai.owasp.org/llm-top-10/> — LLM Top 10 index (2025 content as fetched; confirms 2025 list unchanged from repo's current file)
- <https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/> — 2026 edition existence + Aug 2026 publish date (primary, HIGH)
- <https://genai.owasp.org/initiatives/top-10-for-llm-and-genai/> — confirms 2026 is "the latest" (primary, HIGH)
- <https://www.superblocks.com/blog/owasp-llm-top-10> — full 2026 list + rank-change table (secondary, cross-checked)
- <https://cycode.com/blog/owasp-top-10-llm-applications/>, <https://hackerdna.com/blog/owasp-llm-top-10>, <https://aembit.io/blog/the-owasp-top-10-for-llm-applications-2026-what-changed-and-why-it-matters> — secondary corroboration of the 2026 list and rank changes
- <https://kubernetes-top10.owasp.org/> and <https://github.com/OWASP/www-project-kubernetes-top-ten> (README) — 2025 K01–K10 list + "Feedback welcome" status text (primary, HIGH)
- <https://owasp.org/www-project-kubernetes-top-ten/2025/en/src/K01-Insecure-Workload-Configurations> (redirects to `kubernetes-top10.owasp.org`) — individual per-item page, no draft/RC/final banner (primary, HIGH)
- <https://github.com/OWASP/www-project-kubernetes-top-ten/releases> — confirms zero GitHub releases/tags exist for this project (primary, HIGH)
- <https://github.com/OWASP/ASVS> at tag `v5.0.0`, path `5.0/en/` — full 17-chapter file listing (primary, HIGH)
- `5.0/en/0x05-For-Users-Of-4.0.md` and `5.0/mappings/mapping_v5.0.0_to_v4.0.3.yml` (github.com/OWASP/ASVS) — chapter-level 4.0.3→5.0.0 mapping basis (primary, MEDIUM-HIGH — chapter-level confirmed, requirement-ID-level not independently re-verified)
- <https://softwaremill.com/whats-new-in-asvs-5-0/>, sentrixhub.com ASVS 5.0 ToC summary — secondary corroboration of chapter count/requirement count (MEDIUM)
- <https://mas.owasp.org/MASWE/> and <https://mas.owasp.org/news/2026/08/17/maswe-v100-release/> — MASWE structure, MASVS↔MASWE↔MASTG pipeline framing (primary, HIGH for structure; MEDIUM for release-date/count details relayed via secondary blog)
- <https://github.com/OWASP/maswe> (README) — MASVS➡MASWE➡MASTG pipeline statement (primary, HIGH)
- <https://www.nowsecure.com/blog/2026/08/18/owasp-maswe-hits-v1-0-nowsecure-platform-already-maps-to-it/> — v1.0.0 release date, 78-weakness count, consolidation-from-119 detail, stable-ID guarantee (secondary, MEDIUM)

---
*Feature research for: OWASP Security Skills v1.1 (OWASP Edition Refresh)*
*Researched: 2026-09-18*
