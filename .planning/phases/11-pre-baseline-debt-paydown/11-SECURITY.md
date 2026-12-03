---
phase: "11"
slug: "pre-baseline-debt-paydown"
status: verified
# threats_open = count of OPEN threats at or above workflow.security_block_on severity (the blocking gate)
threats_open: 0
asvs_level: 1
created: "2026-11-14"
---

# Phase 11 — Security

> Per-phase security contract: threat register, accepted risks, and audit trail.

---

## Trust Boundaries

| Boundary | Description | Data Crossing |
|----------|-------------|---------------|
| upstream OWASP files → executor | Downloaded ASVS CSV, chapter and mapping files are untrusted data flowing into a public security reference | Public OWASP text (untrusted input) |
| asvs.md → auditing agent | The skill auto-loads asvs.md; whatever it states is cited to users as OWASP requirements | Reference content (integrity-sensitive) |
| SKILL.md and references → auditing agent | Body text steers how the agent reads standards; frontmatter controls activation | Skill instructions (integrity-sensitive) |
| mas.owasp.org pages → executor | Fetched HTML used only to confirm two facts | Public web content (untrusted input) |
| local `main` → public origin/main | Local main carries `.planning/` and `.claude/`; only product paths may cross, via the clean-branch recipe in a later phase | Planning metadata (must not be published) |
| STATE.md baseline SHA → Phase 14 harness | Phase 14 stages and measures whatever tree this SHA names | Commit identity (integrity-sensitive) |

---

## Threat Register

| Threat ID | Category | Component | Severity | Disposition | Mitigation | Status |
|-----------|----------|-----------|----------|-------------|------------|--------|
| T-11-01 | Spoofing (fabricated/mis-leveled V10/V17 IDs) | asvs.md V10, V17 | high | mitigate | ASVS ID-set/level gate (11-01); offline unittest pins per-level counts — `python3 -B -m unittest discover` OK on 2026-11-14 | closed |
| T-11-02 | Tampering (paraphrase substance drift) | V10/V17 bullet text | medium | mitigate | Named-value checks (11-01 Tasks 1-2); human meaning check of 8 bullets passed in 11-UAT.md test 1 | closed |
| T-11-03 | Tampering / Elevation (injection via fetched upstream text) | executor reading CSV/chapter files | medium | mitigate | 11-01-SUMMARY records four pinned sha256 values matched, fresh mktemp dir, `python3 -I` parsing | closed |
| T-11-04 | Repudiation / licensing (verbatim CC BY-SA text, lost attribution) | asvs.md | medium | mitigate | asvs.md line 3 carries `CC BY-SA 4.0`; 12-word verbatim check in the 11-01 gate | closed |
| T-11-05 | Tampering (hidden format characters) | asvs.md, README.md, owasp-urls.json | low | mitigate | Unicode `Cf` scan: 0 in asvs.md, README.md and both owasp-urls.json | closed |
| T-11-06 | Tampering (frontmatter/mirror drift) | SKILL.md lines 1-4, docs/SKILL-STRUCTURE.md | high | mitigate | SKILL.md lines 1-4 byte-identical to 37e457e; `git diff --quiet 37e457e -- docs/SKILL-STRUCTURE.md` clean; lint, edition-consistency, version-drift all `RESULT: PASS` | closed |
| T-11-07 | Spoofing (false OWASP authority in nit wording) | masvs.md | medium | mitigate | 11-02-SUMMARY records MAS-EUDIW and MASVS-CRYPTO-2 re-fetched from mas.owasp.org before writing (`MAS facts confirmed`) | closed |
| T-11-08 | Repudiation (nit marked fixed without resolvable commit) | 11-02-SUMMARY dispositions, STATE.md | medium | mitigate | All 9 SHAs cited in the disposition section resolve to commits | closed |
| T-11-09 | Tampering (non-ASCII/invisible chars) | llm.md | low | mitigate | `Cf` scan: 0 in llm.md and masvs.md | closed |
| T-11-10 | Information disclosure (`.planning/`/`.claude/` reaching public repo via phase 11) | release recipe pathspec, git refs | high | mitigate | Phase 11 closing commit 5c7f05e is not in origin/main (last moved 2026-11-09, before this phase); no tags at 5c7f05e or HEAD; branch `main`. See audit note on pre-existing origin/main state | closed |
| T-11-11 | Tampering / Repudiation (wrong baseline SHA) | STATE.md `Baseline SHA:` | high | mitigate | No product (non-`.planning/`) commit after 5c7f05e; STATE.md records 5c7f05e with fresh-clone gate results | closed |
| T-11-12 | Repudiation (tracking marked complete before verification) | REQUIREMENTS.md, ROADMAP, STATE.md | medium | mitigate | DEBT-01..04 still unchecked and `Pending`; ROADMAP Phase 11 not marked complete | closed |
| T-11-SC | Tampering (package installs) | npm/pip/cargo | low | accept | No package-manager install; stdlib Python, git, curl, shasum only | closed |

*Status: open · closed · open — below high threshold (non-blocking)*
*Severity: critical > high > medium > low — only open threats at or above workflow.security_block_on count toward threats_open*
*Disposition: mitigate (implementation required) · accept (documented risk) · transfer (third-party)*

---

## Accepted Risks Log

| Risk ID | Threat Ref | Rationale | Accepted By | Date |
|---------|------------|-----------|-------------|------|
| AR-11-01 | T-11-SC | No package-manager install happens in this phase; only stdlib Python, git, curl and shasum are used | plan-time threat model (11-01/02/03-PLAN) | 2026-11-14 |

*Accepted risks do not resurface in future audit runs.*

---

## Security Audit Trail

| Audit Date | Threats Total | Closed | Open | Run By |
|------------|---------------|--------|------|--------|
| 2026-11-14 | 13 | 13 | 0 | gsd-secure-phase orchestrator (ASVS L1 grep-depth; auditor skipped per short-circuit rule) |

**Out-of-phase observation (not a Phase 11 threat):** the public `origin/main` tip (034b933, 2026-11-09) contains 102 paths under `.planning/` and `.claude/`, reachable since 9b72968 (2026-07-19). This predates Phase 11 and is outside its register, but it bears on the release recipe Phase 11 corrected: the clean-branch release path should be confirmed to exclude these before the next publish.

---

## Sign-Off

- [x] All threats have a disposition (mitigate / accept / transfer)
- [x] Accepted risks documented in Accepted Risks Log
- [x] `threats_open: 0` confirmed
- [x] `status: verified` set in frontmatter

**Approval:** verified 2026-11-14
