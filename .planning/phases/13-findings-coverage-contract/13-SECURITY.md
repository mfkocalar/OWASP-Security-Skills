---
phase: "13"
slug: "findings-coverage-contract"
status: verified
threats_open: 0
asvs_level: 1
created: "2026-12-01"
---

# Phase 13 — Security

> Per-phase security contract: threat register, accepted risks, and audit trail.

## Trust Boundaries

| Boundary | Description | Data Crossing |
|----------|-------------|---------------|
| Findings JSON to parser | Reports are untrusted, potentially hostile bytes | JSON input, paths, citations and quoted evidence |
| Shipped schemas and policy to validator | Maintainer-controlled resources define accepted assertions and identifiers | Draft-07 assertions, OWASP/ASVS membership and CWE policy |
| Report references to filesystem | Optional `--root` verification follows report-controlled paths and line numbers | Repo-relative paths and bounded UTF-8 source reads |
| Output schema to consumers | Drift could alter benchmark scoring or exported interpretation | Validated findings, score projection and SARIF guidance |

## Threat Register

| Threat ID | Category | Component | Severity | Disposition | Mitigation | Status |
|-----------|----------|-----------|----------|-------------|------------|--------|
| T-13-01 | Denial of Service | JSON loader | high | mitigate | Byte, depth, evidence-size, file-count and diagnostic caps | closed |
| T-13-02 | Tampering | Schema and JSON interpretation | high | mitigate | Reject duplicate keys, non-finite numbers, unsupported schemas and unsafe references | closed |
| T-13-03 | Spoofing | Finding and ledger branches | high | mitigate | Closed verdict and ledger branches with required and forbidden fields | closed |
| T-13-04 | Spoofing | OWASP and CWE citations | high | mitigate | Pinned local editions, exact membership and CWE policy checks | closed |
| T-13-05 | Tampering | Coverage and finding links | high | mitigate | Exact category cardinality, unique IDs, cross-record links and component-wise path scope | closed |
| T-13-06 | Information Disclosure | Optional evidence reads | high | mitigate | Lexical path policy and rooted no-follow regular-file reads with redacted diagnostics | closed |
| T-13-07 | Tampering | Scorer compatibility | high | mitigate | Validate full reports and test the live five-field scorer projection and rejected exclusion | closed |
| T-13-08 | Spoofing | Contract drift | medium | mitigate | Bidirectional schema/reference/skill declaration guard with mutation tests | closed |
| T-13-09 | Repudiation | SARIF mapping | medium | mitigate | One tested disposition per schema field with verdict-safe guidance | closed |
| T-13-SC | Tampering | Dependencies | high | mitigate | Stdlib-only tools, installed-skill-relative resources and no dependency changes | closed |

*The three plan occurrences of T-13-SC were verified as one shared supply-chain control. All 12 declared threat rows are closed.*

## Accepted Risks Log

No accepted risks.

## Security Audit Trail

| Audit Date | Threats Total | Closed | Open | Run By |
|------------|---------------|--------|------|--------|
| 2026-12-01 | 12 declared rows / 10 unique IDs | 12 | 0 | gsd-security-auditor |

Evidence was verified against the implemented schemas, validator, policy assets, contract guard, SARIF mapping and their 49 focused tests.

## Sign-Off

- [x] All threats have a disposition.
- [x] Accepted risks documented (none).
- [x] `threats_open: 0` confirmed.
- [x] `status: verified` set in frontmatter.

**Approval:** verified 2026-12-01
