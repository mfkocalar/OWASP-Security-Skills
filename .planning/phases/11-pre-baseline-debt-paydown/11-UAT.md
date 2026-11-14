---
status: testing
phase: 11-pre-baseline-debt-paydown
source: [11-VERIFICATION.md]
started: 2026-11-14T21:45:00Z
updated: 2026-11-14T21:45:00Z
---

## Current Test

number: 1
name: V10/V17 paraphrase meaning check against the pinned ASVS CSV
expected: |
  Each bullet for 10.4.1-10.4.5, 10.3.5, 10.5.5 and 17.2.1 in skills/owasp-security-audit/references/asvs.md keeps every qualifier, number, protocol and condition its CSV row states, adds none, and sits under the CSV's level heading.
awaiting: user response

## Tests

### 1. V10/V17 paraphrase meaning check against the pinned ASVS CSV
Open skills/owasp-security-audit/references/asvs.md next to the pinned CSV (OWASP/ASVS commit 2b300716ebbef654788d0a14d6c878cecc70c2e9, 5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv) and compare 10.4.1-10.4.5, 10.3.5, 10.5.5 and 17.2.1. Skim a few others if desired.
expected: Each bullet keeps every qualifier, number, protocol and condition its CSV row states, adds none, and sits under the CSV's level heading. Two independent LLM reads (code reviewer, verifier) found no discrepancy; this is the human confirmation of that non-authoritative verdict.
result: [pending]

## Summary

total: 1
passed: 0
issues: 0
pending: 1
skipped: 0
blocked: 0

## Gaps
