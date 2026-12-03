---
status: complete
phase: 07-llm-top-10-2026-refresh
source: [07-VERIFICATION.md]
started: 2026-10-04T00:00:00Z
updated: 2026-10-04T12:00:00Z
---

## Current Test

[testing complete]

## Tests

### 1. CC BY-SA 4.0 licensing of llm.md (WR-03)
expected: Maintainer decision on attribution/ShareAlike notice or per-file license note.
result: pass

### 2. Mislabeled example in prompt-injection.txt (WR-01)
expected: Section at lines ~81-130 (labeled LLM10:2026, shows PII/key leakage) is retitled LLM02:2026, or a real output-handling example is added; vulnerable-patterns.md row matches.
result: pass
note: initially reported as an issue (section labeled LLM10:2026 but showed PII/key leakage). Fix verified: prompt-injection.txt:81 now LLM02:2026 Sensitive Information Disclosure; vulnerable-patterns.md:25 lists LLM01/LLM02/LLM03/LLM06. Commit 3d5d59c.

### 3. Near-verbatim overlap with OWASP text (IN-01)
expected: Human read of llm.md beside the OWASP source confirms wording is adequately paraphrased (LLM09 contrast sentence flagged).
result: pass
note: overlap diff run (max shared 6-gram coverage 12% pre-edit); LLM09 bullet and cross-reference list reworded, LLM09 now 7%

## Summary

total: 3
passed: 3
issues: 0
pending: 0
skipped: 0
blocked: 0

## Gaps

- gap_id: G-07-2
  truth: "Example section labeled with the correct LLM 2026 code; vulnerable-patterns.md row matches"
  status: resolved
  reason: "Section showed PII/key leakage under LLM10:2026 (Improper Output Handling); correct item is LLM02:2026"
  severity: major
  test: 2
  resolved_by: inline fix (user-directed)
  resolved_at: 2026-10-04
