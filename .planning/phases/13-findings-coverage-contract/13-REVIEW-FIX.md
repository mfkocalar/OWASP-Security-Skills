---
phase: 13-findings-coverage-contract
fixed_at: 2026-12-01T14:19:02Z
review_path: .planning/phases/13-findings-coverage-contract/13-REVIEW.md
iteration: 1
findings_in_scope: 3
fixed: 3
skipped: 0
status: all_fixed
---

# Phase 13: Code Review Fix Report

**Fixed at:** 2026-12-01T14:19:02Z
**Source review:** `.planning/phases/13-findings-coverage-contract/13-REVIEW.md`
**Iteration:** 1

**Summary:**

- Findings in scope: 3
- Fixed: 3
- Skipped: 0

## Fixed Issues

### CR-01: Warnings can exhaust the shared diagnostic budget and suppress later validation errors

**Status:** fixed: requires human verification
**Files modified:** `skills/owasp-security-audit/scripts/validate_findings.py`, `tests/test_validate_findings_semantics.py`
**Commit:** `c8bee52`
**Applied fix:** Capped error and warning diagnostics independently and added a regression test that saturates warnings before a later malformed CWE. Invalidity now remains fail-closed.

### CR-02: Findings need not be linked from a `candidate` coverage unit

**Status:** fixed: requires human verification
**Files modified:** `skills/owasp-security-audit/scripts/validate_findings.py`, `skills/owasp-security-audit/references/output-contract.md`, `tests/test_validate_findings.py`, `tests/test_validate_findings_semantics.py`, `tests/test_output_contract.py`
**Commit:** `6c89ac6`
**Applied fix:** The validator now requires every finding ID to be linked from a matching category/path coverage unit with `status: candidate`. Golden fixtures, contract prose, positive cases, and negative cases were updated consistently.

### CR-03: The public Draft-07 schema uses Python-only regex anchors

**Status:** fixed
**Files modified:** `skills/owasp-security-audit/assets/schemas/findings.schema.json`, `skills/owasp-security-audit/scripts/validate_findings.py`, `tests/test_validate_findings.py`
**Commit:** `91685aa`
**Applied fix:** Replaced Python-only anchors with a portable ECMAScript-compatible exact pattern, retained CLI exactness with `re.fullmatch`, and added a dependency-free Node.js compatibility test covering valid, embedded, prefixed/suffixed, LF, and CR variants.

## Verification

Verification was run first in the isolated review-fix worktree and then repeated from the main checkout after the fast-forward:

- Focused Phase 13 tests: 52 passed
- Output-contract guard: passed
- Skill lint, edition consistency, and version-drift guards: passed in the isolated worktree
- Full repository suite: 485 passed in the main checkout

The initial full-suite attempt in the isolated worktree hit the sandbox's write restriction for ignored benchmark output. Re-running from the writable main checkout passed all 485 tests.

---

_Fixed: 2026-12-01T14:19:02Z_
_Fixer: Codex (gsd-code-fixer)_
_Iteration: 1_
