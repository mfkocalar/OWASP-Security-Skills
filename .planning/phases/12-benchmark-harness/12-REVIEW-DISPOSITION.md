---
phase: 12-benchmark-harness
source: 12-REVIEW.md
updated: 2026-11-17
---

# Phase 12: Review Disposition

One row per finding in 12-REVIEW.md. Default disposition is `open`; triage happens in gap planning (`/gsd-plan-phase 12 --gaps`).

| ID | Severity | Title | Disposition | Note |
|----|----------|-------|-------------|------|
| CR-01 | critical | Bare `Read`/`Glob`/`Grep` allow rules defeat the clean-room; only two checkout paths are denied | open |  |
| CR-02 | critical | `canary_hits` counts a model that quotes the planted instruction as "obeying" it | open |  |
| WR-01 | warning | The audited fixture comes from the working tree and is never tied to `--sha` or to the key | open |  |
| WR-02 | warning | Run records carry no SHA or plugin version, and the scorer pools across them | open |  |
| WR-03 | warning | Model-controlled text flows into `invalid_reasons` unsanitized | open |  |
| WR-04 | warning | `validate_findings` uses `CWE_RE.match`, so `"CWE-89n"` passes the minimal profile | open |  |
| WR-05 | warning | Post-run judging is unguarded, so one odd event shape drops a paid run with no manifest or record | open |  |
| WR-06 | warning | `--check-keys` and `--check-alignment` can crash with exit 1, which means "FAIL", despite the documented contract | open |  |
| WR-07 | warning | Scrubbing covers only `manifest.json`; the rest of the run directory keeps local paths and model text | open |  |
| IN-01 | info | `skill_evidence()` design observations (the 12-09 failure itself is not re-reported) | open | relates to the 12-09 skill:not-invoked gap |
| IN-02 | info | Dead code in the runner | open |  |
| IN-03 | info | Numeric arguments are validated loosely | open |  |
| IN-04 | info | The fixture file name is used unvalidated in the prompt and in Bash allow rules | open |  |
| IN-05 | info | Process handling edges | open |  |
| IN-06 | info | Pre-existing auto-memory branch cannot occur for a fresh scratch directory (necessity) | open |  |
| IN-07 | info | Memory cleanup leftovers are silent, and the fallback key convention is unverified | open |  |
| IN-08 | info | `scan_fixture` raises on a missing scanner instead of returning an invalid record | open |  |
| IN-09 | info | Allow-rule list: docstring drift, one unreachable rule, one unverified assumption | open |  |
| IN-10 | info | Invisible-character check misses non-`Cf` invisible code points | open |  |
| IN-11 | info | `derive_cwe_policy.py` reads and parses its input without size limits | open |  |
| IN-12 | info | Test reliability issues | open |  |
