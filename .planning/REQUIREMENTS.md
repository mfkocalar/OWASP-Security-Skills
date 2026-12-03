# Requirements: OWASP Security Skills — v1.2 Measured Audit Core

**Defined:** 2026-11-14
**Core Value:** A security engineer or developer can install the collection into Claude Code and get accurate, current, OWASP-grounded security review — reference content matching the latest published OWASP editions, packaging matching the official skill spec.
**Milestone goal:** Turn the repo's OWASP knowledge into a verifiable, measurable audit-output layer that any auditor can consume — and prove each improvement against a baseline.
**Research:** `.planning/research/SUMMARY.md` (25 resolved conflicts are binding; field names below follow its reconciled contract).

## v1.2 Requirements

### Debt paydown (must land before the baseline SHA is frozen)

- [x] **DEBT-01**: `asvs.md` enumerates the ASVS 5.0.0 V10 and V17 requirements as versioned `v5.0.0-X.Y.Z` bullets at their CSV levels, sourced from the pinned OWASP/ASVS commit, so every ASVS chapter is complete (v1.1 Phase 8 WR-01)
- [x] **DEBT-02**: The audit `SKILL.md` ASVS guidance no longer tells the auditor to "read end-to-end" a now ~300-requirement file; it points to chapter-scoped reading instead (v1.1 Phase 8 WR-02)
- [x] **DEBT-03**: The deferred v1.1 wording nits (Phase 6 IN-01, Phase 7 IN-02..04, Phase 8 IN-01/02, Phase 9 IN-01..03) are each fixed or explicitly closed with a reason
- [x] **DEBT-04**: `tests/` ships in the public release (release recipe pathspec and README repo tree list it) and CONTRIBUTING documents `python3 -B -m unittest discover`

### Benchmark harness (`benchmark/` at repo root, stdlib only)

- [x] **BENCH-01**: `benchmark/fixtures/` holds ≥10 neutral, unlabeled fixture files carrying ≥30 seeded items, with secure twins, hard negatives (safe code that looks dangerous), absent-control cases and ≥1 case whose correct answer is `needs_validation`; split into `dev/` and `holdout/`, both public, and RESULTS.md states the holdout is public, not secret
- [x] **BENCH-02**: Answer keys list expected items with accepted CWE and OWASP code sets, a fixed line tolerance, decoys and absent-control entries; `score.py --check-keys` fails on any code not in `owasp-urls.json` or any CWE on the deny list
- [x] **BENCH-03**: A leak-lint fails if any fixture contains answer-revealing tokens (`VULNERABLE`, `SECURE:`, `vuln`, `insecure`, `CVE-`, OWASP category IDs), and a hygiene check fails on provider-format secrets, PEM blocks, dependency manifests or literal invisible characters in fixtures
- [x] **BENCH-04**: `score.py` reports precision, recall and false-positive rate (secure-twin units with a keyed `confirmed` finding) with raw counts and Wilson 95% intervals, strict (CWE) and lenient (OWASP) credit, and confirmed-only vs confirmed+needs_validation views; synthetic self-tests prove empty output → recall 0 and echoed key → recall 1, FP 0
- [x] **BENCH-05**: `run_headless.py` stages a `git archive` of a given SHA without `benchmark/`, `.planning/` or `.claude/`, copies one fixture into a scratch cwd, runs `claude -p` with `--setting-sources project` and the namespaced skill, rejects any run whose `system/init` event does not show the staged plugin loaded cleanly, and writes a manifest (model, CLI version, SHA, fixture hash, loaded skills, cost); raw transcripts are gitignored
- [x] **BENCH-06**: A `quick_scan` adapter maps scanner output to the scorer's minimal profile so the deterministic scanner is scored as its own arm

### Baseline

- [x] **BASE-01**: Per-run cost is measured on 2–3 fixtures, then `k` (≥3), line tolerance and budget are frozen before any baseline run
- [x] **BASE-02**: The baseline runs the pre-core skill at the frozen post-debt SHA, ≥3 runs per fixture, back-to-back with a pinned model and CLI version; unparseable output counts as an invalid run, never as zero findings
- [x] **BASE-03**: `benchmark/RESULTS.md` records the baseline with SHA, model, CLI version, `k`, counts, intervals, run-to-run spread, per-fixture consistency and invalid-run count; key changes after adjudication are versioned with a reason

### Output contract (`skills/owasp-security-audit/`)

- [x] **CTR-01**: `assets/schemas/findings.schema.json` and `coverage-ledger.schema.json` (JSON Schema draft-07) define three finding branches — `confirmed` (requires severity, `detection_confidence`, evidence, fix, a survived refutation), `needs_validation` (no severity; requires `potential_impact` and `open_question`), `rejected` (requires a counter-evidence `file:line` pointer) — with severity and `detection_confidence` as separate fields
- [x] **CTR-02**: `scripts/validate_findings.py` (stdlib) interprets the shipped schemas, fails closed on unsupported keywords, rejects booleans-as-integers, NaN/Infinity and duplicate keys, caps size/depth, uses exit codes 0/1/2, and passes golden-valid and negative test vectors
- [x] **CTR-03**: The validator's semantic checks enforce unique finding IDs, safe repo-relative paths, OWASP codes resolving in `owasp-urls.json`, ASVS IDs matching `v5.0.0-X.Y.Z`, a CWE 5.0 policy list (hard-fail deprecated/prohibited, warn discouraged), valid ledger references, and an optional `--root` check that each quoted line exists at the cited location
- [x] **CTR-04**: The coverage ledger has one unit per category of every standard the run lists (categories from `owasp-urls.json`; ASVS by chapter V1–V17), uses six statuses (`reviewed`, `candidate`, `blocked`, `not_reviewed`, `out_of_scope`, `not_applicable`) with no "secure/pass/clean" status, and a missing category is a validation error
- [x] **CTR-05**: A sync guard fails if schema enums or required fields drift from `SKILL.md` and the references, and a test proves the scorer's minimal profile (`file`, `line`, `cwe`, `owasp`, `status`) is a subset of the schema for scoreable findings
- [x] **CTR-06**: A documented mapping table shows how each finding field maps to SARIF 2.1.0 (documentation only; no converter)

### Skill integration

- [ ] **SKL-01**: The `SKILL.md` report template moves verbatim to `references/report-template.md` (diff-checked), the body stays within the lint budget, and the frontmatter `description` (and its `docs/SKILL-STRUCTURE.md` mirror) is unchanged
- [ ] **SKL-02**: The audit workflow initializes the ledger, assigns severity and `detection_confidence` separately, runs a refutation step from `references/refutation.md` (checklist, `file:line` pointer requirement, outcome mapping, rationalizations-to-reject table), emits JSON, runs the validator, and renders the markdown report from the JSON
- [ ] **SKL-03**: An explicit audit returns the markdown report plus the findings JSON as an inline block; JSON is written to a file only when the user asks or the benchmark harness requests it; casual security questions keep the conversational behaviour
- [ ] **SKL-04**: `docs/SKILL-STRUCTURE.md`, README and CONTRIBUTING describe the schemas, validator, refutation step and the `benchmark/` carve-out

### Re-measurement and release

- [ ] **MEAS-01**: The core is re-measured with the same harness, `k`, model and wrapper on dev and holdout; headline numbers come from holdout only, and a change is claimed only when it exceeds the baseline spread (null or negative results are recorded as such)
- [ ] **MEAS-02**: The scorer reports a false-assurance rate: the share of missed expected items that sat in a ledger unit marked `reviewed`
- [ ] **MEAS-03**: The scorer reports refutation effectiveness: kill rate on decoy/trap findings vs. true-positive loss caused by refutation
- [ ] **MEAS-04**: Version 1.2.0 lands in `plugin.json` and README together, README cites only numbers recorded in RESULTS.md, and the public release branch includes `benchmark/` and `tests/`

## Future Requirements

Deferred; tracked but not in this roadmap.

- **FUT-01**: Optional fresh-context subagent refutation variant, measured against the in-context checklist
- **FUT-02**: SARIF 2.1.0 converter script (v1.2 ships the mapping table only)
- **FUT-03**: ASVS requirement-ID existence check (v1.2 validates by pattern only)
- **FUT-04**: Verified CWE mappings for standards beyond the Top 10
- **EVAL-01** (v2, narrowed): Skill-activation eval suite in `evals/` using `claude plugin eval`

## Out of Scope

| Feature | Reason |
|---------|--------|
| Separate audit-engine skill, multi-agent hunting, waves, attempt tracking | Identity decision: the repo is an OWASP layer other auditors consume; orchestration exists elsewhere |
| Executed PoC / sandbox / DAST / test harness on target code | Static-only; `confirmed` means a complete static trace. Running untrusted code is a separate responsibility |
| External scanner adapters (Semgrep, Trivy, Gitleaks), CI/CD integration | Not needed to measure the core; revisit only if v1.2 numbers justify it |
| Incremental audit, audit history, cross-run fingerprints | Stateless-review constraint; per-document IDs suffice |
| Weighted composite score, LLM-as-judge matching, CWE catalog engine, CVSS | Hide the counts and add unverifiable judgment; research flags them as anti-features |
| `info` severity level | Keep the four levels SKILL.md already uses |
| Using `assets/examples/` as fixtures | Their `VULNERABLE`/`SECURE` labels leak the answers |
| Fixtures copied from WebGoat / Juice Shop / Cheat Sheet text | Licensing; fixtures are written in-repo under MIT |
| Requiring an API key (`--bare`) for benchmark runs | Default is `--setting-sources project`; `--bare` is an optional, separately labelled mode |

## Traceability

| Requirement | Phase | Status |
|-------------|-------|--------|
| DEBT-01 | Phase 11 | Complete |
| DEBT-02 | Phase 11 | Complete |
| DEBT-03 | Phase 11 | Complete |
| DEBT-04 | Phase 11 | Complete |
| BENCH-01 | Phase 12 | Complete |
| BENCH-02 | Phase 12 | Complete |
| BENCH-03 | Phase 12 | Complete |
| BENCH-04 | Phase 12 | Complete |
| BENCH-05 | Phase 12 | Complete |
| BENCH-06 | Phase 12 | Complete |
| CTR-01 | Phase 13 | Complete |
| CTR-02 | Phase 13 | Complete |
| CTR-03 | Phase 13 | Complete |
| CTR-04 | Phase 13 | Complete |
| CTR-05 | Phase 13 | Complete |
| CTR-06 | Phase 13 | Complete |
| BASE-01 | Phase 14 | Complete |
| BASE-02 | Phase 14 | Complete |
| BASE-03 | Phase 14 | Complete |
| SKL-01 | Phase 15 | Pending |
| SKL-02 | Phase 15 | Pending |
| SKL-03 | Phase 15 | Pending |
| SKL-04 | Phase 15 | Pending |
| MEAS-01 | Phase 16 | Pending |
| MEAS-02 | Phase 16 | Pending |
| MEAS-03 | Phase 16 | Pending |
| MEAS-04 | Phase 16 | Pending |

**Coverage:**
- v1.2 requirements: 27 total
- Mapped to phases: 27
- Unmapped: 0

---
*Requirements defined: 2026-11-14*
*Last updated: 2026-11-14 after roadmap creation (traceability filled, Phases 11–16)*
