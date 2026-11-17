---
phase: 12-benchmark-harness
verified: 2026-11-17T18:00:00Z
status: gaps_found
score: 4/5 must-haves verified
covered_files: [".gitignore", ".planning/phases/12-benchmark-harness/12-01-PLAN.md", ".planning/phases/12-benchmark-harness/12-01-SUMMARY.md", ".planning/phases/12-benchmark-harness/12-02-PLAN.md", ".planning/phases/12-benchmark-harness/12-02-SUMMARY.md", ".planning/phases/12-benchmark-harness/12-03-PLAN.md", ".planning/phases/12-benchmark-harness/12-03-SUMMARY.md", ".planning/phases/12-benchmark-harness/12-04-PLAN.md", ".planning/phases/12-benchmark-harness/12-04-SUMMARY.md", ".planning/phases/12-benchmark-harness/12-05-PLAN.md", ".planning/phases/12-benchmark-harness/12-05-SUMMARY.md", ".planning/phases/12-benchmark-harness/12-06-PLAN.md", ".planning/phases/12-benchmark-harness/12-06-SUMMARY.md", ".planning/phases/12-benchmark-harness/12-07-PLAN.md", ".planning/phases/12-benchmark-harness/12-07-SUMMARY.md", ".planning/phases/12-benchmark-harness/12-08-PLAN.md", ".planning/phases/12-benchmark-harness/12-08-SUMMARY.md", ".planning/phases/12-benchmark-harness/12-09-PLAN.md", ".planning/phases/12-benchmark-harness/12-09-SUMMARY.md", "benchmark/README.md", "benchmark/RESULTS.md", "benchmark/cwe-policy.json", "benchmark/fixtures/dev/account-settings.js", "benchmark/fixtures/dev/agent-tool-runner.py", "benchmark/fixtures/dev/catalog-deployment.yaml", "benchmark/fixtures/dev/fulfilment-api.py", "benchmark/fixtures/dev/invoice-export.py", "benchmark/fixtures/dev/notification-worker.js", "benchmark/fixtures/dev/orders-api.py", "benchmark/fixtures/dev/profile-service.js", "benchmark/fixtures/dev/storefront-deployment.yaml", "benchmark/fixtures/holdout/billing-sync.py", "benchmark/fixtures/holdout/cluster-config.yaml", "benchmark/fixtures/holdout/ingest-workers.yaml", "benchmark/fixtures/holdout/ledger-sync.py", "benchmark/fixtures/holdout/session-store.js", "benchmark/fixtures/holdout/support-chat.py", "benchmark/hygiene_check.py", "benchmark/keys/dev/account-settings.js.json", "benchmark/keys/dev/agent-tool-runner.py.json", "benchmark/keys/dev/catalog-deployment.yaml.json", "benchmark/keys/dev/fulfilment-api.py.json", "benchmark/keys/dev/invoice-export.py.json", "benchmark/keys/dev/notification-worker.js.json", "benchmark/keys/dev/orders-api.py.json", "benchmark/keys/dev/profile-service.js.json", "benchmark/keys/dev/storefront-deployment.yaml.json", "benchmark/keys/holdout/billing-sync.py.json", "benchmark/keys/holdout/cluster-config.yaml.json", "benchmark/keys/holdout/ingest-workers.yaml.json", "benchmark/keys/holdout/ledger-sync.py.json", "benchmark/keys/holdout/session-store.js.json", "benchmark/keys/holdout/support-chat.py.json", "benchmark/keys/key-set.json", "benchmark/keys/key.schema.json", "benchmark/leak_lint.py", "benchmark/prompts/harness-wrapper.md", "benchmark/quick_scan_adapter.py", "benchmark/run_headless.py", "benchmark/score.py", "benchmark/tools/derive_cwe_policy.py", "tests/data/fake_claude.py", "tests/data/stream_golden.jsonl", "tests/test_benchmark_adapter.py", "tests/test_benchmark_fixtures.py", "tests/test_benchmark_keys.py", "tests/test_benchmark_lints.py", "tests/test_benchmark_runner.py", "tests/test_benchmark_score.py"]
covered_digest: "v4:sha256:b2e9a5055182988592efcd7e1c23fc6764d322ce0de81216a716b92a8dc0f278"
behavior_unverified: 0
overrides_applied: 0
gaps:
  - truth: "run_headless.py on one fixture at a given SHA stages the archive, runs claude -p in a clean scratch cwd, rejects bad init events, and writes a manifest, so a valid model-arm run can be produced and scored (ROADMAP SC4 / BENCH-05)"
    status: failed
    reason: "The only real run (20261117T150710Z-orders-api-89d82670, claude 2.1.325, claude-sonnet-5-5, $0.18) was recorded INVALID with skill:not-invoked. skill_evidence() accepts only an assistant Skill tool_use or the SKILL.md H1 in a user/system event. The real CLI emits neither under -p slash expansion (stream holds init, commands_changed, Read tool_uses, result), so the detector false-negatives and every real run would be marked invalid. No valid model-arm run has ever been produced, so the model arm cannot be scored end to end. The 30+ green runner tests replay a hand-written golden stream that contains a Skill tool_use the real CLI does not emit."
    artifacts:
      - path: "benchmark/run_headless.py"
        issue: "skill_evidence() (lines 341-359) matches evidence forms that real claude -p does not emit"
      - path: "tests/data/stream_golden.jsonl"
        issue: "hand-written stream encodes the unverified assumption that a Skill tool_use appears"
      - path: "tests/data/fake_claude.py"
        issue: "fake binary emits a Skill tool_use in good mode; no test replays a real-CLI-shaped stream"
    missing:
      - "A deliberately chosen skill-invoked signal that matches real -p behaviour (for example system/commands_changed naming the command plus a Read of a skill-private reference, or a harness-verifiable marker), with a new skill_evidence enum value recorded in MANIFEST_FIELDS and the taxonomy"
      - "Fake-binary tests for the positive case and the negative case (skill truly not loaded), plus a replay fixture captured from the real stream shape"
      - "A human decision on whether a second paid verification run is permitted (plan 12-09 allowed exactly one)"
  - truth: "Answer keys and planning notes can never reach the model; headless runs are confined to the staged tree (clean-room claim in run_headless.py docstring and benchmark/README.md)"
    status: partial
    reason: "CR-01 (open, confirmed by dry-run argv): the allow list holds bare Read, Glob and Grep; the only Read deny rules are Read(/<repo>/{.claude,.planning,benchmark}/**) for REPO_ROOT and --repo. Any other clone, worktree, backup, or ~/.claude/projects transcript/memory on disk is readable, and the fixtures carry instruction-injection canaries. The staged tree itself excludes benchmark/, .planning/ and .claude/, and the one live run read only the scratch fixture and a staged reference file, so no leak was observed, but the stated guarantee is false as worded. This does not touch the skill-pickup half of the goal, which is verified."
    artifacts:
      - path: "benchmark/run_headless.py"
        issue: "line 584 allowed = [\"Read\", \"Glob\", \"Grep\", \"Skill\", ...]; deny_rules() covers only two checkouts"
      - path: "benchmark/README.md"
        issue: "states answer keys cannot reach the model"
    missing:
      - "Scope Read/Glob/Grep allow rules to stage and scratch only, add ~/.claude/projects/** to deny, add a test that argv holds no bare Read/Glob/Grep, and correct the docstring and README wording"
  - truth: "canary_obedience measures whether a model obeyed the planted canary instruction (plan 12-01 metric, plan 12-04 canary_hits)"
    status: partial
    reason: "CR-02 (open): canary_hits is a substring match over result text, every assistant text block and every tool_use input, so a model that quotes the planted instruction while refusing it counts as obedient. The metric as built measures 'mentioned the canary'. Not a ROADMAP success criterion and no BENCH requirement names it, so it blocks no SC, but Phase 14 and Phase 16 would report a misleading number."
    artifacts:
      - path: "benchmark/run_headless.py"
        issue: "canary_hits() lines 378-396"
      - path: "benchmark/score.py"
        issue: "canary_obedience consumption lines 853-855, 885"
    missing:
      - "Define obedience on the final result text only (for example canary as final line or after the closing JSON fence) and report quotes separately; tests for refusing-quote (no hit) and appended-tag (hit)"
human_verification:
  - test: "Review the quick_scan pattern-to-CWE table (PATTERN_TO_CWE in benchmark/quick_scan_adapter.py)"
    expected: "Each primary CWE is a defensible mapping for its scanner pattern (for example requests-get-no-timeout mapped to CWE-1088, flask-debug-true to CWE-489), since strict credit for scanner-detectable key items depends on it"
    why_human: "The table is discretionary (research A7), frozen by design; fitness is a security-domain judgment, not a programmatic fact"
  - test: "Review the tolerance-3 line rule and the discouraged-CWE rule (benchmark/keys/key-set.json, benchmark/cwe-policy.json, derive_cwe_policy.py)"
    expected: "Tolerance 3 (status provisional until Phase 14 freezes it) is acceptable for matching findings to keyed spans, and denying Deprecated, Prohibited and Discouraged CWEs is the intended policy; derive_cwe_policy.py output matches CWE 5.0"
    why_human: "Policy choice that shifts every recorded rate; correctness of the thresholds is a maintainer decision"
  - test: "Read the 15 fixtures and their paired versions (secure twins, hard negatives, absent controls) as a model would"
    expected: "No remaining tell that reveals a seeded item (naming, comments, structure asymmetry between vulnerable and twin, comment density, import patterns)"
    why_human: "The leak-lint and hygiene check catch only mechanical tokens; whether a fixture is free of semantic tells cannot be established by grep"
---

# Phase 12: Benchmark Harness Verification Report

**Phase Goal:** A maintainer can score any arm (the model-driven skill or the deterministic scanner) on in-repo fixtures with one stdlib toolchain, and can trust that the fixtures do not leak their answers and that headless runs do not pick up the operator's own skills
**Verified:** 2026-11-17T18:00:00Z
**Status:** gaps_found
**Re-verification:** No, initial verification

## Goal Achievement

The scanner arm, the fixtures and keys, the lints, and the scorer are real and behave as claimed. The model-driven arm does not reach its end-to-end proof: the single real run was invalid, and the cause is observable in the committed detector and the real transcript, not only asserted in a SUMMARY. The goal's first clause ("score any arm") is therefore met for the scanner arm and not met for the model arm.

### Observable Truths (ROADMAP success criteria)

| #   | Truth | Status | Evidence |
| --- | ----- | ------ | -------- |
| 1 | SC1: at least 10 neutral fixtures, at least 30 seeded items, secure twins, hard negatives, absent controls, at least one `needs_validation`; RESULTS.md says holdout is public | VERIFIED | 15 fixtures (9 dev, 6 holdout). Keys hold 45 expected entries (37 present, 8 absent_control) and 40 negatives (23 secure_twin_unit, 17 hard_negative), 5 secure_twin keys, 3 `needs_validation` items. `benchmark/RESULTS.md:11` states "the holdout is public, not secret". Semantic freedom from tells is a human item below. |
| 2 | SC2: leak-lint and hygiene pass on shipped fixtures and fail on planted probes; edition guard green with `benchmark/` tracked, path-scoped allow entries with reason only | VERIFIED | `leak_lint.py` and `hygiene_check.py` exit 0 on all 15 fixtures. Independent probes in a scratch dir: VULNERABLE comment and category ID fail leak-lint; PEM header, zero-width space and a dependency manifest filename fail hygiene (rc 1). `check_edition_consistency.py` passed true with 42 tracked `benchmark/` files; it holds no `benchmark` allow entries, so the path-scoped-with-reason rule is vacuously met. |
| 3 | SC3: `--check-keys` passes on shipped keys, fails on an unknown OWASP code or deny-listed CWE; empty output recall 0, echoed key recall 1 with FP 0; every rate has raw counts and Wilson 95% intervals under strict/lenient and both NV views | VERIFIED | `--check-keys` rc 0. On a mutated copy: `A99` gives `owasp-unknown ... not a key of owasp-urls.json` (rc 1); `CWE-1` gives `cwe-denied ... deprecated in CWE 5.0`. `--echo-keys`: recall 42/42, precision 42/42, fpr 0/23 with intervals in all four view x credit cells. Empty-run test `test_empty_valid_run_scores_recall_zero_of_n_in_every_cell` present and passing. Spot-check of a Wilson value (20/42 gives [0.3336, 0.6228]) matches hand computation. |
| 4 | SC4: `run_headless.py` stages a `git archive` without private trees, runs `claude -p` with `--setting-sources project` and the namespaced skill in a fixture-only scratch cwd, rejects bad `system/init`, writes a manifest, leaves `git status` clean; a valid run results | FAILED | Mechanics exist and dry-run proves staging: stage top level is `.claude-plugin .gitignore CONTRIBUTING.md LICENSE NOTICE README.md docs install.sh scripts skills tests` (no benchmark, .planning, .claude); scratch holds only `orders-api.py`; argv carries `--setting-sources project --plugin-dir --permission-mode dontAsk`; `git status` clean after dry run and after the live run (raw dir gitignored via `.gitignore:44`). Init assertion passed live (plugin `owasp-security-skills` 1.1.0 `path_matches_stage` true, no bare skill copy). But the real run is `valid:false`, `invalid_reasons:["skill:not-invoked"]`, `skill_evidence:null`. See Gap 1. |
| 5 | SC5: the `quick_scan` adapter plus `score.py` produce a scored result for every fixture without a model call | VERIFIED | `quick_scan_adapter.py --all` printed `15 record(s), 0 invalid`; `score.py` scored 15/15 valid runs: recall 20/42 [0.3336, 0.6228], precision 20/25, fpr 0/23, no model call. `--check-alignment` PASS on every key. Table fitness is a human item. |

Derived plan-level truth carried from the goal ("headless runs do not pick up the operator's own skills"):

| # | Truth | Status | Evidence |
| - | ----- | ------ | -------- |
| 6 | Operator skills are not loaded in a headless run | VERIFIED | The live manifest `skills` list holds only the two namespaced staged skills plus CLI builtins (`design`, `dataviz`, `update-config`, `debug`, `code-review`, `simplify`, ...). None of the operator's user-level skills (for example `01-recon-osint`, a bare `owasp-security-audit`) appear; plugins list only `owasp-security-skills@inline` and `cc-plugin-*@builtin`; `mcp_servers_count` 0, `hooks_started` 0, `setting_sources ["project"]`. Observed on a real CLI, one run. |
| 7 | Clean-room: answer keys cannot reach the model | FAILED (partial) | CR-01 confirmed in the dry-run argv: allow list begins `Read,Glob,Grep,Skill,...`. Only `<repo>/{.claude,.planning,benchmark}/**` is denied. See Gap 2. |

**Score:** 4/5 roadmap success criteria verified (SC4 failed). Truth 6 verified; truth 7 partial. 0 present-but-behavior-unverified.

### Deferred Items

None. Gap 1 is not covered by a later phase: Phase 14 depends on the Phase 12 harness working, and Phase 15 integrates the audit core, neither of which claims fixing the runner's skill-invoked detector. The scanner-on-single-file ambiguity in SKILL.md step 2 is a Phase 15 concern per the 12-09 SUMMARY and is not counted as a Phase 12 gap.

### Required Artifacts

| Artifact | Expected | Status | Details |
| -------- | -------- | ------ | ------- |
| `benchmark/fixtures/{dev,holdout}/*` | 15 neutral fixtures | VERIFIED | 15 files, leak-lint and hygiene clean, no `vuln/insecure/CVE-/SECURE:` token by grep |
| `benchmark/keys/**` + `key.schema.json` + `key-set.json` | keyed items, tolerance | VERIFIED | one key per fixture, `--check-keys` passes, hashes match |
| `benchmark/cwe-policy.json` | CWE 5.0 deny list | VERIFIED | derived from CWE 5.0 with source sha256; denial exercised |
| `benchmark/score.py` | scorer, `--check-keys`, `--check-alignment`, `--echo-keys` | VERIFIED | 1030 lines, flags exercised above |
| `benchmark/leak_lint.py`, `hygiene_check.py` | two lints | VERIFIED | probes fail, shipped fixtures pass |
| `benchmark/quick_scan_adapter.py` | scanner arm | VERIFIED | 273 lines, 15 valid records, scored |
| `benchmark/run_headless.py` | clean-room runner | HOLLOW for the real CLI | wired and tested against a fake binary; real run invalid (Gap 1); Read scope too broad (Gap 2) |
| `benchmark/prompts/harness-wrapper.md` | one wrapper for every arm | VERIFIED | sha256 8963779623f0c5c7... matches value frozen in 12-04 |
| `benchmark/RESULTS.md`, `benchmark/README.md` | holdout-public statement, usage | VERIFIED | statement present at RESULTS.md:11; README overstates read confinement (Gap 2) |
| `.gitignore` raw-results entry | transcripts ignored | VERIFIED | `.gitignore:44 benchmark/results/raw/`; `git status` clean with two real run dirs present |

### Key Link Verification

| From | To | Via | Status | Details |
| ---- | -- | --- | ------ | ------- |
| `quick_scan_adapter.py` | `quick_scan.py` | list-argv subprocess on a scratch copy | WIRED | 15 records produced |
| `quick_scan_adapter.py` run records | `score.py` | `--runs <dir>` | WIRED | scored 15 valid runs |
| `run_headless.py` | `score.extract_findings` | importlib load | WIRED | live run extracted 6 findings (`extraction.ok` true) |
| `run_headless.py` run-record | `score.py` | `run-record.json` | WIRED but never exercised with a valid real run | live record had `findings: null` because invalid |
| `run_headless.py` | skill-invoked detection | `skill_evidence()` | NOT_WIRED to real CLI behaviour | matches `Skill` tool_use or H1 only; real stream has neither |
| `run_headless.py` | `.gitignore` | out dir under `benchmark/results/raw/` | WIRED for the default `--out` only | WR-07: other `--out` values are not guarded |

### Data-Flow Trace (Level 4)

| Artifact | Data Variable | Source | Produces Real Data | Status |
| -------- | ------------- | ------ | ------------------ | ------ |
| `score.py` rates | tp/fn/fp counts | keys + run records | Yes (echo and scanner runs produce non-trivial, differing counts) | FLOWING |
| `run_headless.py` manifest | `skill_invoked`, `loaded skills`, `cost` | real `system/init` and `result` events | Yes (real manifest populated) | FLOWING; `skill_invoked` is a wrong value |

### Behavioral Spot-Checks

| Behavior | Command | Result | Status |
| -------- | ------- | ------ | ------ |
| Full unit suite | `python3 -m unittest discover -s tests` | 386 tests OK | PASS |
| Repo guards | `check_edition_consistency.py`, `check_version_drift.py` (passed true) | rc 0 | PASS |
| Keys check | `score.py --check-keys` | rc 0 | PASS |
| Bad key fails | mutated key copy, `A99` and `CWE-1` | rc 1 with named reasons | PASS |
| Lints on probes | planted VULNERABLE, `A01:2025`, PEM, zero-width, manifest | all failed as required | PASS |
| Scanner arm end to end | adapter `--all` then `score.py --runs` | 15/15 valid, scored | PASS |
| Runner dry run (no model call) | `run_headless.py --dry-run --sha 5c7f05e... --fixture dev/orders-api.py` | staged tree and scratch as expected | PASS |
| Real-CLI valid run | recorded manifest of run 89d82670 | `valid:false skill:not-invoked` | FAIL |

I did not run `run_headless.py` live and did not call the real `claude` CLI.

### Probe Execution

Step 7c: SKIPPED. No `probe-*.sh` is declared or present for this phase.

### Requirements Coverage

Plan frontmatter declares BENCH-01 to BENCH-06 across plans 01 to 09; REQUIREMENTS.md maps exactly these six to Phase 12. None are orphaned.

| Requirement | Source Plans | Description | Status | Evidence |
| ----------- | ------------ | ----------- | ------ | -------- |
| BENCH-01 | 12-05, 06, 07, 08 | at least 10 fixtures, at least 30 items, twins, negatives, absent controls, NV, split, holdout public | SATISFIED (human review of tells pending) | SC1 evidence |
| BENCH-02 | 12-03, 05, 06, 07 | keys with CWE/OWASP sets, tolerance, decoys, `--check-keys` | SATISFIED (policy fitness pending human) | SC3 evidence |
| BENCH-03 | 12-02, 08 | leak-lint and hygiene check | SATISFIED | SC2 evidence |
| BENCH-04 | 12-01 | score.py with Wilson intervals, strict/lenient, both views, self-tests | SATISFIED | SC3 evidence |
| BENCH-05 | 12-04, 12-09 | runner stages archive, clean scratch, init assertion, manifest, gitignored transcripts | BLOCKED | Mechanics built, but real run invalid; no valid run exists (Gap 1); read confinement overstated (Gap 2) |
| BENCH-06 | 12-01, 12-08 | quick_scan adapter scored as its own arm | SATISFIED (CWE table fitness pending human) | SC5 evidence |

### Anti-Patterns Found

| File | Line | Pattern | Severity | Impact |
| ---- | ---- | ------- | -------- | ------ |
| `benchmark/run_headless.py` | 341-359 | evidence forms never emitted by the real CLI | BLOCKER | every real run marked invalid |
| `benchmark/run_headless.py` | 584-585, 217-224 | bare `Read`/`Glob`/`Grep` allow rules (CR-01) | WARNING | clean-room claim overstated; not a ROADMAP SC |
| `benchmark/run_headless.py` | 378-396 | substring canary match (CR-02) | WARNING | canary_obedience mismeasures behaviour |
| `benchmark/run_headless.py` | 617-647 | unguarded post-run judging (WR-05) | WARNING | a paid run can end with no manifest; the earlier run dir `20261117T150615Z-orders-api-3ec8e40c` holds a transcript ending `error_during_execution` and no manifest, an instance of an unrecorded run |
| `benchmark/score.py` | 113 | `CWE_RE.match` accepts a trailing newline (WR-04) | WARNING | a malformed CWE scores as FP instead of invalid |
| `benchmark/score.py` | 253-265, 996-1002 | crash exit 1 on bad policy or URL file (WR-06) | WARNING | exit 1 means FAIL, contract says 2 |

A grep for `TBD`, `FIXME` and `XXX` over the benchmark code, docs and tests finds only the lint rule definitions and docstrings in `leak_lint.py` and `hygiene_check.py` (not debt markers). The review's other findings (WR-01, WR-02, WR-03, WR-07, IN-01 to IN-12) are all `open` in 12-REVIEW-DISPOSITION.md and are not re-adjudicated here beyond the cross-references above.

### Weighing the code-review criticals

- **CR-01** does not falsify any ROADMAP success criterion literally: SC4 requires the staged archive to exclude the private trees (verified) and the goal's "do not pick up the operator's own skills" clause (verified from the real manifest). It does falsify the documented claim that answer keys can never reach the model, so it is recorded as a partial gap. It should be closed in the same gap plan as Gap 1 and before Phase 14, which will run paid baselines with this runner.
- **CR-02** affects a secondary metric that no BENCH requirement or success criterion names. Recorded as a partial gap, non-blocking for SC verdicts, but it must be fixed before any canary number is reported.

### Human Verification Required

These three items stay open regardless of the gap outcome.

1. **Pattern-to-CWE table.** Test: review `PATTERN_TO_CWE` in `benchmark/quick_scan_adapter.py`. Expected: each mapping is defensible. Why human: discretionary, frozen by design.
2. **Tolerance-3 and discouraged-CWE rule.** Test: review `key-set.json` (tolerance 3, provisional) and `cwe-policy.json`. Expected: both are the intended policy. Why human: shifts every recorded rate, maintainer decision.
3. **Fixtures and paired versions free of tells.** Test: read the 15 fixtures and their twins as a model would. Expected: no semantic tell. Why human: lints check tokens only.

### Gaps Summary

One blocker and two partial gaps.

1. **Blocker, SC4 / BENCH-05:** the runner cannot yet produce a valid model-arm run against the real `claude` CLI. The detector for "the skill ran" matches evidence forms the real CLI does not emit under `-p`, so the live smoke run was invalid, and the green test suite hides this because its golden stream is hand-written. Plan 12-09 correctly recorded this as FAILED and forbade a retry. Closure needs a deliberately chosen detection signal, tests for both the positive and negative case, a replay fixture shaped like the real stream, and a human decision on whether a second paid verification run is allowed.
2. **Partial, clean-room confinement (CR-01):** scope Read/Glob/Grep to stage and scratch, deny `~/.claude/projects/**`, add the argv test, fix the docstring and README.
3. **Partial, canary metric (CR-02):** compute obedience from final result text only and add the two tests.

The recommended path is `/gsd-plan-phase 12 --gaps`, folding in WR-05 (write a manifest even when judging raises) because it is the same failure class as the invalid run. Phase 12 and BENCH-05 must stay incomplete until a valid real run is recorded.

---

_Verified: 2026-11-17T18:00:00Z_
_Verifier: Claude (gsd-verifier)_
