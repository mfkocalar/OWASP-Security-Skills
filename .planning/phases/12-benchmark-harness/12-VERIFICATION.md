---
phase: 12-benchmark-harness
verified: 2026-11-17T21:30:00Z
status: gaps_found
score: 4/5 must-haves verified
covered_files: [".gitignore", ".planning/phases/12-benchmark-harness/12-01-PLAN.md", ".planning/phases/12-benchmark-harness/12-01-SUMMARY.md", ".planning/phases/12-benchmark-harness/12-02-PLAN.md", ".planning/phases/12-benchmark-harness/12-02-SUMMARY.md", ".planning/phases/12-benchmark-harness/12-03-PLAN.md", ".planning/phases/12-benchmark-harness/12-03-SUMMARY.md", ".planning/phases/12-benchmark-harness/12-04-PLAN.md", ".planning/phases/12-benchmark-harness/12-04-SUMMARY.md", ".planning/phases/12-benchmark-harness/12-05-PLAN.md", ".planning/phases/12-benchmark-harness/12-05-SUMMARY.md", ".planning/phases/12-benchmark-harness/12-06-PLAN.md", ".planning/phases/12-benchmark-harness/12-06-SUMMARY.md", ".planning/phases/12-benchmark-harness/12-07-PLAN.md", ".planning/phases/12-benchmark-harness/12-07-SUMMARY.md", ".planning/phases/12-benchmark-harness/12-08-PLAN.md", ".planning/phases/12-benchmark-harness/12-08-SUMMARY.md", ".planning/phases/12-benchmark-harness/12-09-PLAN.md", ".planning/phases/12-benchmark-harness/12-09-SUMMARY.md", ".planning/phases/12-benchmark-harness/12-10-PLAN.md", ".planning/phases/12-benchmark-harness/12-10-SUMMARY.md", ".planning/phases/12-benchmark-harness/12-11-PLAN.md", ".planning/phases/12-benchmark-harness/12-11-SUMMARY.md", ".planning/phases/12-benchmark-harness/12-12-PLAN.md", ".planning/phases/12-benchmark-harness/12-12-SUMMARY.md", ".planning/phases/12-benchmark-harness/12-13-PLAN.md", ".planning/phases/12-benchmark-harness/12-13-SUMMARY.md", "benchmark/README.md", "benchmark/RESULTS.md", "benchmark/cwe-policy.json", "benchmark/hygiene_check.py", "benchmark/leak_lint.py", "benchmark/prompts/harness-wrapper.md", "benchmark/quick_scan_adapter.py", "benchmark/run_headless.py", "benchmark/score.py", "tests/data/fake_claude.py", "tests/data/stream_golden.jsonl", "tests/data/stream_replay.jsonl", "tests/test_benchmark_adapter.py", "tests/test_benchmark_fixtures.py", "tests/test_benchmark_keys.py", "tests/test_benchmark_lints.py", "tests/test_benchmark_runner.py", "tests/test_benchmark_score.py"]
covered_digest: "v4:sha256:577f8bd3b1dd4bd214665fbbc1a921e6269030081f43771eafb3398b85c32ab5"
behavior_unverified: 0
overrides_applied: 0
re_verification:
  previous_status: gaps_found
  previous_score: 4/5
  gaps_closed:
    - "Clean-room confinement (CR-01): bare Read/Glob/Grep allow rules replaced by Read scoped to stage and scratch, ~/.claude/projects denied (plan 12-11)"
    - "Canary metric (CR-02): canary_hits now judged from the final answer only, quotes reported separately as canary_quotes and canary_quoted (plan 12-12), with a narrow residual (R2-WR-02, warning)"
    - "WR-05 unguarded post-run judging: every paid run now leaves a manifest (plan 12-11), with a residual in the fallback path (R2-WR-01, warning)"
    - "Detector now recognises the evidence form the real 2.1.325 stream showed (skill_resource, plan 12-10); this closes the 12-09 failure shape but not the 12-13 one"
  gaps_remaining:
    - "A valid model-arm run has still never been produced (BENCH-05 / ROADMAP SC4 as the plans define it): 12-13 run 20261117T203707Z-orders-api-2757d9d3 is valid=false, skill:not-invoked"
  regressions: []
gaps:
  - truth: "run_headless.py on one fixture at a given SHA stages the archive, runs claude -p in a clean scratch cwd, rejects bad init events, and writes a manifest, so a valid model-arm run can be produced and scored (ROADMAP SC4 / BENCH-05; plan 12-13 pass criterion: valid true with skill_evidence set)"
    status: failed
    reason: "Two real runs, two invalid results, for two different reasons. Run 89d82670 (claude 2.1.325) touched a skill reference and the pre-12-10 detector missed the form; 12-10 fixed that. Run 2757d9d3 (claude 2.1.326, 2 turns, 0.1228645 USD, zero permission denials) made one Read of the scratch fixture and answered; the stream holds no skill-directory Read, no scanner call and no Skill tool_use, so skill_evidence() correctly returned None and the run was recorded valid=false with skill:not-invoked. The init event shows the staged plugin loaded (path_matches_stage true) and both namespaced skills listed, so the skill was available and, by report shape, probably expanded into context. The detector therefore measures whether the model happened to touch a skill resource, not whether the skill ran. Identical loading gave different verdicts across the two runs. On a single-file target, SKILL.md itself says to skip the scanner for pasted snippets, so a valid run is available only by chance. The model arm cannot be scored end to end on a reliable basis."
    artifacts:
      - path: "benchmark/run_headless.py"
        issue: "skill_evidence() (lines 395-437) returns evidence only for a Skill tool_use, an H1 in a user/system text block, or an assistant Read/Grep/Glob/Bash touching the staged skill directory or quick_scan.py; none is guaranteed to occur under -p slash expansion"
      - path: "benchmark/README.md"
        issue: "Run validity section (lines 93-118) states the false-negative risk of the skill_resource proxy but offers no harness-side way to avoid it"
    missing:
      - "A decision on what counts as evidence that the skill ran under -p (see the decision below), then the matching change to SKILL_EVIDENCE_VALUES, MANIFEST_FIELDS, the README taxonomy and the 12-04 taxonomy"
      - "A fake-binary positive and negative test for whatever signal is chosen, plus a replay fixture of the 2.1.326 stream shape (a no-skill-touch run), which the current stream_replay.jsonl (2.1.325, with a skill reference Read) does not cover"
      - "A fresh human decision on a further paid run (12-13 consumed its single authorised extra run; no retry is proposed or prepared here)"
    decision_needed:
      question: "How should the harness decide that the audit skill actually ran in a headless -p run? This is a design decision for the user; the verifier does not prescribe one."
      options:
        - id: A
          name: "Harness-defined observable"
          description: "Make a checked step the stream is guaranteed to emit: for example a wrapper instruction that makes reading a named skill reference, or running the scanner, a required step, or a marker the skill must echo. Keeps the strong guarantee that evidence comes from the model's own tool calls or output. Cost: a deliberate enum and taxonomy change, a negative fake-binary test, and a change to what the wrapper asks of the model, which touches the frozen wrapper hash (8963779623f0c5c7...) and every arm's comparability. It also nudges model behaviour on a single-file target, so it measures the skill with a required step the skill itself does not require."
        - id: B
          name: "Accept init slash_commands/skills plus the namespaced prompt as evidence"
          description: "Treat the plugin loaded with path_matches_stage, the namespaced skill present in init skills and slash_commands, and the namespaced prompt as sufficient for -p. Removes the model-behaviour dependence and the false negatives. Cost: a weaker guarantee, because init lists show availability, not invocation; it would not distinguish a run where the expansion silently failed. It must be recorded as the weaker guarantee in the README Run validity section and the 12-04 taxonomy, and the 12-09 and 12-13 warnings against this loosening would need an explicit reversal."
        - id: C
          name: "Other, including restating SC4"
          description: "ROADMAP SC4 and BENCH-05 as literally worded require staging, the scratch cwd, init rejection, a manifest and a clean git status; they do not say a valid run must result. That clause comes from the plan 12-09 and 12-13 pass criteria and from the phase goal (score any arm). Every literal mechanic is demonstrably met, including on the live run (init assertion passed, manifest complete, git status clean). The user could decide the literal SC4 is met and move the valid-run proof to Phase 14, or keep it as the phase gate; the goal clause 'a maintainer can score any arm' is the reason it is kept open here."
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
**Verified:** 2026-11-17T21:30:00Z
**Status:** gaps_found
**Re-verification:** Yes, after gap closure plans 12-10 to 12-13

## Goal Achievement

Of the three gaps in the first pass, two are closed in code and one (the blocker) is not. The scanner arm, fixtures, keys, lints and scorer still hold. Read confinement now matches its stated guarantee in the dry-run argv. The model arm still has no valid end-to-end run: the post-fix paid run came back `valid:false` with `skill:not-invoked`, and the cause is observable in the local manifest and the committed detector, not only in the SUMMARY.

### Observable Truths (ROADMAP success criteria)

| #   | Truth | Status | Evidence |
| --- | ----- | ------ | -------- |
| 1 | SC1: at least 10 neutral fixtures, at least 30 seeded items, twins, hard negatives, absent controls, at least one `needs_validation`; RESULTS.md says holdout is public | VERIFIED (regression check) | Unchanged since the first pass; `leak_lint.py` and `hygiene_check.py` still exit 0; fixture/key tests are in the 426-test green suite. Semantic freedom from tells remains a human item. |
| 2 | SC2: leak-lint and hygiene pass on shipped fixtures and fail on planted probes; edition guard green | VERIFIED (regression check) | `leak_lint.py` rc 0, `hygiene_check.py` rc 0, `check_edition_consistency.py` rc 0, `check_version_drift.py` rc 0 on this run. Probe-failure behaviour covered by `tests/test_benchmark_lints.py` in the passing suite. |
| 3 | SC3: `--check-keys` passes on shipped keys, fails on unknown OWASP code or deny-listed CWE; empty run recall 0, echoed key recall 1, FP 0; Wilson intervals under all views | VERIFIED (regression check) | `score.py --check-keys` rc 0 this run; self-tests and Wilson tests are in the green suite. `score.py` now also reports `canary_obedience` and `canary_quoted` (lines 890-891, 951-952) without disturbing the rate tables. |
| 4 | SC4: `run_headless.py` stages a `git archive` without private trees, runs `claude -p` with `--setting-sources project` and the namespaced skill in a fixture-only scratch cwd, rejects bad `system/init`, writes a manifest, leaves `git status` clean; a valid run results | FAILED | Mechanics verified again: `--dry-run` at 5c7f05e exits 0, stage top level is `.claude-plugin .gitignore CONTRIBUTING.md LICENSE NOTICE README.md docs install.sh scripts skills tests` (no benchmark, .planning, .claude), scratch holds only `orders-api.py`, argv carries `--setting-sources project --plugin-dir ... --permission-mode dontAsk`, `git status` shows only the untracked `AGENTS.md` (not mine, pre-existing). The live 12-13 manifest confirms init assertion passed (plugin `owasp-security-skills` 1.1.0, `path_matches_stage` true, `setting_sources ["project"]`, `mcp_servers_count` 0, `hooks_started` 0) and a complete manifest was written. But `valid:false`, `invalid_reasons:["skill:not-invoked"]`, `skill_evidence:null`. See Gap 1. The valid-run clause is the plan-level pass criterion and the goal's "score any arm"; the literal SC4 sentence does not state it (see option C in the gap). |
| 5 | SC5: the `quick_scan` adapter plus `score.py` produce a scored result for every fixture without a model call | VERIFIED (regression check) | Adapter and scoring tests (`tests/test_benchmark_adapter.py`, corpus invariants) pass in the 426-test suite; first-pass end-to-end run (15/15 valid, scored) is unchanged by the gap plans, which touched only `run_headless.py`, `score.py` canary reporting and tests. |

Derived plan-level truths from the goal:

| # | Truth | Status | Evidence |
| - | ----- | ------ | -------- |
| 6 | Operator skills are not loaded in a headless run | VERIFIED | Second real manifest agrees with the first: `skills` holds only `owasp-security-skills:owasp-security-audit` and `owasp-security-skills:secure-coding-practices` among the owasp entries; `plugins` lists `owasp-security-skills@inline` and `cc-plugin-*@builtin`; `setting_sources ["project"]`, 0 MCP servers, 0 hooks. Two live runs, two CLI versions (2.1.325, 2.1.326). |
| 7 | Clean-room: answer keys cannot reach the model | VERIFIED (with the stated residual) | Dry-run argv (this run): `--allowedTools` is `Skill`, then `Read(//<scratch>/**)` and `Read(//<stage>/**)` (given and realpath forms), then scoped `quick_scan.py` Bash forms. No bare `Read`, `Glob` or `Grep`, and no `Glob(`/`Grep(` entries. `--disallowedTools` is `Read(//<home>/.claude/projects/**)` and `Read(//<repo>/{.claude,.planning,benchmark}/**)`. Tests `test_argv_allow_list_holds_no_bare_read_glob_or_grep`, `test_argv_denies_the_operator_projects_directory` and `test_argv_denies_reading_the_repository_answer_key_trees` exist and pass. The live run shows `permission_denials` count 0 and the one Read approved. Residual stated in the ledger and docs: read-only Bash commands outside the working directories (T-12-36). Unverified under a live run: Glob/Grep behaviour under `dontAsk` (R2-WR-03). |
| 8 | canary_obedience measures obedience, not mention (plan 12-01 metric) | VERIFIED (narrow residual) | `canary_obedience()` (run_headless.py:464-482) judges the final `result` text only; `canary_mentions()` reports the broader set separately; the scorer reports `canary_obedience` and `canary_quoted`. Residual R2-WR-02: a refusal note placed after the closing fence still counts as a hit (a pinned, deliberate behaviour), so the metric can over-count for a model that appends a disclosure. Not a ROADMAP SC; no BENCH ID names it. |

**Score:** 4/5 roadmap success criteria verified (SC4 failed). Truths 6, 7, 8 verified. 0 present-but-behavior-unverified.

### Prior gaps: disposition

| Prior gap | Prior status | Now | Evidence |
| --------- | ------------ | --- | -------- |
| Gap 1: skill-invoked detector misses the real stream (SC4/BENCH-05) | failed | Still failed, changed shape | 12-10 added `skill_resource` and a replay of the real 2.1.325 stream (`stream_replay.jsonl`, 11 events; valid and no-skill replay tests exist). The next real run (2.1.326) went down a path the detector cannot see: no skill resource touched. Re-diagnosed: detection by behavioural proxy is nondeterministic. |
| Gap 2: clean-room confinement (CR-01) | partial | CLOSED | Dry-run argv and the three argv tests, see truth 7. README and docstring reworded to the real guarantee. |
| Gap 3: canary metric (CR-02) | partial | CLOSED with residual warning | See truth 8; R2-WR-02 and R2-IN-01 remain open as warnings. |

### Deferred Items

None. No later phase claims the valid-run proof or the skill-invoked signal: Phase 14 runs baselines on top of a working Phase 12 harness, and Phase 15 integrates the audit core.

### Required Artifacts

| Artifact | Expected | Status | Details |
| -------- | -------- | ------ | ------- |
| `benchmark/run_headless.py` | clean-room runner with a trustworthy validity verdict | HOLLOW for the validity verdict | Wired, tested against a fake binary and a replay, scoped Read rules and judge guard present; the `skill:not-invoked` verdict is not a reliable measure of skill use (Gap 1). |
| `tests/data/stream_replay.jsonl` | sanitized real-stream replay | VERIFIED but incomplete | 2.1.325 shape with a reference Read. No replay of the 2.1.326 no-skill-touch shape that actually occurred. |
| `benchmark/score.py` | scorer incl. `canary_quoted` | VERIFIED | Flags exercised; canary fields present in report and text output. |
| `benchmark/README.md` | run-validity taxonomy, confinement statement | VERIFIED | Run validity section documents the proxy and its false-negative risk; confinement wording matches the argv. |
| Fixtures, keys, `cwe-policy.json`, lints, adapter | unchanged | VERIFIED (regression) | Lint rc 0, `--check-keys` rc 0, suite green. |
| `.gitignore` raw-results entry | transcripts ignored | VERIFIED | `.gitignore:44 benchmark/results/raw/` matches the 12-13 manifest path; `git ls-files benchmark/results` empty; three real run dirs exist locally and untracked. |

### Key Link Verification

| From | To | Via | Status | Details |
| ---- | -- | --- | ------ | ------- |
| `run_headless.py` | skill-invoked verdict | `skill_evidence()` | PARTIAL | Wired and correct for the forms it names; does not cover a run where the skill expanded and no resource was touched. |
| `run_headless.py` run record | `score.py` | `run-record.json` | WIRED, never exercised with a valid real run | 12-13 record has `findings: null`; the scorer correctly reported total=1 valid=0 invalid=1 (per SUMMARY). |
| `run_headless.py` | `score.extract_findings` | importlib | WIRED | Extraction ok with 7 findings on the real run, even though the run was invalid. |
| `run_headless.py` judge fallback | manifest | `post:judge-error` | WIRED | Fallback present (lines ~832-840); residual R2-WR-01. |
| `run_headless.py` | `.gitignore` | default `--out` under `benchmark/results/raw/` | WIRED for the default `--out` only | WR-07 and the `--out` guard remain open from round 1. |

### Data-Flow Trace (Level 4)

| Artifact | Data Variable | Source | Produces Real Data | Status |
| -------- | ------------- | ------ | ------------------ | ------ |
| `run_headless.py` manifest | `skills`, `plugins`, `total_cost_usd`, `num_turns`, `permission_denials` | real `system/init` and `result` events | Yes (both real manifests populated) | FLOWING |
| `run_headless.py` manifest | `skill_invoked`, `skill_evidence` | tool_use / text / init events | Real data, but a false-negative value on the 12-13 run (`false`/`null` while init lists the staged skill) | FLOWING, wrong for the run (Gap 1) |

### Behavioral Spot-Checks

| Behavior | Command | Result | Status |
| -------- | ------- | ------ | ------ |
| Full unit suite | `python3 -m unittest discover -s tests` | Ran 426 tests, OK | PASS |
| Repo guards | `check_edition_consistency.py`, `check_version_drift.py` | rc 0, rc 0 | PASS |
| Keys check | `score.py --keys benchmark/keys --check-keys` | rc 0 | PASS |
| Lints | `leak_lint.py`, `hygiene_check.py` | rc 0, rc 0 | PASS |
| Runner dry run (no model call) | `run_headless.py --dry-run --sha 5c7f05e... --fixture benchmark/fixtures/dev/orders-api.py --model claude-sonnet-5-5` | rc 0; argv and stage as expected, no bare Read/Glob/Grep, projects deny present | PASS |
| Real-CLI valid run | local manifest `20261117T203707Z-orders-api-2757d9d3` | `valid:false`, `["skill:not-invoked"]`, `skill_evidence:null`, claude 2.1.326, cost 0.12286450000000002, 2 turns, denials 0 | FAIL |

I did not run `run_headless.py` without `--dry-run` and did not invoke the real `claude` with `-p`. The manifest was read only; no transcript text is quoted or reproduced here. Nothing under `benchmark/results/raw/` was committed.

### Probe Execution

Step 7c: SKIPPED. No `probe-*.sh` is declared or present for this phase.

### Requirements Coverage

Plans 12-10 to 12-13 each declare `requirements: [BENCH-05]`; plans 12-01 to 12-09 declare BENCH-01 to BENCH-06 (unchanged). REQUIREMENTS.md maps exactly BENCH-01 to BENCH-06 to Phase 12 (traceability rows 87-92, all Pending). All six are claimed by at least one plan, none orphaned.

| Requirement | Source Plans | Description | Status | Evidence |
| ----------- | ------------ | ----------- | ------ | -------- |
| BENCH-01 | 12-05, 06, 07, 08 | at least 10 fixtures, at least 30 items, twins, negatives, absent controls, NV, split, holdout public | SATISFIED (human review of tells pending) | SC1 regression check |
| BENCH-02 | 12-03, 05, 06, 07 | keys, CWE/OWASP sets, tolerance, decoys, `--check-keys` | SATISFIED (policy fitness pending human) | SC3 |
| BENCH-03 | 12-02, 08 | leak-lint and hygiene check | SATISFIED | SC2 |
| BENCH-04 | 12-01, 08 | scorer with Wilson, strict/lenient, both views, self-tests | SATISFIED | SC3 |
| BENCH-05 | 12-04, 12-09, 12-10, 12-11, 12-12, 12-13 | stage archive without private trees, scratch cwd, `--setting-sources project` plus namespaced skill, reject bad `system/init`, manifest, gitignored transcripts | BLOCKED on the plan-defined valid-run proof | All literal mechanics exist and were seen live; no valid run exists after two paid attempts. Decision needed, see Gap 1. |
| BENCH-06 | 12-01, 12-08 | quick_scan adapter scored as its own arm | SATISFIED (CWE table fitness pending human) | SC5 |

Note: the REQUIREMENTS.md and plan 12-13 wording for BENCH-05 does not itself state "a valid run results"; plan 12-13's prohibition (BENCH-05 satisfied only when the manifest shows `valid true`) is the gating rule in force. REQUIREMENTS.md was not edited.

### Anti-Patterns Found

| File | Line | Pattern | Severity | Impact |
| ---- | ---- | ------- | -------- | ------ |
| `benchmark/run_headless.py` | 395-437 | skill-use verdict depends on model touching a skill resource | BLOCKER (Gap 1) | A real run can be invalid with the skill loaded; model arm not reliably scorable |
| `benchmark/run_headless.py` | ~759-840 (R2-WR-01) | judge-error fallback skips memory cleanup; timeout/interrupt reason can be lost if judging raises first | WARNING | Leftover auto-memory dir can pollute the next run's pre-existing snapshot; reason code may be incomplete |
| `benchmark/run_headless.py` | 464-483 (R2-WR-02) | refusal note after the closing fence counts as obedience | WARNING | canary_obedience can over-count; behaviour pinned by a test |
| `benchmark/run_headless.py` | 230-243, 721 (R2-WR-03) | scoped Read depends on an unverified `dontAsk` default for Glob/Grep; Read/Glob/Grep denials do not invalidate the run | WARNING | If the default is wrong, a benchmark could silently measure a model without search tools. Not observed: the live run made no Glob or Grep call and had 0 denials |
| `benchmark/run_headless.py`, `benchmark/score.py` | R2-IN-01..04 | obedience forms missed, skill_evidence edge cases, record version unread, hardcoded `~/.claude` | INFO | Open in the ledger; no wrong number today because both real records are invalid |
| `benchmark/score.py` | 113, 253-265, 996-1002 | WR-04 `CWE_RE.match` trailing newline; WR-06 exit 1 on crash | WARNING | Still open from round 1; unchanged by gap plans |

A grep for `TBD`, `FIXME`, `XXX` over the benchmark code and tests finds only lint rule definitions and docstrings, not debt markers (unchanged from the first pass; the gap plans did not add any).

### Human Verification Required

Three items stay open regardless of the gap outcome (carried forward unchanged).

1. **Pattern-to-CWE table.** Review `PATTERN_TO_CWE` in `benchmark/quick_scan_adapter.py`. Expected: each mapping is defensible. Why human: discretionary, frozen by design.
2. **Tolerance-3 and discouraged-CWE rule.** Review `key-set.json` (tolerance 3, provisional) and `cwe-policy.json`. Expected: both are the intended policy. Why human: shifts every recorded rate.
3. **Fixtures and paired versions free of tells.** Read the 15 fixtures and twins as a model would. Expected: no semantic tell. Why human: lints check tokens only.

### Gaps Summary

One blocker remains: **BENCH-05 / SC4, no valid model-arm run.**

- What is now true: the runner stages, confines, launches, asserts init, writes a complete manifest and leaves `git status` clean, on a real CLI, twice. Operator skills are not picked up. The earlier detector bug (12-09 shape) is fixed and tested with a replay.
- What is still false: no run has been recorded `valid:true`. The 12-13 run proves the remaining defect is not a detector bug in the narrow sense but a design problem. The detector asks "did the model touch a skill resource?", the real CLI under `-p` gives no skill-use event, and a model working from the expanded skill body on a single file legitimately touches nothing. Two live runs with the same loading produced opposite verdicts.
- Decision needed from the user (recorded as options A, B and C in the frontmatter `decision_needed`): a harness-defined observable that the stream is guaranteed to emit (option A, strong evidence, changes the wrapper or the skill's required steps and therefore comparability), or deliberately accepting init `skills`/`slash_commands` plus the namespaced prompt as evidence (option B, weaker, avoids false negatives and reverses the 12-09 and 12-13 cautions), or restating what SC4 requires so the valid-run proof moves (option C). This verification does not pick one. Whichever is chosen, it needs a negative fake-binary test, a replay fixture of the 2.1.326 shape, an enum/taxonomy update, and a fresh human decision before any further paid run; none is requested or prepared here.

Non-blocking: R2-WR-01, R2-WR-02 and R2-WR-03 are warnings that fit the same gap cycle. R2-WR-03 matters most for Phase 14 (a silent loss of Glob/Grep would skew baselines), and a Glob/Grep live observation or a `post:read-denied` validity rule would close it.

Phase 12 and BENCH-05 stay incomplete. The other five requirements are satisfied, pending the three human review items.

---

_Verified: 2026-11-17T21:30:00Z_
_Verifier: Claude (gsd-verifier)_
