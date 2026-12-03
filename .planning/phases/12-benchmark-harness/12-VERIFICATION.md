---
phase: 12-benchmark-harness
verified: 2026-12-01T09:43:12Z
status: passed
score: 5/5 roadmap success criteria verified
re_verification:
  previous_status: gaps_found
  previous_score: 4/5
  gaps_closed: ["BENCH-05 / SC4: the model arm produced a valid, scoreable live run"]
  gaps_remaining: []
  regressions: []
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

# Phase 12 — Benchmark Harness Re-verification

The live BENCH-05 gap is closed. The selected smoke run, `20261201T094123Z-orders-api-662ad248`, used the pinned baseline, matched the staged plugin, produced the required reference read evidence and passed extraction. The scorer accepted its one selected record. The verifier independently checked the manifest, the current wrapper hash and the scorer result. The raw artifacts remain ignored and untracked. See [the run summary](12-15-SUMMARY.md).

| Criterion | Result | Evidence |
|---|---|---|
| SC1 — Fixture coverage and split | Verified | The corpus checks cover 15 fixtures and 45 keyed items over dev and holdout. |
| SC2 — Leak and hygiene checks | Verified | Corpus and planted-probe regression tests pass. |
| SC3 — Key validation and scoring anchors | Verified | Key policy, scoring anchor and interval tests pass. |
| SC4 — Clean model run and scoreable output | Verified | Clean staging and init, v3 manifest, `required_reference_read`, successful extraction and one valid scored smoke record. |
| SC5 — Deterministic scanner arm | Verified | Adapter and scorer tests pass across the corpus. |

The maintainer passed all three [UAT checks](12-UAT.md): scanner mapping, provisional tolerance and CWE policy, and fixture hygiene. [Security verification](12-SECURITY.md) found no open threat at the configured blocking threshold. The earlier failed smoke results and the detailed previous verification are preserved in [the failed-run summary](12-13-SUMMARY.md) and local commit `7f4edc2`.

<details>
<summary>Previous verification report from 2026-11-17</summary>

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

</details>
