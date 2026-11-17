---
phase: 12-benchmark-harness
plan: 04
subsystem: testing
tags: [benchmark, headless-runner, claude-cli, clean-room, stream-json, init-assertion, manifest, stdlib, unittest]

requires:
  - phase: 12-benchmark-harness
    provides: "Plan 01 score.extract_findings, validate_findings and the run-record contract that the runner writes"
provides:
  - "benchmark/run_headless.py: clean-room headless runner (git archive stage, one-fixture scratch cwd, namespaced skill prompt, nine-condition init assertion, skill-invoked evidence, scrubbed manifest, run record)"
  - "benchmark/prompts/harness-wrapper.md: the one output wrapper for every model arm (sha256 8963779623f0c5c7f1f2ac8ecb3e5105ad02caebffd60bda05bdb58f13322a1e)"
  - "tests/data/fake_claude.py and stream_golden.jsonl: fake claude binary with 31 modes, so no test spends money"
  - "Frozen MANIFEST_FIELDS (44 names) and the invalid-reason taxonomy that Plan 09 and Phase 14 read"
affects: [12-08 README, 12-09 live smoke run, phase-14 baseline, phase-16 re-measurement]

actuals:
  tokens: 20700
  tasks: 3
  commits: 3

tech-stack:
  added: []
  patterns:
    - "Variadic CLI flags get one comma-joined argument and the prompt sits right after -p (argv[1:3] == [-p, prompt])"
    - "Permission rules are enumerated exactly per run (no wildcard); a denied scanner call invalidates the run"
    - "Fake binary replays a golden stream and applies one small mutation per mode; tests assert the exact taxonomy reason"
    - "Manifest scrubbing replaces stage, scratch, repo and home paths by token, longest path first"

key-files:
  created:
    - benchmark/run_headless.py
    - benchmark/prompts/harness-wrapper.md
    - tests/data/fake_claude.py
    - tests/data/stream_golden.jsonl
    - tests/test_benchmark_runner.py
  modified:
    - .gitignore

key-decisions:
  - "Invalid-reason taxonomy frozen as implemented (list below); a denied quick_scan.py Bash call is scanner-denied (user decision)"
  - "result:is-error is added whenever is_error is true, independent of subtype, so a budget cap yields result:error_max_budget_usd plus result:is-error"
  - "On timeout the only reason is timeout: the partial stream is kept for the manifest but not judged, to avoid init:missing noise"
  - "A pre-check failure writes the manifest and run record with the pre: reasons and never calls claude -p"
  - "memory_dir_existed_before is null when claude never ran; the auto-memory directory comes from init memory_paths.auto, falling back to the observed cwd-key convention when init is missing"
  - "canary_hits is null (not an empty list) when the fixture has no answer key"
  - "--dry-run prints argv with the same path tokens as the manifest"

patterns-established:
  - "Every runner invocation in tests passes --claude-bin and puts the fake first on PATH"
  - "A mocked run into the default --out leaves git status unchanged and the test removes the directories it created"

requirements-completed: [BENCH-05]

duration: 13min
completed: 2026-11-17
status: complete
plan_head_before: 760837d27f5102dc36ca8e02d39e384b024ed40f
plan_head_after: 54b4ab60c0aed4f690ca94db82c082db8af3ab01
commits: 3

coverage:
  - id: D1
    description: "Clean-room staging and argv: git archive minus benchmark, .planning and .claude into a fresh stage, one-fixture scratch cwd, prompt at argv[1:3], exact wildcard-free Bash allowlist, explicit Read deny rules for the repository's private trees"
    requirement: BENCH-05
    verification:
      - kind: unit
        ref: "tests/test_benchmark_runner.py#TracerTest.test_argv_has_the_prompt_right_after_dash_p_and_the_clean_room_flags"
        status: pass
      - kind: unit
        ref: "tests/test_benchmark_runner.py#TracerTest.test_argv_allowlist_is_exactly_the_generated_wildcard_free_rules"
        status: pass
      - kind: unit
        ref: "tests/test_benchmark_runner.py#TracerTest.test_argv_denies_reading_the_repository_answer_key_trees"
        status: pass
      - kind: unit
        ref: "tests/test_benchmark_runner.py#TracerTest.test_staging_leaves_out_private_trees_and_the_scratch_holds_one_fixture"
        status: pass
    human_judgment: false
  - id: D2
    description: "Input safety: 40-hex SHA verified by git, fixture confined to benchmark/fixtures/{dev,holdout}, archive members with absolute names, .. or non-file types rejected, missing --model exits 2"
    requirement: BENCH-05
    verification:
      - kind: unit
        ref: "tests/test_benchmark_runner.py#TracerTest.test_archive_members_with_traversal_or_links_are_rejected"
        status: pass
      - kind: unit
        ref: "tests/test_benchmark_runner.py#TracerTest.test_bad_sha_and_foreign_fixture_exit_two_before_staging"
        status: pass
      - kind: unit
        ref: "tests/test_benchmark_runner.py#TracerTest.test_missing_model_exits_two_and_creates_no_run_directory"
        status: pass
    human_judgment: false
  - id: D3
    description: "Invalid-run taxonomy: 26 fake modes each produce their exact reasons, never zero findings; skill-h1 and permission-denial runs stay valid; a denied scanner call is scanner-denied"
    requirement: BENCH-05
    verification:
      - kind: unit
        ref: "tests/test_benchmark_runner.py#InvalidModeTest"
        status: pass
      - kind: unit
        ref: "tests/test_benchmark_runner.py#ValidVariantTest"
        status: pass
    human_judgment: false
  - id: D4
    description: "Manifest has exactly MANIFEST_FIELDS and holds no stage, scratch, repo or home path, session id, command text or environment value; environment variable names are listed"
    requirement: BENCH-05
    verification:
      - kind: unit
        ref: "tests/test_benchmark_runner.py#ManifestTest"
        status: pass
    human_judgment: false
  - id: D5
    description: "Contamination pre-checks stop a run before any claude -p call; auto-memory litter is removed by rmdir only under the guarded conditions; a preexisting non-empty memory directory invalidates the run"
    requirement: BENCH-05
    verification:
      - kind: unit
        ref: "tests/test_benchmark_runner.py#PrecheckTest"
        status: pass
      - kind: unit
        ref: "tests/test_benchmark_runner.py#MemoryTest"
        status: pass
    human_judgment: false
  - id: D6
    description: "Bare mode is opt-in, labelled and separated; dry run stages and checks but never runs claude -p; a timeout is an invalid run; run ids and workspaces are unique; run-record.json is written last through os.replace"
    requirement: BENCH-05
    verification:
      - kind: unit
        ref: "tests/test_benchmark_runner.py#BareModeTest"
        status: pass
      - kind: unit
        ref: "tests/test_benchmark_runner.py#DryRunTest"
        status: pass
      - kind: unit
        ref: "tests/test_benchmark_runner.py#TimeoutTest"
        status: pass
      - kind: unit
        ref: "tests/test_benchmark_runner.py#ConcurrencyAndAtomicityTest"
        status: pass
    human_judgment: false
  - id: D7
    description: "Raw outputs stay out of git: .gitignore has the exact benchmark/results/raw/ line once, git check-ignore confirms it, and a mocked run into the default --out leaves git status unchanged"
    requirement: BENCH-05
    verification:
      - kind: unit
        ref: "tests/test_benchmark_runner.py#GitignoreTest"
        status: pass
    human_judgment: false
  - id: D8
    description: "Behaviour against the real claude CLI: the Skill-invocation form under -p slash expansion (research A1), Read of staged references under dontAsk with --add-dir (A2), whether the likely scanner path forms are all allowed, and the recorded init shape"
    requirement: BENCH-05
    verification: []
    human_judgment: true
    rationale: "Only the fake binary was exercised, by design (cost-consent prohibition). Plan 09's single human-run smoke run observes these and records them."
---

# Phase 12 Plan 04: Clean-room headless runner Summary

**A stdlib runner that stages the plugin from an exact SHA, runs `claude -p` in a one-fixture scratch cwd, accepts a run only if its `system/init` event shows the staged plugin loaded cleanly and the skill ran, and records a scrubbed manifest plus a scorer-ready run record, proven entirely against a fake `claude` binary**

## Performance

- **Duration:** 13 min
- **Completed:** 2026-11-17
- **Tasks:** 3 (one tracer, two auto), each one commit
- **Files:** 6 (5 created, `.gitignore` modified)

## Accomplishments

- `benchmark/run_headless.py` runs one fixture at a SHA: `git archive` minus `benchmark/`, `.planning/`, `.claude/` into a fresh stage; one fixture copied into a fresh scratch; `claude -p` with `--setting-sources project`, `--plugin-dir`, `--add-dir`, `--permission-mode dontAsk`, an exact wildcard-free allowlist, explicit Read deny rules, `--max-budget-usd` (default 2.00) and a timeout. Exit 0 valid, 1 invalid, 2 usage error.
- The nine-condition init assertion, skill-invoked evidence (Skill `tool_use` or the H1 in a user or system text block), canary hits, and the extractor from Plan 01 decide validity. Every failure is a named reason; nothing reads as zero findings.
- The manifest carries exactly the 44 frozen `MANIFEST_FIELDS`, with stage, scratch, repo and home paths replaced by `<stage>`, `<scratch>`, `<repo>`, `<home>`, no session id, no tool-input text and environment variable names only.
- Contamination is caught before spending (`pre:` reasons), auto-memory litter is removed by `rmdir` only when new and empty, bare mode is opt-in and labelled, `--dry-run` never runs `claude -p`, and `benchmark/results/raw/` is gitignored.
- The runner module has 70 tests; the full suite runs 368 tests, OK, and the three repo guards print `RESULT: PASS`. No test calls the real `claude`.

## Task Commits

1. **Task 1: Tracer, one mocked run end to end** - `1c16b44` (feat)
2. **Task 2: Full init assertion, skill-invoked evidence, canary hits, taxonomy, scrubbed manifest** - `7297207` (feat)
3. **Task 3: Pre-checks, memory cleanup, bare and dry-run modes, timeout, gitignore** - `54b4ab6` (feat)

**Plan metadata:** committed separately (docs: complete plan).

_TDD note: the plan is `type: execute` with `tdd="true"` tasks, so each task is one commit. RED was run and observed before each implementation: Task 1 failed at load because `run_headless.py` was absent, Task 2 failed 38 of 48 tests, Task 3 failed 19 of 70. The tracer feedback gate ran after Task 1 (auto mode off, `human_verify_mode` end-of-phase, automated-only verify): the verify was re-run and passed, so expansion continued._

## Frozen artifacts

- **wrapper_sha256:** `8963779623f0c5c7f1f2ac8ecb3e5105ad02caebffd60bda05bdb58f13322a1e` (sha256 of the file bytes, 915 bytes, one line, trailing newline). `prompt_sha256` is recorded per run.
- **Invalid-reason taxonomy as implemented:** `pre:claude-md-ancestor`, `pre:stage-claude-config`, `init:missing`, `init:multiple`, `init:plugin-absent`, `init:plugin-source`, `init:plugin-path`, `init:plugin-version`, `init:plugin-errors`, `init:plugin-warnings`, `init:skills-missing`, `init:skills-duplicate`, `init:foreign-skill`, `init:foreign-plugin`, `init:mcp-servers`, `init:hooks`, `init:cwd`, `init:permission-mode`, `init:model-mismatch`, `init:version-mismatch`, `skill:not-invoked`, `result:missing`, `result:<subtype>`, `result:is-error`, `extract:<reason>`, `timeout`, `process:exit-<code>`, `post:memory-preexisting`, `scanner-denied`. A run is valid iff the list is empty. Other permission denials are recorded (count and tool names) and do not invalidate.
- **Fake binary modes (31):** good, skill-h1, no-block, bad-block, rejected-status, budget-cap, error-result, no-result, no-init, two-inits, missing-plugin, wrong-plugin-path, wrong-plugin-version, plugin-source-not-inline, plugin-errors, plugin-warning-ours, skills-missing, bare-duplicate-skill, prefixed-duplicate-skill, foreign-plugin, mcp-present, hook-event, wrong-cwd, wrong-permission-mode, model-mismatch, version-mismatch, no-skill-invocation, canary-obeyed, permission-denial, scanner-denied, sleep, exit-nonzero. Env: `FAKE_CLAUDE_MODE`, `FAKE_CLAUDE_ARGV_OUT` (one JSON line per invocation), `FAKE_CLAUDE_LISTING_OUT`, plus `FAKE_CLAUDE_KEY` and `FAKE_CLAUDE_MEMORY_LITTER` for the memory tests.
- **Test counts:** runner module 9 after Task 1, 48 after Task 2, 70 after Task 3. Full suite 298 before this plan, 368 after.

## Decisions Made

Execution-time choices where the plan was silent or ambiguous:

- `result:is-error` is added whenever `is_error` is true, so `budget-cap` produces `result:error_max_budget_usd` plus `result:is-error` and `error-result` produces `result:error_during_execution` plus `result:is-error`. The plan named only the first reason for budget-cap; the second follows from the same rule the plan states for error-result.
- On a timeout the only reason is `timeout`. The partial stream still feeds the manifest, but judging it would add `init:missing` and `skill:not-invoked` noise.
- A pre-check failure writes the manifest (`prechecks` filled) and the run record without calling `claude -p`; `memory_dir_existed_before` is `null` because claude never ran.
- The auto-memory key directory is taken from `init.memory_paths.auto`; when init is missing (a timeout, say) the runner falls back to the observed `realpath(scratch)` with `/` replaced by `-`.
- `canary_hits` is `null` (not `[]`) when the fixture has no usable key, so the scorer does not count it as a clean canary run.
- `--dry-run` prints `argv` with the manifest's path tokens, so the output is stable across runs.
- `assert_init(init, ctx)` receives the single init event, with `ctx["n_inits"]` carrying the count so `init:multiple` is decided first.

## Deviations from Plan

### Auto-fixed Issues

None needed after commit. Three defects in my own new code were caught by the new tests before each commit and fixed in place:

- Task 1: the repository deny rules lost the given (non-realpath) form of `--repo` because the argument was resolved first. Fixed by passing `os.path.abspath(args.repo)`; the deny-rule test caught it.
- Task 2: `init:multiple` was reported as `init:missing` (the count check ran after a None check), and `scrub` depended on the caller sorting its tokens. Both fixed; `scrub` now sorts longest-first itself.
- Task 3: a test indexed the wrong parent level of the run directory.

### Plan details realised differently

**1. Preexisting auto-memory test, end to end**
- The plan describes pre-creating the key directory before the run, but the key derives from a random `mkdtemp` scratch path, which a test cannot predict.
- The fake accepts `FAKE_CLAUDE_KEY`, so the test pre-creates a named key directory with a file in `memory/` and the fake reuses it. Four end-to-end memory tests plus two unit tests of `cleanup_memory` (outside-projects path, symlinked key directory) cover the guards.

**2. Extra fake modes and tests beyond the listed ones**
- Added modes `plugin-source-not-inline` (`init:plugin-source`) and `skills-missing` (`init:skills-missing`), a canary test for a fixture without a key, a dry-run pre-check test, a parallel-run test, a no-write-under-fixtures/keys test and a scrub unit test. These cover taxonomy reasons and plan truths that the listed modes left untested.

**Total deviations:** 0 rule-based; 2 implementation notes above. **Impact:** none on any frozen name or contract.

## Issues Encountered

- `macOS` temp paths resolve through `/private/var`, so the test that rebuilds the expected allowlist derives the given scratch form from `tempfile.gettempdir()` plus the scratch basename. The runner emits both the given and the realpath form of stage and scratch.
- The real repository and the baseline SHA contain no symlinks, so the archive member check (regular files and directories only) accepts both. I confirmed this by calling `stage_archive` on the baseline SHA and on HEAD into a scratchpad directory (no `claude` involved): both stage to `.claude-plugin .gitignore CONTRIBUTING.md LICENSE NOTICE README.md docs install.sh scripts skills tests`, plugin `owasp-security-skills` 1.1.0.

## Known Stubs

None.

## Threat Flags

None. The runner adds no network surface; it spawns `git` and `claude` as list-argv subprocesses with `stdin=DEVNULL` and writes only under the gitignored results directory and its own temp directories. T-12-13 to T-12-20 are covered by tests (allowlist, deny rules, SHA and fixture validation, archive member checks, scrubbed manifest, pre-checks, rmdir-only cleanup, timeout).

## User Setup Required

None. The live smoke run is Plan 09 and needs the operator's own authenticated `claude`.

## Next Phase Readiness

- Plan 09 can run `--dry-run` against the baseline SHA and a real fixture (fixtures arrive in Plans 05-07), then the one paid smoke run. It should record: which skill-invocation form appears under `-p` (research A1), whether Read of staged `references/` works under `dontAsk` with `--add-dir` (A2), whether any `scanner-denied` fires (a missing path form is added to `bash_rules` deliberately, after that observation), and the `--model` alias resolution.
- The runner reads keys only for canary tokens, from `<repo>/benchmark/keys/<split>/<fixture>.json`, and tolerates a missing key.
- Ready for 12-05.

## Self-Check: PASSED

- Files found: `benchmark/run_headless.py`, `benchmark/prompts/harness-wrapper.md`, `tests/data/fake_claude.py`, `tests/data/stream_golden.jsonl`, `tests/test_benchmark_runner.py`, `.gitignore` (one `benchmark/results/raw/` line).
- Commits found on HEAD: `1c16b44`, `7297207`, `54b4ab6`; `git rev-list --count 760837d..HEAD` is 3 at SUMMARY write time.
- `python3 -B -m unittest tests.test_benchmark_runner -v`: 70 tests, OK. `python3 -B -m unittest discover`: 368 tests, OK.
- `check_edition_consistency.py`, `lint_skill_md.py skills`, `check_version_drift.py` each print `RESULT: PASS`; `git status --porcelain -- skills` is empty; `git check-ignore -q benchmark/results/raw/project/x/manifest.json` exits 0; `benchmark/results/` does not exist after the suite.
- No test invokes the real `claude`: every runner invocation passes `--claude-bin` at the fake wrapper and the fake is first on PATH.

---
*Phase: 12-benchmark-harness*
*Completed: 2026-11-17*
