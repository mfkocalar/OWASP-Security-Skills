---
phase: 12-benchmark-harness
plan: 11
subsystem: testing
tags: [benchmark, headless-runner, read-confinement, run-accounting, bench-05, gap-closure]

requires:
  - phase: 12-benchmark-harness
    provides: "Plan 10 skill_resource evidence, fake_claude modes and README Run validity section"
provides:
  - "read_rules(stage, scratch): Read(//<path>/**) allow rules for the stage and scratch only, given and realpath forms"
  - "deny_rules(paths, home=None): also denies ~/.claude/projects/** (CR-01)"
  - "Judging guard with a MANIFEST_FIELDS-built fallback manifest (_fallback_records) and reason post:judge-error (WR-05)"
  - "Reason process:interrupted for KeyboardInterrupt during the claude launch; OSError launching claude removes the run directory"
  - "Fake mode odd-init-shape; JudgeErrorTest, InterruptTest, LaunchErrorTest"
affects: [12-12, 12-13, 14-baseline]

actuals:
  tokens: 14000
  tasks: 2
  commits: 2

tech-stack:
  added: []
  patterns: ["exception class name only to stderr; fixed reason codes only in run files"]

key-files:
  created: []
  modified: ["benchmark/run_headless.py", "tests/test_benchmark_runner.py", "tests/data/fake_claude.py", "benchmark/README.md"]

key-decisions:
  - "No Glob(...) or Grep(...) path rules. The Claude Code permissions doc (code.claude.com/docs/en/permissions, fetched at planning time) says path rules for those tools are accepted but never matched and that Read rules govern Grep and Glob; the working-directory tier already approves all three inside the scratch cwd and the --add-dir stage. This departs from the literal fix in 12-REVIEW CR-01."
  - "permissions.blockReadsOutsideWorkingDirectories is not adopted (unverified with --setting-sources project on 2.1.325; next real call is the single authorised paid run). Documented residual T-12-36 and follow-up candidate."
  - "Docstring and README no longer claim answer keys can never reach the model; they state the enforced rules plus the read-only-Bash residual."

requirements-completed: []  # BENCH-05 stays OPEN until plan 12-13 records a valid real run

commits: 2
plan_head_before: d42d6e1ace9944060493f5c07060f7ec353359f5
plan_head_after: 967bec6e07c0c037109420b1becb24bc9b98deed

coverage:
  - id: D1
    description: "argv holds no bare Read/Glob/Grep; Read approval is only Read(//stage|scratch/**)"
    requirement: "BENCH-05"
    verification:
      - kind: automated
        ref: "TracerTest.test_argv_allow_list_holds_no_bare_read_glob_or_grep; test_argv_allowlist_is_exactly_the_generated_wildcard_free_rules"
        status: pass
    human_judgment: false
  - id: D2
    description: "~/.claude/projects/** is denied in both path forms and appears scrubbed (<home>) in the manifest"
    requirement: "BENCH-05"
    verification:
      - kind: automated
        ref: "TracerTest.test_argv_denies_the_operator_projects_directory; ManifestTest scrub test"
        status: pass
    human_judgment: false
  - id: D3
    description: "A judging crash, an interrupt, or an odd init shape still yields manifest.json and run-record.json; a launch OSError leaves no run directory"
    requirement: "BENCH-05"
    verification:
      - kind: automated
        ref: "JudgeErrorTest, InterruptTest, LaunchErrorTest, InvalidModeTest.test_mode_odd_init_shape_is_invalid"
        status: pass
    human_judgment: false
  - id: D4
    description: "Docstring and README state what is enforced and the read-only-Bash residual"
    requirement: "BENCH-05"
    verification:
      - kind: automated
        ref: "grep gates: old claims 0, blockReadsOutsideWorkingDirectories present in both files"
        status: pass
    human_judgment: false

duration: ~20min
completed: 2026-11-17
status: complete
---

# Phase 12 Plan 11: Read confinement (CR-01) and a manifest for every paid run (WR-05) Summary

**Read approval is scoped to the stage and scratch with `~/.claude/projects` denied, and every run that reaches the launch now leaves a manifest and record (`post:judge-error`, `process:interrupted`).**

## Performance

- **Tasks:** 2 of 2 (Task 1 tracer, Task 2 TDD)
- **Commits:** 317bcb5 (Task 1), 967bec6 (Task 2)
- **Suite:** full suite 404 to 411 tests, all OK (`python3 -m unittest discover -s tests`)

## Accomplishments

- `--allowedTools` is now `Skill`, the `Read(//...)` rules from `read_rules`, then the Bash scanner rules. The three bare read tools are gone.
- `--disallowedTools` additionally denies `Read(//<home>/.claude/projects/**)` in given and realpath forms, scrubbed to `<home>/.claude/projects` in the manifest.
- Judging is wrapped in `try/except Exception`. On failure, stderr gets only the exception class name; `_fallback_records` builds a manifest from a comprehension over `MANIFEST_FIELDS` (so future fields are covered) with the pre-run values filled in, plus a record with `findings: null`. The sentinel message test proves no exception text reaches either file or stdout.
- A `KeyboardInterrupt` during the launch becomes exactly `process:interrupted`; init, skill and result judging are skipped, mirroring the timeout rule. This is the instance behind run `20261117T150615Z-orders-api-3ec8e40c`.
- `memory_paths` is read only when a dict and `mcp_servers_count` is the list length or `None`, so `odd-init-shape` gives exactly `init:mcp-servers` with no guard firing.
- An `OSError` launching claude removes the run directory and exits 2.

## Accepted residual (T-12-36)

Claude Code's built-in read-only Bash commands can still read outside the working directories, and deny rules reach only file commands the CLI recognizes. Documented in the module docstring and the README "Read confinement" bullet, with `permissions.blockReadsOutsideWorkingDirectories` named as the unadopted follow-up.

## Deviations from Plan

None. The plan executed as written. Task 1's README edit also added the `post:judge-error` and `process:interrupted` taxonomy rows (planned for Task 2) because the same file was already open; Task 2's code and tests landed in its own commit.

Observation, not changed: memory-directory cleanup sits inside the judging guard, so a judging crash before it leaves the auto-memory directory untidied. The run is still recorded; the next run's `post:memory-preexisting` check would surface it.

## Cost-consent and privacy

`benchmark/run_headless.py` was never run without `--dry-run` and the real `claude -p` was never invoked; all evidence came from the fake binary. `benchmark/prompts/harness-wrapper.md` sha256 is unchanged (8963779623f0c5c7f1f2ac8ecb3e5105ad02caebffd60bda05bdb58f13322a1e). Budget default and required `--model` are unchanged.

## Known Stubs

None.

## Threat Flags

None beyond the plan's threat model (T-12-35 and T-12-37 and T-12-38 mitigated and tested; T-12-36 accepted and documented).

## Verification

- `python3 -B -m unittest tests.test_benchmark_runner.TracerTest tests.test_benchmark_runner.ManifestTest`: 15 tests OK
- `python3 -B -m unittest tests.test_benchmark_runner.JudgeErrorTest tests.test_benchmark_runner.InterruptTest tests.test_benchmark_runner.LaunchErrorTest tests.test_benchmark_runner.InvalidModeTest`: 38 tests OK
- `python3 -m unittest discover -s tests`: Ran 411 tests, OK
- `python3 scripts/check_edition_consistency.py`: exit 0
- Grep gates: bare `"Read", "Glob", "Grep"` 0; `can therefore never reach the model` 0; `so answer keys cannot` 0; `blockReadsOutsideWorkingDirectories` 1 in each of README and run_headless.py; `post:judge-error` and `process:interrupted` present

## Self-Check: PASSED

- FOUND: benchmark/run_headless.py, benchmark/README.md, tests/test_benchmark_runner.py, tests/data/fake_claude.py
- FOUND commits: 317bcb5, 967bec6
