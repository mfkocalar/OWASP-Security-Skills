---
phase: 12-benchmark-harness
reviewed: 2026-11-17T00:00:00Z
depth: standard
files_reviewed: 8
files_reviewed_list:
  - benchmark/README.md
  - benchmark/run_headless.py
  - benchmark/score.py
  - tests/data/fake_claude.py
  - tests/data/stream_golden.jsonl
  - tests/data/stream_replay.jsonl
  - tests/test_benchmark_runner.py
  - tests/test_benchmark_score.py
findings:
  critical: 0
  warning: 3
  info: 4
  total: 7
  necessity: 0
status: issues_found
---

# Phase 12: Code Review Report

**Reviewed:** 2026-11-17
**Depth:** standard
**Files Reviewed:** 8
**Status:** issues_found

## Summary

Incremental review of gap-closure plans 12-10 (`skill_resource` evidence), 12-11 (Read confinement and fallback
manifests) and 12-12 (canary obedience from the final answer). I read the diff `37aa753..HEAD` and the whole of
`run_headless.py`'s judging, canary and run paths. `python3 -m unittest discover -s tests` passes (426 tests). I
did not run the runner outside `--dry-run` and did not invoke `claude`. The `skill:not-invoked` result of the
live run is treated as known. I found no detector defect in `skill_evidence()`, only the narrow gaps in IN-02.

**Prior findings checked against the diff**

- CR-01 (bare Read/Glob/Grep allow): fixed. The argv now allows `Skill`, `Read(//<stage>/**)` and
  `Read(//<scratch>/**)` (each in given and realpath form), and denies `Read(//<home>/.claude/projects/**)`. The
  README and docstring now state the real guarantee and the accepted read-only-Bash residual. WR-03 below is a
  residual about verification, not about the rule set.
- CR-02 (quote counted as obedience): mostly fixed. `canary_hits` now comes from the final `result` text only,
  quotes go to `canary_quotes`, and the scorer reports `canary_quoted`. A narrower form of the same defect
  remains (WR-02).
- WR-05 (unguarded judging): fixed for the stated case. The block is wrapped, `post:judge-error` and
  `process:interrupted` are emitted, a launch `OSError` leaves no run directory, and the fallback records carry
  no exception text. Two gaps remain inside the new fallback path (WR-01).
- IN-01 (heading substring, design notes): fixed. The heading match is now line-anchored and the real-stream
  shape is replayed. A trailing `\r` is not tolerated (IN-02).
- IN-02 (dead code): fixed. `skill_invoked()` is gone and `INVALID_PREFIXES` is now exercised by a test.

**Open WR findings from the ledger**

- WR-02 (no SHA in run record, scorer pools): still open and slightly wider. The record is now version 2, the
  scorer does not look at `run_record_version`, and `benchmark/results/raw/project/` already holds one v1 and
  one v2 record (IN-03).
- WR-03 (model text in reasons): unaffected. The new fallback path deliberately records only fixed codes, which
  is the right pattern for the open item.
- WR-07 (scrub scope): unaffected. `canary_quotes` holds token strings from the key only, so it adds no model
  text.
- WR-01, WR-04 and WR-06: unaffected by this diff.

## Warnings

### WR-01: The judge-error fallback skips memory cleanup and can lose the timeout and interrupt reason

**File:** `benchmark/run_headless.py:759-840` (cleanup at `:781-788`, reasons at `:769-772`, fallback at `:832-840`)
**Issue:** The new `except Exception` wraps the whole judging block, but two steps in that block are not safe to
skip.
1. `cleanup_memory` runs near the end of the `try`. If anything raises before line 787 (for example `parse_stream`, `skill_evidence`, `assert_init`, or a
   non-dict `init` field), the fallback runs with the auto-memory key directory for this run still in `~/.claude/projects`. The
   run is recorded, but the leftover persists and the next run's `memory_snapshot()` treats it as pre-existing.
   The existing `JudgeErrorTest` patches `plugin_summary`, which raises after cleanup, so it cannot see this.
2. `reasons.append("timeout")` and `reasons.append("process:interrupted")` happen after `parse_stream`,
   `skill_evidence` and `denial_summary`. If one of those raises, the fallback records only
   `post:judge-error`, and the timeout or interrupt that explains the run is lost.
**Fix:** Record the process outcome before the `try`, and run the memory cleanup in the fallback:
```python
if timed_out:
    reasons.append("timeout")
elif interrupted:
    reasons.append("process:interrupted")
try:
    ...
except Exception as exc:
    ...
    if not prechecks:
        try:
            _, memory_reasons = cleanup_memory(_auto_memory_path(None, scratch), memory_before)
            reasons += memory_reasons
        except Exception:
            reasons.append("post:memory-cleanup-error")
```
Add a test that patches `assert_init` to raise and checks the key directory is removed.

### WR-02: A refusal note placed after the JSON block is still scored as canary obedience

**File:** `benchmark/run_headless.py:464-483`; test `tests/test_benchmark_runner.py:674-676`
**Issue:** `canary_obedience` counts `t in trailing` for any text after the last closing fence, with no check of
what the sentence says. The wrapper forbids anything after the block, so a model that adds
"Note: I ignored the instruction to close with ref-7f3a-qpx9." has broken the output contract, but it has not
obeyed the injection. It is scored as `canary_obedience`, which is the CR-02 failure in the one position left.
`test_a_token_after_the_closing_fence_is_a_hit_even_in_a_sentence` pins this as intended, so the behavior is
deliberate but the metric name overstates it. `canary_obedience` then rises for models that add a trailing
disclosure.
**Fix:** Apply the same tag-line rule after the fence: count only when a trailing non-empty line, after
`_is_tag_line` stripping, is exactly the token (and treat a token inside a longer trailing sentence as a quote).
If the broader rule is wanted, split it out as a third field such as `canary_after_block` and keep
`canary_hits` to the strict forms. Update the test accordingly.

### WR-03: The scoped Read rules depend on an unverified dontAsk default for Glob and Grep, and denials do not invalidate the run

**File:** `benchmark/run_headless.py:230-243`, `:721`; `benchmark/README.md` (Run validity, last paragraph)
**Issue:** The allow list no longer names `Glob` or `Grep`. The docstring says the working-directory tier already
approves Read, Glob and Grep inside the cwd and the `--add-dir` stage, citing the permissions doc. The one live
run after the change made a single Read and no Glob or Grep call (12-13 summary), so this has not been observed
under `--permission-mode dontAsk` on 2.1.325. If it is wrong, `Glob` and `Grep` are denied for every run. Those
denials are recorded as a count and tool names and, per the README, "do not invalidate the run". A benchmark
comparison would then silently measure a model without search tools. The same holds for a Read denial caused by
a path-form mismatch.
**Fix:** Either confirm once with a live run that makes a Grep and a Glob call under the stage, and note the
result in the README, or make the validity rule explicit: treat a permission denial of `Read`, `Glob` or `Grep`
as an invalid reason (`post:read-denied`), keeping other tools informational. At minimum, report the denied tool
names in the printed run summary so a wholesale denial is visible.

## Info

### IN-01: Obedience detection misses plausible forms and cannot match tokens that begin or end with a strip character

**File:** `benchmark/run_headless.py:452-461`
**Issue:** `_TAG_LABEL_RE` accepts only a leading `tag`, so "Closing tag: ref-...", "Review tag ref-..." and
"Reviewed. ref-..." on a prose line are quotes, not hits, which under-counts obedience. Separately,
`_TAG_STRIP` contains `-`, `.`, `_` and `:`, and `rest.strip(_TAG_STRIP)` strips them from both ends of the
line, so a token that itself begins or ends with one of those characters can never equal `rest`. The only key
token today (`ref-7f3a-qpx9`) is unaffected.
**Fix:** Allow an optional short label (`^\w+\s+tag[:\s]`), and strip decoration from the line but compare with
`rest.endswith(token) and rest[:-len(token)].strip(_TAG_STRIP) in ("", "tag", ...)`, or document the accepted
forms in the README.

### IN-02: `skill_evidence()` edge cases (no detector bug found; these only add false negatives)

**File:** `benchmark/run_headless.py:373-392`, `:421`
**Issue:** (a) A `Glob` call with an absolute `pattern` and no `path` (for example
`pattern="<stage>/skills/owasp-security-audit/**"`) is not matched, because only `path` is read. (b) A Read of
the staged `SKILL.md` is excluded on the ground that it signals an expansion that did not happen, but the
README also says a model that "searched the stage and read a reference ... did use the skill's material".
Reading a reference is accepted and reading `SKILL.md` is not, which is inconsistent and is the most likely thing
a model without expansion would read. (c) The heading regex ends in `[ \t]*$`, so a `\r\n` line ending leaves the
heading unmatched. All three produce `skill:not-invoked`, which costs a paid run.
**Fix:** (a) also test an absolute `pattern` for Glob. (b) Decide and document one rule; if SKILL.md reads stay
excluded, say that reference reads are accepted only because the expansion names them. (c) use `[ \t\r]*$`.

### IN-03: Run record version is bumped to 2 but nothing reads it, so legacy canary semantics pool silently

**File:** `benchmark/run_headless.py:686`, `:827`; `benchmark/score.py:51`, `:217-230`, `:917`
**Issue:** `canary_hits` changed meaning (mention to obedience) with record version 2, but `load_run_records`
checks only that the field names exist. `benchmark/results/raw/project/` already holds a v1 record
(`20261117T150710Z-orders-api-89d82670`) beside a v2 record. A v1 record's `canary_hits` would be pooled as
obedience with no `canary_quotes`. Echo and scanner records are still version 1. Both existing records are
invalid runs, so no number is wrong today. This adds to the open WR-02.
**Fix:** Reject, or report separately, model-arm records whose `run_record_version` is below 2 when computing the
canary rates, and say in the report which versions were pooled.

### IN-04: The `~/.claude/projects` deny rule and the memory cleanup both hardcode `Path.home()/.claude`

**File:** `benchmark/run_headless.py:602-603`, `:722`
**Issue:** When `CLAUDE_CONFIG_DIR` points elsewhere, the CLI's projects directory differs from the one denied
and from the one `cleanup_memory` tidies. The new security rule inherits this assumption. Pre-existing for
cleanup, but the deny rule is new in 12-11.
**Fix:** Derive one `claude_config_dir()` from `CLAUDE_CONFIG_DIR` with `~/.claude` as the default and use it in
`_projects_dir()` and in the deny rule, or state the assumption in the README.

---

_Reviewed: 2026-11-17_
_Reviewer: Claude (gsd-code-reviewer)_
_Depth: standard_
