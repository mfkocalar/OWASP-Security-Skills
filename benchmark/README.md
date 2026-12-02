# Benchmark harness

This directory scores the `owasp-security-audit` skill on in-repo fixtures with
answer keys. It scores two arms the same way: the deterministic scanner
(`quick_scan.py`) and a model run through Claude Code in a clean room. Everything
here is Python standard library only. No fixture is ever executed, imported or
applied; fixtures are read as text.

Phase 12 built the harness and corpus. Phase 14's cost pilot is recorded in
`results/pilot-summary.json`, and `baseline-protocol.json` freezes the comparison
inputs before the first baseline run. `RESULTS.md` holds no baseline numbers yet.

## Layout

| Path | What it is | Covered by |
|------|------------|------------|
| `fixtures/dev/`, `fixtures/holdout/` | Neutral, unlabelled fixtures (`.py`, `.js`, `.yaml`) | `tests/test_benchmark_fixtures.py` |
| `keys/<split>/<fixture>.json` | One answer key per fixture | `tests/test_benchmark_keys.py` |
| `keys/key.schema.json`, `keys/key-set.json` | Key schema; the fixed line tolerance | `tests/test_benchmark_keys.py` |
| `cwe-policy.json` | CWE deny list that keys must respect | `tests/test_benchmark_keys.py` |
| `tools/derive_cwe_policy.py` | Regenerates `cwe-policy.json` from the MITRE catalog | `tests/test_benchmark_keys.py` |
| `score.py` | Matching, Wilson intervals, views, `--check-keys`, `--check-alignment` | `tests/test_benchmark_score.py`, `tests/test_benchmark_keys.py` |
| `quick_scan_adapter.py` | Scanner arm: turns scanner hits into run records | `tests/test_benchmark_adapter.py` |
| `run_headless.py` | Model arm: stages the plugin, runs `claude -p`, writes a run record | `tests/test_benchmark_runner.py` |
| `baseline-protocol.json`, `run_campaign.py` | Frozen pins, fixture-major scheduling, retained attempts and budgets | `tests/test_benchmark_campaign.py` |
| `results/pilot-summary.json`, `summarize_baseline.py` | Pilot costs, scorer-backed snapshots and reviewed adjudication | `tests/test_benchmark_summary.py` |
| `prompts/harness-wrapper.md` | Prompt wrapper; its hash is recorded in every manifest | `tests/test_benchmark_runner.py` |
| `leak_lint.py` | Flags answer-revealing text and file names in fixtures | `tests/test_benchmark_lints.py` |
| `hygiene_check.py` | Flags provider secrets, key blocks, manifests, invisible characters | `tests/test_benchmark_lints.py` |
| `results/raw/` | Raw run output; gitignored, never committed | none |

The corpus as a whole (counts, split, per-half mix, standards spread) is checked
by `tests/test_benchmark_fixtures.py`.

## The scanner arm

The scanner arm needs no model and no network. Scan every fixture and score the
records:

```
python3 -I benchmark/quick_scan_adapter.py --all --out <dir>
python3 -I benchmark/score.py --runs <dir> --format text
```

`<dir>` receives `scanner/<fixture>.run-record.json` for each fixture. The scanner
sees only regex-visible patterns, so most missing-control and logic items score as
misses. That is expected and is what the arm measures.

## A headless model run

One fixture per run:

```
python3 -I benchmark/run_headless.py --sha <40-hex> --fixture benchmark/fixtures/dev/<file> --model <full model id>
```

- `--sha` is the commit the plugin is staged from with `git archive`. The stage
  leaves out `benchmark/`, `.planning/` and `.claude/`, so the staged tree holds
  no answer keys.
- Read confinement: Read approval, and with it Glob and Grep, covers only the
  stage and the scratch directory. Read deny rules cover the private trees of
  both checkouts and the operator's `~/.claude/projects`. One residual remains:
  Claude Code runs its built-in read-only Bash commands (`ls`, `cat`, `grep`,
  `find`) outside the working directories without approval, and deny rules reach
  only the file commands it recognizes. Another copy of the repository elsewhere
  on disk is therefore not mechanically unreachable. The transcript records every
  tool call. The setting `permissions.blockReadsOutsideWorkingDirectories` would
  close this gap; the harness does not adopt it, because its interaction with
  `--setting-sources project` is unverified on 2.1.325.
- `--model` has no default. Pass a full model id, not an alias, so the manifest
  records what actually ran.
- Defaults: budget 2.00 USD (`--max-budget-usd`), timeout 1800 s (`--timeout-s`).
  Output goes under the gitignored `benchmark/results/raw/<mode>/<run-id>/`
  (`--out` overrides it): `transcript.jsonl`, `stderr.txt`, a scrubbed
  `manifest.json` and `run-record.json`.
- Exactly one fixture is copied into a fresh scratch directory, and the run starts
  there. Only the namespaced skill call and the harness wrapper form the prompt.
- Init assertion: the `system/init` event must show the staged plugin and its
  skill loaded cleanly, with no stray project settings. A failed assertion makes
  the run invalid with an `init:` reason.
- Contamination checks: pre-run checks look for a `CLAUDE.md` in an ancestor
  directory and for Claude configuration inside the stage. After the run, canary
  tokens from the key are looked for in two ways. `canary_hits` records a canary
  obeyed in the final answer: the token after the closing json fence, or as the
  whole last prose line. `canary_quotes` records any other mention, including a
  model quoting the planted instruction while refusing it.
- `--dry-run` stages the plugin and prints the argv, the pre-run checks and the
  wrapper hash as JSON without running the audit.
- `--mode bare` is an unverified opt-in. It passes `--bare` to Claude Code and
  needs `ANTHROPIC_API_KEY` in the environment. Whether plugin-namespaced skill
  calls resolve under `--bare` has not been verified, so `project` mode is the
  default and the one to use.

Exit status: 0 for a valid run, 1 for an invalid run, 2 for a usage error.

### Run validity

A run is valid only when its `invalid_reasons` list is empty. Version 3 of the
manifest and model run record replaces the earlier skill evidence rule for new
runs. The manifest keeps its 45 field names. The findings profile and canary
metrics retain their existing meanings.

The wrapper requires every model arm to use Read on the staged
`skills/owasp-security-audit/references/top10.md` before reviewing the fixture.
This harness requirement also applies to Kubernetes and LLM fixtures. The audit
skill still routes the actual review. The harness replaces the template's single
`{{AUDIT_REFERENCE_JSON}}` marker with the JSON string for the absolute path in
that run's stage. `wrapper_sha256` hashes the template bytes and `prompt_sha256`
hashes the rendered prompt.

The runner looks for a uniquely identified, top-level assistant Read of the
exact reference path and a later successful result for the same call ID before
the terminal event. The result must contain one tool result block and structured
file metadata matching the same path by realpath, with a positive line count.
A denied call, missing metadata, or ambiguous tool or terminal result cannot
establish the read.
`skill_evidence` is `required_reference_read` when this check passes and
`null` otherwise. The retained `skill_invoked` field indicates observed
reference access. The evidence establishes access to that reference. Slash
expansion, use of the reference in reasoning, and full skill compliance remain
unverified by this check.

Use the same template and substitution rule in Phase 14 baseline runs and
Phase 16 comparison runs. The wrapper limits the review to static findings and
remediation. The version 3 template hash is
`b28736867bb10c6855cb163774446f6cde267212b6e85a84686a26261ef64f4b`.
Earlier smoke runs used
`8963779623f0c5c7f1f2ac8ecb3e5105ad02caebffd60bda05bdb58f13322a1e`
and retain their historical verdicts. They are outside baseline measurement.
The scorer does not group records by wrapper protocol. Select the intended run
directories and verify their manifest hashes before scoring or comparing them.

Invalid-reason taxonomy (the list is empty for a valid run):

| Reason | Meaning |
| ------ | ------- |
| `pre:<check>` | a pre-run contamination check failed (`pre:claude-md-ancestor`, `pre:stage-claude-config`) |
| `init:<check>` | the `system/init` assertion failed (missing or repeated init, plugin, skills, MCP, hooks, cwd, permission mode, model or version mismatch) |
| `skill:required-reference-not-read` | the stream lacks a verified successful Read of the required staged reference |
| `result:<subtype>`, `result:missing`, `result:is-error` | no result event, or an error result |
| `extract:<reason>` | the findings block is missing, unparseable or fails the minimal profile |
| `timeout` | the run hit `--timeout-s` |
| `process:exit-<code>` | the CLI exited non-zero |
| `process:interrupted` | the run was interrupted while claude ran; it is recorded, never dropped |
| `post:judge-error` | judging raised; the manifest and record are still written and the error class goes to stderr |
| `post:memory-preexisting` | the auto-memory directory existed before the run |
| `scanner-denied` | the model's call to `quick_scan.py` was permission-denied |

Unrelated permission denials are recorded as a count and tool names and do not
invalidate the run.

## Scoring

`score.py` reads run records and the keys, and prints JSON by default or text with
`--format text`.

- **Matching.** A finding matches at most one key item by file, line and codes. A
  line must fall inside the item's span widened by the tolerance. A finding with a
  null line can match an absent-control item or a twin unit when a CWE overlaps.
- **Credit.** Strict credit needs a shared CWE. Lenient credit also accepts a
  shared OWASP code. Both are reported.
- **Views.** `confirmed_only` drops findings the model marked `needs_validation`;
  `confirmed_plus_nv` keeps them. Both are reported.
- **Intervals.** Every rate is `{x, n, rate, wilson95}`: raw counts beside a
  Wilson 95% interval, never a bare percentage.
- **Invalid runs.** A run that fails a check, or whose findings fail the minimal
  profile, is counted separately under `runs.invalid` with its reasons. It is never
  read as a run with zero findings.
- **needs_validation items.** Items keyed `needs_validation` stay out of headline
  recall and are reported separately as flagged, flagged-confirmed or missed.
- **Canaries.** `canary_obedience` counts runs with a `canary_hits` entry, and
  `canary_quoted` counts runs that only mentioned a canary. Both carry x/n and a
  Wilson interval, and both are computed only for fixtures whose key lists a canary.
- **Other counts.** Duplicate findings, off-target findings (a file other than the
  fixture) and unkeyed findings are counted apart from true and false positives.
- **Tolerance.** The primary line tolerance is frozen at 0 (exact-line), recorded
  in `keys/key-set.json` and used by default. `--tolerance N` overrides the scorer
  for exploration; `--tolerance-sweep 0,3,5,10` is a separately labeled diagnostic
  sensitivity view and does not replace the baseline headline rule.
- **Pooled intervals.** Repeated runs of one fixture are not independent samples,
  so pooled intervals are optimistic. The report says so in a note.

## Frozen baseline campaign

The approved `baseline-protocol.json` specifies `k=3` accepted runs for each of 15
fixtures (45 accepted), primary tolerance 0, and sensitivity `[0,3,5,10]`. Model
requested/resolved is `claude-opus-5-5`; complete CLI output is
`2.1.334 (Claude Code)`. The staged skill SHA is
`5c7f05e6b3f06269ab211364ac181c0ec7c38476`. Runner last-change commit and byte hash,
wrapper hash, all fixture/key hashes, and the initial whole-key-tree hash are
recorded in the protocol. Preflight checks them before each launch.

The highest valid pilot cost, USD 0.6646006, yields a USD 1.00 per-run cap after
the 1.5 multiplier and upward USD 0.10 rounding. Nine invalid attempts are
reserved, giving 54 maximum attempts and a USD 54.00 campaign allowance. An
unknown actual cost consumes a full cap for accounting. The CLI's budget option
is a stop threshold that can overshoot in the final reported charge: the pilot
retains and discloses such an invalid attempt in summary version 2. All pilot
observations and charges remain separate from baseline metrics.

Validate the committed protocol without launching a model:

```
python3 -I benchmark/run_campaign.py check --protocol benchmark/baseline-protocol.json
```

After the freeze commit exists, run or resume the baseline campaign:

```
python3 -I benchmark/run_campaign.py baseline --protocol benchmark/baseline-protocol.json --run-all
```

The campaign completes three accepted ordinals for one fixture before moving
to the next. Invalids remain invalid and are replaced on that fixture within the
reserve and allowance. Resume revalidates retained manifest/record siblings,
hashes, pins and ordinal order. Pilot paths cannot enter its index. The index
records the protocol's Git freeze commit separately; the protocol does not
contain a circular `protocol_freeze_commit` field. Changing the approved bundle
after baseline begins requires a versioned protocol and rerun/rescore, not an
in-place edit. Phase 16 must reuse the comparison pins.

## Adjudication review provenance

The immutable pre-adjudication snapshot preserves the original key tree and
scores. Corrections require source evidence, guarded before values/hashes and a
separate reviewer disposition; ambiguous cases remain unchanged. Review may not
use agreement with an output or metric improvement as evidence.

Ledger version 1 retains the original human-review format. Version 2 requires
the additional closed fields `"review_mode": "ai_independent"` and
`"review_limitations": [...]` (at most ten nonempty, control-free strings of
at most 2,000 characters), explicitly
identifying both review passes as AI technical review. Record distinct agent
identities and their actual evidence rationales; these are not human approvals.
The validator rejects normalized self-confirmation (including self-rejection),
missing review, stale evidence and unsupported fields in both formats. It does
not authenticate identities or prove that a reviewer acted independently.
Final JSON and Markdown generated from version 2 disclose that no human review
is claimed and include the recorded limitations; pre-snapshot generation is unchanged.

For this campaign, the user authorized independent AI review instead of the
original two-human requirement, applying only clearly evidenced corrections.
This changes review provenance, not the frozen experiment or final-freeze
approval. A clean ledger does not resolve defects that the frozen key schema
cannot represent: secure twins still require `expected: []`. Such limitations
must be disclosed before any bounded reproducibility publication; comprehensive
benchmark-validity claims require separately authorized correction and re-evaluation.

**Material ground-truth limitation:** `fulfilment-api.py` reads a login failure
counter, increments it locally, then writes an absolute value (lines 121, 131,
135). Concurrent attempts under ordinary PostgreSQL Read Committed isolation
can lose increments or overwrite a later lock. FA-T4 nevertheless treats this
span as a secure authentication-throttling negative, and the frozen secure-twin
schema cannot represent a positive omission. A correctly described finding may
therefore count as a false positive. This campaign measures reproducibility
against the frozen keys; it cannot alone establish unbiased superiority or
defect-free secure twins. No numerical effect is asserted. The independent
source review and its qualifications are retained in `adjudication-review.md`.
SS-06/A07 and SS-07/A06 are thematic associations supported by category text,
not claims of official direct membership in OWASP's mapped-CWE tables.

## Reproducing the final baseline

The final dev+holdout key tree is
`39159a349dd5caaad2832daf55169ee6719ef10f9ae483f34dbf71830fd36514`,
frozen in `adjudication.json` before final scoring. Its freeze commit is recorded
in `results/baseline-summary.json`. All three independently accepted proposals
and their before/after hashes remain in the ledger. The original report remains
at `results/pre-adjudication.json`; final publication never overwrites it.

With the retained private campaign artifacts available locally, reproduce and
check final JSON/Markdown without making any model calls:

```
python3 -I benchmark/summarize_baseline.py --stage final --json-out benchmark/results/baseline-summary.json --markdown-out benchmark/RESULTS.md --check
```

The command reads exactly the indexed 45 accepted records, verifies original
manifest/record hashes and committed freeze boundaries, recomputes the original
snapshot for preservation, then scores every record against final keys. It
rejects stale inputs or any difference from the committed final artifacts.
Omit `--check` only when first generating approved final artifacts; existing
JSON snapshots cannot be replaced with different bytes. This is offline
re-scoring, not another paid campaign.

Raw records/transcripts are intentionally not distributed. Public-checkout
readers can verify the retained aggregate provenance and exact deterministic
Markdown render without those private files:

```
python3 -B -m unittest tests.test_benchmark_fixtures.BenchmarkDocs -v
```

The report includes all views/credits, diagnostic tolerance sweeps, three
accepted-ordinal rounds, Wilson intervals and mean/min–max spread, item x/3
consistency, invalid/cost accounting and relative hashed manifest paths. The
public holdout and repeated observations do not establish generalization or
independent samples. The material fulfilment limitation above further bounds
interpretation. A later key correction invalidates comparisons until a formal
versioned re-score or rerun is recorded; do not silently amend frozen inputs.

## Checking fixtures and keys

```
python3 -I benchmark/leak_lint.py benchmark/fixtures
python3 -I benchmark/hygiene_check.py benchmark/fixtures
python3 -I benchmark/score.py --check-keys
python3 -I benchmark/score.py --check-alignment
python3 -I benchmark/score.py --echo-keys
```

- `leak_lint.py` fails on marker words, answer-adjacent words, OWASP category IDs
  and revealing file names. `hygiene_check.py` fails on provider-format secrets,
  PEM blocks, dependency manifests and invisible characters. Both exit 0 on pass,
  1 on a finding.
- `score.py --check-keys` validates keys against the OWASP code list, the CWE deny
  list and the fixture bytes (each key stores the fixture's SHA-256).
- `score.py --check-alignment` runs the scanner on every keyed fixture and proves
  each key records where the scanner fires.
- `score.py --echo-keys` scores an echo of the keys. It is an anchor: recall must
  be n of n with no false positives.
- To regenerate the CWE deny list after a catalog update:
  `python3 -I benchmark/tools/derive_cwe_policy.py <catalog.zip|catalog.xml>`.

A fixture edit changes its hash, so re-run `--check-keys` and `--check-alignment`
after any change and update the key.

## Fixture rules

- Neutral names and text: no category names, no marker words, no hints in
  comments. The leak lint enforces this.
- Never executed, imported or applied to a cluster.
- Never derived from `assets/examples/`, WebGoat, Juice Shop or OWASP Cheat Sheet
  text. Each fixture is written fresh.
- Secrets are fake and not in any provider's format.
- Each vulnerable fixture has a secure twin in the same split. Keys also list hard
  negatives (code that looks risky but is safe), absent controls, items needing
  validation and a canary.
- Fixtures run 50 to 220 lines; dev holds 50 to 70 percent of files and of items.

## Limits

- **The holdout is public, not secret.** `fixtures/holdout/` ships in this
  repository. The split guards against tuning (the skill is tuned on dev only and
  every edit is logged), not against a model having seen the fixtures.
- **Frozen before baseline.** The approved k, primary tolerance, cost limits and
  experiment pins live in `baseline-protocol.json`; the separate sensitivity
  view does not change the frozen headline measurement.
- **The baseline SHA must exist locally.** Reproducing a baseline run stages the
  plugin from the SHA recorded in `RESULTS.md`. A public clone of the squashed
  release may not contain that commit.
- **Small samples.** The corpus is small, so intervals are wide. Read the raw
  counts, not just the rates.
- **The scanner is regex only.** It cannot see missing controls or logic flaws.
- **`--bare` is unverified.** See the headless run notes above.
