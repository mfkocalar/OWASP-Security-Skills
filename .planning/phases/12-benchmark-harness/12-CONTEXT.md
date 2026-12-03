# Phase 12: Benchmark Harness - Context

**Gathered:** 2026-11-14
**Status:** Ready for planning

<domain>
## Phase Boundary

Build the repo-root `benchmark/` toolchain (stdlib Python only) that scores any arm on in-repo fixtures. There are two arms: the model-driven skill run headless, and the deterministic `quick_scan` scanner. The phase delivers:

- neutral fixtures with answer keys, split into dev and holdout (BENCH-01, BENCH-02)
- a leak-lint and a hygiene check (BENCH-03)
- `score.py` with Wilson intervals, strict and lenient credit, and confirmed-only and confirmed+needs_validation views (BENCH-04)
- the clean-room `run_headless.py` (BENCH-05)
- the `quick_scan` adapter (BENCH-06)

The phase touches only `benchmark/`, plus `.gitignore` for transcripts and path-scoped allow entries in `scripts/check_edition_consistency.py`. It makes no change under `skills/`, so audit behaviour cannot shift before the Phase 14 baseline.

Not in this phase:
- freezing `k`, the line tolerance or the budget (Phase 14)
- the findings schemas and validator (Phase 13)
- any baseline numbers (Phase 14)

</domain>

<decisions>
## Implementation Decisions

**Binding prior decisions (not re-discussed).** The 25 resolved conflicts in `.planning/research/SUMMARY.md` apply. The ones that constrain this phase most:

- #1: `benchmark/`, not `evals/`.
- #2: `--setting-sources project` is the default and `--bare` is a separately labelled opt-in. Every run must pass the `system/init` assertion.
- #15: the runner is written in Python.
- #16: the tool allowlist.
- #17: the baseline is identified by SHA, never by a tag.
- #19: the denominator is seeded items, at least 30.
- #20: metrics and FPR definitions.
- #21: the single matching rule (file + line tolerance/symbol/quote + CWE-or-OWASP; one finding per key item; extras on the same root cause count as duplicates).
- #22: the scanner adapter.
- #23: one wrapper for all arms; unparseable output is an invalid run.

### Fixture corpus
- **D-01:** Standards coverage is a weighted spread. Most seeded items target web Top 10 (2025) and API Security (2023), with a smaller set of Kubernetes manifest items and LLM/agent items. MASVS gets no dedicated fixtures. This exercises routing across standards without thinning per-category counts.
- **D-02:** Languages are Python, JavaScript and YAML only. These match the repo's existing example languages and `quick_scan.py` `DEFAULT_INCLUDES`, so the scanner arm gets a fair shot.
- **D-03:** Each fixture is a single realistic module of roughly 60–200 lines, with neutral business naming (e.g. an orders service or a deployment manifest), carrying several seeded items. Its secure twin is a separate file. One fixture file is copied into the scratch cwd per run.
- **D-04:** The dev/holdout split is about 60/40, stratified by standard and by item type. Both halves contain secure twins, hard negatives, absent-control cases and vulnerable items. At least one `needs_validation`-keyed item exists overall; placing one in each half is preferred.

### Wrapper & output extraction
- **D-05:** The wrapper text is delivered as a **prompt suffix** after the namespaced skill invocation in the `-p` prompt, not through `--append-system-prompt`. It is identical for every model arm and visible in the transcript. — **Reversibility:** costly — Phase 14 freezes it and Phase 16 must reuse the exact text; changing it after the baseline invalidates the comparison.
- **D-06:** The output channel is the **last fenced ```json block** in the final result text, parsed from the stream-json `result` event. No Write permission is needed for extraction. If the output has no parseable block, or the block fails the minimal-profile check, the run is invalid, never zero findings. The compliance rate is reported.
- **D-07:** The minimal profile carries **separate `cwe` and `owasp` lists** per item: `file`, `line`, `cwe: ["CWE-n"]`, `owasp: ["<owasp-urls.json key>"]`, `status`. This follows research decision #9's finding shape. **Flag for Phase 13:** CTR-05's wording "`file`, `line`, `code`, `status`" must be read as `code` = the `cwe` + `owasp` pair. The subset proof should use these field names. `score.py` must use exactly these names. — **Reversibility:** costly — Phase 13's subset test and every recorded result depend on the field names.
- **D-08:** The wrapper asks for status values `confirmed` and `needs_validation` only. Rejected candidates are omitted. The same wrapper applies to the Phase 16 core.

### Headless runner
- **D-09:** The Bash allowlist is narrowed to the staged `quick_scan.py` invocation pattern only, because the pre-core `SKILL.md` tells the auditor to run it. There is no general `python3 *`. Read, Glob and Grep are allowed. Write is not needed (D-06). Phase 15 later adds the validator pattern.
- **D-10:** Phase 12 makes **exactly one live paid smoke run**: one dev fixture at the baseline SHA `5c7f05e6b3f06269ab211364ac181c0ec7c38476`. It proves staging, the `system/init` assertion, extraction and the manifest end to end. Its cost is recorded as the first data point for BASE-01. It is **not** part of the baseline. All other runner tests use a mocked `claude` binary or recorded stream-json.
- **D-11:** `run_headless.py` passes `--max-budget-usd` with a provisional default (about $2, overridable by CLI arg). Phase 14 freezes the real value. A run that hits the cap is recorded as invalid.
- **D-12:** `--model` is a required argument with no default. The runner refuses to run without it. The model ID and the `claude --version` output go into the manifest.

### Scanner arm (quick_scan adapter)
- **D-13:** The adapter holds a pattern→CWE table plus the OWASP code translation (e.g. `Top10:A05` → `A05`, `K8s:K01` → `K01`), so both strict and lenient views are scored. The table lives under `benchmark/`, and **`quick_scan.py` is not modified**.
- **D-14:** Every scanner hit maps to status `confirmed`. The deterministic floor has no doubt channel, so its real false-positive rate shows on secure twins and hard negatives.
- **D-15:** Duplicate hits use the same rule as the model arms (#21): the first match takes the key item, and extra hits on the same root cause are duplicates, not false positives. There is no adapter-side line deduplication.

### Claude's Discretion
- Answer-key file format and `key.schema.json` layout. Keys stay outside the scratch workspace.
- Exact wrapper wording, within D-05 to D-08.
- The provisional line tolerance used for self-tests. It is a CLI or config value, not frozen here.
- Results and output file layout under `benchmark/`, and the scorer's report format (must show raw counts + Wilson 95% beside every rate).
- Leak-lint and hygiene implementation details. They must fail on the planted probes listed in success criterion 2.
- How the `system/init` assertion and CLAUDE.md/auto-memory contamination checks are implemented (see the research flag below).
- The concrete pattern→CWE choices in D-13. Each must be a CWE that the key deny list allows.

</decisions>

<canonical_refs>
## Canonical References

**Downstream agents MUST read these before planning or implementing.**

### Scope and requirements
- `.planning/ROADMAP.md` § "Phase 12: Benchmark Harness" and § "Roadmap Notes": success criteria, guards that bite, the release pathspec (append `benchmark`), and the Phase 12 research flags
- `.planning/REQUIREMENTS.md`: BENCH-01..06, plus the Out of Scope table (no `assets/examples/` fixtures, no WebGoat/Juice Shop/Cheat Sheet copies, no LLM-as-judge, `--bare` not required)
- `.planning/STATE.md`: the baseline SHA `5c7f05e6b3f06269ab211364ac181c0ec7c38476` (never tag local `main`)

### Research (binding)
- `.planning/research/SUMMARY.md`: 25 resolved conflicts; especially #1, #2, #9, #15–17, #19–23, and the "Phase 2: Benchmark harness" section (now Phase 12)
- `.planning/research/PITFALLS.md`: fixture leakage, headless contamination, small-sample stats, public-repo secret scanning (paths under `evals/` there are superseded by `benchmark/`)
- `.planning/research/STACK.md`: the `claude -p` flags, the local `--setting-sources project` probe, and the stdlib module list (Python ≥3.9)
- `.planning/research/ARCHITECTURE.md`: the `benchmark/` layout and the one-way dependency (the skill never reads `benchmark/`)
- `.planning/research/FEATURES.md`: the quick_scan `standard` code format that needs adapter mapping

### Code the phase integrates with
- `skills/owasp-security-audit/scripts/quick_scan.py`: `Finding` dataclass (`file`, `line`, `standard`, `pattern`, ...), the `PATTERNS` ids, `--format json`, and `DEFAULT_INCLUDES`. Read-only for this phase.
- `skills/owasp-security-audit/references/owasp-urls.json`: the code set that keys and `--check-keys` validate against
- `skills/owasp-security-audit/SKILL.md`: the quick_scan invocation the Bash allowlist must permit (around line 77) and the namespaced skill name. Read-only.
- `scripts/check_edition_consistency.py`: `RULES` and the path-scoped `ALLOW` tuple format `(rule, path, kind, match, why)`. Fixtures and keys are scanned once tracked.
- `install.sh`: asserts exactly 9 files in `assets/examples/`; add nothing there
- `.planning/milestones/v1.1-phases/10-cross-cutting-consistency-sweep/10-03-SUMMARY.md`: the clean-branch release recipe (pathspec gains `benchmark`)

</canonical_refs>

<code_context>
## Existing Code Insights

### Reusable Assets
- `quick_scan.py --format json`: the scanner arm's input. Each finding has `file`, `line`, `standard` (e.g. `Top10:A04`, `K8s:K01`, `LLM01:2026`) and `pattern` (a stable id such as `sql-fstring`, `k8s-privileged-true`), which is the key for the D-13 CWE table.
- `tests/test_quick_scan.py` and `tests/test_asvs_chapters.py`: the existing `unittest` style and the `python3 -B -m unittest discover` entry point. Benchmark self-tests should be discoverable the same way.
- `owasp-urls.json`: the single source of valid OWASP codes for `--check-keys`.

### Established Patterns
- Stdlib-only Python with soft, JSON-by-default guard scripts (`scripts/check_*.py`); exit-code discipline.
- Scripts that read untrusted fixture or run-output files run with `python3 -I`.
- Guard allow entries are path-scoped and carry a reason; never a global exemption.

### Integration Points
- `.gitignore`: add the raw transcript directory under `benchmark/`.
- `scripts/check_edition_consistency.py` `ALLOW`: only if a fixture legitimately needs a flagged string. Prefer fixtures that avoid stale strings such as `LLM01:2025`.
- Public-repo secret scanning: fixtures must use non-provider-format fake secrets, no PEM blocks, and no real dependency manifest filenames.

</code_context>

<specifics>
## Specific Ideas

- Hard negatives should include the canonical look-dangerous-but-safe patterns: `ast.literal_eval`, list-form `subprocess.run`, and parameterized SQL that looks concatenated.
- Inert canary strings in fixtures detect prompt-injection obedience (research #16). Count obedience in the scorer if cheap.
- The smoke run (D-10) doubles as the first BASE-01 cost data point. Record it in the manifest and in the phase summary.

### Research flags for the phase researcher
- Whether `~/.claude/CLAUDE.md` and auto-memory load under `--setting-sources project` in a scratch cwd, and how the runner detects and records this in the manifest.
- `/plugin:skill` expansion under `--bare` (opt-in mode only).
- The exact `--allowedTools` syntax that narrows Bash to the staged `quick_scan.py` path.
- `.github/secret_scanning.yml` `paths-ignore` applicability for fixtures on a non-GHAS repo.
- Fixture realism and a sensible provisional line tolerance.

</specifics>

<deferred>
## Deferred Ideas

- CWE metadata inside `quick_scan.py` itself. Rejected for v1.2 because it would change a skill file after the baseline SHA. Candidate for a later milestone.
- A per-pattern confirmed/needs_validation table for scanner hits. Not adopted (D-14); revisit only if the scanner arm's numbers suggest it.
- Dedicated MASVS/mobile fixtures. Not in the weighted spread (D-01).

</deferred>

---

*Phase: 12-benchmark-harness*
*Context gathered: 2026-11-14*
