# Project Research Summary

**Project:** OWASP Security Skills
**Milestone:** v1.2 Measured Audit Core
**Domain:** Verifiable audit-output layer plus fixture-based measurement harness, added to a Markdown-first Claude Code plugin
**Researched:** 2026-11-14
**Confidence:** MEDIUM-HIGH for the design. The measured effect is unknown until the baseline run, so no outcome claim is made here.

> Persisted by the orchestrator: the synthesizer's Write was refused by the runtime (SUMMARY.md basename) and the document was returned inline. Content below is the synthesizer's output, unchanged except for a post-synthesis note on WR locations (conflict 3).

## Executive Summary

v1.2 turns the repo's OWASP knowledge into an auditor output contract that other tools can consume and that can be measured. The contract has three finding verdicts (`confirmed`, `needs_validation`, `rejected`), severity and confidence as separate fields, OWASP and CWE IDs checked against the repo's own edition index, a coverage ledger that separates "not mentioned" from "reviewed and clean", and a recorded refutation step. A stdlib scorer runs fixtures with answer keys and reports precision, recall and false-positive rate against a frozen baseline. The existing comparable tools (cloudflare/security-audit-skill, anthropics/claude-code-security-review, trailofbits fp-check) converge on refute-before-report and on separating severity from confidence. None of them carries OWASP or CWE IDs or publishes scored accuracy. That gap is the repo's niche, and the repo should act as a mapping and knowledge layer that other auditors consume, not as an orchestration engine.

The recommended approach is measure first. Land the behaviour-changing debt fixes, freeze a git SHA, and run a baseline of at least three headless runs per fixture. Then build the contract (draft-07 schemas and a hand-rolled, fail-closed validator), integrate it into `SKILL.md` with a refutation reference, and re-measure on dev and holdout fixtures. Everything measurement-related lives in a repo-root `benchmark/` directory, outside the installed skill. The harness uses `claude -p` with `--setting-sources project`, needs no API key by default, and uses Python stdlib only.

The key risks are these. With roughly 10 to 20 fixtures and perhaps 30 to 40 seeded issues, only large effects are detectable, so every rate must be shown with counts and intervals, and results must be worded as directional. Fixtures can leak their own answers, and the skill can overfit them. Headless runs can be contaminated by the operator's global skills and CLAUDE.md. Refutation can rubber-stamp, or over-reject real findings. The OWASP-derived reference files are CC BY-SA 4.0, while the repo is MIT, so the license must be split by tree before the ASVS enumeration lands. Mitigations are assigned to specific phases below.

## Resolved Conflicts Between Research Files

The four research files disagree in several places. The resolutions below are binding for the roadmap and requirements. The first five are the conflicts flagged for explicit resolution.

1. **Fixture and scorer directory: `benchmark/`, not `evals/`.** STACK.md proposed repo-root `evals/`. ARCHITECTURE.md argues for `benchmark/`, and the evidence supports it. Claude Code's native `claude plugin eval` defaults to `<plugin>/evals/` and writes `evals/results/`, so the names would collide with a first-party tool. Our artifact is answer-key precision, recall and FPR, not per-case pass/fail graders. Keeping `evals/` free also leaves room for the deferred v2 activation suite (EVAL-01). PITFALLS.md's `evals/fixtures`, `evals/runs/` and `evals/results/` references are superseded by the `benchmark/` paths.

2. **Clean-room baseline: `--setting-sources project` is the default, `--bare` is an opt-in stricter mode.** `--bare` needs `ANTHROPIC_API_KEY`, which conflicts with the API-key-free decision in PROJECT.md. STACK.md's local probe on Claude Code 2.1.323 showed that `--setting-sources project` loads only the repo plugin: 22 namespaced skills and no user-level plugins. Without the flag, 242 skills loaded, including ambient same-named copies. The default protocol is:
   - Invoke the namespaced form `/owasp-security-skills:owasp-security-audit`.
   - Assert the `system/init` event before accepting any run. The plugin must be present with its path equal to the staged tree, `plugin_errors` must be empty, and no bare-named duplicate skills may appear.
   - Record the loaded skill list in the run manifest.
   - `--bare` produces a separately labelled result set and is never mixed with the default set.
   - **Residual risk, flagged as a phase-research item:** the probe did not cover CLAUDE.md or auto-memory loading. Mitigations to test in Phase 2 research: run every case in a scratch cwd with no repo CLAUDE.md and a fresh memory key; test whether the user-level `~/.claude/CLAUDE.md` loads under `--setting-sources project`; record CLAUDE.md and memory presence in the manifest. Also test whether `/plugin:skill` expansion works under `--bare`, which is still unverified.

3. **WR-05 and WR-06 location: needs scope confirmation in the debt phase.** PITFALLS.md found `INVISIBLE_RE` and `strip_invisible` as a code snippet in `skills/owasp-security-audit/references/llm.md` (around lines 101 to 106), not in `quick_scan.py` as PROJECT.md and ARCHITECTURE.md assume. PITFALLS.md also does not confirm where WR-04 lives. The first task of Phase 1 is a grep that locates every WR item in both the scripts and the references. Then the maintainer confirms scope. A fix to a reference snippet changes the text the model reads, not the scanner's output. The recommendation is to treat it as behaviour-changing and land it before the baseline freeze, so the baseline reads the fixed text. That is still a maintainer decision.
   - **Post-synthesis note (orchestrator, 2026-11-14):** resolved. The v1.1 Phase 7 review (07-REVIEW.md) places WR-04 in `scripts/quick_scan.py:176` and WR-05/06 in `references/llm.md:96-107`. All three are being fixed before the milestone roadmap in quick task 261114-qo3, so they land before the baseline freeze.

4. **`needs_validation` severity: open decision, recommendation is no severity field.** FEATURES.md and STACK.md recommend that `needs_validation` carries no `severity`. The milestone wording "unverified findings cannot be High/Critical" would instead imply a capped severity. Recommendation: drop `severity` on `needs_validation` and use a free-text `potential_impact` plus a required `open_question`. This satisfies the milestone rule trivially and keeps the validator simple. Ask the user during requirements definition.

5. **Field-name collision: `confidence` is already used in `owasp-urls.json`.** The index uses `confidence: verified | pattern` on 64 entries to mean source verification. The finding-level certainty field must use a different name. Recommendation: name it `detection_confidence` (`high | medium | low`) and leave `owasp-urls.json` untouched. Renaming the index field would touch 64 entries and every consumer. The milestone wording "severity and confidence separate" should be read as `severity` and `detection_confidence`. Lock the name in the contract phase.

Further conflicts, resolved:

6. **Schema draft: draft-07.** STACK.md supports draft-07 because Claude Code's `--json-schema` and Agent SDK validate only draft-07. PITFALLS.md assumed draft 2020-12 as the failure mode to guard against. Draft-07 wins, with `definitions` and no cross-file `$ref`.

7. **Schema location: `assets/schemas/`, not `references/`.** The Agent Skills spec lists schemas under `assets/`. `references/` is read-only prose. `lint_skill_md.py` accepts a nested `assets/schemas/`.

8. **Schema reference model.** STACK.md allows local `#/definitions` references only. ARCHITECTURE.md wanted a cross-file `$ref` from the envelope to the ledger. Resolution: the validator maps each array to its own root schema. `findings[]` is validated against `findings.schema.json`, and `coverage[]` against `coverage-ledger.schema.json`. No cross-file `$ref` is needed.

9. **Standard citation shape.** Four variants were proposed. Resolution: follow STACK.md. Each finding has `owasp: [codes]` as string IDs from the `owasp-urls.json` keys, plus `cwe: ["CWE-n"]`. A top-level `standards` map pins one edition per standard in the run. The pin resolves bare IDs such as `A01` and `K01`, which are ambiguous across editions. ASVS IDs use the versioned regex `^v5\.0\.0-[0-9]+\.[0-9]+\.[0-9]+$`. The nested `{standard, edition, id}` objects proposed by FEATURES.md and ARCHITECTURE.md add structure that models fill in badly.

10. **Fingerprint: dropped in v1.2.** FEATURES.md treats a stable fingerprint as table stakes. STACK.md omits it because audit history is out of scope. Resolution: findings get a per-document `id` (`F-001`) for ledger linking. The scorer deduplicates by `file`, `line` and `code`. A fingerprint is only needed for cross-run diffing, which is out of scope.

11. **Severity levels: four (`critical`, `high`, `medium`, `low`).** PITFALLS.md proposed a fifth `info` level. Resolution: keep the four levels that `SKILL.md` already uses. Do not add `info`.

12. **Ledger statuses: adopt FEATURES.md's six.** The set is `reviewed`, `candidate`, `blocked`, `not_reviewed`, `out_of_scope`, `not_applicable`. This is the only set that separates `candidate` from `blocked` and maps cleanly onto the validator rules. It replaces STACK.md's `covered` and PITFALLS.md's `examined` and `not_examined`.

13. **Ledger granularity and seeding.** FEATURES.md seeds one unit per in-scope standard category, so that omission is a validator error. ARCHITECTURE.md and PITFALLS.md use file or directory units. Resolution: units are (standard category × surface), where a surface is a path set. The top-level category lists come from the `owasp-urls.json` keys, so no new index file is needed for them. ASVS chapter seeding is an open item (see Gaps).

14. **Ledger location: embedded in one document.** ARCHITECTURE.md's single envelope `{schema_version, target, standards, findings[], coverage[]}` gives one validate call and enables cross-record rules. This replaces STACK.md's implied separate file. The `coverage-ledger.schema.json` file still exists as the schema for the `coverage[]` entries.

15. **Runner language: Python (`run_headless.py`), not bash.** STACK.md's reason is that `jq` is not guaranteed on user machines. The runner still uses `git archive` through `subprocess`.

16. **Headless tool allowlist.** PITFALLS.md asks for read-only tools. STACK.md's allowlist includes `Write` and `Bash(python3 *)`, because the skill must write `findings.json` and run the validator. Resolution: "read-only" is not literal. Allow `Read`, `Glob`, `Grep`, and `Write` restricted to the scratch output directory. Narrow `Bash` to the validator invocation pattern, not `python3 *`. Mitigate injection with inert canary strings in fixtures and count obedience in the scorer.

17. **Baseline freeze: SHA, not a tag on local `main`.** PITFALLS.md suggested an `eval-baseline` git tag. ARCHITECTURE.md pins a SHA with `git archive`. Resolution: record the SHA in the manifest and in `RESULTS.md`. Do not create or push a tag on local `main`. The release memory notes that local `main` is intentionally divergent from public `origin/main`.

18. **Refutation independence.** Resolution: the single-agent, in-context checklist is required for all agents. A fresh-context subagent pass is an optional variant, to be measured and not mandated. PITFALLS.md's concern about same-context anchoring is handled by measuring kill rates, not by requiring subagents.

19. **Fixture count.** FEATURES.md proposes 10 to 20 fixtures, ARCHITECTURE.md 6 to 8 up to 20, and PITFALLS.md 40 or more seeded items. Resolution: the denominator is seeded items, not files. Target 10 to 20 fixture files carrying at least 30 seeded items, plus clean twins. Below 30 items, every headline claim is labelled directional. Fix the count against measured per-run cost before writing fixtures.

20. **Metrics.** Resolution: use STACK.md's definitions. FPR is the fraction of secure-twin units with at least one keyed `confirmed` finding. Show precision and recall with raw counts. Put a Wilson 95% interval beside every rate, as PITFALLS.md recommends. Youden (TPR minus FPR) is a secondary figure only. Do not label `1 - precision` as FPR. Do not use a weighted composite score.

21. **Matching rule: one rule for all.** A finding matches a key item when all three hold: (a) the same file; (b) the reported line is inside the key range plus or minus a tolerance, or the `symbol` matches, or the quoted line appears in the range; (c) the CWE is in the item's accepted set, or an OWASP code is in its accepted set. Report strict credit (CWE match) and lenient credit (OWASP match) separately. The tolerance is fixed before the first run. Only one finding may match each key item. Extra findings on the same root cause count as duplicates, not false positives.

22. **Scanner adapter.** FEATURES.md is right that `quick_scan.py` emits `standard` values such as `Top10:A04`, which need a mapping before scoring. ARCHITECTURE.md's direct scoring is dropped. The adapter is a Phase 2 item if time allows, and otherwise a v1.2.x item.

23. **Baseline output contract.** The same wrapper text is applied to every arm. The delivery mechanism (`--append-system-prompt` or a prompt suffix) is chosen during harness design. The arm's compliance rate with the minimal JSON list is itself a measured quantity. An unparseable output is scored as an invalid run, never as zero findings.

24. **ASVS existence checks.** STACK.md validates ASVS by regex only. PITFALLS.md wants an existence check after the V10 and V17 enumeration. Resolution: regex for v1.2. Add an existence check only if the enumeration covers every ASVS ID the validator accepts. Confirm this in the contract phase.

25. **`SKILL.md` line count.** The measured body length is 418 lines in ARCHITECTURE.md, which ran the lint. Other files report 422 or 423. Re-run `lint_skill_md.py` at the start of the contract phase and treat that result as authoritative.

## Key Findings

### Recommended Stack

Stdlib Python only, floor 3.9. Modules: `json`, `re`, `argparse`, `pathlib`, `subprocess`, `unicodedata`, `unittest`, `collections`, `statistics`. Tests run with `python3 -m unittest discover`. Scripts that read untrusted fixture or run-output files run with `python3 -I`.

**Core technologies:**
- **JSON Schema draft-07**: contract for `findings.json` and `coverage-ledger.json`. Compatible with Claude Code `--json-schema`. Validated by a hand-rolled, fail-closed interpreter of about 15 keywords. The interpreter rejects unsupported keywords, duplicate keys, `NaN` and `Infinity`, booleans passed as integers, and oversized input.
- **Custom flat findings schema plus a documented SARIF 2.1.0 mapping table**: documentation only in v1.2. No converter, no SARIF-native output. The official SARIF schema is draft-04 and not checkable with a small validator.
- **`claude -p` headless** (verified on 2.1.323): `--plugin-dir`, `--setting-sources project`, pinned `--model` and `--effort`, `--permission-mode dontAsk` with an explicit `--allowedTools` list, `--max-turns`, `--max-budget-usd`, `--no-session-persistence`, `--output-format stream-json --verbose`. No temperature or seed flag exists, so runs are repeated (k of at least 3) and reported as mean and min to max.
- **CWE**: store as `CWE-<n>` strings. Pin CWE 5.0 (Schema 8.0). STACK.md cites its release on 2026-10-28 from the MITRE news page. Ship a small policy list, not a catalog: hard-fail on deprecated or prohibited IDs (377, 391, 613), warn on discouraged IDs (20, 284), stamp with the CWE version. Zero-padding is a SARIF export concern only.
- **OWASP IDs**: the key set of `skills/owasp-security-audit/references/owasp-urls.json` (63 entries across Top 10 2025, API 2023, K8s 2022, LLM 2026, ASI, MASVS and MASWE). Extend `check_edition_consistency.py` to guard the CWE version stamp and the edition enums.

**Version constraints:** draft-07 only, because the Claude Code SDK rejects newer schema drafts. Record the `claude` CLI version in every run manifest.

### Expected Features

**Must have (table stakes):**
- Three finding verdicts, each a separate schema branch with forbidden-field rules enforced in the validator, not in prose.
- Severity and detection confidence as separate fields. Severity appears only on `confirmed`. Severity must not exceed demonstrated impact.
- OWASP and CWE IDs on every finding. Validator checks membership against the shipped index.
- File and line evidence with a verbatim quoted line, and an optional `symbol`.
- Remediation text on `confirmed` findings.
- A coverage ledger with a validator-enforced status table. No status named `secure`, `pass` or `clean`.
- Disclosed exclusions and a run-level `run_status` (`complete`, `partial`, `incomplete`) with a reason. A scoped run must not claim completeness.
- A recorded refutation outcome for each candidate, kept in the output.
- Fixtures with secure twins and false-positive traps. Deterministic scorer with precision, recall, FPR, per-category rows, a baseline file and a compare mode.
- Structured artifacts only on explicit audit or report requests. Casual prompts keep the conversational behaviour.

**Should have (differentiators):**
- Ledger seeded from each standard's category list, so an unmentioned category becomes a validator error rather than an implied pass.
- ID membership validation against the shipped, verified index. This enforces the repo's accuracy constraint on the auditor's output.
- False-assurance rate: expected vulnerabilities that were missed but sat in units marked `reviewed`. This tests the central claim that absence of a finding must not read as "secure".
- Refutation effectiveness measured as the bait kill rate versus true-positive loss.
- Pair-wise correctness on vulnerable and secure twins.
- Severity-inflation counter on non-confirmed, trap, or unkeyed findings.
- A rationalizations-to-reject table in `refutation.md`, adapted from trailofbits fp-check.

**Defer (v2+ or v1.2.x):**
- Multi-agent orchestration, waves, `agent_id`, and attempt tracking. Out of scope by identity decision.
- Executed proof of concept as a condition for `confirmed`. The repo is static-only. `confirmed` means a complete static trace with the strongest visible control considered. Anything resting on a runtime or deployment fact is `needs_validation` with a stated blocker.
- Silent hard-exclusion lists, as used by the Anthropic reviewer. Exclusions must appear as ledger units.
- Weighted composite scores, LLM-as-judge matching, a CWE catalog engine, a large fixture corpus, CVSS, audit history, SARIF export, and public leaderboard claims.
- Using `assets/examples/` as fixtures. Those files carry 2 to 40 `VULNERABLE` markers each, so they leak the answers.

### Architecture Approach

Schemas go in `skills/owasp-security-audit/assets/schemas/`, and the validator in `skills/owasp-security-audit/scripts/validate_findings.py`. Both ship with the skill, so a standalone copy still validates. Prose goes in new `references/output-contract.md` and `references/refutation.md`. The existing 115-line report template moves verbatim to `references/report-template.md`. `SKILL.md` keeps the procedure and pointers only.

Repo-root `benchmark/` holds fixtures (`dev/` and `holdout/`), answer keys, the scorer, the headless runner, prompts, results, a README and `RESULTS.md`. The dependency is one-way: the benchmark imports the validator by path, and the skill never reads the benchmark at audit time. The runner stages a clean plugin copy from `git archive <sha>` with `benchmark/`, `.planning/` and `.claude/` excluded, and copies only the fixture into a scratch workspace.

Pipeline after v1.2: scope and ledger init, then `quick_scan` leads (output unchanged), then an attacker-perspective read with ledger disposition per unit, then evidence records, then severity and confidence, then refutation, then JSON emission, then `validate_findings.py`, then a markdown report rendered from the JSON. JSON is the source of truth, and the report is a rendering. Interactive default delivery is an open decision (see Gaps).

`SKILL.md` budget: extracting the report template removes about 103 lines, and new workflow adds about 60. Target about 368 body lines against the 500 limit. The `description` frontmatter does not change, because `docs/SKILL-STRUCTURE.md` must match it byte for byte.

Guards that are affected:
- `lint_skill_md.py`: body 500 lines or fewer, and no benchmark directory under a skill.
- `check_edition_consistency.py`: scans every tracked text file, including fixtures and keys. Fixtures must avoid stale strings such as `LLM01:2025` and `A04 Insecure Design`. Exceptions go in path-scoped allow entries with a reason, never as a global exemption.
- `check_version_drift.py`: bump `plugin.json` to 1.2.0 with the README in the same commit.
- `install.sh`: asserts exactly 9 files in `assets/examples/`. Add nothing there.
- `claude plugin validate`: re-run after adding `assets/schemas/` and `benchmark/`.

### Critical Pitfalls

1. **Fixtures leak their own answers.** Labels, banners, `vulnerable_` names, filenames, adjacent answer keys, and copies of `assets/examples/` all leak. Prevention: neutral business names, a leak-lint that fails on tokens such as `VULNERABLE`, `SECURE:`, `vuln`, `insecure`, `CVE-` and OWASP category IDs, answer keys outside the scratch workspace, and hard negatives (safe code that looks dangerous, such as `ast.literal_eval` and list-form `subprocess.run`).
2. **Environment contamination in the baseline.** Globally installed skills and CLAUDE.md can change what a "no-skill" run sees. Prevention: the namespaced invocation, `--setting-sources project`, the `system/init` assertion, and a manifest that records loaded skills.
3. **Tiny-sample statistics.** A 0.80 rate on 15 items has a 95% interval of roughly 0.55 to 0.93. Prevention: counts with denominators beside every rate, Wilson intervals, paired per-item comparison, at least 3 runs per fixture per arm, and "directional" wording until the interval supports more.
4. **Rubber-stamp refutation, and downgrade or dumping-ground behaviour.** Prevention: each refutation must cite a `file:line` pointer that the validator can check. `rejected` requires a counter-evidence pointer, and "cannot verify" maps to `needs_validation`. Bait fixtures measure the kill rate. The scorer reports confirmed-only and confirmed-plus-needs_validation views, plus the refutation loss on true positives.
5. **License misstatement.** The references reproduce OWASP material licensed CC BY-SA 4.0. Under section 3(b), adapted text must keep that license, and MIT is not a listed compatible license. Prevention: split licensing by tree. MIT for code and original prose. CC BY-SA 4.0 for `skills/*/references/**`, with a `NOTICE` or `LICENSE-CONTENT` file, attribution, a one-line header in each derived reference file, and a README section. Fixtures are written in-repo and must not come from Cheat Sheet text or GPL-family vulnerable apps. This must land before or with the V10 and V17 enumeration. This is not legal advice, and which files count as adaptations is a maintainer judgment.

Other pitfalls to design against, mapped to phases in the next section:
- Over-specified schema leads to fabricated IDs. Require only the core fields and allow an empty `owasp` with `unmapped_reason`.
- Schema and prose drift. Add a guard that ties enums to `SKILL.md` and the references.
- The validator pretends to be JSON Schema. It must fail on unsupported keywords and implement semantic checks: the quoted line is at the cited location when `--root` is given, the path is confined to the root, and cross-field rules hold.
- Public-repo scanning. Provider-format fake keys, PEM blocks, and dependency manifests in fixtures trigger push protection and Dependabot. Use non-provider-format secrets, plain-text manifests with non-manifest names, and runtime-rendered templates.
- Hidden-Unicode literals in source. Write the class with escapes and test with positive and negative cases.
- The `llm-exec-on-output` regex. Adding a word boundary removes the `literal_eval` false positive but can miss nested calls such as `eval(parse(response))`. Land regression tests with the fix.
- Transcripts leak local context. Commit only aggregated results, the manifest and extracted findings. Raw output stays in a gitignored directory.
- Baseline and treatment confounded by debt fixes. Land behaviour-changing fixes first, then freeze.
- Overfitting. Use a dev and holdout split, log skill edits made after viewing dev failures, and grep `skills/**` for fixture identifiers.

## Implications for Roadmap

Suggested six-phase structure. Phase names are proposals. Phases 2 and 3 can run in parallel.

### Phase 1: Debt paydown (behaviour-changing subset) and license split

**Rationale:** the baseline must measure the fixed skill, not bugs the milestone itself removes. The license split must precede the enumeration that adds more near-verbatim requirement text.

**Delivers:**
- Locate every WR item first (grep, scripts and references), then get scope confirmed.
- WR-04 fix with positive and negative `unittest` regression tests.
- WR-05 and WR-06 fix, scope confirmed.
- ASVS V10 and V17 enumeration.
- SKILL.md ASVS "read end-to-end" guidance (WR-02).
- License split, `NOTICE` or `LICENSE-CONTENT`, per-file headers, README section. The `plugin.json` compound SPDX value is tested before it is changed.
- Wording nits (WR-03 notice is here; the rest can follow).
- Exit gate: `lint_skill_md.py`, `check_edition_consistency.py` and `check_version_drift.py` all green. Then record the baseline SHA.

**Addresses:** the debt items in PROJECT.md's Active list.

**Avoids:** Pitfalls 5 and 10 (license), 16 (hidden Unicode), 17 (regex trade-off), and the confounded-baseline problem.

### Phase 2: Benchmark harness (fixtures, keys, scorer, runner)

**Rationale:** fixture realism and answer-key matching are the largest single risk to the milestone's credibility. They must be fixed before any model run.

**Delivers:**
- 10 to 20 neutral fixture files with secure twins, hard negatives, absent-control cases, and at least one case whose correct answer is `needs_validation`. At least 30 seeded items in total.
- Dev and holdout split, with the holdout hash recorded in the manifest. The holdout visibility decision is made here (see Gaps).
- Answer keys: `expected[]` with `accept` sets, `decoys[]`, line tolerance, and `absent_control` entries matched by file plus code. Keys are versioned, and a `key.schema.json` plus a `--check-keys` self-check validates them against `owasp-urls.json`.
- Leak-lint, and a pre-push check for provider-format secrets, PEM blocks, manifests and literal invisible characters.
- `score.py` (stdlib) with counts, Wilson intervals, strict and lenient credit, confirmed-only and confirmed-plus-needs_validation views, unit-level FPR, and pair-wise results. Tested with synthetic inputs first: empty output scores recall 0, and the key echoed back scores recall 1 with zero false positives.
- `run_headless.py`: stages `git archive <sha>` without `benchmark/`, `.planning/` or `.claude/`. Copies only one fixture into a scratch cwd. Asserts the `system/init` event. Writes a manifest with model, CLI version, flags, SHA, fixture hash, loaded skills, and cost.
- Optional: the `quick_scan` adapter as a deterministic floor baseline.

**Uses:** stdlib `unittest`, `python3 -I`, `claude -p`.

**Avoids:** Pitfalls 1, 2, 3, 5, 15, 19 and 21.

### Phase 3: Contract (schemas, validator, vectors, sync guard)

**Rationale:** no `SKILL.md` change is needed, so this cannot contaminate the baseline. It must precede Phase 5, and its frozen scorer-facing field names must be settled before Phase 4 reads the minimal profile.

**Delivers:**
- `findings.schema.json` and `coverage-ledger.schema.json`, draft-07, with per-branch `if/then` rules. Recommended findings record in the reconciled contract below.
- Hand-rolled validator (`validate_findings.py`) that fails closed on unsupported keywords. Rejects booleans as integers, NaN and Infinity, and duplicate keys. Uses `re.fullmatch`. Caps size, depth and error count. Exit codes 0, 1 and 2. Test vectors: golden valid documents and negative documents.
- Semantic checks: unique IDs, safe relative paths, standard codes resolve in `owasp-urls.json`, CWE in policy, ledger references exist, status-to-field rules, optional `--root` snippet check.
- Sync guard that ties schema enums and required fields to `SKILL.md` and the references.
- Minimal-profile subset test (scorer fields are a subset of the schema).
- Schema fill test: run once and measure the schema-valid rate and fabricated-ID rate.

**Avoids:** Pitfalls 11, 12, 13 and 18.

### Phase 4: Baseline run

**Rationale:** the baseline is the reference the milestone's claims are judged against. It depends on Phase 1's frozen SHA and Phase 2's frozen keys.

**Delivers:**
- At least 3 runs per fixture, back-to-back, with pinned model and CLI version. Estimate per-run cost on two or three fixtures before fixing `k` and the budget.
- Adjudication pass on unmatched findings, recorded as a versioned key change with the reason. Then freeze keys and re-score stored raw outputs.
- Results summary committed with the manifest. Raw transcripts stay gitignored.
- Report: counts, intervals, mean and min to max across runs, per-fixture consistency (found in k of n runs), and invalid-run count.

**Avoids:** Pitfalls 2, 4, 5, 20 and 26.

### Phase 5: Skill integration (refutation, ledger, emit and validate, docs)

**Rationale:** the refutation checklist should be informed by the baseline's error analysis, so it depends on Phase 4 as well as Phase 3.

**Delivers:**
- `references/output-contract.md`, `references/refutation.md` (checklist, pointer requirement, outcome mapping, rationalizations table), and `references/report-template.md` moved verbatim (diff-checked).
- `SKILL.md` edits: ledger initialisation, severity and detection confidence, refutation step, emit JSON then render the report, validate step, renumbered steps. Grep for "Step 6", "step 7" and "Second pass" first. Body target about 368 lines.
- Docs: `docs/SKILL-STRUCTURE.md` tree (description unchanged), README and CONTRIBUTING for the `benchmark/` carve-out.
- Refutation tuned against dev only. Log every edit made after viewing dev failures. Grep `skills/**` for fixture identifiers.

**Avoids:** Pitfalls 7, 8, 9, 14, 22 and 23.

### Phase 6: Re-measure, record, release

**Rationale:** the claim is a delta against the baseline, and only a delta larger than the baseline's own run-to-run spread counts.

**Delivers:**
- Same harness, same `k`, same model, same wrapper, new SHA. Run on dev and on holdout. Headline numbers come from the holdout only.
- `RESULTS.md` with SHAs, model, CLI version, run counts, spreads, intervals, and null or negative results recorded honestly. README cites only recorded numbers.
- False-assurance and refutation-effectiveness metrics. FEATURES.md ranks these as v1.2.x, but PITFALLS.md treats them as the test of the central claim. Recommendation: include them in this phase if the ledger exists by then, and make the decision explicit in requirements.
- Version bump to 1.2.0 (`plugin.json`, README), then the release. The squashed content-only branch must list `benchmark/` explicitly. Never push local `main`.

**Avoids:** Pitfalls 3, 7, 9, 14, 24 and 26.

### Phase Ordering Rationale

- Debt before baseline, because the baseline must measure the fixed skill.
- License split before the V10 and V17 enumeration, because the enumeration adds attributable text.
- Harness before baseline, and keys frozen before any run, because post-hoc key changes invalidate the comparison.
- Contract in parallel with the harness, because it does not touch the skill's behaviour until Phase 5.
- Refutation after the baseline, because the checklist should target the observed false-positive patterns.
- Re-measure on the same protocol, because that is the only way to attribute a change.

### Reconciled findings contract (for Phase 3 to freeze)

| Field | Rule |
|-------|------|
| `schema_version` | `const`, from the schema |
| `target`, `standards` | Top-level; `standards` pins one edition per standard for the run |
| `findings[].id` | Unique per document, `F-001` |
| `findings[].status` | `confirmed` / `needs_validation` / `rejected` |
| `findings[].title` | Required |
| `findings[].evidence` | `{file, line, quote, symbol?}`; `file` is repo-relative |
| `findings[].owasp` | Array of codes from `owasp-urls.json` keys, or a `v5.0.0-X.Y.Z` ASVS ID |
| `findings[].cwe` | Array of `CWE-<n>` strings, policy-checked |
| `findings[].severity` | `critical` / `high` / `medium` / `low`; `confirmed` only |
| `findings[].detection_confidence` | `high` / `medium` / `low` |
| `findings[].severity_rationale` | `<who, gain, precondition>` string; `confirmed` only |
| `findings[].why_vulnerable`, `exploit_scenario`, `fix` | `confirmed` only |
| `findings[].open_question`, `potential_impact` | `needs_validation` only; no `severity` (open decision, see conflict 4) |
| `findings[].rejection_reason` | `rejected` only; requires a counter-evidence pointer |
| `findings[].refutation` | `{attempts[], outcome}`; `confirmed` requires `survived` and at least one attempt |
| `coverage[]` units | `unit_id`, `standard`, `category_id`, `surface`/`paths`, `status` (six values), `invariant`, `reviewed_paths`, `result`, `finding_ids`, `unresolved`, `reason_code` |
| Ledger rules | `reviewed` and `candidate` need non-empty `reviewed_paths`, `invariant`, `result`. Other exclusion statuses need `unresolved` or `reason_code`. `candidate` needs `finding_ids`. Mode `scoped` forces `run_status != complete`. Every `finding_ids` entry exists. Every category of every listed standard has a unit. |

Scorer-facing minimal profile, frozen in Phase 3: `file`, `line`, `code` (OWASP or CWE), and `status` (missing means `confirmed`).

### Research Flags

**Phases needing deeper research during planning:**
- **Phase 2 (fixtures, keys and runner):** highest-risk phase. Needs research on fixture realism, the matching tolerance, the baseline's output extraction (the current skill emits markdown only), per-run cost, and the headless residual risks: CLAUDE.md and memory loading, `/plugin:skill` expansion under `--bare`, and whether `claude plugin validate` accepts a compound SPDX license.
- **Phase 5 (refutation wording):** prompt wording is empirical. Expect iteration against dev fixtures. Research the cost cap and batching (PITFALLS.md Pitfall 22).
- **Phase 6 (statistical protocol):** the number of runs, the interval method, and how to word a result from a small sample need phase-specific research. Adding Error Bars to Evals (arXiv 2411.00640) is the starting reference.
- **Phase 1 (license split):** a maintainer or counsel judgment on which files are adaptations. Also confirm the WR location and the `secret_scanning.yml` path exclusion for non-GHAS repos.

**Phases with standard, well-documented patterns (skip research-phase):**
- **Phase 3 (contract):** stdlib subset-interpreter design is established. The fail-closed keyword list and the semantic rules are specified in STACK.md and ARCHITECTURE.md. ASVS existence checking is the one open point.
- **Phase 1 regex and guidance fixes:** standard test-driven work once the locations are confirmed.
- **Phase 5 mechanical edits:** `SKILL.md` extraction and renumbering, with the existing guards as the check.

## Confidence Assessment

| Area | Confidence | Notes |
|------|------------|-------|
| Stack | HIGH | Headless flags probed locally on Claude Code 2.1.323. draft-07 requirement stated in Claude Code docs. CWE 5.0 and 4.21 from the CWE news page. Stdlib-only choices are design-verified. |
| Features | MEDIUM-HIGH | Comparable tools read from primary repos (cloudflare/security-audit-skill, claude-code-security-review, trailofbits fp-check). Matching tolerances and metric design are synthesis (MEDIUM or LOW). Claude Security internals are not public. |
| Architecture | HIGH on constraints, MEDIUM on design | Repo files read and existing guards executed at research time. Directory and envelope choices are judgment with stated rationale. Plugin-install behaviour is inferred, not tested. |
| Pitfalls | MEDIUM-HIGH | Licensing verified from repo LICENSE files and CC legal code. Claude headless behaviour verified against docs. GitHub scanning behaviour partly unconfirmed (flagged in PITFALLS.md). Eval-statistics guidance is abstract-level. |

**Overall confidence:** MEDIUM-HIGH for the design. LOW for the measured effect until Phase 4 has run. The milestone's central claim is that the core improves on the baseline, and that claim depends on fixture quality and on a small sample, so it can only be reported as directional.

### Gaps to Address

- **Baseline output extraction.** The current skill emits markdown only. The harness wrapper asks for a minimal JSON list. Track the baseline's compliance rate, score unparseable output as an invalid run and never as zero findings. Handle in Phase 2 research.
- **Line tolerance and `k`.** Set from pilot runs before the baseline, then frozen. Do not tune after seeing results.
- **Per-run cost.** Measure on two or three fixtures before fixing `k` and `--max-budget-usd`. The `$0.01` figure from STACK.md is a trivial one-turn call, not an audit.
- **CWE and category seeding beyond Top 10.** The repo has CWE mappings only in `top10.md`. Do not infer mappings for other standards (accuracy constraint). Seed from the `owasp-urls.json` keys, and leave CWE optional where no official mapping has been verified.
- **ASVS existence check.** See conflict 24. Confirm in Phase 3.
- **Headless residual contamination.** Test CLAUDE.md and memory loading under `--setting-sources project`, `/plugin:skill` expansion under `--bare`, the Bash allowlist narrowing, `.github/secret_scanning.yml` `paths-ignore` for non-GHAS repos, and CodeQL default-setup path exclusion (if CodeQL is later enabled).
- **WR-04, WR-05 and WR-06 locations.** See conflict 3 (resolved post-synthesis).
- **Open product decisions for requirements:**
  - `needs_validation` severity: none (recommended) or capped.
  - Output delivery default: inline JSON block, file, or both. This touches the stateless-review constraint.
  - Holdout visibility: committed publicly, or kept local-only. A public holdout is not a secret holdout, and that must be disclosed.
  - Whether false-assurance and refutation-effectiveness metrics are in v1.2 scope or v1.2.x.
  - Which standards ship in the category index at v1.2: all seven, or Top 10, API and LLM first.
  - License split judgment: maintainer decision, or counsel if commercial reliance is expected.
  - Whether `detection_confidence` replaces the milestone's word "confidence" in the requirements.
- **Schema field freeze.** The reconciled contract above is a recommendation. Freeze it in Phase 3 and then freeze the scorer-facing names.
- **`SKILL.md` line count.** Re-run `lint_skill_md.py` at the start of Phase 3 (conflict 25).

## Sources

Full source lists are in each research file. The primary sources the roadmap relies on most:

- Repo files (read directly): `skills/owasp-security-audit/SKILL.md`, `references/owasp-urls.json`, `references/llm.md`, `scripts/quick_scan.py`, `scripts/lint_skill_md.py`, `scripts/check_edition_consistency.py`, `scripts/check_version_drift.py`, `docs/SKILL-STRUCTURE.md`, `.planning/PROJECT.md`, `.claude-plugin/plugin.json`
- Claude Code headless docs, CLI reference, skills, plugin reference, plugin evals, structured outputs: https://code.claude.com/docs/en/headless , https://code.claude.com/docs/en/cli-reference
- Agent Skills specification: https://agentskills.io/specification
- cloudflare/security-audit-skill (MIT; schema, validators, ledger rules): https://github.com/cloudflare/security-audit-skill
- anthropics/claude-code-security-review (README and security-review command): https://github.com/anthropics/claude-code-security-review
- trailofbits/skills `plugins/fp-check`: https://github.com/trailofbits/skills
- OASIS SARIF 2.1.0 spec and schema: https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html
- JSON Schema specification: https://json-schema.org/specification
- MITRE CWE news (CWE 5.0 and 4.21, 2026) and entries 613, 284, 20: https://cwe.mitre.org/news/archives/news2026.html
- OWASP Benchmark wiki and expected-results CSV: https://wiki.owasp.org/index.php/Benchmark
- PrimeVul (arXiv 2403.18624), CASTLE (arXiv 2503.09433), LLM versus SAST benchmark (arXiv 2508.04448), Adding Error Bars to Evals (arXiv 2411.00640, abstract-level)
- Creative Commons BY-SA 4.0 legal code and compatible-licenses page: https://creativecommons.org/licenses/by-sa/4.0/legalcode.en
- OWASP repository LICENSE files (ASVS, MASVS, Top10, API-Security, LLM Top 10, Cheat Sheet Series): HIGH, fetched
- GitHub secret scanning and push protection docs; Dependabot and CodeQL default-setup docs: MEDIUM, partly unconfirmed

---
*Research completed: 2026-11-14*
*Ready for roadmap: yes, with the open decisions in Gaps flagged for requirements definition*
