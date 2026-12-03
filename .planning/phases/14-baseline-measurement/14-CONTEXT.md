# Phase 14: Baseline Measurement - Context

**Gathered:** 2026-12-01
**Status:** Ready for planning

<domain>
## Phase Boundary

Freeze a reproducible measurement protocol before the first baseline run, measure the pre-core audit skill at the recorded Phase 11 SHA, adjudicate only objective key defects under review, and publish the baseline in `benchmark/RESULTS.md`.

This phase delivers BASE-01 through BASE-03. It does not change audit behavior, integrate the Phase 13 contract into `SKILL.md`, tune the Phase 15 refutation workflow, or make release claims. The staged skill remains the Phase 11 tree at `5c7f05e6b3f06269ab211364ac181c0ec7c38476`.

</domain>

<decisions>
## Implementation Decisions

### Cost pilot and frozen limits
- **Pilot execution override (2026-12-02):** After the valid USD 0.446044 web pilot and budget-invalid USD 0.5619918 Kubernetes attempt, the user authorized `authorize pilot model claude-opus-5-5 ceiling USD 4.50` and then `fiyat konusunu dusunmeden devam et`. Complete the Kubernetes replacement and agent pilot without another financial question; retain the failed evidence and charge. Use USD 1.50 per call and USD 4.50 including prior spend as operational bounds, with cap-only adjustment authorized. The observed CLI budget flag can overshoot its threshold. Private revision provenance and summary v2 disclose excluded invalids and total costs; only valid observations inform D-04. This changes neither baseline scientific choices nor the separate protocol-freeze checkpoint.
- **D-01:** Estimate cost with three representative fixtures: one web/API fixture, one Kubernetes fixture, and one LLM/agent fixture.
- **D-02:** Freeze `k = 3` accepted runs per fixture. With 15 fixture files, the campaign requires 45 accepted runs. — **Reversibility:** one-way — changing `k` after the first baseline run would invalidate the frozen protocol and the Phase 16 comparison.
- **D-03:** Freeze the primary line tolerance at `0`. Keep the scorer's `0,3,5,10` tolerance sweep as a separately labeled sensitivity view; it does not replace the exact-line headline rule. — **Reversibility:** one-way — changing the primary tolerance after outputs are scored changes TP/FN assignment and requires a formal full re-score under a new protocol.
- **D-04:** Derive the per-run cap from the pilot: `1.5 ×` the highest valid pilot cost, rounded up to a simple operational value. Freeze a total campaign ceiling that covers 45 accepted runs plus a 20% invalid-attempt reserve. Both limits must be committed before the first baseline run.
- **D-05:** Pilot runs are cost measurements only and are excluded from baseline metrics.

### Run acceptance protocol
- **D-06:** Record every invalid attempt and its reason, then immediately replace it on the same fixture until that fixture has three accepted runs. Stop and mark the baseline incomplete if the invalid-attempt reserve or total budget is exhausted; never reinterpret an invalid attempt as zero findings.
- **D-07:** Use fixture-major ordering: finish all three accepted runs and any replacements for one fixture before moving to the next fixture.
- **D-08:** Fail closed before launch unless the exact model ID, full `claude --version`, baseline SHA, wrapper hash, runner commit, fixture hash, and key hash match the frozen protocol. — **Reversibility:** one-way — Phase 16 must reuse these pins for a defensible comparison; changing one creates a different experiment.
- **D-09:** After an interruption, retain accepted manifests, record the interruption, revalidate every frozen pin, and continue the same fixture. An interrupted attempt remains invalid and is replaced under D-06.

### Adjudication and key freeze
- **D-11 execution override (2026-12-02):** The user replied exactly `o zaman dedigin gibi yap` after the recommendation `iki insan şartını kaldırıp bağımsız ikinci bir teknik incelemeyle devam etmek`: a separate agent checks source evidence independently, only clearly evidenced corrections apply, ambiguous cases stay unchanged, the pre-report remains immutable, corrected results remain separate, and review is labeled AI rather than human. This authorizes two distinct AI technical review passes instead of two human identities; it is not a human adjudication signoff. Ledger v2 records `review_mode: ai_independent`; v1 remains human-compatible. Self-confirmation remains prohibited. This override does not change scientific pins, authorize prohibited key/schema/fixture edits, or approve the later final-key freeze.
- **D-10:** Permit only objective, evidence-backed corrections to demonstrably wrong spans, codes, statuses, or omissions. A model's agreement or disagreement with a key is never sufficient reason to change it.
- **D-11:** Every proposed key correction requires two-pass review: one reviewer records fixture evidence and the proposed change; a second reviewer independently confirms it before the key changes. Under the explicit execution override above, the two reviewers are distinct AI agents and must be disclosed as such.
- **D-12:** Preserve the pre-adjudication score set. After adjudication, re-score every stored raw output against the final keys; final-key scores are the headline baseline and the earlier scores remain an audit trail.
- **D-13:** Freeze dev and holdout together only after all corrections close, key and alignment guards pass, and a final key-tree hash is recorded. Any later correction invalidates the comparison until the repository records the required re-score or rerun. — **Reversibility:** one-way — Phase 15 tuning and Phase 16 comparison depend on this exact frozen key tree.

### Results presentation
- **D-14:** Headline precision, recall, and false-positive rate use holdout fixtures only. Dev and combined results remain clearly labeled secondary views.
- **D-15:** Align each fixture's first, second, and third accepted runs into three corpus-level replicate rounds. Report each round's raw counts and rates, then report mean and min–max spread across the three rounds. Keep the existing warning that repeated runs are not independent samples.
- **D-16:** Add a per-item `x/3` consistency matrix grouped by fixture, with separate confirmed-only and confirmed-plus-needs-validation columns.
- **D-17:** Report invalid-attempt counts by reason and fixture, accepted and invalid cost totals, total budget usage, and an index of retained manifest paths/hashes. Do not copy raw transcript content into `RESULTS.md`.

### Claude's Discretion
- Select the exact representative fixture IDs within the three user-chosen domains, while keeping them outside headline baseline metrics.
- Select the exact pinned model ID and CLI version used for the valid cost pilot, provided the same values are frozen for baseline and Phase 16.
- Choose the cap's rounding increment, protocol/result JSON layout, adjudication-log filename, and table ordering.
- Present all existing strict/lenient and confirmed-only/confirmed-plus-needs-validation scorer views; exact visual ordering is flexible as long as holdout remains the headline population.

</decisions>

<canonical_refs>
## Canonical References

**Downstream agents MUST read these before planning or implementing.**

### Scope, requirements, and frozen identity
- `.planning/ROADMAP.md` § "Phase 14: Baseline Measurement" — phase goal, dependencies, and success criteria.
- `.planning/REQUIREMENTS.md` § "Baseline" — BASE-01 through BASE-03 and the constraints inherited from BENCH-01 through BENCH-06.
- `.planning/STATE.md` — baseline SHA `5c7f05e6b3f06269ab211364ac181c0ec7c38476` and carried Phase 12/13 decisions.
- `.planning/PROJECT.md` — milestone goal and the binding measure-before-building decision.

### Binding research and prior phase context
- `.planning/research/SUMMARY.md` — reconciled benchmark and measurement decisions; statistical protocol must predate the first run.
- `.planning/research/PITFALLS.md` — fixture leakage, contamination, small-sample, and post-hoc re-baselining risks.
- `.planning/research/ARCHITECTURE.md` — clean staging, scorer flow, baseline ordering, and comparison constraints.
- `.planning/phases/12-benchmark-harness/12-CONTEXT.md` — fixed wrapper, minimal profile, invalid-run semantics, model requirement, and Phase 14 handoff.

### Executable benchmark contract
- `benchmark/README.md` — runner, wrapper evidence, invalid-reason taxonomy, scoring semantics, tolerance sweep, and stated limits.
- `benchmark/RESULTS.md` — canonical baseline publication target and recorded baseline SHA.
- `benchmark/keys/key-set.json` — current provisional tolerance and fixture/key inventory; Phase 14 changes the primary tolerance to `0` before baseline runs.
- `benchmark/prompts/harness-wrapper.md` — exact prompt template whose hash is a frozen protocol input.
- `benchmark/run_headless.py` — clean-room runner, manifest fields, pin checks, budget handling, and invalid-run recording.
- `benchmark/score.py` — matching, strict/lenient views, Wilson intervals, raw counts, invalid-run aggregation, and tolerance sweep.

### Guards and regression tests
- `tests/test_benchmark_runner.py` — runner and manifest acceptance behavior.
- `tests/test_benchmark_score.py` — matching, intervals, views, and aggregate scoring behavior.
- `tests/test_benchmark_keys.py` — key validity, hashes, and alignment checks.
- `tests/test_benchmark_fixtures.py` — fixture inventory and corpus invariants.
- `tests/test_output_contract.py` — proof that scoreable Phase 13 findings preserve the Phase 12 scorer profile.

</canonical_refs>

<code_context>
## Existing Code Insights

### Reusable Assets
- `benchmark/run_headless.py`: already stages the pinned skill with `git archive`, requires an explicit model, records model/CLI/SHA/cost/hash metadata, and classifies invalid runs.
- `benchmark/score.py`: already reports raw counts, Wilson 95% intervals, strict and lenient matching, both finding-status views, invalid runs, and tolerance sensitivity.
- `benchmark/keys/key-set.json`: central place for the frozen primary tolerance and key inventory.
- Existing run manifests and records: immutable inputs for adjudication re-scoring and the results manifest index.

### Established Patterns
- Stdlib-only Python and `unittest`; all benchmark tooling remains dependency-free.
- Untrusted outputs are bounded and fail closed; invalid runs are separate from empty valid output.
- Raw transcripts are gitignored, while reproducibility metadata and aggregate results are committed.
- Every rate carries raw `x/n` counts and a Wilson interval; pooled repeated-run intervals are explicitly labeled optimistic.

### Integration Points
- Protocol freeze: a committed benchmark protocol/config artifact and tests must exist before the first baseline run.
- Cost pilot: invoke the existing runner on three representative fixtures without including those attempts in baseline scoring.
- Campaign execution: extend or wrap existing runner/record tooling only as needed for fixture-major scheduling, resume checks, and campaign pin enforcement.
- Adjudication: version key corrections and reviewer evidence, then re-run existing key/alignment guards and `score.py` against stored records.
- Publication: replace the placeholder in `benchmark/RESULTS.md` with the frozen protocol, audit trail, holdout headline metrics, spread, consistency, invalid-run, and cost sections.

</code_context>

<specifics>
## Specific Ideas

- Treat exact-line tolerance `0` as the headline contract even if the `3`-line sensitivity view materially improves recall; the difference is evidence, not permission to change the frozen rule.
- Use accepted-run ordinal within each fixture to construct corpus replicate rounds 1, 2, and 3.
- The manifest index should let a maintainer reproduce every aggregate without exposing transcript contents in the published Markdown.
- A baseline is incomplete, not partially successful, if any fixture lacks three accepted runs.

</specifics>

<deferred>
## Deferred Ideas

None — discussion stayed within phase scope.

</deferred>

---

*Phase: 14-baseline-measurement*
*Context gathered: 2026-12-01*
