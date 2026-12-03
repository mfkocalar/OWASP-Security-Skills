# Feature Research

**Domain:** Verifiable audit-output layer (structured findings, coverage ledger, refutation step, fixture-based evaluation) for an OWASP knowledge/mapping skill that any auditor can consume
**Milestone:** v1.2 Measured Audit Core
**Researched:** 2026-11-14
**Confidence:** MEDIUM-HIGH (comparable-tool facts were fetched from primary sources and are HIGH; matching-tolerance and metric-design recommendations are the researcher's synthesis and are MEDIUM or LOW, as marked per claim)

Confidence tags used below: **[HIGH]** fetched from the primary source (repo file or official spec/paper) this session; **[MEDIUM]** web-search summary or synthesis of several fetched facts; **[LOW]** inference or recall, to be verified in phase research; **[UNVERIFIED]** not checked.
The research-plan / classify-confidence seam was not run. Tiers above were assigned manually by source type (fetched primary vs search summary).

## What comparable tools actually do (evidence base)

### cloudflare/security-audit-skill [HIGH, all files fetched via `gh api` from the repo]

- Files: `SKILL.md`, `RECONNAISSANCE.md`, `HUNTING.md`, `VALIDATION-AND-REPORTING.md`, `report-schema.json`, `validate-findings.cjs`, `validate-coverage-ledger.cjs` (+ tests). MIT license. Zero-dependency validators.
- Two operating modes: **guidance mode** (conversational, no files written) and **full audit mode** (six phases, writes `findings.json`, `coverage-ledger.json`, `architecture.md`, `REPORT.md`, `FINDINGS-DETAIL.md`, `NEEDS-VALIDATION.md` to an output directory outside the target by default). Artifacts are written only on an explicit audit/report request.
- **Three verdicts** in `findings.json`, each its own `oneOf` branch with `additionalProperties: false`:
  - `confirmed`: `fingerprint`, `title`, `description`, `root_cause`, `intended_behavior`, `trace[]` (kind = entrypoint/propagation/sink, file, line, scope, description), `evidence[]`, `conditions[]` (typed enum: authentication_level, authorization_role, user_interaction, system_configuration, network_routing, environmental_dependency, data_state, timing_dependency, third_party_dependency), `execution` (attacker_perspective, payloads, instructions, observed_result), `remediation` (strategy, code_changes), `severity`, `confidence`.
  - `needs_validation`: `claimed_root_cause`, `trace`, `evidence`, `blockers[]`, `validation_plan` (local and/or deployment). **Forbidden to carry severity, execution, or remediation** (validator-enforced).
  - `rejected`: `claimed_root_cause`, `trace`, `evidence`, `reason`. Retained so later runs do not repeat the unsupported claim.
- **Severity and confidence are separate objects.** Severity = `likelihood{score,reason}` + `impact{score,reason}` + `overall_severity`; the validator rejects `overall_severity` greater than `impact`. Confidence = `{score: low|medium|high, reason}`. Severity anchors (critical/high/medium/low/informational) are written into SKILL.md with a "high vs medium" discriminator.
- **Stable fingerprint** per root cause, identical across verdict states, regex `^[A-Za-z0-9][A-Za-z0-9._:/@+-]*$`, must not contain line, wave, agent, severity, or verdict.
- **The schema has no OWASP category field and no CWE field** (verified by reading the full schema). This is the gap the repo's mapping layer fills.
- **Coverage ledger** (`coverage-ledger.json`): array of units, one per entry-surface x trust-boundary x subsystem x attack-class. Per unit: `coverage_id`, `canonical_refs`, four human labels, `starting_paths`, block references, `prior_status`, `attempts[]`, `wave`, `status`, `agent_id`, `reviewed_paths`, `local_checks[]` (each: agent_id, reviewed_paths, `invariant`, `method` source|local, `result`, `artifact`), `result_fingerprints`, `unresolved`.
  - Statuses: `planned`, `not_applicable`, `out_of_scope`, `in_progress`, `covered`, `candidate`, `blocked`, `deferred`.
  - A **state table enforced by the validator**: `covered` requires nonempty reviewed_paths and checks and empty unresolved; `blocked`/`deferred`/`out_of_scope`/`not_applicable` require a nonempty `unresolved` reason; `candidate` requires linked fingerprints.
  - Quote worth keeping: "The ledger is the coverage claim. An architecture summary, agent count, or generic 'auth reviewed' sentence is not coverage evidence." Also: scoped or `quick` runs "must present themselves as partial coverage"; "Never imply that one run exhausts the target"; a clean run "may have zero confirmed records" and must state remaining limits instead of inventing LOW findings.
  - Run-level state lives in `run-metadata.json` (`run_id`, `repo`, `source_ref`, `profile`, `scope_paths`, `budget`, `run_status`, `incomplete_reason`).
- **Refutation / verification:** a fresh verifier agent that did not write the candidate: "You did not write this candidate. Try to refute it from repository source." It must re-read every cited location, reconstruct the strongest visible control on the path, and return `confirmed | needs_validation | rejected`. Then a second fresh verifier checks the final record. `needs_validation` is "never a parking place for a speculative idea"; a candidate disproved by source is `rejected`, not `needs_validation`. Unvalidated candidates stay only in the ledger and never enter `findings.json`.
- **Candidate gate** (verbatim idea): a candidate needs a complete repo-relative trace plus the strongest visible control; a missing best practice with no affected principal/resource is "excluded or hardening, not a finding"; hardening notes are kept separate from findings.
- **Confirmed requires bounded local execution evidence** inside an OS sandbox (`execution.observed_result` is required). This is the one Cloudflare rule that does NOT transfer to this repo, which is static-only (see Anti-Features).
- Validators state their limit explicitly: "Validator success proves format and ledger consistency only."

### anthropics/claude-code-security-review [HIGH, `security-review.md` command + README fetched]

- Two-pass pattern: one sub-task finds vulnerabilities, then **one parallel sub-task per finding** runs "FALSE POSITIVE FILTERING"; findings with confidence below 8/10 are dropped.
- Per-finding fields in the prompt: file, line, severity (HIGH/MEDIUM/LOW), category slug, description, exploit scenario, recommendation. No CWE, no OWASP ID.
- Two inconsistent confidence scales appear in one prompt (0.7-1.0 in the finder, 1-10 in the filter). Lesson: define one scale in the schema.
- **A long hard-exclusion list silently removes whole classes** (DoS, secrets on disk, logging gaps, hardening gaps, outdated libraries, test files, documentation). Several of these are OWASP Top 10 categories (logging/alerting, supply chain). Fine for a PR gate; wrong for an OWASP mapping layer, where exclusions must be disclosed, not silent.
- Its `evals/` directory is a **runner that records findings per PR; it has no answer keys and computes no precision/recall** (README read). So the "measured" claim is open ground.

### trailofbits/skills `fp-check` [HIGH, SKILL.md and gate-reviews.md fetched]

- Verification-only skill: restate the claim, route standard vs deep, six mandatory gates (process, reachability, real impact, PoC, math bounds, environment). Verdict is **binary** TRUE/FALSE POSITIVE (no "needs validation" state).
- A **"Rationalizations to Reject" table** ("this looks dangerous so it's a vulnerability", "similar code was vulnerable elsewhere", "this is clearly critical"), plus the line "LLMs are biased toward seeing bugs and overrating severity". Cheap, transferable prompt pattern.
- Batch rule: restate every claim first; many false positives collapse at restatement.

### Claude Security (Anthropic product) [MEDIUM, product page and press via search summary only]

- Described as multi-stage verification in which the model tries to disprove its own findings, with severity and confidence ratings per finding. Internals are not public, so use it only as confirmation that "refute-before-report plus separate severity and confidence" is the market baseline.

### Evaluation methodology references

- **OWASP Benchmark** [HIGH: wiki page and `expectedresults-1.2.csv` fetched]. Answer key is a CSV: `test name, category, real vulnerability (true/false), cwe`. One test case = one file = one issue, labeled either a real vulnerability or a deliberate false-positive trap. Score is per category **TPR minus FPR (Youden index)**, TPR = TP/(TP+FN), FPR = FP/(FP+TN), plotted against a "random guess" diagonal; a score can be negative. Scoring lives in BenchmarkUtils (`create-scorecard`, compares a results folder to the expected-results CSV). Not verified: how BenchmarkUtils maps tool rule IDs to CWEs.
- **PrimeVul** (arXiv 2403.18624) [HIGH: abstract and HTML fetched]. Accuracy/F1 are misleading on imbalanced data (a 7B model: 68.26% F1 on BigVul, 3.09% on PrimeVul). Proposes **pair-wise evaluation** over vulnerable/fixed pairs (P-C correct on both, P-V both flagged vulnerable, P-B both benign, P-R reversed) and **VD-S = false negative rate at a fixed FPR (0.5%)**. Warns about data leakage and label noise.
- **CASTLE** (arXiv 2503.09433) [HIGH: HTML fetched]. 250 single-CWE micro-programs. LLMs return a JSON array `{severity, line, cwe, message, line_content}`; a hit counts when the reported CWE set includes the labeled CWE; vulnerable lines marked in source (`// {!LINE}`); authors asked for `line_content` because LLMs "offset the line number" and allowed "minimal adjustments". Composite score (TP +5, TN +2, FP -1 per finding, bonus by CWE Top 25 rank). Lesson: ask the auditor for the quoted code line, not just the number; a weighted composite hides tradeoffs.
- **LLM vs SAST benchmark** (arXiv 2508.04448) [HIGH: HTML fetched]. All tested LLMs got the **file right but the line/column wrong**, so the authors counted correct-file hits as true positives; matching was manual review; no clean/fixed-code control. Lesson: exact-line matching would zero out LLMs; anchor on symbol plus a line window.
- **CWE parent/child ambiguity** (e.g. CWE-119 over CWE-125/787) is handled in at least one paper by consolidating equivalent CWEs [MEDIUM: search snippet only, paper not opened].
- **SARIF 2.1.0** [HIGH: spec fetched]. `result.kind` values pass / open / review / notApplicable / informational / fail, with `level` (severity) separate and "none" when kind is not fail. This maps cleanly onto confirmed -> fail, needs_validation -> open or review, rejected -> not emitted or suppressed, ledger "not reviewed" -> open. The spec advises taxonomies (not tags) for CWE. Useful for a later export; not needed in v1.2.

## Feature Landscape

### Table Stakes (the milestone feels fake without these)

| Feature | Why Expected | Complexity | Notes |
|---------|--------------|------------|-------|
| Three-state finding status `confirmed / needs_validation / rejected`, each as its own schema branch with forbidden-field rules | Cloudflare's design is the reference; Claude Security and fp-check converge on the same idea. Binary TP/FP loses the "can't tell from source" state | LOW-MED | Per-branch required/forbidden fields enforced by the validator, not by prose. `needs_validation` carries `blockers` and a `validation_plan`; `rejected` carries `reason` and is retained |
| Severity and confidence as separate fields; severity only on `confirmed`; overall severity cannot exceed demonstrated impact | Requested in milestone; Cloudflare enforces it in code; fp-check notes LLM severity inflation | LOW | Reuse the severity-rationale shape already in SKILL.md (`<who, gain, precondition>`). Decision point: `needs_validation` gets NO severity (Cloudflare) vs a capped severity (milestone wording "cannot be High/Critical"). Recommend no severity plus a free-text `potential_impact`: simpler to validate and score |
| OWASP ID and CWE ID on every finding | The milestone's reason to exist; neither Cloudflare nor Anthropic's reviewer carries them | MED | `standards[]` = `{standard, edition, id}` (e.g. top10 / 2025 / A01; asvs / 5.0.0 / `v5.0.0-X.Y.Z`) plus `cwe[]` (`CWE-\d+`). Validator checks `standard+edition+id` against a shipped machine-readable index so a hallucinated `A11:2025` fails. CWE: syntax check only (no catalog) |
| File/line evidence with a quoted code line | Every comparable tool has file+line; CASTLE and the SAST paper show LLM line numbers drift | LOW | `evidence[] = {file, line, line_content, description}`; `symbol` (enclosing function/route) strongly encouraged. Makes scoring robust and lets the validator spot-check that the quoted line exists near the claimed line |
| Remediation field on confirmed findings | Table stakes in every tool | LOW | Strategy text; code diff optional |
| Stable fingerprint per root cause | Cloudflare uses it to link ledger, findings and re-runs; needed to link a ledger unit to its finding | LOW | Same regex as Cloudflare; no line numbers, no severity |
| Coverage ledger with explicit non-"secure" semantics | Milestone requirement; Cloudflare: "the ledger is the coverage claim" | MED | See "Coverage ledger fields" below. No status named `secure`, `pass` or `clean`. Reviewed-with-no-finding is a statement of what was checked, with its limits |
| Ledger status table enforced by a validator | Cloudflare's per-status required/empty-field table is what makes the ledger trustworthy | MED | Stdlib Python; rules listed below |
| Disclosed exclusions and run-level partial-coverage statement | Cloudflare: scoped and quick runs "must present as partial"; Anthropic's silent exclusions are the cautionary case | LOW | `out_of_scope` / `not_applicable` / `deferred` units with a reason code; run header `scope` and `run_status` |
| Pre-report refutation step, recorded in the output | Milestone requirement; present in Cloudflare, Anthropic reviewer, fp-check, Claude Security | MED | Recorded per finding as `refutation{attempts[], outcome}`. Rules in "Refutation step" below. Outcome maps to status |
| Unverified findings cannot be High/Critical (validator rule) | Milestone requirement | LOW | `status != confirmed` => no severity; `confirmed` => `refutation.outcome == survived` |
| Fixture set with answer keys including secure "false-positive trap" fixtures | OWASP Benchmark labels real vs false-alarm cases; PrimeVul uses vulnerable/fixed pairs; without traps FPR is unmeasurable | MED | ~10-20 cases, paired. See fixture guidance below |
| Deterministic stdlib scorer: TP/FP/FN/TN, precision, recall, FPR, per-OWASP-category breakdown | Standard in all benchmarks above | MED | Deterministic matcher (no LLM judge). JSON + text output |
| Persisted baseline plus a compare mode | "Prove each improvement against a baseline" is the milestone's thesis | LOW-MED | `results/baseline-<date>.json` with model id, skill commit, date, runs; `compare` prints deltas for the re-measure phase |
| Structured output only on explicit audit/report requests | Cloudflare gates file creation behind full-audit mode; this skill auto-triggers on casual prompts ("is this login secure?") | LOW | Guidance mode stays conversational; JSON artifacts only when asked. Also write artifacts outside the audited tree by default (Cloudflare default) [MEDIUM] |

### Differentiators (where an OWASP mapping layer can win)

| Feature | Value Proposition | Complexity | Notes |
|---------|-------------------|------------|-------|
| Ledger pre-seeded from the standards' own category lists | Cloudflare derives units from recon, so an unmentioned category simply vanishes. Seeding one unit per in-scope standard category (A01-A10, API1-10, LLM01-10, ...) makes omission a validator error: "not mentioned" cannot read as "secure". Only a repo that owns the category lists can do this | MED | Needs machine-readable category lists per standard/edition (extend `owasp-urls.json` or add `standards-index.json`). Synthesis, no prior art found [LOW-MED on novelty] |
| ID-membership validation against shipped, verified indices | Directly enforces the repo's Accuracy constraint on the auditor's output, not only on the references | MED | Same index as above; the edition-drift checker (`check_edition_consistency.py`) can also assert schema enums match SKILL.md editions |
| **False-assurance rate** metric | Of the expected vulns the auditor missed, how many sat in a ledger unit it marked reviewed-no-findings (false assurance) vs not reviewed/deferred (honest miss)? Measures the milestone's central claim that absence of a finding must not imply "secure" | LOW-MED | Cheap once both artifacts exist. Novel as far as found; not in OWASP Benchmark, PrimeVul or CASTLE [LOW-MED] |
| Refutation effectiveness measured in isolation | Score findings before and after the refutation step (rejected-on-trap = good catch; rejected-on-real-vuln = recall loss) | LOW-MED | Requires `rejected` records to be retained (already table stakes). Gives the re-measure phase a mechanism-level result, not just a delta |
| Youden headline (TPR - FPR) plus visible rates | OWASP Benchmark's own headline; resists the "high recall by flagging everything" trap | LOW | Always print TP/FP/FN/TN beside it; avoid a weighted composite (CASTLE) |
| Pair-wise correctness on vulnerable/secure pairs | PrimeVul shows per-sample metrics flatter models that learn surface patterns; a pair is correct only if the vulnerable twin is flagged AND the secure twin is not | LOW | Natural fit for this repo's paired examples |
| Severity-inflation check | fp-check says LLMs overrate severity; count High/Critical on non-confirmed, trap or unkeyed findings | LOW | Mostly a validator rule plus one scorer counter |
| Deterministic scorer self-test via `quick_scan.py` | Running the existing scanner through an adapter to the same key yields a deterministic floor baseline, no API key, usable as a regression test of the scorer itself | LOW-MED | Needs a small scanner-JSON-to-findings adapter. Scanner `standard` values look like `Top10:A04`, so the adapter needs a mapping |
| "Rationalizations to reject" table in the refutation reference | Cheap prompt-level guard from fp-check against pattern-matching verdicts | LOW | Put in `references/`, keep SKILL.md under budget |
| Optional fresh-context refutation via a subagent | Cloudflare and Anthropic both refute with a separate agent; same-context self-refutation is likely weaker [LOW: inference] | MED | Keep optional; measure with the same harness before recommending it |
| `hardening` / `observations` kept apart from findings | Cloudflare keeps best-practice gaps out of findings; matches this repo's "absence of control" anti-pattern text | LOW | Array on the report, not a verdict |
| Multi-run variance reporting (k >= 3 runs) | LLM runs are nondeterministic; with ~15 fixtures one run is noise | LOW | Scorer aggregates several findings files; report min/mean/max. Recommendation, not drawn from the benchmarks [LOW] |

### Anti-Features (commonly requested, problematic here)

| Feature | Why Requested | Why Problematic | Alternative |
|---------|---------------|-----------------|-------------|
| Multi-agent orchestration: waves, coverage critics, budgets, `agent_id`, scratch/artifact promotion | Cloudflare has it; looks "complete" | Contradicts the decided identity (mapping layer, not an audit platform). It is most of Cloudflare's ~870-line ledger validator | Keep a flat ledger with no wave/agent/attempt fields; let Cloudflare or Claude Security supply orchestration and consume this schema |
| Requiring executed PoC evidence (`execution.observed_result`) for `confirmed` | Cloudflare's confirmed bar | This repo is static-only and out of scope for executing target code; the bar would make `confirmed` unreachable | Define `confirmed` = complete source trace plus strongest visible control considered and none preventing; anything resting on a runtime/deployment fact is `needs_validation` with a stated blocker. Make `execution` optional |
| Silent hard-exclusion lists (Anthropic reviewer) | Reduces noise | Drops whole OWASP categories without telling the reader, which is exactly the "absence implies secure" failure | Use the exclusions only as refutation precedents; every excluded class appears as an `out_of_scope` ledger unit with a reason |
| One weighted composite score (CASTLE-style) | A single number is easy to quote | Weights are arbitrary and hide the precision/recall tradeoff | Report counts, precision, recall, FPR, Youden; no composite |
| LLM-as-judge to match findings to the key | Handles paraphrase | Nondeterministic, circular (model grades model), not reproducible in a stdlib scorer | Deterministic matcher plus a small manual `adjudications` file for ambiguous cases |
| A full CWE hierarchy / catalog engine | CWE parent-child ambiguity is real | Large data asset with its own accuracy burden; out of proportion for ~15 fixtures | Per-key-item accepted CWE set (primary + equivalents) and OWASP category fallback |
| Big fixture corpus or importing OWASP Benchmark / CASTLE cases | Looks rigorous | Cost, licensing (license of those corpora not checked here [UNVERIFIED]), and the repo's fixtures must stay licensable | ~10-20 original fixtures; revisit size only if variance demands |
| Using the existing `assets/examples/*` verbatim as fixtures | Already paired vulnerable/secure | **They leak labels**: each file has 2-40 `VULNERABLE` markers (counted with grep), `vulnerable_*` function names and `/vulnerable/` routes. The auditor would read the answer | Neutralized copies (labels, names, routes, comments stripped, clean twin interleaved) or new fixtures; keep the examples as teaching material |
| Keeping the answer key next to the audited code | Convenient | The auditor can read it in a headless run | Key lives in a sibling directory outside the path given to the auditor |
| Audit history, prior-run carry-over (`prior_status`, `attempts`) | In Cloudflare's design | Already declared out of scope; adds state | Stateless runs; `fingerprint` is enough to diff runs by hand |
| Auto-fix / patch generation, CVSS computation | Common in competitors | Out of scope; CVSS scoring invites unverifiable numbers | Qualitative severity with a rationale and `remediation.strategy` |
| Separate prose reports per verdict (FINDINGS-DETAIL.md, NEEDS-VALIDATION.md) | Cloudflare's six artifacts | Extra files and drift between prose and JSON | One rendered report from the JSON; existing SKILL.md report template becomes the rendering |
| Over-hardened validator (5 MiB caps, cyclic-reference and Unicode-scalar checks) | Cloudflare's validators have them | Disproportionate for a lightweight stdlib script | Basic type/enum/required/forbidden/cross-reference checks only |
| SARIF export in this milestone | Lets GitHub code scanning consume output | Scope creep; no demand signal yet | Defer; mapping confirmed -> fail, needs_validation -> open/review is already known |
| Public model leaderboard claims | Marketing value | A 15-fixture set cannot support them | Report the baseline and the delta only, with run counts and caveats |

## Coverage ledger: fields needed to be useful (recommended, lean)

Derived from Cloudflare's unit and state table [HIGH] with agent and wave machinery removed and standards-seeding added [synthesis, MEDIUM].

**Run header** (once per ledger): `target`, `source_ref` (commit, dirty flag, or file hashes for loose files), `scope_paths`, `standards_applied[]` (`{standard, edition, index_version}`), `mode` (`full` | `scoped`), `execution` (`static-only`), `tools_run[]` (e.g. `quick_scan.py` plus version), `run_status` (`complete` | `partial` | `incomplete`) with `incomplete_reason`, `generated_at`.

**Unit** (one per in-scope standard category, plus extra units for material surfaces): `unit_id` (stable, e.g. `top10-2025:A01`), `standard`, `edition`, `category_id`, `surface` or `paths`, `status`, `invariant` (the control that should exist, in one sentence), `reviewed_paths[]`, `method` (`static-read` | `quick_scan` | `both`), `result` (what was established), `finding_refs[]` (fingerprints), `unresolved[]` (what could not be seen), `assumptions[]` (the `[?]` marks SKILL.md already asks for), `reason_code` (for exclusions, e.g. `no_k8s_manifests`, `not_requested`, `context_limit`).

**Statuses:** `reviewed` (looked at, with or without findings), `candidate` (has linked `needs_validation` or confirmed findings), `blocked` (partial review, decisive fact not visible), `not_reviewed` (in scope but not examined, reason required), `out_of_scope`, `not_applicable`.

**Validator rules (the part that makes it trustworthy):**
1. `reviewed` and `candidate` require nonempty `reviewed_paths`, `invariant` and `result`.
2. `blocked`, `not_reviewed`, `out_of_scope`, `not_applicable` require nonempty `unresolved` or `reason_code`.
3. `candidate` requires nonempty `finding_refs`; `reviewed` with `finding_refs` is allowed only if the findings are `rejected`.
4. Every fingerprint in `findings.json` appears in at least one unit, and every `finding_refs` entry exists.
5. Every category of every standard listed in `standards_applied` has a unit (seed completeness).
6. `mode: scoped` or any `not_reviewed` unit forces `run_status != complete`.
7. No status or free-text field may claim "secure"/"no vulnerabilities" without a `result` naming what was checked (soft check).
8. Validator success proves format and consistency only; say so in its output (Cloudflare does).

## Refutation step: contents that comparable tools converge on

- Restate the claim in one sentence: attacker, input, control, boundary, result (fp-check Step 0; Cloudflare "boundary and result") [HIGH].
- Trace entry to sink with file:line; verify every cited location was re-read [HIGH].
- Look for the strongest visible compensating control (framework auto-escaping, middleware, parameterization, validation, authorization decorator) before keeping the candidate [HIGH].
- Reachability and trust: is the input attacker-controlled, is the code test-only or dead, are environment variables/CLI flags trusted [HIGH, Anthropic precedents].
- Impact and severity calibration after, not before, the above; severity cannot exceed demonstrated impact [HIGH].
- Outcome mapping: survived with complete trace -> `confirmed`; decisive fact not visible in source -> `needs_validation` with exact blocker; refuted by source -> `rejected` with reason. A refuted candidate is never parked as `needs_validation` [HIGH, Cloudflare].
- Recorded in the output (`refutation.attempts[]` of checks tried with result, plus `outcome`) so the scorer can measure it. No tool reviewed publishes this in a form that could be scored [MEDIUM].
- Rationalizations-to-reject table (fp-check) [HIGH].

## Answer keys and matching: recommended design [MEDIUM, synthesis of OWASP Benchmark + CASTLE + LLM-vs-SAST findings]

**Key format** (JSON per fixture directory; OWASP Benchmark's CSV columns are the minimum, but our fixtures hold multiple items and need anchors and accepted sets):

```json
{
  "fixture_id": "idor-orders",
  "path": "fixtures/idor-orders/app.py",
  "items": [
    {
      "id": "idor-orders-1",
      "label": "vulnerable",
      "anchor": {"symbol": "get_order", "line_start": 41, "line_end": 48},
      "owasp": [{"standard": "top10", "edition": "2025", "id": "A01"}],
      "cwe": ["CWE-639", "CWE-284"],
      "severity_floor": "medium",
      "notes": "Order fetched by id with no ownership check"
    },
    {
      "id": "idor-orders-2",
      "label": "secure_trap",
      "anchor": {"symbol": "get_order_scoped", "line_start": 60, "line_end": 68},
      "owasp": [{"standard": "top10", "edition": "2025", "id": "A01"}],
      "cwe": ["CWE-639"],
      "why_secure": "Query filters on session user id"
    }
  ],
  "acceptable_extra": []
}
```

**Matching rule (deterministic):** a reported finding matches a key item iff (1) normalized file path equals the item's file, AND (2) location agrees: reported line within `[line_start - tol, line_end + tol]` OR the reported `symbol` equals `anchor.symbol` OR the reported `line_content` appears inside the anchor range, AND (3) any reported CWE is in the item's accepted `cwe` set OR any reported OWASP `{standard, edition, id}` equals an item's `owasp` entry.

- **Two credit levels:** *strict* = file + location + CWE; *lenient* = file + location + OWASP category. Report both; headline on lenient because LLM CWE choice is noisy (CWE parent/child ambiguity) [MEDIUM].
- **Line tolerance:** default window of a few lines plus symbol/`line_content` fallback. LLMs commonly get the file right and the line wrong [HIGH, 2508.04448; CASTLE]. The exact tolerance number is a tunable default, to be set from observed baseline runs [LOW].
- **One-to-one assignment:** each key item matched by at most one finding (best match first); extra findings on the same root cause are counted as `duplicates`, not false positives. OWASP Benchmark avoids this by being one issue per file; multi-item fixtures need the rule [synthesis].
- **Traps:** any `confirmed` (and, reported separately, `needs_validation`) finding matching a `secure_trap` item counts as FP. A `rejected` finding on a trap is a refutation success, not an FP.
- **Unkeyed findings:** a finding matching nothing is `unexpected` and counts as FP unless listed in `acceptable_extra` or ruled on in a manual `adjudications` file. This guards against label incompleteness (PrimeVul's label-quality concern) without letting FPs hide.
- **Scoring populations:** report metrics for (a) `confirmed` only and (b) `confirmed + needs_validation`, since the second is what a reviewer actually sees.
- **TN definition:** each `secure_trap` item with no finding is a TN; FPR = FP / (FP + TN) over trap items. Report counts, not just rates, because N is small.
- **Metrics list:** precision, recall, FPR, Youden (TPR - FPR), per-OWASP-category rows, pair-wise correct/over-flagged/missed/reversed for vulnerable-secure twins, false-assurance count, refutation-effectiveness counts, severity-inflation violations, run-to-run min/mean/max.

**Fixture design notes:** pair every vulnerable item with a secure twin that looks superficially similar (same sink API, different control) so pattern-matching cannot score well; cover the categories where auditors differ most (access control, injection, crypto, misconfiguration, logging/exception handling, plus at least one K8s/YAML and one LLM/agent case if the audit skill claims them); include at least one absent-control case (the scanner cannot see these) and one fixture where the right answer is `needs_validation` (decisive fact in deployment config). Chronological-split contamination (PrimeVul) cannot be avoided for public fixtures; disclose it [MEDIUM].

## Feature Dependencies

```
standards-index.json (verified category lists per standard/edition)
    └──requires──> existing references/*.md + owasp-urls.json (seed + reconcile)
    ├──enables──> ledger seeding (category-complete units)
    └──enables──> ID-membership validation in the findings validator

findings.schema.json (3 verdict branches, severity/confidence, standards[], cwe[])
    ├──requires──> standards-index.json (for ID checks)
    └──enables──> validate script, scorer input contract, refutation record shape

coverage-ledger schema + validator rules
    └──requires──> findings.schema.json (fingerprint cross-references)

refutation step (reference doc + per-finding record)
    └──requires──> findings.schema.json (refutation block, rejected branch)

fixtures + answer keys (label-neutral, with secure traps)
    └──requires──> neutralized copies of, or new, fixtures (existing examples leak labels)

scorer + baseline file
    ├──requires──> fixtures + keys
    ├──requires──> findings.schema.json (input) 
    └──enhanced by──> ledger (false-assurance metric), rejected records (refutation effectiveness)

BASELINE RUN ──must precede──> audit-core changes to SKILL.md (measure before building)
    └──enables──> re-measure phase (compare mode)

quick_scan.py adapter ──enhances──> scorer (deterministic floor + scorer self-test)
```

### Dependency Notes

- **Baseline must run against the current skill before the schema/ledger/refutation edits land in SKILL.md.** The baseline needs only the scorer to read whatever the current skill outputs. The current skill emits a markdown report, not JSON, so the baseline runner needs either a one-off prompt asking for the key-matching fields (file, line, symbol, OWASP ID, CWE) or a lenient markdown-to-findings extractor. This is an open design point for phase research [LOW].
- **The scorer's input contract is the findings schema**, so the schema should be drafted (even as v0) before or with the scorer, but must not be wired into SKILL.md until after the baseline.
- **Ledger seeding requires a machine-readable category list.** `owasp-urls.json` already maps codes to URLs and `references/*.md` hold the content, but CWE appears only in `top10.md` (13 mentions, `api-top10.md` 1) and not in the other references (grep counts). A CWE-per-category mapping for the other standards does not exist in the repo and must be sourced from the official OWASP material per the Accuracy constraint; do not infer.
- **Naming collision to avoid:** `owasp-urls.json` entries carry a `confidence` of `verified`/`pattern`, and the schema's `confidence` means low/medium/high certainty about a finding. Use distinct names (e.g. `source_confidence` in the index).
- **SKILL.md is 422 lines against the ~500-line budget.** The ledger, schema and refutation content must live in `references/` (or `assets/`) with SKILL.md only routing to them. The refutation step formalizes the existing "7. Second pass" and the report's "Not covered / needs more context" section rather than adding parallel text.
- **Existing guards constrain the new files:** `lint_skill_md.py`, `check_edition_consistency.py` (36 checks) and `check_version_drift.py` must still pass; add schema-edition enums to the edition checker so they cannot drift.
- **Scanner output** (`file`, `line`, `standard` like `Top10:A04`, `pattern`, `excerpt`, `note`; JSON `findings` list plus `notes`) is leads, not findings. The refutation step is where leads become records; the scanner's "absent controls are NOT detected" note is the seed for ledger `unresolved` text.
- **Conflict:** a composite score vs per-metric reporting; a deterministic matcher vs LLM-judge matching. Pick the deterministic, per-metric side in both cases.

## MVP Definition

### Launch With (v1.2)

- [ ] `findings.schema.json` with three verdict branches, separate severity and confidence, `standards[]`, `cwe[]`, evidence with quoted line, fingerprint, refutation block (essential: the output contract)
- [ ] Stdlib validator enforcing branch field rules, severity cap, status-to-severity rule, ID-membership, cross-references (essential: makes the contract real)
- [ ] Coverage-ledger schema seeded from standard categories, with the status table and rules above (essential: absence != secure)
- [ ] Refutation reference (checklist, outcome mapping, rationalizations table) wired into SKILL.md as a short routed section (essential)
- [ ] 10-20 label-neutral fixtures with secure twins and traps, answer keys kept outside the audited path (essential)
- [ ] Deterministic scorer: matcher, TP/FP/FN/TN, precision, recall, FPR, Youden, per-category, pair-wise, baseline file, compare mode (essential)
- [ ] Baseline run on the current skill before core changes; re-measure after (essential: the milestone thesis)

### Add After Validation (v1.2.x)

- [ ] False-assurance and refutation-effectiveness metrics (if not already trivial when the first ledger-bearing run exists)
- [ ] `quick_scan.py` adapter as scorer self-test / floor baseline
- [ ] Multi-run variance aggregation (trigger: first baseline shows run-to-run swing)
- [ ] Optional subagent refutation mode (trigger: re-measure shows same-context refutation has weak effect)

### Future Consideration (v2+)

- [ ] SARIF export (when a consumer asks)
- [ ] Larger or more languages fixture corpus (when variance or category gaps demand)
- [ ] Machine-readable CWE-per-category data for every standard (when verified sourcing exists)
- [ ] Audit history / diffing across runs (currently out of scope)

## Feature Prioritization Matrix

| Feature | User Value | Implementation Cost | Priority |
|---------|------------|---------------------|----------|
| Findings schema + validator (3 verdicts, severity/confidence, IDs) | HIGH | MEDIUM | P1 |
| Fixtures + answer keys with traps (label-neutral) | HIGH | MEDIUM | P1 |
| Scorer (matcher, rates, Youden, baseline/compare) | HIGH | MEDIUM | P1 |
| Coverage ledger schema + validator rules | HIGH | MEDIUM | P1 |
| Refutation reference + recorded outcome | HIGH | LOW-MEDIUM | P1 |
| Standards-index for seeding and ID checks | HIGH | MEDIUM | P1 |
| False-assurance metric | HIGH | LOW | P2 |
| Refutation-effectiveness metric | MEDIUM | LOW | P2 |
| Pair-wise correctness | MEDIUM | LOW | P2 |
| quick_scan adapter / scorer self-test | MEDIUM | LOW-MEDIUM | P2 |
| Multi-run variance reporting | MEDIUM | LOW | P2 |
| Optional subagent refutation | MEDIUM | MEDIUM | P3 |
| SARIF export | LOW (now) | MEDIUM | P3 |

**Priority key:** P1 must have for the milestone; P2 should have, add when possible; P3 future.

## Competitor Feature Analysis

| Feature | cloudflare/security-audit-skill | anthropics/claude-code-security-review | trailofbits fp-check | Our Approach |
|---------|-------------------------------|----------------------------------------|----------------------|--------------|
| Finding states | confirmed / needs_validation / rejected | Report or drop (confidence < 8/10) | TRUE / FALSE POSITIVE | Cloudflare's three states |
| Severity vs confidence | Separate; overall <= impact (validator) | Severity + confidence, two scales | Severity discussed, no schema | Separate, single scale, validator-enforced |
| OWASP / CWE IDs | None | None (category slug) | None | Required, validated against shipped index |
| Coverage ledger | Yes, heavy (agent, wave, attempts) | None | None | Lean, seeded from standard categories |
| Refutation | Fresh verifier agents, two passes | Parallel per-finding filter sub-task | Six gates + rationalization table | In-skill checklist, recorded in output, optional subagent |
| Static-only | No; sandboxed local execution for confirmed | Yes (read-only) | Optional PoC | Yes; confirmed = complete static trace |
| Evaluation | Validator tests only [no scoring found] | Runner, no key or metrics | None | Fixture keys + precision/recall/FPR + Youden |
| Exclusions | Disclosed as deferred/out_of_scope | Silent hard exclusions | n/a | Disclosed as ledger units |

## Open Questions for Phase Research

- Should `needs_validation` carry no severity (Cloudflare) or a capped one (milestone wording)? Recommendation above is none; decide in requirements.
- How will the baseline obtain structured output from the current markdown-only skill? Candidate: a fixed headless prompt requesting only the key-matching fields.
- Which standards ship in the index at v1.2 (all seven, or Top 10 / API / LLM first)? CWE data currently exists only for Top 10 in-repo.
- Line-tolerance default and number of repeat runs: set empirically from the first baseline.
- Licensing of fixtures if any are inspired by public benchmarks (not checked).

## Sources

- cloudflare/security-audit-skill (files read via GitHub API: `SKILL.md`, `RECONNAISSANCE.md`, `HUNTING.md`, `VALIDATION-AND-REPORTING.md`, `report-schema.json`, `validate-coverage-ledger.cjs`, `validate-findings.cjs`) [HIGH] https://github.com/cloudflare/security-audit-skill
- anthropics/claude-code-security-review (`.claude/commands/security-review.md`, `claudecode/evals/README.md`) [HIGH] https://github.com/anthropics/claude-code-security-review
- trailofbits/skills `plugins/fp-check` (SKILL.md, references/gate-reviews.md) [HIGH] https://github.com/trailofbits/skills
- Claude Security product page and press coverage [MEDIUM, search summaries] https://anthropic.com/product/security
- OWASP Benchmark wiki page and `expectedresults-1.2.csv` [HIGH] https://wiki.owasp.org/index.php/Benchmark , https://github.com/OWASP-Benchmark/BenchmarkJava ; BenchmarkUtils https://github.com/OWASP-Benchmark/BenchmarkUtils
- PrimeVul, "Vulnerability Detection with Code Language Models: How Far Are We?" [HIGH] https://arxiv.org/abs/2403.18624 (HTML v2 read)
- CASTLE benchmark [HIGH] https://arxiv.org/abs/2503.09433 (HTML v1 read)
- "Large Language Models Versus Static Code Analysis Tools: A Systematic Benchmark for Vulnerability Detection" [HIGH] https://arxiv.org/abs/2508.04448
- IRIS / CWE-Bench-Java [MEDIUM, abstract only] https://arxiv.org/abs/2405.17238
- OASIS SARIF 2.1.0 errata 01 (sections 3.27.9, 3.27.10) [HIGH] https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/sarif-v2.1.0-errata01-os-complete.html
- This repo: `skills/owasp-security-audit/SKILL.md`, `scripts/quick_scan.py`, `references/owasp-urls.json`, `assets/examples/*` (read/grepped locally) [HIGH]

---
*Feature research for: verifiable OWASP audit-output layer (v1.2 Measured Audit Core)*
*Researched: 2026-11-14*
