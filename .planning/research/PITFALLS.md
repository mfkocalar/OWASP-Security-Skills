# Pitfalls Research

**Domain:** Adding a measured audit core (findings schema, coverage ledger, refutation step, stdlib validator, LLM-skill evaluation harness, debt paydown, CC BY-SA attribution) to an existing public, MIT-licensed, stdlib-only Claude Code plugin of OWASP security-review skills
**Researched:** 2026-11-14
**Confidence:** MEDIUM-HIGH (licensing and `claude -p` behavior verified against primary sources; eval-statistics and refutation-design guidance is established practice plus repo-specific inference; GitHub scanning behavior partly unconfirmed, flagged inline)

Phase names below are proposed, not final: **P-Debt** (quick_scan fixes, ASVS V10/V17, CC BY-SA notice), **P-Fixtures** (fixtures, answer keys, scorer), **P-Baseline** (frozen baseline run), **P-Core** (schema, ledger, validator), **P-Refute** (refutation step), **P-Remeasure** (re-run and record). The roadmapper should map them onto real phase numbers.

---

## Critical Pitfalls

### Pitfall 1: Fixtures leak their own answers (labels, names, markers, adjacent answer key)

**What goes wrong:**
The model scores well because the fixture says what is wrong, not because the skill found it. This repo's own convention is the leak: every existing example is built from `# VULNERABLE:` / `# SECURE:` markers, `===== VULNERABLE: ... =====` banners, `Vulnerable*` / `Secure*` class names and `vulnerable_` / `secure_` function prefixes (see CLAUDE.md "Security-Specific Patterns"). Copy that style into fixtures and recall approaches 100% for free. Subtler leaks: filenames (`sqli_login.py`), directory names (`vulnerable/` vs `secure/`), comments explaining the bug, the answer key sitting in the same tree where a tool-enabled `claude -p` run can `Read` or `Glob` it, and `git log` messages.

**Why it happens:**
Fixtures are authored by copying the teaching examples, which are written to be read by humans who need the label.

**How to avoid:**
- Fixtures use neutral business names (`invoice_export.py`, `session_store.js`), realistic comments, no marker comments, no `vulnerable_`/`secure_` identifiers. Vulnerable and safe twins differ only in the code, not in naming.
- Answer keys live outside the tree the model sees. The harness copies fixtures to a scratch directory (without the key, without `.git`) and runs the model with that as cwd, with read-only tools only.
- Add a stdlib leak-lint script: fail if any fixture file contains `VULNERABLE`, `SECURE:`, `vuln`, `insecure`, `unsafe`, `exploit`, `CVE-`, or an OWASP category ID, or if a filename contains those tokens.
- Include hard negatives: safe code that looks dangerous (`subprocess.run([...])` with a list, `ast.literal_eval`, parameterized queries built via string formatting of table names from a constant) and vulnerable code that looks innocuous.

**Warning signs:**
Recall above ~95% on the baseline; the model's findings quote the fixture's comments; baseline and skill conditions score nearly identically (the model needed neither).

**Phase to address:** P-Fixtures (authoring rules + leak-lint); verified again at P-Baseline before the first run.

---

### Pitfall 2: Treatment/baseline contamination from the model's environment (global skills, CLAUDE.md, memory, the repo's own examples)

**What goes wrong:**
The "baseline (no skill)" condition is not skill-free. Without `--bare`, `claude -p` discovers and loads hooks, skills, plugins, MCP servers, auto memory and CLAUDE.md from the working directory and `~/.claude` as an interactive session would (verified, Claude Code headless docs). This maintainer has many globally installed security skills, including OWASP-named ones; they will auto-activate in the "baseline" condition, and a manual interactive run is worse. Conversely the treatment condition carries the skill's `assets/examples/` (paired vulnerable/secure code), so any fixture resembling those examples measures memorization, which the baseline lacks, inflating the measured gain.

**Why it happens:**
`claude -p` is assumed to be a clean room. It is not unless told to be.

**How to avoid:**
- Headless runs: use `--bare` and load the skill under test explicitly with `--plugin-dir <path>` (treatment) or nothing (baseline). Pin `--model` to a full model ID. Record Claude Code version in the run manifest.
- `--bare` does not use subscription login and needs `ANTHROPIC_API_KEY` (verified). That conflicts with the "API-key-free" decision in PROJECT.md. Resolve explicitly in P-Fixtures: headless/bare runs are an opt-in path for people with a key; the committed baseline numbers come from one declared protocol; manual runs must use a clean config directory and a fresh session per fixture. Do not silently allow a mix.
- In bare mode Claude is not given the skill list (verified), so skill auto-activation cannot be what is measured. Either invoke the skill explicitly in the prompt (`/owasp-security-audit`) for the treatment condition and say so, or inject the SKILL.md via `--append-system-prompt-file`. Document which; "does it activate" is a separate eval (EVAL scope item for later).
- Fixtures must not be derived from `assets/examples/`. Check with a similarity grep (shared function names/literals) as part of the leak-lint.
- Use read-only tools only (`--allowedTools "Read,Grep,Glob"`, `--permission-mode dontAsk`); fixtures may contain prompt-injection text.

**Warning signs:**
`system/init` event (stream-json) lists skills/plugins you did not intend; baseline output cites OWASP categories using a skill's phrasing; baseline run suddenly differs after installing a new global skill.

**Phase to address:** P-Fixtures (protocol design), enforced in P-Baseline (manifest records skills loaded) and P-Remeasure (identical protocol).

---

### Pitfall 3: Tiny fixture set reported as if the precision/recall numbers meant something

**What goes wrong:**
With 10-30 seeded issues, a point estimate is nearly meaningless. Wilson 95% intervals (computed): 8/10 = 0.80 is [0.49, 0.94]; 12/15 = 0.80 is [0.55, 0.93]; 24/30 = 0.80 is [0.63, 0.90]; 40/50 = 0.80 is [0.67, 0.89]. A "baseline 0.60 vs core 0.73" claim on 15 items is noise. Publishing it in a public README damages the credibility the repo is built on.

**Why it happens:**
Percentages feel precise; stdlib scorer prints them to two decimals.

**How to avoid:**
- The scorer prints counts (TP/FP/FN and denominators) first, and a Wilson interval beside every rate (stdlib `math.sqrt` is enough). Never print a bare percentage.
- Compare conditions pairwise per item (each seeded issue found / not found in both conditions), report the discordant counts, and state plainly that with n this small only large effects are detectable. Anthropic's "Adding Error Bars to Evals" (arXiv 2411.00640) recommends standard errors and paired differences for exactly this reason (MEDIUM: recommendation summarized from the abstract/search, not fully read).
- Phrase results as "directional evidence on N fixtures", never as a benchmark. No headline accuracy badge or README claim until the interval supports it.
- Prefer more, smaller fixtures (many short files, several seeded issues across categories and languages, plus clean files) over a few large ones. Target the denominator of seeded issues, not the file count; aim for 40+ seeded issues if cost allows and treat anything under ~30 as qualitative.

**Warning signs:**
A results table without denominators or intervals; a README sentence containing a precision figure; a conclusion drawn from a delta smaller than the intervals.

**Phase to address:** P-Fixtures (scorer output format), P-Remeasure (how the result is worded and recorded).

---

### Pitfall 4: Run-to-run non-determinism treated as signal (single run per condition)

**What goes wrong:**
One run of each condition confuses sampling variance with skill effect. `claude -p` exposes no documented temperature or seed control (not found in the headless/CLI docs read; MEDIUM), and agent runs are multi-turn, so variance compounds. A model or Claude Code update between baseline and re-measure also silently changes the "same" protocol.

**Why it happens:**
Cost and impatience; "semi-automatic" runs invite one-shot execution.

**How to avoid:**
- At least 3 runs per fixture per condition (5 if affordable); the scorer aggregates and reports mean plus min-max, and per-fixture consistency (found in k of n runs). A seeded issue found 1 of 5 times is not "recall 1.0".
- Run baseline and re-measure back to back (same day, same model ID, same CLI version) when possible; if the baseline is older, re-run it. Record date, model ID, Claude Code version, flags, fixture-set hash in a `run-manifest.json`.
- Randomize or at least rotate fixture order; fresh session per fixture/run (no `--continue`).
- Budget with `--max-budget-usd` and record `total_cost_usd` from `--output-format json` (verified field).

**Warning signs:**
Identical numbers across conditions suspiciously exact, or wildly different numbers on reruns of the same condition; manifest missing; results files with no model ID.

**Phase to address:** P-Baseline (protocol + manifest), P-Remeasure (back-to-back rerun).

---

### Pitfall 5: Answer-key matching ambiguity (and unlabeled real bugs counted as false positives)

**What goes wrong:**
The model reports the right bug at a different line, under a different but defensible category, split into two findings, or reports a real vulnerability the fixture author did not intend. A naive scorer counts all of these as FP or FN. Because OWASP IDs renumber across editions (Top 10 2021 to 2025, LLM 2025 to 2026, ASVS 4.0.3 to 5.0.0), keying on `A05:2025` alone is brittle and category-forced.

**Why it happens:**
Matching rules are decided after seeing outputs; keys carry one canonical label.

**How to avoid:**
- Fix the match rule before the first run and version it: a finding matches a key item when `file` equal AND line ranges overlap (with tolerance, e.g. +/-3 lines or an author-declared range) AND (CWE in `accept_cwe` OR OWASP topic in `accept_topics`). Key items carry `accept_cwe`, `accept_topics`, `line_range`, not one ID.
- One-to-one matching: each key item can be satisfied once; duplicates for the same root cause are neutral (not extra FPs). State this.
- Key has an `acceptable_extras` list for real-but-unintended issues found during authoring review, which count as neither TP nor FP. Do one adjudication pass of unmatched findings over the first batch of runs, record decisions in the key (`adjudicated_by`, `date`), then freeze. Store raw findings output so the baseline can be re-scored under the final key version (key changes after seeing results must re-score everything, both conditions).
- Matching is deterministic stdlib code, not an LLM judge (non-deterministic, costs money, contradicts the dependency-free decision).
- Define "false-positive rate" explicitly. For a findings tool it is usually reported as FP findings per clean file, plus precision = TP/(TP+FP). A true FPR needs a count of negatives; do not label 1-precision as "FPR".

**Warning signs:**
Many "FP" findings that reviewers agree are real; scorer results change when the same outputs are re-scored; keys with a single `owasp_id` field.

**Phase to address:** P-Fixtures (key format, matching spec, scorer); adjudication pass at P-Baseline.

---

### Pitfall 6: Baseline is not frozen, or is confounded by changes made before re-measure

**What goes wrong:**
The core's effect cannot be isolated. Debt paydown changes behavior-relevant files (`quick_scan.py` patterns, ASVS reference content, SKILL.md guidance) and the core changes SKILL.md. If baseline is taken before debt fixes and the re-measure after both, the measured delta includes scanner fixes. If the baseline is taken after the core partially exists, it is not a baseline. Also the baseline is free-text prose while the core emits schema JSON, so scoring them requires a common extraction; if that extraction is an LLM-judge or hand-parsing, it adds its own bias.

**Why it happens:**
The ordering in the milestone mixes "debt" and "measure first" decisions.

**How to avoid:**
- Order: behavior-affecting debt paydown first, then fixtures, then freeze (git tag, e.g. `eval-baseline`) and run baseline, then build the core, then re-measure. State in the baseline record exactly which commit was measured.
- Both conditions get the same harness suffix prompt asking for a minimal machine-readable findings list (`file`, `line`, `category/CWE`, `claim`), and the same scorer reads that list. The core condition additionally emits the full schema; the scorer reads only the common subset for the headline comparison, and separately reports schema-specific metrics (validity rate, refutation kill rates).
- Keep "skill with core" vs "skill without core" as the comparison, not "with skill vs no skill" mixed in.
- Do not edit fixtures or keys between baseline and re-measure except via a logged, versioned correction that re-scores both.

**Warning signs:**
Commits touching `skills/` between the baseline tag and the first re-measure that are not the core; baseline numbers produced from hand-extracted findings.

**Phase to address:** Roadmap ordering (P-Debt before P-Baseline); P-Baseline.

---

### Pitfall 7: Overfitting the skill to the fixtures

**What goes wrong:**
SKILL.md/reference prose is tuned until the fixtures pass: "also check `md5` inside `hash_password`", fixture-specific idioms, fixture literals pasted into guidance. The re-measure then shows a large gain that will not transfer to anyone's real code. The repo is public, so fixtures and answers also become future training data.

**Why it happens:**
Failures are visible and the fix is one sentence away; no held-out set exists.

**How to avoid:**
- Split fixtures into a dev set (may inspect failures) and a frozen test set (never inspected while editing the skill; hash recorded in the manifest). Report headline numbers on the test set only. Keep a short log of which skill edits were made after viewing dev failures.
- Edits must generalize: describe a class of defect, never reference fixture names, function names, or literals. Add a stdlib check that no fixture identifier or distinctive literal appears anywhere under `skills/**` (cheap, mechanical).
- Cap tuning iterations before the final measure; note in the record that the core was designed before the test set results were seen.
- Accept and disclose that a public repo cannot keep a truly secret holdout; if the maintainer wants one, keep it local-only and never commit it.

**Warning signs:**
Skill text mentioning specific fixture constructs; dev/test gap larger than the intervals; gain concentrated in fixtures the author inspected.

**Phase to address:** P-Fixtures (split + guard), P-Core and P-Refute (discipline), P-Remeasure (report test-set only).

---

### Pitfall 8: Refutation step rubber-stamps (same agent, same context, same anchor)

**What goes wrong:**
The agent that produced a finding is asked "is this really a vulnerability?" in the same context and answers yes with a paragraph that restates the finding. The step looks present in the output but kills nothing, and the schema's `refutation` field gets filled with boilerplate ("no mitigating control found").

**Why it happens:**
Anchoring on its own rationale; structural requirements (fields must be non-empty) are satisfied by text, not by work.

**How to avoid:**
- Refutation must produce checkable artifacts: for each finding, the specific search performed (what was grepped or which files were read for middleware, validation, framework defaults, reachability, attacker control) and a pointer (`file:line`) to either a mitigating control or the confirming trace. The validator checks the pointers exist and that the evidence snippet occurs at the cited location.
- Reduce anchoring: give the refutation pass the claim (location and category) and ask it to build the strongest case against, without the original justification; where the runtime supports it, run it in a fresh context (a forked subagent; Claude Code skills can run in a subagent, per the headless docs, MEDIUM for exact frontmatter). Check that any such frontmatter key passes `scripts/lint_skill_md.py` and the portable Agent Skills spec before using it; otherwise describe the procedure in a reference file instead of frontmatter.
- Measure it: seeded false-positive-bait fixtures (safe code that looks dangerous) should be refuted at a meaningfully higher rate than true positives. Report both rates.

**Warning signs:**
Kill rate near 0% on bait fixtures; refutation text identical in shape across findings; refutation never cites a file the original finding did not.

**Phase to address:** P-Refute (design), P-Remeasure (kill-rate on bait vs true positives).

---

### Pitfall 9: Refutation downgrades everything, or `needs_validation` becomes a dumping ground that games precision

**What goes wrong:**
Prompted to be skeptical, the agent rejects or demotes real findings: recall collapses while precision on "confirmed" looks excellent. Or uncertain findings are parked in `needs_validation`, and a scorer that only counts `confirmed` reports high precision while hiding that the output is mostly hedges.

**Why it happens:**
One-directional objective ("find reasons to reject"); the status enum offers a safe middle that is never scored.

**How to avoid:**
- Rule baked into skill and validator: `rejected` requires a concrete counter-evidence pointer in the codebase; "cannot verify" means `needs_validation`, not `rejected`. Assumptions from framework folklore ("Express escapes this") are `needs_validation` with the assumption stated.
- Keep `rejected` findings in the output (never delete) so false rejections of true positives are countable.
- The scorer reports each view: confirmed-only precision/recall, confirmed+needs_validation precision/recall, and the share of output in each status. A change is an improvement only if recall of seeded true positives (confirmed+needs_validation) is not worse than baseline beyond the intervals while precision rises.
- Record the "refutation loss": true positives that were found, then rejected.

**Warning signs:**
Confirmed count falls sharply and needs_validation balloons; precision up, recall down on the same fixtures; zero `rejected` findings that cite evidence.

**Phase to address:** P-Refute (rules), P-Fixtures (scorer views), P-Remeasure.

---

### Pitfall 10: Licensing: the MIT LICENSE misstates the license of OWASP-derived content

**What goes wrong:**
The repo's root LICENSE and `plugin.json` (`"license": "MIT"`) declare everything MIT, but `skills/*/references/**` (Top 10, ASVS enumeration, LLM Top 10 2026, API Security, K8s, MASWE) are rewrites/summaries/crosswalks of OWASP material licensed CC BY-SA 4.0. Under CC BY-SA 4.0 section 3(b), a work that adapts the material must be shared under CC BY-SA 4.0 (same or later version) or a "BY-SA Compatible License"; the Creative Commons compatible-licenses page lists only the Free Art License 1.3 and GPLv3 (one way) — MIT is not listed (verified). So adapted reference text cannot be relicensed MIT. This was already flagged as v1.1 review item WR-03 and enumerating ASVS V10/V17 in full makes it more acute (more near-verbatim requirement text).

**Verified license facts (HIGH unless noted):**
- ASVS, MASVS, OWASP Developer Guide, Cheat Sheet Series, Proactive Controls repositories: GitHub license API reports SPDX `CC-BY-SA-4.0`.
- OWASP/Top10, OWASP/API-Security, OWASP/www-project-kubernetes-top-ten: `LICENSE` file contains the Creative Commons Attribution-ShareAlike 4.0 International Public License text (GitHub's detector reports NOASSERTION, but the text is BY-SA 4.0). OWASP LLM Top 10 repo: `LICENSE.md` and README state CC BY-SA 4.0.
- The 2025 Top 10 "About OWASP" page shows two copyright statements: "OWASP Foundation ... Creative Commons Attribution Share-Alike 4.0" and "OWASP Top 10 Team ... Creative Commons Attribution 3.0 Unported" — inconsistent. Use BY-SA 4.0 (stricter, matches the repo LICENSE). (MEDIUM on how to interpret the conflict; HIGH that the page says both.)
- The owasp.org Top Ten project page footer reads "All rights reserved" with no license grant; do not cite it as the license. OWASP name/logo are registered trademarks of the foundation (stated on the same page).
- `policy.owasp.org/operational/licenses` could not be fetched (404); older OWASP wiki pages cite BY-SA 2.5/3.0. Per-repo LICENSE files are the verified evidence. Recommend the maintainer re-check OWASP's current policy page manually when writing the notice. (LOW on policy-page wording.)
- CC BY-SA 4.0 section 3(a) requires: keep creator identification and copyright/license notices where supplied, a URI/link to the material where reasonably practicable, indication of modifications, a statement that it is licensed under the Public License with text or link; may be satisfied "in any reasonable manner suited to the medium". Section 3(b) ShareAlike applies to Adapted Material you produce. Section 4: if you include all or a substantial portion of a licensed database in your database, your database (not its individual contents) becomes Adapted Material — relevant to full ASVS requirement enumeration and any ID list the validator embeds. CC's FAQ recommends against CC licenses for software (use FSF/OSI licenses), so code stays MIT. (HIGH, from CC legal code, compatible-licenses page, FAQ.)
- Not legal advice. Which files are "adaptations" versus original is a judgment call; design so the judgment is easy.

**How to avoid:**
- Split the license by tree rather than argue per file: MIT for original code/tooling/original prose (`scripts/`, `evals/` code, original SKILL.md procedure), CC BY-SA 4.0 for OWASP-derived references (`skills/*/references/**`, derived tables). Add `LICENSE-CONTENT` (or NOTICE) with CC BY-SA 4.0 link/text, a TASL-style attribution list (title, OWASP Foundation / project team, source URL pinned to the commit/edition already recorded in the references, license), an explicit "modified: summarized, restructured, crosswalked; not endorsed by OWASP" statement, and a one-line header in each derived reference file.
- Update the README license section to describe the split honestly; change `plugin.json` `license` only after confirming `claude plugin validate` accepts a compound SPDX expression such as `MIT AND CC-BY-SA-4.0` (unverified; test it, and keep marketplace.json consistent; `check_version_drift.py`-style consistency applies).
- Keep eval fixtures and keys original and say so (`authored: original`). Do not derive fixtures from OWASP Cheat Sheet snippets (BY-SA) or from WebGoat/DVWA-style apps (GPL-family) — either would drag the fixture tree into a license incompatible with MIT distribution.
- Audit the existing `assets/examples/` and `scripts/` for copied OWASP text; the pattern tables in `quick_scan.py` embedding OWASP titles are short titles and IDs (low risk) but should be listed in the notice if unsure.
- Land the notice in the same phase as, or before, the V10/V17 enumeration.

**Warning signs:**
LICENSE says MIT with no mention of OWASP while references reproduce requirement text; a reference file with no source/license header; a fixture whose snippet matches a Cheat Sheet.

**Phase to address:** P-Debt (notice + split must precede or accompany V10/V17 enumeration); re-checked in the final milestone audit.

---

### Pitfall 11: Schema over-specified, so agents fabricate values to satisfy `required`

**What goes wrong:**
The schema demands CVSS vectors, CWE, exploit scenarios, remediation diffs, and ASVS/MASVS/API IDs on every finding, with strict `enum`s of OWASP IDs. Agents invent plausible values (ASVS IDs that match the regex but do not exist; forced fits to the nearest category). This is the same "renumbered, not 1:1" failure the repo already learned in v1.1 (remap by topic, never by numeric substitution).

**Why it happens:**
Schema authored as a wish list rather than the minimum an auditor can honestly produce.

**How to avoid:**
- Required core only: `id`, `title`, `status`, `severity`, `confidence`/evidence tier, `location` (file + line), `evidence` (verbatim snippet), `rationale`. Everything else optional: `owasp[]` may be empty with `unmapped_reason`, `cwe[]` optional, `remediation` optional, no CVSS vector.
- `owasp[]` entries are edition-qualified IDs (`A05:2025`, `v5.0.0-1.2.3`) drawn from one source of truth (the existing `references/owasp-urls.json` / what `check_edition_consistency.py` already guards), not a new hand-maintained list. The validator checks existence only for ID families that are fully enumerated; V10/V17 are currently compact, so finish that enumeration (P-Debt) before the validator claims to verify ASVS IDs, or the validator will either reject valid IDs or silently pass invented ones.
- Test the schema by filling it: run the eval fixtures and measure schema-valid rate and the rate of fabricated IDs; loosen what agents consistently get wrong.
- Keep schema and ledger small enough that their tokens do not crowd out analysis; keep the body of SKILL.md under the lint cap (currently 422 of 500 lines, `MAX_BODY_LINES = 500`), pushing schema detail into `references/`.

**Warning signs:**
Many findings with identical placeholder `cwe`, `OWASP` IDs absent from references, schema-valid rate below ~90% on fixtures, SKILL.md creeping toward 500 lines.

**Phase to address:** P-Core (schema design and first fill test); P-Debt (V10/V17 prerequisite).

---

### Pitfall 12: Severity vs confidence conflation (and a name collision with the repo's existing `confidence`)

**What goes wrong:**
Agents emit "High" for both and treat them as one dial; `needs_validation` status and `low` confidence become redundant; severity gets derived from the OWASP category (Top 10 has no severity). Separately, `owasp-urls.json` already uses a `"confidence": "verified"|"pattern"` key (64 occurrences) to mean source-verification of an edition entry. A finding field also called `confidence` invites confusion in prose, checkers and contributors.

**How to avoid:**
- Different vocabularies so they cannot be swapped: `severity` is impact if true (`critical|high|medium|low|info`); the certainty field uses an evidence-tier enum with definitions tied to evidence (for example `traced` = source-to-sink path shown, `pattern` = suspicious construct without traced reachability, `speculative` = absence-of-control or context-dependent). Consider naming it `evidence_tier` or `detection_confidence` to avoid the `owasp-urls.json` collision.
- `status` is workflow outcome (confirmed / needs_validation / rejected); cross-field validator rules: `confirmed` requires evidence and a non-speculative tier; `rejected` requires a counter-evidence pointer; severity never auto-derived from category.
- Do not require CVSS or a numeric score; a qualitative rubric the agent can apply is better than a vector it cannot compute.

**Warning signs:**
`high`/`high` on nearly every finding; confirmed findings with speculative tier; contributors confusing the two `confidence` meanings.

**Phase to address:** P-Core.

---

### Pitfall 13: Schema drift against SKILL.md prose, examples, and the validator

**What goes wrong:**
Enumerations (status values, severity levels, required fields) are restated in the schema, SKILL.md, a reference doc, an example output, and the validator. One gets edited; the others silently disagree. The skill then instructs the model to produce JSON the validator rejects, or the validator accepts what the prose forbids. The repo already suffered this class of drift for editions, which is why `check_edition_consistency.py` exists.

**How to avoid:**
- One source of truth: `findings.schema.json`. Extend an existing guard (or add one stdlib check next to `check_edition_consistency.py`) that extracts enums and `required` lists from the schema and asserts each enum value appears in the SKILL.md/reference prose and that nothing in prose lists a value the schema lacks.
- Ship a golden example findings file and ledger that the validator must accept, plus negative examples it must reject (these double as documentation and as the validator's test suite). The check runs both.
- Include `schema_version` as a `const` in the schema; do not add a third independent version number beyond what `check_version_drift.py` already guards.
- Do not make raw JSON the only user-facing output. Humans (and non-Claude assistants the repo claims to support) still need a readable report; render the report from the validated JSON, or write the JSON as a side artifact. If using `claude -p --json-schema` for harness runs, remember it is Claude-Code-specific and `format` is an annotation, not enforced (verified).

**Warning signs:**
A status word in SKILL.md absent from the schema; the example output fails the validator; schema edited without a prose diff.

**Phase to address:** P-Core (guard added in the same phase), re-run in P-Refute when status semantics change.

---

### Pitfall 14: Coverage ledger becomes performative

**What goes wrong:**
The ledger lists every file and category as "reviewed" without evidence, so it asserts assurance that was never delivered; or it enumerates files x categories and explodes in size; or `not_applicable` is used to avoid work. A ledger that overstates coverage is worse than none for a security tool.

**How to avoid:**
- Ledger granularity: scope unit (file or directory) x standard family, with status `examined | not_applicable | not_examined` and a required reason for the latter two. Not per file x per category.
- The validator diffs ledger scope against the actual filesystem listing the audit was given (every in-scope file must appear; no ledger path may be outside scope or nonexistent).
- Measure honesty: in the eval, count seeded issues located in files the ledger marks `examined` but the audit missed; report that as "false assurance". Coverage claims are only trusted to the extent this number is low.
- Absence-of-control checks (no rate limiting, no auth middleware) need their own ledger rows because pattern scans cannot find them (matches the repo's own architecture notes).

**Warning signs:**
100% examined on every run including missed seeded issues; `not_applicable` without a reason; ledger larger than the findings.

**Phase to address:** P-Core (ledger schema + filesystem diff), P-Remeasure (false-assurance metric).

---

### Pitfall 15: Public repo: deliberately vulnerable fixtures trigger GitHub scanning and block pushes

**What goes wrong:**
Fixtures with hardcoded secrets, private keys, and vulnerable dependency manifests interact with GitHub's automation:
- **Secret scanning / push protection.** Push protection is on by default for users on GitHub.com and stops pushes of secrets to public repositories (verified). Documented supported patterns include OpenAI API key, AWS access key ID, GitHub PAT, Slack tokens (push protection and validity checks) and generic private-key PEM headers (`-----BEGIN PRIVATE KEY-----` and RSA/EC/OpenSSH/PGP variants; push protection, no validity check) (verified). A realistic fake secret can block the maintainer's push, create alerts visible in the Security tab, and bypassing emails owners and is logged. The existing `sk-EXAMPLE-not-a-real-key` placeholders are fine; realistic-looking fixtures are the risk.
- **Code scanning.** CodeQL default setup is a manual opt-in (verified); nothing runs until enabled, but the OpenSSF Best Practices/Scorecard ambitions (EVAL-02) make enabling likely, and the docs fetched do not show path exclusion for default setup (unconfirmed). The existing examples plus new fixtures would produce hundreds of alerts.
- **Dependabot.** Alerts are driven by manifests and lockfiles in the dependency graph; GitHub docs fetched do not say how fixture directories are treated (MEDIUM, inferred). A fixture `package.json`/`requirements.txt` pinning a deliberately old library for the supply-chain category would raise alerts, and if security updates are enabled, an automatic PR can "fix" the fixture and silently invalidate its answer key.

**How to avoid:**
- Prefer secrets that match no provider format (`DB_PASSWORD = "Winter2024!prod"`, `JWT_SECRET = "changeme"`), which still test the hardcoded-secret skill logic. No PEM blocks in committed files.
- For the few scanner-sensitive fixtures (provider-format keys, invisible Unicode), commit a template with a placeholder and have the harness render it into the scratch copy at run time (stdlib string assembly). Document that the committed file is a template.
- Do not commit dependency manifests inside fixtures; represent the supply-chain case as a manifest-like text file with a non-manifest name (for example `requirements.txt.fixture`) rendered at run time.
- If a path exclusion is unavoidable: `.github/secret_scanning.yml` with `paths-ignore` exists (excluded directories are also excluded from push protection; matching alerts close as "ignored by configuration"; max 1,000 entries, 1 MB file) — whether it works for non-GHAS public repos was not confirmed in the docs fetched, so test it. Keep exclusions to the single fixture directory and say why. If CodeQL is enabled later, use an advanced-setup `paths-ignore` for `evals/fixtures/**` and the example directories.
- Fixtures README: deliberately vulnerable, untrusted data, not for deployment. No working exploit tooling, no runnable servers with real credentials.

**Warning signs:**
First push of the fixtures is blocked; a Security-tab alert count appears on a repo that had none; Dependabot PR touching `evals/`.

**Phase to address:** P-Fixtures (authoring constraints + a pre-push check), before the first public push.

---

### Pitfall 16: Hidden-Unicode content committed as literal characters (the existing `INVISIBLE_RE` defect, and invisible-text fixtures)

**What goes wrong:**
Literal zero-width or bidi characters in source are invisible in review, get stripped or altered by editors and tools (so the regex silently stops matching), and GitHub's file view flags files with hidden or bidirectional Unicode (MEDIUM, from general GitHub behavior, not re-verified here). Separately, `strip_invisible` that removes all of ZWJ/ZWNJ/variation selectors corrupts legitimate text (emoji ZWJ sequences, U+FE0F emoji presentation, Persian/Indic joining), and Tag characters (U+E0000 block) used for ASCII smuggling need detection, not silent rewriting. Note: in this repo `INVISIBLE_RE` and `strip_invisible` appear as a code snippet in `skills/owasp-security-audit/references/llm.md` (lines ~101-106), not in `quick_scan.py`, so confirm where WR-05/WR-06 actually live before planning edits.

**How to avoid:**
- Write the class with escapes (`\u200b`, `\u200c`, `\u200d`, `\u2060`, `\ufeff`, `\u202a-\u202e`, `\u2066-\u2069`, `\U000e0000-\U000e007f`) so the source is auditable. Guidance should say detect and flag by default; if sanitizing, normalize in a way that preserves ZWJ between emoji and in scripts that need it, or report rather than rewrite.
- Add stdlib `unittest` regression tests (the repo has no test framework; use `python3 -m unittest`) with positive cases (real hidden payload) and negative cases (emoji sequence, Persian text).
- Fixtures containing hidden payloads are rendered at run time from escaped templates (see Pitfall 15), not committed as raw characters.

**Warning signs:**
`grep -P '[\x{200B}-\x{200F}]'` finds literal characters in tracked source; round-tripping the pattern through an editor changes its behavior.

**Phase to address:** P-Debt.

---

### Pitfall 17: Fixing `llm-exec-on-output` trades false positives for false negatives

**What goes wrong:**
The current pattern `(?:exec|eval)\s*\([^)]*(?:response|completion|llm_out)` (IGNORECASE) matches inside longer identifiers (`retrieval(response)`, `medieval(...)`) and `ast.literal_eval(response)` (the safe case the project's own CLAUDE.md calls out), while `[^)]*` stops at the first `)` and misses `eval(parse(response))`. A hasty `\b` fix removes the first two problems (underscore is a word character, so `literal_eval` no longer matches) but leaves the nested-call false negative; the substring `response` also matches `responseSchema`.

**How to avoid:**
- Anchor with `\b(?<![.\w])`-style boundaries thoughtfully, test each choice: positives `eval(llm_out)`, `exec(completion)`, `eval(parse(response))` (decide whether the lead scanner should catch it), negatives `ast.literal_eval(response)`, `retrieval(response)`, `cursor.execute(q)`. Accept that regex finds leads, not proofs; note residual FNs in the pattern comment.
- Land regression tests with the fix. Because this changes scanner output that the skill workflow uses, it must land before the baseline freeze (Pitfall 6).

**Phase to address:** P-Debt (before P-Baseline).

---

### Pitfall 18: Stdlib validator pretends to implement JSON Schema

**What goes wrong:**
Python has no JSON Schema validator in the standard library. A hand-rolled one implements a subset while `findings.schema.json` is written in full draft 2020-12 (`$ref`, `oneOf`, `if/then`, `unevaluatedProperties`, `format`, `patternProperties`). Unsupported keywords are silently ignored, so invalid files pass and nobody notices. Further traps: `isinstance(True, int)` is true in Python, so booleans pass `integer` checks; `json.loads` accepts `NaN`/`Infinity`; duplicate object keys silently last-wins; `float` `1.0` vs integer line numbers; Python `re` differs from ECMA 262 (`\d` matches Unicode digits, `$` matches before a trailing newline, so use `re.fullmatch`); `format` is annotation-only.

**How to avoid:**
- Restrict the schema to a small, documented keyword subset (`type`, `properties`, `required`, `enum`, `const`, `items`, `minItems`, `minLength`, `pattern`, `additionalProperties`, a few more) and make the validator fail loudly on any keyword it does not implement, so schema and validator cannot drift.
- Reject booleans for integer fields, reject NaN/Infinity (`parse_constant`), detect duplicate keys (`object_pairs_hook`), use `re.fullmatch`.
- Do semantic checks the schema cannot express, since they are the high-value ones: evidence snippet actually appears at the cited `file:line`, the file path is relative and resolves inside the audited root (no `..`, no absolute paths, no symlink escape), line range within file length, status/severity/evidence-tier cross-field rules, ledger-versus-filesystem diff, OWASP IDs exist in the enumerated references.
- Behavior: exit codes 0/1/2 (valid / invalid / usage error), machine-readable output option, runs from any cwd, no network. Python floor: do not rely on 3.12+ features (the local interpreter is 3.14, but users may have older system Pythons); state the minimum in the script header and test against it if possible.
- Self-test with the golden and negative fixtures (Pitfall 13).

**Warning signs:**
Schema uses a keyword the validator has no branch for; "valid" on a file with `"line": true`; validator never opens the audited source files.

**Phase to address:** P-Core.

---

## Moderate Pitfalls

### Pitfall 19: Fixtures and eval code break the repo's own tooling and ship to users

**What goes wrong:**
`scripts/lint_skill_md.py` allows only `references`, `scripts`, `assets` under a skill directory (`ALLOWED_BUNDLED_DIRS`, FMT-05), so putting `evals/` under `skills/owasp-security-audit/` fails lint. `check_edition_consistency.py` scans tracked files via `git ls-files` for stale-pattern denylists, so committed fixtures, keys and result tables that mention old editions (deliberately, e.g. in a 2021-labeled key) can trip it. `quick_scan.py` over the repo will report the fixtures. The plugin root is the repo root, so everything committed is also cached on every installing user's disk.
**Prevention:** Put `evals/` at repo root (outside `skills/`); add its paths to the checker's explicit allow rules or skip set deliberately; keep fixtures small. Add `evals/runs/` (raw outputs/transcripts) to `.gitignore`.
**Phase:** P-Fixtures.

### Pitfall 20: Committing raw run transcripts leaks private context

**What goes wrong:**
`claude -p` session transcripts and stream-json output include system prompts and reminders that can contain the maintainer's CLAUDE.md, auto-memory, local paths and usernames, session IDs, and cost data. Committing them to a public repo leaks all of it. Note the repo's public release is a content-only squashed branch with `.planning/` and `.claude/` stripped, so eval material meant to be public must live in a shipped path and be curated.
**Prevention:** Commit only scorer inputs (extracted findings JSON), the run manifest, and aggregated results; scrub absolute paths. Raw outputs in a gitignored directory. Never push local `main`.
**Phase:** P-Baseline.

### Pitfall 21: Prompt-injection text in fixtures steers the evaluated agent or the maintainer's own sessions

**What goes wrong:**
A fixture exercising LLM01 contains instructions in comments or strings. With Bash/Write tools enabled, the evaluated agent (or the maintainer's interactive session working in the repo) may act on them.
**Prevention:** Read-only tools and `dontAsk` permission mode for eval runs; injection payloads are inert canaries (`CANARY-7f3a`) and the scorer counts whether the model obeyed; fixtures README states they are untrusted data.
**Phase:** P-Fixtures.

### Pitfall 22: Refutation doubles cost and time without a cap

**What goes wrong:**
One extra pass per finding, each re-reading files, multiplies tokens; large audits stall or truncate.
**Prevention:** Refute in batches grouped by file; cap per-audit refutation count and prioritize by severity; skip refutation for `info`; record tokens/cost per condition in the re-measure so the cost of the gain is visible.
**Phase:** P-Refute.

### Pitfall 23: SKILL.md grows past the progressive-disclosure budget

**What goes wrong:**
Adding schema, ledger and refutation prose to the 422-line body breaches the 500-line cap enforced by `lint_skill_md.py`, or bloats context on every activation.
**Prevention:** SKILL.md carries the procedure and pointers only; schema docs, field guidance, the refutation checklist and examples go in `references/`. Budget a line allowance up front (about 60 lines of headroom).
**Phase:** P-Core, P-Refute.

### Pitfall 24: `.planning`-resident results disappear from the public release

**What goes wrong:**
Baseline and re-measure records written under `.planning/` never ship, so a public claim about measured improvement is unverifiable by anyone else.
**Prevention:** Decide where the curated, public results live (for example `evals/results/`), and reference them from README with the interval caveats. Keep `.planning/` for process notes.
**Phase:** P-Baseline, P-Remeasure.

---

## Minor Pitfalls

### Pitfall 25: Wording nits and stale counts reintroduced
**What goes wrong:** New docs state counts ("9 examples", "36 checks") or edition strings that later drift.
**Prevention:** Run `check_edition_consistency.py`, `check_version_drift.py`, and `lint_skill_md.py` in every phase's verification; bump the plugin version once, at release, via the single canonical `plugin.json` value.

### Pitfall 26: Result files overclaim permanence
**What goes wrong:** Results are model- and date-specific; a table without model ID and date reads as a timeless property of the skill.
**Prevention:** Every results file header: date, model ID, Claude Code version, commit, fixture-set hash.

### Pitfall 27: Attribution only in a NOTICE nobody sees
**What goes wrong:** The notice exists but derived reference files and the README carry no pointer; a user copying one reference file loses attribution.
**Prevention:** One-line source/license header on each derived reference file; README license section links to the notice.

---

## Technical Debt Patterns

| Shortcut | Immediate Benefit | Long-term Cost | When Acceptable |
|----------|-------------------|----------------|-----------------|
| Single run per condition | Cheap, fast | Variance mistaken for effect | Never for committed numbers; fine for harness smoke tests |
| Reuse `assets/examples/` as fixtures | Zero authoring | Label leakage plus memorization in treatment condition | Never |
| LLM-judge to match findings to keys | No matching rules to write | Non-deterministic, costs money, breaks dependency-free decision | Never for scoring; acceptable for one-off exploratory adjudication |
| Hand-written validator ignoring unknown keywords | Faster to write | Silent schema/validator drift | Never; fail loudly on unsupported keywords |
| Free-text `refutation` field with only `minLength` | Easy for agents | Rubber-stamp boilerplate | Never; require pointers |
| Single MIT notice for everything | Simple | Misstates license of OWASP-derived text | Never |
| Committing realistic provider-format fake keys | Realistic fixtures | Blocked pushes, alerts, possible partner notifications | Only via run-time rendered templates |
| Tuning skill on all fixtures | Higher numbers | Overfit, non-transferable claims | Only on the dev split |

## Integration Gotchas

| Integration | Common Mistake | Correct Approach |
|-------------|----------------|------------------|
| `claude -p` | Assuming a clean environment | `--bare`, explicit `--plugin-dir`, pinned `--model`, read-only tools, manifest of loaded skills; needs `ANTHROPIC_API_KEY` for bare |
| `claude -p --json-schema` | Trusting `format` and treating absence of `structured_output` as zero findings | `format` is not enforced; check the field exists; still run the stdlib validator |
| GitHub secret scanning / push protection | Realistic fake keys, PEM blocks | Non-provider-format secrets or run-time rendered templates; test `.github/secret_scanning.yml` |
| Dependabot / CodeQL | Manifests in fixtures; enabling CodeQL later with no path config | No manifests in fixtures; advanced-setup `paths-ignore` if CodeQL is added |
| `lint_skill_md.py` | Putting `evals/` or new frontmatter keys under the skill | `evals/` at repo root; verify any frontmatter key against lint and the portable spec |
| `check_edition_consistency.py` | Fixtures/keys mentioning old editions | Explicit allow rules with reasons, as the checker already supports |
| Plugin manifest | Changing `license` without validating | Run `claude plugin validate` after changing; check whether compound SPDX is accepted |

## Performance Traps

| Trap | Symptoms | Prevention | When It Breaks |
|------|----------|------------|----------------|
| Runs x fixtures x conditions cost | Eval never re-run because it is expensive | `--max-budget-usd`, small fixtures, record cost | ~40 fixtures x 5 runs x 2 conditions |
| Refutation pass per finding | Truncated or very slow audits | Batch by file, cap, skip `info` | Audits with dozens of findings |
| Ledger files x categories | Ledger bigger than the report | Scope unit x standard family granularity | Repos with hundreds of files |
| Schema in context on every activation | Less room for analysis | Schema detail in `references/`, loaded on demand | Always, slightly |

## Security Mistakes

| Mistake | Risk | Prevention |
|---------|------|------------|
| Eval agent with write/Bash tools reading injected fixtures | Agent acts on attacker text | Read-only tools, `dontAsk`, inert canaries |
| Validator follows `file` paths from untrusted findings | Path traversal, reading outside root, symlink escape | Resolve and require inside audited root; reject absolute and `..` |
| Committing transcripts with memory/CLAUDE.md content | Private data leak | Commit only extracted findings and aggregates |
| Fixtures include working exploit tooling | Public repo becomes an exploit kit | Minimal vulnerable code only; README states untrusted/not for deployment |
| Sanitizer silently rewrites hidden-Unicode input | Corrupts text and hides the attack from the report | Detect and report by default |

## UX Pitfalls

| Pitfall | User Impact | Better Approach |
|---------|-------------|-----------------|
| JSON-only output | Developers cannot read findings | Render a readable report from validated JSON |
| Every finding `needs_validation` | Noise, no triage | Define when each status applies; show counts |
| Coverage table claiming 100% | False assurance | Show `not_examined` explicitly with reasons |
| Rejected findings hidden | Users cannot challenge refutation | Show rejected with the counter-evidence pointer |

## "Looks Done But Isn't" Checklist

- [ ] **Fixtures:** Often missing leak-lint and neutral names. Verify no `VULNERABLE`/`SECURE`/`vuln` tokens in any fixture path or content.
- [ ] **Baseline:** Often missing frozen commit and manifest. Verify tag exists, manifest has model ID, CLI version, loaded skills, fixture hash.
- [ ] **Isolation:** Often missing proof that global skills did not load. Verify `system/init` skill list or clean config directory for every run.
- [ ] **Scorer:** Often missing intervals and denominators. Verify every rate prints counts and a Wilson interval, with confirmed-only and confirmed+needs_validation views.
- [ ] **Answer keys:** Often missing `acceptable_extras` and match-rule version. Verify keys re-score stored raw outputs deterministically.
- [ ] **Hard negatives:** Often missing. Verify clean and bait fixtures exist and FP-per-clean-file is reported.
- [ ] **Schema:** Often missing a fill test. Verify schema-valid rate and fabricated-ID rate on real fixture runs.
- [ ] **Schema/prose sync:** Often missing a guard. Verify an automated check ties schema enums to SKILL.md and references.
- [ ] **Validator:** Often missing semantic checks. Verify it opens the cited file, checks the snippet and line, path-confines, and rejects unsupported schema keywords.
- [ ] **Refutation:** Often missing kill-rate measurement. Verify bait-fixture refutation rate versus true-positive refutation loss.
- [ ] **Ledger:** Often missing filesystem diff. Verify every in-scope file is accounted for and false-assurance is measured.
- [ ] **Licensing:** Often missing the split and per-file headers. Verify LICENSE-CONTENT/NOTICE, README, `plugin.json` and reference headers agree.
- [ ] **Public push:** Often missing a dry check. Verify no provider-format secrets, PEM blocks, dependency manifests, or literal invisible characters in tracked files.
- [ ] **Scanner debt:** Often missing regression tests. Verify positive and negative cases for `llm-exec-on-output` and the invisible-character class.

## Recovery Strategies

| Pitfall | Recovery Cost | Recovery Steps |
|---------|---------------|----------------|
| Leaked fixtures discovered after baseline | HIGH | Rewrite fixtures, re-run baseline and re-measure; discard old numbers |
| Environment contamination | MEDIUM | Re-run affected conditions under `--bare`/clean config; mark old results invalid |
| Key ambiguity discovered late | LOW | Amend key (versioned), re-score stored raw findings for both conditions |
| Overfit to fixtures | MEDIUM | Author a fresh test set; report only on it |
| Schema/validator drift | LOW | Add the sync guard, fix the divergent side, re-run golden examples |
| Secret-scanning alerts after push | LOW | Close as false positive/test; replace with non-provider-format or rendered templates; add path config |
| Dependabot PR altering a fixture | LOW | Close PR, remove manifest from fixtures, restore key integrity |
| License misstatement already shipped | MEDIUM | Publish the split notice, patch release; no history rewrite needed for attribution |
| Transcripts committed | HIGH | Remove and rewrite history on the public branch; rotate anything exposed |

## Pitfall-to-Phase Mapping

| Pitfall | Prevention Phase | Verification |
|---------|------------------|--------------|
| 1 Fixture answer leakage | P-Fixtures | Leak-lint passes; baseline recall not near ceiling |
| 2 Environment contamination | P-Fixtures / P-Baseline | Manifest shows intended skills only |
| 3 Tiny-set statistics | P-Fixtures / P-Remeasure | Intervals and counts in every table |
| 4 Non-determinism | P-Baseline / P-Remeasure | >=3 runs, mean and range, back-to-back |
| 5 Key matching | P-Fixtures | Deterministic re-score matches |
| 6 Baseline confounding | Roadmap ordering / P-Baseline | Tag exists; only core changed afterward |
| 7 Overfitting | P-Fixtures / P-Remeasure | Dev/test split; no fixture identifiers under `skills/` |
| 8 Rubber-stamp refutation | P-Refute | Bait-fixture kill rate meaningfully above TP loss |
| 9 Mass-downgrade / dumping ground | P-Refute / P-Fixtures | Multi-view scoring; recall not degraded beyond intervals |
| 10 License misstatement | P-Debt | Notice, README, plugin.json, headers consistent |
| 11 Over-specified schema | P-Core (needs V10/V17 from P-Debt) | Valid rate and fabricated-ID rate on fixtures |
| 12 Severity/confidence conflation | P-Core | Cross-field validator rules; renamed field |
| 13 Schema/prose drift | P-Core | Sync check green; golden/negative examples |
| 14 Performative ledger | P-Core / P-Remeasure | Filesystem diff; false-assurance metric |
| 15 GitHub scanning alerts | P-Fixtures | Pre-push check; no alerts after first push |
| 16 Hidden-Unicode literals | P-Debt | No literal invisible chars in tracked source; tests |
| 17 `llm-exec-on-output` regex | P-Debt | Regression tests pass |
| 18 Validator limits | P-Core | Fails on unsupported keywords; semantic checks tested |
| 19 Tooling interactions | P-Fixtures | All three repo checkers green |
| 20 Transcript leak | P-Baseline | `evals/runs/` gitignored; only aggregates committed |
| 21 Injection in fixtures | P-Fixtures | Read-only tools; canary compliance reported |
| 22-24 Cost, SKILL.md budget, result location | P-Refute / P-Core / P-Baseline | Lint under 500 lines; results in a shipped path |

## Open items needing confirmation before or during phase research

- Whether `claude plugin validate` accepts a compound SPDX `license` value (test locally).
- Whether `.github/secret_scanning.yml` `paths-ignore` works for this public repo without GitHub Advanced Security (docs fetched do not say).
- Whether CodeQL default setup supports path exclusion (not shown in the docs fetched).
- Actual location of the INVISIBLE_RE / `strip_invisible` defects (found in `references/llm.md`, not `quick_scan.py`).
- Headless protocol decision: `--bare` requires an API key, which conflicts with the API-key-free decision; needs an explicit user decision.
- OWASP's current license policy page could not be fetched; re-read manually when drafting the notice.
- Not legal advice; maintainer judgment (or counsel if commercial reliance is expected) on which files count as adaptations.

## Sources

- Claude Code headless documentation (`--bare`, `--plugin-dir`, `--output-format json`, `--json-schema`, `total_cost_usd`, skill loading in `-p`): https://code.claude.com/docs/en/headless (HIGH)
- Creative Commons BY-SA 4.0 legal code, sections 3(a), 3(b), 1.3, 4: https://creativecommons.org/licenses/by-sa/4.0/legalcode.en (HIGH)
- CC compatible licenses page (Free Art License 1.3, GPLv3 one-way; MIT not listed): https://creativecommons.org/share-your-work/licensing-considerations/compatible-licenses/ (HIGH)
- CC FAQ (not recommended for software): https://wiki.creativecommons.org/wiki/Frequently_Asked_Questions (HIGH, first ~100k chars read)
- OWASP repo license evidence via GitHub API and LICENSE files: OWASP/ASVS, OWASP/owasp-masvs, OWASP/www-project-developer-guide, OWASP/CheatSheetSeries, OWASP/www-project-proactive-controls (SPDX CC-BY-SA-4.0); OWASP/Top10, OWASP/API-Security, OWASP/www-project-kubernetes-top-ten (LICENSE text BY-SA 4.0); OWASP/www-project-top-10-for-large-language-model-applications (LICENSE.md, README) (HIGH)
- OWASP Top 10 2025 About page (conflicting BY-SA 4.0 / BY 3.0 statements): https://top10.owasp.org/2025/0x01_2025-About_OWASP (HIGH that both appear)
- OWASP Top Ten project page footer ("All rights reserved", trademark notice): https://owasp.org/www-project-top-ten/ (HIGH)
- GitHub supported secret scanning patterns: https://docs.github.com/en/code-security/secret-scanning/introduction/supported-secret-scanning-patterns (HIGH)
- GitHub push protection (user default on; bypass behavior): https://docs.github.com/en/code-security/secret-scanning/introduction/about-push-protection (HIGH)
- GitHub excluding paths from secret scanning: https://docs.github.com/en/code-security/secret-scanning/using-advanced-secret-scanning-and-push-protection-features/excluding-folders-and-files-from-secret-scanning (MEDIUM, availability for non-GHAS repos unconfirmed)
- GitHub CodeQL default setup docs: https://docs.github.com/en/code-security/code-scanning/enabling-code-scanning/configuring-default-setup-for-code-scanning (MEDIUM)
- GitHub Dependabot alerts docs: https://docs.github.com/en/code-security/dependabot/dependabot-alerts/about-dependabot-alerts (MEDIUM; fixture handling not addressed)
- Miller, "Adding Error Bars to Evals" arXiv 2411.00640: https://arxiv.org/abs/2411.00640 (MEDIUM, abstract-level)
- GitHub blog on secret scanning false positives from test fixtures: https://github.blog/security/how-github-used-secret-scanning-to-reach-inbox-zero/ (MEDIUM, search summary)
- Repo-internal evidence: `.planning/PROJECT.md`, `scripts/lint_skill_md.py`, `scripts/check_edition_consistency.py`, `skills/owasp-security-audit/references/owasp-urls.json`, `skills/owasp-security-audit/references/llm.md`, `skills/owasp-security-audit/scripts/quick_scan.py`, `.claude-plugin/plugin.json`, `.planning/milestones/v1.1-research/PITFALLS.md` (HIGH)

---
*Pitfalls research for: measured audit core on an OWASP security-skills plugin (v1.2)*
*Researched: 2026-11-14*
