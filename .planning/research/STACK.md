# Stack Research

**Domain:** Measured audit-output layer (findings schema, coverage ledger, stdlib validator, fixtures, scorer, headless eval runs) added to an existing Markdown-first Claude Code plugin
**Milestone:** v1.2 Measured Audit Core (additions only; v1.0/v1.1 stack is not re-researched)
**Researched:** 2026-11-14
**Confidence:** HIGH for decisions 1-3 and the headless flags (fetched from primary sources and probed locally on Claude Code 2.1.323). MEDIUM for SARIF kind/suppression mapping details and the third-party prior-art claims.

## Decisions at a glance

| Question | Decision | Confidence |
|----------|----------|------------|
| (1) findings format | Custom flat schema with a documented SARIF 2.1.0 export mapping. Not SARIF-native, not a SARIF subset. Ship the mapping as a doc table only. A converter script is deferred. | HIGH |
| (2) JSON Schema draft | Author in draft-07 and use `definitions`. Validate with a hand-rolled, fail-closed keyword interpreter of about 15 keywords. | HIGH |
| (3) headless runs | `claude -p` with `--plugin-dir <repo>`, `--setting-sources project`, a pinned `--model`, `--output-format stream-json --verbose`, `--no-session-persistence`, and explicit tool allowlists. No temperature or seed flag exists, so run k>=3 repeats. | HIGH (flags), MEDIUM (`--bare` variant) |
| (4) IDs | `cwe` is an array of `CWE-<n>` strings pinned to CWE 5.0. `owasp` is an array of IDs drawn from the keys of `references/owasp-urls.json`, plus ASVS `v5.0.0-X.Y.Z` by regex. A top-level `standards` block pins editions. | HIGH |

## Recommended Stack

### Core (new capabilities only)

| Technology | Version | Purpose | Why Recommended |
|------------|---------|---------|-----------------|
| JSON Schema | draft-07 (`"$schema": "http://json-schema.org/draft-07/schema#"`) | Contract for `findings.json` and `coverage-ledger.json` | Claude Code's `--json-schema` / Agent SDK validates with draft-07 and rejects schemas declaring a newer version (Claude Code structured-outputs docs). One schema file then works for the hand-rolled validator, the optional `--json-schema` flag, and ajv-default tooling downstream. 2020-12 is the "current" draft on json-schema.org, but it buys nothing here and breaks that compatibility. |
| Python stdlib | 3.9+ floor (dev machine runs 3.14) | Validator, scorer, headless runner | Matches the repo constraint. Existing scripts already use PEP 585 generics (`list[Finding]`), so 3.9 is the effective floor. Verify in the plan. Modules needed: `json`, `re`, `argparse`, `pathlib`, `subprocess`, `unicodedata`, `unittest`, `collections`, `statistics`. |
| Custom findings schema + SARIF mapping table | `schema_version: "1.0"` | Machine-readable output contract, consumable by any auditor | See "Findings format decision" below. |
| Claude Code CLI (`claude -p`) | Verified on 2.1.323 | Semi-automatic eval runs | Documented non-interactive mode. Flags are listed under "Headless invocation". |

### Supporting Libraries

| Library | Version | Purpose | When to Use |
|---------|---------|---------|-------------|
| `unittest` (stdlib) | n/a | Tests for validator and scorer, with positive and negative fixtures | Always. The repo has no test framework, and pytest would add a dependency. Run with `python3 -m unittest discover`. |
| None else | n/a | n/a | No pip, npm, jq, or ajv. Parse `claude` output in Python, not jq. |

### Development Tools

| Tool | Purpose | Notes |
|------|---------|-------|
| `python3 -I` | Run scripts that read untrusted fixture or run-output files | Isolated mode avoids sys.path hijack. |
| `git worktree` at the v1.1 tag | Baseline arm | Use it as a separate `--plugin-dir`. See the contamination warning below. |

## Findings format decision (question 1)

**Verdict: custom schema, documented SARIF mapping, no converter in v1.2.**

Reasons, each tied to verified facts:

1. **The official SARIF 2.1.0 JSON Schema cannot be validated with a small stdlib validator.** It is written for draft-04 (`$schema` draft-04, `id` rather than `$id`) and sets `additionalProperties: false` on `result`. All custom fields would have to go into `properties` bags. A SARIF-subset claim would need the full schema anyway, or it would not be "SARIF-compatible" in any checkable sense. (OASIS schema, fetched, HIGH.)
2. **SARIF has no first-class slot for severity and confidence as separate axes.** It has `level` (error/warning/note/none) and `rank` (0-100). GitHub code scanning does not consume `rank` or `suppressions`; it uses `level`, `precision` and `security-severity` on rules. Requirement: "severity and confidence separate". (GitHub docs, fetched, HIGH. `rank` range from SARIF spec knowledge, not re-fetched, MEDIUM.)
3. **SARIF says not to use `tags` for classification schemes such as CWE and to use taxonomies instead (spec section 3.8.2.1).** Real-world producers such as CodeQL use `external/cwe/cwe-079` tags anyway, and GitHub's SARIF page does not document CWE handling. Any native-SARIF choice therefore forces a CWE convention fork. (Spec fetched, HIGH. CodeQL convention from CodeQL doc search results, MEDIUM.)
4. **SARIF's nesting is deep** (runs > tool > driver > rules, results > locations > physicalLocation > region). That raises LLM emission error rates and token cost. A flat record per finding is easier for models to produce, for the validator to check, and for the scorer to read. (Engineering judgment, MEDIUM.)
5. **SARIF 2.1.0 is the only final OASIS standard, and the only version GitHub accepts.** A 2.2 work product is registered with an October 2023 starter document, but I found no ballot or public review. Do not target 2.2. (GitHub docs, HIGH. OASIS status via search, MEDIUM.)

**Prior art, as fetched:**

- **cloudflare/security-audit-skill** (MIT, verified): a custom `report-schema.json` with no `$schema` keyword. It is a `oneOf` over three `verdict` values: `confirmed`, `needs_validation`, `rejected`. Every variant has `additionalProperties: false`. It has no CWE field, no OWASP field and no SARIF; a separate `coverage-ledger.json` exists; `severity` is `informational..critical`, `confidence` is `low|medium|high`; confirmed findings carry `trace`/`evidence` with `file` + `line`.
  - Its validators are **hand-rolled, dependency-free Node** (`.cjs`). They implement only these keywords: `$comment`, `additionalProperties` (boolean), `const`, `description`, `enum`, `items`, `minimum`, `minItems`, `minLength`, `oneOf`, `pattern`, `properties`, `required`, `type`, `uniqueItems`, plus a custom `visibleContent`. **The loader rejects any keyword outside that set.**
  - It also runs semantic checks in code (sorted unique fingerprints, safe relative paths, trace ordering, per-verdict forbidden fields, severity not above impact), and it caps input size, nesting depth and error count.
  - The ledger validator is orchestration-heavy (waves, `agent_id`, attempts, artifacts). Out of scope here per PROJECT.md.
  - **Takeaway:** the status vocabulary, the "fail-closed hand-rolled subset" approach, and the "structure in schema, cross-field rules in code" split are validated prior art. Cloudflare has no CWE/OWASP mapping, which is exactly the gap this repo fills.
- **anthropics/claude-code-security-review** (MIT): the README does not document an output schema or SARIF. It has a separate false-positive filtering step and an `evals/` directory. Field names are unverified. Do not claim anything about its schema.
- **Trail of Bits SARIF-parsing skill and similar:** they consume SARIF from other tools. I found no published LLM audit skill that emits SARIF or defines a CWE+OWASP findings schema. Search coverage is partial, so this is a LOW-confidence negative.

**Recommended findings.json record (flat, one object per finding):**

- Required for every finding:
  - `id`, unique within the file, for example `F-001`.
  - `status`: `confirmed | needs_validation | rejected`.
  - `title`.
  - `file` (repo-relative) and `line`, with optional `end_line`.
  - `owasp`: array of IDs. `cwe`: array of IDs.
  - `evidence`: a verbatim quote.
- `confirmed` additionally requires:
  - `severity`: `critical | high | medium | low`. Keep the four levels from SKILL.md. Do not add `informational`.
  - `confidence`: `high | medium | low`.
  - `severity_rationale`: a single string in the existing `<who, gain, precondition>` shape.
  - `why_vulnerable`, `exploit_scenario`, `fix`.
- `needs_validation` requires `open_question` and forbids `severity`.
- `rejected` requires `rejection_reason`.
- Top-level wrapper: `{ "schema_version", "target", "standards": {<standard>: <edition>}, "findings": [...] }`.
- Express the per-status rules with draft-07 `if/then` inside `allOf`. The validator also supports `if/then/else` and `allOf`, so the schema file alone states the contract for outside consumers.
- Omit a `fingerprint` field. Audit history is out of scope.
- Omit CVSS, which SKILL.md already forbids citing unseen scores.

**Coverage ledger (minimal, not Cloudflare's):** one unit per (surface x standard item) with `unit_id`, `standard`, `item`, `paths`, `status` (`covered | not_applicable | out_of_scope | blocked | candidate`), `reason` (required unless `covered`), and `finding_ids`. Cross-check that every `finding_ids` entry exists in `findings.json`.

**SARIF export mapping (document only):**

| findings.json | SARIF 2.1.0 | Confidence |
|---------------|-------------|------------|
| `confirmed` | `result.kind: fail`, with `level` from severity (critical/high -> error, medium -> warning, low -> note) | HIGH. `kind` default and `level` semantics fetched from the spec. |
| `needs_validation` | `result.kind: review` (or `open`) with `level: none` | MEDIUM. The kind definitions were not fetched. Verify before building a converter. |
| `rejected` | omit, or emit as a suppression | LOW. The suppression semantics were not fetched. |
| `severity` | rule `properties.security-severity` (string, >0.0 to 10.0) for GitHub | HIGH. Bands: >9.0 critical, 7.0-8.9 high, 4.0-6.9 medium, 0.1-3.9 low. |
| `confidence` | `properties.precision` (`very-high|high|medium|low`) and result `properties.confidence` | MEDIUM |
| `cwe` | `taxonomies` with relationships (spec-pure) and/or tag `external/cwe/cwe-NNN` zero-padded to 3 digits (CodeQL/GitHub convention) | MEDIUM |

## Question 2: JSON Schema draft and hand-rolled validator scope

**Draft:** draft-07. Evidence:

- Claude Code docs state that the SDK "validates schemas with JSON Schema draft-07, so schemas that declare a newer version are rejected" (HIGH).
- json-schema.org still lists 2020-12 as current (HIGH).
- Claude Code accepts `format` as an annotation and does not enforce it. Do the same (HIGH).

**Keyword scope (about 250-350 lines of Python):**

| In scope | Notes |
|----------|-------|
| `$schema`, `$id`, `$comment`, `title`, `description`, `default`, `examples`, `format` | Annotations only. Check that `$schema` is draft-07. |
| `definitions` + `$ref` | Local `#/definitions/<name>` only. |
| `type` | A string or a list. `integer` and `number` must exclude `bool`, because `isinstance(True, int)` is true in Python. |
| `enum`, `const` | Compare type-strictly (`1 != True`). |
| `properties`, `required`, `additionalProperties` | `additionalProperties` is boolean only. |
| `items` | Single-schema form only. Plus `minItems`, `maxItems`, `uniqueItems`. |
| `minLength`, `maxLength`, `pattern` | `pattern` uses `re.search`. |
| `minimum`, `maximum` | |
| `allOf`, `anyOf`, `oneOf`, `if/then/else` | |

| Out of scope (the loader must reject them, fail closed) | Why |
|---------------------------------------------------------|-----|
| `patternProperties`, `propertyNames`, `dependencies`, `contains`, `additionalItems`, tuple `items`, `multipleOf`, `not`, remote `$ref`, `$id` resolution | Not needed by these two schemas. Rejecting them stops silent non-enforcement. |

**Build notes:**

- Reject duplicate JSON keys with `object_pairs_hook`. Python silently keeps the last one.
- Reject `NaN` and `Infinity` with `parse_constant`.
- Write patterns as ASCII-safe subsets so Python `re` and ECMA-262 agree. Use `[0-9]` rather than `\d`.
- Canonicalise with `json.dumps(sort_keys=True)` for `uniqueItems` on objects.
- Cap file size, nesting depth and error count (Cloudflare caps at 5 MB, depth 64, and 100 errors).
- Run semantic checks in code only after the structural pass:
  - Unique `id` values.
  - Safe repo-relative paths (no absolute paths, no `..`, no backslashes).
  - Every `owasp` ID resolves, with ASVS matched by regex.
  - Every `cwe` ID passes the policy below.
  - `finding_ids` in the ledger exist in the findings file.
- Add a self-test where the loader rejects a schema containing an unsupported keyword.

## Question 3: Headless invocation for repeatable eval runs

All flags below were checked against the Claude Code docs (headless and CLI reference pages) and, where marked, probed locally on 2.1.323.

```bash
claude -p "/owasp-security-skills:owasp-security-audit Audit ./ . Write findings.json and coverage-ledger.json to ./out/" \
  --plugin-dir /path/to/OWASP-Security-Skills \
  --setting-sources project \
  --model <pinned full model id> \
  --effort high \
  --permission-mode dontAsk \
  --allowedTools "Read,Write,Glob,Grep,Bash(python3 *),Bash(python *)" \
  --max-turns 60 --max-budget-usd 5 \
  --no-session-persistence \
  --output-format stream-json --verbose
```

| Flag | Role | Evidence |
|------|------|----------|
| `-p` | Non-interactive. Exits 0 on success, non-zero on failure. | Docs, HIGH. |
| `--plugin-dir <path>` | Loads the repo as an inline plugin for this session. | Docs, plus local probe: the `system/init` event listed `owasp-security-skills@inline` with `version: 1.1.0`. HIGH. |
| `--setting-sources project` | **Isolation without an API key.** With it, the probe showed 22 skills, namespaced `owasp-security-skills:owasp-security-audit` and `:secure-coding-practices`, 6 plugins (the repo's plus Claude Code built-ins) and no user-level plugins. Without it, 242 skills loaded, including ambient copies of the same skills. | Local probe, HIGH. |
| `--output-format stream-json --verbose` | The first event, `system/init`, carries `plugins` and `plugin_errors`. The last line is the `result` event with cost and turns. Gate the run on the plugin being present and `plugin_errors` empty. | Docs, HIGH. |
| `--model`, `--effort` | Pin both. Record them in a run manifest. | CLI reference, HIGH. |
| `--permission-mode dontAsk` + `--allowedTools` | Denies anything that would prompt. The listed tools run. `-p` runs start in Manual mode when nothing is set (v2.1.302+). | Docs, HIGH. |
| `--max-turns`, `--max-budget-usd` | Print-mode caps. The budget is a client-side estimate and can be exceeded. | CLI reference, HIGH. |
| `--no-session-persistence` | Nothing saved to disk. | CLI reference, HIGH. |
| `--append-system-prompt` | Shared "emit this minimal findings contract" instruction for the baseline arm. | Docs, HIGH. |
| `--exclude-dynamic-system-prompt-sections` | Optional. Moves per-user context out of the system prompt. | CLI reference, MEDIUM for the reproducibility benefit. |

**Determinism:** the CLI reference has **no temperature or seed flag** (I searched the saved page for "temperature", "seed" and "determin" and found nothing; MEDIUM-HIGH). So:

- Pin the model and effort.
- Run k>=3 repeats per fixture and arm.
- Report mean and min/max.
- Treat deltas inside the run-to-run spread as noise.

**`--bare` variant (reproducibility-first, needs `ANTHROPIC_API_KEY` in the environment):**

- It skips auto-discovery of skills, plugins, hooks, MCP, memory and CLAUDE.md, and does not read OAuth or the keychain.
- A plugin passed with `--plugin-dir` still loads, but Claude does not get the skill list, so rely on explicit slash invocation.
- Whether `/plugin:skill` expands under `--bare` is **unverified** (no key was used). Check it in the first eval plan.
- The docs say `--bare` will become the default for `-p` in a future release.
- Use `--setting-sources project` as the default path and `--bare` only when the API-key environment is available.

**`--json-schema` is not the primary mechanism.**

- It is Claude Code specific, so it is not agent-agnostic (Copilot and Codex).
- It is draft-07 only.
- The skill must produce files for interactive use anyway.
- Semantic checks live in the validator.
- It can be an optional hardening step later.
- The skill writes `findings.json` to disk, and the runner reads the file. `--output-format` is used only to capture metadata.

**Baseline contamination (important):**

- Without `--setting-sources project`, an ambient user-level install of the same skills (common via `install.sh` symlinks) loads next to the plugin copy. In my probe the ambient copies were bare-named `owasp-security-audit` / `secure-coding-practices`, and they were symlinks into the working tree.
- A baseline taken from the v1.1 tag via `git worktree` would then be shadowed by whatever is installed globally.
- Always invoke the namespaced form `/owasp-security-skills:owasp-security-audit`.
- Use `--setting-sources project`.
- Assert on the `skills` list and the plugin `path` in the init event.

**Baseline arm output:**

- v1.1 does not emit `findings.json`.
- Give both arms the same minimal output contract (`file`, `line`, `owasp`, `cwe`, `status`) via `--append-system-prompt`.
- Have the scorer read that minimal projection.
- Otherwise the comparison measures the output format and not the audit.

**Cost note:** a trivial one-turn Haiku call cost about $0.01 with the full system prompt (probe). Real audit runs will cost far more. Multiplying fixtures x arms x k adds up, so use `--max-budget-usd`.

## Question 4: CWE and OWASP ID conventions

**CWE:**

- Store as an array of strings matching `^CWE-[1-9][0-9]*$`, primary first. MITRE's canonical form is `CWE-79` with no zero padding.
- Zero padding (`cwe-079`) exists only in the CodeQL tag convention. Apply it in the SARIF export, not in the schema.
- **Pin CWE 5.0.** MITRE released CWE 5.0 with Schema 8.0 on 2026-10-28, alongside CWE 4.21 as a Schema 7.x-compatible parallel release. The schema change replaces Category with Grouping, and the announcement says some updates are breaking for tools. It deprecates CWE-377, CWE-391 and CWE-613, and adds 16 weaknesses. (CWE news page, HIGH.)
- CWE-613 is marked "DEPRECATED: Insufficient Session Expiration", mapping usage PROHIBITED, with CWE-1462 and descendants (CWE-1463, CWE-1464) recommended instead. (CWE-613 page, HIGH.)
- CWE-284 (Pillar) and CWE-20 (Class) are marked mapping usage DISCOURAGED. MITRE suggests more specific children such as CWE-862 or CWE-863 for access control. (CWE pages, HIGH.)
- The OWASP Top 10 categories are broad. A01 maps to many CWEs, and the repo's `top10.md` already lists common ones.
- Ship a **small policy list** in the schema directory, not a catalog. Hard-fail on deprecated or prohibited IDs (377, 391, 613). Warn on discouraged IDs (20, 284). Stamp it with the CWE version.
- Do not bundle the CWE XML or full list.
- Extend `check_edition_consistency.py` to guard the CWE version stamp.

**OWASP:**

- The ID vocabulary is the key set of `skills/owasp-security-audit/references/owasp-urls.json` (63 entries):
  - `A01`..`A10` (Top 10 2025), `API1:2023`..`API10:2023`, `K01`..`K10` (2022), `LLM01:2026`..`LLM10:2026`.
  - `ASI01`..`ASI10`, `MASVS-<GROUP>` (eight groups), `MASWE-0001`, `MASWE-0026`.
- ASVS IDs are not in the map. Validate them by regex: `^v5\.0\.0-[0-9]+\.[0-9]+\.[0-9]+$`. This follows the v1.1 decision to use versioned IDs.
- Bare `A01` and `K01` are ambiguous across editions. Resolve that with the top-level `standards` block (`{"owasp-top10": "2025", "owasp-k8s-top10": "2022", ...}`) instead of changing the ID strings. The map entries carry an `edition` field the validator can check against.
- Reusing the map as the single source of truth means a new edition cannot drift between the audit output and the citations.
- Scorer matching compares normalised `(standard, id)` pairs. A key matches if the CWE sets overlap or the OWASP IDs match (config switch).

## Integration points

| Item | Location | Reason |
|------|----------|--------|
| Schemas | `skills/owasp-security-audit/references/findings.schema.json`, `coverage-ledger.schema.json` | They travel with the installed skill. The model reads them as its contract. One copy only. |
| Validator | `skills/owasp-security-audit/scripts/validate_findings.py` | Consumers who install only the skill directory still get it. Auto-detects which schema applies. Resolves `owasp-urls.json` relative to `__file__`. |
| Short format doc | `skills/owasp-security-audit/references/findings-format.md` | An example and field notes. Keeps `SKILL.md` under the ~500-line budget (it is 423 lines now) so `lint_skill_md.py` keeps passing. |
| Fixtures, answer keys, scorer, runner | `evals/` at the repo root (`fixtures/`, `keys/`, `score.py`, `run_headless.py`, `README.md`, gitignored `runs/`) | Dev-only, not part of the loaded skill path. Python rather than bash for the runner, because jq is not guaranteed. |
| Scorer input | The minimal projection, rejecting files that fail the validator | Allows scoring baseline and treatment arms with the same code. |
| Tests | `python3 -m unittest discover` over validator and scorer tests | Stdlib only. |

**Scorer definitions (deterministic, no LLM judge):**

- A finding is a TP when its `file` matches and its `line` is within the key's range (plus a small tolerance), and its CWE or OWASP ID matches.
- Score `confirmed` only as the strict operating point. Also report `confirmed + needs_validation` as the lenient point.
- Never count `rejected`, but report the share of would-be FPs that were rejected, as a measure of the refutation step.
- Precision = TP / (TP + FP).
- Recall = TP / (TP + FN).
- FPR = fraction of secure-twin units (negatives) with at least one confirmed finding of a keyed class. Define the unit explicitly, because a true-negative count needs one.
- Report the mean and range over k runs.

## Alternatives Considered

| Recommended | Alternative | When to Use Alternative |
|-------------|-------------|-------------------------|
| Custom schema + SARIF mapping doc | SARIF 2.1.0 native | If GitHub code-scanning upload becomes in scope. CI/CD is out of scope now. Add the converter then. |
| draft-07 | draft 2020-12 | Never for these files while `--json-schema` compatibility matters. |
| Hand-rolled Python subset | `jsonschema` package | Banned by the stdlib-only constraint. |
| Hand-rolled Python subset | Cloudflare's Node validators | Banned (runtime dependency). Borrow the design, and credit the source (MIT) if any structure is copied. |
| File output read from disk | `--json-schema` structured output | Optional hardening later. |
| `--setting-sources project` | `--bare` | When an API key is available and strict reproducibility matters. Verify slash expansion first. |

## What NOT to Use

| Avoid | Why | Use Instead |
|-------|-----|-------------|
| `jsonschema`, `ajv`, `pydantic` | Dependencies | Hand-rolled subset validator |
| pytest, promptfoo or other eval frameworks | Dependencies, mostly Node or pip | `unittest` plus a Python runner |
| LLM-as-judge scoring | Non-deterministic and needs more API use | Answer-key matching |
| SARIF 2.2 | No final spec found | SARIF 2.1.0 mapping |
| The full SARIF schema in the repo | Large, draft-04, brings `additionalProperties: false` constraints | The mapping table |
| A bundled CWE catalog | Maintenance burden, and CWE 5.0 is a breaking schema change | A small policy list with a version stamp |
| Reusing `assets/examples/` as fixtures | They carry inline `VULNERABLE:` / `SECURE:` labels and are widely published, so they leak the answers | Freshly written, unlabeled fixtures with neutral file names |
| Answer keys inside the audited directory | The auditor can read them | Keep keys in `evals/keys/`. Copy fixtures to a scratch workspace and set that as the cwd. |
| Running the baseline without `--setting-sources project` | Ambient same-named skills can shadow the arm under test | Namespaced invocation, plus assertions on the init event |
| `.github` workflows for evals | CI/CD is out of scope | Manual or headless runs |

## Version Compatibility

| Item | Compatible With | Notes |
|------|-----------------|-------|
| draft-07 schema | Claude Code `--json-schema` (draft-07 only), ajv default | The OASIS SARIF schema is draft-04. Not interchangeable. |
| `--permission-prompts none` | Claude Code v2.1.259+ | Optional. `dontAsk` is enough. |
| `plugin_errors` `path` field | v2.1.283+ | Used for the plugin-load gate. |
| `claude` 2.1.323 | All flags above | The probe was run on this version. Record the version in the run manifest. |
| CWE 5.0 | Schema 8.0 | CWE 4.21 is the Schema 7.x-compatible parallel release. |

## Gaps to verify in the first plans

- Slash-command expansion of `/owasp-security-skills:owasp-security-audit` under `--bare` (needs an API key).
- SARIF `kind: review` / `open` and `suppressions` semantics, before any converter is written.
- Third-party field-level claims about anthropics/claude-code-security-review (not fetched).
- `SKILL.md` calls `python scripts/quick_scan.py`. Many systems have only `python3`, so the headless allowlist includes both, and SKILL.md may want `python3`.
- Real per-run cost on non-trivial fixtures. Measure it before fixing k and the budget.

## Sources

- Cloudflare security-audit-skill (MIT): https://github.com/cloudflare/security-audit-skill and its `report-schema.json`, `validate-findings.cjs`, `validate-coverage-ledger.cjs` (fetched, HIGH)
- Claude Code headless docs: https://code.claude.com/docs/en/headless (HIGH)
- Claude Code CLI reference: https://code.claude.com/docs/en/cli-reference (HIGH)
- Claude Code structured outputs (draft-07 statement): https://code.claude.com/docs/en/agent-sdk/structured-outputs (HIGH)
- Claude Code skills docs: https://code.claude.com/docs/en/skills (HIGH)
- Local probe of `system/init` on Claude Code 2.1.323 (HIGH for this environment)
- GitHub SARIF support for code scanning: https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning (HIGH)
- SARIF 2.1.0 spec: https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html (partially read, MEDIUM-HIGH)
- SARIF 2.1.0 JSON schema: https://github.com/oasis-tcs/sarif-spec (`sarif-2.1/schema/sarif-schema-2.1.0.json`) (HIGH)
- OASIS SARIF 2.2 status: https://lists.oasis-open.org/archives/sarif/202310/msg00005.html (MEDIUM)
- JSON Schema specification page: https://json-schema.org/specification (HIGH)
- CWE 2026 news (CWE 5.0, 4.21): https://cwe.mitre.org/news/archives/news2026.html (HIGH)
- CWE-613, CWE-284, CWE-20 entries: https://cwe.mitre.org/data/definitions/613.html, `/284.html`, `/20.html` (HIGH)
- CodeQL query metadata: https://codeql.github.com/docs/writing-codeql-queries/metadata-for-codeql-queries (MEDIUM, via search results)
- anthropics/claude-code-security-review: https://github.com/anthropics/claude-code-security-review (README only, MEDIUM)
- Repo files: `.planning/PROJECT.md`, `skills/owasp-security-audit/SKILL.md`, `references/owasp-urls.json`, `scripts/quick_scan.py`

---
*Stack research for: v1.2 Measured Audit Core*
*Researched: 2026-11-14*
