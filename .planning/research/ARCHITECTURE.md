# Architecture Research: v1.2 Measured Audit Core

**Domain:** Markdown-first Agent Skill (Claude Code plugin) gaining a verifiable output contract, a refutation step, and an in-repo accuracy benchmark
**Researched:** 2026-11-14
**Confidence:** HIGH on integration constraints (read from the repo and verified against the live Agent Skills spec and Claude Code plugin docs). MEDIUM on design choices (judgment calls, each with its rationale).

## Key Decisions (one-line each)

| Question | Decision |
|----------|----------|
| Where do schemas live? | `skills/owasp-security-audit/assets/schemas/` (the Agent Skills spec lists "schemas" under `assets/`). Ships with the skill, so a standalone skill copy still validates. |
| Where does the validator live? | `skills/owasp-security-audit/scripts/validate_findings.py`, next to `quick_scan.py`. The workflow runs it at report time, so it must ship inside the skill. |
| Where do fixtures, answer keys, and the scorer live? | Repo-root **`benchmark/`**, not inside the skill and not in `evals/` or `tests/` (reasons below). |
| Where does the contract prose go? | New `references/output-contract.md` and `references/refutation.md`. The existing 115-line report template moves to `references/report-template.md`. |
| How does SKILL.md stay under 500 lines? | Extract the report template (about -103 lines), add about 60 lines of new workflow. Result is about 375 lines. |
| Is the SKILL.md `description` changed? | No. That avoids a lockstep edit of `docs/SKILL-STRUCTURE.md`, which `check_edition_consistency.py` enforces byte for byte. |
| Does debt paydown precede the baseline? | Yes, but only the behaviour-changing subset. The baseline is pinned to a git SHA and staged with `git archive`, so the pin is reproducible. |

## Standard Architecture

### System Overview

```
 SHIPS WITH THE SKILL (installed, runs for every user)
┌──────────────────────────────────────────────────────────────────────────┐
│ skills/owasp-security-audit/                                             │
│                                                                          │
│  SKILL.md (workflow, ~375 lines)                                         │
│   1 scope -> 2 quick_scan -> 3 attacker read (+ledger) -> 4 evidence     │
│   -> 5 severity AND confidence -> 6 REFUTE (new) -> 7 emit -> 8 2nd pass │
│       │              │                    │            │                 │
│       ▼              ▼                    ▼            ▼                 │
│  references/     scripts/            references/   scripts/              │
│  top10, asvs...  quick_scan.py       refutation.md validate_findings.py  │
│  owasp-urls.json (leads, unchanged   output-       (stdlib, reads        │
│                   format)            contract.md   assets/schemas/ and   │
│                                      report-       owasp-urls.json)      │
│                                      template.md                         │
│                                                                          │
│  assets/schemas/  findings.schema.json  coverage-ledger.schema.json      │
│  assets/examples/ (UNCHANGED: 9 files, install.sh counts them)           │
└──────────────────────────────────────────────────────────────────────────┘
        │ emits (single document: findings[] + coverage[])
        ▼
   findings.json  --validate_findings.py-->  exit 0 / errors
        │                                  (also consumable by any external auditor/CI)
        │
 REPO-ONLY (maintainer tooling, may be present in the plugin cache but is never loaded)
┌──────────────────────────────────────────────────────────────────────────┐
│ benchmark/                                                               │
│  fixtures/  (neutral names, NO "VULNERABLE" markers, vulnerable + secure │
│              twins, dev/ and holdout/ splits)                            │
│  keys/      (answer keys, one JSON per fixture)                          │
│  score.py   (stdlib: P / R / FPR, per-arm, per-run, aggregate)           │
│  run_headless.sh (git archive <sha> -> staged plugin copy, no benchmark/)│
│  results/   (committed summaries only; raw transcripts gitignored)       │
│  README.md, RESULTS.md                                                   │
└──────────────────────────────────────────────────────────────────────────┘
        │ imports validator by path (one-way: benchmark -> skill, never the reverse)
        ▼
 scripts/ (repo guards, existing): lint_skill_md.py, check_edition_consistency.py,
 check_version_drift.py   (modified minimally; see "Existing checker impact")
```

### Component Responsibilities

| Component | Responsibility | New / Modified | Location |
|-----------|----------------|----------------|----------|
| `findings.schema.json` | Machine contract: envelope, finding record (status confirmed / needs_validation / rejected, severity separate from confidence, standard + code, evidence, refutation), `$ref` to the ledger schema | NEW | `skills/owasp-security-audit/assets/schemas/` |
| `coverage-ledger.schema.json` | Which units (file, route, manifest) were examined against which standard, with disposition and reason | NEW | same |
| `validate_findings.py` | Structural check (a small JSON-Schema subset interpreter run against the real schema files) plus semantic rules JSON Schema cannot express | NEW | `skills/owasp-security-audit/scripts/` |
| `output-contract.md` | Human narrative of the contract, field semantics, one worked example, the minimal profile | NEW | `references/` |
| `refutation.md` | The pre-report adversarial procedure, a fixed refutation checklist, how to record the outcome | NEW | `references/` |
| `report-template.md` | The existing step-6 markdown report template and worked IDOR finding, moved verbatim | NEW (moved content) | `references/` |
| `SKILL.md` | Workflow gains ledger initialisation, severity plus confidence, refute step, emit-and-validate step | MODIFIED | skill root |
| `quick_scan.py` | Debt fixes only (WR-04..06); output format unchanged so the benchmark can score it as an arm | MODIFIED (fixes only) | `scripts/` |
| `asvs.md` | V10/V17 enumeration (debt) | MODIFIED | `references/` |
| `benchmark/*` | Fixtures, answer keys, scorer, runner, results | NEW | repo root |
| `docs/SKILL-STRUCTURE.md` | Tree and rules updated for `assets/schemas/`, `references/*` additions, `scripts/validate_findings.py`, and the `benchmark/` carve-out. The frontmatter excerpt is not touched. | MODIFIED | `docs/` |
| `README.md`, `CONTRIBUTING.md`, `plugin.json` | Tree, usage, "how to run the benchmark", measured numbers, version 1.2.0 | MODIFIED | root |

## Recommended Project Structure

```
skills/owasp-security-audit/
├── SKILL.md                              # MODIFIED (about 375 lines)
├── assets/
│   ├── examples/                         # UNCHANGED (install.sh asserts exactly 9 files)
│   └── schemas/                          # NEW
│       ├── findings.schema.json
│       └── coverage-ledger.schema.json
├── references/
│   ├── (existing standard refs, owasp-urls.json)
│   ├── output-contract.md                # NEW
│   ├── refutation.md                     # NEW
│   └── report-template.md                # NEW (moved out of SKILL.md)
└── scripts/
    ├── quick_scan.py                     # fixes only
    └── validate_findings.py              # NEW

benchmark/                                # NEW, repo root, product file (ships publicly)
├── README.md                             # method, how to run, how to read results, limits
├── RESULTS.md                            # baseline vs v1.2, pinned SHAs, N runs, spread
├── fixtures/
│   ├── dev/fx01-orders-api/ ...          # tuned against while building the refutation step
│   └── holdout/fx07-.../ ...             # touched only for the final re-measure
├── keys/
│   ├── fx01-orders-api.json              # answer key (expected, decoys, accepted IDs)
│   └── key.schema.json                   # tiny schema for keys, checked by score.py --check-keys
├── prompts/
│   └── harness-wrapper.md                # identical wrapper for both arms (see "Scorer input: the minimal profile")
├── score.py                              # stdlib scorer + --check-keys self-check
├── run_headless.sh                       # stages a clean plugin copy, loops claude -p
└── results/
    ├── baseline-<sha7>.json              # committed summaries
    └── v1.2-<sha7>.json                  # raw transcripts: gitignored

scripts/                                  # existing repo guards (small edits only)
```

### Structure Rationale

- **Schemas in `assets/schemas/`, not `references/`.** The spec (agentskills.io/specification) puts "Data files (lookup tables, schemas)" under `assets/` and prose docs under `references/`. `references/` here is documented as read-only lookup docs (`docs/SKILL-STRUCTURE.md`). A schema is a static resource the validator loads and the agent copies the shape of. `lint_skill_md.py` only allows top-level `references`, `scripts` and `assets` inside a skill dir, and a nested `assets/schemas/` passes it. Do not put schemas in `assets/examples/`: `install.sh` counts exactly 9 files there.
- **Validator inside the skill, scorer outside.** `validate_findings.py` is invoked by the audit workflow on the user's machine, so it must survive a standalone skill copy (`install.sh`, `~/.claude/skills/`), where only the skill dir ships. It locates its schemas through its own path (`Path(__file__).resolve().parent.parent / "assets" / "schemas"`). The scorer is maintainer tooling that no end user needs at audit time.
- **Fixtures are NOT inside the skill.** Four reasons:
  1. **Contamination.** An eval agent with the skill loaded can read anything under the skill dir. Answer keys beside the skill would let the model under test read the answers.
  2. **Misidentification.** `assets/examples/` holds labelled teaching pairs (`# VULNERABLE:` / `# SECURE:` markers) that the skill's own docs point the agent at. Fixtures must be unlabelled, or detection is trivially leaked. Co-locating the two invites the agent to treat fixtures as fix templates, and invites contributors to "tidy" the markers in.
  3. **Install weight.** Every standalone user would copy benchmark data they never use.
  4. **Lint and guard coupling.** A `benchmark/` dir inside the skill would fail `allowed-bundled-dirs`, and extending that allow-list weakens the guard for no gain.
- **Not `tests/`, not `evals/`.** Claude Code has a native plugin eval feature: `claude plugin eval` treats `<plugin>/evals/` as its default eval directory and writes `evals/results/<timestamp>/` there. Each case is a subdirectory with `prompt.md` or `case.yaml` plus graders. skill-creator also uses its own `evals/evals.json`. Our benchmark is a different artifact (answer-key P/R/FPR, not per-case pass/fail graders). Naming it `evals/` would collide with a first-party tool users of a public plugin may run. `benchmark/` is unambiguous and leaves `evals/` free for a v2 native activation suite (the deferred half of EVAL-01). The runner never lets `claude plugin eval` and `score.py` write to the same directory.
- **Plugin install copies the whole repo.** The marketplace source is the repo itself, so `benchmark/` will sit in the plugin cache. It is never loaded as a component (only `skills/` is scanned), and the benefit is transparency: any user can reproduce the numbers. The contamination concern is therefore about the harness staging, not about install (see "Benchmark flow").
- **Everything shipped is "product".** `benchmark/` is tracked and public, like `scripts/`. `.planning/` and `.claude/` stay excluded.

## Architectural Patterns

### Pattern 1: One envelope, two schemas, schema files as the single source of truth

**What:** The audit emits one JSON document `{schema_version, target, standards[], findings[], coverage[]}`. `findings.schema.json` defines the envelope and `findings[]`; its `coverage` property is a `$ref` to the sibling `coverage-ledger.schema.json`. Interop consumers (CI, other auditors) use the schema files directly. Our validator interprets the same files.

**Why one document:** one artifact to hand over, one validate call, and cross-record rules become possible (every `finding.file` must appear in the ledger; a ledger unit marked `examined` with a finding must reference it).

**Design constraints that matter for the roadmap:**
- `status` is an enum `confirmed | needs_validation | rejected`. `severity` (critical/high/medium/low) and `confidence` (high/medium/low) are separate fields. A `rejected` finding may carry `severity: null`.
- Standard citations are structured `{standard, code}` pairs (for example `{"standard": "top10-2025", "code": "A01"}`), not free text. `owasp-urls.json` is keyed by bare codes (`A01`, `API1:2023`, `LLM01:2026`, `K03`, `ASI01`, `MASWE-0001`) with an `edition` field, so the pair is needed to disambiguate. ASVS is not enumerated in the map, so ASVS codes validate by pattern `^v5\.0\.0-\d+\.\d+\.\d+$`.
- `evidence` is `{file, line, quote}`. The quote is verbatim.
- `refutation` is `{attempts[], outcome}`. `confirmed` requires `outcome: survived` and at least one recorded attempt. `rejected` requires a `reason`. `needs_validation` requires a `needs` string naming what context is missing. This feeds the existing "Not covered / needs more context" convention and replaces the `[?]` marker with something scorable.
- Field names `file`, `line`, `status`, and the code field are a **stability contract**: the scorer's minimal profile (see "Scorer input: the minimal profile") is a strict subset of the schema so the baseline (no schema) and v1.2 are scored by the same code.

### Pattern 2: Stdlib "schema subset interpreter" plus semantic layer

**What:** `jsonschema` is not stdlib and the repo forbids new dependencies. The validator implements the small subset of JSON Schema the two files actually use (`type`, `required`, `properties`, `additionalProperties`, `enum`, `pattern`, `items`, `minLength`, `minItems`, `minimum`, `$ref`/`$defs` to the same file or a sibling file, `oneOf`/`if-then` only if truly needed). It then runs semantic checks the schema cannot express.

**Semantic checks (this is where the "verifiable" claim comes from):**
1. Every `{standard, code}` resolves in `references/owasp-urls.json` (or the ASVS pattern). Unknown code is an error, so a fabricated ID fails.
2. Status-conditional requirements (see Pattern 1).
3. Cross-references: finding files appear in the ledger.
4. **Optional `--root <dir>`:** `evidence.quote` must be a substring of the cited file within a few lines of `line`. This is a cheap, deterministic hallucination guard.
5. Duplicate-finding guard (same file, line, code).

**When:** Always. Keep the interpreter under about 150 lines and unsupported keywords raise "schema uses unsupported keyword X" so schema and validator cannot drift silently. Ship validator test vectors (valid and invalid documents) beside the benchmark so contributors editing the schema get an immediate failure when the interpreter does not understand it.

**Output convention:** match the repo's existing guards: JSON to stdout by default, `--format text` for humans, exit 0/1, exit 2 for usage or not-found, stdlib only.

### Pattern 3: Refutation as a recorded step, not a vibe

**What:** After step 5 and before emission, every candidate is put through a fixed checklist stored in `references/refutation.md` (reachability from an untrusted entry point, sanitizer or framework default upstream, test-only or dead code, control enforced elsewhere such as gateway or middleware, precondition realism, evidence quote verified by re-reading the file). The attempts and outcome are written into the `refutation` object. Survivors become `confirmed` (or `needs_validation` when the disproof depends on unseen context); refuted ones become `rejected` with the reason and are **kept in the document**, not deleted.

**Why keep rejected records:** it makes the step measurable. The scorer can compute how many rejected items were true positives (harmful refutation) versus decoys (useful refutation). Without this the re-measurement can only say "precision went up" and cannot say why.

**Single-agent honesty:** refutation by the same model in the same context is weakly independent. It is specified to work single-agent (Claude Code, Copilot, Codex). Where subagents exist the existing step-4 subagent idea can run the checklist as a fresh-context pass, as an optional enhancement, never as a requirement. The measured result, not the design, decides whether the step earns its tokens.

### Pattern 4: JSON is the source of truth; the markdown report is a rendering

**What:** Step 7 emits the JSON document first, then renders the markdown report from `confirmed` findings (with `needs_validation` in a distinct section and `rejected` summarised in an appendix or in "Not covered"). The report template is unchanged in substance, only relocated. No renderer script is built in v1.2 (the model renders; a script renderer is a defer candidate).

**Delivery of the JSON:** interactive default is a fenced `json` block appended to the report, plus a file when the user names a path. The benchmark runner always supplies a path. Writing a file into the user's repo unsolicited conflicts with the stateless "no persistent audit history" constraint, so do not make file output the default. **Flag for the roadmap discussion:** this is an open product decision (see Gaps).

## Data Flow

### Audit flow after v1.2

```
user request
   ↓
[1 scope] ── init coverage ledger (units = files/routes/manifests in scope)
   ↓
[2 quick_scan.py] ── leads (unchanged JSON shape; dispositioned later, never trusted)
   ↓
[3 attacker read] ── per unit: mark ledger examined / skipped(reason) / not_applicable
   ↓
[4 evidence] ──> candidate records (file, line, quote, why-vulnerable)
   ↓
[5 severity + confidence] ── separate fields, severity keeps the <who, gain, precondition> rationale
   ↓
[6 refute] ── references/refutation.md checklist per candidate ──> status + refutation{}
   ↓
[7 emit] ── findings.json (+ coverage[]) ; render markdown report from it
   ↓
[8 second pass] ── scripts/validate_findings.py [--root target] ; fix until exit 0
   ↓
report (human)  +  findings.json (machine)
```

### Benchmark flow

```
benchmark/fixtures/<split>/<case>/   (unlabelled code, vulnerable + secure twin regions)
   │  run_headless.sh --skill-rev <sha> --arm {baseline|core} --runs N
   │    1. git archive <sha> | tar -x into a temp plugin dir, EXCLUDING benchmark/, .planning/, .claude/
   │    2. copy ONLY the fixture dir into a temp workspace (no keys, no neighbours)
   │    3. claude -p "<harness-wrapper + 'audit this directory'>" with that plugin dir loaded
   │    4. collect findings.json (or the appended JSON tail) + record: sha, model, date, run index
   ▼
benchmark/results/raw/ (gitignored)  ──>  score.py  ──>  keys/<case>.json
   │                                         │
   │                          match by (file, line window, accepted codes)
   ▼                                         ▼
 per-run TP/FN/FP (status=confirmed), plus needs_validation and rejected buckets
   ▼
 aggregate across runs: mean, min-max spread -> results/<name>.json -> RESULTS.md
```

### Answer-key shape (decisions, not a full spec)

- `expected[]`: `{id, file, lines:[start,end], accept:[codes...], kind: "present"|"absent_control"}`. `accept` is a list because OWASP remaps are topic-based, not 1:1 (repo decision), so a correct finding may legitimately land on more than one valid code. `absent_control` entries (no rate limit, no ownership check) match by file plus accepted code, because they have no failing line.
- `decoys[]`: regions in the secure twin that a careless auditor flags. Any `confirmed` finding inside a decoy region is a false positive, which is how FPR is computed.
- Codes in keys are checked by `score.py --check-keys` against `owasp-urls.json` (stale or invented IDs in keys fail fast).
- Matching must be deterministic and documented. Tolerance is a fixed line window, not fuzzy text.

### Scorer input: the minimal profile

`score.py` reads `findings[]` entries with only `file`, `line` (int or null), the code, and optional `status` (missing means `confirmed`). The baseline skill does not know the v1.2 schema, so the harness wrapper (identical text in both arms) asks for the minimal JSON list after the report. In the v1.2 arm the skill's own full document is read and reduced to the same profile. This is the only way to score two different output generations with one scorer.

Optional free arm: `score.py` can also score `quick_scan.py` JSON output directly (it already has file, line, standard). It is deterministic and CI-friendly, and shows lead precision before and after the WR-04..06 fixes at no model cost.

## Existing Checker Impact

| Checker | Affected? | Detail and required action |
|---------|-----------|----------------------------|
| `lint_skill_md.py` | Yes, indirectly | Body must stay at 500 lines or fewer. The check returns `passed=False` over 500 and makes the exit code 1, so it is effectively a hard gate even though the message says "advisory". `allowed-bundled-dirs` only inspects top-level skill subdirs, so `assets/schemas/` is fine. A `benchmark/` dir under a skill would fail it, which is another reason it is repo-level. It finds `SKILL.md` by `rglob`, so no fixture may be named `SKILL.md`. Keep prompt-injection fixtures as `.txt`/`.md` with other names. No code change. |
| `check_edition_consistency.py` | Yes, by exposure | `_scan_paths` uses `git ls-files` and applies the stale-pattern denylist to **every tracked text file**, including fixtures, keys, benchmark docs and results. Denylist hits include any literal `4.0.3` (a dependency pin in a supply-chain fixture's `package.json` such as `lodash 4.0.3` would trip it), `LLM\d\d:2025`, `LLM ... 2025`, `A04 Insecure Design` and `Vulnerable and Outdated`. Fixture authors must avoid those strings, and keys and results must use the current edition codes. If a fixture legitimately needs one, add a path-scoped `ALLOW` entry with a reason (the checker supports `kind="file"`), never a global exemption. This exposure is also a benefit: stale IDs in answer keys get caught. The mirror check (SKILL.md description equals the `docs/SKILL-STRUCTURE.md` line, byte for byte) only matters if the description changes, and the recommendation is not to change it. If it must change (to advertise structured findings), update the mirror in the same commit and re-run. `SELF` and `SKIP_DIRS` need no change. Keep `.planning` and `.claude` in SKIP_DIRS. |
| `check_version_drift.py` | Yes | Bump `plugin.json` to 1.2.0 and the README badge or version label in the same commit. Benchmark docs must not carry stray "Version:" labels. |
| `quick_scan.py` (as a tool) | No behaviour change beyond debt | The benchmark lives outside any directory users scan. It is not in `SKIP_DIRS`; deliberately vulnerable fixtures are only scanned if someone points the scanner at the repo root. Document that in `benchmark/README.md`; do not add a skip rule, which would hide the fixtures from the scanner arm. |
| `install.sh` | No | It asserts 9 files in `assets/examples/`. Nothing may be added there. |
| `claude plugin validate` | Re-run | Re-run once after adding `assets/schemas/` and `benchmark/` to confirm no new warnings. Do not name any directory `bin/`, which Claude Code adds to PATH. |

## SKILL.md Line Budget

Current body is 418 lines (lint counts body lines after the frontmatter) against a 500 limit, so headroom is only 82 lines and the new material would not fit without extraction.

| Change | Lines |
|--------|-------|
| Extract step 6 report template and worked finding to `references/report-template.md`, leave a 10-12 line pointer plus the "what the report must contain" bullets | about -103 |
| Step 1 addition: initialise the coverage ledger | +4 |
| Step 3 addition: ledger disposition per unit | +4 |
| Step 5 reworded: severity AND confidence, separate | +6 |
| New step 6: refute each candidate (pointer to `references/refutation.md`, 6-8 line summary of the checklist headings) | +14 |
| Step 7 (emit findings.json, render report from it) | +10 |
| Step 8 second pass: add the validate command, fold the duplicated rubric items | +3 |
| Reference index and scripts section entries for the 3 new references, 2 schemas, validator | +12 |
| **Net** | **about -50, so about 368 body lines** |

Rules for the edit:
- The existing second-pass rubric (current step 7) already duplicates several severity and evidence rules. Fold, do not append.
- The report-template move is a **verbatim move**, not a rewrite ("preserve value"). Verify by diffing the moved block.
- Keep file references one level deep from SKILL.md (spec guidance): SKILL.md links `references/refutation.md`, and `refutation.md` must not itself route onward through further references.
- Internal numbering shifts by one from step 6 onward. Grep the repo for "Step 6", "step 7", "Second pass" before renumbering (README, CONTRIBUTING, `secure-coding-practices` if it cross-references).
- Script paths follow the existing convention, relative to the skill root (`python scripts/validate_findings.py findings.json`), matching the spec's "relative paths from the skill root".
- Leave the `description` frontmatter unchanged. It is 1024-char-capped, mirrored byte-for-byte in `docs/SKILL-STRUCTURE.md`, and its activation role does not need to advertise the output format.

## Build Order (with dependency reasoning)

```
P1 Debt paydown (behavioural subset first) ─────────────┐
                                                        ▼ freeze SHA = BASELINE-SHA
P2 Benchmark harness: fixtures, keys, scorer, runner ──> P3 Baseline run (N runs, on BASELINE-SHA)
                                                        │
P4 Contract: schemas + validator + vectors (no SKILL.md change; buildable in parallel with P2/P3)
                                                        ▼
P5 Skill integration: SKILL.md refactor + ledger + refute step + docs/mirror/README
                                                        ▼
P6 Re-measure on holdout + dev, record RESULTS.md, README claims, bump 1.2.0, release
```

**P1: Debt paydown before the baseline run (answering the ordering question).** Yes: do the fixes that change what the skill does *before* the baseline is measured, otherwise the baseline measures bugs the milestone itself removes and then credits the audit core with the delta.
- Behaviour-changing, must precede the baseline: `quick_scan.py` WR-04 (`llm-exec-on-output` word boundary, a direct false-positive source), WR-05 (literal invisible characters in `INVISIBLE_RE`), WR-06 (`strip_invisible` corrupting text); ASVS V10/V17 enumeration (changes what `asvs.md` contains); SKILL.md ASVS "read end-to-end" guidance WR-02 (an instruction change, and the enumeration makes `asvs.md` larger, which makes end-to-end reading worse).
- Not behaviour-changing, may ride along or come later but belong here for tidiness: CC BY-SA notice (WR-03), wording nits.
- Treat the fixed tree as the treatment-free control: baseline = "v1.1 plus bug fixes", core = "baseline plus contract plus refutation". Record `BASELINE-SHA` in `RESULTS.md`.
- Exit gate: all three guards pass (`lint_skill_md.py skills`, `check_edition_consistency.py`, `check_version_drift.py`).

**P2 and P3: harness, then baseline.** The harness build (fixtures, keys, scorer, runner) has no dependency on P1 and can be developed in parallel; only the baseline *run* depends on P1. Because the runner stages from `git archive <sha>`, the baseline can be run at any later time on exactly the frozen SHA, so later P4/P5 commits cannot leak into it. Build the scorer against synthetic inputs first (empty findings must score recall 0; the answer key echoed back must score recall 1 and FP 0) so the scorer is validated before it is used to judge a model. Fix the fixture split and answer keys **before** any model run and do not edit keys afterwards to match outputs.

**P4: Contract (schemas, validator, vectors).** Depends only on `owasp-urls.json` and the decisions in Pattern 1. Adding files to `assets/schemas/` and `scripts/` does not change skill behaviour until SKILL.md references them, so it does not contaminate the baseline even if it lands first. It must come before P5 because SKILL.md's emit step points at the validator, and before the v1.2 re-measure so the scorer's minimal profile can be checked as a subset of the schema (one test: every minimal-profile field exists in `findings.schema.json`).

**P5: Skill integration.** Depends on P4 (validator and schemas exist) and on P3 (so the refutation checklist is informed by baseline error analysis: which false positives dominate). Tune the refutation step against `dev/` fixtures only.

**P6: Re-measure.** Same harness, same N, same model, same wrapper, new SHA, run on `dev/` and on `holdout/`. Claim an improvement only if the delta exceeds the run-to-run spread observed in the baseline. Record negative or null results honestly in `RESULTS.md`. README cites only recorded numbers.

**Research flags for phases:**
- P2: needs the most design care (fixture realism and answer-key matching rules); fixture quality is the single largest risk to the milestone's credibility. Decide the fixture count against run cost before writing any.
- P4: standard patterns, low risk. The stdlib subset-interpreter is the only non-obvious piece.
- P5: moderate. Prompt wording of the refutation checklist is empirical; expect iteration against `dev/`.
- P6: depends on variance observed in P3. Phase-specific research on run count and statistical claims is warranted.

## Anti-Patterns

### Anti-Pattern 1: Fixtures inside the skill directory
**What people do:** put vulnerable test inputs and keys in `assets/` or `references/` "because that is where examples live".
**Why it's wrong:** the model under test can read its own answer key; labelled and unlabelled code mix; every installer carries the weight.
**Do this instead:** repo-level `benchmark/`, and stage a key-free copy for each run.

### Anti-Pattern 2: Labelled fixtures
**What people do:** copy the `# VULNERABLE:` comment convention into fixtures because the repo's conventions say to.
**Why it's wrong:** it turns detection into reading comments; recall is meaningless. The repo convention in `CLAUDE.md` is for teaching examples, not measurement inputs.
**Do this instead:** neutral case names (`fx01-orders-api`), no vulnerability-describing filenames or comments, realistic surrounding code, with the answer only in `keys/`.

### Anti-Pattern 3: Re-baselining after the fact
**What people do:** run the baseline from the working tree after later edits, or adjust answer keys once outputs are seen.
**Why it's wrong:** the comparison stops measuring the change.
**Do this instead:** pin to a SHA via `git archive`, freeze keys and split before running, record SHA, model, date, run count in each result file.

### Anti-Pattern 4: Hand-rolled schema dialect that silently diverges
**What people do:** a validator with hard-coded field checks while the `.schema.json` rots as documentation.
**Why it's wrong:** external consumers trust the schema, the validator accepts something else.
**Do this instead:** the validator interprets the shipped schema files and fails on unsupported keywords; semantic rules are the only hard-coded part.

### Anti-Pattern 5: Treating "rejected" as deletion
**What people do:** drop refuted candidates silently.
**Why it's wrong:** removes the only way to measure whether refutation helps or hurts.
**Do this instead:** keep `rejected` records with reasons in the document, excluded from the report body.

### Anti-Pattern 6: Making the refutation step require subagents
**Why it's wrong:** violates the single-agent constraint for Copilot and Codex and the stated scope.
**Do this instead:** checklist-based in-context step, subagent pass optional.

## Scaling Considerations (benchmark scale, not user scale)

| Concern | At about 6-8 fixtures | At about 20 fixtures | At 50+ |
|---------|----------------------|----------------------|--------|
| Run cost | N runs × 2 arms × 8 cases is manageable by hand or `claude -p` loop | Needs the runner loop and cost cap | Consider native `claude plugin eval` for activation only; keep this scorer for accuracy |
| Statistical power | Wide spread; claim only large deltas, report min-max not just mean | Per-category rates become meaningful | Per-standard breakdowns |
| Key maintenance | Hand-written keys | `--check-keys` becomes essential | Key schema validation in CI |

**First bottleneck:** model nondeterminism against a small fixture set. Mitigation: at least 3 runs per case per arm, report spread, never a single-run delta.
**Second bottleneck:** answer-key ambiguity (multiple valid OWASP codes, absent-control matching). Mitigation: `accept[]` lists and file-level matching for absent controls, documented in `benchmark/README.md`.

## Integration Points

### External services

| Service | Integration | Notes |
|---------|-------------|-------|
| `claude -p` headless | `run_headless.sh` stages a clean plugin dir and workspace per run | Needs user auth; no API key stored in the repo. The runner must not echo environment. |
| Native `claude plugin eval` | Not used for accuracy scoring | It grades pass/fail per case and reserves `evals/`. Possible later use for the activation suite (v2). |
| Other auditors (external) | Consume `findings.schema.json` directly | The schema is the product surface for the "identity decision" (knowledge/mapping layer others consume). |

### Internal boundaries

| Boundary | Communication | Notes |
|----------|---------------|-------|
| SKILL.md to validator | CLI, JSON on stdout, exit code | Same shape as `quick_scan.py` and the three guards |
| Validator to `owasp-urls.json` | File read by sibling path | The map becomes the closed set of valid codes, so appending entries (existing SKILL.md rule) extends validity |
| Scorer to validator | Import by file path, one-way | Invalid documents score as "invalid run", not as zero findings |
| Scorer to keys | `keys/*.json`, checked by `--check-keys` | |
| Benchmark to skill | Never read at audit time | Enforced by stage-without-benchmark in the runner |
| `quick_scan.py` to schema | None | Output format frozen. Leads are dispositioned in the ledger, not converted to findings |

## Public Release Implications

- **Ships publicly (product files):** `assets/schemas/*`, `scripts/validate_findings.py`, the three new references, the SKILL.md changes, `benchmark/` (fixtures, keys, scorer, runner, summarised results, README, RESULTS.md), README, CONTRIBUTING, `docs/SKILL-STRUCTURE.md`, version bump. **Never ships:** `.planning/`, `.claude/`. The v1.0 release used a squashed content-only branch (read-tree, `.planning/` and `.claude/` stripped), so the release checklist must list `benchmark/` explicitly. If it is missed it silently disappears from the public tree, and README citations of benchmark numbers would then point at nothing.
- **Raw run transcripts stay local (gitignored).** `claude -p` output embeds absolute home paths, usernames and tool output. Commit only the scored summary JSON and RESULTS.md. Add `benchmark/results/raw/` to `.gitignore`.
- **Fixture content and public tooling.** Deliberately vulnerable code in a public repo can trip secret scanning and push protection. Follow the existing example-secret placeholder convention in `CONTRIBUTING.md` (obviously fake, self-labelling, structurally non-valid). Do not embed real-looking provider key formats.
- **Fixture licensing.** Fixtures should be written in-repo (MIT), not copied from OWASP WebGoat, Juice Shop or similar (differing licences) and not from CC BY-SA OWASP text. This is consistent with the open CC BY-SA notice item (WR-03), which should be resolved before the benchmark lands so the licensing story is coherent.
- **README claims.** Only numbers recorded in `RESULTS.md` with the SHAs, model and run count may be cited, and the "What this is NOT" disclosure must be extended to state that the benchmark is small and not a general accuracy guarantee.
- **Plugin cache.** The benchmark will exist in users' plugin cache. Harmless (never loaded), and it lets users reproduce.

## Sources

- Repo (read directly, HIGH): `skills/owasp-security-audit/SKILL.md`, `docs/SKILL-STRUCTURE.md`, `.planning/PROJECT.md`, `scripts/lint_skill_md.py`, `scripts/check_edition_consistency.py`, `scripts/check_version_drift.py`, `skills/owasp-security-audit/scripts/quick_scan.py`, `skills/owasp-security-audit/references/owasp-urls.json`, `.gitignore`, `install.sh`, `.claude-plugin/*.json`. Guards run at research time: lint passes (body 418 lines), edition consistency passes.
- Agent Skills specification: https://agentskills.io/specification (HIGH; `assets/` includes schemas; any extra dirs allowed by spec; SKILL.md under 500 lines; one-level-deep references; relative paths from skill root)
- Claude Code plugin manifest reference: https://code.claude.com/docs/en/plugins-reference (HIGH; standard layout, `bin/` is PATH-special, `experimental.evals` key, only `skills/` etc. loaded as components)
- Claude Code plugin evals: https://code.claude.com/docs/en/plugin-evals.md (HIGH; `evals/` is the default eval directory, case = dir with `prompt.md` or `case.yaml`, `results/` written inside it, `--eval-dir` override; skill-creator uses separate `evals/evals.json`)
- Judgment (MEDIUM): directory naming, envelope design, build order, and the claim that plugin install copies the full repo (inferred from the marketplace source being the repo root; not tested here).

## Gaps to Address

- **Output delivery default** (inline block versus file versus both): open product decision touching the stateless-review constraint. Resolve in phase discussion for P5.
- **Fixture count and run count:** need a cost estimate for headless runs before fixing N. Decide in P2 planning.
- **Native eval interop:** whether to later express the activation half as a `claude plugin eval` suite under `evals/` (v2), and whether `claude plugin validate` warns on unknown root dirs. Test once when `benchmark/` is added.
- **Exact schema field list:** this document fixes the constraints (status enum, separate severity and confidence, structured codes, refutation object, the minimal-profile subset), not the final field names. Settle them in P4 and then freeze the four scorer-facing names.

---
*Architecture research for: v1.2 Measured Audit Core (OWASP Security Skills)*
*Researched: 2026-11-14*
