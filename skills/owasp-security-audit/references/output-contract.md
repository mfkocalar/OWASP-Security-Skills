# Findings output contract

This reference defines the machine-checkable output produced by an explicit OWASP security audit. The canonical interface is the findings report accepted by `scripts/validate_findings.py`; markdown reports are views rendered from that report, not a second source of truth.

## Validate a report

From an installed `owasp-security-audit` skill directory:

```bash
python3 -I scripts/validate_findings.py report.json
python3 -I scripts/validate_findings.py report.json --root /path/to/repository
python3 -I scripts/validate_findings.py report.json --format text
```

The default JSON diagnostic is a closed object with `valid`, `errors`, and `warnings`. Each diagnostic carries a stable code and JSON Pointer path. Diagnostics do not echo finding text, evidence quotes, or source bytes.

| Exit | Meaning |
|---|---|
| `0` | The report is structurally and semantically valid. Warnings may still be present. |
| `1` | The supplied report is invalid. |
| `2` | CLI usage, report I/O, evidence-root setup, or a shipped schema/resource is invalid. |

The CLI applies the findings envelope and coverage-ledger schemas before its OWASP, CWE, ledger, path, and optional evidence checks. Direct schema consumers must apply both independent schemas: validate the whole report with `assets/schemas/findings.schema.json`, then validate its `coverage` value with `assets/schemas/coverage-ledger.schema.json`, and only then run equivalent semantic checks. There is no cross-file `$ref` between the two schemas.

## Report envelope

| Field | Meaning |
|---|---|
| `schema_version` | Contract version; currently the integer `1`. |
| `target` | Nonblank identifier for the audited repository, component, or service. |
| `standards` | Nonempty map of standard family to the exact pinned edition. |
| `mode` | `full` for the declared target or `scoped` for an explicitly bounded subset. |
| `run_status` | `complete`, `partial`, or `incomplete`. Complete means every declared category is accounted for; it does not mean every category was reviewed or secure. |
| `run_reason` | Required for partial and incomplete runs, forbidden for complete runs. |
| `findings` | Zero or more confirmed, needs-validation, or rejected candidate records; each must be linked from a matching `candidate` coverage unit. |
| `coverage` | One unit for every category of every declared standard. |

A scoped run cannot be complete. A zero-finding report is valid only when it declares real scope and accounts for every category in that scope.

## Finding fields

Every finding has `id`, `status`, `title`, `file`, `line`, nonempty `cwe` and `owasp` citations, and a structured `refutation`. The `file` is repository-relative. `line` is a positive one-based integer or `null` for a missing control with no single source location.

The verdict branches mean:

- `confirmed` — visible evidence demonstrates the issue. It requires `severity`, `detection_confidence`, `severity_rationale`, `evidence`, `why_vulnerable`, a high-level `exploit_scenario`, `fix`, and a refutation that the candidate survived.
- `needs_validation` — the visible code is insufficient to confirm or reject the candidate. It has no severity and requires `potential_impact`, `open_question`, and an inconclusive refutation.
- `rejected` — the candidate was ruled out. It requires `rejection_reason`, `counter_evidence`, and a refuted outcome. Rejected candidates stay in the full audit record for traceability and must not be presented as vulnerabilities.

Severity and detection confidence are intentionally separate. `severity` measures demonstrated impact and exploitability. `detection_confidence` measures the strength of the available evidence. A severe hypothetical without sufficient evidence is `needs_validation`, not a high-severity confirmed finding.

## Coverage states

The ledger distinguishes reviewed work from unresolved and excluded work. It never uses `secure`, `pass`, or `clean` as a state.

| State | Meaning |
|---|---|
| `reviewed` | The stated invariant was reviewed over the listed paths and has an explicit result. |
| `candidate` | Reviewed scope produced one or more linked finding IDs. Every finding must appear in at least one candidate unit whose category and path match it. |
| `blocked` | Review could not continue; unresolved items or a reason code explain why. |
| `not_reviewed` | The category is in declared scope but has not been reviewed; the omission is explicit. |
| `out_of_scope` | The category is excluded from this run with an explicit reason. |
| `not_applicable` | The category does not apply to the target, with an explicit reason. |

The `complete` run status means the ledger contains exactly one unit for each declared category. It may coexist with explained `blocked`, `not_reviewed`, `out_of_scope`, or `not_applicable` units in full mode. Consumers must not translate category accounting into a security guarantee.

## Evidence-root rules

Lexical path safety applies even without `--root`: finding, evidence, counter-evidence, ledger, and reviewed paths must be safe repository-relative paths. Absolute paths, drive or UNC paths, backslashes, controls, empty components, `.` components, and `..` are rejected. A standalone `.` is allowed only as a ledger scope token.

With `--root`, the validator additionally opens evidence paths below that directory, component by component, without following symlinks. It accepts only bounded regular UTF-8 files. A confirmed evidence quote must be a verbatim substring of exactly the cited line. A counter-evidence pointer must name an existing line. The validator never prints the quote or source bytes in diagnostics.

## Benchmark projection

The Phase 12 benchmark intentionally consumes a smaller profile. For scoreable findings, its live fields are `file, line, cwe, owasp, status`. Project only `confirmed` and `needs_validation` findings, preserving both citation arrays and null lines. Never send `rejected` findings to the scorer; it rejects their status by design.

The projection is a compatibility view, not a second contract and not a filtering service supplied by this phase. A consumer that creates the projection owns the explicit status filter.

## Worked example

This abbreviated example shows one confirmed record. A real valid document also includes one coverage unit for every category of the declared standard.

```json
{
  "schema_version": 1,
  "target": "sample-service",
  "standards": {"top10_2025": "2025"},
  "mode": "full",
  "run_status": "complete",
  "findings": [
    {
      "id": "F-001",
      "status": "confirmed",
      "title": "Record ownership check is absent",
      "file": "src/view.py",
      "line": 7,
      "cwe": ["CWE-862"],
      "owasp": ["A01:2025"],
      "severity": "high",
      "detection_confidence": "high",
      "severity_rationale": "An authenticated user can read another account's record without an ownership check.",
      "evidence": {
        "file": "src/view.py",
        "line": 7,
        "quote": "return records[user_id]",
        "symbol": "view_record"
      },
      "why_vulnerable": "The lookup authorizes neither the requested record nor its owner.",
      "exploit_scenario": "An authenticated user could access another account's record.",
      "fix": "Authorize the record against the authenticated principal before returning it.",
      "refutation": {
        "attempts": ["Checked the route and caller for an ownership guard."],
        "outcome": "survived"
      }
    }
  ],
  "coverage": [
    {
      "unit_id": "U-001",
      "standard": "top10_2025",
      "category_id": "A01:2025",
      "status": "candidate",
      "paths": ["src"],
      "reviewed_paths": ["src/view.py"],
      "invariant": "Every record read is authorized.",
      "result": "One candidate remained after review.",
      "finding_ids": ["F-001"]
    }
  ]
}
```

The compact benchmark view of that finding is:

```json
{"file":"src/view.py","line":7,"cwe":["CWE-862"],"owasp":["A01:2025"],"status":"confirmed"}
```

## Machine-readable declarations

The sync guard compares this single declarations block bidirectionally with the shipped schemas. The `forbidden` and `required_any` entries are normalized views of each branch's `not` and `anyOf` required-property clauses.

<!-- output-contract-declarations:start -->
```json
{
  "contract_version": 1,
  "schemas": {
    "coverage-ledger.schema.json": {
      "#/definitions/coverage_unit/oneOf/0/forbidden": [],
      "#/definitions/coverage_unit/oneOf/0/properties/status/const": "reviewed",
      "#/definitions/coverage_unit/oneOf/0/required": ["invariant", "result", "reviewed_paths"],
      "#/definitions/coverage_unit/oneOf/0/required_any": [],
      "#/definitions/coverage_unit/oneOf/1/forbidden": [],
      "#/definitions/coverage_unit/oneOf/1/properties/status/const": "candidate",
      "#/definitions/coverage_unit/oneOf/1/required": ["finding_ids", "invariant", "result", "reviewed_paths"],
      "#/definitions/coverage_unit/oneOf/1/required_any": [],
      "#/definitions/coverage_unit/oneOf/2/forbidden": ["finding_ids", "invariant", "result", "reviewed_paths"],
      "#/definitions/coverage_unit/oneOf/2/properties/status/const": "blocked",
      "#/definitions/coverage_unit/oneOf/2/required": [],
      "#/definitions/coverage_unit/oneOf/2/required_any": [["reason_code"], ["unresolved"]],
      "#/definitions/coverage_unit/oneOf/3/forbidden": ["finding_ids", "invariant", "result", "reviewed_paths"],
      "#/definitions/coverage_unit/oneOf/3/properties/status/const": "not_reviewed",
      "#/definitions/coverage_unit/oneOf/3/required": [],
      "#/definitions/coverage_unit/oneOf/3/required_any": [["reason_code"], ["unresolved"]],
      "#/definitions/coverage_unit/oneOf/4/forbidden": ["finding_ids", "invariant", "result", "reviewed_paths"],
      "#/definitions/coverage_unit/oneOf/4/properties/status/const": "out_of_scope",
      "#/definitions/coverage_unit/oneOf/4/required": [],
      "#/definitions/coverage_unit/oneOf/4/required_any": [["reason_code"], ["unresolved"]],
      "#/definitions/coverage_unit/oneOf/5/forbidden": ["finding_ids", "invariant", "result", "reviewed_paths"],
      "#/definitions/coverage_unit/oneOf/5/properties/status/const": "not_applicable",
      "#/definitions/coverage_unit/oneOf/5/required": [],
      "#/definitions/coverage_unit/oneOf/5/required_any": [["reason_code"], ["unresolved"]],
      "#/definitions/coverage_unit/properties/status/enum": ["blocked", "candidate", "not_applicable", "not_reviewed", "out_of_scope", "reviewed"],
      "#/definitions/coverage_unit/required": ["category_id", "paths", "standard", "status", "unit_id"]
    },
    "findings.schema.json": {
      "#/allOf/0/else/required": ["run_reason"],
      "#/allOf/0/if/properties/run_status/const": "complete",
      "#/allOf/0/then/not/required": ["run_reason"],
      "#/allOf/1/not/properties/mode/const": "scoped",
      "#/allOf/1/not/properties/run_status/const": "complete",
      "#/allOf/1/not/required": ["mode", "run_status"],
      "#/definitions/counter_evidence/required": ["file", "line"],
      "#/definitions/evidence/required": ["file", "line", "quote"],
      "#/definitions/finding/oneOf/0/forbidden": ["counter_evidence", "open_question", "potential_impact", "rejection_reason"],
      "#/definitions/finding/oneOf/0/properties/refutation/properties/outcome/const": "survived",
      "#/definitions/finding/oneOf/0/properties/status/const": "confirmed",
      "#/definitions/finding/oneOf/0/required": ["detection_confidence", "evidence", "exploit_scenario", "fix", "severity", "severity_rationale", "why_vulnerable"],
      "#/definitions/finding/oneOf/1/forbidden": ["counter_evidence", "exploit_scenario", "fix", "rejection_reason", "severity", "severity_rationale", "why_vulnerable"],
      "#/definitions/finding/oneOf/1/properties/refutation/properties/outcome/const": "inconclusive",
      "#/definitions/finding/oneOf/1/properties/status/const": "needs_validation",
      "#/definitions/finding/oneOf/1/required": ["open_question", "potential_impact"],
      "#/definitions/finding/oneOf/2/forbidden": ["detection_confidence", "exploit_scenario", "fix", "open_question", "potential_impact", "severity", "severity_rationale", "why_vulnerable"],
      "#/definitions/finding/oneOf/2/properties/refutation/properties/outcome/const": "refuted",
      "#/definitions/finding/oneOf/2/properties/status/const": "rejected",
      "#/definitions/finding/oneOf/2/required": ["counter_evidence", "rejection_reason"],
      "#/definitions/finding/properties/detection_confidence/enum": ["high", "low", "medium"],
      "#/definitions/finding/properties/severity/enum": ["critical", "high", "low", "medium"],
      "#/definitions/finding/properties/status/enum": ["confirmed", "needs_validation", "rejected"],
      "#/definitions/finding/required": ["cwe", "file", "id", "line", "owasp", "refutation", "status", "title"],
      "#/definitions/refutation/properties/outcome/enum": ["inconclusive", "refuted", "survived"],
      "#/definitions/refutation/required": ["attempts", "outcome"],
      "#/properties/mode/enum": ["full", "scoped"],
      "#/properties/run_status/enum": ["complete", "incomplete", "partial"],
      "#/properties/schema_version/const": 1,
      "#/required": ["coverage", "findings", "mode", "run_status", "schema_version", "standards", "target"]
    }
  }
}
```
<!-- output-contract-declarations:end -->
