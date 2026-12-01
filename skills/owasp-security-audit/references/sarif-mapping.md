# SARIF 2.1.0 mapping

This document is a field-by-field disposition for consumers that may later export a validated findings report as SARIF 2.1.0. It is documentation only: Phase 13 provides no converter, no native SARIF output mode, and no promise that an arbitrary SARIF file can be converted back to the full audit contract.

The authority is the [OASIS SARIF 2.1.0 standard](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html). The contract remains canonical. A SARIF consumer must first validate the report and coverage ledger, then preserve the verdict distinctions below.

## Verdict disposition

| Contract verdict | SARIF disposition |
|---|---|
| `confirmed` | Emit a result with `kind: fail`. Map critical/high to `level: error`, medium to `level: warning`, and low to `level: note`; also preserve the exact source value in `properties.exact_severity`. |
| `needs_validation` | If exported as a result, use `kind: review` and `level: none`. It is an open question, not a demonstrated failure. Do not synthesize severity. |
| `rejected` | Keep it in the canonical report. By default omit it from SARIF results. If traceability requires a result-shaped record, use `kind: notApplicable` and `level: none`, preserving the rejection and counter-evidence in properties/related locations. Never present it as a failure. |

`artifactLocation.uri` carries a URI-encoded repository-relative path. When `line` is known, `region.startLine` carries its positive one-based value. When `line` is `null`, omit the region entirely; do not invent line 1 or 0.

## Complete field mapping

The mapping keys below are generated from the shipped schemas by the offline completeness test. Each key occurs exactly once.

| Contract field | SARIF 2.1.0 destination | Disposition |
|---|---|---|
| `report.schema_version` | [`run.properties`](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html#def_propertybag) `.contract_schema_version` | Preserve the integer contract version. |
| `report.target` | [`run.automationDetails.id`](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html#def_runautomationdetails) or `run.properties.target` | Use a stable target identifier; do not expose an absolute local path. |
| `report.standards` | `run.properties.standards` | Preserve the declared family-to-edition map. Do not invent SARIF taxonomies. |
| `report.mode` | `run.properties.audit_mode` | Preserve `full` or `scoped`. |
| `report.run_status` | [`invocation.properties`](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html#def_invocation) `.audit_run_status` | Preserve complete/partial/incomplete independently of SARIF execution success. |
| `report.run_reason` | `invocation.properties.audit_run_reason` | Omit only when absent from a complete report. |
| `report.findings` | [`run.results`](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html#def_result) | Materialize confirmed and, when desired, review results; retain rejected records canonically. |
| `report.coverage` | `run.properties.coverage` | Preserve the ledger as a property array; SARIF result absence is not coverage evidence. |
| `finding.id` | `result.properties.contract_finding_id` | Preserve the report-local identifier; `result.guid` may be added only if a stable GUID is actually generated. |
| `finding.status` | [`result.kind`](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html#def_result) plus `result.properties.contract_status` | Apply the verdict table and preserve the exact contract status. |
| `finding.title` | [`result.message.text`](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html#def_message) | Use the concise finding title as the user-facing message. |
| `finding.file` | `result.locations[0].physicalLocation.artifactLocation.uri` | URI-encode the repository-relative path; never export the validation root. |
| `finding.line` | `result.locations[0].physicalLocation.region.startLine` | Emit only for a positive line; omit `region` when null. |
| `finding.cwe` | `result.properties.cwe` | Preserve the identifier array. Use `taxa` only when the SARIF run supplies a real CWE taxonomy. |
| `finding.owasp` | `result.properties.owasp` | Preserve exact versioned identifiers. Use `taxa` only with a real matching OWASP taxonomy. |
| `finding.severity` | [`result.level`](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html#def_result) and `result.properties.exact_severity` | Map the display level for confirmed results and retain the exact four-level value in properties. |
| `finding.detection_confidence` | `result.properties.detection_confidence` | Preserve evidence strength separately from severity. |
| `finding.severity_rationale` | `result.properties.severity_rationale` | Preserve the demonstrated impact/precondition rationale. |
| `finding.evidence` | `result.properties.evidence` and the primary location | Preserve the structured evidence object; its file/line also drive the primary location. |
| `finding.evidence.file` | `result.locations[0].physicalLocation.artifactLocation.uri` | Must agree with `finding.file`; encode as a repository-relative URI. |
| `finding.evidence.line` | `result.locations[0].physicalLocation.region.startLine` | Must agree with a non-null finding line; otherwise it is the concrete support location. |
| `finding.evidence.quote` | `result.properties.evidence_quote` | Preserve the verified line substring as data; do not turn it into executable markup. |
| `finding.evidence.symbol` | `result.locations[0].logicalLocations[0].name` | Emit only when present and meaningful as a source symbol. |
| `finding.why_vulnerable` | `result.properties.why_vulnerable` | Preserve the static control rationale. |
| `finding.exploit_scenario` | `result.properties.impact_scenario` | Preserve the high-level impact description; it is not an executable reproduction. |
| `finding.fix` | `result.properties.remediation` | Keep prose remediation in properties. Use SARIF `fixes` only when real artifact edits and replacements exist. |
| `finding.potential_impact` | `result.properties.potential_impact` | Preserve on `kind: review`; do not convert it to confirmed severity. |
| `finding.open_question` | `result.properties.open_question` | Preserve the unresolved question on review results. |
| `finding.rejection_reason` | `result.properties.rejection_reason` | Preserve only for the optional not-applicable trace record or in canonical side data. |
| `finding.counter_evidence` | [`result.relatedLocations`](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html#def_location) | Represent the structured pointer as a related location, not the primary failure location. |
| `finding.counter_evidence.file` | `result.relatedLocations[].physicalLocation.artifactLocation.uri` | URI-encode the repository-relative counter-evidence path. |
| `finding.counter_evidence.line` | `result.relatedLocations[].physicalLocation.region.startLine` | Preserve the positive one-based line. |
| `finding.refutation` | `result.properties.refutation` | Preserve the structured attempts/outcome object. |
| `finding.refutation.attempts` | `result.properties.refutation_attempts` | Preserve the nonempty attempt descriptions in order. |
| `finding.refutation.outcome` | `result.properties.refutation_outcome` | Preserve survived/inconclusive/refuted exactly; it informs, but does not replace, `kind`. |
| `coverage.unit_id` | `run.properties.coverage[].unit_id` | Preserve the ledger-local identifier. |
| `coverage.standard` | `run.properties.coverage[].standard` | Preserve the declared standard family. |
| `coverage.category_id` | `run.properties.coverage[].category_id` | Preserve the exact category/chapter identifier. |
| `coverage.surface` | `run.properties.coverage[].surface` | Preserve when present. |
| `coverage.status` | `run.properties.coverage[].status` | Preserve the six-state value; never translate it to pass/clean. |
| `coverage.paths` | `run.properties.coverage[].paths` | Preserve repository-relative scope paths. |
| `coverage.reviewed_paths` | `run.properties.coverage[].reviewed_paths` | Preserve concrete reviewed paths for reviewed/candidate units. |
| `coverage.invariant` | `run.properties.coverage[].invariant` | Preserve the control statement that was evaluated. |
| `coverage.result` | `run.properties.coverage[].result` | Preserve the review result without treating it as a SARIF result level. |
| `coverage.finding_ids` | `run.properties.coverage[].finding_ids` | Preserve links to contract finding IDs. |
| `coverage.unresolved` | `run.properties.coverage[].unresolved` | Preserve unresolved work for blocked/not-reviewed/excluded units. |
| `coverage.reason_code` | `run.properties.coverage[].reason_code` | Preserve the explicit exclusion or blocking reason. |

## Export cautions

- SARIF URI fields require proper URI encoding; string concatenation is not sufficient.
- Do not create `taxa` references unless the run contains a matching `taxonomies` component with valid taxon IDs.
- Do not synthesize `fixes` from prose. A SARIF fix describes concrete artifact changes and replacements.
- Do not collapse `severity` and `detection_confidence` into one field.
- Do not infer security from missing SARIF results. Consult the preserved coverage ledger and run status.
- Keep rejected candidates out of benchmark/scanner failure results; their optional `kind: notApplicable` representation is traceability only.
