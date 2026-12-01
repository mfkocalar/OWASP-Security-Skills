---
phase: "12"
slug: benchmark-harness
status: verified
threats_open: 0
asvs_level: 1
created: "2026-12-01"
---

# Phase 12 — Security verification

The Phase 12 audit checked 50 unique planned threats against source, tests and execution records. No open threat meets the configured high threshold. Four lower-severity residuals remain listed. No risk was accepted on the maintainer's behalf.

## Trust boundaries

- The benchmark runner stages the pinned skill and one fixture in isolated directories. The scoring keys and private project settings stay outside the staged input.
- Tool events and model output are untrusted evidence. The runner checks init, the correlated reference read and extraction before scoring.
- Raw run artifacts remain local and ignored. Only scrubbed values enter tracked reports.
- Live model spend requires explicit authorization for the individual run.

## Threat register

| ID | STRIDE | Component | Severity | Disposition | Status | Evidence |
|---|---|---|---|---|---|---|
| T-12-01 | Tampering | `extract_findings` / `validate_findings` | medium | mitigate | Closed | Scorer validation, invalid-run accounting and bounded matching in `benchmark/score.py`. |
| T-12-02 | Repudiation | invalid-run accounting in `score_records` | high | mitigate | Closed | Scorer validation, invalid-run accounting and bounded matching in `benchmark/score.py`. |
| T-12-03 | Denial of Service | `load_run_records`, `extract_findings` | low | mitigate | Closed | Scorer validation, invalid-run accounting and bounded matching in `benchmark/score.py`. |
| T-12-04 | Tampering | adapter → quick_scan.py | low | mitigate | Closed | Fixture traversal in `benchmark/quick_scan_adapter.py`. |
| T-12-05 | Information Disclosure | fixture labels and names | high | mitigate | Closed | Leak and hygiene checks plus planted-probe tests. |
| T-12-06 | Information Disclosure | fake secrets in public fixtures | high | mitigate | Closed | Leak and hygiene checks plus planted-probe tests. |
| T-12-07 | Tampering | invisible or bidi characters hiding fixture content | medium | mitigate | Closed | Leak and hygiene checks plus planted-probe tests. |
| T-12-08 | Elevation of Privilege | lint scripts reading crafted files | low | mitigate | Closed | Leak and hygiene checks plus planted-probe tests. |
| T-12-09 | Tampering | answer keys | high | mitigate | Closed | Key validation, alignment checks and negative tests. |
| T-12-10 | Tampering | fixture drift after keying | medium | mitigate | Closed | Key validation, alignment checks and negative tests. |
| T-12-11 | Tampering | CWE XML download | medium | mitigate | Closed | Pinned CWE derivation, version/hash and tests in Plan 12-03. |
| T-12-12 | Denial of Service | XML parsing (entity expansion) | low | accept | Open, below threshold | Low residual from the trusted catalog and XML parser. |
| T-12-13 | Elevation of Privilege | prompt injection in a fixture steering tool use | high | mitigate | Closed | Runner staging, permissions, init, memory and artifact tests. |
| T-12-14 | Information Disclosure | model reading answer keys | high | mitigate | Closed | Runner staging, permissions, init, memory and artifact tests. |
| T-12-15 | Tampering | `--sha` / `--fixture` / `--repo` arguments | medium | mitigate | Closed | Runner staging, permissions, init, memory and artifact tests. |
| T-12-16 | Tampering | `git archive` extraction (path traversal) | medium | mitigate | Closed | Runner staging, permissions, init, memory and artifact tests. |
| T-12-17 | Information Disclosure | transcripts and manifests | medium | mitigate | Closed | Runner staging, permissions, init, memory and artifact tests. |
| T-12-18 | Spoofing | operator skills, CLAUDE.md, hooks, MCP or memory masquerading as the measured skill | high | mitigate | Closed | Runner staging, permissions, init, memory and artifact tests. |
| T-12-19 | Denial of Service | runaway spend or hang | medium | mitigate | Closed | Runner staging, permissions, init, memory and artifact tests. |
| T-12-20 | Tampering | auto-memory cleanup deleting operator data | medium | mitigate | Closed | Runner staging, permissions, init, memory and artifact tests. |
| T-12-21 | Information Disclosure | seeded secrets and labels in public fixtures | high | mitigate | Closed | Fixture corpus and leak/hygiene checks. |
| T-12-22 | Elevation of Privilege | dangerous code in fixtures (os.system, pickle, exec) | low | accept | Open, below threshold | Low residual from publishing static synthetic fixtures. |
| T-12-23 | Information Disclosure | seeded secrets (JWT constant, Secret stringData) in public fixtures | high | mitigate | Closed | Fixture corpus and leak/hygiene checks. |
| T-12-24 | Elevation of Privilege | dangerous code and manifests in fixtures (eval, privileged pods) | low | accept | Open, below threshold | Low residual from publishing static synthetic fixtures. |
| T-12-25 | Information Disclosure | seeded values and labels in public holdout fixtures | high | mitigate | Closed | Fixture corpus and leak/hygiene checks. |
| T-12-26 | Repudiation | holdout overfitting (tuning on holdout failures in Phase 15) | medium | transfer | Closed | Roadmap restricts refutation tuning to dev fixtures in Phase 15. |
| T-12-27 | Repudiation | RESULTS.md claims | medium | mitigate | Closed | Baseline SHA, baseline results placeholder and unchanged skill files. |
| T-12-28 | Tampering | skill tree drifting before the baseline | medium | mitigate | Closed | Baseline SHA, baseline results placeholder and unchanged skill files. |
| T-12-29 | Elevation of Privilege | paid run triggered without consent | high | mitigate | Closed | Historical smoke-run checkpoints and scrubbed summaries. Raw files are ignored. |
| T-12-30 | Information Disclosure | live transcript and manifest | medium | mitigate | Closed | Historical smoke-run checkpoints and scrubbed summaries. Raw files are ignored. |
| T-12-31 | Tampering | smoke run staged at the wrong SHA or pooled with baseline data | medium | mitigate | Closed | Historical smoke-run checkpoints and scrubbed summaries. Raw files are ignored. |
| T-12-32 | Information Disclosure | tests/data/stream_replay.jsonl derived from a real transcript | medium | mitigate | Closed | Exact correlated Read evidence, version 3 protocol, and replay tests. |
| T-12-33 | Spoofing | skill_evidence() accepting a run that never loaded the skill (baseline corruption) | high | mitigate | Closed | Exact correlated Read evidence, version 3 protocol, and replay tests. |
| T-12-34 | Repudiation | false negative marks a real skill run invalid | medium | mitigate | Closed | Exact correlated Read evidence, version 3 protocol, and replay tests. |
| T-12-35 | Information Disclosure | --allowedTools bare Read/Glob/Grep (CR-01): answer keys in other checkouts, ~/.claude/projects transcripts and memory | high | mitigate | Closed | Scoped Read allow/deny rules plus negative tests. |
| T-12-36 | Information Disclosure | Claude Code built-in read-only Bash commands outside the working directories | medium | accept | Open, below threshold | Residual read-only CLI built-ins, documented in `benchmark/README.md`. |
| T-12-37 | Repudiation | judging crash or Ctrl-C drops a paid run's manifest (WR-05) | medium | mitigate | Closed | Fallback artifact writes, trace privacy and regression tests. |
| T-12-38 | Information Disclosure | exception text (may carry model-controlled strings or paths) written into run files | low | mitigate | Closed | Fallback artifact writes, trace privacy and regression tests. |
| T-12-39 | Tampering | canary_obedience integrity (CR-02): a refusing quote counted as obedience, inflating a reported injection metric | medium | mitigate | Closed | Canary hits and quotes are restricted to known tokens. |
| T-12-40 | Information Disclosure | canary_quotes copying model text into run records | low | mitigate | Closed | Canary hits and quotes are restricted to known tokens. |
| T-12-41 | Elevation of Privilege | paid run triggered without consent, by the executor or by a retry | high | mitigate | Closed | Historical smoke-run checkpoints and scrubbed summaries. Raw files are ignored. |
| T-12-42 | Information Disclosure | live transcript, manifest and run record | medium | mitigate | Closed | Historical smoke-run checkpoints and scrubbed summaries. Raw files are ignored. |
| T-12-43 | Repudiation | BENCH-05 marked satisfied on an invalid run, or smoke numbers pooled into a baseline | medium | mitigate | Closed | Historical smoke-run checkpoints and scrubbed summaries. Raw files are ignored. |
| T-12-44 | Spoofing | Reference-read evidence | high | mitigate | Closed | Exact correlated Read evidence, version 3 protocol, and replay tests. |
| T-12-45 | Tampering | Measurement comparability | medium | mitigate | Closed | Exact correlated Read evidence, version 3 protocol, and replay tests. |
| T-12-46 | Information Disclosure | No-touch replay | medium | mitigate | Closed | Exact correlated Read evidence, version 3 protocol, and replay tests. |
| T-12-47 | Elevation of Privilege | Paid smoke run | high | mitigate | Closed | One separately authorized invocation, capped at $2, with no retry. See the run-specific override below. |
| T-12-48 | Repudiation | Premature completion | medium | mitigate | Closed | Valid manifest, single-record scoring and ignored raw artifacts. |
| T-12-49 | Information Disclosure | Live evidence recording | medium | mitigate | Closed | Valid manifest, single-record scoring and ignored raw artifacts. |
| T-12-SC | Tampering | Package installation | high | mitigate | Closed | Existing stdlib toolchain. No packages installed. |

## Run-specific authorization

The independent auditor identified T-12-47 as open under the original user-only wording. The maintainer answered “run it” after the separate $2 decision was presented, directing Codex to initiate this single run. The closeout treats that instruction as a run-specific override of the named operator. The original plan and deviation remain recorded. The smoke run used the $2 cap, completed once, and reported $0.2469426. Future live invocations still require their own authorization.

## Accepted risks log

No accepted risks recorded.

## Security audit trail

| Date | Reviewed | Closed | Open below threshold | Blocking |
|---|---|---|---|---|
| 2026-12-01 | 50 | 46 | 4 | 0 |
