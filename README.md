# OWASP Security Skills

![License](https://img.shields.io/badge/license-MIT%20%2B%20CC%20BY--SA%204.0-green)
![Version](https://img.shields.io/badge/version-1.1.0-blue)
![Claude Code](https://img.shields.io/badge/Claude%20Code-plugin-5A67D8)
![OWASP](https://img.shields.io/badge/OWASP-aligned-orange)

OWASP Security Skills is a Claude Code plugin that adds two security skills.
`owasp-security-audit` reviews code and configuration against seven OWASP
standards: Top 10, ASVS, MASVS, API Security, Kubernetes, LLM, and Agentic
Applications (the last two are counted as separate standards).
`secure-coding-practices` is a 14-domain secure coding checklist derived from
OWASP's living sources. When you ask about code reviews, authentication,
cryptography, Kubernetes manifests, or LLM and agent code, the skills answer
with analysis tied to the relevant standard and cite their sources.

Once the plugin is installed, Claude Code picks the OWASP guidance that fits
your question without being asked. Each skill's activation triggers and
workflow are in
[`skills/owasp-security-audit/SKILL.md`](skills/owasp-security-audit/SKILL.md)
and [`skills/secure-coding-practices/SKILL.md`](skills/secure-coding-practices/SKILL.md),
and the standard-specific lookup docs are in each skill's `references/`
directory.

## Current development status

The plugin version remains **1.1.0**. Work toward **v1.2, Measured Audit
Core**, has added a [benchmark harness](benchmark/README.md),
[findings and coverage schemas](skills/owasp-security-audit/assets/schemas/),
and a standalone [report validator](skills/owasp-security-audit/scripts/validate_findings.py).
The [output contract](skills/owasp-security-audit/references/output-contract.md)
defines finding status, separate severity and detection confidence, coverage
accounting, and evidence requirements.

The pre-core baseline is complete: 15 fixtures, 3 accepted runs each, for
45 accepted runs under a frozen model and protocol. See
[benchmark results](benchmark/RESULTS.md) for counts, intervals, run-to-run
spread, and provenance. Integrating the contract and a counter-evidence
review step into the audit workflow is next; re-measurement and the v1.2
release are still pending. The existing skill does not yet automatically
produce the validated JSON contract described above.

The baseline measures a small, public corpus; repeated runs are not
independent samples. Answer-key adjudication used independent AI review,
not human review. A known frozen-key limitation in the fulfilment fixture
can count a valid lockout-race finding as a false positive. These results
do not establish general performance or an improvement from the planned
audit core; the full limitations are recorded with the results.

## What's new in 1.1

Version 1.1, the OWASP Edition Refresh, updates the reference files to the
newest published OWASP editions and adds a script that checks they stay
consistent.

- The LLM Top 10 moves to the 2026 edition. `llm.md` covers `LLM01:2026` to
  `LLM10:2026` in the new rank order. Excessive Agency rises to LLM03, and the
  previous edition's System Prompt Leakage is renamed and re-scoped as LLM08,
  Hidden Context Exposure. Every LLM code the skill cites, including scanner
  tags, examples, and the Agentic crosswalk, now uses its 2026 code. An
  appendix maps each item to its predecessor in the previous edition.
- ASVS follows the 5.0.0 chapter numbering, V1 to V17 (for example V6
  Authentication, V8 Authorization, and V11 Cryptography). Requirement IDs use
  OWASP's versioned form, `v5.0.0-X.Y.Z`, and each one was checked against
  OWASP's official 5.0.0 mapping file at a pinned commit.
- `masvs.md` stays on MASVS 2.1.0 and adds a section on its companion, MASWE
  v1.0.0. MASWE defines 78 weaknesses across the 8 MASVS groups and links each
  control to MASTG tests. It is a separate project with its own versioning, so
  it does not count as a new MASVS edition.
- Kubernetes coverage stays on the 2022 edition. A footnote records that the
  2025 Kubernetes Top 10 is still a draft with no formal release, and a
  labeled appendix (repo-inferred and spot-checked) translates between the 2022
  and 2025 numbering. The RBAC example's category labels now match the
  scanner's.
- `scripts/check_edition_consistency.py` is new. It confirms that each
  SKILL.md description is mirrored in `docs/SKILL-STRUCTURE.md`, that no
  superseded edition label or ID appears outside the allow-listed history
  sections, and that each Coverage row below matches its reference file's
  edition and retrieval date. Run it with `--format text`.

## What it does

The skills identify risks in code, configuration, and design across web, API,
mobile, container, and AI/LLM work. For each finding they cite the OWASP
standard that applies, recommend a fix with code or configuration examples,
and point out the bypasses and edge cases attackers commonly use.

## Coverage

Editions and source URLs come from the
[`owasp-urls.json`](skills/owasp-security-audit/references/owasp-urls.json)
citation files.

| Standard | Edition covered | Scope and caveats |
|----------|------------------|-----------------|
| **OWASP Top 10** | 2025 (Final), [source](https://owasp.org/Top10/2025/), retrieved 2026-07-21 | Web application risks: access control (including SSRF), misconfiguration, supply chain, cryptographic failures, injection, insecure design, authentication failures, integrity failures, logging and alerting, and exceptional conditions |
| **OWASP ASVS** | 5.0.0 current edition, [source](https://owasp.org/www-project-application-security-verification-standard/), retrieved 2026-11-14 | Requirement summaries use the official 5.0.0 V1-V17 chapter numbering and cite IDs as `v5.0.0-X.Y.Z`. Each ID was checked against OWASP's official 5.0.0 mapping file at a pinned commit. Confirm IDs against the edition you audit against |
| **OWASP MASVS** | 2.1.0, [source](https://mas.owasp.org/MASVS/), retrieved 2026-07-22 | Mobile app security controls for iOS and Android. The companion OWASP MASWE v1.0.0 weakness enumeration ([source](https://mas.owasp.org/MASWE/), retrieved 2026-11-09) is tracked separately from the MASVS edition; the skill cites two of its 78 IDs |
| **OWASP API Security Top 10** | 2023, [source](https://owasp.org/API-Security/editions/2023/en/0x11-t10/), retrieved 2026-07-22 | API-specific risks such as BOLA, broken authentication, resource consumption, and SSRF |
| **OWASP Kubernetes Top 10** | 2022 (stable), [source](https://owasp.org/www-project-kubernetes-top-ten/2022/en/src/), retrieved 2026-07-22 | Container and cluster risks: RBAC, secrets, workload configuration, and network policy. This is not the 2025 draft, which was at the feedback stage with no formal release when retrieved |
| **OWASP LLM Top 10** | 2026, [source](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/), retrieved 2026-10-04 | Prompt injection, sensitive information disclosure, supply chain, output handling, unbounded consumption, and other LLM risks |
| **OWASP Agentic Applications Top 10** | 2026, [source](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/), retrieved 2026-07-22 | Agent goal hijack, tool misuse, identity and privilege abuse, memory and context poisoning, and other agent-specific risks. Tracked as its own standard, separate from the LLM Top 10 |
| **Secure Coding Practices** (`secure-coding-practices` skill) | Living-source derivation with no single dated edition, [Cheat Sheet Series](https://cheatsheetseries.owasp.org/), retrieved 2026-07-22 | A 14-domain checklist derived from OWASP's living sources: the Developer Guide, the Cheat Sheet Series, and the Proactive Controls. The original [SCP Quick Reference Guide](https://owasp.org/www-project-secure-coding-practices-quick-reference-guide/) is archived. It is kept as the project's historical origin and is not cited as a current edition |

### Limitations

- The audit reviews source and configuration without executing the target
  application or testing a live deployment. The bundled Python tools scan
  text and validate reports; the separate benchmark harness runs model
  evaluations. These checks do not prove an application is secure.
- The example files do not yet cover every 2025 Top 10 category. No example
  demonstrates A03 Software Supply Chain Failures, A06 Insecure Design, A08
  Software or Data Integrity Failures, or A10 Mishandling of Exceptional
  Conditions. Examples for these categories are planned.

## Installation

### Option 1: Claude Code plugin marketplace (recommended)

```bash
claude plugin marketplace add mfkocalar/OWASP-Security-Skills
claude plugin install owasp-security-skills@owasp-security-skills
```

Then confirm that both skills were discovered:

```bash
claude plugin details owasp-security-skills@owasp-security-skills
```

This is the supported install path for Claude Code.

### Option 2: `install.sh` (symlink-based, for assistants without plugin support)

If your assistant does not support plugins, or you prefer a manual
symlink-based install for Claude Code, clone the repo and run the installer:

```bash
git clone https://github.com/mfkocalar/OWASP-Security-Skills.git
cd OWASP-Security-Skills
./install.sh
```

The installer detects your OS, symlinks the skills into the right directory,
and verifies the files. To create the links yourself:

```bash
# Claude (macOS)
ln -s "$PWD" ~/.claude/skills/owasp-security
# Claude (Linux)
ln -s "$PWD" ~/.local/share/claude/skills/owasp-security
# GitHub Copilot
ln -s "$PWD" ~/.copilot/skills/owasp-security
```

Restart or reload the assistant afterward.

## Usage

Describe what you're working on and paste the code. The skill chooses the
matching standard.

```
Review this REST API endpoint for OWASP API security issues.

[paste code here]
```

Other example prompts:

| Domain | Example prompt |
|--------|----------------|
| Web / API | `Review this code for SQL injection` · `Audit this endpoint for BOLA` |
| Mobile | `Is this iOS Keychain implementation secure?` |
| Kubernetes | `Harden this RBAC configuration` |
| AI / LLM | `How do I prevent prompt injection in my chatbot?` |
| Compliance | `What ASVS L2 requirements apply to authentication here?` |
| Secure coding | `Review this code against OWASP secure coding practices` |

## Repository structure

```
.claude-plugin/
  plugin.json                          Plugin identity manifest (canonical version source)
  marketplace.json                     Marketplace catalog listing
skills/
  owasp-security-audit/                Structured audit skill
    SKILL.md                           Frontmatter (name + description) + workflow
    references/                        Standard-specific lookup docs + owasp-urls.json
    scripts/quick_scan.py              Regex-based lead scanner
    scripts/validate_findings.py       Standalone findings and coverage validator
    assets/schemas/                    Findings and coverage-ledger JSON schemas
    assets/examples/                   9 vulnerable/secure code samples
  secure-coding-practices/             Secure Coding Practices skill
    SKILL.md
    references/                        Checklist, patterns, owasp-urls.json
    assets/examples/                   2 vulnerable/secure code samples
docs/
  SKILL-STRUCTURE.md                   Canonical skill-directory convention
scripts/
  check_edition_consistency.py         OWASP edition and stale-ID drift check
  check_output_contract.py             Schema and output-contract consistency check
  check_version_drift.py               Version single-source-of-truth check
  lint_skill_md.py                      SKILL.md frontmatter linter
benchmark/
  README.md                            Harness usage and reproduction instructions
  RESULTS.md                           Frozen baseline results and limitations
  fixtures/                            Public dev and holdout review targets
  keys/                                Versioned answer keys
  results/                             Aggregate results and provenance
  run_headless.py                       Isolated model-run harness
  score.py                             Findings scorer
tests/
  test_asvs_chapters.py                ASVS chapter and level count check
  test_quick_scan.py                   quick_scan.py regression tests
  test_validate_findings*.py           Schema and semantic validator tests
  test_output_contract.py             Contract and scorer compatibility tests
  test_benchmark*.py                   Harness, scorer, corpus and baseline tests
LICENSE
NOTICE                                 License scope and OWASP attribution
README.md
CONTRIBUTING.md
install.sh                             Alternative symlink-based installer
```

## Examples

Each skill keeps its examples in its own `assets/examples/` directory. There
are 9 samples in
[`skills/owasp-security-audit/assets/examples/`](skills/owasp-security-audit/assets/examples/)
covering the OWASP Top 10 and related standards, and 2 in
[`skills/secure-coding-practices/assets/examples/`](skills/secure-coding-practices/assets/examples/)
for secure coding practices. Each file pairs a vulnerable pattern with a
secure implementation and explains the difference.

| File | Focus |
|------|-------|
| [broken-access-control.py](skills/owasp-security-audit/assets/examples/broken-access-control.py) | Missing authorization / IDOR (A01) |
| [security-misconfiguration.py](skills/owasp-security-audit/assets/examples/security-misconfiguration.py) | Debug mode, default creds, missing headers (A02) |
| [cryptographic-failures.js](skills/owasp-security-audit/assets/examples/cryptographic-failures.js) | Weak hashing, plaintext storage, missing TLS (A04) |
| [injection.js](skills/owasp-security-audit/assets/examples/injection.js) | SQL injection via string concatenation (A05) |
| [xss.html](skills/owasp-security-audit/assets/examples/xss.html) | Reflected XSS via `innerHTML` (A05: Injection) |
| [logging-monitoring-failures.py](skills/owasp-security-audit/assets/examples/logging-monitoring-failures.py) | Missing logs, secrets in logs, no alerting (A09) |
| [api-auth-bypass.js](skills/owasp-security-audit/assets/examples/api-auth-bypass.js) | JWT and CORS flaws (API Security Top 10) |
| [k8s-rbac.yaml](skills/owasp-security-audit/assets/examples/k8s-rbac.yaml) | Overly permissive RBAC, unencrypted secrets (Kubernetes Top 10) |
| [prompt-injection.txt](skills/owasp-security-audit/assets/examples/prompt-injection.txt) | Direct/indirect LLM prompt injection and tool misuse (LLM Top 10 / Agentic Applications) |

To try a skill, paste a sample into a prompt:

```
Review this code for security vulnerabilities according to the OWASP Top 10.

[paste example code here]
```

## Documentation

- [`skills/owasp-security-audit/SKILL.md`](skills/owasp-security-audit/SKILL.md) and its [`references/`](skills/owasp-security-audit/references/) directory describe each vulnerability, with detection clues, mitigations, and checklists for the audit skill's standards.
- [`skills/secure-coding-practices/SKILL.md`](skills/secure-coding-practices/SKILL.md) and its [`references/`](skills/secure-coding-practices/references/) directory hold the 14-domain secure coding checklist and the crosswalk to its living sources.
- [`docs/SKILL-STRUCTURE.md`](docs/SKILL-STRUCTURE.md) defines the skill-directory convention both skills follow.
- [Output contract](skills/owasp-security-audit/references/output-contract.md) documents the standalone schemas and validator; [SARIF mapping](skills/owasp-security-audit/references/sarif-mapping.md) describes the field correspondence.
- [Benchmark guide](benchmark/README.md) explains the evaluation tooling and reproduction requirements. [Results](benchmark/RESULTS.md) records the frozen baseline and its limitations. The `benchmark/` directory is development tooling, outside the installed skill directories.
- [CONTRIBUTING.md](CONTRIBUTING.md) explains how to contribute.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

This repository uses two licenses, split by directory. Details are in
[NOTICE](NOTICE).

- Code, scripts, tests, `SKILL.md` files, `assets/examples/` and original
  documentation are under the [MIT License](LICENSE).
- The OWASP-derived reference content in
  `skills/owasp-security-audit/references/` and
  `skills/secure-coding-practices/references/` is under
  [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/), adapted
  from material by the OWASP Foundation. Each directory has its own
  `LICENSE.md`.

This project is not affiliated with or endorsed by the OWASP Foundation.
