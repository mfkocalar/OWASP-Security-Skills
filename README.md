# OWASP Security Skills

![Version](https://img.shields.io/badge/version-1.1.0-blue)
[![CI](https://github.com/mfkocalar/OWASP-Security-Skills/actions/workflows/ci.yml/badge.svg)](https://github.com/mfkocalar/OWASP-Security-Skills/actions/workflows/ci.yml)
![License](https://img.shields.io/badge/license-MIT%20%2B%20CC%20BY--SA%204.0-green)

**OWASP-grounded security reviews in Claude Code.** Find risks in code and
configuration, understand the evidence, and get practical fixes with source citations.

Two skills, ready to use:

- **[owasp-security-audit](skills/owasp-security-audit/SKILL.md)** — review web, API, mobile, Kubernetes, LLM, and agent code against OWASP standards.
- **[secure-coding-practices](skills/secure-coding-practices/SKILL.md)** — check code against a 14-domain secure coding checklist.

## Install

```bash
claude plugin marketplace add mfkocalar/OWASP-Security-Skills
claude plugin install owasp-security-skills@owasp-security-skills
```

For a manual symlink installation, use [`install.sh`](install.sh).

## Use

Point Claude Code at your files or paste a snippet, then ask:

```text
Audit this API endpoint for OWASP security issues.
Review this Kubernetes manifest for unsafe permissions.
Check this authentication code against secure coding practices.
```

The skills review source and configuration; they do not execute your application
or test a live deployment. Findings still need engineering judgment and verification.

<details>
<summary>Standards and source dates</summary>

| Standard | Edition covered | Scope and caveats |
|----------|------------------|-----------------|
| **OWASP Top 10** | 2025 (Final), [source](https://owasp.org/Top10/2025/), retrieved 2026-07-21 | Web application risks |
| **OWASP ASVS** | 5.0.0 current edition, [source](https://owasp.org/www-project-application-security-verification-standard/), retrieved 2026-11-14 | V1–V17 requirements |
| **OWASP MASVS** | 2.1.0, [source](https://mas.owasp.org/MASVS/), retrieved 2026-07-22 | Mobile security; [MASWE v1.0.0](https://mas.owasp.org/MASWE/) companion, retrieved 2026-11-09 |
| **OWASP API Security Top 10** | 2023, [source](https://owasp.org/API-Security/editions/2023/en/0x11-t10/), retrieved 2026-07-22 | API risks |
| **OWASP Kubernetes Top 10** | 2022 (stable), [source](https://owasp.org/www-project-kubernetes-top-ten/2022/en/src/), retrieved 2026-07-22 | The 2025 draft is a labeled appendix, not the primary edition |
| **OWASP LLM Top 10** | 2026, [source](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/), retrieved 2026-10-04 | LLM application risks |
| **OWASP Agentic Applications Top 10** | 2026, [source](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/), retrieved 2026-07-22 | Agent-specific risks |
| **Secure Coding Practices** (`secure-coding-practices` skill) | Living-source derivation with no single dated edition, [Cheat Sheet Series](https://cheatsheetseries.owasp.org/), retrieved 2026-07-22 | 14 domains; the original SCP Quick Reference Guide is archived |

</details>

## Project status

**Current version: 1.1.0.** The baseline evaluation is complete. Standalone
[schemas and validation](skills/owasp-security-audit/references/output-contract.md)
are available; audit workflow integration and re-measurement for v1.2 are still pending.

[Benchmark results and limitations](benchmark/RESULTS.md) describe the small public
corpus, repeated samples, AI review, and a known answer-key limitation that can
count a valid finding as a false positive. No improvement claim is made yet.

## Learn more

- [Audit examples](skills/owasp-security-audit/assets/examples/) — vulnerable and secure patterns; coverage is not exhaustive.
- [Benchmark guide](benchmark/README.md) — evaluation and reproduction.
- [Skill structure](docs/SKILL-STRUCTURE.md) · [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md) · [Changelog](CHANGELOG.md)

## License

Code and original documentation: [MIT](LICENSE). OWASP-derived references:
[CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). See [NOTICE](NOTICE).

Not affiliated with or endorsed by the OWASP Foundation.
