# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- Findings and coverage output contract with JSON schemas and validator.
- Public benchmark corpus, frozen baseline, and adjudicated results.
- CI workflow, security policy, and this changelog.

### Removed
- Internal planning files and agent instructions from the public repository.

## [1.1.0] - 2026-11-09

### Changed
- Every cited OWASP edition re-verified against its live source.
- LLM Top 10 updated to 2026, with a 2025-to-2026 crosswalk.
- ASVS 5.0.0 requirements cited as versioned IDs across V1-V17.
- Kubernetes Top 10 2022 kept as primary, with a 2025 draft crosswalk.

### Added
- MASWE v1.0.0 as a MASVS 2.1.0 companion.
- `scripts/check_edition_consistency.py` to keep edition labels in sync.

## [1.0.0] - 2026-07-29

### Added
- `owasp-security-audit` and `secure-coding-practices` skills in the official
  Agent Skills format, packaged as a Claude Code plugin.
- OWASP Top 10 updated from 2021 to 2025.
- MIT license and a version drift check.
