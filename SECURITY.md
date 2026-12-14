# Security Policy

## Reporting a vulnerability

Please do not open a public issue for security problems. Report them privately
through GitHub's [private vulnerability reporting](https://github.com/mfkocalar/OWASP-Security-Skills/security/advisories/new).

Include the affected file, a description of the issue, and steps to reproduce.
You should get a response within 7 days.

## Scope

In scope: the scripts in this repository (for example `quick_scan.py`,
`validate_findings.py`, `install.sh`) and guidance in the skills that is
wrong in a way that would lead users to ship insecure code.

Out of scope: the deliberately vulnerable code in `assets/examples/` and
`benchmark/fixtures/`. It is insecure on purpose, for teaching and evaluation.
