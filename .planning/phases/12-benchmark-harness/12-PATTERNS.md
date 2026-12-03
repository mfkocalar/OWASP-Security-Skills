# Phase 12: Benchmark Harness - Pattern Map

**Mapped:** 2026-11-16
**Files analyzed:** 22 (new/modified file groups)
**Analogs found:** 19 / 22 (all analog paths verified git-tracked)

## File Classification

| New/Modified File | Role | Data Flow | Closest Analog | Match Quality |
|---|---|---|---|---|
| `benchmark/leak_lint.py` | utility (guard) | batch / transform | `scripts/check_edition_consistency.py` | exact |
| `benchmark/hygiene_check.py` | utility (guard) | batch / transform | `scripts/check_edition_consistency.py` | exact |
| `benchmark/score.py` (+ `--check-keys`) | utility (CLI) | transform | `scripts/check_edition_consistency.py` + `quick_scan.py` main() | role-match |
| `benchmark/run_headless.py` | service (CLI) | request-response / file-I/O | `scripts/check_edition_consistency.py` (`_scan_paths` subprocess) + `quick_scan.py` main() | partial |
| `benchmark/quick_scan_adapter.py` | utility (adapter) | transform | `quick_scan.py` (`Finding`, `PATTERNS`, JSON output) | role-match |
| `benchmark/cwe-policy.json`, `keys/key.schema.json`, `keys/**/*.json` | config | n/a | `skills/owasp-security-audit/references/owasp-urls.json` | role-match |
| `benchmark/fixtures/{dev,holdout}/*` | fixture | n/a | `examples/*.py|js|yaml` (language/style only, labels stripped) | partial |
| `benchmark/prompts/harness-wrapper.md`, `README.md`, `RESULTS.md` | docs | n/a | `docs/` markdown | partial |
| `tests/test_benchmark_*.py` (6 files) | test | request-response | `tests/test_quick_scan.py`, `tests/test_asvs_chapters.py` | exact |
| `tests/data/fake_claude.py` + recorded streams | test helper | event-driven (stream) | none | no analog |
| `.gitignore` (modify) | config | n/a | `.gitignore` existing "Skill-creator eval workspace" entry | exact |
| `scripts/check_edition_consistency.py` (modify, only if needed) | config | n/a | its own `ALLOW` tuples (lines 53-60) | exact |

## Pattern Assignments

### Guard-style scripts: `benchmark/leak_lint.py`, `benchmark/hygiene_check.py` (utility, batch)

**Analog:** `scripts/check_edition_consistency.py`

**Header/docstring + imports** (lines 1-26): module docstring listing checks and "Design rules" (stdlib only, soft checks, JSON by default, exit 0/1, never execute file content).
```python
from __future__ import annotations
import argparse, json, re, subprocess, sys
from dataclasses import asdict, dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SELF = Path(__file__).resolve()
SKIP_DIRS = {".git", ".planning", ".claude", "node_modules", "__pycache__"}
```
(For `benchmark/`, `REPO_ROOT = parents[1]`.)

**Result record** (lines 31-36):
```python
@dataclass
class CheckResult:
    file: str
    check: str
    passed: bool
    message: str
```

**RULES tuple format** (lines 39-41): `(name, compiled_regex, only)`, `only` is None or tuple of repo paths. Copy for leak-lint token list and hygiene secret patterns:
```python
RULES = [
    ("llm-2025-code", re.compile(r"LLM\d{2}:2025"), None),  # why-comment per rule
```

**Never-raising read helper** (lines 71-77):
```python
def _read(root: Path, rel: str) -> str | None:
    try:
        p = (root / rel).resolve()
        return p.read_text(encoding="utf-8") if p.is_relative_to(root.resolve()) and p.is_file() else None
    except (OSError, UnicodeDecodeError, ValueError):
        return None
```
Note: RESEARCH requires hygiene to FAIL (not skip) on undecodable bytes; deviate here: record a failed `CheckResult` where `_read` returns None.

**Tracked-file listing, fail closed** (lines 94-106): fixed-argv `git ls-files -z`, no shell, raise `ValueError` on git failure, never fall back to a walk when `.git` exists.

**Scan loop and emit** (lines 119-139, 165-180): per-line `rx.search`, append `CheckResult(f"{rel}:{i+1}", name, bool(why), msg)`; `_emit(results, fmt)` prints JSON `{"results": [...], "passed": bool}` or a text summary ending `RESULT: PASS|FAIL`, returns 1 if any failed. Copy `_emit` verbatim.

**ALLOW tuple** (lines 51-60): `(rule, path, kind, matcher, reason)`, path-scoped, never global. Expect zero entries needed for `benchmark/`.

---

### `benchmark/score.py` (utility, transform)

**Analog:** `scripts/check_edition_consistency.py` (soft checks, `_emit`) for `--check-keys`; `skills/owasp-security-audit/scripts/quick_scan.py` for argparse and JSON output.

**argparse pattern** (quick_scan.py lines 233-250):
```python
parser = argparse.ArgumentParser(description="...")
parser.add_argument("path", help="...")
parser.add_argument("--format", choices=("json", "text"), default="json", help="...")
args = parser.parse_args()
```
**Exit codes** (quick_scan.py lines 253-256): `print("error: ...", file=sys.stderr); return 2` for usage errors; `sys.exit(main())` at bottom (line 300). Use 2 for bad args, 1 for failed check, 0 pass.

**Output**: `json.dump({...}, sys.stdout, indent=2); print()`. Every rate must carry num/den plus Wilson 95% (use RESEARCH Wilson snippet, lines 366-377, with the eight test vectors).

**Core matching** (RESEARCH Pattern 4, `match_run`) and extraction/profile check (RESEARCH "Minimal-profile check" block): copy as the shared pure-function core. These are not in the repo; the RESEARCH excerpts are the source.

**`--check-keys`**: mirror `check_*` structure, a list of `CHECKS` functions each returning `list[CheckResult]`, aggregated in `main()`. Load valid OWASP codes from `skills/owasp-security-audit/references/owasp-urls.json` (keys not starting with `_`).

---

### `benchmark/quick_scan_adapter.py` (utility, transform)

**Analog:** `skills/owasp-security-audit/scripts/quick_scan.py` (read-only, not modified).

**Finding dataclass and JSON shape** (lines 54-62, 266-280): fields `file`, `line`, `standard`, `pattern`, `excerpt`, `note`; JSON `{"scanned_files": n, "findings": [asdict(f)...], "notes": [...]}`; `file=str(path)` of a `resolve()`d path (line ~223), so normalise to fixture basename.

**PATTERNS ids** (lines 66-176): tuple `(id, "Top10:A04", regex, note)`. The adapter table keys must equal `{p[0] for p in quick_scan.PATTERNS}` (assert in test). OWASP translation: strip `Top10:`/`K8s:` prefix; `LLMnn:2026` unchanged.

**Invocation**: `subprocess.run([sys.executable, "-I", str(quick_scan_path), str(scratch_file), "--format", "json"], capture_output=True, check=False)` (list argv, no shell, same discipline as `_scan_paths` lines 97-103). Map every hit to `status: "confirmed"` (D-14). Output: `{"findings": [{"file","line","cwe":[...],"owasp":[...],"status"}]}`.

**Table content:** RESEARCH.md "Pattern → CWE table" (lines 456-487) is the source for the 30 rows.

---

### `benchmark/run_headless.py` (service, request-response / file-I/O)

**Analog (partial):** `scripts/check_edition_consistency.py` for subprocess discipline; `quick_scan.py` main() for argparse/exit-code. No existing headless runner or stream parser exists in the repo.

**Subprocess discipline to copy** (lines 97-103): fixed argv list, `cwd=`, `capture_output`, `check=False`, inspect `returncode`, wrap `OSError`. Extend with `stdin=subprocess.DEVNULL`, `timeout=`, never `shell=True`.

**Argparse**: `--model` required (argparse `required=True`, exit 2); `--max-budget-usd` default 2.00; `--sha` validated `^[0-9a-f]{40}$` plus `git rev-parse --verify --end-of-options <sha>^{commit}`.

**Everything else** (init assertion Pattern 1, `skill_invoked` Pattern 2, argv order Pattern 3 with prompt right after `-p`, staging recipe `git archive <sha> -- . ':(exclude)benchmark' ':(exclude).planning' ':(exclude).claude'`, manifest field list): take from RESEARCH.md lines 204-227, 346-362, 553-574. Use RESEARCH "Observed system/init" skeleton for the golden fixture in tests.

---

### JSON data files: `cwe-policy.json`, `keys/key.schema.json`, `keys/{dev,holdout}/*.json`

**Analog:** `skills/owasp-security-audit/references/owasp-urls.json` (valid-code source for `--check-keys`; keys beginning `_` are metadata, skip them). Key shape: RESEARCH "Answer-key format" (lines 513-536). `fixture_sha256` recomputed by `--check-keys`.

---

### `tests/test_benchmark_*.py` (test, 6 files)

**Analog:** `tests/test_quick_scan.py` (load script by path) and `tests/test_asvs_chapters.py` (docstring with run commands, `sys.dont_write_bytecode`).

**Header + load-by-path** (test_quick_scan.py lines 1-50):
```python
import importlib.util, sys, tempfile, unittest
from pathlib import Path

sys.dont_write_bytecode = True

SCANNER_PATH = (Path(__file__).resolve().parents[1] / "skills" / "owasp-security-audit" / "scripts" / "quick_scan.py")

def load_scanner():
    spec = importlib.util.spec_from_file_location("quick_scan", SCANNER_PATH)
    module = importlib.util.module_from_spec(spec)
    # Register before exec: @dataclass with postponed annotations looks the
    # module up in sys.modules and crashes otherwise.
    sys.modules["quick_scan"] = module
    spec.loader.exec_module(module)
    return module
```
Reuse this verbatim (rename module key) for `score`, `run_headless`, `quick_scan_adapter`, `leak_lint`, `hygiene_check`. Docstring ends with `python3 -B -m unittest discover` run instructions. Temp files via `tempfile.TemporaryDirectory()`.

**Probe strings built at runtime** (RESEARCH Pitfall 4): `"LLM01:" + "2025"`, `"-----BEGIN " + "PRIVATE KEY-----"`, `chr(0x200B)`, so `check_edition_consistency.py` stays green. Add a test running `scripts/check_edition_consistency.py` and `scripts/lint_skill_md.py skills` asserting exit 0.

---

### `.gitignore` (modify)

**Analog:** existing block (tail of file):
```
# Skill-creator eval workspace (local scratch data — benchmark runs, grading outputs)
owasp-security-audit-workspace/
```
Add the same comment-plus-path style entry: `benchmark/results/raw/`. Test with `git check-ignore`.

---

### Fixtures: `benchmark/fixtures/{dev,holdout}/*`

**Analog (language/style only):** `examples/*.py|js`, `examples/k8s-rbac.yaml`. Do NOT copy repo conventions that leak answers: `# VULNERABLE:` / `# SECURE:` markers and `===== VULNERABLE =====` banners are forbidden by leak-lint. Keep naming (snake_case/camelCase, Flask/Express, 2-space JS, 4-space Python) but use neutral business docstrings. Hard-negative idioms: RESEARCH lines 417-424. Verify each fixture against real `quick_scan.py`.

---

## Shared Patterns

### Soft checks and exit-code discipline
**Source:** `scripts/check_edition_consistency.py` lines 165-180 (`_emit`), `quick_scan.py` lines 253-256
**Apply to:** `leak_lint.py`, `hygiene_check.py`, `score.py --check-keys`
JSON by default, `--format text`, never raise, exit 0/1; usage errors exit 2 with `error: ...` on stderr.

### Fixed-argv subprocess, no shell
**Source:** `scripts/check_edition_consistency.py` lines 97-103
**Apply to:** `run_headless.py`, `quick_scan_adapter.py`, tests that invoke guards.

### Path-scoped allow entries only
**Source:** `scripts/check_edition_consistency.py` lines 51-60
**Apply to:** any needed edit to the guard (expected: none). Format `(rule, path, kind, matcher, reason)`; never global.

### Untrusted-input runs under `python3 -I`
**Source:** CONTEXT.md Established Patterns
**Apply to:** leak-lint, hygiene, score over fixtures/run output; adapter's call to `quick_scan.py`.

### Single source of valid OWASP codes
**Source:** `skills/owasp-security-audit/references/owasp-urls.json`
**Apply to:** `score.py --check-keys`, adapter translation test.

## No Analog Found

| File | Role | Data Flow | Reason |
|---|---|---|---|
| `tests/data/fake_claude.py` + recorded streams | test helper | stream/event-driven | No fake external-binary or stream-json fixtures exist; build from RESEARCH init/result skeletons |
| Stream-json parser and init assertion inside `run_headless.py` | service | event-driven | No existing stream parsing; use RESEARCH Patterns 1-3 |
| Wilson interval / matching core in `score.py` | utility | transform | No stats code in repo; use RESEARCH snippets |

## Metadata

**Analog search scope:** `scripts/`, `tests/`, `skills/owasp-security-audit/scripts/`, `.gitignore`, `examples/` (style only)
**Files scanned:** 9 (git ls-files verified: check_edition_consistency.py, lint_skill_md.py, check_version_drift.py, quick_scan.py, test_quick_scan.py, test_asvs_chapters.py, tests/__init__.py)
**Pattern extraction date:** 2026-11-16
