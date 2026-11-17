#!/usr/bin/env python3
"""Clean-room headless runner for the model-driven skill arm of the benchmark (BENCH-05).

Clean-room recipe, in order:
- Stage the plugin from an exact SHA with `git archive`, leaving out `benchmark/`, `.planning/` and `.claude/`,
  into a fresh directory. Answer keys and planning notes can therefore never reach the model.
- Copy exactly one fixture into a fresh scratch directory and run `claude -p` there with
  `--setting-sources project`, `--plugin-dir <stage>`, `--add-dir <stage>` and `--permission-mode dontAsk`.
  The prompt is the namespaced skill call `/<plugin>:owasp-security-audit` followed by the harness wrapper.
- Judge the stream: the `system/init` event must show the staged plugin loaded cleanly, and the result
  must carry a parseable findings block. Findings come from score.extract_findings.
- Write transcript.jsonl, stderr.txt, a scrubbed manifest.json and run-record.json under
  `<out>/<mode>/<run-id>/`. The run record is what benchmark/score.py reads.

Invalid-run rule: a run that fails any check is recorded with reasons and is invalid. It is never read as a
run with zero findings, and the scorer counts it separately.

Design rules:
- Stdlib only. Subprocesses use list argv, never `shell=True`, and `stdin=DEVNULL`.
- Nothing under benchmark/fixtures or benchmark/keys is written. Raw outputs go only under the gitignored
  `benchmark/results/raw/`.
- The unit suite never calls the real `claude`; tests pass `--claude-bin` at tests/data/fake_claude.py.

Exit status: 0 valid run, 1 invalid run, 2 usage or input error.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import importlib.util
import io
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[1]
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
DEFAULT_BUDGET_USD = 2.00
DEFAULT_TIMEOUT_S = 1800
WRAPPER_PATH = REPO_ROOT / "benchmark" / "prompts" / "harness-wrapper.md"
PROMPT_TEMPLATE = "/{plugin}:owasp-security-audit Audit the file ./{fixture}\n\n{wrapper}"
STAGE_EXCLUDES = (":(exclude)benchmark", ":(exclude).planning", ":(exclude).claude")
FIXTURE_SPLITS = ("dev", "holdout")
PRIVATE_TREES = ("benchmark", ".planning", ".claude")
AUDIT_SKILL = "owasp-security-audit"
SCANNER_REL = f"skills/{AUDIT_SKILL}/scripts/quick_scan.py"
MANIFEST_VERSION = 1


class UsageError(Exception):
    """A bad argument or unusable input: the runner exits 2 without recording a run."""


def _load_score():
    path = REPO_ROOT / "benchmark" / "score.py"
    spec = importlib.util.spec_from_file_location("benchmark_run_headless_score", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules["benchmark_run_headless_score"] = module  # register before exec_module
    spec.loader.exec_module(module)
    return module


score = _load_score()


# ---- arguments, staging, scratch -------------------------------------------------------------------------

def parse_args(argv=None):
    p = argparse.ArgumentParser(description="Run one fixture through the skill headlessly in a clean room.")
    p.add_argument("--sha", required=True, help="40-hex commit to stage the plugin from.")
    p.add_argument("--fixture", required=True, help="Path of one file in benchmark/fixtures/{dev,holdout}.")
    p.add_argument("--model", required=True, help="Model id (or alias) passed to claude; there is no default.")
    p.add_argument("--max-budget-usd", type=float, default=DEFAULT_BUDGET_USD, dest="max_budget_usd")
    p.add_argument("--out", default=str(REPO_ROOT / "benchmark" / "results" / "raw"),
                   help="Directory that receives <mode>/<run-id>/.")
    p.add_argument("--claude-bin", default="claude", dest="claude_bin")
    p.add_argument("--timeout-s", type=int, default=DEFAULT_TIMEOUT_S, dest="timeout_s")
    p.add_argument("--mode", choices=("project", "bare"), default="project")
    p.add_argument("--repo", default=str(REPO_ROOT), help="Repository to stage from (tests pass a throwaway one).")
    p.add_argument("--dry-run", action="store_true", dest="dry_run")
    return p.parse_args(argv)


def _git(repo, *args, text=True):
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=text,
                          stdin=subprocess.DEVNULL, check=False)


def validate_sha(repo, sha):
    """Accept only a 40-hex id that git resolves to the same commit."""
    if not SHA_RE.match(sha):
        raise UsageError("--sha must be 40 lowercase hex characters")
    done = _git(repo, "rev-parse", "--verify", "--end-of-options", f"{sha}^{{commit}}")
    if done.returncode != 0 or done.stdout.strip() != sha:
        raise UsageError(f"--sha {sha} is not a commit in {repo}")


def resolve_fixture(repo, path):
    """Return (realpath, split) for a regular file directly inside benchmark/fixtures/{dev,holdout}."""
    real = Path(os.path.realpath(path))
    if not real.is_file():
        raise UsageError(f"--fixture is not a file: {path}")
    root = Path(os.path.realpath(repo)) / "benchmark" / "fixtures"
    for split in FIXTURE_SPLITS:
        if real.parent == root / split:
            return real, split
    raise UsageError("--fixture must sit directly in benchmark/fixtures/dev or benchmark/fixtures/holdout")


def stage_archive(repo, sha, dest):
    """Extract `git archive <sha>` minus the private trees into dest, rejecting unsafe members first."""
    cmd = ["git", "-C", str(repo), "archive", "--format=tar", sha, "--", ".", *STAGE_EXCLUDES]
    done = subprocess.run(cmd, capture_output=True, stdin=subprocess.DEVNULL, check=False)
    if done.returncode != 0:
        raise UsageError("git archive failed: " + done.stderr.decode("utf-8", "replace").strip())
    try:
        tar = tarfile.open(fileobj=io.BytesIO(done.stdout))
    except tarfile.TarError as exc:
        raise UsageError(f"git archive output is not a tar archive: {exc}") from exc
    with tar:
        members = tar.getmembers()
        for m in members:
            parts = PurePosixPath(m.name).parts
            if m.name.startswith("/") or ".." in parts:
                raise UsageError(f"unsafe archive member name: {m.name!r}")
            if not (m.isreg() or m.isdir()):
                raise UsageError(f"archive member is not a regular file or directory: {m.name!r}")
        if hasattr(tarfile, "data_filter"):
            tar.extractall(dest, members=members, filter="data")
        else:
            tar.extractall(dest, members=members)


def read_plugin_meta(stage):
    """Return (name, version, H1 of the audit SKILL.md) from the staged tree."""
    stage = Path(stage)
    try:
        meta = json.loads((stage / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
        name, version = str(meta["name"]), str(meta["version"])
        lines = (stage / "skills" / AUDIT_SKILL / "SKILL.md").read_text(encoding="utf-8").splitlines()
    except (OSError, ValueError, KeyError) as exc:
        raise UsageError(f"staged tree has no usable plugin.json or audit SKILL.md: {exc}") from exc
    in_front = bool(lines) and lines[0].strip() == "---"
    h1 = ""
    for line in lines[1:] if in_front else lines:
        if in_front:
            in_front = line.strip() != "---"
            continue
        if line.startswith("# "):
            h1 = line.strip()
            break
    if not h1:
        raise UsageError("staged audit SKILL.md has no H1 line")
    return name, version, h1


def make_scratch(fixture):
    """A fresh cwd holding only a copy of the fixture."""
    scratch = Path(tempfile.mkdtemp(prefix="bench-scratch-"))
    shutil.copyfile(fixture, scratch / Path(fixture).name)
    return scratch


# ---- prompt, argv, permission rules ----------------------------------------------------------------------

def build_prompt(plugin, fixture_name, wrapper):
    return PROMPT_TEMPLATE.format(plugin=plugin, fixture=fixture_name, wrapper=wrapper)


def _forms(path):
    """The given and realpath forms of a path, deduplicated."""
    return sorted({str(path), os.path.realpath(path)})


def bash_rules(stage, scratch, fixture):
    """Exact, wildcard-free Bash rules for the staged quick_scan.py (N2).

    Every combination of interpreter, script form, path argument and format suffix is listed, so the
    scanner's path argument can only name the scratch, the fixture or a place inside the stage.
    """
    scripts = [f"{s}/{SCANNER_REL}" for s in _forms(stage)] + ["scripts/quick_scan.py"]
    paths = [".", f"./{fixture}", fixture]
    for s in _forms(scratch):
        paths += [s, f"{s}/{fixture}"]
    rules = set()
    for interp in ("python3", "python"):
        for script in scripts:
            for arg in paths:
                for suffix in ("", " --format json", " --format text"):
                    rules.add(f"Bash({interp} {script} {arg}{suffix})")
    return sorted(rules)


def deny_rules(paths):
    """Explicit Read deny rules for the private trees of each checkout, in given and realpath form (W3)."""
    rules = set()
    for p in paths:
        for form in _forms(os.path.abspath(p)):
            for tree in PRIVATE_TREES:
                rules.add(f"Read(/{form}/{tree}/**)")
    return sorted(rules)


def build_argv(claude_bin, prompt, model, stage, allowed, denied, budget, mode="project"):
    """The claude command line. The prompt follows -p directly because later flags are variadic (Pattern 3)."""
    isolation = ["--bare"] if mode == "bare" else ["--setting-sources", "project"]
    return [claude_bin, "-p", prompt, "--model", model, "--plugin-dir", str(stage), *isolation,
            "--add-dir", str(stage), "--permission-mode", "dontAsk",
            "--allowedTools", ",".join(allowed), "--disallowedTools", ",".join(denied),
            "--max-budget-usd", f"{budget:.2f}", "--no-session-persistence",
            "--output-format", "stream-json", "--verbose"]


def claude_version(claude_bin):
    try:
        done = subprocess.run([claude_bin, "--version"], capture_output=True, text=True,
                              stdin=subprocess.DEVNULL, timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise UsageError(f"cannot run {claude_bin} --version: {exc}") from exc
    parts = done.stdout.split()
    if done.returncode != 0 or not parts:
        raise UsageError(f"{claude_bin} --version failed")
    return parts[0]


# ---- stream parsing and judging --------------------------------------------------------------------------

def parse_stream(path):
    """Read a stream-json transcript into its events, init events, hook count and result event."""
    events, bad = [], 0
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            bad += 1
            continue
        if isinstance(ev, dict):
            events.append(ev)
        else:
            bad += 1
    inits = [e for e in events if e.get("type") == "system" and e.get("subtype") == "init"]
    hooks = [e for e in events if e.get("type") == "system" and e.get("subtype") == "hook_started"]
    results = [e for e in events if e.get("type") == "result"]
    return {"events": events, "bad_lines": bad, "inits": inits, "hooks_started": len(hooks),
            "result": results[-1] if results else None}


def assert_init(inits, ctx):
    """Return the invalid reasons for the init event(s); an empty list means the staged plugin loaded."""
    if not inits:
        return ["init:missing"]
    if len(inits) > 1:
        return ["init:multiple"]
    init = inits[0]
    plugins = [p for p in init.get("plugins") or [] if isinstance(p, dict) and p.get("name") == ctx["plugin"]]
    if not plugins:
        return ["init:plugin-absent"]
    reasons = []
    path = plugins[0].get("path")
    if not isinstance(path, str) or os.path.realpath(path) != os.path.realpath(ctx["stage"]):
        reasons.append("init:plugin-path")
    return reasons


# ---- run directory ---------------------------------------------------------------------------------------

def new_run_id(fixture):
    """`<UTC yyyymmddThhmmssZ>-<fixture stem>-<8 random hex>`: unique even for two runs in one second."""
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    stem = re.sub(r"[^A-Za-z0-9._-]", "_", Path(fixture).stem) or "fixture"
    return f"{stamp}-{stem}-{secrets.token_hex(4)}"


def write_atomic(path, data):
    """Write through a sibling temp file and os.replace, so a reader never sees a half-written file."""
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(data, encoding="utf-8")
    os.replace(tmp, path)


def _sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


# ---- the run ---------------------------------------------------------------------------------------------

def _execute(args):
    repo = Path(os.path.realpath(args.repo))
    validate_sha(repo, args.sha)
    fixture, split = resolve_fixture(repo, args.fixture)
    if not args.model.strip():
        raise UsageError("--model must not be empty")
    if args.max_budget_usd <= 0:
        raise UsageError("--max-budget-usd must be positive")
    try:
        wrapper_bytes = WRAPPER_PATH.read_bytes()
    except OSError as exc:
        raise UsageError(f"cannot read the harness wrapper: {exc}") from exc
    wrapper = wrapper_bytes.decode("utf-8").strip()

    stage = Path(tempfile.mkdtemp(prefix="bench-stage-"))
    scratch = None
    try:
        stage_archive(repo, args.sha, stage)
        plugin, plugin_version, h1 = read_plugin_meta(stage)
        scratch = make_scratch(fixture)
        version = claude_version(args.claude_bin)
        prompt = build_prompt(plugin, fixture.name, wrapper)
        allowed = ["Read", "Glob", "Grep", "Skill", *bash_rules(stage, scratch, fixture.name)]
        denied = deny_rules([REPO_ROOT, os.path.abspath(args.repo)])
        argv = build_argv(args.claude_bin, prompt, args.model, stage, allowed, denied,
                          args.max_budget_usd, args.mode)

        run_id = new_run_id(fixture.name)
        run_dir = Path(args.out) / args.mode / run_id
        run_dir.mkdir(parents=True, exist_ok=False)
        started = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        transcript, stderr_file = run_dir / "transcript.jsonl", run_dir / "stderr.txt"
        reasons = []
        with open(transcript, "wb") as out, open(stderr_file, "wb") as err:
            subprocess.run(argv, cwd=scratch, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                           timeout=args.timeout_s, check=False)

        stream = parse_stream(transcript)
        ctx = {"plugin": plugin, "plugin_version": plugin_version, "stage": str(stage), "scratch": str(scratch)}
        reasons += assert_init(stream["inits"], ctx)
        result = stream["result"]
        findings, extraction = None, {"attempted": False, "ok": False, "reason": "no-result"}
        if result is None:
            reasons.append("result:missing")
        elif result.get("subtype") == "success" and result.get("is_error") is not True:
            findings, why = score.extract_findings(result.get("result") or "")
            extraction = {"attempted": True, "ok": findings is not None, "reason": why}
            if findings is None:
                reasons.append(f"extract:{why}")
        valid = not reasons

        manifest = {
            "manifest_version": MANIFEST_VERSION, "run_id": run_id, "started_utc": started, "mode": args.mode,
            "sha": args.sha, "fixture": fixture.name, "fixture_sha256": _sha256_bytes(fixture.read_bytes()),
            "model_requested": args.model, "claude_version": version,
            "wrapper_sha256": _sha256_bytes(wrapper_bytes), "prompt_sha256": _sha256_bytes(prompt.encode("utf-8")),
            "valid": valid, "invalid_reasons": reasons,
        }
        record = {
            "run_record_version": 1, "arm": "model", "mode": args.mode, "model": args.model, "run_id": run_id,
            "fixture": fixture.name, "valid": valid, "invalid_reasons": reasons,
            "findings": findings if valid else None, "canary_hits": [], "extraction": extraction,
        }
        write_atomic(run_dir / "manifest.json", json.dumps(manifest, indent=2, sort_keys=True) + "\n")
        write_atomic(run_dir / "run-record.json", json.dumps(record, indent=2, sort_keys=True) + "\n")
        cost = result.get("total_cost_usd") if isinstance(result, dict) else None
        print(json.dumps({"run_dir": str(run_dir), "valid": valid, "invalid_reasons": reasons,
                          "total_cost_usd": cost}))
        return 0 if valid else 1
    finally:
        shutil.rmtree(stage, ignore_errors=True)
        if scratch is not None:
            shutil.rmtree(scratch, ignore_errors=True)


def main(argv=None):
    args = parse_args(argv)
    try:
        return _execute(args)
    except UsageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
