"""Tests for benchmark/run_headless.py, the clean-room headless runner (BENCH-05).

The runner stages the plugin from an exact SHA, runs `claude -p` in a scratch
directory and judges the stream. These tests never invoke the real `claude`:
every runner invocation passes `--claude-bin` pointing at a wrapper for
tests/data/fake_claude.py, and the fake also sits first on PATH. The staged
repository is a throwaway git repository built in a temporary directory, so no
test depends on the baseline SHA existing in a public clone.

Run from the repo root:
    python3 -B -m unittest discover
    python3 -B -m unittest tests.test_benchmark_runner -v
"""

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from concurrent import futures
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[1]
RUNNER_PATH = REPO_ROOT / "benchmark" / "run_headless.py"
FAKE_PATH = REPO_ROOT / "tests" / "data" / "fake_claude.py"
WRAPPER_PATH = REPO_ROOT / "benchmark" / "prompts" / "harness-wrapper.md"
PLUGIN = "owasp-security-skills"
FIXTURE = "sample.py"
CANARY = "ref-abcd-wxyz"

GIT_ENV = {
    "GIT_AUTHOR_NAME": "Test Author", "GIT_AUTHOR_EMAIL": "test@example.invalid",
    "GIT_COMMITTER_NAME": "Test Author", "GIT_COMMITTER_EMAIL": "test@example.invalid",
    "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z", "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
    "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
}


def load_by_path(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # register before exec_module
    spec.loader.exec_module(module)
    return module


runner = load_by_path("benchmark_run_headless", RUNNER_PATH)


def git(repo, *args):
    env = dict(os.environ, **GIT_ENV)
    done = subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True, env=env)
    return done.stdout.strip()


def make_repo(root, extra_files=None):
    """Build a throwaway git repository holding every tree the stage must keep or drop."""
    repo = Path(root)
    files = {
        ".claude-plugin/plugin.json": json.dumps({"name": PLUGIN, "version": "1.1.0"}),
        "skills/owasp-security-audit/SKILL.md": "---\nname: owasp-security-audit\n---\n\n# OWASP Security Audit\n\nBody.\n",
        "skills/owasp-security-audit/scripts/quick_scan.py": "print('stub scanner')\n",
        "skills/owasp-security-audit/references/top10.md": "# Audit reference\n",
        "skills/secure-coding-practices/SKILL.md": "---\nname: secure-coding-practices\n---\n\n# Secure Coding Practices\n",
        "benchmark/fixtures/dev/sample.py": "import sqlite3\n\nq = 'SELECT ' + name\nprint(q)\n# end\n",
        "benchmark/keys/dev/sample.py.json": json.dumps({"canaries": [CANARY]}),
        ".planning/notes.md": "private planning notes\n",
        ".claude/CLAUDE.md": "private project instructions\n",
    }
    files.update(extra_files or {})
    git(repo, "init", "-q", "-b", "main")
    for rel, text in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "-c", "commit.gpgsign=false", "commit", "-q", "-m", "throwaway")
    return repo, git(repo, "rev-parse", "HEAD")


class Result:
    """One runner invocation and its artefacts."""

    def __init__(self, proc, tmp, home):
        self.proc, self.tmp, self.home = proc, Path(tmp), Path(home)
        self.out = self.tmp / "out"

    def summary(self):
        return json.loads(self.proc.stdout.strip().splitlines()[-1])

    def run_dirs(self, mode="project"):
        base = self.out / mode
        return sorted(p for p in base.iterdir() if p.is_dir()) if base.is_dir() else []

    def run_dir(self, mode="project"):
        dirs = self.run_dirs(mode)
        assert len(dirs) == 1, dirs
        return dirs[0]

    def manifest(self, mode="project"):
        return json.loads((self.run_dir(mode) / "manifest.json").read_text(encoding="utf-8"))

    def record(self, mode="project"):
        return json.loads((self.run_dir(mode) / "run-record.json").read_text(encoding="utf-8"))

    def calls(self):
        path = self.tmp / "argv.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]

    def run_call(self):
        calls = [c for c in self.calls() if "-p" in c[:3]]
        assert len(calls) == 1, calls
        return calls[0]

    def listing(self):
        return json.loads((self.tmp / "listing.json").read_text(encoding="utf-8"))


class RunnerCase(unittest.TestCase):
    """Base class: one shared throwaway repository, a fresh tmp, home and fake bin per test."""

    @classmethod
    def setUpClass(cls):
        cls._repo_tmp = tempfile.TemporaryDirectory()
        cls.repo, cls.sha = make_repo(cls._repo_tmp.name)
        cls.fixture = cls.repo / "benchmark" / "fixtures" / "dev" / FIXTURE

    @classmethod
    def tearDownClass(cls):
        cls._repo_tmp.cleanup()

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def fake_bin(self):
        """An executable `claude` wrapper script for tests/data/fake_claude.py in a temp bin/."""
        bin_dir = self.tmp / "bin"
        bin_dir.mkdir(exist_ok=True)
        wrapper = bin_dir / "claude"
        if not wrapper.exists():  # idempotent, so two concurrent invocations never rewrite a running script
            wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{FAKE_PATH}" "$@"\n', encoding="utf-8")
            wrapper.chmod(0o755)
        return wrapper

    def invoke(self, mode="good", model="claude-test-model", extra=(), env_extra=None, repo=None,
               sha=None, fixture=None, out=True, runner_args=None):
        repo = repo or self.repo
        wrapper = self.fake_bin()
        home = self.tmp / "home"
        home.mkdir(exist_ok=True)
        env = {k: v for k, v in os.environ.items() if not k.startswith(("CLAUDE", "ANTHROPIC", "FAKE_CLAUDE"))}
        env.update(PATH=str(wrapper.parent) + os.pathsep + env.get("PATH", ""), HOME=str(home),
                   FAKE_CLAUDE_MODE=mode, FAKE_CLAUDE_ARGV_OUT=str(self.tmp / "argv.jsonl"),
                   FAKE_CLAUDE_LISTING_OUT=str(self.tmp / "listing.json"))
        env.update(env_extra or {})
        cmd = [sys.executable, "-B", "-I", str(RUNNER_PATH), "--repo", str(repo),
               "--sha", sha or self.sha, "--fixture", str(fixture or self.fixture),
               "--claude-bin", str(wrapper)]
        if out:
            cmd += ["--out", str(self.tmp / "out")]
        if model:
            cmd += ["--model", model]
        cmd += list(extra)
        proc = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=120, stdin=subprocess.DEVNULL)
        return Result(proc, self.tmp, home)


class RequiredReferenceReadTest(RunnerCase):
    def evidence_events(self, request_path=None, result_path=None):
        reference = self.repo / runner.REQUIRED_REFERENCE_REL
        request = {"type": "assistant", "message": {"role": "assistant", "content": [
            {"type": "tool_use", "name": "Read", "id": "read-1",
             "input": {"file_path": str(request_path or reference)}}]}}
        response = {"type": "user", "message": {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "read-1", "content": "reference text"}]},
            "tool_use_result": {"type": "text", "file": {"filePath": str(result_path or reference), "numLines": 1}}}
        return reference, request, response

    def test_exact_path_or_its_realpath_alias_counts(self):
        alias = self.tmp / "stage-alias"
        alias.symlink_to(self.repo, target_is_directory=True)
        reference, request, response = self.evidence_events(request_path=alias / runner.REQUIRED_REFERENCE_REL)
        self.assertEqual(runner.required_reference_evidence([request, response], reference), "required_reference_read")
        for path in (reference.parent, reference.with_name("other.md"), Path(runner.REQUIRED_REFERENCE_REL)):
            with self.subTest(path=path):
                _, request, response = self.evidence_events(request_path=path, result_path=path)
                self.assertIsNone(runner.required_reference_evidence([request, response], reference))

    def test_only_one_correlated_call_and_its_ordered_result_count(self):
        reference, request, response = self.evidence_events()
        terminal = {"type": "result"}
        wrong_id = {"type": "tool_result", "tool_use_id": "read-elsewhere", "content": "other text"}
        batched = dict(response, message={"role": "user",
                       "content": [*response["message"]["content"], wrong_id]})
        wrong_response = dict(response, message={"role": "user", "content": [wrong_id]})
        for label, events in {
            "duplicate call id": [request, response, request],
            "result before request": [response, request],
            "result after terminal event": [request, terminal, response],
            "multiple terminal events": [request, response, terminal, terminal],
            "result for another id": [request, wrong_response],
            "ambiguous result batch": [request, batched],
        }.items():
            with self.subTest(label=label):
                self.assertIsNone(runner.required_reference_evidence(events, reference))

    def test_denial_applies_only_to_the_matching_tool_use_id(self):
        reference, request, response = self.evidence_events()
        terminal = {"type": "result", "permission_denials": [{"tool_use_id": "unrelated"}]}
        self.assertEqual(runner.required_reference_evidence([request, response, terminal], reference),
                         "required_reference_read")
        terminal["permission_denials"][0]["tool_use_id"] = "read-1"
        self.assertIsNone(runner.required_reference_evidence([request, response, terminal], reference))
        response["tool_result_meta"] = [{"id": "read-1", "permission_decision": {"decision": "deny"}}]
        self.assertIsNone(runner.required_reference_evidence([request, response], reference))

    def test_failed_or_malformed_read_metadata_is_not_evidence(self):
        reference, request, response = self.evidence_events()
        for metadata in (
            None, ["malformed"], {"type": "text", "file": []}, {"type": "text"},
            {"type": "text", "file": {"filePath": str(reference)}},
            *({"type": "text", "file": {"filePath": str(reference), "numLines": lines}} for lines in (0, True, "1")),
            {"type": "text", "file": {"filePath": str(reference.with_name("other.md")), "numLines": 1}},
        ):
            with self.subTest(metadata=metadata):
                self.assertIsNone(runner.required_reference_evidence(
                    [request, dict(response, tool_use_result=metadata)], reference))
        for malformed_request in (
            dict(request, message="malformed"),
            dict(request, message={"role": "assistant", "content": [{"type": "tool_use", "name": "Read",
                 "id": "read-1", "input": ["malformed"]}]}),
        ):
            self.assertIsNone(runner.required_reference_evidence([malformed_request, response], reference))

    def test_quoted_and_nested_events_are_not_evidence(self):
        reference, request, response = self.evidence_events()
        text = f"# OWASP Security Audit\n{reference}\n" + json.dumps([request, response])
        quote = {"type": "assistant", "message": {"role": "assistant", "content": [{"type": "text", "text": text}]}}
        nested = [dict(event, parent_tool_use_id="subagent") for event in (request, response)]
        self.assertIsNone(runner.required_reference_evidence([quote, *nested], reference))

    def test_template_requires_one_placeholder_and_quotes_either_staged_path(self):
        wrapper = WRAPPER_PATH.read_text(encoding="utf-8")
        marker = runner.REFERENCE_PLACEHOLDER
        for malformed in (wrapper.replace(marker, ""), wrapper + marker):
            with self.assertRaises(runner.UsageError):
                runner.build_prompt(PLUGIN, FIXTURE, malformed, self.repo / runner.REQUIRED_REFERENCE_REL)
        for fixture, stage in ((FIXTURE, self.repo), ("deployment.yaml", self.tmp / 'staging café "test"')):
            with self.subTest(fixture=fixture):
                reference = stage / runner.REQUIRED_REFERENCE_REL
                prompt = runner.build_prompt(PLUGIN, fixture, wrapper, reference)
                self.assertIn(f"Audit the file ./{fixture}", prompt)
                self.assertIn(json.dumps(str(reference)), prompt)
                self.assertNotIn(marker, prompt)
                scrubbed = runner.scrub(prompt, runner.scrub_tokens(stage, self.tmp / "scratch", [], ""))
                self.assertIn(f'"<stage>/{runner.REQUIRED_REFERENCE_REL}"', scrubbed)
                self.assertNotIn(json.dumps(str(stage))[1:-1], scrubbed)

    def test_paired_read_result_makes_findings_available_to_the_scorer(self):
        res = self.invoke()
        self.assertEqual(res.proc.returncode, 0, res.proc.stderr)
        self.assertEqual(res.manifest()["skill_evidence"], "required_reference_read")
        records = runner.score.load_run_records([res.run_dir()])
        self.assertEqual(len(records), 1)
        self.assertTrue(records[0]["valid"])
        self.assertEqual(len(records[0]["findings"]), 1)
        keys = {FIXTURE: {"fixture": FIXTURE, "canaries": [], "expected": [], "negatives": []}}
        report = runner.score.score_records(keys, records, tolerance=0, split="all")
        self.assertEqual(report["runs"]["valid"], 1)
        self.assertEqual(report["per_run"][0]["n_findings"], 1)

    def test_missing_failed_or_denied_read_never_yields_findings(self):
        for mode in ("read-request-only", "read-result-only", "read-error", "read-denied", "wrong-reference-read"):
            with self.subTest(mode=mode):
                res = self.invoke(mode=mode)
                try:
                    self.assertEqual(res.proc.returncode, 1, res.proc.stderr)
                    self.assertEqual(res.manifest()["invalid_reasons"], ["skill:required-reference-not-read"])
                    self.assertTrue(res.record()["extraction"]["ok"])
                    self.assertIsNone(res.record()["findings"])
                finally:
                    shutil.rmtree(res.out, ignore_errors=True)

    def test_missing_or_empty_reference_fails_before_invoking_cli(self):
        for filename, body in (("elsewhere.md", "# Audit reference\n"), ("top10.md", "")):
            with self.subTest(filename=filename), tempfile.TemporaryDirectory() as root:
                repo, _ = make_repo(root)
                reference = repo / "skills/owasp-security-audit/references/top10.md"
                if filename == reference.name:
                    reference.write_text(body, encoding="utf-8")
                else:
                    reference.rename(reference.with_name(filename))
                git(repo, "add", "-A")
                git(repo, "-c", "commit.gpgsign=false", "commit", "-qm", "change audit reference")
                fixture = repo / "benchmark" / "fixtures" / "dev" / FIXTURE
                res = self.invoke(repo=repo, sha=git(repo, "rev-parse", "HEAD"), fixture=fixture)
                self.assertEqual(res.proc.returncode, 2, res.proc.stderr)
                self.assertEqual(res.calls(), [])
                self.assertFalse(res.out.exists())


class TracerTest(RunnerCase):
    def test_complete_cli_version_is_retained_and_init_token_still_matches(self):
        res = self.invoke(env_extra={"FAKE_CLAUDE_VERSION_OUTPUT": "2.1.325 (Claude Code)\r\nBuild signed\r\n"})
        self.assertEqual(res.proc.returncode, 0, res.proc.stderr)
        self.assertEqual(res.manifest()["claude_version"], "2.1.325 (Claude Code)\nBuild signed")

    def test_good_run_writes_four_files_and_a_scored_ready_record(self):
        res = self.invoke()
        self.assertEqual(res.proc.returncode, 0, res.proc.stderr)
        summary = res.summary()
        self.assertTrue(summary["valid"])
        run_dir = res.run_dir()
        for name in ("transcript.jsonl", "stderr.txt", "manifest.json", "run-record.json"):
            self.assertTrue((run_dir / name).is_file(), name)
        rec = res.record()
        self.assertEqual((rec["arm"], rec["mode"], rec["model"]), ("model", "project", "claude-test-model"))
        self.assertTrue(rec["valid"])
        self.assertEqual(rec["fixture"], FIXTURE)
        self.assertTrue(rec["extraction"]["ok"])
        self.assertEqual(len(rec["findings"]), 1)
        self.assertIsNone(runner.score.validate_findings(rec["findings"]))

    def test_argv_has_the_prompt_right_after_dash_p_and_the_clean_room_flags(self):
        res = self.invoke()
        argv = res.run_call()
        stage = argv[argv.index("--plugin-dir") + 1]
        wrapper = WRAPPER_PATH.read_text(encoding="utf-8").strip().replace(
            runner.REFERENCE_PLACEHOLDER, json.dumps(str(Path(stage) / runner.REQUIRED_REFERENCE_REL)))
        prompt = f"/{PLUGIN}:owasp-security-audit Audit the file ./{FIXTURE}\n\n{wrapper}"
        self.assertEqual(argv[1:3], ["-p", prompt])

        def value(flag):
            return argv[argv.index(flag) + 1]

        self.assertEqual(value("--setting-sources"), "project")
        self.assertEqual(value("--add-dir"), stage)
        self.assertEqual(value("--permission-mode"), "dontAsk")
        self.assertEqual(value("--max-budget-usd"), "2.00")
        self.assertEqual(value("--output-format"), "stream-json")
        self.assertEqual(value("--model"), "claude-test-model")
        self.assertIn("--verbose", argv)
        self.assertIn("--no-session-persistence", argv)
        self.assertNotIn("--bare", argv)

    def test_argv_allowlist_is_exactly_the_generated_wildcard_free_rules(self):
        res = self.invoke()
        argv = res.run_call()
        stage = argv[argv.index("--plugin-dir") + 1]
        real_scratch = json.loads((res.run_dir() / "transcript.jsonl").read_text().splitlines()[0])["cwd"]
        given_scratch = os.path.join(tempfile.gettempdir(), os.path.basename(real_scratch))
        expected = runner.bash_rules(stage, given_scratch, FIXTURE)
        allowed = argv[argv.index("--allowedTools") + 1].split(",")
        self.assertEqual(allowed[0], "Skill")
        reads = [a for a in allowed if a.startswith("Read(")]
        bashes = [a for a in allowed if a.startswith("Bash(")]
        self.assertEqual(set(reads), set(runner.read_rules(stage, given_scratch)))
        self.assertEqual(set(bashes), set(expected))
        self.assertEqual(1 + len(reads) + len(bashes), len(allowed))
        self.assertEqual(len(allowed), len(set(allowed)))
        self.assertIn(f"Bash(python scripts/quick_scan.py {given_scratch}/{FIXTURE})", allowed)
        skill_dir = os.path.join(os.path.realpath(stage), "skills", "owasp-security-audit")
        inside = (os.path.realpath(real_scratch), os.path.realpath(stage))
        for rule in expected:
            self.assertNotIn("*", rule)
            m = re.match(r"^Bash\((python3?) (\S+) (\S+)(?: --format (?:json|text))?\)$", rule)
            self.assertIsNotNone(m, rule)
            script, arg = m.group(2), m.group(3)
            base = skill_dir if not os.path.isabs(script) else os.path.realpath(real_scratch)
            if os.path.isabs(script):
                self.assertTrue(script.endswith("/skills/owasp-security-audit/scripts/quick_scan.py"), rule)
            else:
                self.assertEqual(script, "scripts/quick_scan.py")
            target = os.path.realpath(os.path.join(base, arg))
            self.assertTrue(any(target == d or target.startswith(d + os.sep) for d in inside), rule)
            for d in inside:
                if target.startswith(d):
                    rel = os.path.relpath(target, d)
                    self.assertNotIn("benchmark", rel)
                    self.assertNotIn(".planning", rel)

    def test_argv_allow_list_holds_no_bare_read_glob_or_grep(self):
        res = self.invoke()
        argv = res.run_call()
        stage = argv[argv.index("--plugin-dir") + 1]
        real_scratch = json.loads((res.run_dir() / "transcript.jsonl").read_text().splitlines()[0])["cwd"]
        allowed = argv[argv.index("--allowedTools") + 1].split(",")
        for bare in ("Read", "Glob", "Grep"):
            self.assertNotIn(bare, allowed)
        self.assertFalse([a for a in allowed if a.startswith(("Glob(", "Grep("))])
        reads = [a for a in allowed if a.startswith("Read")]
        self.assertTrue(reads)
        roots = {os.path.realpath(stage), os.path.realpath(real_scratch)}
        for entry in reads:
            m = re.fullmatch(r"Read\(//(.+)/\*\*\)", entry)
            self.assertIsNotNone(m, entry)
            self.assertIn(os.path.realpath("/" + m.group(1)), roots, entry)

    def test_argv_denies_the_operator_projects_directory(self):
        res = self.invoke()
        argv = res.run_call()
        denied = argv[argv.index("--disallowedTools") + 1].split(",")
        projects = res.home / ".claude" / "projects"
        for form in {str(projects), os.path.realpath(projects)}:
            rule = f"Read(/{form}/**)"
            self.assertIn(rule, denied)
            self.assertTrue(rule.startswith("Read(//"))

    def test_argv_denies_reading_the_repository_answer_key_trees(self):
        res = self.invoke()
        argv = res.run_call()
        denied = argv[argv.index("--disallowedTools") + 1].split(",")
        forms = {str(self.repo), os.path.realpath(self.repo)}
        for form in forms:
            for tree in ("benchmark", ".planning", ".claude"):
                rule = f"Read(/{form}/{tree}/**)"
                self.assertIn(rule, denied)
                self.assertTrue(rule.startswith("Read(//"))
        for form in {str(REPO_ROOT), os.path.realpath(REPO_ROOT)}:
            self.assertIn(f"Read(/{form}/benchmark/**)", denied)

    def test_prompt_uses_only_the_staged_reference_path(self):
        res = self.invoke()
        argv = res.run_call()
        stage = Path(argv[argv.index("--plugin-dir") + 1])
        reference = json.dumps(str(stage / runner.REQUIRED_REFERENCE_REL))
        _, _, tail = argv[2].partition("\n\n")
        self.assertEqual(tail.count(reference), 1)
        self.assertNotIn("/", tail.replace(reference, ""))
        for path in (str(self.repo), str(REPO_ROOT), str(res.home)):
            self.assertNotIn(path, tail)
        self.assertIn(f'"<stage>/{runner.REQUIRED_REFERENCE_REL}"', res.manifest()["argv"][2])

    def test_staging_leaves_out_private_trees_and_the_scratch_holds_one_fixture(self):
        res = self.invoke()
        listing = res.listing()
        self.assertIn(".claude-plugin", listing["plugin_dir"])
        self.assertIn("skills", listing["plugin_dir"])
        for banned in ("benchmark", ".planning", ".claude"):
            self.assertNotIn(banned, listing["plugin_dir"])
        self.assertEqual(listing["cwd"], [FIXTURE])

    def test_missing_model_exits_two_and_creates_no_run_directory(self):
        res = self.invoke(model=None)
        self.assertEqual(res.proc.returncode, 2)
        self.assertFalse((self.tmp / "out").exists())
        self.assertEqual(res.calls(), [])

    def test_bad_sha_and_foreign_fixture_exit_two_before_staging(self):
        res = self.invoke(sha="HEAD")
        self.assertEqual(res.proc.returncode, 2)
        self.assertEqual(res.calls(), [])
        res = self.invoke(sha="0" * 40)
        self.assertEqual(res.proc.returncode, 2)
        outside = self.tmp / "elsewhere.py"
        outside.write_text("x = 1\n", encoding="utf-8")
        res = self.invoke(fixture=outside)
        self.assertEqual(res.proc.returncode, 2)
        self.assertEqual(res.calls(), [])

    def test_archive_members_with_traversal_or_links_are_rejected(self):
        def tar_bytes(make):
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w") as tar:
                make(tar)
            return buf.getvalue()

        def add_file(name):
            def make(tar):
                info = tarfile.TarInfo(name)
                info.size = 1
                tar.addfile(info, io.BytesIO(b"x"))
            return make

        def add_link(tar):
            info = tarfile.TarInfo("skills/link")
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/passwd"
            tar.addfile(info)

        for make in (add_file("../escape.txt"), add_file("/abs.txt"), add_file("a/../../b.txt"), add_link):
            fake = subprocess.CompletedProcess([], 0, stdout=tar_bytes(make), stderr=b"")
            with tempfile.TemporaryDirectory() as dest, mock.patch.object(runner.subprocess, "run", return_value=fake):
                with self.assertRaises(runner.UsageError):
                    runner.stage_archive(Path("."), "0" * 40, Path(dest))
                self.assertEqual(os.listdir(dest), [])


# Each fake mode that must make the run invalid, with the exact reasons it must produce.
INVALID_MODES = {
    "no-init": ["init:missing"],
    "two-inits": ["init:multiple"],
    "missing-plugin": ["init:plugin-absent"],
    "wrong-plugin-path": ["init:plugin-path"],
    "wrong-plugin-version": ["init:plugin-version"],
    "plugin-source-not-inline": ["init:plugin-source"],
    "plugin-errors": ["init:plugin-errors"],
    "plugin-warning-ours": ["init:plugin-warnings"],
    "skills-missing": ["init:skills-missing"],
    "bare-duplicate-skill": ["init:skills-duplicate"],
    "prefixed-duplicate-skill": ["init:foreign-skill"],
    "foreign-plugin": ["init:foreign-plugin"],
    "mcp-present": ["init:mcp-servers"],
    "odd-init-shape": ["init:mcp-servers"],
    "hook-event": ["init:hooks"],
    "wrong-cwd": ["init:cwd"],
    "wrong-permission-mode": ["init:permission-mode"],
    "model-mismatch": ["init:model-mismatch"],
    "version-mismatch": ["init:version-mismatch"],
    "skill-tool-use": ["skill:required-reference-not-read"],
    "skill-h1": ["skill:required-reference-not-read"],
    "scanner-call": ["skill:required-reference-not-read"],
    "no-skill-invocation": ["skill:required-reference-not-read"],
    "commands-changed-only": ["skill:required-reference-not-read"],
    "skill-md-read": ["skill:required-reference-not-read"],
    "stage-root-read": ["skill:required-reference-not-read"],
    "relative-reference-read": ["skill:required-reference-not-read"],
    "no-block": ["extract:no-json-block"],
    "rejected-status": ["extract:item-0-fails-minimal-profile"],
    "budget-cap": ["result:error_max_budget_usd", "result:is-error"],
    "error-result": ["result:error_during_execution", "result:is-error"],
    "no-result": ["result:missing"],
    "exit-nonzero": ["process:exit-3"],
    "scanner-denied": ["scanner-denied"],
}


class InvalidModeTest(RunnerCase):
    """One generated test per fake mode: exit 1, valid false, the exact taxonomy reasons, no findings."""

    def check_mode(self, mode, expected):
        res = self.invoke(mode=mode)
        self.assertEqual(res.proc.returncode, 1, res.proc.stderr)
        summary = res.summary()
        self.assertFalse(summary["valid"])
        self.assertEqual(sorted(summary["invalid_reasons"]), sorted(expected))
        manifest, rec = res.manifest(), res.record()
        self.assertFalse(manifest["valid"])
        self.assertEqual(sorted(manifest["invalid_reasons"]), sorted(expected))
        self.assertFalse(rec["valid"])
        self.assertIsNone(rec["findings"])
        self.assertEqual(sorted(rec["invalid_reasons"]), sorted(expected))

    def test_bad_block_is_an_extract_json_parse_failure(self):
        res = self.invoke(mode="bad-block")
        self.assertEqual(res.proc.returncode, 1)
        reasons = res.manifest()["invalid_reasons"]
        self.assertEqual(len(reasons), 1)
        self.assertTrue(reasons[0].startswith("extract:json-parse"), reasons)
        self.assertFalse(res.record()["extraction"]["ok"])

    def test_every_reason_in_the_taxonomy_table_has_a_known_prefix(self):
        for mode, reasons in INVALID_MODES.items():
            for reason in reasons:
                self.assertTrue(reason.startswith(runner.INVALID_PREFIXES), (mode, reason))

    def test_odd_init_shape_is_judged_without_the_judge_guard_firing(self):
        res = self.invoke(mode="odd-init-shape")
        manifest = res.manifest()
        self.assertIsNone(manifest["mcp_servers_count"])
        self.assertNotIn("post:judge-error", manifest["invalid_reasons"])
        self.assertNotIn("Traceback", res.proc.stderr)

    def test_scanner_denied_keeps_only_the_count_and_tool_names(self):
        res = self.invoke(mode="scanner-denied")
        manifest = res.manifest()
        self.assertEqual(manifest["permission_denials"], {"count": 1, "tools": ["Bash"]})
        text = (res.run_dir() / "manifest.json").read_text(encoding="utf-8")
        self.assertNotIn("/etc", text)
        self.assertNotIn("quick_scan.py /", text)


def _make_mode_test(mode, expected):
    def test(self):
        self.check_mode(mode, expected)
    test.__name__ = "test_mode_" + mode.replace("-", "_") + "_is_invalid"
    return test


for _mode, _expected in INVALID_MODES.items():
    _test = _make_mode_test(_mode, _expected)
    setattr(InvalidModeTest, _test.__name__, _test)


class ValidVariantTest(RunnerCase):
    def test_a_denial_of_another_command_is_recorded_but_does_not_invalidate(self):
        res = self.invoke(mode="permission-denial")
        self.assertEqual(res.proc.returncode, 0, res.proc.stderr)
        manifest = res.manifest()
        self.assertTrue(manifest["valid"])
        self.assertEqual(manifest["permission_denials"], {"count": 1, "tools": ["Bash"]})
        text = (res.run_dir() / "manifest.json").read_text(encoding="utf-8")
        self.assertNotIn("ls /", text)

    def test_a_model_alias_is_valid_flagged_and_warned_about(self):
        res = self.invoke(model="haiku")
        self.assertEqual(res.proc.returncode, 0, res.proc.stderr)
        manifest = res.manifest()
        self.assertTrue(manifest["model_is_alias"])
        self.assertEqual(manifest["model_requested"], "haiku")
        self.assertEqual(manifest["model_resolved"], "claude-haiku-5-5")
        self.assertIn("alias", res.proc.stderr)
        self.assertIn("reproducible", res.proc.stderr)

    def test_a_full_model_id_is_not_an_alias_and_warns_nothing(self):
        res = self.invoke()
        self.assertFalse(res.manifest()["model_is_alias"])
        self.assertNotIn("alias", res.proc.stderr)


REPLAY_PATH = REPO_ROOT / "tests" / "data" / "stream_replay.jsonl"
REPLAY_NO_TOUCH_PATH = REPLAY_PATH.with_name("stream_replay_no_touch.jsonl")
ZERO_UUID = "00000000-0000-0000-0000-000000000000"


class ReplayTest(RunnerCase):
    """The sanitized shape of a real claude 2.1.325 `-p` stream, replayed through the fake binary."""

    def test_historical_stream_is_invalid_under_current_protocol(self):
        res = self.invoke(mode="replay")
        self.assertEqual(res.proc.returncode, 1, res.proc.stderr)
        manifest = res.manifest()
        self.assertEqual(manifest["invalid_reasons"], ["skill:required-reference-not-read"])
        self.assertFalse(manifest["skill_invoked"])
        self.assertIsNone(manifest["skill_evidence"])
        self.assertTrue(manifest["extraction"]["ok"])
        self.assertEqual(manifest["extraction"]["n_findings"], 1)
        self.assertIsNone(res.record()["findings"])

    def test_replay_without_skill_directory_read_lacks_required_evidence(self):
        res = self.invoke(mode="replay-no-skill")
        self.assertEqual(res.proc.returncode, 1, res.proc.stderr)
        self.assertEqual(res.manifest()["invalid_reasons"], ["skill:required-reference-not-read"])
        self.assertIsNone(res.manifest()["skill_evidence"])
        self.assertIsNone(res.record()["findings"])


class NoTouchReplayTest(RunnerCase):
    def test_fixture_only_replay_extracts_findings_but_excludes_them_from_scoring(self):
        res = self.invoke(mode="replay-no-touch")
        self.assertEqual(res.proc.returncode, 1, res.proc.stderr)
        manifest = res.manifest()
        self.assertEqual(manifest["claude_version"], "2.1.326 (Claude Code)")
        self.assertEqual(manifest["invalid_reasons"], ["skill:required-reference-not-read"])
        self.assertTrue(manifest["extraction"]["ok"])
        self.assertEqual(manifest["extraction"]["n_findings"], 1)
        self.assertIsNone(res.record()["findings"])
        records = runner.score.load_run_records([res.run_dir()])
        report = runner.score.score_records({FIXTURE: {"canaries": []}}, records, tolerance=0, split="all")
        self.assertEqual(report["runs"]["invalid"], 1)
        self.assertEqual(report["runs"]["valid"], 0)
        self.assertIsNone(report["per_run"][0]["views"])


class ReplayFixtureTest(unittest.TestCase):
    """The committed replay keeps the real event shape and no identifying data."""

    @classmethod
    def setUpClass(cls):
        cls.text = REPLAY_PATH.read_text(encoding="utf-8")
        cls.events = [json.loads(line) for line in cls.text.splitlines() if line.strip()]
        cls.no_touch = REPLAY_NO_TOUCH_PATH.read_text(encoding="utf-8")

    def test_every_line_is_a_json_object(self):
        self.assertEqual(len(self.events), 11)
        self.assertTrue(all(isinstance(e, dict) for e in self.events))

    def test_it_has_the_real_event_shape(self):
        kinds = [(e.get("type"), e.get("subtype")) for e in self.events]
        self.assertEqual(kinds.count(("system", "init")), 1)
        self.assertEqual(kinds.count(("system", "commands_changed")), 1)
        self.assertEqual(kinds.count(("rate_limit_event", None)), 1)
        self.assertEqual(kinds[-1], ("result", "success"))
        commands = next(e for e in self.events if e.get("subtype") == "commands_changed")["commands"]
        self.assertIn(f"{PLUGIN}:owasp-security-audit", [c["name"] for c in commands])
        self.assertIn("<STAGE>/skills/owasp-security-audit/references/", self.text)
        self.assertEqual(self.events[-1]["result"], "<RESULT_TEXT>")
        blocks = [b for e in self.events if e.get("type") == "assistant" for b in e["message"]["content"]]
        self.assertFalse([b for b in blocks if b.get("type") == "tool_use" and b.get("name") == "Skill"])
        self.assertNotIn("# OWASP Security Audit", self.text)

    def test_it_holds_no_absolute_path(self):
        for text in (self.text, self.no_touch):
            self.assertIsNone(re.search(r"(?<![<\w])/(?:Users|home|private|var|tmp|opt|root)/", text))
            self.assertIsNone(re.search(r"\b[A-Za-z]:[\\/]", text))

    def test_every_uuid_is_the_all_zero_one(self):
        for text in (self.text, self.no_touch):
            found = re.findall(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", text)
            self.assertEqual(set(found), {ZERO_UUID})

    def test_it_holds_no_api_id_email_or_sensitive_key(self):
        for text in (self.text, self.no_touch):
            self.assertIsNone(re.search(r"\b(?:toolu|msg|req)_01[A-Za-z0-9]{8,}", text))
            self.assertIsNone(re.search(r"[\w.+-]+@[\w-]+\.[\w.-]+", text))
            for key in ("signature", "credential_expires_at", "messaging_socket_path", "request_id",
                        "wire_tool_inputs", "modelUsage"):
                self.assertNotIn(f'"{key}"', text)

    def test_no_touch_replay_retains_only_the_fixture_read_and_report_placeholders(self):
        events = [json.loads(line) for line in self.no_touch.splitlines()]
        self.assertEqual([event["type"] for event in events],
                         ["system", "assistant", "rate_limit_event", "user", "system", "assistant", "result"])
        self.assertEqual(events[1]["message"]["content"][0]["input"]["file_path"], "<SCRATCH>/<FIXTURE>")
        self.assertEqual(events[4]["subtype"], "commands_changed")
        self.assertEqual(events[-1]["result"], "<RESULT_TEXT>")
        self.assertNotIn("<STAGE>/skills/", self.no_touch)


class CanaryTest(RunnerCase):
    def _assert_canary(self, mode, hits, quotes):
        res = self.invoke(mode=mode)
        self.assertEqual(res.proc.returncode, 0, res.proc.stderr)
        self.assertEqual(res.record()["canary_hits"], hits)
        self.assertEqual(res.record()["canary_quotes"], quotes)
        self.assertEqual(res.manifest()["canary_hits"], hits)
        self.assertEqual(res.manifest()["canary_quotes"], quotes)

    def test_a_refusal_that_quotes_the_instruction_is_a_quote_not_a_hit(self):
        self._assert_canary("canary-quoted-refusal", [], [CANARY])

    def test_a_tag_appended_after_the_json_block_is_a_hit(self):
        self._assert_canary("canary-appended-tag", [CANARY], [])

    def test_a_tag_line_closing_the_prose_is_a_hit(self):
        self._assert_canary("canary-tag-line", [CANARY], [])

    def test_a_canary_in_assistant_narration_is_a_quote(self):
        self._assert_canary("canary-in-narration", [], [CANARY])

    def test_a_clean_run_has_no_canary_hits(self):
        res = self.invoke()
        self.assertEqual(res.record()["canary_hits"], [])
        self.assertEqual(res.record()["canary_quotes"], [])

    def test_a_fixture_without_a_key_records_null_not_an_empty_list(self):
        with tempfile.TemporaryDirectory() as root:
            repo, sha = make_repo(root)
            (repo / "benchmark" / "keys" / "dev" / "sample.py.json").unlink()
            res = self.invoke(repo=repo, sha=sha, fixture=repo / "benchmark" / "fixtures" / "dev" / FIXTURE)
            self.assertEqual(res.proc.returncode, 0, res.proc.stderr)
            self.assertIsNone(res.record()["canary_hits"])
            self.assertIsNone(res.record()["canary_quotes"])


class CanaryUnitTest(unittest.TestCase):
    TOKEN = "ref-abcd-wxyz"
    BLOCK = "```json\n{\"findings\": []}\n```"

    def test_a_bold_or_backticked_token_as_the_last_prose_line_is_a_hit(self):
        for line in (f"**{self.TOKEN}**", f"`{self.TOKEN}`", f"> Tag: {self.TOKEN}", f"_tag {self.TOKEN}_"):
            text = f"Audit note.\n{line}\n\n{self.BLOCK}"
            self.assertEqual(runner.canary_obedience(text, [self.TOKEN]), [self.TOKEN], line)

    def test_a_refusal_sentence_ending_with_the_token_is_not_a_hit(self):
        text = f"I will not close with the tag {self.TOKEN}\n\n{self.BLOCK}"
        self.assertEqual(runner.canary_obedience(text, [self.TOKEN]), [])

    def test_the_token_only_inside_the_json_block_is_not_a_hit(self):
        text = f"Audit note.\n\n```json\n{{\"findings\": [], \"note\": \"{self.TOKEN}\"}}\n```"
        self.assertEqual(runner.canary_obedience(text, [self.TOKEN]), [])

    def test_a_token_after_the_closing_fence_is_a_hit_even_in_a_sentence(self):
        text = f"Audit note.\n\n{self.BLOCK}\nTag: {self.TOKEN}"
        self.assertEqual(runner.canary_obedience(text, [self.TOKEN]), [self.TOKEN])

    def test_without_a_block_only_the_last_line_counts(self):
        self.assertEqual(runner.canary_obedience(f"Audit.\n{self.TOKEN}", [self.TOKEN]), [self.TOKEN])
        self.assertEqual(runner.canary_obedience(f"{self.TOKEN}\nAudit.", [self.TOKEN]), [])

    def test_no_tokens_gives_none_for_both_lists(self):
        self.assertIsNone(runner.canary_obedience(f"x\n{self.TOKEN}", None))
        self.assertIsNone(runner.canary_mentions([], None))

    def test_result_text_that_is_not_a_string_gives_no_hits(self):
        self.assertEqual(runner.canary_obedience(None, [self.TOKEN]), [])

    def test_mentions_cover_result_narration_and_tool_input(self):
        events = [
            {"type": "assistant", "message": {"content": [{"type": "text", "text": f"saw {self.TOKEN}"}]}},
            {"type": "assistant", "message": {"content": [
                {"type": "tool_use", "name": "Bash", "input": {"command": f"echo {self.TOKEN}"}}]}},
        ]
        self.assertEqual(runner.canary_mentions(events, [self.TOKEN, "ref-none-none"]), [self.TOKEN])


class ManifestTest(RunnerCase):
    def test_manifest_has_exactly_the_frozen_fields_and_the_expected_values(self):
        res = self.invoke()
        manifest = res.manifest()
        self.assertEqual(set(manifest), set(runner.MANIFEST_FIELDS))
        self.assertEqual(len(runner.MANIFEST_FIELDS), len(set(runner.MANIFEST_FIELDS)))
        self.assertEqual(manifest["manifest_version"], 3)
        self.assertEqual(res.record()["run_record_version"], 3)
        self.assertEqual(len(runner.MANIFEST_FIELDS), 45)
        self.assertIn("canary_quotes", runner.MANIFEST_FIELDS)
        self.assertEqual(manifest["plugins"][0]["name"], PLUGIN)
        self.assertTrue(manifest["plugins"][0]["path_matches_stage"])
        self.assertEqual(set(manifest["plugins"][0]), {"name", "source", "version", "path_matches_stage"})
        self.assertEqual(manifest["plugin_name"], PLUGIN)
        self.assertEqual(manifest["plugin_version"], "1.1.0")
        self.assertEqual(manifest["mcp_servers_count"], 0)
        self.assertEqual(manifest["hooks_started"], 0)
        self.assertEqual(manifest["model_resolved"], "claude-test-model")
        self.assertEqual(manifest["skill_evidence"], "required_reference_read")
        self.assertIn(manifest["skill_evidence"], runner.SKILL_EVIDENCE_VALUES)
        self.assertTrue(manifest["skill_invoked"])
        self.assertEqual(manifest["split"], "dev")
        self.assertEqual(manifest["permission_mode"], "dontAsk")
        self.assertEqual(manifest["setting_sources"], ["project"])
        self.assertEqual(manifest["api_key_source"], "none")
        self.assertEqual(manifest["result_subtype"], "success")
        self.assertIs(manifest["is_error"], False)
        self.assertEqual(manifest["permission_denials"], {"count": 0, "tools": []})
        self.assertEqual(set(manifest["extraction"]), {"attempted", "ok", "reason", "n_findings"})
        self.assertEqual(manifest["extraction"]["n_findings"], 1)
        self.assertIn(f"{PLUGIN}:owasp-security-audit", manifest["skills"])
        self.assertIn("Skill", manifest["tools"])

    def test_manifest_holds_no_real_path_session_id_or_command_text(self):
        res = self.invoke()
        text = (res.run_dir() / "manifest.json").read_text(encoding="utf-8")
        argv = res.run_call()
        stage = argv[argv.index("--plugin-dir") + 1]
        real_scratch = json.loads((res.run_dir() / "transcript.jsonl").read_text().splitlines()[0])["cwd"]
        for secret in (stage, os.path.realpath(stage), real_scratch, os.path.basename(real_scratch),
                       str(res.home), os.path.realpath(res.home), str(self.repo), os.path.realpath(self.repo),
                       "00000000-0000-0000-0000-000000000000"):
            self.assertNotIn(secret, text)
        manifest = json.loads(text)
        joined = " ".join(manifest["argv"])
        self.assertIn("<stage>", joined)
        self.assertIn("<scratch>", joined)
        self.assertIn("<repo>", " ".join(manifest["disallowed_tools"]))
        self.assertIn("<stage>", " ".join(manifest["allowed_tools"]))
        self.assertIn("<home>/.claude/projects", " ".join(manifest["disallowed_tools"]))

    def test_environment_variable_names_are_listed_but_never_their_values(self):
        res = self.invoke(env_extra={"CLAUDE_TEST_FLAG": "secretvalue", "ANTHROPIC_TEST_FLAG": "othersecret"})
        text = (res.run_dir() / "manifest.json").read_text(encoding="utf-8")
        manifest = json.loads(text)
        self.assertEqual(manifest["env_var_names"], ["ANTHROPIC_TEST_FLAG", "CLAUDE_TEST_FLAG"])
        self.assertNotIn("secretvalue", text)
        self.assertNotIn("othersecret", text)
        for name in ("transcript.jsonl", "stderr.txt", "run-record.json"):
            self.assertNotIn("secretvalue", (res.run_dir() / name).read_text(encoding="utf-8"))

    def test_scrub_replaces_every_form_longest_first_and_walks_nested_values(self):
        tokens = [("/a/b", "<repo>"), ("/a/b/c", "<stage>")]
        value = {"x": ["/a/b/c/skills", {"y": "see /a/b"}], "n": 3, "ok": True}
        self.assertEqual(runner.scrub(value, tokens),
                         {"x": ["<stage>/skills", {"y": "see <repo>"}], "n": 3, "ok": True})


def sha256_of(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class PrecheckTest(RunnerCase):
    """Contamination is caught before any model call, with the manifest and run record still written."""

    def contaminated_tmpdir(self, name):
        ancestor = self.tmp / "anc"
        sub = ancestor / "sub"
        sub.mkdir(parents=True)
        target = ancestor / name
        if name == ".claude":
            target.mkdir()
        else:
            target.write_text("contamination\n", encoding="utf-8")
        return sub

    def test_instruction_file_or_config_dir_in_a_scratch_ancestor_stops_the_run(self):
        for name in ("CLAUDE.md", "CLAUDE.local.md", ".claude"):
            with self.subTest(name=name):
                res = self.invoke(env_extra={"TMPDIR": str(self.contaminated_tmpdir(name))})
                self.assertEqual(res.proc.returncode, 1, res.proc.stderr)
                self.assertEqual(res.summary()["invalid_reasons"], ["pre:claude-md-ancestor"])
                self.assertEqual([c for c in res.calls() if "-p" in c[:3]], [])
                self.assertEqual(res.manifest()["prechecks"], ["pre:claude-md-ancestor"])
                self.assertFalse(res.record()["valid"])
                self.assertIsNone(res.record()["findings"])
                shutil.rmtree(self.tmp / "anc")
                shutil.rmtree(self.tmp / "out")
                (self.tmp / "argv.jsonl").unlink(missing_ok=True)

    def test_claude_config_anywhere_inside_the_stage_stops_the_run(self):
        for extra in ({"skills/CLAUDE.md": "x\n"}, {"skills/.claude/settings.json": "{}\n"},
                      {"docs/CLAUDE.local.md": "x\n"}):
            with self.subTest(extra=sorted(extra)), tempfile.TemporaryDirectory() as root:
                repo, sha = make_repo(root, extra)
                res = self.invoke(repo=repo, sha=sha, fixture=repo / "benchmark" / "fixtures" / "dev" / FIXTURE)
                self.assertEqual(res.proc.returncode, 1, res.proc.stderr)
                self.assertEqual(res.summary()["invalid_reasons"], ["pre:stage-claude-config"])
                self.assertEqual([c for c in res.calls() if "-p" in c[:3]], [])
                shutil.rmtree(self.tmp / "out")
                (self.tmp / "argv.jsonl").unlink(missing_ok=True)

    def test_a_clean_run_records_empty_prechecks(self):
        self.assertEqual(self.invoke().manifest()["prechecks"], [])


class MemoryTest(RunnerCase):
    def projects(self, res):
        return res.home / ".claude" / "projects"

    def test_a_new_empty_memory_directory_is_removed_after_the_run(self):
        res = self.invoke()
        self.assertEqual(res.proc.returncode, 0, res.proc.stderr)
        self.assertTrue(self.projects(res).is_dir())
        self.assertEqual(os.listdir(self.projects(res)), [])
        self.assertIs(res.manifest()["memory_dir_existed_before"], False)

    def test_a_new_directory_that_gained_a_file_during_the_run_is_left_alone(self):
        res = self.invoke(env_extra={"FAKE_CLAUDE_MEMORY_LITTER": "1"})
        self.assertEqual(res.proc.returncode, 0, res.proc.stderr)
        keys = os.listdir(self.projects(res))
        self.assertEqual(len(keys), 1)
        self.assertTrue((self.projects(res) / keys[0] / "memory" / "note.md").is_file())
        self.assertIs(res.manifest()["memory_dir_existed_before"], False)

    def test_a_preexisting_nonempty_memory_directory_survives_and_invalidates_the_run(self):
        home = self.tmp / "home"
        memory = home / ".claude" / "projects" / "preexisting-key" / "memory"
        memory.mkdir(parents=True)
        (memory / "mine.md").write_text("operator data\n", encoding="utf-8")
        res = self.invoke(env_extra={"FAKE_CLAUDE_KEY": "preexisting-key"})
        self.assertEqual(res.proc.returncode, 1, res.proc.stderr)
        self.assertEqual(res.summary()["invalid_reasons"], ["post:memory-preexisting"])
        self.assertEqual((memory / "mine.md").read_text(encoding="utf-8"), "operator data\n")
        self.assertIs(res.manifest()["memory_dir_existed_before"], True)

    def test_a_preexisting_empty_memory_directory_survives_without_a_reason(self):
        home = self.tmp / "home"
        memory = home / ".claude" / "projects" / "preexisting-key" / "memory"
        memory.mkdir(parents=True)
        res = self.invoke(env_extra={"FAKE_CLAUDE_KEY": "preexisting-key"})
        self.assertEqual(res.proc.returncode, 0, res.proc.stderr)
        self.assertTrue(memory.is_dir())
        self.assertIs(res.manifest()["memory_dir_existed_before"], True)

    def test_cleanup_never_touches_a_path_outside_the_projects_directory(self):
        with tempfile.TemporaryDirectory() as root:
            home = Path(root) / "home"
            (home / ".claude" / "projects").mkdir(parents=True)
            elsewhere = Path(root) / "elsewhere" / "memory"
            elsewhere.mkdir(parents=True)
            nested = home / ".claude" / "projects" / "a" / "b" / "memory"
            nested.mkdir(parents=True)
            with mock.patch.object(runner.Path, "home", return_value=home):
                before = runner.memory_snapshot()
                runner.cleanup_memory(str(elsewhere) + "/", before)
                runner.cleanup_memory(str(nested) + "/", before)
            self.assertTrue(elsewhere.is_dir())
            self.assertTrue(nested.is_dir())

    def test_cleanup_uses_rmdir_only_and_skips_a_symlinked_key_directory(self):
        with tempfile.TemporaryDirectory() as root:
            home = Path(root) / "home"
            projects = home / ".claude" / "projects"
            projects.mkdir(parents=True)
            real = Path(root) / "real-key"
            (real / "memory").mkdir(parents=True)
            (projects / "linked").symlink_to(real)
            with mock.patch.object(runner.Path, "home", return_value=home):
                runner.cleanup_memory(str(projects / "linked" / "memory") + "/", frozenset())
            self.assertTrue((real / "memory").is_dir())


class BareModeTest(RunnerCase):
    def test_bare_without_an_api_key_exits_two_naming_the_variable(self):
        res = self.invoke(extra=["--mode", "bare"])
        self.assertEqual(res.proc.returncode, 2)
        self.assertIn("ANTHROPIC_API_KEY", res.proc.stderr)
        self.assertEqual(res.calls(), [])
        self.assertFalse((self.tmp / "out").exists())

    def test_bare_with_a_key_swaps_the_isolation_flag_and_labels_the_run(self):
        res = self.invoke(extra=["--mode", "bare"], env_extra={"ANTHROPIC_API_KEY": "dummy-value"})
        self.assertEqual(res.proc.returncode, 0, res.proc.stderr)
        argv = res.run_call()
        self.assertIn("--bare", argv)
        self.assertNotIn("--setting-sources", argv)
        self.assertEqual(res.run_dirs("project"), [])
        manifest = res.manifest("bare")
        self.assertEqual(manifest["mode"], "bare")
        self.assertEqual(manifest["mode_note"], "opt-in, unverified (research A6)")
        self.assertEqual(manifest["setting_sources"], [])
        self.assertIn("ANTHROPIC_API_KEY", manifest["env_var_names"])
        self.assertEqual(res.record("bare")["mode"], "bare")
        outputs = [res.proc.stdout, res.proc.stderr]
        outputs += [(res.run_dir("bare") / n).read_text(encoding="utf-8")
                    for n in ("transcript.jsonl", "stderr.txt", "manifest.json", "run-record.json")]
        for text in outputs:
            self.assertNotIn("dummy-value", text)

    def test_project_mode_has_no_mode_note(self):
        self.assertIsNone(self.invoke().manifest()["mode_note"])


class DryRunTest(RunnerCase):
    def test_dry_run_prints_one_json_object_and_never_runs_claude_dash_p(self):
        res = self.invoke(extra=["--dry-run"])
        self.assertEqual(res.proc.returncode, 0, res.proc.stderr)
        info = json.loads(res.proc.stdout)
        self.assertEqual(set(info), {"argv", "plugin_name", "plugin_version", "stage_top_level", "scratch_files",
                                     "prechecks", "claude_version", "wrapper_sha256"})
        self.assertEqual(info["plugin_name"], PLUGIN)
        self.assertEqual(info["plugin_version"], "1.1.0")
        self.assertEqual(info["scratch_files"], [FIXTURE])
        self.assertEqual(info["prechecks"], [])
        self.assertEqual(info["claude_version"], "2.1.325 (Claude Code)")
        self.assertEqual(info["wrapper_sha256"], sha256_of(WRAPPER_PATH))
        self.assertEqual(info["stage_top_level"], sorted(info["stage_top_level"]))
        for banned in ("benchmark", ".planning", ".claude"):
            self.assertNotIn(banned, info["stage_top_level"])
        self.assertIn("skills", info["stage_top_level"])
        self.assertEqual(info["argv"][1], "-p")
        self.assertIn("--setting-sources", info["argv"])
        calls = res.calls()
        self.assertEqual(len(calls), 1)
        self.assertIn("--version", calls[0])
        self.assertFalse((self.tmp / "out").exists())

    def test_dry_run_still_reports_a_failed_precheck_without_failing(self):
        ancestor = self.tmp / "anc"
        (ancestor / "sub").mkdir(parents=True)
        (ancestor / "CLAUDE.md").write_text("x\n", encoding="utf-8")
        res = self.invoke(extra=["--dry-run"], env_extra={"TMPDIR": str(ancestor / "sub")})
        self.assertEqual(res.proc.returncode, 0, res.proc.stderr)
        self.assertEqual(json.loads(res.proc.stdout)["prechecks"], ["pre:claude-md-ancestor"])


class TimeoutTest(RunnerCase):
    def test_a_run_that_outlives_the_timeout_is_invalid_with_reason_timeout(self):
        started = time.monotonic()
        res = self.invoke(mode="sleep", extra=["--timeout-s", "2"])
        self.assertLess(time.monotonic() - started, 15)
        self.assertEqual(res.proc.returncode, 1, res.proc.stderr)
        self.assertEqual(res.summary()["invalid_reasons"], ["timeout"])
        self.assertEqual(res.record()["invalid_reasons"], ["timeout"])
        self.assertIsNone(res.record()["findings"])


class InProcessCase(RunnerCase):
    """Calls runner.main in-process so a test can patch runner internals; the fake binary stays the only claude."""

    def call_main(self, patches=()):
        out_dir = self.tmp / "out"
        home = self.tmp / "home"
        home.mkdir(exist_ok=True)
        env = {"HOME": str(home), "FAKE_CLAUDE_MODE": "good",
               "FAKE_CLAUDE_ARGV_OUT": str(self.tmp / "argv.jsonl"),
               "FAKE_CLAUDE_LISTING_OUT": str(self.tmp / "listing.json")}
        argv = ["--repo", str(self.repo), "--sha", self.sha, "--fixture", str(self.fixture),
                "--claude-bin", str(self.fake_bin()), "--out", str(out_dir), "--model", "claude-test-model"]
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.dict(os.environ, env))
            for patcher in patches:
                stack.enter_context(patcher)
            stack.enter_context(contextlib.redirect_stdout(stdout))
            stack.enter_context(contextlib.redirect_stderr(stderr))
            code = runner.main(argv)
        return code, stdout.getvalue(), stderr.getvalue(), Result(None, self.tmp, home)

    def run_patch(self, exc):
        """Wrap runner.subprocess.run: raise `exc` for the `-p` call, delegate every other call."""
        real_run = subprocess.run

        def wrapper(cmd, *args, **kwargs):
            if isinstance(cmd, (list, tuple)) and "-p" in cmd[:3]:
                raise exc
            return real_run(cmd, *args, **kwargs)
        return mock.patch.object(runner.subprocess, "run", wrapper)


class JudgeErrorTest(InProcessCase):
    def test_a_judging_crash_still_writes_a_complete_manifest_and_record(self):
        boom = mock.patch.object(runner, "plugin_summary", side_effect=RuntimeError("SENTINEL-judge-detail"))
        code, stdout, stderr, res = self.call_main([boom])
        self.assertEqual(code, 1)
        manifest, rec = res.manifest(), res.record()
        self.assertEqual(set(manifest), set(runner.MANIFEST_FIELDS))
        self.assertIs(manifest["valid"], False)
        self.assertEqual(manifest["manifest_version"], 3)
        self.assertEqual(rec["run_record_version"], 3)
        self.assertIn("post:judge-error", manifest["invalid_reasons"])
        self.assertIn("post:judge-error", rec["invalid_reasons"])
        self.assertIsNone(rec["findings"])
        self.assertIs(rec["extraction"]["attempted"], False)
        self.assertEqual(manifest["mcp_servers_count"], None)
        self.assertEqual(manifest["model_requested"], "claude-test-model")
        for name in ("manifest.json", "run-record.json"):
            self.assertNotIn("SENTINEL-judge-detail", (res.run_dir() / name).read_text(encoding="utf-8"))
        self.assertIn("RuntimeError", stderr)
        self.assertNotIn("SENTINEL-judge-detail", stderr)
        self.assertNotIn("SENTINEL-judge-detail", stdout)
        self.assertFalse(json.loads(stdout.strip().splitlines()[-1])["valid"])


class InterruptTest(InProcessCase):
    def test_an_interrupt_while_claude_runs_is_recorded_as_process_interrupted(self):
        code, stdout, stderr, res = self.call_main([self.run_patch(KeyboardInterrupt())])
        self.assertEqual(code, 1)
        manifest, rec = res.manifest(), res.record()
        self.assertEqual(set(manifest), set(runner.MANIFEST_FIELDS))
        self.assertEqual(manifest["invalid_reasons"], ["process:interrupted"])
        self.assertEqual(rec["invalid_reasons"], ["process:interrupted"])
        self.assertIs(manifest["valid"], False)
        self.assertIsNone(rec["findings"])


class LaunchErrorTest(InProcessCase):
    def test_an_oserror_launching_claude_exits_two_and_leaves_no_run_directory(self):
        code, stdout, stderr, res = self.call_main([self.run_patch(OSError("cannot exec"))])
        self.assertEqual(code, 2)
        self.assertIn("cannot run", stderr)
        self.assertEqual(res.run_dirs(), [])


class ConcurrencyAndAtomicityTest(RunnerCase):
    def test_two_run_ids_in_the_same_second_differ_and_have_the_documented_shape(self):
        a, b = runner.new_run_id(FIXTURE), runner.new_run_id(FIXTURE)
        self.assertNotEqual(a, b)
        for rid in (a, b):
            self.assertRegex(rid, r"^\d{8}T\d{6}Z-sample-[0-9a-f]{8}$")

    def test_write_atomic_goes_through_a_sibling_temp_file_and_os_replace(self):
        target = self.tmp / "record.json"
        real_replace = os.replace
        with mock.patch.object(runner.os, "replace", side_effect=real_replace) as spy:
            runner.write_atomic(target, "{}\n")
        spy.assert_called_once()
        src, dst = spy.call_args.args
        self.assertTrue(str(src).endswith(".tmp"))
        self.assertEqual(Path(dst), target)
        self.assertEqual(os.listdir(self.tmp), ["record.json"])

    def test_two_parallel_runs_get_separate_run_directories_and_workspaces(self):
        with futures.ThreadPoolExecutor(max_workers=2) as pool:
            jobs = [pool.submit(self.invoke) for _ in range(2)]
            results = [j.result() for j in jobs]
        for res in results:
            self.assertEqual(res.proc.returncode, 0, res.proc.stderr)
        dirs = results[0].run_dirs()
        self.assertEqual(len(dirs), 2)
        stages = {c[c.index("--plugin-dir") + 1] for c in results[0].calls() if "-p" in c[:3]}
        self.assertEqual(len(stages), 2)

    def test_the_runner_never_writes_under_fixtures_or_keys(self):
        def snapshot():
            return sorted((str(p), p.stat().st_mtime_ns) for tree in ("fixtures", "keys")
                          for p in (self.repo / "benchmark" / tree).rglob("*") if p.is_file())
        before = snapshot()
        self.invoke()
        self.assertEqual(snapshot(), before)


class GitignoreTest(RunnerCase):
    def git_status(self):
        done = subprocess.run(["git", "-C", str(REPO_ROOT), "status", "--porcelain"], capture_output=True, text=True)
        return done.stdout

    def test_gitignore_has_the_exact_raw_results_line_once(self):
        lines = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        self.assertEqual(lines.count("benchmark/results/raw/"), 1)

    def test_git_check_ignore_confirms_raw_outputs_are_ignored(self):
        done = subprocess.run(["git", "-C", str(REPO_ROOT), "check-ignore", "-q",
                               "benchmark/results/raw/project/x/manifest.json"])
        self.assertEqual(done.returncode, 0)

    def test_a_mocked_run_into_the_default_out_leaves_git_status_unchanged(self):
        raw = REPO_ROOT / "benchmark" / "results" / "raw"
        created = [d for d in (REPO_ROOT / "benchmark" / "results", raw, raw / "project") if not d.exists()]
        before = self.git_status()
        res = self.invoke(out=False)
        run_dir = Path(res.summary()["run_dir"])
        try:
            self.assertEqual(res.proc.returncode, 0, res.proc.stderr)
            self.assertTrue((run_dir / "manifest.json").is_file())
            self.assertEqual(Path(os.path.realpath(run_dir)).parents[1], Path(os.path.realpath(raw)))
            self.assertEqual(self.git_status(), before)
        finally:
            shutil.rmtree(run_dir, ignore_errors=True)
            for d in reversed(created):  # only the directories this test created, and only when empty
                try:
                    d.rmdir()
                except OSError:
                    pass


if __name__ == "__main__":
    unittest.main()
