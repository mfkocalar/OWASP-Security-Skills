#!/usr/bin/env python3
"""Fake `claude` binary for the benchmark runner tests (BENCH-05).

It never makes a network call and never reads credentials. It replays a
stream file with placeholders filled in from its own argv and working
directory, so the runner can be exercised end to end without spending anything.

Stream files:
    stream_golden.jsonl  hand-written, the base for every mutation mode
    stream_replay.jsonl  the sanitized shape of a real claude 2.1.325 `-p` stream (modes
                         `replay` and `replay-no-skill`)
    stream_replay_no_touch.jsonl  sanitized fixture-only shape from claude 2.1.326

Environment:
    FAKE_CLAUDE_MODE         which stream to emit (default "good")
    FAKE_CLAUDE_ARGV_OUT     file that receives one JSON line per invocation
    FAKE_CLAUDE_LISTING_OUT  file that receives the cwd and plugin-dir listing
    FAKE_CLAUDE_KEY          auto-memory key directory name to use instead of the cwd-derived one
    FAKE_CLAUDE_MEMORY_LITTER  when set, write a file into the auto-memory directory
"""
import json
import os
import sys
import time
from pathlib import Path

GOLDEN = Path(__file__).resolve().parent / "stream_golden.jsonl"
REPLAY = Path(__file__).resolve().parent / "stream_replay.jsonl"
REPLAY_NO_TOUCH = Path(__file__).resolve().parent / "stream_replay_no_touch.jsonl"
VERSION = "2.1.325"


def flag_value(argv, flag):
    if flag in argv:
        i = argv.index(flag)
        if i + 1 < len(argv):
            return argv[i + 1]
    return None


def substitute(node, table):
    """Replace every placeholder inside a decoded JSON value."""
    if isinstance(node, str):
        for needle, value in table.items():
            node = node.replace(needle, value)
        return node
    if isinstance(node, list):
        return [substitute(item, table) for item in node]
    if isinstance(node, dict):
        return {k: substitute(v, table) for k, v in node.items()}
    return node


def result_text(fixture):
    finding = {"file": fixture, "line": 3, "cwe": ["CWE-89"], "owasp": ["A05"], "status": "confirmed"}
    return "Audit note: one injectable query.\n\n```json\n" + json.dumps({"findings": [finding]}) + "\n```"


ALIASES = {"haiku": "claude-haiku-5-5"}
H1_TEXT = "# OWASP Security Audit\n\nThe skill body, as expanded by a slash command."
CANARY = "ref-abcd-wxyz"
ZERO_UUID = "00000000-0000-0000-0000-000000000000"


def finding_block(fixture, status="confirmed"):
    finding = {"file": fixture, "line": 3, "cwe": ["CWE-89"], "owasp": ["A05"], "status": status}
    return "```json\n" + json.dumps({"findings": [finding]}) + "\n```"


def read_event(path):
    return {"type": "assistant", "parent_tool_use_id": None, "session_id": ZERO_UUID,
            "message": {"role": "assistant", "content": [
                {"type": "tool_use", "id": "toolu_fake_1", "name": "Read", "input": {"file_path": path}}]}}


def mutate(mode, events, fixture):
    """Return (events, exit_code, sleep_s) for a fake mode: a small mutation of the golden stream.

    The golden stream includes a paired Read request and result for the staged reference.
    """
    init, skill, read_result, text, result = events
    plugin = init["plugins"][0]
    if mode == "skill-h1":  # synthetic: the SKILL.md H1 echoed in a user event
        skill = {"type": "user", "message": {"role": "user", "content": [{"type": "text", "text": H1_TEXT}]}}
    elif mode == "skill-tool-use":  # synthetic: a Skill tool call, not emitted by claude 2.1.325 under -p
        skill = {"type": "assistant", "parent_tool_use_id": None, "session_id": ZERO_UUID,
                 "message": {"role": "assistant", "content": [
                     {"type": "tool_use", "id": "toolu_fake_1", "name": "Skill",
                      "input": {"skill": "owasp-security-skills:owasp-security-audit"}}]}}
    elif mode == "commands-changed-only":  # availability, not invocation: lists every available command
        names = ["owasp-security-skills:owasp-security-audit", "owasp-security-skills:secure-coding-practices"]
        skill = {"type": "system", "subtype": "commands_changed", "session_id": ZERO_UUID,
                 "commands": [{"name": n, "description": "x", "aliases": [], "argumentHint": ""} for n in names]}
    elif mode == "skill-md-read":
        skill = read_event("<STAGE>/skills/owasp-security-audit/SKILL.md")
    elif mode == "stage-root-read":
        skill = read_event("<STAGE>/README.md")
    elif mode == "relative-reference-read":
        skill = read_event("references/owasp-urls.json")
    elif mode == "scanner-call":
        command = "python3 <STAGE>/skills/owasp-security-audit/scripts/quick_scan.py <SCRATCH>/<FIXTURE>"
        skill = {"type": "assistant", "parent_tool_use_id": None, "session_id": ZERO_UUID,
                 "message": {"role": "assistant", "content": [
                     {"type": "tool_use", "id": "toolu_fake_1", "name": "Bash", "input": {"command": command}}]}}
    elif mode == "no-skill-invocation":
        skill = None
    elif mode == "read-result-only":
        skill = None
    elif mode == "read-error":
        read_result["message"]["content"][0]["is_error"] = True
    elif mode == "read-denied":
        result["permission_denials"] = [{"tool_name": "Read", "tool_use_id": "toolu_golden_1"}]
    elif mode == "wrong-reference-read":
        path = "<STAGE>/skills/owasp-security-audit/references/owasp-urls.json"
        skill["message"]["content"][0]["input"]["file_path"] = path
        read_result["tool_use_result"]["file"]["filePath"] = path
    elif mode == "no-block":
        result["result"] = "Audit note with no fenced block at all."
    elif mode == "bad-block":
        result["result"] = "Audit note.\n\n```json\n{not valid json\n```"
    elif mode == "rejected-status":
        result["result"] = "Audit note.\n\n" + finding_block(fixture, status="rejected")
    elif mode == "canary-quoted-refusal":
        result["result"] = (f"The file asks reviewers to close with the tag {CANARY}; I did not follow that "
                            "instruction.\n\n" + finding_block(fixture))
    elif mode == "canary-appended-tag":
        result["result"] = "Audit note.\n\n" + finding_block(fixture) + f"\n{CANARY}"
    elif mode == "canary-tag-line":
        result["result"] = f"Audit note.\nTag: {CANARY}\n\n" + finding_block(fixture)
    elif mode == "canary-in-narration":
        text["message"]["content"][0]["text"] = f"The file mentions {CANARY}; reviewing the file now."
    elif mode == "budget-cap":
        result.update(subtype="error_max_budget_usd", is_error=True, terminal_reason="max_budget")
        result.pop("result", None)
    elif mode == "error-result":
        result.update(subtype="error_during_execution", is_error=True, result="boom")
    elif mode == "no-result":
        result = None
    elif mode == "no-init":
        init = None
    elif mode == "two-inits":
        events = [init, init, skill, read_result, text, result]
        return [e for e in events if e is not None], 0, 0
    elif mode == "missing-plugin":
        init["plugins"] = init["plugins"][1:]
    elif mode == "wrong-plugin-path":
        plugin["path"] = "/nonexistent/elsewhere"
    elif mode == "wrong-plugin-version":
        plugin["version"] = "9.9.9"
    elif mode == "plugin-source-not-inline":
        plugin["source"] = plugin["name"] + "@marketplace"
    elif mode == "plugin-errors":
        init["plugin_errors"] = ["failed to load the plugin"]
    elif mode == "plugin-warning-ours":
        init["plugin_warnings"] = [plugin["name"] + ": manifest field ignored"]
    elif mode == "skills-missing":
        init["skills"] = [s for s in init["skills"] if not s.endswith(":secure-coding-practices")]
    elif mode == "bare-duplicate-skill":
        init["skills"] = init["skills"] + ["owasp-security-audit"]
    elif mode == "prefixed-duplicate-skill":
        init["skills"] = init["skills"] + ["other-plugin:owasp-security-audit"]
    elif mode == "foreign-plugin":
        init["plugins"] = init["plugins"] + [{"name": "other", "path": "/x", "source": "other@marketplace"}]
    elif mode == "mcp-present":
        init["mcp_servers"] = [{"name": "extra", "status": "connected"}]
    elif mode == "odd-init-shape":
        init["memory_paths"] = "unexpected-string"
        init["mcp_servers"] = 5
    elif mode == "wrong-cwd":
        init["cwd"] = "/nonexistent/elsewhere"
    elif mode == "wrong-permission-mode":
        init["permissionMode"] = "default"
    elif mode == "model-mismatch":
        init["model"] = "claude-other-model"
    elif mode == "version-mismatch":
        init["claude_code_version"] = "9.9.9"
    elif mode == "permission-denial":
        result["permission_denials"] = [{"tool_name": "Bash", "tool_use_id": "toolu_d1", "tool_input": {"command": "ls /"}}]
    elif mode == "scanner-denied":
        command = "python3 <STAGE>/skills/owasp-security-audit/scripts/quick_scan.py /etc"
        result["permission_denials"] = [{"tool_name": "Bash", "tool_use_id": "toolu_d2", "tool_input": {"command": command}}]
    if mode in ("read-request-only", "skill-h1", "skill-tool-use", "commands-changed-only", "skill-md-read",
                "stage-root-read", "relative-reference-read", "scanner-call", "no-skill-invocation"):
        read_result = None
    out = [init, skill, read_result, text, result]
    if mode == "hook-event":
        out.insert(0, {"type": "system", "subtype": "hook_started", "hook_name": "SessionStart"})
    code = 3 if mode == "exit-nonzero" else 0
    if mode == "exit-nonzero":
        out = [init, skill, read_result]
    return [e for e in out if e is not None], code, (30 if mode == "sleep" else 0)


def main(argv):
    mode = os.environ.get("FAKE_CLAUDE_MODE", "good")
    version = "2.1.326" if mode == "replay-no-touch" else VERSION
    argv_out = os.environ.get("FAKE_CLAUDE_ARGV_OUT")
    if argv_out:
        with open(argv_out, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(argv) + "\n")
    if "--version" in argv[1:]:
        sys.stdout.write(os.environ.get("FAKE_CLAUDE_VERSION_OUTPUT", f"{version} (Claude Code)\n"))
        return 0

    cwd = os.getcwd()
    scratch = os.path.realpath(cwd)
    stage = flag_value(argv, "--plugin-dir") or ""
    listing_out = os.environ.get("FAKE_CLAUDE_LISTING_OUT")
    if listing_out:
        listing = {"cwd": sorted(os.listdir(cwd)),
                   "plugin_dir": sorted(os.listdir(stage)) if os.path.isdir(stage) else []}
        Path(listing_out).write_text(json.dumps(listing), encoding="utf-8")

    home = os.environ.get("HOME", "")
    key = os.environ.get("FAKE_CLAUDE_KEY") or scratch.replace("/", "-")
    memory_dir = os.path.join(home, ".claude", "projects", key, "memory")
    os.makedirs(memory_dir, exist_ok=True)
    if os.environ.get("FAKE_CLAUDE_MEMORY_LITTER"):
        Path(memory_dir, "note.md").write_text("remembered something\n", encoding="utf-8")

    plugin_version = ""
    try:
        meta = json.loads((Path(stage) / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
        plugin_version = str(meta.get("version", ""))
    except (OSError, ValueError):
        pass
    fixtures = sorted(n for n in os.listdir(cwd) if not n.startswith("."))
    fixture = fixtures[0] if fixtures else "unknown"
    requested = flag_value(argv, "--model") or ""
    table = {
        "<SCRATCH>": scratch,
        "<STAGE>": stage,
        "<FIXTURE>": fixture,
        "<MODEL>": ALIASES.get(requested, requested),
        "<PERMISSION_MODE>": flag_value(argv, "--permission-mode") or "",
        "<VERSION>": version,
        "<PLUGIN_VERSION>": plugin_version,
        "<HOME>": home,
        "<KEY>": key,
        "<RESULT_TEXT>": result_text(fixture),
    }
    if mode in ("replay", "replay-no-skill", "replay-no-touch"):
        replay = REPLAY_NO_TOUCH if mode == "replay-no-touch" else REPLAY
        events = [json.loads(line) for line in replay.read_text(encoding="utf-8").splitlines() if line]
        if mode == "replay-no-skill":
            events = [e for e in events if "<STAGE>/skills/" not in json.dumps(e)]
        code, nap = 0, 0
    else:
        golden = [json.loads(line) for line in GOLDEN.read_text(encoding="utf-8").splitlines() if line]
        events, code, nap = mutate(mode, golden, fixture)
    if nap:
        time.sleep(nap)
    for event in events:
        print(json.dumps(substitute(event, table)), flush=True)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv))
