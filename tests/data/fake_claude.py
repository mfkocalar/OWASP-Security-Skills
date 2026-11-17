#!/usr/bin/env python3
"""Fake `claude` binary for the benchmark runner tests (BENCH-05).

It never makes a network call and never reads credentials. It replays
tests/data/stream_golden.jsonl with placeholders filled in from its own argv
and working directory, so the runner can be exercised end to end without
spending anything.

Environment:
    FAKE_CLAUDE_MODE         which stream to emit (default "good")
    FAKE_CLAUDE_ARGV_OUT     file that receives one JSON line per invocation
    FAKE_CLAUDE_LISTING_OUT  file that receives the cwd and plugin-dir listing
"""
import json
import os
import sys
from pathlib import Path

GOLDEN = Path(__file__).resolve().parent / "stream_golden.jsonl"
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


def main(argv):
    mode = os.environ.get("FAKE_CLAUDE_MODE", "good")
    argv_out = os.environ.get("FAKE_CLAUDE_ARGV_OUT")
    if argv_out:
        with open(argv_out, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(argv) + "\n")
    if "--version" in argv[1:]:
        print(f"{VERSION} (Claude Code)")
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
    key = scratch.replace("/", "-")
    os.makedirs(os.path.join(home, ".claude", "projects", key, "memory"), exist_ok=True)

    plugin_version = ""
    try:
        meta = json.loads((Path(stage) / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
        plugin_version = str(meta.get("version", ""))
    except (OSError, ValueError):
        pass
    fixtures = sorted(n for n in os.listdir(cwd) if not n.startswith("."))
    fixture = fixtures[0] if fixtures else "unknown"
    table = {
        "<SCRATCH>": scratch,
        "<STAGE>": stage,
        "<MODEL>": flag_value(argv, "--model") or "",
        "<PERMISSION_MODE>": flag_value(argv, "--permission-mode") or "",
        "<VERSION>": VERSION,
        "<PLUGIN_VERSION>": plugin_version,
        "<HOME>": home,
        "<KEY>": key,
        "<RESULT_TEXT>": result_text(fixture),
    }
    events = [substitute(json.loads(line), table) for line in GOLDEN.read_text(encoding="utf-8").splitlines() if line]
    for event in events:
        print(json.dumps(event), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
