"""Regression test for the quick_scan rule ``llm-exec-on-output`` (WR-04).

The rule flags exec()/eval() applied to LLM output and cites LLM10:2026.
Without a left boundary it also fired on ``self.retrieval(response)``,
``medieval(completion)`` and ``re.exec(response)`` (false citations), and it
missed ``eval(resp.choices[0].message.content)`` (false negative).

quick_scan.py lives in a skill directory that is not a package, so it is
loaded by file path.

Run from the repo root:
    python3 -m unittest discover
    python3 -m unittest discover -s tests -v
"""

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

SCANNER_PATH = (
    Path(__file__).resolve().parents[1]
    / "skills" / "owasp-security-audit" / "scripts" / "quick_scan.py"
)

RULE_ID = "llm-exec-on-output"
RULE_CODE = "LLM10:2026"
SHOULD_MATCH = (
    "eval(resp.choices[0].message.content)",
    "exec(response)",
)
SHOULD_NOT_MATCH = (
    "self.retrieval(response)",
    "medieval(completion)",
    "re.exec(response)",
)


def load_scanner():
    spec = importlib.util.spec_from_file_location("quick_scan", SCANNER_PATH)
    module = importlib.util.module_from_spec(spec)
    # Register before exec: @dataclass with postponed annotations looks the
    # module up in sys.modules and crashes otherwise.
    sys.modules["quick_scan"] = module
    spec.loader.exec_module(module)
    return module


quick_scan = load_scanner()


def rule_findings(line):
    """Return only llm-exec-on-output findings for a one-line source file."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "sample.py"
        path.write_text(line + "\n", encoding="utf-8")
        findings = quick_scan.scan_file(path)
    return [f for f in findings if f.pattern == RULE_ID]


class LlmExecOnOutputRuleTest(unittest.TestCase):
    def test_flags_exec_or_eval_on_llm_output(self):
        for line in SHOULD_MATCH:
            with self.subTest(line=line):
                found = rule_findings(line)
                self.assertEqual(len(found), 1)
                self.assertEqual(found[0].standard, RULE_CODE)

    def test_ignores_method_and_substring_calls(self):
        for line in SHOULD_NOT_MATCH:
            with self.subTest(line=line):
                self.assertEqual(rule_findings(line), [])


if __name__ == "__main__":
    unittest.main()
