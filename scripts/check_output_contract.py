#!/usr/bin/env python3
"""Check findings schemas, contract prose, and skill guidance for drift."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent
DECLARATION_START = "<!-- output-contract-declarations:start -->"
DECLARATION_END = "<!-- output-contract-declarations:end -->"
FINDINGS_REL = Path("skills/owasp-security-audit/assets/schemas/findings.schema.json")
COVERAGE_REL = Path("skills/owasp-security-audit/assets/schemas/coverage-ledger.schema.json")
REFERENCE_REL = Path("skills/owasp-security-audit/references/output-contract.md")
SKILL_REL = Path("skills/owasp-security-audit/SKILL.md")


@dataclass
class CheckResult:
    file: str
    check: str
    passed: bool
    message: str


def _no_duplicates(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError(f"duplicate JSON key {key!r}")
        value[key] = item
    return value


def _load_json(path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_no_duplicates)


def _sorted(value):
    return sorted(value, key=lambda item: json.dumps(item, sort_keys=True))


def _required(node):
    return _sorted(node.get("required", []))


def _forbidden(branch):
    return _sorted(
        required
        for option in branch.get("not", {}).get("anyOf", [])
        for required in option.get("required", [])
    )


def _required_any(branch):
    return _sorted(
        _required(option)
        for option in branch.get("anyOf", [])
    )


def schema_declarations(findings, coverage):
    """Return the contract-bearing enum, const, and required sets by schema path."""
    finding = findings["definitions"]["finding"]
    refutation = findings["definitions"]["refutation"]
    evidence = findings["definitions"]["evidence"]
    counter = findings["definitions"]["counter_evidence"]
    finding_declarations = {
        "#/required": _required(findings),
        "#/properties/schema_version/const": findings["properties"]["schema_version"]["const"],
        "#/properties/mode/enum": _sorted(findings["properties"]["mode"]["enum"]),
        "#/properties/run_status/enum": _sorted(findings["properties"]["run_status"]["enum"]),
        "#/allOf/0/if/properties/run_status/const": findings["allOf"][0]["if"]["properties"]["run_status"]["const"],
        "#/allOf/0/then/not/required": _required(findings["allOf"][0]["then"]["not"]),
        "#/allOf/0/else/required": _required(findings["allOf"][0]["else"]),
        "#/allOf/1/not/required": _required(findings["allOf"][1]["not"]),
        "#/allOf/1/not/properties/mode/const": findings["allOf"][1]["not"]["properties"]["mode"]["const"],
        "#/allOf/1/not/properties/run_status/const": findings["allOf"][1]["not"]["properties"]["run_status"]["const"],
        "#/definitions/evidence/required": _required(evidence),
        "#/definitions/counter_evidence/required": _required(counter),
        "#/definitions/refutation/required": _required(refutation),
        "#/definitions/refutation/properties/outcome/enum": _sorted(refutation["properties"]["outcome"]["enum"]),
        "#/definitions/finding/required": _required(finding),
        "#/definitions/finding/properties/status/enum": _sorted(finding["properties"]["status"]["enum"]),
        "#/definitions/finding/properties/severity/enum": _sorted(finding["properties"]["severity"]["enum"]),
        "#/definitions/finding/properties/detection_confidence/enum": _sorted(finding["properties"]["detection_confidence"]["enum"]),
    }
    for index, branch in enumerate(finding["oneOf"]):
        base = f"#/definitions/finding/oneOf/{index}"
        finding_declarations[f"{base}/required"] = _required(branch)
        finding_declarations[f"{base}/properties/status/const"] = branch["properties"]["status"]["const"]
        finding_declarations[f"{base}/properties/refutation/properties/outcome/const"] = (
            branch["properties"]["refutation"]["properties"]["outcome"]["const"]
        )
        finding_declarations[f"{base}/forbidden"] = _forbidden(branch)

    unit = coverage["definitions"]["coverage_unit"]
    coverage_declarations = {
        "#/definitions/coverage_unit/required": _required(unit),
        "#/definitions/coverage_unit/properties/status/enum": _sorted(unit["properties"]["status"]["enum"]),
    }
    for index, branch in enumerate(unit["oneOf"]):
        base = f"#/definitions/coverage_unit/oneOf/{index}"
        coverage_declarations[f"{base}/properties/status/const"] = branch["properties"]["status"]["const"]
        coverage_declarations[f"{base}/required"] = _required(branch)
        coverage_declarations[f"{base}/required_any"] = _required_any(branch)
        coverage_declarations[f"{base}/forbidden"] = _forbidden(branch)

    return {
        "contract_version": 1,
        "schemas": {
            "coverage-ledger.schema.json": coverage_declarations,
            "findings.schema.json": finding_declarations,
        },
    }


def _parse_declaration(text, *, required):
    starts = text.count(DECLARATION_START)
    ends = text.count(DECLARATION_END)
    if starts == 0 and ends == 0 and not required:
        return None
    if starts != 1 or ends != 1:
        raise ValueError("expected exactly one output-contract declarations block")
    payload = text.split(DECLARATION_START, 1)[1].split(DECLARATION_END, 1)[0].strip()
    lines = payload.splitlines()
    if len(lines) >= 2 and lines[0].strip() == "```json" and lines[-1].strip() == "```":
        payload = "\n".join(lines[1:-1])
    return json.loads(payload, object_pairs_hook=_no_duplicates)


def _first_difference(expected, actual, path="declarations"):
    if type(expected) is not type(actual):
        return path
    if isinstance(expected, dict):
        if set(expected) != set(actual):
            missing = sorted(set(expected) - set(actual))
            extra = sorted(set(actual) - set(expected))
            return f"{path} keys (missing={missing}, extra={extra})"
        for key in sorted(expected):
            difference = _first_difference(expected[key], actual[key], f"{path}/{key}")
            if difference:
                return difference
        return None
    if isinstance(expected, list):
        if expected != actual:
            return path
        return None
    return None if expected == actual else path


def _severity_labels(skill_text):
    match = re.search(r"(?ms)^### 5\. Assign severity.*?(?=^### |\Z)", skill_text)
    if not match:
        return []
    return [label.lower() for label in re.findall(r"(?m)^- \*\*(Critical|High|Medium|Low)\*\*", match.group(0))]


def check_contract(root, *, skill_path=None, require_skill_contract=False):
    root = Path(root).resolve()
    findings_path = root / FINDINGS_REL
    coverage_path = root / COVERAGE_REL
    reference_path = root / REFERENCE_REL
    skill_path = Path(skill_path).resolve() if skill_path else root / SKILL_REL
    results = []
    try:
        findings = _load_json(findings_path)
        coverage = _load_json(coverage_path)
        actual = schema_declarations(findings, coverage)
    except (OSError, UnicodeDecodeError, ValueError, KeyError, TypeError) as exc:
        return [CheckResult(str(root), "schema-readable", False, f"could not derive schema contract: {exc}")]

    try:
        reference_text = reference_path.read_text(encoding="utf-8")
        declared = _parse_declaration(reference_text, required=True)
    except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
        return [CheckResult(str(reference_path), "reference-declarations", False, str(exc))]

    difference = _first_difference(declared, actual)
    results.append(CheckResult(
        str(reference_path),
        "schema-reference-sync",
        difference is None,
        "schema declarations match bidirectionally" if difference is None else f"contract drift at {difference}",
    ))

    try:
        skill_text = skill_path.read_text(encoding="utf-8")
        labels = sorted(_severity_labels(skill_text))
        expected_labels = actual["schemas"]["findings.schema.json"]["#/definitions/finding/properties/severity/enum"]
        label_ok = labels == expected_labels
        results.append(CheckResult(
            str(skill_path),
            "skill-severity-sync",
            label_ok,
            "severity labels match the schema" if label_ok else f"severity labels {labels} differ from {expected_labels}",
        ))

        skill_declaration = _parse_declaration(skill_text, required=require_skill_contract)
        if skill_declaration is None:
            results.append(CheckResult(
                str(skill_path), "skill-contract-declaration", True,
                "skill contract declaration is optional until Phase 15",
            ))
        else:
            skill_difference = _first_difference(declared, skill_declaration, "skill declarations")
            results.append(CheckResult(
                str(skill_path),
                "skill-contract-declaration",
                skill_difference is None,
                "skill contract declaration matches the reference"
                if skill_difference is None
                else f"skill contract declaration differs at {skill_difference}",
            ))
    except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
        message = str(exc)
        if require_skill_contract and "exactly one" in message:
            message = "skill contract declaration is required"
        results.append(CheckResult(str(skill_path), "skill-contract", False, message))
    return results


def _emit(results, output_format):
    passed = all(result.passed for result in results)
    if output_format == "json":
        json.dump({"passed": passed, "results": [asdict(result) for result in results]}, sys.stdout, indent=2)
        print()
    else:
        for result in results:
            mark = "PASS" if result.passed else "FAIL"
            print(f"[{mark}] {result.file} :: {result.check} — {result.message}")
        print(f"RESULT: {'PASS' if passed else 'FAIL'}")
    return 0 if passed else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=REPO_ROOT)
    parser.add_argument("--skill", type=Path)
    parser.add_argument("--require-skill-contract", action="store_true")
    parser.add_argument("--format", choices=("json", "text"), default="json")
    args = parser.parse_args(argv)
    return _emit(check_contract(
        args.root,
        skill_path=args.skill,
        require_skill_contract=args.require_skill_contract,
    ), args.format)


if __name__ == "__main__":
    raise SystemExit(main())
