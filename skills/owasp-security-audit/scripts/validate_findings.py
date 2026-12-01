#!/usr/bin/env python3
"""Validate an OWASP audit report against the schemas shipped with this skill."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True

SKILL_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_DIR = SKILL_ROOT / "assets" / "schemas"
FINDINGS_SCHEMA = SCHEMA_DIR / "findings.schema.json"
COVERAGE_SCHEMA = SCHEMA_DIR / "coverage-ledger.schema.json"
MAX_DIAGNOSTICS = 50


class InputError(ValueError):
    """The supplied report is invalid input."""


class ResourceError(RuntimeError):
    """A shipped schema cannot be loaded or interpreted."""


def _pointer(path):
    if not path:
        return ""
    return "/" + "/".join(str(part).replace("~", "~0").replace("/", "~1") for part in path)


def _strict_equal(left, right):
    if isinstance(left, bool) or isinstance(right, bool):
        return type(left) is type(right) and left == right
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return left == right
    return type(left) is type(right) and left == right


def _json_type_matches(value, expected):
    checks = {
        "object": lambda item: isinstance(item, dict),
        "array": lambda item: isinstance(item, list),
        "string": lambda item: isinstance(item, str),
        "integer": lambda item: isinstance(item, int) and not isinstance(item, bool),
        "number": lambda item: isinstance(item, (int, float)) and not isinstance(item, bool),
        "boolean": lambda item: isinstance(item, bool),
        "null": lambda item: item is None,
    }
    return expected in checks and checks[expected](value)


class Validator:
    """Small Draft-07 interpreter for the assertions used by the shipped schemas."""

    def __init__(self, schema, root=None, path_prefix=()):
        self.schema = schema
        self.root = schema if root is None else root
        self.path_prefix = tuple(path_prefix)
        self.errors = []

    def add_error(self, code, path, message):
        if len(self.errors) < MAX_DIAGNOSTICS:
            self.errors.append({"code": code, "message": message, "path": _pointer(path)})

    def resolve_ref(self, ref):
        if not isinstance(ref, str) or not ref.startswith("#/definitions/"):
            raise ResourceError("schema contains an unsupported reference")
        current = self.root
        for token in ref[2:].split("/"):
            token = token.replace("~1", "/").replace("~0", "~")
            if not isinstance(current, dict) or token not in current:
                raise ResourceError("schema contains an unresolved reference")
            current = current[token]
        if not isinstance(current, dict):
            raise ResourceError("schema reference does not resolve to an object")
        return current

    def matches(self, instance, schema, path):
        child = Validator(schema, root=self.root, path_prefix=self.path_prefix)
        child.validate(instance, schema, path)
        return not child.errors

    def validate(self, instance, schema=None, path=None):
        schema = self.schema if schema is None else schema
        path = self.path_prefix if path is None else tuple(path)

        if "$ref" in schema:
            self.validate(instance, self.resolve_ref(schema["$ref"]), path)
            return self.errors

        if "type" in schema and not _json_type_matches(instance, schema["type"]):
            self.add_error("schema.type", path, "value has the wrong type")
            return self.errors
        if "const" in schema and not _strict_equal(instance, schema["const"]):
            self.add_error("schema.const", path, "value does not match the required constant")
        if "enum" in schema and not any(_strict_equal(instance, item) for item in schema["enum"]):
            self.add_error("schema.enum", path, "value is not in the allowed set")

        if isinstance(instance, dict):
            required = schema.get("required", [])
            for name in required:
                if name not in instance:
                    self.add_error("schema.required", path + (name,), "required property is missing")
            properties = schema.get("properties", {})
            for name, value in instance.items():
                if name in properties:
                    self.validate(value, properties[name], path + (name,))
                elif schema.get("additionalProperties") is False:
                    self.add_error("schema.additionalProperties", path + (name,), "property is not allowed")
                elif isinstance(schema.get("additionalProperties"), dict):
                    self.validate(value, schema["additionalProperties"], path + (name,))
            if len(instance) < schema.get("minProperties", 0):
                self.add_error("schema.minProperties", path, "object has too few properties")

        if isinstance(instance, list):
            if len(instance) < schema.get("minItems", 0):
                self.add_error("schema.minItems", path, "array has too few items")
            if schema.get("uniqueItems"):
                for index, item in enumerate(instance):
                    if any(_strict_equal(item, previous) for previous in instance[:index]):
                        self.add_error("schema.uniqueItems", path + (index,), "array item is duplicated")
            if isinstance(schema.get("items"), dict):
                for index, item in enumerate(instance):
                    self.validate(item, schema["items"], path + (index,))

        if isinstance(instance, str):
            if len(instance) < schema.get("minLength", 0):
                self.add_error("schema.minLength", path, "string is too short")
            pattern = schema.get("pattern")
            if pattern is not None and re.search(pattern, instance) is None:
                self.add_error("schema.pattern", path, "string does not match the required pattern")

        if isinstance(instance, (int, float)) and not isinstance(instance, bool):
            if "minimum" in schema and instance < schema["minimum"]:
                self.add_error("schema.minimum", path, "number is below the minimum")

        for subschema in schema.get("allOf", []):
            self.validate(instance, subschema, path)
        if "anyOf" in schema and not any(self.matches(instance, item, path) for item in schema["anyOf"]):
            self.add_error("schema.anyOf", path, "value does not match an allowed branch")
        if "oneOf" in schema:
            matches = sum(self.matches(instance, item, path) for item in schema["oneOf"])
            if matches != 1:
                self.add_error("schema.oneOf", path, "value does not match exactly one branch")
        if "not" in schema and self.matches(instance, schema["not"], path):
            self.add_error("schema.not", path, "value matches a forbidden shape")
        if "if" in schema:
            branch = schema.get("then") if self.matches(instance, schema["if"], path) else schema.get("else")
            if isinstance(branch, dict):
                self.validate(instance, branch, path)
        return self.errors


def load_json(path, resource=False):
    try:
        text = Path(path).read_text(encoding="utf-8")
        return json.loads(text)
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        error = ResourceError if resource else InputError
        raise error("JSON could not be read or parsed") from exc


def validate_report(report, findings_schema, coverage_schema):
    if not isinstance(report, dict):
        return [{"code": "schema.type", "message": "report must be an object", "path": ""}]
    findings = Validator(findings_schema)
    findings.validate(report)
    errors = findings.errors
    if isinstance(report.get("coverage"), list):
        coverage = Validator(coverage_schema, path_prefix=("coverage",))
        coverage.validate(report["coverage"])
        errors.extend(coverage.errors[: max(0, MAX_DIAGNOSTICS - len(errors))])
    return errors[:MAX_DIAGNOSTICS]


def emit(valid, errors, warnings, output_format):
    diagnostic = {"errors": errors, "valid": valid, "warnings": warnings}
    if output_format == "json":
        print(json.dumps(diagnostic, sort_keys=True, separators=(",", ":")))
    elif valid:
        print("PASS: findings document is valid")
    else:
        for error in errors:
            print(f"ERROR {error['code']} {error['path']}: {error['message']}")


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--root", type=Path, help="repository root for optional evidence checks")
    parser.add_argument("--format", choices=("json", "text"), default="json")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        findings_schema = load_json(FINDINGS_SCHEMA, resource=True)
        coverage_schema = load_json(COVERAGE_SCHEMA, resource=True)
        report = load_json(args.report)
        errors = validate_report(report, findings_schema, coverage_schema)
    except InputError:
        errors = [{"code": "input.json", "message": "report JSON is malformed", "path": ""}]
        emit(False, errors, [], args.format)
        return 1
    except ResourceError:
        errors = [{"code": "resource.schema", "message": "shipped schema is invalid", "path": ""}]
        emit(False, errors, [], args.format)
        return 2
    emit(not errors, errors, [], args.format)
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
