#!/usr/bin/env python3
"""Validate an OWASP audit report against the schemas shipped with this skill."""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import stat
import sys
from pathlib import Path

sys.dont_write_bytecode = True

SKILL_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_DIR = SKILL_ROOT / "assets" / "schemas"
FINDINGS_SCHEMA = SCHEMA_DIR / "findings.schema.json"
COVERAGE_SCHEMA = SCHEMA_DIR / "coverage-ledger.schema.json"
OWASP_INDEX = SKILL_ROOT / "references" / "owasp-urls.json"
ASVS_REFERENCE = SKILL_ROOT / "references" / "asvs.md"
CWE_POLICY = SKILL_ROOT / "assets" / "cwe-policy.json"
MAX_DIAGNOSTICS = 50
MAX_INPUT_BYTES = 2 * 1024 * 1024
MAX_JSON_DEPTH = 48
MAX_EVIDENCE_BYTES = 512 * 1024
MAX_EVIDENCE_FILES = 128
JSON_TYPES = {"object", "array", "string", "integer", "number", "boolean", "null"}
EXPECTED_ASVS_REQUIREMENTS = 345
STANDARD_EDITIONS = {
    "top10_2025": "2025",
    "api_top10_2023": "2023",
    "kubernetes_top10_2022": "2022",
    "llm_top10_2026": "2026",
    "agentic_top10_2026": "2026",
    "asvs": "5.0.0",
    "masvs": "2.1.0",
    "maswe": "1.0.0",
}
SUPPORTED_KEYWORDS = {
    "$schema",
    "$id",
    "$ref",
    "title",
    "description",
    "type",
    "const",
    "enum",
    "properties",
    "required",
    "additionalProperties",
    "definitions",
    "items",
    "minItems",
    "uniqueItems",
    "minLength",
    "pattern",
    "minimum",
    "minProperties",
    "oneOf",
    "anyOf",
    "allOf",
    "not",
    "if",
    "then",
    "else",
}


class InputError(ValueError):
    """The supplied report is invalid input."""


class ResourceError(RuntimeError):
    """A shipped schema cannot be loaded or interpreted."""


class OperationalError(RuntimeError):
    """A CLI input path cannot be opened."""


class RootError(RuntimeError):
    """The supplied evidence root cannot be used safely."""


class EvidenceReadError(RuntimeError):
    """A report-referenced evidence file cannot be read safely."""


class DuplicateKeyError(ValueError):
    """JSON object contains a duplicate key."""


def _no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateKeyError("duplicate object key")
        result[key] = value
    return result


def _no_constant(_value):
    raise ValueError("non-finite JSON number")


def _finite_float(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("non-finite JSON number")
    return number


def _check_json_depth(text):
    depth = 0
    in_string = False
    escaped = False
    for character in text:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
            continue
        if character == '"':
            in_string = True
        elif character in "[{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise ValueError("JSON nesting is too deep")
        elif character in "]}":
            depth -= 1
            if depth < 0:
                raise ValueError("JSON delimiters are unbalanced")


def _read_bounded_json(path, resource=False):
    error_type = ResourceError if resource else OperationalError
    try:
        with Path(path).open("rb") as handle:
            payload = handle.read(MAX_INPUT_BYTES + 1)
    except OSError as exc:
        raise error_type("JSON file could not be opened") from exc
    if len(payload) > MAX_INPUT_BYTES:
        content_error = ResourceError if resource else InputError
        raise content_error("JSON input exceeds the byte limit")
    try:
        text = payload.decode("utf-8")
        _check_json_depth(text)
        return json.loads(
            text,
            object_pairs_hook=_no_duplicates,
            parse_constant=_no_constant,
            parse_float=_finite_float,
        )
    except (UnicodeError, ValueError, RecursionError) as exc:
        content_error = ResourceError if resource else InputError
        raise content_error("JSON could not be parsed") from exc


def _resolve_schema_ref(root, ref):
    if not isinstance(ref, str) or not ref.startswith("#/definitions/"):
        raise ResourceError("schema contains an unsupported reference")
    current = root
    for token in ref[2:].split("/"):
        token = token.replace("~1", "/").replace("~0", "~")
        if token in {"", ".", ".."} or not isinstance(current, dict) or token not in current:
            raise ResourceError("schema contains an unresolved reference")
        current = current[token]
    if not isinstance(current, dict):
        raise ResourceError("schema reference does not resolve to an object")
    return current


def _require_nonnegative_integer(value, keyword):
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ResourceError(f"schema keyword {keyword} has an invalid argument")


def inspect_schema(schema):
    """Reject schema constructs this interpreter cannot enforce."""

    if not isinstance(schema, dict):
        raise ResourceError("schema node must be an object")
    if schema.get("$schema") != "http://json-schema.org/draft-07/schema#":
        raise ResourceError("schema does not declare Draft-07")

    def walk(node, root, ref_stack=()):
        if not isinstance(node, dict):
            raise ResourceError("schema node must be an object")
        unknown = set(node) - SUPPORTED_KEYWORDS
        if unknown:
            raise ResourceError("schema contains an unsupported keyword")

        for keyword in ("$id", "title", "description"):
            if keyword in node and not isinstance(node[keyword], str):
                raise ResourceError(f"schema keyword {keyword} has an invalid argument")
        if "$schema" in node and node["$schema"] != "http://json-schema.org/draft-07/schema#":
            raise ResourceError("schema does not declare Draft-07")
        if "type" in node and node["type"] not in JSON_TYPES:
            raise ResourceError("schema type is unsupported")
        if "enum" in node and (not isinstance(node["enum"], list) or not node["enum"]):
            raise ResourceError("schema enum must be a nonempty array")
        if "required" in node:
            required = node["required"]
            if not isinstance(required, list) or not all(isinstance(item, str) for item in required):
                raise ResourceError("schema required must be a string array")
            if len(set(required)) != len(required):
                raise ResourceError("schema required entries must be unique")
        for keyword in ("minItems", "minLength", "minProperties"):
            if keyword in node:
                _require_nonnegative_integer(node[keyword], keyword)
        if "minimum" in node and (
            not isinstance(node["minimum"], (int, float))
            or isinstance(node["minimum"], bool)
            or not math.isfinite(node["minimum"])
        ):
            raise ResourceError("schema minimum has an invalid argument")
        if "uniqueItems" in node and not isinstance(node["uniqueItems"], bool):
            raise ResourceError("schema uniqueItems has an invalid argument")
        if "pattern" in node:
            if not isinstance(node["pattern"], str):
                raise ResourceError("schema pattern has an invalid argument")
            try:
                re.compile(node["pattern"])
            except re.error as exc:
                raise ResourceError("schema pattern is invalid") from exc

        if "$ref" in node:
            assertions = set(node) - {"$ref", "title", "description"}
            if assertions:
                raise ResourceError("schema reference has unsupported sibling assertions")
            ref = node["$ref"]
            if ref in ref_stack:
                raise ResourceError("schema contains a circular reference")
            walk(_resolve_schema_ref(root, ref), root, ref_stack + (ref,))
            return

        for keyword in ("properties", "definitions"):
            if keyword in node:
                mapping = node[keyword]
                if not isinstance(mapping, dict) or not all(isinstance(key, str) for key in mapping):
                    raise ResourceError(f"schema keyword {keyword} has an invalid argument")
                for child in mapping.values():
                    walk(child, root, ref_stack)
        additional = node.get("additionalProperties")
        if additional is not None:
            if isinstance(additional, dict):
                walk(additional, root, ref_stack)
            elif not isinstance(additional, bool):
                raise ResourceError("schema additionalProperties has an invalid argument")
        if "items" in node:
            if not isinstance(node["items"], dict):
                raise ResourceError("schema items must be one schema object")
            walk(node["items"], root, ref_stack)
        for keyword in ("oneOf", "anyOf", "allOf"):
            if keyword in node:
                branches = node[keyword]
                if not isinstance(branches, list) or not branches:
                    raise ResourceError(f"schema keyword {keyword} has an invalid argument")
                for child in branches:
                    walk(child, root, ref_stack)
        for keyword in ("not", "if", "then", "else"):
            if keyword in node:
                walk(node[keyword], root, ref_stack)

    walk(schema, schema)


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
        return _resolve_schema_ref(self.root, ref)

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


def _read_text_resource(path):
    try:
        payload = Path(path).read_bytes()
        if len(payload) > MAX_INPUT_BYTES:
            raise ResourceError("text resource exceeds the byte limit")
        return payload.decode("utf-8")
    except (OSError, UnicodeError) as exc:
        raise ResourceError("text resource could not be loaded") from exc


def _load_semantic_resources():
    index = _read_bounded_json(OWASP_INDEX, resource=True)
    policy = _read_bounded_json(CWE_POLICY, resource=True)
    if not isinstance(index, dict) or not isinstance(index.get("_meta"), dict):
        raise ResourceError("OWASP index is structurally invalid")
    indexes = index["_meta"].get("_indexes")
    if not isinstance(indexes, dict) or set(indexes) != set(STANDARD_EDITIONS):
        raise ResourceError("OWASP index standard families are invalid")
    if not isinstance(policy, dict) or policy.get("cwe_version") != "5.0":
        raise ResourceError("CWE policy version is invalid")
    if not re.fullmatch(r"[0-9a-f]{64}", policy.get("source_sha256", "")):
        raise ResourceError("CWE policy source hash is invalid")
    reasons = policy.get("reason")
    if not isinstance(reasons, dict) or not reasons:
        raise ResourceError("CWE policy mapping is invalid")
    for identifier, reason in reasons.items():
        if not re.fullmatch(r"[1-9][0-9]*", identifier) or reason not in {
            "deprecated",
            "prohibited",
            "discouraged",
        }:
            raise ResourceError("CWE policy entry is invalid")

    asvs_text = _read_text_resource(ASVS_REFERENCE)
    asvs_ids = set(re.findall(r"`(v5\.0\.0-[0-9]+\.[0-9]+\.[0-9]+)`", asvs_text))
    if len(asvs_ids) != EXPECTED_ASVS_REQUIREMENTS:
        raise ResourceError("ASVS requirement inventory is invalid")
    return index, reasons, asvs_ids


def _standard_catalog(index, asvs_ids):
    keys = set(index) - {"_meta"}
    catalog = {
        "top10_2025": {f"{key}:2025" for key in keys if re.fullmatch(r"A[0-9]{2}", key)},
        "api_top10_2023": {key for key in keys if re.fullmatch(r"API[0-9]+:2023", key)},
        "kubernetes_top10_2022": {key for key in keys if re.fullmatch(r"K[0-9]{2}", key)},
        "llm_top10_2026": {key for key in keys if re.fullmatch(r"LLM[0-9]{2}:2026", key)},
        "agentic_top10_2026": {key for key in keys if re.fullmatch(r"ASI[0-9]{2}", key)},
        "asvs": set(asvs_ids),
        "masvs": {key for key in keys if re.fullmatch(r"MASVS-[A-Z]+", key)},
        "maswe": {key for key in keys if re.fullmatch(r"MASWE-[0-9]{4}", key)},
    }
    if any(not values for values in catalog.values()):
        raise ResourceError("OWASP index category inventory is invalid")
    return catalog


def validate_policy_semantics(report, index, reasons, asvs_ids):
    """Validate declared editions and finding citations against shipped resources."""

    errors = []
    warnings = []

    def add(target, code, path, message):
        # Warnings must never consume the capacity needed to report an error.
        # Validity is derived from ``errors``, so sharing one display budget
        # would let warning-heavy input hide a later hard failure.
        if len(target) < MAX_DIAGNOSTICS:
            target.append({"code": code, "message": message, "path": _pointer(path)})

    catalog = _standard_catalog(index, asvs_ids)
    standards = report["standards"]
    declared_codes = set()
    for standard, edition in standards.items():
        if standard not in STANDARD_EDITIONS or edition != STANDARD_EDITIONS.get(standard):
            add(errors, "semantic.owasp", ("standards", standard), "standard edition is not supported")
            continue
        declared_codes.update(catalog[standard])

    for finding_index, finding in enumerate(report["findings"]):
        for code_index, code in enumerate(finding["owasp"]):
            path = ("findings", finding_index, "owasp", code_index)
            if "5.0.0-" in code or code[0:1].lower() == "v":
                if not re.fullmatch(r"v5\.0\.0-[0-9]+\.[0-9]+\.[0-9]+", code) or code not in asvs_ids:
                    add(errors, "semantic.asvs", path, "ASVS requirement is malformed or unknown")
                elif "asvs" not in standards:
                    add(errors, "semantic.owasp", path, "citation belongs to an undeclared standard")
            elif code not in declared_codes:
                add(errors, "semantic.owasp", path, "OWASP citation is unknown or outside the declared editions")
        for code_index, code in enumerate(finding["cwe"]):
            path = ("findings", finding_index, "cwe", code_index)
            match = re.fullmatch(r"CWE-([1-9][0-9]*)", code)
            if not match:
                add(errors, "semantic.cwe", path, "CWE citation is malformed")
                continue
            reason = reasons.get(match.group(1))
            if reason in {"deprecated", "prohibited"}:
                add(errors, "semantic.cwe.denied", path, "CWE citation is denied by the pinned policy")
            elif reason == "discouraged":
                add(warnings, "semantic.cwe.discouraged", path, "CWE citation is discouraged by the pinned policy")
    return errors, warnings


def _path_is_within(path, scope):
    if scope == ".":
        return True
    path_parts = tuple(path.split("/"))
    scope_parts = tuple(scope.split("/"))
    return len(path_parts) >= len(scope_parts) and path_parts[: len(scope_parts)] == scope_parts


def _is_safe_relative_path(value, allow_root=False):
    if not isinstance(value, str):
        return False
    try:
        value.encode("utf-8")
    except UnicodeError:
        return False
    if allow_root and value == ".":
        return True
    if not value or value.startswith(("/", "//")) or "\\" in value:
        return False
    if re.match(r"^[A-Za-z]:", value) or any(ord(character) < 32 or ord(character) == 127 for character in value):
        return False
    return all(part not in {"", ".", ".."} for part in value.split("/"))


def validate_path_semantics(report):
    """Apply one lexical path policy before containment or filesystem checks."""

    errors = []

    def check(value, path, allow_root=False):
        if not _is_safe_relative_path(value, allow_root=allow_root) and len(errors) < MAX_DIAGNOSTICS:
            errors.append({"code": "semantic.path", "message": "path is not a safe repository-relative path", "path": _pointer(path)})

    for finding_index, finding in enumerate(report["findings"]):
        check(finding["file"], ("findings", finding_index, "file"))
        if "evidence" in finding:
            check(finding["evidence"]["file"], ("findings", finding_index, "evidence", "file"))
        if "counter_evidence" in finding:
            check(finding["counter_evidence"]["file"], ("findings", finding_index, "counter_evidence", "file"))
    for unit_index, unit in enumerate(report["coverage"]):
        for path_index, value in enumerate(unit["paths"]):
            check(value, ("coverage", unit_index, "paths", path_index), allow_root=True)
        for path_index, value in enumerate(unit.get("reviewed_paths", [])):
            check(value, ("coverage", unit_index, "reviewed_paths", path_index))
    return errors


class EvidenceReader:
    """Bounded no-follow reads anchored to one opened repository root."""

    def __init__(self, root):
        if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY") or os.open not in os.supports_dir_fd:
            raise RootError("safe rooted file operations are unavailable")
        try:
            resolved = Path(root).resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise RootError("evidence root does not exist") from exc
        if not resolved.is_dir():
            raise RootError("evidence root is not a directory")
        try:
            self.root_fd = os.open(resolved, os.O_RDONLY | os.O_DIRECTORY)
        except OSError as exc:
            raise RootError("evidence root cannot be opened") from exc
        self.cache = {}

    def close(self):
        if self.root_fd is not None:
            os.close(self.root_fd)
            self.root_fd = None

    def read_lines(self, relative):
        if relative in self.cache:
            return self.cache[relative]
        if len(self.cache) >= MAX_EVIDENCE_FILES:
            raise EvidenceReadError("evidence file count exceeds the limit")
        current_fd = os.dup(self.root_fd)
        try:
            parts = relative.split("/")
            for index, part in enumerate(parts):
                final = index == len(parts) - 1
                flags = os.O_RDONLY | os.O_NOFOLLOW
                flags |= os.O_NONBLOCK if final else os.O_DIRECTORY
                next_fd = os.open(part, flags, dir_fd=current_fd)
                os.close(current_fd)
                current_fd = next_fd
            if not stat.S_ISREG(os.fstat(current_fd).st_mode):
                raise EvidenceReadError("evidence path is not a regular file")
            chunks = []
            size = 0
            while size <= MAX_EVIDENCE_BYTES:
                chunk = os.read(current_fd, min(65536, MAX_EVIDENCE_BYTES + 1 - size))
                if not chunk:
                    break
                chunks.append(chunk)
                size += len(chunk)
            if size > MAX_EVIDENCE_BYTES:
                raise EvidenceReadError("evidence file exceeds the byte limit")
            try:
                text = b"".join(chunks).decode("utf-8")
            except UnicodeError as exc:
                raise EvidenceReadError("evidence file is not UTF-8") from exc
        except OSError as exc:
            raise EvidenceReadError("evidence file could not be opened safely") from exc
        finally:
            os.close(current_fd)
        lines = text.splitlines()
        self.cache[relative] = lines
        return lines


def validate_evidence_semantics(report, reader=None):
    """Check evidence coherence and, when requested, exact cited file lines."""

    errors = []

    def add(code, path, message):
        if len(errors) < MAX_DIAGNOSTICS:
            errors.append({"code": code, "message": message, "path": _pointer(path)})

    def lines_for(path, pointer):
        try:
            return reader.read_lines(path)
        except EvidenceReadError:
            add("semantic.evidence.io", pointer, "evidence file could not be read safely")
            return None

    for finding_index, finding in enumerate(report["findings"]):
        finding_path = ("findings", finding_index)
        evidence = finding.get("evidence")
        if evidence is not None:
            if evidence["file"] != finding["file"] or (
                finding["line"] is not None and evidence["line"] != finding["line"]
            ):
                add("semantic.evidence.location", finding_path + ("evidence",), "evidence location does not match the finding")
            if reader is not None:
                lines = lines_for(evidence["file"], finding_path + ("evidence", "file"))
                if lines is not None:
                    line_number = evidence["line"]
                    if line_number > len(lines):
                        add("semantic.evidence.line", finding_path + ("evidence", "line"), "evidence line does not exist")
                    elif evidence["quote"] not in lines[line_number - 1]:
                        add("semantic.evidence.quote", finding_path + ("evidence", "quote"), "evidence quote is not present on the cited line")
        counter = finding.get("counter_evidence")
        if counter is not None and reader is not None:
            lines = lines_for(counter["file"], finding_path + ("counter_evidence", "file"))
            if lines is not None and counter["line"] > len(lines):
                add("semantic.evidence.line", finding_path + ("counter_evidence", "line"), "counter-evidence line does not exist")
    return errors


def _citation_pairs(code, catalog):
    pairs = set()
    for standard, codes in catalog.items():
        if code not in codes:
            continue
        category = code
        if standard == "asvs":
            category = f"V{code.rsplit('-', 1)[1].split('.', 1)[0]}"
        pairs.add((standard, category))
    return pairs


def validate_ledger_semantics(report, index, asvs_ids):
    """Check exact category accounting and cross-record links."""

    errors = []

    def add(code, path, message):
        if len(errors) < MAX_DIAGNOSTICS:
            errors.append({"code": code, "message": message, "path": _pointer(path)})

    catalog = _standard_catalog(index, asvs_ids)
    expected_pairs = set()
    for standard in report["standards"]:
        categories = {f"V{number}" for number in range(1, 18)} if standard == "asvs" else catalog[standard]
        expected_pairs.update((standard, category) for category in categories)

    findings_by_id = {}
    finding_signatures = set()
    for finding_index, finding in enumerate(report["findings"]):
        identifier = finding["id"]
        if identifier in findings_by_id:
            add("semantic.finding.id", ("findings", finding_index, "id"), "finding identifier is duplicated")
        findings_by_id[identifier] = finding
        signature = (
            finding["file"],
            finding["line"],
            tuple(sorted(finding["cwe"])),
            tuple(sorted(finding["owasp"])),
        )
        if signature in finding_signatures:
            add("semantic.finding.duplicate", ("findings", finding_index), "finding duplicates an existing location and code set")
        finding_signatures.add(signature)

    units_by_pair = {}
    seen_unit_ids = set()
    for unit_index, unit in enumerate(report["coverage"]):
        identifier = unit["unit_id"]
        if identifier in seen_unit_ids:
            add("semantic.coverage.unit", ("coverage", unit_index, "unit_id"), "coverage unit identifier is duplicated")
        seen_unit_ids.add(identifier)
        pair = (unit["standard"], unit["category_id"])
        if pair in units_by_pair:
            add("semantic.coverage.duplicate", ("coverage", unit_index, "category_id"), "standard category is duplicated")
        units_by_pair.setdefault(pair, []).append((unit_index, unit))

        for reviewed_index, reviewed_path in enumerate(unit.get("reviewed_paths", [])):
            if not any(_path_is_within(reviewed_path, scope) for scope in unit["paths"]):
                add(
                    "semantic.coverage.path",
                    ("coverage", unit_index, "reviewed_paths", reviewed_index),
                    "reviewed path is outside the unit scope",
                )
        for reference_index, finding_id in enumerate(unit.get("finding_ids", [])):
            finding = findings_by_id.get(finding_id)
            reference_path = ("coverage", unit_index, "finding_ids", reference_index)
            if finding is None:
                add("semantic.coverage.finding", reference_path, "coverage unit refers to an unknown finding")
                continue
            citation_pairs = set()
            for citation in finding["owasp"]:
                citation_pairs.update(_citation_pairs(citation, catalog))
            if pair not in citation_pairs or not any(
                _path_is_within(finding["file"], scope) for scope in unit["paths"]
            ):
                add("semantic.coverage.finding", reference_path, "finding does not match the unit category and path")

    actual_pairs = set(units_by_pair)
    if actual_pairs != expected_pairs:
        add("semantic.coverage.categories", ("coverage",), "coverage categories do not exactly match the declared standards")

    for finding_index, finding in enumerate(report["findings"]):
        citation_pairs = set()
        for citation in finding["owasp"]:
            citation_pairs.update(_citation_pairs(citation, catalog))
        covered = False
        for pair in citation_pairs:
            for _unit_index, unit in units_by_pair.get(pair, []):
                if any(_path_is_within(finding["file"], scope) for scope in unit["paths"]):
                    covered = True
                    break
            if covered:
                break
        if not covered:
            add("semantic.finding.coverage", ("findings", finding_index), "finding is outside matching ledger scope")
    return errors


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
    reader = None
    try:
        findings_schema = _read_bounded_json(FINDINGS_SCHEMA, resource=True)
        coverage_schema = _read_bounded_json(COVERAGE_SCHEMA, resource=True)
        inspect_schema(findings_schema)
        inspect_schema(coverage_schema)
        report = _read_bounded_json(args.report)
        errors = validate_report(report, findings_schema, coverage_schema)
        warnings = []
        if not errors:
            index, reasons, asvs_ids = _load_semantic_resources()
            semantic_errors, warnings = validate_policy_semantics(report, index, reasons, asvs_ids)
            errors.extend(semantic_errors[: max(0, MAX_DIAGNOSTICS - len(errors))])
            if not errors:
                path_errors = validate_path_semantics(report)
                errors.extend(path_errors[: max(0, MAX_DIAGNOSTICS - len(errors))])
            if not errors:
                ledger_errors = validate_ledger_semantics(report, index, asvs_ids)
                errors.extend(ledger_errors[: max(0, MAX_DIAGNOSTICS - len(errors))])
            if not errors:
                reader = EvidenceReader(args.root) if args.root is not None else None
                evidence_errors = validate_evidence_semantics(report, reader=reader)
                errors.extend(evidence_errors[: max(0, MAX_DIAGNOSTICS - len(errors))])
    except InputError:
        errors = [{"code": "input.json", "message": "report JSON is malformed", "path": ""}]
        emit(False, errors, [], args.format)
        return 1
    except ResourceError:
        errors = [{"code": "resource.schema", "message": "shipped schema is invalid", "path": ""}]
        emit(False, errors, [], args.format)
        return 2
    except OperationalError:
        errors = [{"code": "input.io", "message": "report file could not be opened", "path": ""}]
        emit(False, errors, [], args.format)
        return 2
    except RootError:
        errors = [{"code": "input.root", "message": "evidence root could not be opened safely", "path": ""}]
        emit(False, errors, [], args.format)
        return 2
    finally:
        if reader is not None:
            reader.close()
    emit(not errors, errors, warnings, args.format)
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
