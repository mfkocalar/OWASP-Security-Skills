#!/usr/bin/env python3
"""Derive the benchmark's CWE deny list from the MITRE CWE XML (BENCH-02).

Usage:
    python3 -I benchmark/tools/derive_cwe_policy.py SOURCE [--out PATH] [--expect-version 5.0]

SOURCE is the MITRE catalog as a `.zip` (the single member ending `.xml` is streamed in memory and never
extracted to disk) or a plain `.xml`. The default output is benchmark/cwe-policy.json.

Rule: a CWE id is denied for answer keys when its Status is Deprecated, or its Mapping_Notes Usage is
Prohibited or Discouraged, across weaknesses, groupings, views and categories. Deprecated takes precedence,
then Prohibited, then Discouraged, when more than one applies.

Design rules:
- Stdlib only. This is a one-off maintainer step: the unit suite runs it only on a tiny synthetic XML and
  never fetches anything from the network.
- `source_sha256` is the hash of the XML bytes (the file named in `source_file`), so it is the same whether
  the catalog was passed as a zip or as plain XML.
- A version other than --expect-version exits 1 before anything is written.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import sys
import zipfile
from pathlib import Path
from xml.etree import ElementTree

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUT = REPO_ROOT / "benchmark" / "cwe-policy.json"
ENTRY_TAGS = ("Weakness", "Grouping", "View", "Category")
RULE = ("Answer keys may not cite a CWE id whose Status is Deprecated or whose Mapping_Notes Usage is "
        "Prohibited or Discouraged in the source catalog, across weaknesses, groupings and views "
        "(Deprecated takes precedence, then Prohibited, then Discouraged).")


def _local(tag):
    return tag.rsplit("}", 1)[-1]


def _open_xml(path):
    """Return (name, raw bytes) of the XML: a plain file, or the single `.xml` member of a zip."""
    path = Path(path)
    if path.suffix.lower() == ".zip":
        with zipfile.ZipFile(path) as archive:
            members = [n for n in archive.namelist() if n.lower().endswith(".xml")]
            if len(members) != 1:
                raise ValueError(f"{path}: expected exactly one .xml member, found {len(members)}")
            with archive.open(members[0]) as handle:
                return Path(members[0]).name, handle.read()
    return path.name, path.read_bytes()


def _reason(status, usage):
    if status == "Deprecated":
        return "deprecated"
    if usage == "Prohibited":
        return "prohibited"
    if usage == "Discouraged":
        return "discouraged"
    return None


def derive(source_path, expect_version="5.0"):
    """Return the policy dict for the catalog at source_path; ValueError when the version is not expected."""
    name, raw = _open_xml(source_path)
    version = date = None
    reasons, types = {}, {}
    for event, elem in ElementTree.iterparse(io.BytesIO(raw), events=("start", "end")):
        elem.tag = _local(elem.tag)
        if event == "start":
            if elem.tag == "Weakness_Catalog":
                version, date = elem.get("Version"), elem.get("Date")
                if version != expect_version:
                    raise ValueError(f"CWE catalog is version {version!r}, expected {expect_version!r}")
            continue
        if elem.tag in ENTRY_TAGS and elem.get("ID", "").isdigit():
            usage_el = elem.find("Mapping_Notes/Usage")
            usage = usage_el.text.strip() if usage_el is not None and usage_el.text else None
            reason = _reason(elem.get("Status"), usage)
            if reason:
                ident = int(elem.get("ID"))
                reasons[ident] = reason
                types[ident] = elem.tag.lower()
        if elem.tag in ENTRY_TAGS:
            elem.clear()
    if version is None:
        raise ValueError("no Weakness_Catalog root element found")
    deny = sorted(reasons)
    return {
        "cwe_version": version,
        "cwe_date": date,
        "source_file": name,
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "rule": RULE,
        "deny": deny,
        "reason": {str(i): reasons[i] for i in deny},
        "entry_type": {str(i): types[i] for i in deny},
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("source", help="MITRE CWE catalog: a .zip or a .xml file.")
    parser.add_argument("--out", default=str(DEFAULT_OUT), help="Policy file to write.")
    parser.add_argument("--expect-version", default="5.0", help="Refuse any other catalog version.")
    args = parser.parse_args(argv)
    if not Path(args.source).is_file():
        print(f"error: source not found: {args.source}", file=sys.stderr)
        return 2
    try:
        policy = derive(args.source, args.expect_version)
    except (ValueError, zipfile.BadZipFile, ElementTree.ParseError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    Path(args.out).write_text(json.dumps(policy, indent=2) + "\n", encoding="utf-8")
    weaknesses = sum(1 for t in policy["entry_type"].values() if t == "weakness")
    print(f"wrote {args.out}: {len(policy['deny'])} denied ids ({weaknesses} weaknesses), "
          f"CWE {policy['cwe_version']} dated {policy['cwe_date']}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
