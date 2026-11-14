"""Offline regression test for the ASVS requirement counts in asvs.md.

The expected (L1, L2, L3) bullet counts per chapter are the counts of the
pinned ASVS 5.0.0 CSV (345 requirements in total). Pinning them here means
asvs.md cannot silently lose a requirement, file one under the wrong level or
the wrong chapter, or list one twice. The test reads only asvs.md and needs no
network access.

Run from the repo root:
    python3 -B -m unittest discover
"""

import re
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

ASVS_PATH = (
    Path(__file__).resolve().parents[1]
    / "skills" / "owasp-security-audit" / "references" / "asvs.md"
)

# chapter number -> (L1, L2, L3) requirement counts
EXPECTED = {
    1: (8, 19, 3),
    2: (4, 7, 2),
    3: (8, 11, 12),
    4: (2, 8, 6),
    5: (4, 5, 4),
    6: (13, 22, 12),
    7: (6, 12, 1),
    8: (4, 3, 6),
    9: (4, 3, 0),
    10: (5, 24, 7),
    11: (3, 11, 10),
    12: (3, 6, 3),
    13: (1, 12, 8),
    14: (2, 7, 4),
    15: (3, 10, 8),
    16: (0, 16, 1),
    17: (0, 7, 5),
}

CHAPTER_RE = re.compile(r"^## V(\d+): ")
LEVEL_RE = re.compile(r"^\*\*L([123])\*\*\s*$")
BULLET_RE = re.compile(r"^- `v5\.0\.0-(\d+\.\d+\.\d+)`")


def parse_bullets(text):
    """Return (chapter, level, id) for each requirement bullet in a chapter."""
    chapter = None
    level = None
    found = []
    for line in text.splitlines():
        match = CHAPTER_RE.match(line)
        if match:
            chapter, level = int(match.group(1)), None
            continue
        if line.startswith("## "):
            chapter, level = None, None
            continue
        match = LEVEL_RE.match(line)
        if match:
            level = int(match.group(1))
            continue
        match = BULLET_RE.match(line)
        if match and chapter is not None:
            found.append((chapter, level, match.group(1)))
    return found


class AsvsChapterCountTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bullets = parse_bullets(ASVS_PATH.read_text(encoding="utf-8"))

    def test_each_chapter_matches_pinned_counts(self):
        for chapter, expected in EXPECTED.items():
            with self.subTest(chapter=chapter):
                counted = tuple(
                    sum(1 for c, lv, _ in self.bullets if c == chapter and lv == n)
                    for n in (1, 2, 3)
                )
                self.assertEqual(counted, expected)

    def test_ids_unique_and_in_own_chapter(self):
        ids = [req_id for _, _, req_id in self.bullets]
        self.assertEqual(len(ids), len(set(ids)), "an ID is listed twice")
        for chapter, _, req_id in self.bullets:
            with self.subTest(id=req_id):
                self.assertEqual(int(req_id.split(".")[0]), chapter)

    def test_total_is_345(self):
        self.assertEqual(len(self.bullets), 345)


if __name__ == "__main__":
    unittest.main()
