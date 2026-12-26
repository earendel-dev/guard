"""Check that the acceptance rows and progress summary account for the required roadmap."""

from collections import Counter
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
STATES = ("Verified", "Partial", "Open")


class RoadmapTests(unittest.TestCase):
    def test_every_required_item_has_one_acceptance_row(self):
        specification = (ROOT / "GUARD_MASTER_TECHNICAL_SPEC_REVISED.md").read_text(encoding="utf-8")
        roadmap = specification.split("## 43. Priority order", 1)[1].split("# PART XVIII", 1)[0]
        stage_sections = re.split(r"^### Stage (\d+) --- [^\n]+", roadmap, flags=re.M)[1:]
        expected_ids = []
        for stage, section in zip(stage_sections[::2], stage_sections[1::2]):
            bullets = re.findall(r"^- +(.+)$", section, flags=re.M)
            required = [bullet for bullet in bullets if not bullet.startswith("Optional ")]
            expected_ids.extend(f"{stage}.{number}" for number in range(1, len(required) + 1))

        matrix = (ROOT / "knowledge/REQUIREMENTS.md").read_text(encoding="utf-8")
        rows = re.findall(r"^\| (\d+\.\d+) [^|]+\| (\w+) \|", matrix, flags=re.M)
        self.assertEqual(len(expected_ids), 45)
        self.assertEqual([item for item, _ in rows], expected_ids)
        self.assertLessEqual(set(state for _, state in rows), set(STATES))

        summary = re.findall(r"^\| (\d+)\. [^|]+\| (\d+) \| (\d+) \| (\d+) \|", matrix, flags=re.M)
        self.assertEqual([int(stage) for stage, *_ in summary], list(range(8)))
        for stage, *published in summary:
            observed = Counter(state for item, state in rows if item.startswith(stage + "."))
            self.assertEqual(tuple(map(int, published)), tuple(observed[state] for state in STATES), stage)

        totals = Counter(state for _, state in rows)
        score = totals["Verified"] + totals["Partial"] / 2
        summary_total = re.search(
            r"^\| \*\*Total\*\* \| \*\*(\d+)\*\* \| \*\*(\d+)\*\* \|"
            r" \*\*(\d+)\*\* \| \*\*([\d.]+) of (\d+) points, about (\d+)%\*\* \|",
            matrix, flags=re.M,
        )
        self.assertIsNotNone(summary_total)
        self.assertEqual(summary_total.groups(), (
            *(str(totals[state]) for state in STATES),
            f"{score:g}", str(len(rows)), str(round(100 * score / len(rows))),
        ))
