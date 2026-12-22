from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "benchmarks"))

from fpk3_scale import medians, parse_time  # noqa: E402

MACOS = """        0.01 real         0.00 user         0.00 sys
             2162688  maximum resident set size
                 240  page reclaims
                   3  page faults
"""
GNU = """	Maximum resident set size (kbytes): 2112
	Major (requiring I/O) page faults: 3
	Minor (reclaiming a frame) page faults: 240
"""


class ScaleDriverTests(unittest.TestCase):
    def test_both_formats_of_time_agree(self) -> None:
        expected = {"peak_rss_bytes": 2162688, "major_faults": 3, "minor_faults": 240}
        self.assertEqual(parse_time(MACOS), expected)
        self.assertEqual(parse_time(GNU), expected)

    def test_medians_reach_nested_numbers(self) -> None:
        runs = [{"a": n, "b": {"c": n * 2}, "name": "x"} for n in (1, 9, 5)]
        self.assertEqual(medians(runs), {"a": 5, "b": {"c": 10}, "name": "x"})


if __name__ == "__main__":
    unittest.main()
