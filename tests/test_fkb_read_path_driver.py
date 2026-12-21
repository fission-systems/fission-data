from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "benchmarks"))

from fkb_read_path import check_query_outcomes  # noqa: E402


def report(**queries: tuple[int, int]) -> dict:
    return {
        "queries": {
            name: {"calls": calls, "hit_calls": hits} for name, (calls, hits) in queries.items()
        }
    }


class QueryOutcomeTests(unittest.TestCase):
    def test_consistent_outcomes_pass(self) -> None:
        self.assertEqual(
            check_query_outcomes(
                report(
                    identify_function_hit=(10, 10),
                    resolve_type_miss=(5, 0),
                    resolve_aggregates=(3, 3),
                    identify_function_bytes_hit_raw=(0, 0),
                )
            ),
            [],
        )

    def test_hit_query_that_misses_fails(self) -> None:
        problems = check_query_outcomes(report(resolve_type_hit=(10, 9)))
        self.assertEqual(len(problems), 1)
        self.assertIn("resolve_type_hit", problems[0])

    def test_miss_query_that_hits_fails(self) -> None:
        problems = check_query_outcomes(
            report(identify_function_bytes_miss_occupied_bucket=(4, 1))
        )
        self.assertEqual(len(problems), 1)


if __name__ == "__main__":
    unittest.main()
