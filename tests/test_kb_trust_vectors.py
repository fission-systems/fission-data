from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from kb_trust import max_consumer_policy, validate_consumer_policy  # noqa: E402


class TrustPolicyGoldenVectorTests(unittest.TestCase):
    def test_shared_trust_policy_vectors(self):
        fixture = json.loads(
            (ROOT / "tests" / "golden" / "fkb_trust_vectors.json").read_text(encoding="utf-8")
        )
        self.assertEqual(fixture["schema"], "fission-kb/trust-golden/1")
        self.assertGreaterEqual(len(fixture["cases"]), 10)
        for case in fixture["cases"]:
            with self.subTest(case=case["name"]):
                self.assertEqual(
                    max_consumer_policy(case["origin"], case["verification"]),
                    case["max_policy"],
                )
                if case["accepted"]:
                    self.assertEqual(
                        validate_consumer_policy(
                            case["origin"], case["verification"], case["stored_policy"]
                        ),
                        case["stored_policy"],
                    )
                else:
                    with self.assertRaises(Exception):
                        validate_consumer_policy(
                            case["origin"], case["verification"], case["stored_policy"]
                        )


if __name__ == "__main__":
    unittest.main()
