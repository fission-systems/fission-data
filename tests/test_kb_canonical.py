from __future__ import annotations

import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from kb_common import (  # noqa: E402
    CANONICAL_PROFILE,
    CanonicalizationError,
    canonical_json,
    jcs_bytes,
    jcs_sha256,
    parse_canonical_json,
)


class CanonicalGoldenVectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = json.loads(
            (ROOT / "tests" / "golden" / "fkb_canonical_vectors.json").read_text(
                encoding="utf-8"
            )
        )

    def test_profile_id_matches_document(self):
        self.assertEqual(self.fixture["profile"], CANONICAL_PROFILE)
        doc = (ROOT / "docs" / "CANONICALIZATION.md").read_text(encoding="utf-8")
        self.assertIn("fission-fkb-json/1", doc)
        self.assertIn("tests/golden/fkb_canonical_vectors.json", doc)

    def test_valid_golden_vectors(self):
        self.assertGreaterEqual(len(self.fixture["vectors"]), 5)
        for vector in self.fixture["vectors"]:
            with self.subTest(vector=vector["name"]):
                canon = canonical_json(vector["value"])
                self.assertEqual(canon, vector["canonical"])
                self.assertEqual(canon.encode("utf-8").hex(), vector["canonical_utf8_hex"])
                self.assertEqual(hashlib.sha256(jcs_bytes(vector["value"])).hexdigest(), vector["sha256"])
                self.assertEqual(jcs_sha256(vector["value"]), vector["sha256"])
                # Idempotent: re-parsing canonical text yields identical bytes.
                reparsed = json.loads(canon)
                self.assertEqual(canonical_json(reparsed), canon)

    def test_utf16_key_order_differs_from_code_point_order(self):
        value = {"\ufb00": 1, "\U0001f600": 2, "a": 3}
        canon = canonical_json(value)
        self.assertEqual(canon, '{"a":3,"\U0001f600":2,"\ufb00":1}')

    def test_rejected_number_vectors(self):
        for vector in self.fixture["rejected"]:
            with self.subTest(vector=vector["name"]):
                with self.assertRaises(CanonicalizationError):
                    canonical_json(vector["value"])

    def test_non_finite_and_unsupported_values_rejected(self):
        for value in (float("nan"), float("inf"), float("-inf"), {1: "x"}, b"bytes"):
            with self.subTest(value=repr(value)):
                with self.assertRaises(CanonicalizationError):
                    canonical_json(value)



    def test_strict_canonical_parser_rejects_duplicates_and_bad_unicode(self):
        self.assertEqual(parse_canonical_json('{"a":1,"b":2}'), {"a": 1, "b": 2})
        bad_inputs = [
            '{"a":1,"a":2}',  # duplicate key
            '{"b":2,"a":1}',  # non-canonical key order
            '{"a": 1}',  # non-canonical whitespace
            '{"a":1.0}',  # JSON float
            '{"a":1e0}',  # float/exponent token
            '{"a":NaN}',  # non-finite constant
            '{"a":9007199254740992}',  # above safe integer
            '{"a":"\\ud800"}',  # lone surrogate escape
            '{"a":"\ud800"}',
            '[1,2,]',  # invalid JSON
            b'{"a":"\xff"}',  # invalid UTF-8
        ]
        for raw in bad_inputs:
            with self.subTest(raw=repr(raw)):
                with self.assertRaises(CanonicalizationError):
                    parse_canonical_json(raw)


if __name__ == "__main__":
    unittest.main()
