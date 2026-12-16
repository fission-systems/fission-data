from __future__ import annotations

import copy
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import semanticdb  # noqa: E402
from semanticdb import (  # noqa: E402
    CATEGORIES,
    check_condition,
    check_fact,
    fact_id,
    fact_key,
    fact_sha256,
    line_range_sha256,
)
from schema_check import validate as validate_schema  # noqa: E402

APPLICABILITY = {
    "platforms": ["linux-x86_64"],
    "architectures": ["x86_64"],
    "build_conditions": [],
}


def valid_fact(**overrides: object) -> dict:
    fact = {
        "predicate": "return.kind",
        "certainty": "must",
        "value": "static_string",
        "condition": None,
        "scope": {
            "inputs": "all",
            "platforms": ["linux-x86_64"],
            "build_conditions": [],
        },
        "evidence": [
            {
                "kind": "source",
                "source": "zlib-1.3.1",
                "file": "zutil.c",
                "line_start": 27,
                "line_end": 29,
                "sha256": "a" * 64,
            }
        ],
        "author": {"name": "Claude (Anthropic)", "kind": "ai-assisted"},
    }
    fact.update(overrides)
    return fact


class VocabularyTests(unittest.TestCase):
    def test_categories_are_closed_and_complete(self) -> None:
        self.assertEqual(len(CATEGORIES), 34)
        self.assertEqual(len(set(CATEGORIES)), 34)
        for name in ("io.file.open", "uncategorized", "library.version"):
            self.assertIn(name, CATEGORIES)

    def test_fpk_kind_is_22(self) -> None:
        self.assertEqual(semanticdb.SEMANTIC_FPK_KIND, 22)

    def test_fact_id_single_valued(self) -> None:
        fact = {"predicate": "return.kind", "value": "static_string", "condition": None}
        self.assertEqual(
            fact_id("semantic:zlib:1.3.1:zlibVersion", fact),
            "semantic:zlib:1.3.1:zlibVersion#return.kind",
        )

    def test_fact_id_multi_target_and_condition(self) -> None:
        fact = {
            "predicate": "effects.allocation",
            "value": "heap",
            "condition": {"return": "value", "op": "eq", "value": "Z_OK"},
            "condition_tag": "status_ok",
        }
        self.assertEqual(
            fact_id("semantic:zlib:1.3.1:deflateInit_", fact),
            "semantic:zlib:1.3.1:deflateInit_#effects.allocation/heap@status_ok",
        )

    def test_fact_id_includes_build_configuration(self) -> None:
        fact = {
            "predicate": "effects.global_state_write",
            "value": "global",
            "condition": None,
            "scope": {"inputs": "all", "platforms": ["linux-x86_64"], "build_conditions": ["zlib.z_solo", "zlib.dynamic_crc_table"]},
        }
        self.assertEqual(
            fact_id("semantic:zlib:1.3.1:crc32", fact),
            "semantic:zlib:1.3.1:crc32#effects.global_state_write/global~zlib.dynamic_crc_table+zlib.z_solo",
        )
        fact["scope"]["build_conditions"] = []
        self.assertEqual(
            fact_id("semantic:zlib:1.3.1:crc32", fact),
            "semantic:zlib:1.3.1:crc32#effects.global_state_write/global",
        )

    def test_memory_and_contract_targets(self) -> None:
        memory = {
            "predicate": "memory.writes",
            "value": {"target": "param:dest", "extent": "param:destLen"},
            "condition": None,
        }
        self.assertEqual(fact_key(memory), "memory.writes/param:dest")
        contract = {
            "predicate": "contract.requires",
            "value": {
                "all_of": [
                    {"param": "strm", "op": "not_null"},
                    {"param": "level", "op": "ge", "value": -1},
                ]
            },
            "condition": None,
        }
        self.assertEqual(fact_key(contract), "contract.requires/param:level+param:strm")

    def test_unknown_without_value_has_no_target(self) -> None:
        fact = {"predicate": "memory.writes", "value": None, "condition": None}
        self.assertEqual(fact_key(fact), "memory.writes")

    def test_fact_sha256_ignores_bookkeeping(self) -> None:
        fact = valid_fact()
        fact["fact_id"] = fact_id("semantic:zlib:1.3.1:zlibVersion", fact)
        other = copy.deepcopy(fact)
        other["author"] = {"name": "Someone", "kind": "human"}
        other["verification"] = {"status": "reviewed"}
        other["analysis_use"] = "hint"
        self.assertEqual(fact_sha256(fact), fact_sha256(other))
        other["evidence"][0]["line_end"] = 30
        self.assertNotEqual(fact_sha256(fact), fact_sha256(other))

    def test_line_range_sha256(self) -> None:
        data = b"a\nb\nc\n"
        self.assertEqual(
            line_range_sha256(data, 2, 3), hashlib.sha256(b"b\nc\n").hexdigest()
        )
        with self.assertRaises(ValueError):
            line_range_sha256(data, 3, 4)
        with self.assertRaises(ValueError):
            line_range_sha256(data, 0, 1)
        with self.assertRaises(ValueError):
            line_range_sha256(data, 3, 2)

    def test_valid_fact_has_no_errors(self) -> None:
        self.assertEqual(check_fact(valid_fact(), None, "zlib", APPLICABILITY), [])

    def test_check_fact_rejects_derived_fields(self) -> None:
        fact = valid_fact(verification={"status": "reviewed"})
        errors = check_fact(fact, None, "zlib", APPLICABILITY)
        self.assertTrue(any("verification" in error for error in errors), errors)

    def test_check_fact_requires_evidence_unless_unknown(self) -> None:
        errors = check_fact(valid_fact(evidence=[]), None, "zlib", APPLICABILITY)
        self.assertTrue(any("evidence" in error for error in errors), errors)
        unknown = valid_fact(certainty="unknown", value=None, evidence=[])
        self.assertEqual(check_fact(unknown, None, "zlib", APPLICABILITY), [])

    def test_unknown_must_not_carry_value(self) -> None:
        fact = valid_fact(certainty="unknown")
        self.assertTrue(check_fact(fact, None, "zlib", APPLICABILITY))

    def test_check_fact_rejects_bad_value(self) -> None:
        self.assertTrue(
            check_fact(valid_fact(value="banana"), None, "zlib", APPLICABILITY)
        )
        bad_status = valid_fact(predicate="return.status_values", value=["Z_FINISH"])
        self.assertTrue(check_fact(bad_status, None, "zlib", APPLICABILITY))

    def test_condition_tag_required_with_condition(self) -> None:
        fact = valid_fact(
            condition={"return": "value", "op": "eq", "value": "Z_OK"},
            scope={"inputs": "condition", "platforms": ["linux-x86_64"], "build_conditions": []},
        )
        self.assertTrue(check_fact(fact, None, "zlib", APPLICABILITY))
        fact["condition_tag"] = "status_ok"
        self.assertEqual(check_fact(fact, None, "zlib", APPLICABILITY), [])

    def test_check_condition_rejects_nesting_and_code(self) -> None:
        nested = {"all_of": [{"any_of": [{"param": "strm", "op": "is_null"}]}]}
        self.assertTrue(check_condition(nested, {"strm"}, "zlib"))
        code = {"param": "strm", "op": "eq", "value": 0, "expr": "x>0"}
        self.assertTrue(check_condition(code, {"strm"}, "zlib"))
        unknown_param = {"param": "nope", "op": "is_null"}
        self.assertTrue(check_condition(unknown_param, {"strm"}, "zlib"))
        unknown_constant = {"param": "level", "op": "lt", "value": "Z_FINISH"}
        self.assertTrue(check_condition(unknown_constant, {"level"}, "zlib"))
        ok = {"all_of": [{"param": "strm", "op": "not_null"}, {"return": "value", "op": "eq", "value": "Z_OK"}]}
        self.assertEqual(check_condition(ok, {"strm"}, "zlib"), [])

    def test_scope_platform_must_be_in_applicability(self) -> None:
        fact = valid_fact(
            scope={"inputs": "all", "platforms": ["windows"], "build_conditions": []}
        )
        errors = check_fact(fact, None, "zlib", APPLICABILITY)
        self.assertTrue(any("platform" in error for error in errors), errors)

    def test_target_param_must_exist(self) -> None:
        fact = valid_fact(
            predicate="memory.reads",
            value={"target": "param:buf", "extent": "param:len"},
        )
        self.assertEqual(check_fact(fact, {"crc", "buf", "len"}, "zlib", APPLICABILITY), [])
        self.assertTrue(check_fact(fact, {"crc"}, "zlib", APPLICABILITY))


def load_schema(name: str) -> dict:
    return json.loads((ROOT / "schemas" / name).read_text(encoding="utf-8"))


class SchemaTests(unittest.TestCase):
    SKELETON = {
        "schema_version": 1,
        "symbol": "zlibVersion",
        "category": "library.version",
        "applicability": APPLICABILITY,
    }

    def test_annotation_schema_accepts_minimal_skeleton(self) -> None:
        schema = load_schema("semantic-annotation.schema.json")
        self.assertEqual(validate_schema(self.SKELETON, schema), [])

    def test_annotation_schema_accepts_fact_and_unresolved(self) -> None:
        schema = load_schema("semantic-annotation.schema.json")
        fact = valid_fact()
        del fact["condition"]
        document = dict(self.SKELETON, fact=[fact])
        self.assertEqual(validate_schema(document, schema), [])
        unresolved = dict(
            self.SKELETON,
            applicability={"platforms": [], "architectures": [], "build_conditions": []},
            unresolved={"reason": "macro", "macro_target": "deflateInit_"},
        )
        self.assertEqual(validate_schema(unresolved, schema), [])

    def test_annotation_schema_rejects_derived_fields(self) -> None:
        schema = load_schema("semantic-annotation.schema.json")
        fact = valid_fact(analysis_use="hint")
        del fact["condition"]
        document = dict(self.SKELETON, fact=[fact])
        self.assertTrue(validate_schema(document, schema))

    def test_category_enum_matches_vocabulary(self) -> None:
        for name in ("semantic-annotation.schema.json", "semantic.schema.json"):
            schema = load_schema(name)
            self.assertEqual(schema["properties"]["category"]["enum"], list(CATEGORIES), name)

    def test_review_schema_requires_independence(self) -> None:
        schema = load_schema("semantic-review.schema.json")
        review = {
            "schema_version": 1,
            "review_id": "zlib-1.3.1-r1-alice",
            "reviewer": {"name": "Alice", "kind": "human", "affiliation": "Example"},
            "independence": {"authored_reviewed_facts": False, "statement": "Did not author."},
            "date": "2027-01-05",
            "method": "source_review",
            "source": "zlib-1.3.1",
            "annotation_commit": "a" * 40,
            "entry": [
                {
                    "fact_id": "semantic:zlib:1.3.1:crc32#return.kind",
                    "fact_sha256": "b" * 64,
                    "decision": "approve",
                    "comment": "ok",
                }
            ],
        }
        self.assertEqual(validate_schema(review, schema), [])
        del review["independence"]
        self.assertTrue(validate_schema(review, schema))


if __name__ == "__main__":
    unittest.main()
