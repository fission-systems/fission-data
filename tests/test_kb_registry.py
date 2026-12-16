from __future__ import annotations

import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from fpk2 import pack_fpk2  # noqa: E402
from kb_registry import (  # noqa: E402
    Fpk2SemanticError,
    RegistryError,
    load_registry,
    validate_fpk2_semantics,
)

REGISTRY = load_registry()
KIND20 = REGISTRY[20]


def row_record(i):
    row = {
        "function_id": f"fn{i}",
        "symbol": f"sym{i}",
        "size": 10 + i,
        "code_sha256": hashlib.sha256(f"raw-{i}".encode()).hexdigest(),
        "normalized_code_sha256": hashlib.sha256(f"norm-{i}".encode()).hexdigest(),
        "build_ref": f"build:zlib:1.3.1:O{i % 2}",
        "instance_ref": f"fi{i}",
    }
    indexes = {
        "primary": row["function_id"],
        "code_sha256": row["code_sha256"],
        "normalized_code_sha256": row["normalized_code_sha256"],
        "size": str(row["size"]),
        "symbol": row["symbol"],
        "build_ref": row["build_ref"],
        "instance_ref": row["instance_ref"],
    }
    return row, indexes


def extractors():
    def row(index, text):
        return json.loads(text)[index]

    return {
        "primary": lambda ordinal, text: row("function_id", text),
        "code_sha256": lambda ordinal, text: row("code_sha256", text),
        "normalized_code_sha256": lambda ordinal, text: row("normalized_code_sha256", text),
        "size": lambda ordinal, text: str(row("size", text)),
        "symbol": lambda ordinal, text: row("symbol", text),
        "build_ref": lambda ordinal, text: row("build_ref", text),
        "instance_ref": lambda ordinal, text: row("instance_ref", text),
    }


INDEX_SPECS = {
    name: {"key_type": spec["key_type"], "unique": spec["unique"]}
    for name, spec in KIND20["indexes"].items()
}


class Fpk2SemanticValidationTests(unittest.TestCase):
    def test_registry_loads_all_kinds_and_indexes(self):
        self.assertEqual(sorted(REGISTRY), list(range(20, 30)))
        self.assertEqual(set(KIND20["indexes"]), set(KIND20["raw_indexes"]))
        self.assertIn("fpk2", KIND20["allowed_formats"])

    def test_valid_table_passes_semantic_validation(self):
        pairs = [row_record(i) for i in range(4)]
        data = pack_fpk2(
            20,
            [{"row": json.dumps(row, separators=(",", ":")), "indexes": indexes} for row, indexes in pairs],
            INDEX_SPECS,
            block_target=256,
        )
        reader = validate_fpk2_semantics(data, 20, extractors())
        self.assertEqual(reader.info.record_count, 4)

    def test_wrong_key_for_row_content_is_rejected(self):
        pairs = [row_record(i) for i in range(2)]
        pairs[1][1]["symbol"] = "not-the-row-symbol"
        data = pack_fpk2(
            20,
            [{"row": json.dumps(row, separators=(",", ":")), "indexes": indexes} for row, indexes in pairs],
            INDEX_SPECS,
        )
        with self.assertRaises(Fpk2SemanticError):
            validate_fpk2_semantics(data, 20, extractors())

    def test_registry_index_set_coverage_is_required(self):
        row, _ = row_record(0)
        data = pack_fpk2(
            20,
            [{"row": json.dumps(row), "indexes": {"primary": row["function_id"]}}],
            {"primary": INDEX_SPECS["primary"]},
        )
        with self.assertRaises(Fpk2SemanticError):
            validate_fpk2_semantics(data, 20, extractors())
        with self.assertRaises(Fpk2SemanticError):
            validate_fpk2_semantics(data, 21, {"primary": extractors()["primary"]})

    def test_key_type_and_uniqueness_must_match_registry(self):
        row, indexes = row_record(0)
        row_text = json.dumps(row)
        wrong_type_specs = dict(INDEX_SPECS)
        wrong_type_specs["primary"] = {"key_type": "sha256", "unique": True}
        wrong_indexes = dict(indexes)
        wrong_indexes["primary"] = hashlib.sha256(b"fn0").hexdigest()
        data = pack_fpk2(20, [{"row": row_text, "indexes": wrong_indexes}], wrong_type_specs)
        with self.assertRaises(Fpk2SemanticError):
            validate_fpk2_semantics(data, 20, extractors())

        wrong_unique_specs = dict(INDEX_SPECS)
        wrong_unique_specs["primary"] = {"key_type": "utf8", "unique": False}
        data = pack_fpk2(20, [{"row": row_text, "indexes": indexes}], wrong_unique_specs)
        with self.assertRaises(Fpk2SemanticError):
            validate_fpk2_semantics(data, 20, extractors())

    def test_extractor_failure_is_reported(self):
        pairs = [row_record(0)]
        data = pack_fpk2(
            20,
            [{"row": json.dumps(row), "indexes": indexes} for row, indexes in pairs],
            INDEX_SPECS,
        )
        broken = extractors()
        broken["symbol"] = lambda ordinal, text: json.loads(text)["missing-key"]
        with self.assertRaises(Fpk2SemanticError):
            validate_fpk2_semantics(data, 20, broken)

    def test_loader_rejects_bad_registry(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.toml"
            path.write_text(
                'schema_version = 1\n[[kind]]\nid = 30\ndomain = "x"\n'
                'status = "x"\nallowed_formats = ["fpk2"]\nindexes = ["a"]\n'
                '[[kind.index]]\nname = "b"\nkey_type = "utf8"\nunique = true\n',
                encoding="utf-8",
            )
            with self.assertRaises(RegistryError):
                load_registry(path)


if __name__ == "__main__":
    unittest.main()
