from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from catalog import load_toml
from fetch_sources import select_sources
from kb_common import jcs_sha256
from plan_collection import DOMAINS, load_plan, plan_collection


class CollectionPlanTests(unittest.TestCase):
    def setUp(self):
        self.docs = [load_toml(ROOT / "catalog" / name) for name in (
            "collection.toml", "sources.toml", "provenance.toml", "licenses.toml"
        )]

    def plan(self):
        return plan_collection(*self.docs)

    def test_real_catalog_plan_is_deterministic_and_not_executed(self):
        first = self.plan()
        self.assertEqual(first, load_plan(ROOT))
        self.assertEqual(first["execution"], "not_run")
        self.assertEqual(len(first["recipes"]), 1)
        recipe = first["recipes"][0]
        self.assertEqual(recipe["domains"], list(DOMAINS))
        self.assertEqual(len(recipe["domains"]), 9)
        self.assertEqual([v["optimization"] for v in recipe["variants"]],
                         ["O0", "O2", "Os"])
        self.assertEqual(len({v["input_identity_sha256"] for v in recipe["variants"]}), 3)
        self.assertEqual({c["language"] for c in first["candidates"]},
                         {"c", "cpp", "rust", "go"})
        self.assertTrue(all(c["state"] == "unqualified" for c in first["candidates"]))
        self.assertEqual(first["plan_sha256"],
                         jcs_sha256({k: v for k, v in first.items() if k != "plan_sha256"}))
        self.docs[0]["recipe"][0]["optimizations"].reverse()
        self.docs[0]["candidate"].reverse()
        self.docs[1]["function_build"].reverse()
        self.assertEqual(first, self.plan())

    def test_rejects_unpinned_or_unapproved_source(self):
        for field, value in [("archive_sha256", "unknown"), ("archive_bytes", 0),
                             ("commit", "main"), ("archive_url", "http://example.com/archive")]:
            with self.subTest(field=field):
                docs = copy.deepcopy(self.docs)
                docs[1]["source"][0][field] = value
                with self.assertRaises(ValueError):
                    plan_collection(*docs)
        self.docs[2]["provenance"][0]["status"] = "identified"
        with self.assertRaisesRegex(ValueError, "verified provenance"):
            self.plan()

    def test_rejects_inconsistent_builds_or_unsupported_adapter(self):
        docs = copy.deepcopy(self.docs)
        docs[1]["type_build"][0]["flags"].append("-fno-inline")
        with self.assertRaisesRegex(ValueError, "build mismatch"):
            plan_collection(*docs)
        docs = copy.deepcopy(self.docs)
        docs[1]["semantic_build"][0]["type_datasets"].pop()
        with self.assertRaisesRegex(ValueError, "SemanticDB build mismatch"):
            plan_collection(*docs)
        self.docs[0]["recipe"][0]["language"] = "rust"
        with self.assertRaisesRegex(ValueError, "no qualified adapter"):
            self.plan()

    def test_rejects_duplicate_matrix_unknown_selector_and_unsafe_output(self):
        with self.assertRaisesRegex(ValueError, "unknown recipe"):
            plan_collection(*self.docs, recipe_ids=["unknown"])
        docs = copy.deepcopy(self.docs)
        docs[0]["recipe"][0]["optimizations"].append("O0")
        with self.assertRaisesRegex(ValueError, "optimization matrix"):
            plan_collection(*docs)
        self.docs[0]["recipe"][0]["library"] = "../escape"
        with self.assertRaisesRegex(ValueError, "invalid identifier"):
            self.plan()


class SourceSelectionTests(unittest.TestCase):
    def setUp(self):
        self.sources = load_toml(ROOT / "catalog" / "sources.toml")

    def test_source_selection_preserves_default_and_scopes_fetch(self):
        other = copy.deepcopy(self.sources["source"][0])
        other["id"] = "other"
        other["archive_url"] = "https://example.invalid/other.tar.gz"
        self.sources["source"].append(other)
        self.assertEqual(select_sources(self.sources, None, None), self.sources["source"])
        selected = select_sources(self.sources, ["zlib-1.3.1"], None)
        self.assertEqual([source["id"] for source in selected], ["zlib-1.3.1"])

    def test_rejects_unknown_excluded_duplicate_and_colliding_sources(self):
        for ids, kinds in [(["unknown"], None), (["zlib-1.3.1"], ["other"]),
                           (["zlib-1.3.1", "zlib-1.3.1"], None)]:
            with self.subTest(ids=ids, kinds=kinds):
                with self.assertRaises(ValueError):
                    select_sources(self.sources, ids, kinds)
        other = copy.deepcopy(self.sources["source"][0])
        other["id"] = "collision"
        self.sources["source"].append(other)
        with self.assertRaisesRegex(ValueError, "duplicate selected archive filename"):
            select_sources(self.sources, None, None)
