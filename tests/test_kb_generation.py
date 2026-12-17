from __future__ import annotations

import copy
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from kb_common import parse_canonical_json  # noqa: E402
from kb_generation import (  # noqa: E402
    GenerationConflictError,
    GenerationError,
    Shard,
    assemble_generation,
    load_shard,
    resolve_legacy_alias,
    write_generation,
)

VERSION_ROOT = ROOT / "datasets" / "fkb" / "zlib" / "1.3.1" / "linux-x86_64-gcc-13.3.0"
DATASET_DIRS = [VERSION_ROOT / opt for opt in ("O0", "O2", "Os")]
GENERATION_ID = "phase1/zlib/1.3.1/linux-x86_64-gcc-13.3.0"


class GenerationAssemblerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.shards = [load_shard(directory) for directory in DATASET_DIRS]
        cls.generation = assemble_generation(cls.shards, generation_id=GENERATION_ID)
        cls.manifest = json.loads((VERSION_ROOT / "generation.json").read_text(encoding="utf-8"))
        cls.entity_rows = [
            parse_canonical_json(line)
            for line in (VERSION_ROOT / "generation-entities.jsonl").read_text(encoding="utf-8").splitlines()
        ]
        cls.alias_rows = [
            parse_canonical_json(line)
            for line in (VERSION_ROOT / "generation-aliases.jsonl").read_text(encoding="utf-8").splitlines()
        ]

    def test_manifest_files_and_deterministic_generation_rebuild(self):
        self.assertEqual(self.manifest["schema"], "fission-kb/generation/1")
        self.assertEqual(self.manifest["generation_id"], GENERATION_ID)
        self.assertEqual(self.manifest["conflicts"], [])
        self.assertEqual(self.manifest["counts"]["shards"], 3)
        self.assertEqual(len(self.manifest["shards"]), 3)
        self.assertEqual([s["dataset_id"] for s in self.manifest["shards"]], sorted(s.dataset_id for s in self.shards))
        self.assertEqual(self.manifest["counts"]["entities_total"], len(self.entity_rows))
        self.assertEqual(self.manifest["counts"]["aliases_total"], len(self.alias_rows))
        self.assertEqual(self.manifest["files"]["entities"]["record_count"], len(self.entity_rows))
        self.assertEqual(
            self.manifest["files"]["entities"]["sha256"],
            hashlib.sha256((VERSION_ROOT / "generation-entities.jsonl").read_bytes()).hexdigest(),
        )
        self.assertEqual(
            self.manifest["files"]["aliases"]["sha256"],
            hashlib.sha256((VERSION_ROOT / "generation-aliases.jsonl").read_bytes()).hexdigest(),
        )
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            write_generation(self.generation, out)
            for name in ("generation.json", "generation-entities.jsonl", "generation-aliases.jsonl"):
                with self.subTest(file=name):
                    self.assertEqual((VERSION_ROOT / name).read_bytes(), (out / name).read_bytes())

    def test_shared_entities_are_reconciled_and_build_scoped_unique(self):
        entities = self.generation.entities
        # Shared library entity exists in all three shards with distinct shard
        # claim hashes but one reconciled semantic content fingerprint.
        library = next(
            entity
            for entity in entities.values()
            if entity["domain"] == "library"
        )
        self.assertEqual(library["sharing"], "shared")
        self.assertEqual(set(library["dataset_ids"]), {shard.dataset_id for shard in self.shards})
        self.assertEqual(len(library["members"]), 3)
        self.assertEqual(len({member["claim_sha256"] for member in library["members"]}), 3)
        self.assertEqual(len({member["record_sha256"] for member in library["members"]}), 3)
        self.assertEqual(library["trust"]["scopes"][0]["consumer_policy"], "blocked")
        self.assertNotIn("dataset_id", library)
        self.assertNotIn("claim_sha256", library)

        # Build-scoped entities belong to exactly one shard; no collisions.
        build_scoped = [entity for entity in entities.values() if entity["sharing"] == "build_scoped"]
        self.assertEqual(len(build_scoped), self.manifest["counts"]["entities_build_scoped"])
        self.assertTrue(all(len(entity["dataset_ids"]) == 1 for entity in build_scoped))
        self.assertTrue(all(entity["domain"] in {"compiler", "function", "type", "runtime"} for entity in build_scoped))
        build_entities = [entity for entity in build_scoped if entity["domain"] == "compiler"]
        self.assertEqual(len(build_entities), 6)  # two builds per variant
        compiler_descriptors = [
            entity
            for entity in entities.values()
            if entity["domain"] == "compiler" and entity["record_kind"] == "compiler"
        ]
        self.assertEqual(len(compiler_descriptors), 1)
        self.assertEqual(len(compiler_descriptors[0]["dataset_ids"]), 3)
        fnimpls = [entity for entity in build_scoped if entity["domain"] == "function"]
        self.assertEqual(len(fnimpls), 419)  # 152 + 130 + 137 implementations
        layouts = [entity for entity in build_scoped if entity["domain"] == "type"]
        self.assertEqual(len(layouts), 565)  # 202 + 178 + 185 layouts

        # Shared semantic records merge per-fact trust across shards and keep
        # fact-level claims independent.
        semantic = [entity for entity in entities.values() if entity["domain"] == "semantic"]
        self.assertEqual(len(semantic), 94)
        self.assertTrue(all(entity["sharing"] == "shared" for entity in semantic))
        self.assertTrue(all(len(entity["dataset_ids"]) == 3 for entity in semantic))
        fact = semantic[0]["payload"]["facts"][0]
        self.assertEqual(fact["trust"]["scopes"][0]["verification"], "unverified")
        self.assertEqual(fact["trust"]["scopes"][0]["consumer_policy"], "blocked")

        # Multi-shard shared entity count is reported distinctly.
        self.assertGreater(self.manifest["counts"]["entities_shared_across_shards"], 0)
        self.assertEqual(
            self.manifest["counts"]["entities_shared_across_shards"]
            + self.manifest["counts"]["entities_shared_single_shard"],
            self.manifest["counts"]["entities_shared"],
        )

    def test_composite_legacy_alias_resolution(self):
        # Shared legacy ids must map to different build-scoped implementations in
        # different datasets; resolution requires dataset_id.
        shared = [
            (legacy_id, mapping)
            for legacy_id, mapping in self.generation.alias_index.items()
            if legacy_id.startswith("function:") and len(mapping) == 3
        ]
        self.assertGreater(len(shared), 100)
        legacy_id, mapping = sorted(shared)[0]
        self.assertEqual(len(set(mapping.values())), 3)
        datasets = sorted(mapping)
        for dataset_id in datasets:
            resolved = resolve_legacy_alias(
                self.generation, legacy_id, dataset_id=dataset_id
            )
            self.assertEqual(resolved, mapping[dataset_id])
            target = self.generation.entities[resolved]
            self.assertEqual(target["sharing"], "build_scoped")
            self.assertEqual(target["dataset_ids"], [dataset_id])
            self.assertIn(legacy_id, target["legacy_ids"])
        with self.assertRaises(TypeError):
            resolve_legacy_alias(self.generation, legacy_id)  # type: ignore[call-arg]
        with self.assertRaises(GenerationError):
            resolve_legacy_alias(self.generation, legacy_id, dataset_id="unknown")
        # Every alias row is keyed by dataset_id + legacy_id; no row is global-only.
        for row in self.alias_rows:
            self.assertEqual(set(row), {"dataset_id", "legacy_id", "target_ref"})
            self.assertIn(row["legacy_id"], self.generation.alias_index)
            self.assertIn(row["dataset_id"], self.generation.alias_index[row["legacy_id"]])
        # Expected shared legacy count derived from shard tables, not hard-coded.
        per_shard = [
            {row["legacy_id"] for row in shard.compatibility_rows}
            for shard in self.shards
        ]
        expected_common = len(set.intersection(*per_shard))
        # Multi-dataset membership count is larger than the all-three intersection.
        self.assertGreater(self.manifest["counts"]["legacy_ids_shared_across_datasets"], expected_common)
        self.assertEqual(self.manifest["counts"]["legacy_ids_common_all_shards"], expected_common)

    def test_conflicting_shared_entity_content_is_rejected(self):
        bad_shard = copy.deepcopy(self.shards[1])
        records = [copy.deepcopy(record) for record in bad_shard.records]
        library = next(record for record in records if record["domain"] == "library")
        library["payload"]["name"] = "zlib-conflict"
        bad = Shard(
            dataset_id=bad_shard.dataset_id,
            directory=bad_shard.directory,
            manifest=bad_shard.manifest,
            manifest_sha256=bad_shard.manifest_sha256,
            records=tuple(records),
            evidence=bad_shard.evidence,
            compatibility_rows=bad_shard.compatibility_rows,
        )
        with self.assertRaises(GenerationConflictError) as caught:
            assemble_generation(
                [self.shards[0], bad, self.shards[2]],
                generation_id=GENERATION_ID,
            )
        self.assertTrue(
            any(conflict["kind"] == "shared_entity_content_conflict" for conflict in caught.exception.conflicts)
        )

    def test_conflicting_shared_trust_is_rejected(self):
        bad_shard = copy.deepcopy(self.shards[2])
        records = [copy.deepcopy(record) for record in bad_shard.records]
        library = next(record for record in records if record["domain"] == "library")
        library["trust"]["scopes"][0]["consumer_policy"] = "hint"
        bad = Shard(
            dataset_id=bad_shard.dataset_id,
            directory=bad_shard.directory,
            manifest=bad_shard.manifest,
            manifest_sha256=bad_shard.manifest_sha256,
            records=tuple(records),
            evidence=bad_shard.evidence,
            compatibility_rows=bad_shard.compatibility_rows,
        )
        with self.assertRaises(GenerationConflictError) as caught:
            assemble_generation(
                [self.shards[0], self.shards[1], bad],
                generation_id=GENERATION_ID,
            )
        self.assertTrue(
            any(conflict["kind"] == "trust_scope_conflict" for conflict in caught.exception.conflicts)
        )


if __name__ == "__main__":
    unittest.main()
