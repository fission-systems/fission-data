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
from kb_common import jcs_sha256  # noqa: E402
from kb_generation import _load_raw_shard  # noqa: E402
from kb_generation import (  # noqa: E402
    GenerationConflictError,
    GenerationError,
    Shard,
    ValidatedShard,
    assemble_generation,
    load_shard,
    resolve_legacy_alias,
    shared_content_sha256,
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

    def test_assembler_requires_validated_shards_and_validates_inputs(self):
        raw = _load_raw_shard(self.shards[0].directory)
        with self.assertRaises(GenerationError):
            assemble_generation([raw], generation_id=GENERATION_ID)  # type: ignore[list-item]
        with self.assertRaises(GenerationError):
            assemble_generation(
                [self.shards[0], Shard(**{**raw.__dict__})],
                generation_id=GENERATION_ID,
            )  # type: ignore[list-item]
        validation = self.shards[0].validation
        self.assertGreater(validation["records"], 0)
        self.assertGreater(validation["evidence"], 0)
        self.assertGreater(validation["fpk2_tables"], 9)
        self.assertEqual(validation["rulesets"]["identity_ruleset_version"], "1.1.0")
        # Tampering a raw shard record is caught by validate_shard even when
        # file hashes/counts are otherwise structurally loaded.
        tampered_records = [copy.deepcopy(record) for record in raw.records]
        tampered_records[0]["payload"]["tampered"] = True
        tampered = Shard(
            dataset_id=raw.dataset_id,
            directory=raw.directory,
            manifest=raw.manifest,
            manifest_sha256=raw.manifest_sha256,
            records=tuple(tampered_records),
            evidence=raw.evidence,
            compatibility_rows=raw.compatibility_rows,
            rows_by_domain=raw.rows_by_domain,
        )
        with self.assertRaises(Exception):
            from kb_generation import validate_shard

            validate_shard(tampered)

    def test_shared_entity_projection_contract_and_trust_refs(self):
        library = next(
            entity
            for entity in self.generation.entities.values()
            if entity["domain"] == "library"
        )
        self.assertNotIn("claim_sha256", library)
        self.assertNotIn("record_sha256", library)
        projection = library["projection"]
        self.assertEqual(projection["schema"], "fission-kb/shared-entity-projection/1")
        self.assertFalse(projection["is_new_claim"])
        self.assertEqual(len(projection["claims"]), 3)
        self.assertEqual(
            {claim["claim_sha256"] for claim in projection["claims"]},
            {member["claim_sha256"] for member in library["members"]},
        )
        self.assertIn("attestation_binding", projection)
        self.assertIn("scope_resolution", projection)
        # Top-level attestation refs equal the union of merged trust scope refs.
        scope_refs = sorted(
            {
                ref
                for scope in library["trust"]["scopes"]
                for ref in scope.get("attestation_refs", [])
            }
        )
        self.assertEqual(library["attestation_refs"], scope_refs)
        self.assertEqual(len(library["applicability_scopes"]), 1)
        for member in library["members"]:
            self.assertIn("attestation_refs", member)
            self.assertIn("fact_attestation_refs", member)
        semantic = next(
            entity
            for entity in self.generation.entities.values()
            if entity["domain"] == "semantic" and entity["payload"]["facts"]
        )
        fact_id = semantic["payload"]["facts"][0].get("id", semantic["payload"]["facts"][0].get("fact_id"))
        for claim in semantic["projection"]["claims"]:
            self.assertIn(fact_id, claim["fact_attestation_refs"])
            self.assertEqual(claim["fact_attestation_refs"][fact_id], [])
        # Build-scoped entities stay original claims, not projections.
        build = next(
            entity
            for entity in self.generation.entities.values()
            if entity["sharing"] == "build_scoped"
        )
        self.assertIsNone(build["projection"])
        self.assertIn("claim_sha256", build)
        self.assertIn("record_sha256", build)

    def test_overlapping_merged_trust_scopes_are_rejected(self):
        bad_shard = copy.deepcopy(self.shards[0])
        records = [copy.deepcopy(record) for record in bad_shard.records]
        library = next(record for record in records if record["domain"] == "library")
        scope_applicability = {"languages": ["c"]}
        library["trust"]["scopes"] = [
            {
                "scope_id": jcs_sha256(scope_applicability),
                **scope_applicability,
                "verification": "unverified",
                "consumer_policy": "blocked",
                "attestation_refs": [],
                "conflict_refs": [],
            }
        ]
        raw = bad_shard.shard
        bad = ValidatedShard(
            shard=Shard(
                dataset_id=raw.dataset_id,
                directory=raw.directory,
                manifest=raw.manifest,
                manifest_sha256=raw.manifest_sha256,
                records=tuple(records),
                evidence=raw.evidence,
                compatibility_rows=raw.compatibility_rows,
                rows_by_domain=raw.rows_by_domain,
            ),
            validation={},
        )
        with self.assertRaises(GenerationConflictError) as caught:
            assemble_generation(
                [bad, self.shards[1], self.shards[2]],
                generation_id=GENERATION_ID,
            )
        self.assertTrue(
            any(conflict["kind"] == "trust_projection_conflict" for conflict in caught.exception.conflicts)
        )

    def test_semantic_fingerprint_excludes_applicability_and_shard_order_is_deterministic(self):
        library = next(
            record
            for record in self.shards[0].records
            if record["domain"] == "library"
        )
        changed = copy.deepcopy(library)
        changed["applicability"]["targets"][0]["architecture"] = "aarch64"
        self.assertEqual(shared_content_sha256(library), shared_content_sha256(changed))
        changed["payload"]["name"] = "other"
        self.assertNotEqual(shared_content_sha256(library), shared_content_sha256(changed))
        reversed_generation = assemble_generation(
            list(reversed(self.shards)), generation_id=GENERATION_ID
        )
        self.assertEqual(self.generation.manifest, reversed_generation.manifest)
        self.assertEqual(self.generation.entities, reversed_generation.entities)
        self.assertEqual(self.generation.aliases, reversed_generation.aliases)
        # Explicit shard locators are present for non-Python consumers.
        for shard in self.manifest["shards"]:
            self.assertEqual(shard["locator"]["kind"], "sibling_directory")
            self.assertIn(shard["locator"]["path"], {"O0", "O2", "Os"})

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
        self.assertEqual(library["trust"]["scopes"][0]["verification"], "tested")
        self.assertEqual(library["trust"]["scopes"][0]["consumer_policy"], "strong_hint")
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
        raw = bad_shard.shard
        bad = ValidatedShard(
            shard=Shard(
                dataset_id=raw.dataset_id,
                directory=raw.directory,
                manifest=raw.manifest,
                manifest_sha256=raw.manifest_sha256,
                records=tuple(records),
                evidence=raw.evidence,
                compatibility_rows=raw.compatibility_rows,
                rows_by_domain=raw.rows_by_domain,
            ),
            validation={},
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
        raw = bad_shard.shard
        bad = ValidatedShard(
            shard=Shard(
                dataset_id=raw.dataset_id,
                directory=raw.directory,
                manifest=raw.manifest,
                manifest_sha256=raw.manifest_sha256,
                records=tuple(records),
                evidence=raw.evidence,
                compatibility_rows=raw.compatibility_rows,
                rows_by_domain=raw.rows_by_domain,
            ),
            validation={},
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
