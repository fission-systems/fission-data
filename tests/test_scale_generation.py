from __future__ import annotations

import hashlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from build_scale_generation import (  # noqa: E402
    REPLICATED_DOMAINS,
    ReplicaRewriter,
    _assemble_rows,
    _load_sources,
    _sealer,
    _vocabulary,
    compatibility_rows,
    replicate_record,
)
from build_functiondb import normalized_code_sample  # noqa: E402
from build_zlib_v2 import AUTHORITY_REGISTRY, RULESETS  # noqa: E402
from kb_envelope import validate_record_against_provenance  # noqa: E402
from kb_references import validate_legacy_aliases, validate_reference_closure  # noqa: E402

VERSION_ROOT = ROOT / "datasets" / "fkb" / "zlib" / "1.3.1" / "linux-x86_64-gcc-13.3.0"
SEED = 7
REPLICA = 3


def _replicate_shard(shard, vocabulary, replica=REPLICA):
    rewriter = ReplicaRewriter(SEED, replica, vocabulary)
    evidence = [row for row in shard.evidence if row["id"].startswith("evidence:")]
    sealer = _sealer(evidence)
    records, probes = [], []
    for record in shard.records:
        if record.get("domain") in REPLICATED_DOMAINS:
            sealed, probe = replicate_record(record, rewriter, sealer, SEED)
            records.append(sealed)
            if probe is not None:
                probes.append(probe)
    return records, probes, evidence, list(sealer.attestations_by_id.values())


class ScaleGenerationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sources = _load_sources(VERSION_ROOT)
        cls.vocabulary = _vocabulary(cls.sources)
        cls.replicas = {
            shard.dataset_id: _replicate_shard(shard, cls.vocabulary) for shard in cls.sources
        }

    def test_replicated_records_pass_shard_validators(self):
        for shard in self.sources:
            records, _, evidence, attestations = self.replicas[shard.dataset_id]
            for record in records:
                validate_record_against_provenance(
                    record,
                    evidence_records=evidence,
                    attestations=attestations,
                    authority_registry=AUTHORITY_REGISTRY,
                    rulesets=RULESETS,
                )
            base = [r for r in shard.records if r.get("domain") not in REPLICATED_DOMAINS]
            validate_reference_closure(
                base + records,
                evidence_ids={row["id"] for row in evidence},
                attestation_ids={row["id"] for row in shard.evidence} | {row["id"] for row in attestations},
                conflict_ids=(),
            )
            validate_legacy_aliases(compatibility_rows(records, shard.dataset_id), records)

    def test_rewriting_is_deterministic_and_replica_specific(self):
        shard = self.sources[0]
        again, _, _, _ = _replicate_shard(shard, self.vocabulary)
        first, _, _, _ = self.replicas[shard.dataset_id]
        self.assertEqual(first, again)
        other, _, _, _ = _replicate_shard(shard, self.vocabulary, replica=REPLICA + 1)
        original_ids = {record["entity_id"] for record in shard.records}
        first_ids = {record["entity_id"] for record in first}
        other_ids = {record["entity_id"] for record in other}
        self.assertEqual(len(first_ids), len(first))
        self.assertFalse(first_ids & original_ids)
        self.assertFalse(first_ids & other_ids)
        names = {
            record["payload"].get("qualified_name")
            for record in first
            if record["domain"] == "type" and record["record_kind"] == "structural"
        }
        self.assertIn(f"z_stream_s_r{REPLICA}", names)

    def test_implementation_hashes_match_probe_bytes(self):
        for shard in self.sources:
            records, probes, _, _ = self.replicas[shard.dataset_id]
            by_id = {record["entity_id"]: record for record in records}
            self.assertTrue(probes)
            for probe in probes:
                payload = by_id[probe["entity_id"]]["payload"]
                raw = bytes.fromhex(probe["raw_hex"])
                self.assertEqual(len(raw), payload["size"])
                self.assertEqual(hashlib.sha256(raw).hexdigest(), payload["code_sha256"])
                linked = bytearray.fromhex(probe["linked_hex"])
                for relocation in payload.get("relocations", []):
                    start = relocation["offset"]
                    linked[start : start + relocation["width"]] = bytes(relocation["width"])
                self.assertEqual(
                    hashlib.sha256(bytes(linked)).hexdigest(), payload["normalized_code_sha256"]
                )
                ranges = [
                    (relocation["offset"], relocation["offset"] + relocation["width"])
                    for relocation in payload.get("relocations", [])
                ]
                self.assertEqual(
                    normalized_code_sample(raw, ranges), payload["normalized_code_sample"]
                )

    def test_probes_are_only_identifiable_functions(self):
        # Too little code does not identify a function (FPK3 spec, section
        # 10.2), so a lookup of such a probe could not hit.
        for shard in self.sources:
            records, probes, _, _ = self.replicas[shard.dataset_id]
            by_id = {record["entity_id"]: record for record in records}
            for probe in probes:
                payload = by_id[probe["entity_id"]]["payload"]
                masked = {
                    at
                    for relocation in payload.get("relocations", [])
                    for at in range(relocation["offset"], relocation["offset"] + relocation["width"])
                }
                self.assertGreaterEqual(
                    payload["size"] - len(masked), 32 if masked else 8, probe["entity_id"]
                )

    def test_replica_assembles_without_conflicts(self):
        shard_records = {dataset_id: value[0] for dataset_id, value in self.replicas.items()}
        shard_compat = {
            dataset_id: compatibility_rows(records, dataset_id)
            for dataset_id, records in shard_records.items()
        }
        entities, aliases, counts = _assemble_rows(
            shard_records, shard_compat, self.sources, "test/scale"
        )
        self.assertEqual(counts["conflicts"], 0)
        self.assertEqual(len(entities), counts["entities_total"])
        self.assertEqual(len(aliases), counts["aliases_total"])
        self.assertGreater(counts["entities_shared_across_shards"], 0)


if __name__ == "__main__":
    unittest.main()
