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

from build_zlib_v2 import Builder  # noqa: E402
from fpk2 import open_fpk2  # noqa: E402
from kb_common import parse_canonical_json  # noqa: E402
from kb_envelope import (  # noqa: E402
    EnvelopeError,
    compute_record_sha256,
    validate_record,
    validate_record_against_provenance,
)
from kb_extractors import extractors_for_kind  # noqa: E402
from kb_provenance import verify_evidence  # noqa: E402
from kb_references import (  # noqa: E402
    ReferenceError,
    validate_legacy_aliases,
    validate_reference_closure,
)
from kb_registry import load_registry, validate_fpk2_semantics  # noqa: E402
from kb_semantic import fact_claim_sha256  # noqa: E402

DATASET_DIR = ROOT / "datasets" / "fkb" / "zlib" / "1.3.1" / "linux-x86_64-gcc-13.3.0" / "O2"
REGISTRY = load_registry()
JSONL_BY_KIND = {
    20: "functions",
    21: "types",
    22: "semantics",
    23: "symbols",
    24: "libraries",
    25: "compilers",
    26: "provenance",
    27: "runtime",
    28: "patterns",
}


class Phase1ZlibVerticalSliceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads((DATASET_DIR / "dataset.json").read_text(encoding="utf-8"))
        cls.rows = {}
        for kind, name in JSONL_BY_KIND.items():
            lines = (DATASET_DIR / f"{name}.jsonl").read_text(encoding="utf-8").splitlines()
            cls.rows[kind] = [parse_canonical_json(line) for line in lines]
        cls.compatibility_rows = [
            parse_canonical_json(line)
            for line in (DATASET_DIR / "compatibility.jsonl").read_text(encoding="utf-8").splitlines()
        ]
        cls.envelope_records = [
            record for kind, records in cls.rows.items() if kind != 26 for record in records
        ]
        cls.evidence_ids = {row["id"] for row in cls.rows[26]}

    def test_manifest_hashes_and_all_nine_domains(self):
        self.assertEqual(len(self.manifest["domains"]), 9)
        for domain, info in self.manifest["domains"].items():
            with self.subTest(domain=domain):
                kind = info["kind"]
                jsonl_bytes = (DATASET_DIR / info["jsonl"]).read_bytes()
                fpk_bytes = (DATASET_DIR / info["fpk"]).read_bytes()
                self.assertEqual(hashlib.sha256(jsonl_bytes).hexdigest(), info["jsonl_sha256"])
                self.assertEqual(hashlib.sha256(fpk_bytes).hexdigest(), info["fpk_sha256"])
                self.assertEqual(len(self.rows[kind]), info["record_count"])
                self.assertEqual(len(jsonl_bytes.splitlines()), info["record_count"])
        compat = self.manifest["compatibility"]
        self.assertEqual(compat["kind"], 29)
        self.assertEqual(compat["record_count"], len(self.compatibility_rows))
        self.assertEqual(
            hashlib.sha256((DATASET_DIR / compat["jsonl"]).read_bytes()).hexdigest(),
            compat["jsonl_sha256"],
        )
        self.assertEqual(
            hashlib.sha256((DATASET_DIR / compat["fpk"]).read_bytes()).hexdigest(),
            compat["fpk_sha256"],
        )

    def test_fpk2_roundtrip_semantics_and_envelopes(self):
        evidence_ids = set()
        envelope_records = []
        for kind, name in JSONL_BY_KIND.items():
            with self.subTest(kind=kind, name=name):
                fpk_bytes = (DATASET_DIR / f"{name}.fpk").read_bytes()
                reader = open_fpk2(fpk_bytes, deep=True)
                self.assertEqual(reader.info.kind, kind)
                reader = validate_fpk2_semantics(
                    fpk_bytes, kind, extractors_for_kind(kind), registry=REGISTRY
                )
                decoded = [parse_canonical_json(row) for _, row in reader.iter_rows()]
                self.assertEqual(decoded, self.rows[kind])
                if kind == 26:
                    for evidence in decoded:
                        evidence_id = verify_evidence(evidence)
                        evidence_ids.add(evidence_id)
                else:
                    for record in decoded:
                        validate_record(record)
                        envelope_records.append(record)
        validate_reference_closure(
            envelope_records,
            evidence_ids=evidence_ids,
            attestation_ids=(),
        )
        from build_zlib_v2 import RULESETS  # noqa: E402
        from kb_authority import load_authority_registry  # noqa: E402

        authority_registry = load_authority_registry()
        for record in envelope_records:
            validate_record_against_provenance(
                record,
                evidence_records=self.rows[26],
                attestations=[],
                authority_registry=authority_registry,
                rulesets=RULESETS,
            )
        # Compatibility alias table round-trip through the semantic validator.
        compat_bytes = (DATASET_DIR / "compatibility.fpk").read_bytes()
        compat_reader = validate_fpk2_semantics(
            compat_bytes, 29, extractors_for_kind(29), registry=REGISTRY
        )
        self.assertEqual(
            [parse_canonical_json(row) for _, row in compat_reader.iter_rows()],
            self.compatibility_rows,
        )

    def test_real_zlib_data_content_and_provenance(self):
        functions = self.rows[20]
        self.assertEqual(sum(1 for r in functions if r["record_kind"] == "implementation"), 130)
        self.assertEqual(sum(1 for r in functions if r["record_kind"] == "definition"), 130)
        self.assertEqual(sum(1 for r in functions if r["record_kind"] == "instance"), 130)
        types = self.rows[21]
        self.assertEqual(sum(1 for r in types if r["record_kind"] == "structural"), 178)
        self.assertEqual(sum(1 for r in types if r["record_kind"] == "layout"), 178)
        semantic = self.rows[22]
        self.assertEqual(len(semantic), 94)
        facts = [fact for record in semantic for fact in record["payload"]["facts"]]
        self.assertEqual(len(facts), 146)
        for record in semantic:
            self.assertEqual(record["trust"]["scopes"][0]["verification"], "unverified")
            self.assertEqual(record["trust"]["scopes"][0]["consumer_policy"], "blocked")
            self.assertIn(record["library_ref"], record["payload"]["references"])
            for fact in record["payload"]["facts"]:
                self.assertEqual(
                    fact["claim_sha256"],
                    fact_claim_sha256(
                        fact,
                        subject_ref=record["entity_id"],
                        applicability=record["applicability"],
                    ),
                )
                self.assertEqual(fact["trust"]["scopes"][0]["verification"], "unverified")
                self.assertEqual(fact["trust"]["scopes"][0]["consumer_policy"], "blocked")
                self.assertNotIn("verification", fact)
                self.assertNotIn("analysis_use", fact)
        self.assertEqual(len({fact["claim_sha256"] for fact in facts}), 146)

        libraries = self.rows[24]
        self.assertEqual(libraries[0]["payload"]["name"], "zlib")
        self.assertEqual(libraries[0]["payload"]["version"], "1.3.1")
        self.assertEqual(len(libraries[0]["payload"]["public_api_symbols"]), 94)

        compilers = self.rows[25]
        self.assertEqual(len(compilers), 3)
        compiler_ids = {r["entity_id"] for r in compilers if r["record_kind"] == "compiler"}
        builds = [r for r in compilers if r["record_kind"] == "build"]
        library_build = next(r for r in builds if r["payload"]["build_role"] == "library")
        runtime_build = next(r for r in builds if r["payload"]["build_role"] == "runtime-fixture")
        self.assertEqual(library_build["payload"]["flags"], ["-g", "-O2", "-fno-ident"])
        self.assertEqual(library_build["payload"]["compiler_ref"], next(iter(compiler_ids)))
        self.assertEqual(runtime_build["payload"]["flags"], ["-O2", "-fno-ident"])
        self.assertEqual(runtime_build["payload"]["fixture_flags"], ["-O2", "-fno-ident"])
        self.assertNotEqual(library_build["entity_id"], runtime_build["entity_id"])
        self.assertEqual(self.rows[23][0]["domain"], "symbol")
        self.assertEqual(len(self.rows[23]), 130)

        raw_path = ROOT / "fixtures" / "phase1" / "observations" / "zlib_compress_roundtrip.raw.json"
        raw = json.loads(raw_path.read_text(encoding="utf-8"))
        raw_sha = hashlib.sha256(raw_path.read_bytes()).hexdigest()
        runtime_records = self.rows[27]
        plan = next(r for r in runtime_records if r["record_kind"] == "plan")
        observation = next(r for r in runtime_records if r["record_kind"] == "observation")
        self.assertEqual(plan["applicability"]["build_refs"], [runtime_build["entity_id"]])
        self.assertEqual(observation["applicability"]["build_refs"], [runtime_build["entity_id"]])
        self.assertEqual(observation["trust"]["derivation"], "measured")
        self.assertEqual(observation["payload"]["raw_observation_sha256"], raw_sha)
        self.assertEqual(observation["payload"]["stdout"], raw["stdout"])
        self.assertEqual(raw["zlib"]["flags"], runtime_build["payload"]["flags"])
        self.assertEqual(raw["fixture_compile"]["flags"], runtime_build["payload"]["fixture_flags"])
        self.assertEqual(runtime_build["payload"]["fixture_sha256"], raw["fixture_sha256"])
        self.assertIn("crc32=a4ec469b compressed=35 output=27", raw["stdout"])
        self.assertEqual(observation["payload"]["contract_result"], "pass")

        pattern_record = self.rows[28][0]
        pattern = pattern_record["payload"]
        pattern_raw = json.loads(
            (ROOT / "fixtures" / "phase1" / "pattern" / "pattern_fixture.raw.json").read_text(encoding="utf-8")
        )
        positive = pattern_raw["functions"]["phase1_pattern_target"]
        negative = pattern_raw["functions"]["phase1_pattern_negative"]
        self.assertEqual(pattern["targets"], [])
        self.assertEqual(pattern_record["payload"]["references"], [])
        self.assertNotIn("library_ref", pattern_record)
        self.assertNotIn("build_refs", pattern_record["applicability"])
        self.assertTrue(positive["bytes_hex"].startswith(pattern["pattern_hex"]))
        self.assertNotIn(pattern["pattern_hex"], negative["bytes_hex"])
        self.assertEqual(pattern["positive_bytes_sha256"], positive["sha256"])
        self.assertEqual(pattern["negative_bytes_sha256"], negative["sha256"])

        kinds = {row["kind"] for row in self.rows[26]}
        self.assertTrue(
            {
                "source-archive",
                "toolchain",
                "license",
                "runtime-raw-observation",
                "pattern-fixture",
                "source-citation",
            }
            <= kinds
        )

    def test_legacy_ids_and_compatibility_aliases(self):
        function_records = {r["entity_id"]: r for r in self.rows[20]}
        layout_records = {
            r["entity_id"]: r for r in self.rows[21] if r["record_kind"] == "layout"
        }
        alias_map = validate_legacy_aliases(self.compatibility_rows, self.envelope_records)
        self.assertEqual(len(self.compatibility_rows), 130 + 178)
        self.assertEqual(len(alias_map), len(self.compatibility_rows))

        v1_functions = [
            json.loads(line)
            for line in (ROOT / "databases" / "functions" / "zlib" / "1.3.1" / "linux-x86_64-gcc-13.3.0" / "O2" / "functions.jsonl").read_text(encoding="utf-8").splitlines()
        ]
        v1_types = [
            json.loads(line)
            for line in (ROOT / "databases" / "types" / "zlib" / "1.3.1" / "linux-x86_64-gcc-13.3.0" / "O2" / "types.jsonl").read_text(encoding="utf-8").splitlines()
        ]
        for row in v1_functions:
            target = alias_map[row["function_id"]]
            self.assertTrue(target.startswith("fnimpl:"))
            self.assertIn(row["function_id"], function_records[target]["legacy_ids"])
        for row in v1_types:
            target = alias_map[row["type_id"]]
            self.assertTrue(target.startswith("typelayout:"))
            self.assertIn(row["type_id"], layout_records[target]["legacy_ids"])

    def test_typed_reference_closure_rejects_mistyped_or_inconsistent_refs(self):
        validate_reference_closure(
            self.envelope_records,
            evidence_ids=self.evidence_ids,
            attestation_ids=(),
        )
        symbol_record = copy.deepcopy(self.rows[23][0])
        type_entity = self.rows[21][0]["entity_id"]
        symbol_record["payload"]["definition_refs"] = [type_entity]
        mutated = [
            symbol_record if r["entity_id"] == symbol_record["entity_id"] else r
            for r in self.envelope_records
        ]
        with self.assertRaises(ReferenceError):
            validate_reference_closure(
                mutated, evidence_ids=self.evidence_ids, attestation_ids=()
            )

        impl_record = next(
            copy.deepcopy(r)
            for r in self.rows[20]
            if r["record_kind"] == "implementation"
        )
        compiler_descriptor = next(
            r["entity_id"] for r in self.rows[25] if r["record_kind"] == "compiler"
        )
        impl_record["applicability"]["build_refs"] = [compiler_descriptor]
        mutated = [
            impl_record if r["entity_id"] == impl_record["entity_id"] else r
            for r in self.envelope_records
        ]
        with self.assertRaises(ReferenceError):
            validate_reference_closure(
                mutated, evidence_ids=self.evidence_ids, attestation_ids=()
            )

        bad_refs_record = copy.deepcopy(self.rows[23][0])
        bad_refs_record["payload"]["references"] = bad_refs_record["payload"]["references"][:-1]
        mutated = [
            bad_refs_record if r["entity_id"] == bad_refs_record["entity_id"] else r
            for r in self.envelope_records
        ]
        with self.assertRaises(ReferenceError):
            validate_reference_closure(
                mutated, evidence_ids=self.evidence_ids, attestation_ids=()
            )


    def test_legacy_alias_validator_rejects_inconsistent_mappings(self):
        # Missing alias row.
        with self.assertRaises(ReferenceError):
            validate_legacy_aliases(
                self.compatibility_rows[:-1], self.envelope_records
            )
        # Extra alias not declared by any record (even if target exists).
        layout_target = next(
            r["entity_id"] for r in self.rows[21] if r["record_kind"] == "layout"
        )
        extra = {
            "legacy_id": "type:zlib:1.3.1:linux-x86_64:prototype:fake",
            "target_ref": layout_target,
            "dataset_id": self.manifest["dataset_id"],
            "namespace": "type",
        }
        with self.assertRaises(ReferenceError):
            validate_legacy_aliases(
                self.compatibility_rows + [extra], self.envelope_records
            )
        # Dataset id mismatch.
        wrong_dataset = copy.deepcopy(self.compatibility_rows)
        wrong_dataset[0]["dataset_id"] = "other/dataset"
        with self.assertRaises(ReferenceError):
            validate_legacy_aliases(wrong_dataset, self.envelope_records)
        # Namespace prefix mismatch.
        wrong_namespace = copy.deepcopy(self.compatibility_rows)
        wrong_namespace[0]["namespace"] = "type" if wrong_namespace[0]["namespace"] == "function" else "function"
        with self.assertRaises(ReferenceError):
            validate_legacy_aliases(wrong_namespace, self.envelope_records)
        # function: must map only to fnimpl:.
        wrong_target = copy.deepcopy(self.compatibility_rows)
        function_alias = next(r for r in wrong_target if r["namespace"] == "function")
        function_alias["target_ref"] = layout_target
        with self.assertRaises(ReferenceError):
            validate_legacy_aliases(wrong_target, self.envelope_records)
        # type: must map only to typelayout:.
        wrong_target = copy.deepcopy(self.compatibility_rows)
        type_alias = next(r for r in wrong_target if r["namespace"] == "type")
        impl_target = next(
            r["entity_id"] for r in self.rows[20] if r["record_kind"] == "implementation"
        )
        type_alias["target_ref"] = impl_target
        with self.assertRaises(ReferenceError):
            validate_legacy_aliases(wrong_target, self.envelope_records)

    def test_fact_claim_binds_subject_and_applicability(self):
        record = next(r for r in self.rows[22] if r["payload"]["facts"])
        fact = copy.deepcopy(record["payload"]["facts"][0])
        baseline = fact_claim_sha256(
            fact,
            subject_ref=record["entity_id"],
            applicability=record["applicability"],
        )
        self.assertEqual(baseline, fact["claim_sha256"])
        other_subject = fact_claim_sha256(
            fact,
            subject_ref="semantic:zlib:1.3.1:other",
            applicability=record["applicability"],
        )
        self.assertNotEqual(baseline, other_subject)
        other_applicability = copy.deepcopy(record["applicability"])
        other_applicability["targets"][0]["architecture"] = "aarch64"
        other_application_hash = fact_claim_sha256(
            fact,
            subject_ref=record["entity_id"],
            applicability=other_applicability,
        )
        self.assertNotEqual(baseline, other_application_hash)

    def test_fact_trust_must_match_independent_recomputation(self):
        from build_zlib_v2 import RULESETS
        from kb_authority import load_authority_registry

        record = copy.deepcopy(
            next(r for r in self.rows[22] if r["payload"]["facts"])
        )
        validate_record_against_provenance(
            record,
            evidence_records=self.rows[26],
            attestations=[],
            authority_registry=load_authority_registry(),
            rulesets=RULESETS,
        )
        # Tamper a fact's materialized policy without changing its claim hash;
        # re-seal the record digest so only independent trust recomputation can
        # detect the mismatch.
        fact = record["payload"]["facts"][0]
        fact["trust"]["scopes"][0]["consumer_policy"] = "hint"
        record["record_sha256"] = compute_record_sha256(record)
        validate_record(record)
        with self.assertRaises(EnvelopeError):
            validate_record_against_provenance(
                record,
                evidence_records=self.rows[26],
                attestations=[],
                authority_registry=load_authority_registry(),
                rulesets=RULESETS,
            )

    def test_deterministic_rebuild_matches_committed_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "O2"
            Builder(out).build()
            committed = sorted(path.name for path in DATASET_DIR.iterdir())
            rebuilt = sorted(path.name for path in out.iterdir())
            self.assertEqual(committed, rebuilt)
            for name in committed:
                with self.subTest(file=name):
                    self.assertEqual((DATASET_DIR / name).read_bytes(), (out / name).read_bytes())


if __name__ == "__main__":
    unittest.main()
