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

from build_zlib_v2 import Builder, RULESETS  # noqa: E402
from fpk2 import open_fpk2  # noqa: E402
from kb_authority import load_authority_registry  # noqa: E402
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
    normalize_references,
    validate_legacy_aliases,
    validate_reference_closure,
)
from kb_registry import load_registry, validate_fpk2_semantics  # noqa: E402
from kb_semantic import fact_claim_sha256  # noqa: E402

VARIANTS = ("O0", "O2", "Os")
DATASET_VERSION_ROOT = ROOT / "datasets" / "fkb" / "zlib" / "1.3.1" / "linux-x86_64-gcc-13.3.0"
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
EXPECTED_COUNTS = {
    "O0": {"function": (456, 152, 152, 152), "type": (404, 202, 202), "symbol": 152, "aliases": 354},
    "O2": {"function": (390, 130, 130, 130), "type": (356, 178, 178), "symbol": 130, "aliases": 308},
    "Os": {"function": (411, 137, 137, 137), "type": (370, 185, 185), "symbol": 137, "aliases": 322},
}


def load_variant(opt: str) -> dict:
    directory = DATASET_VERSION_ROOT / opt
    manifest = json.loads((directory / "dataset.json").read_text(encoding="utf-8"))
    rows = {}
    for kind, name in JSONL_BY_KIND.items():
        lines = (directory / f"{name}.jsonl").read_text(encoding="utf-8").splitlines()
        rows[kind] = [parse_canonical_json(line) for line in lines]
    compatibility_rows = [
        parse_canonical_json(line)
        for line in (directory / "compatibility.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    return {
        "directory": directory,
        "manifest": manifest,
        "rows": rows,
        "compatibility_rows": compatibility_rows,
        "envelope_records": [
            record for kind, records in rows.items() if kind != 26 for record in records
        ],
        "evidence_ids": {row["id"] for row in rows[26]},
    }


class Phase1ZlibVerticalSliceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.datasets = {opt: load_variant(opt) for opt in VARIANTS}
        for dataset in cls.datasets.values():
            dataset["evidence_rows"] = [
                row for row in dataset["rows"][26] if row["id"].startswith("evidence:")
            ]
            dataset["attestation_rows"] = [
                row for row in dataset["rows"][26] if row["id"].startswith("attestation:")
            ]

    def test_manifest_hashes_and_all_nine_domains(self):
        for opt, dataset in self.datasets.items():
            with self.subTest(opt=opt):
                manifest = dataset["manifest"]
                directory = dataset["directory"]
                self.assertEqual(manifest["dataset_id"], f"phase1/zlib/1.3.1/linux-x86_64-gcc-13.3.0/{opt}")
                self.assertEqual(len(manifest["domains"]), 9)
                for domain, info in manifest["domains"].items():
                    kind = info["kind"]
                    jsonl_bytes = (directory / info["jsonl"]).read_bytes()
                    fpk_bytes = (directory / info["fpk"]).read_bytes()
                    self.assertEqual(hashlib.sha256(jsonl_bytes).hexdigest(), info["jsonl_sha256"])
                    self.assertEqual(hashlib.sha256(fpk_bytes).hexdigest(), info["fpk_sha256"])
                    self.assertEqual(len(dataset["rows"][kind]), info["record_count"])
                    self.assertEqual(len(jsonl_bytes.splitlines()), info["record_count"])
                compat = manifest["compatibility"]
                self.assertEqual(compat["kind"], 29)
                self.assertEqual(compat["record_count"], len(dataset["compatibility_rows"]))
                self.assertEqual(
                    hashlib.sha256((directory / compat["jsonl"]).read_bytes()).hexdigest(),
                    compat["jsonl_sha256"],
                )
                self.assertEqual(
                    hashlib.sha256((directory / compat["fpk"]).read_bytes()).hexdigest(),
                    compat["fpk_sha256"],
                )

    def test_fpk2_roundtrip_semantics_envelopes_and_trust_recomputation(self):
        authority_registry = load_authority_registry()
        for opt, dataset in self.datasets.items():
            evidence_ids = set()
            attestation_ids = set()
            evidence_records = list(dataset["evidence_rows"])
            attestation_records = list(dataset["attestation_rows"])
            envelope_records = []
            for kind, name in JSONL_BY_KIND.items():
                with self.subTest(opt=opt, kind=kind, name=name):
                    directory = dataset["directory"]
                    fpk_bytes = (directory / f"{name}.fpk").read_bytes()
                    reader = open_fpk2(fpk_bytes, deep=True)
                    self.assertEqual(reader.info.kind, kind)
                    reader = validate_fpk2_semantics(
                        fpk_bytes, kind, extractors_for_kind(kind), registry=REGISTRY
                    )
                    decoded = [parse_canonical_json(row) for _, row in reader.iter_rows()]
                    self.assertEqual(decoded, dataset["rows"][kind])
                    if kind == 26:
                        for row in decoded:
                            if row["id"].startswith("evidence:"):
                                evidence_ids.add(verify_evidence(row))
                            elif row["id"].startswith("attestation:"):
                                attestation_ids.add(row["id"])
                            else:
                                raise AssertionError(f"unknown provenance record {row['id']}")
                        self.assertEqual(len(evidence_records), len(dataset["evidence_rows"]))
                        self.assertGreater(len(attestation_records), 0)
                    else:
                        for record in decoded:
                            validate_record(record)
                            envelope_records.append(record)
            dataset["evidence_records"] = evidence_records
            validate_reference_closure(
                envelope_records,
                evidence_ids=evidence_ids,
                attestation_ids=attestation_ids,
            )
            compat_bytes = (dataset["directory"] / "compatibility.fpk").read_bytes()
            compat_reader = validate_fpk2_semantics(
                compat_bytes, 29, extractors_for_kind(29), registry=REGISTRY
            )
            self.assertEqual(
                [parse_canonical_json(row) for _, row in compat_reader.iter_rows()],
                dataset["compatibility_rows"],
            )
            for record in envelope_records:
                validate_record_against_provenance(
                    record,
                    evidence_records=evidence_records,
                    attestations=attestation_records,
                    authority_registry=authority_registry,
                    rulesets=RULESETS,
                )

    def test_real_zlib_data_content_and_provenance(self):
        for opt, dataset in self.datasets.items():
            with self.subTest(opt=opt):
                expected = EXPECTED_COUNTS[opt]
                rows = dataset["rows"]
                functions = rows[20]
                self.assertEqual(len(functions), expected["function"][0])
                for index, kind in enumerate(("implementation", "definition", "instance"), start=1):
                    self.assertEqual(
                        sum(1 for r in functions if r["record_kind"] == kind),
                        expected["function"][index],
                    )
                types = rows[21]
                self.assertEqual(len(types), expected["type"][0])
                self.assertEqual(sum(1 for r in types if r["record_kind"] == "structural"), expected["type"][1])
                self.assertEqual(sum(1 for r in types if r["record_kind"] == "layout"), expected["type"][2])

                semantic = rows[22]
                self.assertEqual(len(semantic), 94)
                facts = [fact for record in semantic for fact in record["payload"]["facts"]]
                self.assertEqual(len(facts), 1406)
                implementations = [r for r in functions if r["record_kind"] == "implementation"]
                self.assertTrue(all(r["trust"]["scopes"][0]["verification"] == "tested" for r in implementations))
                self.assertTrue(all(r["trust"]["scopes"][0]["consumer_policy"] == "strong_hint" for r in implementations))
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
                self.assertEqual(len({fact["claim_sha256"] for fact in facts}), 1406)

                libraries = rows[24]
                self.assertEqual(libraries[0]["payload"]["name"], "zlib")
                self.assertEqual(libraries[0]["payload"]["version"], "1.3.1")
                self.assertEqual(len(libraries[0]["payload"]["public_api_symbols"]), 94)

                compilers = rows[25]
                self.assertEqual(len(compilers), 3)
                compiler_ids = {r["entity_id"] for r in compilers if r["record_kind"] == "compiler"}
                builds = [r for r in compilers if r["record_kind"] == "build"]
                library_build = next(r for r in builds if r["payload"]["build_role"] == "library")
                runtime_build = next(r for r in builds if r["payload"]["build_role"] == "runtime-fixture")
                self.assertEqual(library_build["payload"]["compiler_ref"], next(iter(compiler_ids)))
                self.assertEqual(library_build["payload"]["optimization"], opt)
                self.assertEqual(runtime_build["payload"]["optimization"], opt)
                self.assertNotEqual(library_build["entity_id"], runtime_build["entity_id"])
                self.assertEqual(len(rows[23]), expected["symbol"])

                raw_path = ROOT / "fixtures" / "phase1" / "observations" / f"zlib_compress_roundtrip.{opt}.raw.json"
                raw = json.loads(raw_path.read_text(encoding="utf-8"))
                raw_sha = hashlib.sha256(raw_path.read_bytes()).hexdigest()
                runtime_records = rows[27]
                plan = next(r for r in runtime_records if r["record_kind"] == "plan")
                observation = next(r for r in runtime_records if r["record_kind"] == "observation")
                self.assertEqual(plan["applicability"]["build_refs"], [runtime_build["entity_id"]])
                self.assertEqual(observation["applicability"]["build_refs"], [runtime_build["entity_id"]])
                self.assertEqual(observation["trust"]["derivation"], "measured")
                self.assertEqual(observation["payload"]["raw_observation_sha256"], raw_sha)
                self.assertEqual(observation["payload"]["stdout"], raw["stdout"])
                self.assertEqual(raw["zlib"]["optimization"], opt)
                self.assertEqual(raw["zlib"]["flags"], runtime_build["payload"]["flags"])
                self.assertEqual(raw["fixture_compile"]["flags"], runtime_build["payload"]["fixture_flags"])
                self.assertEqual(runtime_build["payload"]["fixture_sha256"], raw["fixture_sha256"])
                self.assertIn("crc32=a4ec469b compressed=35 output=27", raw["stdout"])
                self.assertEqual(observation["payload"]["contract_result"], "pass")

                pattern_record = rows[28][0]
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

                kinds = {row["kind"] for row in rows[26]}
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
        for opt, dataset in self.datasets.items():
            with self.subTest(opt=opt):
                function_records = {r["entity_id"]: r for r in dataset["rows"][20]}
                layout_records = {
                    r["entity_id"]: r
                    for r in dataset["rows"][21]
                    if r["record_kind"] == "layout"
                }
                alias_map = validate_legacy_aliases(
                    dataset["compatibility_rows"], dataset["envelope_records"]
                )
                self.assertEqual(len(dataset["compatibility_rows"]), EXPECTED_COUNTS[opt]["aliases"])
                self.assertEqual(len(alias_map), len(dataset["compatibility_rows"]))

                v1_dir = ROOT / "databases"
                v1_functions = [
                    json.loads(line)
                    for line in (v1_dir / "functions" / "zlib" / "1.3.1" / "linux-x86_64-gcc-13.3.0" / opt / "functions.jsonl").read_text(encoding="utf-8").splitlines()
                ]
                v1_types = [
                    json.loads(line)
                    for line in (v1_dir / "types" / "zlib" / "1.3.1" / "linux-x86_64-gcc-13.3.0" / opt / "types.jsonl").read_text(encoding="utf-8").splitlines()
                ]
                for row in v1_functions:
                    target = alias_map[row["function_id"]]
                    self.assertTrue(target.startswith("fnimpl:"))
                    self.assertIn(row["function_id"], function_records[target]["legacy_ids"])
                for row in v1_types:
                    target = alias_map[row["type_id"]]
                    self.assertTrue(target.startswith("typelayout:"))
                    self.assertIn(row["type_id"], layout_records[target]["legacy_ids"])

    def test_cross_build_identity_invariants(self):
        # For functions shared across optimization variants: fndef/fninst/symbol
        # stay stable; fnimpl and build change.
        by_variant = {}
        for opt, dataset in self.datasets.items():
            rows = dataset["rows"]
            definitions = {
                r["entity_id"]: r
                for r in rows[20]
                if r["record_kind"] == "definition"
            }
            instances = {
                r["entity_id"]: r
                for r in rows[20]
                if r["record_kind"] == "instance"
            }
            implementations = {
                r["legacy_ids"][0]: r
                for r in rows[20]
                if r["record_kind"] == "implementation"
            }
            layouts = {
                r["legacy_ids"][0]: r
                for r in rows[21]
                if r["record_kind"] == "layout"
            }
            structures = {
                r["entity_id"]: r
                for r in rows[21]
                if r["record_kind"] == "structural"
            }
            symbols = {r["entity_id"]: r for r in rows[23]}
            library_build = next(
                r
                for r in rows[25]
                if r["record_kind"] == "build" and r["payload"]["build_role"] == "library"
            )
            by_variant[opt] = {
                "definitions": definitions,
                "instances": instances,
                "implementations": implementations,
                "layouts": layouts,
                "structures": structures,
                "symbols": symbols,
                "build": library_build,
            }

        # Build identity changes for every variant.
        build_ids = {by_variant[opt]["build"]["entity_id"] for opt in VARIANTS}
        self.assertEqual(len(build_ids), 3)

        shared_function_ids = set.intersection(
            *(set(by_variant[opt]["implementations"]) for opt in VARIANTS)
        )
        self.assertGreater(len(shared_function_ids), 100)
        for function_id in shared_function_ids:
            impls = [by_variant[opt]["implementations"][function_id] for opt in VARIANTS]
            refs = {
                (
                    impl["payload"]["symbol_ref"],
                    impl["payload"]["instance_ref"],
                    by_variant[opt]["instances"][impl["payload"]["instance_ref"]]["payload"]["definition_ref"],
                )
                for opt, impl in zip(VARIANTS, impls)
            }
            self.assertEqual(len(refs), 1, f"{function_id} stable identity changed across variants")
            # fnimpl and build change across variants.
            self.assertEqual(len({impl["entity_id"] for impl in impls}), 3)
            self.assertEqual(
                len({impl["applicability"]["build_refs"][0] for impl in impls}), 3
            )
            for impl in impls:
                instance = by_variant[VARIANTS[0]]["instances"][impl["payload"]["instance_ref"]]
                self.assertIn(instance["payload"]["definition_ref"], by_variant[VARIANTS[0]]["definitions"])
                self.assertIn(impl["payload"]["symbol_ref"], by_variant[VARIANTS[0]]["symbols"])
            for opt in VARIANTS:
                symbol_ref = impls[0]["payload"]["symbol_ref"]
                instance_ref = impls[0]["payload"]["instance_ref"]
                definition_ref = by_variant[opt]["instances"][instance_ref]["payload"]["definition_ref"]
                self.assertIn(symbol_ref, by_variant[opt]["symbols"])
                self.assertIn(instance_ref, by_variant[opt]["instances"])
                self.assertIn(definition_ref, by_variant[opt]["definitions"])

        # Shared types keep typedef identity and (when layout is identical) the
        # same layout_sha256; typelayout/build IDs change.
        shared_type_ids = set.intersection(
            *(set(by_variant[opt]["layouts"]) for opt in VARIANTS)
        )
        self.assertGreater(len(shared_type_ids), 100)
        for type_id in shared_type_ids:
            layouts = [by_variant[opt]["layouts"][type_id] for opt in VARIANTS]
            self.assertEqual(len({layout["payload"]["type_ref"] for layout in layouts}), 1)
            self.assertEqual(len({layout["entity_id"] for layout in layouts}), 3)
            self.assertEqual(len({layout["payload"]["layout_sha256"] for layout in layouts}), 1)
            self.assertEqual(len({layout["payload"]["structural_sha256"] for layout in layouts}), 1)
            # Structural records are shared entities and unchanged.
            structural_ids = {layout["payload"]["type_ref"] for layout in layouts}
            self.assertEqual(len(structural_ids), 1)
            structural_id = next(iter(structural_ids))
            for opt in VARIANTS:
                self.assertIn(structural_id, by_variant[opt]["structures"])
                self.assertEqual(
                    by_variant[opt]["structures"][structural_id]["payload"]["structural_sha256"],
                    layouts[0]["payload"]["structural_sha256"],
                )

    def test_pairwise_cross_build_identity_invariants(self):
        """Functions present in only two variants must also keep stable ids."""

        per_variant = {}
        for opt in VARIANTS:
            rows = self.datasets[opt]["rows"]
            per_variant[opt] = {
                "implementations": {
                    r["legacy_ids"][0]: r
                    for r in rows[20]
                    if r["record_kind"] == "implementation"
                },
                "instances": {
                    r["entity_id"]: r
                    for r in rows[20]
                    if r["record_kind"] == "instance"
                },
                "symbols": {r["entity_id"] for r in rows[23]},
            }
        all_three = set.intersection(
            *(set(per_variant[opt]["implementations"]) for opt in VARIANTS)
        )
        saw_two_variant_only = False
        for left_index in range(len(VARIANTS)):
            for right_index in range(left_index + 1, len(VARIANTS)):
                left, right = VARIANTS[left_index], VARIANTS[right_index]
                shared = set(per_variant[left]["implementations"]) & set(
                    per_variant[right]["implementations"]
                )
                for function_id in shared:
                    left_impl = per_variant[left]["implementations"][function_id]
                    right_impl = per_variant[right]["implementations"][function_id]
                    self.assertEqual(
                        left_impl["payload"]["instance_ref"],
                        right_impl["payload"]["instance_ref"],
                    )
                    self.assertEqual(
                        left_impl["payload"]["symbol_ref"],
                        right_impl["payload"]["symbol_ref"],
                    )
                    instance_ref = left_impl["payload"]["instance_ref"]
                    self.assertEqual(
                        per_variant[left]["instances"][instance_ref]["payload"]["definition_ref"],
                        per_variant[right]["instances"][instance_ref]["payload"]["definition_ref"],
                    )
                    self.assertNotEqual(left_impl["entity_id"], right_impl["entity_id"])
                    self.assertNotEqual(
                        left_impl["applicability"]["build_refs"],
                        right_impl["applicability"]["build_refs"],
                    )
                    self.assertIn(left_impl["payload"]["symbol_ref"], per_variant[left]["symbols"])
                    self.assertIn(right_impl["payload"]["symbol_ref"], per_variant[right]["symbols"])
                if shared - all_three:
                    saw_two_variant_only = True
        self.assertTrue(saw_two_variant_only, "expected functions present in only two variants")

    def test_typed_reference_closure_rejects_mistyped_or_inconsistent_refs(self):
        dataset = self.datasets["O2"]
        envelope_records = dataset["envelope_records"]
        evidence_ids = dataset["evidence_ids"]
        attestation_ids = {row["id"] for row in dataset["attestation_rows"]}
        validate_reference_closure(
            envelope_records, evidence_ids=evidence_ids, attestation_ids=attestation_ids
        )
        symbol_record = copy.deepcopy(dataset["rows"][23][0])
        type_entity = dataset["rows"][21][0]["entity_id"]
        symbol_record["payload"]["definition_refs"] = [type_entity]
        mutated = [
            symbol_record if r["entity_id"] == symbol_record["entity_id"] else r
            for r in envelope_records
        ]
        with self.assertRaises(ReferenceError):
            validate_reference_closure(
                mutated, evidence_ids=evidence_ids, attestation_ids=attestation_ids
            )

        impl_record = next(
            copy.deepcopy(r) for r in dataset["rows"][20] if r["record_kind"] == "implementation"
        )
        compiler_descriptor = next(
            r["entity_id"] for r in dataset["rows"][25] if r["record_kind"] == "compiler"
        )
        impl_record["applicability"]["build_refs"] = [compiler_descriptor]
        mutated = [
            impl_record if r["entity_id"] == impl_record["entity_id"] else r
            for r in envelope_records
        ]
        with self.assertRaises(ReferenceError):
            validate_reference_closure(
                mutated, evidence_ids=evidence_ids, attestation_ids=attestation_ids
            )

        bad_refs_record = copy.deepcopy(dataset["rows"][23][0])
        bad_refs_record["payload"]["references"] = bad_refs_record["payload"]["references"][:-1]
        mutated = [
            bad_refs_record if r["entity_id"] == bad_refs_record["entity_id"] else r
            for r in envelope_records
        ]
        with self.assertRaises(ReferenceError):
            validate_reference_closure(
                mutated, evidence_ids=evidence_ids, attestation_ids=attestation_ids
            )

    def test_pattern_targets_allow_compiler_descriptors_only(self):
        dataset = self.datasets["O2"]
        envelope_records = dataset["envelope_records"]
        evidence_ids = dataset["evidence_ids"]
        attestation_ids = {row["id"] for row in dataset["attestation_rows"]}
        compiler_rows = dataset["rows"][25]
        descriptor = next(r["entity_id"] for r in compiler_rows if r["record_kind"] == "compiler")
        build = next(r["entity_id"] for r in compiler_rows if r["record_kind"] == "build")
        runtime = dataset["rows"][27][0]["entity_id"]

        def with_targets(targets: list[str]) -> list[dict]:
            pattern = copy.deepcopy(dataset["rows"][28][0])
            pattern["payload"]["targets"] = sorted(targets)
            normalize_references(pattern)
            return [
                pattern if r["entity_id"] == pattern["entity_id"] else r
                for r in envelope_records
            ]

        validate_reference_closure(
            with_targets([descriptor]),
            evidence_ids=evidence_ids,
            attestation_ids=attestation_ids,
        )
        for rejected in (build, runtime):
            with self.subTest(target=rejected):
                with self.assertRaises(ReferenceError):
                    validate_reference_closure(
                        with_targets([rejected]),
                        evidence_ids=evidence_ids,
                        attestation_ids=attestation_ids,
                    )

    def test_toolchain_metadata_pattern_targets_the_compiler_descriptor(self):
        raw_path = ROOT / "fixtures" / "phase1" / "pattern" / "toolchain_comment.raw.json"
        raw_sha = hashlib.sha256(raw_path.read_bytes()).hexdigest()
        raw = json.loads(raw_path.read_text(encoding="utf-8"))
        for opt, dataset in self.datasets.items():
            with self.subTest(opt=opt):
                rows = dataset["rows"]
                descriptor = next(r["entity_id"] for r in rows[25] if r["record_kind"] == "compiler")
                rules = [r for r in rows[28] if r["payload"]["pattern_kind"] == "toolchain-metadata"]
                self.assertEqual(len(rules), 1)
                rule = rules[0]["payload"]
                self.assertEqual(rule["targets"], [descriptor])
                self.assertEqual(rule["section"], ".comment")
                self.assertEqual(rule["match"]["kind"], "substring")
                needle = rule["match"]["text"]
                self.assertEqual(needle, "GCC: (GNU) 13.3.0")
                for variant in raw["positive"].values():
                    self.assertIn(needle, variant["comment_strings"])
                    self.assertEqual(
                        bytes.fromhex(variant["comment_hex"]).split(b"\0")[0].decode(), needle
                    )
                self.assertFalse(raw["negative"]["comment_present"])
                evidence = {row["id"]: row for row in dataset["evidence_rows"]}
                cited = [
                    evidence[ref]["payload"]
                    for ref in rules[0]["evidence_refs"]
                    if evidence[ref]["kind"] == "pattern-fixture"
                ]
                self.assertIn(raw_sha, [item["sha256"] for item in cited])

    def test_legacy_alias_validator_rejects_inconsistent_mappings(self):
        dataset = self.datasets["O2"]
        records = dataset["envelope_records"]
        rows = dataset["compatibility_rows"]
        with self.assertRaises(ReferenceError):
            validate_legacy_aliases(rows[:-1], records)
        layout_target = next(
            r["entity_id"] for r in dataset["rows"][21] if r["record_kind"] == "layout"
        )
        extra = {
            "legacy_id": "type:zlib:1.3.1:linux-x86_64:prototype:fake",
            "target_ref": layout_target,
            "dataset_id": dataset["manifest"]["dataset_id"],
            "namespace": "type",
        }
        with self.assertRaises(ReferenceError):
            validate_legacy_aliases(rows + [extra], records)
        wrong_dataset = copy.deepcopy(rows)
        wrong_dataset[0]["dataset_id"] = "other/dataset"
        with self.assertRaises(ReferenceError):
            validate_legacy_aliases(wrong_dataset, records)
        wrong_namespace = copy.deepcopy(rows)
        wrong_namespace[0]["namespace"] = "type" if wrong_namespace[0]["namespace"] == "function" else "function"
        with self.assertRaises(ReferenceError):
            validate_legacy_aliases(wrong_namespace, records)
        wrong_target = copy.deepcopy(rows)
        function_alias = next(r for r in wrong_target if r["namespace"] == "function")
        function_alias["target_ref"] = layout_target
        with self.assertRaises(ReferenceError):
            validate_legacy_aliases(wrong_target, records)
        wrong_target = copy.deepcopy(rows)
        type_alias = next(r for r in wrong_target if r["namespace"] == "type")
        impl_target = next(
            r["entity_id"] for r in dataset["rows"][20] if r["record_kind"] == "implementation"
        )
        type_alias["target_ref"] = impl_target
        with self.assertRaises(ReferenceError):
            validate_legacy_aliases(wrong_target, records)

    def test_fact_claim_binds_subject_and_applicability(self):
        record = next(
            r for r in self.datasets["O2"]["rows"][22] if r["payload"]["facts"]
        )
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
        self.assertNotEqual(
            baseline,
            fact_claim_sha256(
                fact,
                subject_ref=record["entity_id"],
                applicability=other_applicability,
            ),
        )

    def test_fact_trust_must_match_independent_recomputation(self):
        dataset = self.datasets["O2"]
        record = copy.deepcopy(
            next(r for r in dataset["rows"][22] if r["payload"]["facts"])
        )
        validate_record_against_provenance(
            record,
            evidence_records=dataset["evidence_rows"],
            attestations=dataset["attestation_rows"],
            authority_registry=load_authority_registry(),
            rulesets=RULESETS,
        )
        fact = record["payload"]["facts"][0]
        fact["trust"]["scopes"][0]["consumer_policy"] = "hint"
        record["record_sha256"] = compute_record_sha256(record)
        validate_record(record)
        with self.assertRaises(EnvelopeError):
            validate_record_against_provenance(
                record,
                evidence_records=dataset["evidence_rows"],
                attestations=dataset["attestation_rows"],
                authority_registry=load_authority_registry(),
                rulesets=RULESETS,
            )

    def test_deterministic_rebuild_matches_committed_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            for opt in VARIANTS:
                directory = DATASET_VERSION_ROOT / opt
                out = Path(tmp) / opt
                Builder(out, opt=opt).build()
                committed = sorted(path.name for path in directory.iterdir())
                rebuilt = sorted(path.name for path in out.iterdir())
                self.assertEqual(committed, rebuilt)
                for name in committed:
                    with self.subTest(opt=opt, file=name):
                        self.assertEqual((directory / name).read_bytes(), (out / name).read_bytes())


if __name__ == "__main__":
    unittest.main()
