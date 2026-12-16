from __future__ import annotations

import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from kb_authority import AuthorityRegistry  # noqa: E402
from kb_common import canonical_json, jcs_sha256  # noqa: E402
from kb_envelope import (  # noqa: E402
    compute_claim_sha256,
    compute_record_sha256,
    validate_record,
)
from kb_identity import (  # noqa: E402
    build_id,
    compiler_id,
    fndef_id,
    fnimpl_id,
    fninst_id,
    observation_id,
    runtime_id,
    symbol_id,
    typelayout_id,
    typedef_id,
)
from kb_provenance import (  # noqa: E402
    make_attestation,
    make_evidence,
    verify_attestations,
    verify_evidence,
)
from kb_registry import load_registry, validate_fpk2_semantics  # noqa: E402
from kb_trust import materialize_trust  # noqa: E402
from fpk2 import open_fpk2, pack_fpk2  # noqa: E402

TARGET = {
    "architecture": "x86_64",
    "os": "linux",
    "binary_format": "elf",
    "endianness": "little",
    "pointer_width": 64,
    "data_model": "LP64",
    "abi_ref": "abi:sysv-amd64",
}
RULESETS = {
    "schema_version": "2.0.0",
    "identity_ruleset_version": "1.0.0",
    "layout_ruleset_version": "1.0.0",
    "trust_policy_version": "1.0.0",
}
DATASET = "phase0/minlib/1.0.0/linux-x86_64-gcc-13.3.0/O2"
EVIDENCE_AUTHOR = {
    "authority_id": "fixture-runner",
    "name": "phase0-fixture-runner",
    "kind": "tool",
    "independent": True,
}
AUTHORITY_REGISTRY = AuthorityRegistry.from_document(
    {
        "schema_version": 1,
        "registry_version": "phase0-test-1",
        "authorities": [
            {
                "id": "fixture-runner",
                "name": "phase0-fixture-runner",
                "kind": "tool",
                "roles": ["test", "proof"],
            }
        ],
    }
)
REGISTRY = load_registry()


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def finalize_record(record, evidence_records, all_claims=None):
    """Attach verified provenance, materialized trust and both hashes."""

    claim_sha = compute_claim_sha256(record)
    source_evidence, test_evidence = evidence_records
    attestation = make_attestation(
        "test",
        claim_sha,
        RULESETS,
        {"languages": ["c"], "targets": [TARGET]},
        author=EVIDENCE_AUTHOR,
        evidence_refs=sorted([source_evidence["id"], test_evidence["id"]]),
    )
    verified = verify_attestations(
        [attestation],
        evidence_records=evidence_records,
        claim_sha256s=[claim_sha],
        rulesets=RULESETS,
        authority_registry=AUTHORITY_REGISTRY,
    )
    trust = materialize_trust(
        {
            "claim_sha256": claim_sha,
            "origin": "source_verified",
            "derivation": "deterministic_generated",
            "applicability": record["applicability"],
        },
        verified,
        rulesets=RULESETS,
    )
    record["trust"] = trust
    record["attestation_refs"] = sorted([attestation["id"]])
    record["claim_sha256"] = claim_sha
    record["record_sha256"] = compute_record_sha256(record)
    validate_record(record)
    if all_claims is not None:
        all_claims.append(attestation)
    return record, attestation


def envelope(domain, record_kind, entity_id, *, payload, library_ref=None, build_refs=None):
    record = {
        "schema": f"fission-kb/{domain}/2",
        "domain": domain,
        "record_kind": record_kind,
        "entity_id": entity_id,
        "record_id": entity_id,
        "dataset_id": DATASET,
        "language": "c",
        "applicability": {"languages": ["c"], "targets": [TARGET]},
        "payload": payload,
    }
    if library_ref is not None:
        record["library_ref"] = library_ref
    if build_refs is not None:
        record["applicability"]["build_refs"] = build_refs
    return record


def build_fixture_tables() -> dict[int, bytes]:
    source_text = (ROOT / "fixtures" / "phase0" / "minimal.c").read_bytes()
    header_text = (ROOT / "fixtures" / "phase0" / "minimal.h").read_bytes()
    source_evidence = make_evidence(
        "source",
        {
            "files": [
                {"path": "fixtures/phase0/minimal.c", "sha256": hashlib.sha256(source_text).hexdigest()},
                {"path": "fixtures/phase0/minimal.h", "sha256": hashlib.sha256(header_text).hexdigest()},
            ]
        },
    )
    test_evidence = make_evidence(
        "test-log",
        {"scenario": "phase0-add-basic", "exit": 0, "output_sha256": jcs_sha256({"sum": 3})},
    )
    evidence_records = [source_evidence, test_evidence]
    evidence_refs = sorted([source_evidence["id"], test_evidence["id"]])

    library_id = "library:native:minlib:1.0.0"
    compiler_id_value = compiler_id(
        "gcc", {"version": "13.3.0", "vendor": "gnu", "target": "x86_64-linux-gnu"}
    )
    build_id_value = build_id(
        "minlib",
        "1.0.0",
        {
            "compiler_ref": compiler_id_value,
            "flags": ["-O2"],
            "target": TARGET,
            "abi": "sysv",
        },
    )
    symbol_id_value = symbol_id(
        "minlib", "1.0.0", "c-plain", canonical_name="phase0_add", linkage_scope="exported"
    )
    declaration = {
        "kind": "function",
        "scope": {"module": "minimal"},
        "name": "phase0_add",
        "params": [{"name": "a", "type": "i32"}, {"name": "b", "type": "i32"}],
        "return_type": "i32",
        "generic_params": [],
        "qualifiers": [],
        "attributes": [],
    }
    fndef_value = fndef_id("minlib", "1.0.0", "c", "1.0.0", declaration)
    fninst_value = fninst_id("minlib", "1.0.0", "c", fndef_value, [])
    fnimpl_value = fnimpl_id(
        "minlib",
        "1.0.0",
        "c",
        fninst_value,
        build_id_value,
        {
            "object": "minimal.o",
            "section": ".text",
            "symbol": "phase0_add",
            "binding": "global",
            "occurrence": 0,
            "code_sha256": "1" * 64,
            "normalized_code_sha256": "2" * 64,
        },
    )
    type_declaration = {
        "kind": "struct",
        "scope": {"module": "minimal"},
        "name": "phase0_pair",
        "fields": [
            {"name": "left", "type": "i32"},
            {"name": "right", "type": "i32"},
        ],
    }
    typedef_value = typedef_id("minlib", "1.0.0", "c", "1.0.0", type_declaration)
    typelayout_value = typelayout_id(
        "minlib", "1.0.0", "c", typedef_value, build_id_value, TARGET, "1.0.0"
    )
    semantic_id = "semantic:minlib:1.0.0:phase0_add"
    fixture_digest = hashlib.sha256(source_text).hexdigest()
    environment_digest = jcs_sha256({"runner": "phase0", "os": "linux", "arch": "x86_64"})
    runtime_plan = runtime_id(
        "minlib",
        "1.0.0",
        "phase0-add-basic",
        contract_id="phase0-add/1",
        build_ref=build_id_value,
        fixture_digest=fixture_digest,
        environment_digest=environment_digest,
        planned_attempt_index=0,
    )
    raw_observation_sha = jcs_sha256({"exit": 0, "stdout": "3\n"})
    observation_value = observation_id("minlib", "1.0.0", raw_observation_sha)
    pattern_id = "pattern:c:function-start:phase0-add"

    records = []
    attestations = []
    # LibraryDB
    records.append(
        (
            "library",
            envelope(
                "library",
                "package",
                library_id,
                payload={"name": "minlib", "version": "1.0.0", "license": "Zlib", "components": ["minimal.c"]},
            ),
        )
    )
    # CompilerDB (descriptor + build)
    records.append(
        (
            "compiler",
            envelope(
                "compiler",
                "compiler",
                compiler_id_value,
                payload={"family": "gcc", "descriptor": {"version": "13.3.0", "vendor": "gnu"}},
            ),
        )
    )
    records.append(
        (
            "compiler",
            envelope(
                "compiler",
                "build",
                build_id_value,
                library_ref=library_id,
                payload={
                    "compiler_ref": compiler_id_value,
                    "flags": ["-O2"],
                    "target": TARGET,
                    "references": [compiler_id_value, library_id],
                },
            ),
        )
    )
    # SymbolDB
    records.append(
        (
            "symbol",
            envelope(
                "symbol",
                "symbol",
                symbol_id_value,
                library_ref=library_id,
                payload={
                    "scheme": "c-plain",
                    "canonical_name": "phase0_add",
                    "mangled": "phase0_add",
                    "linkage_scope": "exported",
                    "definition_refs": [fndef_value],
                    "instance_refs": [fninst_value],
                    "references": [fndef_value, fninst_value],
                },
            ),
        )
    )
    # FunctionDB definition / instance / implementation
    records.append(
        (
            "function",
            envelope(
                "function",
                "definition",
                fndef_value,
                library_ref=library_id,
                payload={
                    "qualified_name": "phase0_add",
                    "symbol_ref": symbol_id_value,
                    "references": [symbol_id_value],
                },
            ),
        )
    )
    records.append(
        (
            "function",
            envelope(
                "function",
                "instance",
                fninst_value,
                library_ref=library_id,
                payload={
                    "definition_ref": fndef_value,
                    "symbol_ref": symbol_id_value,
                    "instance_ref": fninst_value,
                    "references": [fndef_value, symbol_id_value],
                },
            ),
        )
    )
    records.append(
        (
            "function",
            envelope(
                "function",
                "implementation",
                fnimpl_value,
                library_ref=library_id,
                build_refs=[build_id_value],
                payload={
                    "instance_ref": fninst_value,
                    "symbol_ref": symbol_id_value,
                    "code_sha256": "1" * 64,
                    "normalized_code_sha256": "2" * 64,
                    "size": 12,
                    "references": [fninst_value, symbol_id_value, build_id_value],
                },
            ),
        )
    )
    # TypeDB structural + layout
    records.append(
        (
            "type",
            envelope(
                "type",
                "structural",
                typedef_value,
                library_ref=library_id,
                payload={
                    "kind": "typedef",
                    "qualified_name": "phase0_pair",
                    "names": ["phase0_pair"],
                    "symbol_refs": [],
                    "typelayout_refs": [],
                    "associated_instance_refs": [fninst_value],
                    "references": [fninst_value],
                },
            ),
        )
    )
    records.append(
        (
            "type",
            envelope(
                "type",
                "layout",
                typelayout_value,
                library_ref=library_id,
                build_refs=[build_id_value],
                payload={
                    "type_ref": typedef_value,
                    "names": ["phase0_pair"],
                    "symbol_refs": [],
                    "typelayout_refs": [typelayout_value],
                    "size": 8,
                    "alignment": 4,
                    "references": [typedef_value, fninst_value, build_id_value],
                },
            ),
        )
    )
    # SemanticDB record + facts
    records.append(
        (
            "semantic",
            envelope(
                "semantic",
                "record",
                semantic_id,
                library_ref=library_id,
                payload={
                    "symbol": "phase0_add",
                    "facts": [
                        {
                            "id": "semantic:minlib:1.0.0:phase0_add#return.value",
                            "predicate": "return.value",
                            "summary": "returns a + b",
                        }
                    ],
                    "references": [fninst_value, typedef_value],
                },
            ),
        )
    )
    # RuntimeDB plan + observation
    records.append(
        (
            "runtime",
            envelope(
                "runtime",
                "plan",
                runtime_plan,
                library_ref=library_id,
                build_refs=[build_id_value],
                payload={
                    "scenario_id": "phase0-add-basic",
                    "contract_id": "phase0-add/1",
                    "references": [],
                },
            ),
        )
    )
    records.append(
        (
            "runtime",
            envelope(
                "runtime",
                "observation",
                observation_value,
                library_ref=library_id,
                build_refs=[build_id_value],
                payload={
                    "scenario_id": "phase0-add-basic",
                    "contract_id": "phase0-add/1",
                    "observation_ordinal": 1,
                    "raw_observation_sha256": raw_observation_sha,
                    "plan_ref": runtime_plan,
                    "references": [runtime_plan],
                },
            ),
        )
    )
    # PatternDB
    records.append(
        (
            "pattern",
            envelope(
                "pattern",
                "rule",
                pattern_id,
                library_ref=library_id,
                payload={
                    "pattern_kind": "function-start",
                    "targets": [symbol_id_value],
                    "references": [symbol_id_value],
                },
            ),
        )
    )

    finalized: list[tuple[str, dict]] = []
    for domain, record in records:
        record["evidence_refs"] = evidence_refs
        finalized_record, attestation = finalize_record(record, evidence_records, attestations)
        finalized.append((domain, finalized_record))

    # Reference closure over all entity, evidence and attestation ids.
    entity_ids = {record["entity_id"] for _, record in finalized}
    evidence_ids = {record["id"] for record in evidence_records}
    attestation_ids = {record["id"] for record in attestations}
    known = entity_ids | evidence_ids | attestation_ids
    for _, record in finalized:
        refs = []
        if "library_ref" in record:
            refs.append(record["library_ref"])
        refs.extend(record["applicability"].get("build_refs", []))
        refs.extend(record["payload"].get("references", []))
        for ref in refs:
            if ref not in known:
                raise AssertionError(f"dangling reference {ref}")
        for ref in record["evidence_refs"]:
            if ref not in evidence_ids:
                raise AssertionError(f"dangling evidence reference {ref}")
        for ref in record["attestation_refs"]:
            if ref not in attestation_ids:
                raise AssertionError(f"dangling attestation reference {ref}")
        for scope in record["trust"]["scopes"]:
            if not set(scope["attestation_refs"]) <= attestation_ids:
                raise AssertionError("dangling trust attestation reference")

    # Verify provenance primitives independently.
    for evidence in evidence_records:
        verify_evidence(evidence)

    # Create one FPK2 table per FKB domain kind 20..28.
    by_kind = {
        20: [r for d, r in finalized if d == "function"],
        21: [r for d, r in finalized if d == "type"],
        22: [r for d, r in finalized if d == "semantic"],
        23: [r for d, r in finalized if d == "symbol"],
        24: [r for d, r in finalized if d == "library"],
        25: [r for d, r in finalized if d == "compiler"],
        26: list(evidence_records) + list(attestations),
        27: [r for d, r in finalized if d == "runtime"],
        28: [r for d, r in finalized if d == "pattern"],
    }
    extractors = build_extractors()
    tables: dict[int, bytes] = {}
    for kind in range(20, 28 + 1):
        rows = sorted(by_kind[kind], key=lambda item: item.get("entity_id", item.get("id")))
        registry_spec = REGISTRY[kind]
        specs = {
            name: {
                "key_type": spec["key_type"],
                "unique": spec["unique"],
                "cardinality": spec["cardinality"],
            }
            for name, spec in registry_spec["indexes"].items()
        }
        packed_records = []
        for row_obj in rows:
            row_text = canonical_json(row_obj)
            row_indexes = {}
            for name in registry_spec["indexes"]:
                value = extractors[kind][name](0, row_text)
                if value is not None:
                    row_indexes[name] = value
            packed_records.append({"row": row_text, "indexes": row_indexes})
        # Canonical primary ordering for the rows (sorted by entity_id/id).
        table = pack_fpk2(kind, packed_records, specs, block_target=512)
        tables[kind] = table
    return tables


def build_extractors():
    def load(text):
        return json.loads(text)

    def first_build(rec):
        refs = rec.get("applicability", {}).get("build_refs", [])
        return refs[0] if refs else None

    extractors = {
        20: {
            "primary": lambda o, t: load(t)["entity_id"],
            "code_sha256": lambda o, t: load(t)["payload"].get("code_sha256"),
            "normalized_code_sha256": lambda o, t: load(t)["payload"].get("normalized_code_sha256"),
            "size": lambda o, t: str(load(t)["payload"]["size"]) if "size" in load(t)["payload"] else None,
            "symbol": lambda o, t: load(t)["payload"].get("symbol_ref"),
            "build_ref": lambda o, t: first_build(load(t)),
            "instance_ref": lambda o, t: load(t)["payload"].get("instance_ref"),
        },
        21: {
            "primary": lambda o, t: load(t)["entity_id"],
            "typelayout": lambda o, t: load(t)["payload"].get("typelayout_refs", []),
            "name": lambda o, t: load(t)["payload"].get("names", []),
            "symbol": lambda o, t: load(t)["payload"].get("symbol_refs", []),
        },
        22: {
            "entity": lambda o, t: load(t)["entity_id"],
            "fact": lambda o, t: [fact["id"] for fact in load(t)["payload"].get("facts", [])],
            "predicate": lambda o, t: [fact["predicate"] for fact in load(t)["payload"].get("facts", [])],
            "trust_scope": lambda o, t: [scope["scope_id"] for scope in load(t)["trust"]["scopes"]],
        },
        23: {
            "primary": lambda o, t: load(t)["entity_id"],
            "mangled": lambda o, t: load(t)["payload"].get("mangled"),
            "definition": lambda o, t: load(t)["payload"].get("definition_refs", []),
            "instance": lambda o, t: load(t)["payload"].get("instance_refs", []),
            "scope": lambda o, t: load(t)["payload"].get("linkage_scope"),
        },
        24: {
            "primary": lambda o, t: load(t)["entity_id"],
            "name_version": lambda o, t: f'{load(t)["payload"]["name"]}:{load(t)["payload"]["version"]}',
            "component": lambda o, t: load(t)["payload"].get("components", []),
        },
        25: {
            "primary": lambda o, t: load(t)["entity_id"],
            "compiler": lambda o, t: load(t)["payload"].get("compiler_ref"),
            "build": lambda o, t: load(t)["entity_id"] if load(t)["record_kind"] == "build" else None,
            "library": lambda o, t: load(t).get("library_ref") if load(t)["record_kind"] == "build" else None,
        },
        26: {
            "evidence": lambda o, t: load(t)["id"] if load(t)["id"].startswith("evidence:") else None,
            "attestation": lambda o, t: load(t)["id"] if load(t)["id"].startswith("attestation:") else None,
            "claim_target": lambda o, t: load(t).get("target_claim_sha256"),
        },
        27: {
            "primary": lambda o, t: load(t)["entity_id"],
            "scenario": lambda o, t: load(t)["payload"].get("scenario_id"),
            "build": lambda o, t: first_build(load(t)),
            "contract": lambda o, t: load(t)["payload"].get("contract_id"),
        },
        28: {
            "primary": lambda o, t: load(t)["entity_id"],
            "kind": lambda o, t: load(t)["payload"].get("pattern_kind"),
            "target": lambda o, t: load(t)["payload"].get("targets", []),
        },
    }
    return extractors


class Phase0IntegrationFixtureTests(unittest.TestCase):
    def test_nine_domain_c_fixture_end_to_end_and_deterministic_rebuild(self):
        tables = build_fixture_tables()
        self.assertEqual(set(tables), set(range(20, 29)))
        # Domain/record coverage: all nine DB kinds are represented.
        domains_seen = set()
        for kind in range(20, 29):
            reader = validate_fpk2_semantics(tables[kind], kind, build_extractors()[kind])
            self.assertEqual(reader.info.kind, kind)
            self.assertGreater(reader.info.record_count, 0)
            # Reader round-trip and point lookup through canonical primary/unique key.
            rows = [row for _, row in reader.iter_rows()]
            self.assertEqual(len(rows), reader.info.record_count)
            meta = reader.index_meta(next(iter(sorted(REGISTRY[kind]["indexes"]))))
            self.assertIn("key_type", meta)
            if kind != 26:
                primaries = [json.loads(row)["entity_id"] for row in rows]
                for primary in primaries:
                    if "primary" in REGISTRY[kind]["indexes"]:
                        self.assertEqual(len(reader.lookup("primary", primary)), 1)
            domains_seen.add(kind)
        self.assertEqual(domains_seen, set(range(20, 29)))

        # Deterministic rebuild: the same fixture produces byte-identical FPK2
        # tables, including hashes, trust materialization and attestations.
        rebuilt = build_fixture_tables()
        self.assertEqual(tables, rebuilt)

        # Verify all envelope records individually (already done during build,
        # rebuilt check ensures deterministic hashes).
        for kind in range(20, 29):
            self.assertEqual(
                hashlib.sha256(tables[kind]).hexdigest(),
                hashlib.sha256(rebuilt[kind]).hexdigest(),
            )


if __name__ == "__main__":
    unittest.main()
