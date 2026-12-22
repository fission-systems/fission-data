#!/usr/bin/env python3
"""Build the Phase 1 FKB v2 zlib vertical slice from the pinned O2 datasets.

Reads the existing real zlib 1.3.1 O2 FunctionDB/TypeDB/SemanticDB JSONL,
pinned catalog metadata, and captured real fixture artifacts (one zlib runtime
observation and one pattern fixture compiled in the pinned gcc:13.3.0
container), and writes deterministic envelope v2 JSONL + FPK2 tables for all
nine FKB domains.

Usage:
  python3 tools/build_zlib_v2.py [--out-root datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from kb_authority import load_authority_registry  # noqa: E402
from kb_common import canonical_json, jcs_sha256, validate_target_context  # noqa: E402
from kb_envelope import (  # noqa: E402
    compute_claim_sha256,
    compute_record_sha256,
    validate_record,
)
from kb_extractors import extractors_for_kind  # noqa: E402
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
    verify_record_provenance,
)
from kb_references import (  # noqa: E402
    normalize_references,
    validate_legacy_aliases,
    validate_reference_closure,
)
from kb_semantic import fact_claim_sha256  # noqa: E402
from kb_registry import load_registry, validate_fpk2_semantics  # noqa: E402
from kb_trust import materialize_trust  # noqa: E402
from fpk2 import pack_fpk2  # noqa: E402

OPT = "O2"
VARIANTS = ("O0", "O2", "Os")
LIBRARY = "zlib"
VERSION = "1.3.1"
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
    # 1.1.0: function declaration identity excludes parameter names and shared
    # prototype normalization across variants is order-independent.
    "identity_ruleset_version": "1.1.0",
    "layout_ruleset_version": "1.0.0",
    "trust_policy_version": "1.0.0",
}
AUTHORITY_REGISTRY = load_authority_registry()
REGISTRY = load_registry()


def load_toml(path: Path) -> dict[str, Any]:
    with path.open("rb") as handle:
        return tomllib.load(handle)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    records = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line:
            records.append(json.loads(line))
    return records


def target_from_v1(target: dict[str, Any]) -> dict[str, Any]:
    binary_format = {"linux": "elf", "windows": "pe", "darwin": "macho"}[target["os"]]
    data_model = "LP64" if target["pointer_bits"] == 64 else "ILP32"
    abi_ref = {"sysv": "abi:sysv-amd64"}.get(target["abi"], f"abi:{target['abi']}")
    return validate_target_context(
        {
            "architecture": target["architecture"],
            "os": target["os"],
            "binary_format": binary_format,
            "endianness": target["endianness"],
            "pointer_width": target["pointer_bits"],
            "data_model": data_model,
            "abi_ref": abi_ref,
        }
    )


class Builder:
    def __init__(self, out_root: Path, opt: str = OPT):
        if opt not in VARIANTS:
            raise ValueError(f"unsupported optimization variant {opt!r}")
        self.opt = opt
        self.dataset_id = f"phase1/zlib/1.3.1/linux-x86_64-gcc-13.3.0/{opt}"
        self.out_root = out_root
        self.sources = load_toml(ROOT / "catalog" / "sources.toml")
        self.source = next(s for s in self.sources["source"] if s["id"] == "zlib-1.3.1")
        self.function_build = next(
            b for b in self.sources["function_build"] if b["optimization"] == opt
        )
        self.type_build = next(
            b for b in self.sources["type_build"] if b["optimization"] == opt
        )
        self.semantic_spec = next(iter(self.sources["semantic_build"]))
        self.function_rows = read_jsonl(ROOT / self.function_build["jsonl"])
        self.type_rows = read_jsonl(ROOT / self.type_build["jsonl"])
        self.semantic_rows = read_jsonl(ROOT / self.semantic_spec["out_dir"] / "semantics.jsonl")
        self.license_path = ROOT / "licenses" / "zlib.LICENSE"
        self.raw_observation_path = (
            ROOT / "fixtures" / "phase1" / "observations"
            / f"zlib_compress_roundtrip.{opt}.raw.json"
        )
        self.pattern_raw_path = ROOT / "fixtures" / "phase1" / "pattern" / "pattern_fixture.raw.json"
        self.raw_observation = json.loads(self.raw_observation_path.read_text(encoding="utf-8"))
        self.pattern_raw = json.loads(self.pattern_raw_path.read_text(encoding="utf-8"))
        self.toolchain_raw_path = ROOT / "fixtures" / "phase1" / "pattern" / "toolchain_comment.raw.json"
        self.shared_prototypes = self._load_shared_prototypes()

        self.library_id = f"library:native:{LIBRARY}:{VERSION}"
        self.compiler_id = compiler_id(
            "gcc", {"version": "13.3.0", "vendor": "gnu", "target": "x86_64-linux-gnu"}
        )
        self.flags = list(self.function_build["flags"])
        self.build_id = build_id(
            LIBRARY,
            VERSION,
            {
                "compiler_ref": self.compiler_id,
                "flags": self.flags,
                "optimization": self.opt,
                "target": TARGET,
                "abi": "sysv",
                "source_archive_sha256": self.source["archive_sha256"],
                "toolchain_image": self.function_build["toolchain_image"],
                "build_role": "library",
            },
        )
        self.legacy_aliases: dict[str, str] = {}
        self.evidence: dict[str, dict[str, Any]] = {}
        self.attestations_by_id: dict[str, dict[str, Any]] = {}
        self.records: dict[str, list[dict[str, Any]]] = {
            domain: []
            for domain in (
                "function",
                "type",
                "semantic",
                "symbol",
                "library",
                "compiler",
                "runtime",
                "pattern",
            )
        }
        self.base_evidence_refs: list[str] = []
        self._add_base_evidence()

    def add_evidence(self, kind: str, payload: Any) -> str:
        record = make_evidence(kind, payload)
        self.evidence[record["id"]] = record
        return record["id"]

    def _add_base_evidence(self) -> None:
        ids = [
            self.add_evidence(
                "source-archive",
                {
                    "id": self.source["id"],
                    "repository": self.source["repository"],
                    "commit": self.source["commit"],
                    "archive_sha256": self.source["archive_sha256"],
                    "archive_bytes": self.source["archive_bytes"],
                },
            ),
            self.add_evidence(
                "toolchain",
                {
                    "image": self.function_build["toolchain_image"],
                    "platform": self.sources["toolchain"]["function_toolchain_platform"],
                    "compiler": "gcc",
                    "compiler_version": "13.3.0",
                },
            ),
            self.add_evidence(
                "license",
                {"spdx": "Zlib", "text_file": "licenses/zlib.LICENSE", "sha256": sha256_file(self.license_path)},
            ),
        ]
        self.base_evidence_refs = sorted(ids)

    def _materialize_empty_trust(self, claim_sha: str, derivation: str, applicability: dict[str, Any]) -> dict[str, Any]:
        verified = verify_attestations(
            [],
            evidence_records=[],
            claim_sha256s=[claim_sha],
            rulesets=RULESETS,
            authority_registry=AUTHORITY_REGISTRY,
        )
        return materialize_trust(
            {
                "claim_sha256": claim_sha,
                "origin": "source_verified",
                "derivation": derivation,
                "applicability": applicability,
            },
            verified,
            rulesets=RULESETS,
        )

    def provenance_rows(self) -> list[dict[str, Any]]:
        rows = list(self.evidence.values()) + list(self.attestations_by_id.values())
        return sorted(rows, key=lambda row: row["id"])

    def seal(
        self,
        record: dict[str, Any],
        extra_evidence: list[str] | None = None,
        derivation: str | None = None,
    ) -> dict[str, Any]:
        normalize_references(record)
        refs = set(self.base_evidence_refs)
        if extra_evidence:
            refs.update(extra_evidence)
        record["evidence_refs"] = sorted(refs)
        derived_origin, derived_derivation = verify_record_provenance(
            record, self.evidence.values()
        )
        if derived_origin != "source_verified":
            raise RuntimeError(f"zlib record origin must be source_verified, got {derived_origin}")
        if derivation is not None and derivation != derived_derivation:
            raise RuntimeError(
                f"supplied derivation {derivation!r} does not match derived {derived_derivation!r}"
            )
        claim_sha = compute_claim_sha256(record)
        active_attestations: list[dict[str, Any]] = []
        if record["domain"] != "semantic":
            authority_id = (
                "fkb-zlib-runtime-fixture"
                if record["domain"] == "runtime"
                else "fkb-zlib-builder"
            )
            author = {
                "authority_id": authority_id,
                "name": authority_id,
                "kind": "tool",
                "independent": True,
            }
            attestation = make_attestation(
                "test",
                claim_sha,
                RULESETS,
                record["applicability"],
                author=author,
                evidence_refs=record["evidence_refs"],
            )
            active_attestations = [attestation]
            self.attestations_by_id[attestation["id"]] = attestation
        verified = verify_attestations(
            active_attestations,
            evidence_records=list(self.evidence.values()),
            claim_sha256s=[claim_sha],
            rulesets=RULESETS,
            authority_registry=AUTHORITY_REGISTRY,
        )
        trust = materialize_trust(
            {
                "claim_sha256": claim_sha,
                "origin": derived_origin,
                "derivation": derived_derivation,
                "applicability": record["applicability"],
            },
            verified,
            rulesets=RULESETS,
        )
        record["trust"] = trust
        record["attestation_refs"] = sorted(
            {
                ref
                for scope in trust["scopes"]
                for ref in scope.get("attestation_refs", [])
            }
        )
        record["claim_sha256"] = claim_sha
        record["record_sha256"] = compute_record_sha256(record)
        validate_record(record)
        return record

    def envelope(
        self,
        domain: str,
        record_kind: str,
        entity_id: str,
        *,
        payload: dict[str, Any],
        library_ref: str | None = None,
        build_refs: list[str] | None = None,
        dataset_id: str | None = None,
        legacy_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        applicability: dict[str, Any] = {"languages": ["c"], "targets": [TARGET]}
        if build_refs is not None:
            applicability["build_refs"] = build_refs
        record: dict[str, Any] = {
            "schema": f"fission-kb/{domain}/2",
            "domain": domain,
            "record_kind": record_kind,
            "entity_id": entity_id,
            "record_id": entity_id,
            "dataset_id": dataset_id if dataset_id is not None else self.dataset_id,
            "language": "c",
            "applicability": applicability,
            "payload": payload,
        }
        if library_ref is not None:
            record["library_ref"] = library_ref
        if legacy_ids is not None:
            record["legacy_ids"] = sorted(unique for unique in set(legacy_ids))
        return record

    def _load_shared_prototypes(self) -> dict[str, tuple[list[tuple[str, str]], str, bool]]:
        """Build deterministic function signatures shared across all variants.

        fndef/fninst identities must not change with optimization level; using
        prototypes from one variant would make declarations drift when a
        prototype is omitted by another build. Signatures for a given v1
        function id are checked for consistency across O0/O2/Os.
        """

        # Identity signatures ignore parameter names; display names are chosen
        # deterministically from the sorted set of observed variant spellings.
        signatures: dict[
            str,
            dict[
                tuple[tuple[str, ...], str, bool],
                set[tuple[tuple[str, str], ...]],
            ],
        ] = {}
        for spec in self.sources["type_build"]:
            for type_row in read_jsonl(ROOT / spec["jsonl"]):
                if type_row["kind"] != "prototype":
                    continue
                display_params = tuple(
                    (parameter.get("name", ""), parameter["canonical_type"])
                    for parameter in type_row.get("parameters", [])
                )
                identity = (
                    tuple(canonical_type for _, canonical_type in display_params),
                    type_row.get("return_type_canonical") or "unknown",
                    bool(type_row.get("variadic", False)),
                )
                for function_id in type_row.get("associated_function_ids", []):
                    by_identity = signatures.setdefault(function_id, {})
                    by_identity.setdefault(identity, set()).add(display_params)
        result: dict[str, tuple[list[tuple[str, str]], str, bool]] = {}
        for function_id, by_identity in signatures.items():
            if len(by_identity) != 1:
                raise RuntimeError(
                    f"inconsistent prototype types across variants for {function_id}: {sorted(by_identity)}"
                )
            identity, display_variants = next(iter(by_identity.items()))
            display = min(display_variants, key=canonical_json)
            result[function_id] = (list(display), identity[1], identity[2])
        return result

    def build_symbols_and_functions(self) -> dict[str, str]:

        definitions: dict[str, dict[str, Any]] = {}
        instances: dict[str, dict[str, Any]] = {}
        symbols: dict[str, dict[str, Any]] = {}
        implementations: list[dict[str, Any]] = []
        function_id_to_instance: dict[str, str] = {}
        function_id_to_symbol: dict[str, str] = {}

        for row in sorted(self.function_rows, key=lambda item: item["function_id"]):
            symbol = row["symbol"]
            object_name = row["object"]
            binding = row["binding"]
            signature = self.shared_prototypes.get(row["function_id"])
            if binding == "local":
                linkage_scope = "local"
                symbol_scope = {"library": LIBRARY, "module": "object", "object": object_name, "source": row["source"]["file"]}
                declaration_scope = symbol_scope
            else:
                linkage_scope = "exported"
                symbol_scope = None
                declaration_scope = {"library": LIBRARY, "module": "external"}
            params = []
            return_type = "unknown"
            variadic = False
            if signature is not None:
                canonical_params, return_type, variadic = signature
                params = [
                    {"name": name, "type": canonical_type}
                    for name, canonical_type in canonical_params
                ]
            # Parameter names are display/metadata only and are not part of the
            # declaration identity; renames must not change fndef/fninst IDs.
            identity_params = [{"type": parameter["type"]} for parameter in params]
            declaration = {
                "kind": "function",
                "scope": declaration_scope,
                "name": symbol,
                "params": identity_params,
                "return_type": return_type,
                "variadic": variadic,
                "generic_params": [],
                "qualifiers": [],
                "attributes": [],
            }
            fndef = fndef_id(LIBRARY, VERSION, "c", RULESETS["identity_ruleset_version"], declaration)
            fninst = fninst_id(LIBRARY, VERSION, "c", fndef, [])
            sym_id = symbol_id(
                LIBRARY,
                VERSION,
                "c-plain",
                canonical_name=symbol,
                linkage_scope=linkage_scope,
                tu_scope=object_name if linkage_scope == "local" else None,
            )
            function_id_to_instance[row["function_id"]] = fninst
            function_id_to_symbol[row["function_id"]] = sym_id
            definitions.setdefault(
                fndef,
                {
                    "qualified_name": symbol,
                    "symbol_refs": set(),
                    "instance_refs": set(),
                    "params": params,
                    "return_type": return_type,
                    "scope": declaration_scope,
                },
            )
            definitions[fndef]["symbol_refs"].add(sym_id)
            definitions[fndef]["instance_refs"].add(fninst)
            instances.setdefault(
                fninst,
                {
                    "definition_ref": fndef,
                    "symbol_refs": set(),
                },
            )
            instances[fninst]["symbol_refs"].add(sym_id)
            symbols.setdefault(
                sym_id,
                {
                    "scheme": "c-plain",
                    "canonical_name": symbol,
                    "mangled": symbol,
                    "linkage_scope": linkage_scope,
                    "definition_refs": set(),
                    "instance_refs": set(),
                },
            )
            symbols[sym_id]["definition_refs"].add(fndef)
            symbols[sym_id]["instance_refs"].add(fninst)

            discriminator = {
                "object": object_name,
                "section": ".text",
                "symbol": symbol,
                "binding": binding,
                "occurrence": 0,
                "code_sha256": row["code_sha256"],
                "normalized_code_sha256": row["normalized_code_sha256"],
            }
            impl_id = fnimpl_id(LIBRARY, VERSION, "c", fninst, self.build_id, discriminator)
            self.legacy_aliases[row["function_id"]] = impl_id
            impl_record = self.envelope(
                "function",
                "implementation",
                impl_id,
                library_ref=self.library_id,
                build_refs=[self.build_id],
                legacy_ids=[row["function_id"]],
                payload={
                    "instance_ref": fninst,
                    "symbol_ref": sym_id,
                    "object": object_name,
                    "address": row["address"],
                    "size": row["size"],
                    "binding": binding,
                    "code_sha256": row["code_sha256"],
                    "normalized_code_sha256": row["normalized_code_sha256"],
                    "normalized_code_sample": row["normalized_code_sample"],
                    "relocation_count": row["relocation_count"],
                    "relocations": row["relocations"],
                    "source": row["source"],
                    "references": sorted({fninst, sym_id, self.build_id}),
                },
            )
            implementations.append(self.seal(impl_record))

        for sym_id, info in sorted(symbols.items()):
            definition_refs = sorted(info["definition_refs"])
            instance_refs = sorted(info["instance_refs"])
            record = self.envelope(
                "symbol",
                "symbol",
                sym_id,
                library_ref=self.library_id,
                payload={
                    "scheme": info["scheme"],
                    "canonical_name": info["canonical_name"],
                    "mangled": info["mangled"],
                    "linkage_scope": info["linkage_scope"],
                    "definition_refs": definition_refs,
                    "instance_refs": instance_refs,
                    "references": sorted(set(definition_refs + instance_refs)),
                },
            )
            self.records["symbol"].append(self.seal(record))

        for fndef, info in sorted(definitions.items()):
            symbol_refs = sorted(info["symbol_refs"])
            instance_refs = sorted(info["instance_refs"])
            record = self.envelope(
                "function",
                "definition",
                fndef,
                library_ref=self.library_id,
                payload={
                    "qualified_name": info["qualified_name"],
                    "symbol_ref": symbol_refs[0],
                    "instance_refs": instance_refs,
                    "params": info["params"],
                    "return_type": info["return_type"],
                    "scope": info["scope"],
                },
            )
            self.records["function"].append(self.seal(record))
        for fninst, info in sorted(instances.items()):
            symbol_refs = sorted(info["symbol_refs"])
            record = self.envelope(
                "function",
                "instance",
                fninst,
                library_ref=self.library_id,
                payload={
                    "definition_ref": info["definition_ref"],
                    "symbol_ref": symbol_refs[0],
                    "instance_ref": fninst,
                    "references": sorted({info["definition_ref"], *symbol_refs}),
                },
            )
            self.records["function"].append(self.seal(record))
        self.records["function"].extend(implementations)
        return function_id_to_instance

    def build_types(self, function_id_to_instance: dict[str, str]) -> dict[str, str]:
        structural: dict[str, dict[str, Any]] = {}
        layouts: list[dict[str, Any]] = []
        legacy_type_map: dict[str, str] = {}
        for row in sorted(self.type_rows, key=lambda item: item["type_id"]):
            kind_name = row["kind"]
            qualified_name = row["qualified_name"]
            structural_declaration = {
                "kind": "prototype" if kind_name == "prototype" else "type",
                "language_kind": kind_name,
                "qualified_name": qualified_name,
                "structural_sha256": row["structural_sha256"],
            }
            type_id = typedef_id(
                LIBRARY,
                VERSION,
                "c",
                RULESETS["identity_ruleset_version"],
                structural_declaration,
            )
            associated_instances = sorted(
                {
                    function_id_to_instance[function_id]
                    for function_id in row.get("associated_function_ids", [])
                    if function_id in function_id_to_instance
                }
            )
            structural.setdefault(
                type_id,
                {
                    "kind": kind_name,
                    "qualified_name": qualified_name,
                    "structural_sha256": row["structural_sha256"],
                    "associated_instance_refs": set(),
                    "source": row.get("source"),
                },
            )
            structural[type_id]["associated_instance_refs"].update(associated_instances)
            prototype_fields = {}
            if kind_name == "prototype":
                prototype_fields = {
                    "parameters": row.get("parameters", []),
                    "return_type": row.get("return_type"),
                    "return_type_canonical": row.get("return_type_canonical"),
                    "variadic": row.get("variadic", False),
                }
            else:
                prototype_fields = {
                    "fields": row.get("fields", []),
                    "enumerators": row.get("enumerators", []),
                    "underlying_type": row.get("underlying_type"),
                    "underlying_type_canonical": row.get("underlying_type_canonical"),
                }
            layout_id = typelayout_id(
                LIBRARY,
                VERSION,
                "c",
                type_id,
                self.build_id,
                TARGET,
                RULESETS["layout_ruleset_version"],
            )
            layout_payload = {
                "type_ref": type_id,
                "names": [qualified_name],
                "symbol_refs": [],
                "typelayout_refs": [layout_id],
                "layout": row["layout"],
                "layout_sha256": row["layout_sha256"],
                "structural_sha256": row["structural_sha256"],
                "source": row.get("source"),
                "objects": row.get("objects", []),
                "references": [type_id],
                **prototype_fields,
            }
            self.legacy_aliases[row["type_id"]] = layout_id
            legacy_type_map[row["type_id"]] = type_id
            layout_record = self.envelope(
                "type",
                "layout",
                layout_id,
                library_ref=self.library_id,
                build_refs=[self.build_id],
                legacy_ids=[row["type_id"]],
                payload=layout_payload,
            )
            layouts.append(self.seal(layout_record))

        for type_id, info in sorted(structural.items()):
            associated = sorted(info["associated_instance_refs"])
            record = self.envelope(
                "type",
                "structural",
                type_id,
                library_ref=self.library_id,
                payload={
                    "kind": info["kind"],
                    "qualified_name": info["qualified_name"],
                    "names": [info["qualified_name"]],
                    "symbol_refs": [],
                    "typelayout_refs": [],
                    "structural_sha256": info["structural_sha256"],
                    "associated_instance_refs": associated,
                    "source": info["source"],
                    "references": associated,
                },
            )
            self.records["type"].append(self.seal(record))
        self.records["type"].extend(layouts)
        return legacy_type_map

    def build_semantic(
        self,
        function_id_to_instance: dict[str, str],
        function_id_to_symbol: dict[str, str],
        legacy_type_map: dict[str, str],
    ) -> None:
        citation_cache: dict[tuple[Any, ...], str] = {}
        for row in sorted(self.semantic_rows, key=lambda item: item["semantic_id"]):
            facts = []
            citation_ids: set[str] = set()
            for fact in row.get("facts", []):
                fact_copy = {
                    key: value
                    for key, value in fact.items()
                    if key not in ("verification", "analysis_use", "fact_sha256")
                }
                fact_copy["id"] = fact["fact_id"]
                # Materialize independent fact-level claim hash bound to the
                # parent semantic subject and record applicability.
                base_applicability = {"languages": ["c"], "targets": [TARGET]}
                fact_claim = fact_claim_sha256(
                    fact_copy,
                    subject_ref=row["semantic_id"],
                    applicability=base_applicability,
                )
                fact_copy["trust"] = self._materialize_empty_trust(
                    fact_claim, "ai_assisted", base_applicability
                )
                fact_copy["claim_sha256"] = fact_claim
                facts.append(fact_copy)
                for citation in fact.get("evidence", []):
                    key = (
                        citation.get("source"),
                        citation.get("file"),
                        citation.get("line_start"),
                        citation.get("line_end"),
                        citation.get("sha256"),
                    )
                    if key not in citation_cache:
                        citation_cache[key] = self.add_evidence(
                            "source-citation",
                            {
                                "source": citation.get("source"),
                                "file": citation.get("file"),
                                "line_start": citation.get("line_start"),
                                "line_end": citation.get("line_end"),
                                "sha256": citation.get("sha256"),
                            },
                        )
                    citation_ids.add(citation_cache[key])
            references = row.get("references", {})
            v1_function_ids = references.get("function_ids", [])
            v1_prototype_ids = references.get("prototype_ids", [])
            instance_refs = sorted(
                {
                    function_id_to_instance[function_id]
                    for function_id in v1_function_ids
                    if function_id in function_id_to_instance
                }
            )
            symbol_refs = sorted(
                {
                    function_id_to_symbol[function_id]
                    for function_id in v1_function_ids
                    if function_id in function_id_to_symbol
                }
            )
            type_refs = sorted(
                {
                    legacy_type_map[type_id]
                    for type_id in v1_prototype_ids
                    if type_id in legacy_type_map
                }
            )
            payload = {
                "symbol": row["symbol"],
                "category": row.get("category"),
                "facts": facts,
                "legacy_semantic_id": row["semantic_id"],
                "resolution": references.get("resolution"),
                "unresolved_reason": references.get("unresolved_reason"),
                "instance_refs": instance_refs,
                "symbol_refs": symbol_refs,
                "type_refs": type_refs,
            }
            record = self.envelope(
                "semantic",
                "record",
                row["semantic_id"],
                library_ref=self.library_id,
                payload=payload,
            )
            self.records["semantic"].append(
                self.seal(record, extra_evidence=sorted(citation_ids))
            )

    def build_library_compiler(self) -> None:
        objects = sorted({row["object"] for row in self.function_rows})
        public_api = sorted({row["symbol"] for row in self.semantic_rows})
        library_record = self.envelope(
            "library",
            "package",
            self.library_id,
            payload={
                "name": LIBRARY,
                "version": VERSION,
                "license": "Zlib",
                "upstream": self.source["repository"],
                "source_commit": self.source["commit"],
                "components": objects,
                "public_api_symbols": public_api,
            },
        )
        self.records["library"].append(self.seal(library_record))

        compiler_record = self.envelope(
            "compiler",
            "compiler",
            self.compiler_id,
            payload={
                "family": "gcc",
                "descriptor": {
                    "version": "13.3.0",
                    "vendor": "gnu",
                    "target": "x86_64-linux-gnu",
                    "frontend": "gcc",
                },
            },
        )
        self.records["compiler"].append(self.seal(compiler_record))
        build_record = self.envelope(
            "compiler",
            "build",
            self.build_id,
            library_ref=self.library_id,
            payload={
                "compiler_ref": self.compiler_id,
                "flags": self.flags,
                "optimization": self.opt,
                "target": TARGET,
                "abi": "sysv",
                "source_archive_sha256": self.source["archive_sha256"],
                "toolchain_image": self.function_build["toolchain_image"],
                "build_role": "library",
            },
        )
        self.records["compiler"].append(self.seal(build_record))

    def build_runtime(self) -> None:
        raw_bytes = self.raw_observation_path.read_bytes()
        raw_sha = hashlib.sha256(raw_bytes).hexdigest()
        fixture_digest = hashlib.sha256(
            (ROOT / self.raw_observation["fixture"]).read_bytes()
        ).hexdigest()
        environment_digest = jcs_sha256(
            {
                "environment": self.raw_observation["environment"],
                "toolchain": self.raw_observation["toolchain"],
            }
        )
        zlib_flags = list(self.raw_observation["zlib"]["flags"])
        fixture_flags = list(self.raw_observation["fixture_compile"]["flags"])
        runtime_build_spec = {
            "compiler_ref": self.compiler_id,
            "flags": zlib_flags,
            "fixture_flags": fixture_flags,
            "optimization": self.opt,
            "target": TARGET,
            "abi": "sysv",
            "source_archive_sha256": self.source["archive_sha256"],
            "toolchain_image": self.function_build["toolchain_image"],
            "fixture": self.raw_observation["fixture"],
            "fixture_sha256": fixture_digest,
            "build_role": "runtime-fixture",
        }
        runtime_build_id = build_id(LIBRARY, VERSION, runtime_build_spec)
        runtime_build_record = self.envelope(
            "compiler",
            "build",
            runtime_build_id,
            library_ref=self.library_id,
            payload={
                "compiler_ref": self.compiler_id,
                "flags": zlib_flags,
                "fixture_flags": fixture_flags,
                "optimization": self.opt,
                "target": TARGET,
                "abi": "sysv",
                "source_archive_sha256": self.source["archive_sha256"],
                "toolchain_image": self.function_build["toolchain_image"],
                "fixture": self.raw_observation["fixture"],
                "fixture_sha256": fixture_digest,
                "build_role": "runtime-fixture",
            },
        )
        self.records["compiler"].append(self.seal(runtime_build_record))
        plan_id = runtime_id(
            LIBRARY,
            VERSION,
            self.raw_observation["scenario"],
            contract_id="zlib-compress-roundtrip/1",
            build_ref=runtime_build_id,
            fixture_digest=fixture_digest,
            environment_digest=environment_digest,
            planned_attempt_index=0,
        )
        obs_id = observation_id(LIBRARY, VERSION, raw_sha)
        obs_evidence = self.add_evidence(
            "runtime-raw-observation",
            {
                "path": "fixtures/phase1/observations/zlib_compress_roundtrip.raw.json",
                "sha256": raw_sha,
                "scenario": self.raw_observation["scenario"],
                "exit_code": self.raw_observation["exit_code"],
                "stdout": self.raw_observation["stdout"],
            },
        )
        plan_record = self.envelope(
            "runtime",
            "plan",
            plan_id,
            library_ref=self.library_id,
            build_refs=[runtime_build_id],
            payload={
                "scenario_id": self.raw_observation["scenario"],
                "contract_id": "zlib-compress-roundtrip/1",
                "fixture_sha256": fixture_digest,
                "environment_sha256": environment_digest,
                "references": [],
            },
        )
        self.records["runtime"].append(self.seal(plan_record, extra_evidence=[obs_evidence]))
        contract_stdout = self.raw_observation["stdout"].strip()
        expected_prefix = "crc32=a4ec469b compressed=35 output=27"
        if self.raw_observation["exit_code"] != 0 or contract_stdout != expected_prefix:
            raise RuntimeError("captured runtime observation does not satisfy its contract")
        observation_record = self.envelope(
            "runtime",
            "observation",
            obs_id,
            library_ref=self.library_id,
            build_refs=[runtime_build_id],
            payload={
                "scenario_id": self.raw_observation["scenario"],
                "contract_id": "zlib-compress-roundtrip/1",
                "observation_ordinal": 1,
                "raw_observation_sha256": raw_sha,
                "raw_observation_path": f"fixtures/phase1/observations/zlib_compress_roundtrip.{self.opt}.raw.json",
                "plan_ref": plan_id,
                "exit_code": self.raw_observation["exit_code"],
                "stdout": self.raw_observation["stdout"],
                "contract_result": "pass",
            },
        )
        self.records["runtime"].append(
            self.seal(observation_record, extra_evidence=[obs_evidence], derivation="measured")
        )

    def build_pattern(self) -> None:
        pattern_bytes = self.pattern_raw_path.read_bytes()
        pattern_sha = hashlib.sha256(pattern_bytes).hexdigest()
        functions = self.pattern_raw["functions"]
        positive = functions["phase1_pattern_target"]
        negative = functions["phase1_pattern_negative"]
        positive_bytes = bytes.fromhex(positive["bytes_hex"])
        negative_bytes = bytes.fromhex(negative["bytes_hex"])
        pattern_prefix = positive_bytes[:4].hex()
        if not positive["bytes_hex"].startswith(pattern_prefix) or pattern_prefix in negative["bytes_hex"]:
            raise RuntimeError("pattern fixture evidence does not support positive/negative validation")
        pattern_id = "pattern:c:function-start:phase1-pattern-target"
        pattern_evidence = self.add_evidence(
            "pattern-fixture",
            {
                "path": "fixtures/phase1/pattern/pattern_fixture.raw.json",
                "sha256": pattern_sha,
                "fixture_sha256": self.pattern_raw["fixture_sha256"],
                "positive_sha256": positive["sha256"],
                "negative_sha256": negative["sha256"],
                "compiler": self.pattern_raw["compiler"],
            },
        )
        record = self.envelope(
            "pattern",
            "rule",
            pattern_id,
            payload={
                "pattern_kind": "function-start",
                "pattern_name": "phase1-pattern-target-prefix",
                "pattern_hex": pattern_prefix,
                "positive_function": "phase1_pattern_target",
                "negative_function": "phase1_pattern_negative",
                "positive_bytes_sha256": positive["sha256"],
                "negative_bytes_sha256": negative["sha256"],
                "positive_match": True,
                "negative_match": False,
                "targets": [],
            },
        )
        self.records["pattern"].append(self.seal(record, extra_evidence=[pattern_evidence]))
        self.build_toolchain_pattern()

    def build_toolchain_pattern(self) -> None:
        """Metadata-tier toolchain rule: the pinned toolchain's ELF .comment string."""
        raw_bytes = self.toolchain_raw_path.read_bytes()
        raw = json.loads(raw_bytes)
        needle = "GCC: (GNU) 13.3.0"
        positives = raw["positive"]
        if sorted(positives) != ["O0", "O2", "Os"]:
            raise RuntimeError("toolchain fixture must cover every pinned optimization level")
        for variant in positives.values():
            first = bytes.fromhex(variant["comment_hex"]).split(b"\0")[0].decode()
            if first != needle or needle not in variant["comment_strings"]:
                raise RuntimeError("toolchain fixture does not carry the pinned .comment string")
        if raw["negative"]["comment_present"] is not False:
            raise RuntimeError("toolchain fixture negative must lack a .comment section")
        evidence = self.add_evidence(
            "pattern-fixture",
            {
                "path": "fixtures/phase1/pattern/toolchain_comment.raw.json",
                "sha256": hashlib.sha256(raw_bytes).hexdigest(),
                "section": raw["section"],
                "positive_comment_sha256": sorted(
                    {variant["comment_sha256"] for variant in positives.values()}
                ),
                "negative_artifact": raw["negative"]["artifact"],
                "compiler": raw["compiler"],
            },
        )
        record = self.envelope(
            "pattern",
            "rule",
            "pattern:c:toolchain-metadata:gcc-13.3.0-elf-comment",
            payload={
                "pattern_kind": "toolchain-metadata",
                "pattern_name": "gcc-13.3.0-elf-comment",
                "tier": "metadata",
                "binary_format": "elf",
                "section": ".comment",
                "match": {"kind": "substring", "text": needle},
                "positive_artifacts": sorted(v["artifact"] for v in positives.values()),
                "negative_artifact": raw["negative"]["artifact"],
                "positive_match": True,
                "negative_match": False,
                "targets": [self.compiler_id],
            },
        )
        self.records["pattern"].append(self.seal(record, extra_evidence=[evidence]))

    def pack_tables(self) -> dict[int, bytes]:
        domain_to_kind = {
            "function": 20,
            "type": 21,
            "semantic": 22,
            "symbol": 23,
            "library": 24,
            "compiler": 25,
            "provenance": 26,
            "runtime": 27,
            "pattern": 28,
        }
        all_records = [record for records in self.records.values() for record in records]
        all_records.sort(key=lambda record: record["entity_id"])
        validate_reference_closure(
            all_records,
            evidence_ids=self.evidence.keys(),
            attestation_ids=self.attestations_by_id.keys(),
        )
        tables: dict[int, bytes] = {}
        for domain, kind in domain_to_kind.items():
            if domain == "provenance":
                rows = self.provenance_rows()
            else:
                rows = sorted(self.records[domain], key=lambda record: record["entity_id"])
            specs = {
                name: {
                    "key_type": spec["key_type"],
                    "unique": spec["unique"],
                    "cardinality": spec["cardinality"],
                }
                for name, spec in REGISTRY[kind]["indexes"].items()
            }
            extractors = extractors_for_kind(kind)
            packed_rows = []
            for row_obj in rows:
                row_text = canonical_json(row_obj)
                row_indexes = {}
                for name in REGISTRY[kind]["indexes"]:
                    value = extractors[name](0, row_text)
                    if value is not None:
                        row_indexes[name] = value
                packed_rows.append({"row": row_text, "indexes": row_indexes})
            table = pack_fpk2(kind, packed_rows, specs, block_target=4096)
            reader = validate_fpk2_semantics(table, kind, extractors, registry=REGISTRY)
            if reader.info.record_count != len(rows):
                raise RuntimeError(f"row count mismatch for domain {domain}")
            tables[kind] = table
        return tables

    def build(self) -> dict[str, Any]:
        self.build_library_compiler()
        function_id_to_instance = self.build_symbols_and_functions()
        function_id_to_symbol: dict[str, str] = {}
        for record in self.records["function"]:
            if record["record_kind"] == "implementation" and "legacy_ids" in record:
                function_id_to_symbol[record["legacy_ids"][0]] = record["payload"]["symbol_ref"]
        legacy_type_map = self.build_types(function_id_to_instance)
        self.build_semantic(function_id_to_instance, function_id_to_symbol, legacy_type_map)
        self.build_runtime()
        self.build_pattern()
        tables = self.pack_tables()

        all_records = [record for records in self.records.values() for record in records]
        all_records.sort(key=lambda record: record["entity_id"])
        compatibility_rows = sorted(
            (
                {
                    "legacy_id": legacy_id,
                    "target_ref": target_ref,
                    "dataset_id": self.dataset_id,
                    "namespace": legacy_id.split(":", 1)[0],
                }
                for legacy_id, target_ref in self.legacy_aliases.items()
            ),
            key=lambda row: row["legacy_id"],
        )
        validate_legacy_aliases(compatibility_rows, all_records)
        kind29_specs = {
            name: {
                "key_type": spec["key_type"],
                "unique": spec["unique"],
                "cardinality": spec["cardinality"],
            }
            for name, spec in REGISTRY[29]["indexes"].items()
        }
        kind29_extractors = extractors_for_kind(29)
        packed_alias_rows = [
            {
                "row": canonical_json(row),
                "indexes": {"legacy_id": row["legacy_id"]},
            }
            for row in compatibility_rows
        ]
        compatibility_table = pack_fpk2(29, packed_alias_rows, kind29_specs, block_target=4096)
        validate_fpk2_semantics(compatibility_table, 29, kind29_extractors, registry=REGISTRY)

        domain_to_kind = {
            "function": (20, "functions"),
            "type": (21, "types"),
            "semantic": (22, "semantics"),
            "symbol": (23, "symbols"),
            "library": (24, "libraries"),
            "compiler": (25, "compilers"),
            "provenance": (26, "provenance"),
            "runtime": (27, "runtime"),
            "pattern": (28, "patterns"),
        }
        self.out_root.mkdir(parents=True, exist_ok=True)
        manifest_domains = {}
        for domain, (kind, filename) in domain_to_kind.items():
            if domain == "provenance":
                rows = self.provenance_rows()
            else:
                rows = sorted(self.records[domain], key=lambda record: record["entity_id"])
            jsonl_bytes = "".join(canonical_json(row) + "\n" for row in rows).encode("utf-8")
            (self.out_root / f"{filename}.jsonl").write_bytes(jsonl_bytes)
            (self.out_root / f"{filename}.fpk").write_bytes(tables[kind])
            manifest_domains[domain] = {
                "kind": kind,
                "format": "fpk2",
                "container": filename,
                "jsonl": f"{filename}.jsonl",
                "fpk": f"{filename}.fpk",
                "record_count": len(rows),
                "jsonl_sha256": hashlib.sha256(jsonl_bytes).hexdigest(),
                "fpk_sha256": hashlib.sha256(tables[kind]).hexdigest(),
            }
        compatibility_jsonl = "".join(
            canonical_json(row) + "\n" for row in compatibility_rows
        ).encode("utf-8")
        (self.out_root / "compatibility.jsonl").write_bytes(compatibility_jsonl)
        (self.out_root / "compatibility.fpk").write_bytes(compatibility_table)
        manifest = {
            "schema": "fission-kb/phase1-dataset/1",
            "dataset_id": self.dataset_id,
            "library": {"name": LIBRARY, "version": VERSION, "license": "Zlib"},
            "target": TARGET,
            "compiler": {"family": "gcc", "version": "13.3.0"},
            "optimization": self.opt,
            "rulesets": RULESETS,
            "domains": manifest_domains,
            "compatibility": {
                "kind": 29,
                "format": "fpk2",
                "container": "compatibility",
                "jsonl": "compatibility.jsonl",
                "fpk": "compatibility.fpk",
                "record_count": len(compatibility_rows),
                "jsonl_sha256": hashlib.sha256(compatibility_jsonl).hexdigest(),
                "fpk_sha256": hashlib.sha256(compatibility_table).hexdigest(),
            },
        }
        manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
        (self.out_root / "dataset.json").write_bytes(manifest_bytes)
        return manifest


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--opt", choices=VARIANTS, default=OPT)
    parser.add_argument("--out-root", type=Path, default=None)
    args = parser.parse_args()
    out_root = args.out_root
    if out_root is None:
        out_root = (
            ROOT / "datasets" / "fkb" / "zlib" / "1.3.1" / "linux-x86_64-gcc-13.3.0" / args.opt
        )
    builder = Builder(out_root, opt=args.opt)
    manifest = builder.build()
    print(
        f"wrote {builder.dataset_id} to {out_root}: "
        + ", ".join(f"{name}={info['record_count']}" for name, info in manifest["domains"].items())
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
