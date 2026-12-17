"""FKB generation assembler: validated shards, reconciliation and projections.

Pipeline: raw shard files -> validate_shard (reusing envelope, provenance,
typed-reference, legacy-alias and FPK2 validators) -> ValidatedShard ->
assemble_generation. Shared entities are read-only projections of validated
shard claims (never new claims); build-scoped entities remain unique claims.
Legacy aliases resolve only through the composite (dataset_id, legacy_id) key.
"""

from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from fpk2 import open_fpk2
from kb_authority import load_authority_registry
from kb_common import KBError, canonical_json, jcs_sha256, parse_canonical_json
from kb_envelope import (
    EnvelopeError,
    _validate_trust,
    claim_preimage,
    validate_record,
    validate_record_against_provenance,
)
from kb_extractors import extractors_for_kind
from kb_provenance import verify_evidence
from kb_references import validate_legacy_aliases, validate_reference_closure
from kb_registry import load_registry, validate_fpk2_semantics
from kb_trust import intersect_scopes, normalize_scope, scope_covers

ORIGIN_RANK = {"unknown": 0, "identified": 1, "source_verified": 2}
DERIVATION_PRECEDENCE = [
    "ai_assisted",
    "manual",
    "measured",
    "deterministic_generated",
]
PROJECTION_SCHEMA = "fission-kb/shared-entity-projection/1"

SHARED_PROFILES = {
    ("library", "package"),
    ("library", "variant"),
    ("compiler", "compiler"),
    ("function", "definition"),
    ("function", "instance"),
    ("symbol", "symbol"),
    ("symbol", "definition"),
    ("symbol", "instance"),
    ("type", "structural"),
    ("semantic", "record"),
    ("semantic", "fact"),
    ("pattern", "rule"),
}


class GenerationError(KBError):
    """Malformed shard or generation assembly input."""


class GenerationConflictError(GenerationError):
    """Shards contain conflicting shared entities, trust or aliases."""

    def __init__(self, message: str, conflicts: Sequence[Mapping[str, Any]]):
        super().__init__(message)
        self.conflicts = list(conflicts)


@dataclass(frozen=True)
class Shard:
    dataset_id: str
    directory: Path
    manifest: Mapping[str, Any]
    manifest_sha256: str
    records: tuple[dict[str, Any], ...]
    evidence: tuple[dict[str, Any], ...]
    compatibility_rows: tuple[dict[str, Any], ...]
    rows_by_domain: Mapping[str, tuple[dict[str, Any], ...]] = field(default_factory=dict)


@dataclass(frozen=True)
class ValidatedShard:
    """A shard after full semantic/FPK2 validation.

    The assembler accepts only this type. Constructing it directly is reserved
    for tests of assembler conflict handling; production code must call
    ``load_shard`` or ``validate_shard``.
    """

    shard: Shard
    validation: Mapping[str, Any]

    @property
    def dataset_id(self) -> str:
        return self.shard.dataset_id

    @property
    def directory(self) -> Path:
        return self.shard.directory

    @property
    def manifest(self) -> Mapping[str, Any]:
        return self.shard.manifest

    @property
    def records(self) -> tuple[dict[str, Any], ...]:
        return self.shard.records

    @property
    def evidence(self) -> tuple[dict[str, Any], ...]:
        return self.shard.evidence

    @property
    def compatibility_rows(self) -> tuple[dict[str, Any], ...]:
        return self.shard.compatibility_rows


@dataclass
class Generation:
    generation_id: str
    shards: list[dict[str, Any]]
    entities: dict[str, dict[str, Any]]
    aliases: dict[tuple[str, str], str]
    alias_index: dict[str, dict[str, str]]
    conflicts: list[dict[str, Any]]
    counts: dict[str, Any]
    manifest: dict[str, Any] = field(default_factory=dict)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _load_raw_shard(directory: Path) -> Shard:
    directory = Path(directory)
    manifest_path = directory / "dataset.json"
    manifest_bytes = manifest_path.read_bytes()
    manifest = json.loads(manifest_bytes.decode("utf-8"))
    dataset_id = manifest.get("dataset_id")
    if not isinstance(dataset_id, str) or not dataset_id:
        raise GenerationError(f"{directory}: dataset.json has no dataset_id")
    domains = manifest.get("domains")
    if not isinstance(domains, Mapping) or not domains:
        raise GenerationError(f"{directory}: dataset manifest has no domains")
    records: list[dict[str, Any]] = []
    evidence: list[dict[str, Any]] = []
    rows_by_domain: dict[str, tuple[dict[str, Any], ...]] = {}
    for domain, info in sorted(domains.items()):
        jsonl_path = directory / info["jsonl"]
        fpk_path = directory / info["fpk"]
        data = jsonl_path.read_bytes()
        if _sha256_bytes(data) != info.get("jsonl_sha256"):
            raise GenerationError(f"{jsonl_path}: JSONL digest mismatch")
        if _sha256_bytes(fpk_path.read_bytes()) != info.get("fpk_sha256"):
            raise GenerationError(f"{fpk_path}: FPK digest mismatch")
        lines = data.decode("utf-8").splitlines()
        if len(lines) != info.get("record_count"):
            raise GenerationError(f"{jsonl_path}: record count mismatch")
        rows = [parse_canonical_json(line) for line in lines]
        rows_by_domain[domain] = tuple(rows)
        if domain == "provenance":
            evidence.extend(rows)
        else:
            records.extend(rows)
    compatibility_info = manifest.get("compatibility")
    compatibility_rows: list[dict[str, Any]] = []
    if compatibility_info is not None:
        compat_path = directory / compatibility_info["jsonl"]
        compat_data = compat_path.read_bytes()
        if _sha256_bytes(compat_data) != compatibility_info.get("jsonl_sha256"):
            raise GenerationError(f"{compat_path}: compatibility JSONL digest mismatch")
        if _sha256_bytes((directory / compatibility_info["fpk"]).read_bytes()) != compatibility_info.get("fpk_sha256"):
            raise GenerationError(f"{directory}: compatibility FPK digest mismatch")
        compatibility_rows = [
            parse_canonical_json(line)
            for line in compat_data.decode("utf-8").splitlines()
        ]
        if len(compatibility_rows) != compatibility_info.get("record_count"):
            raise GenerationError(f"{directory}: compatibility record count mismatch")
    return Shard(
        dataset_id=dataset_id,
        directory=directory,
        manifest=manifest,
        manifest_sha256=_sha256_bytes(manifest_bytes),
        records=tuple(records),
        evidence=tuple(evidence),
        compatibility_rows=tuple(compatibility_rows),
        rows_by_domain=rows_by_domain,
    )


def validate_shard(
    shard: Shard,
    *,
    rulesets: Mapping[str, str] | None = None,
    authority_registry: Any = None,
    conflicts_by_claim: Mapping[str, Any] | None = None,
    claim_authors: Mapping[str, Any] | None = None,
    registry: Mapping[int, dict[str, Any]] | None = None,
) -> ValidatedShard:
    """Run all semantic and FPK2 validators on a raw shard."""

    manifest = shard.manifest
    effective_rulesets = rulesets if rulesets is not None else manifest.get("rulesets")
    if not isinstance(effective_rulesets, Mapping) or not effective_rulesets:
        raise GenerationError(
            f"{shard.dataset_id}: shard manifest has no rulesets; cannot verify trust"
        )
    effective_registry = load_registry() if registry is None else registry
    effective_authority = (
        load_authority_registry() if authority_registry is None else authority_registry
    )

    # Provenance primitives + trust recomputation + envelope validation.
    evidence_rows = []
    attestation_rows = []
    for row in shard.evidence:
        identifier = row.get("id")
        if not isinstance(identifier, str):
            raise GenerationError(f"{shard.dataset_id}: provenance row without id")
        if identifier.startswith("evidence:"):
            verify_evidence(row)
            evidence_rows.append(row)
        elif identifier.startswith("attestation:"):
            attestation_rows.append(row)
        else:
            raise GenerationError(
                f"{shard.dataset_id}: unsupported provenance object {identifier!r}"
            )
    evidence_ids = {row["id"] for row in evidence_rows}
    attestation_ids = {row["id"] for row in attestation_rows}
    for record in shard.records:
        validate_record(record)
        validate_record_against_provenance(
            record,
            evidence_records=evidence_rows,
            attestations=attestation_rows,
            authority_registry=effective_authority,
            rulesets=effective_rulesets,
            conflicts_by_claim=conflicts_by_claim,
            claim_authors=claim_authors,
        )
    closure_stats = validate_reference_closure(
        shard.records,
        evidence_ids=evidence_ids,
        attestation_ids=attestation_ids,
        conflict_ids=(),
    )
    alias_map = validate_legacy_aliases(shard.compatibility_rows, shard.records)

    # FPK2 tables must decode to the exact JSONL rows, with registry semantics.
    checked_tables = 0
    for domain, info in sorted(manifest["domains"].items()):
        kind = info["kind"]
        fpk_path = shard.directory / info["fpk"]
        fpk_bytes = fpk_path.read_bytes()
        if _sha256_bytes(fpk_bytes) != info["fpk_sha256"]:
            raise GenerationError(f"{fpk_path}: FPK digest mismatch")
        reader = open_fpk2(fpk_bytes, deep=True)
        if reader.info.kind != kind:
            raise GenerationError(f"{fpk_path}: FPK kind {reader.info.kind} != manifest kind {kind}")
        reader = validate_fpk2_semantics(
            fpk_bytes, kind, extractors_for_kind(kind), registry=effective_registry
        )
        decoded = [parse_canonical_json(row) for _, row in reader.iter_rows()]
        expected_rows = list(shard.rows_by_domain.get(domain, ()))
        if decoded != expected_rows:
            raise GenerationError(
                f"{fpk_path}: FPK2 rows do not exactly match {info['jsonl']}"
            )
        checked_tables += 1
    compatibility_info = manifest.get("compatibility")
    if compatibility_info is not None:
        compat_path = shard.directory / compatibility_info["fpk"]
        compat_bytes = compat_path.read_bytes()
        if _sha256_bytes(compat_bytes) != compatibility_info["fpk_sha256"]:
            raise GenerationError(f"{compat_path}: compatibility FPK digest mismatch")
        compat_reader = validate_fpk2_semantics(
            compat_bytes, 29, extractors_for_kind(29), registry=effective_registry
        )
        compat_decoded = [parse_canonical_json(row) for _, row in compat_reader.iter_rows()]
        if compat_decoded != list(shard.compatibility_rows):
            raise GenerationError(
                f"{compat_path}: compatibility FPK2 rows do not match JSONL"
            )
        checked_tables += 1

    return ValidatedShard(
        shard=shard,
        validation={
            "records": len(shard.records),
            "evidence": len(evidence_rows),
            "attestations": len(attestation_rows),
            "references": closure_stats["references"],
            "aliases": len(alias_map),
            "fpk2_tables": checked_tables,
            "rulesets": dict(effective_rulesets),
        },
    )


def load_shard(
    directory: Path,
    *,
    rulesets: Mapping[str, str] | None = None,
    authority_registry: Any = None,
    conflicts_by_claim: Mapping[str, Any] | None = None,
    claim_authors: Mapping[str, Any] | None = None,
    registry: Mapping[int, dict[str, Any]] | None = None,
) -> ValidatedShard:
    """Load raw shard files and return a fully validated shard."""

    raw = _load_raw_shard(Path(directory))
    return validate_shard(
        raw,
        rulesets=rulesets,
        authority_registry=authority_registry,
        conflicts_by_claim=conflicts_by_claim,
        claim_authors=claim_authors,
        registry=registry,
    )


def is_shared_profile(record: Mapping[str, Any]) -> bool:
    return (record.get("domain"), record.get("record_kind")) in SHARED_PROFILES


def shared_content(record: Mapping[str, Any]) -> dict[str, Any]:
    """Shard-independent semantic content, excluding applicability and provenance.

    Applicability is deliberately excluded: the same entity may legitimately be
    present for different target/build scopes across datasets. Per-shard
    applicability remains bound in each shard claim hash and trust scopes.
    """

    content = copy.deepcopy(claim_preimage(record))
    for field_name in ("dataset_id", "evidence_refs", "applicability", "legacy_ids"):
        content.pop(field_name, None)
    return content


def shared_content_sha256(record: Mapping[str, Any]) -> str:
    return jcs_sha256(shared_content(record))


def _attestation_refs_from_trust(trust: Mapping[str, Any]) -> list[str]:
    return sorted(
        {
            ref
            for scope in trust.get("scopes", [])
            for ref in scope.get("attestation_refs", [])
        }
    )


def _fact_attestation_refs(record: Mapping[str, Any]) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    if record.get("domain") != "semantic":
        return result
    for fact in record.get("payload", {}).get("facts", []):
        fact_id = fact.get("id", fact.get("fact_id"))
        if not isinstance(fact_id, str):
            continue
        result[fact_id] = _attestation_refs_from_trust(fact.get("trust", {}))
    return result


def _member_entry(dataset_id: str, record: Mapping[str, Any]) -> dict[str, Any]:
    associated_fact_refs = _fact_attestation_refs(record)
    return {
        "dataset_id": dataset_id,
        "record_id": record["record_id"],
        "claim_sha256": record["claim_sha256"],
        "record_sha256": record["record_sha256"],
        "attestation_refs": _attestation_refs_from_trust(record.get("trust", {})),
        "fact_attestation_refs": associated_fact_refs,
    }


def _merge_scope_lists(
    scopes_per_member: Iterable[Sequence[Mapping[str, Any]]],
    *,
    subject: str,
    conflicts: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    by_scope_id: dict[str, dict[str, Any]] = {}
    for scopes in scopes_per_member:
        for scope in scopes:
            scope_id = scope.get("scope_id")
            if not isinstance(scope_id, str):
                raise GenerationError(f"{subject}: trust scope missing scope_id")
            outcome = (scope.get("verification"), scope.get("consumer_policy"))
            if scope_id not in by_scope_id:
                by_scope_id[scope_id] = copy.deepcopy(scope)
            else:
                existing = by_scope_id[scope_id]
                existing_outcome = (
                    existing.get("verification"),
                    existing.get("consumer_policy"),
                )
                if existing_outcome != outcome:
                    conflicts.append(
                        {
                            "kind": "trust_scope_conflict",
                            "subject": subject,
                            "scope_id": scope_id,
                            "outcomes": sorted(
                                [list(existing_outcome), list(outcome)]
                            ),
                        }
                    )
                    continue
                existing["attestation_refs"] = sorted(
                    set(existing.get("attestation_refs", []))
                    | set(scope.get("attestation_refs", []))
                )
                existing["conflict_refs"] = sorted(
                    set(existing.get("conflict_refs", []))
                    | set(scope.get("conflict_refs", []))
                )
    return [by_scope_id[scope_id] for scope_id in sorted(by_scope_id)]


def merge_trust(
    records: Sequence[Mapping[str, Any]],
    *,
    subject: str,
    conflicts: list[dict[str, Any]],
) -> dict[str, Any]:
    origins = {record["trust"]["origin"] for record in records}
    derivations = {record["trust"]["derivation"] for record in records}
    if len(derivations) > 1:
        conflicts.append(
            {
                "kind": "trust_derivation_conflict",
                "subject": subject,
                "derivations": sorted(derivations),
            }
        )
    origin = min(origins, key=lambda item: ORIGIN_RANK.get(item, 0))
    derivation = next(
        item for item in DERIVATION_PRECEDENCE if item in derivations
    )
    merged_scopes = _merge_scope_lists(
        [record["trust"]["scopes"] for record in records],
        subject=subject,
        conflicts=conflicts,
    )
    merged = {"origin": origin, "derivation": derivation, "scopes": merged_scopes}
    try:
        _validate_trust(merged, None)
    except EnvelopeError as exc:
        conflicts.append(
            {
                "kind": "trust_projection_conflict",
                "subject": subject,
                "error": str(exc),
            }
        )
    # Verify projection attestation refs equal the union of member scope refs.
    member_refs = {
        ref
        for record in records
        for scope in record.get("trust", {}).get("scopes", [])
        for ref in scope.get("attestation_refs", [])
    }
    projected_refs = set(_attestation_refs_from_trust(merged))
    if projected_refs != member_refs:
        conflicts.append(
            {
                "kind": "trust_attestation_ref_mismatch",
                "subject": subject,
                "missing": sorted(member_refs - projected_refs),
                "extra": sorted(projected_refs - member_refs),
            }
        )
    return merged


def _merge_semantic_fact_trust(
    records: Sequence[Mapping[str, Any]],
    *,
    subject: str,
    conflicts: list[dict[str, Any]],
) -> dict[str, Any]:
    payload = copy.deepcopy(records[0]["payload"])
    if not isinstance(payload.get("facts"), list):
        return payload
    facts_by_member: list[dict[str, Mapping[str, Any]]] = []
    for record in records:
        member_facts: dict[str, Mapping[str, Any]] = {}
        for fact in record["payload"].get("facts", []):
            fact_id = fact.get("id", fact.get("fact_id"))
            if not isinstance(fact_id, str):
                raise GenerationError(f"{subject}: semantic fact missing id")
            member_facts[fact_id] = fact
        facts_by_member.append(member_facts)
    fact_ids = set(facts_by_member[0])
    for member_facts in facts_by_member[1:]:
        if set(member_facts) != fact_ids:
            conflicts.append(
                {
                    "kind": "semantic_fact_set_conflict",
                    "subject": subject,
                    "fact_ids": sorted(fact_ids | set(member_facts)),
                }
            )
    merged_facts = []
    for fact in payload["facts"]:
        fact_id = fact.get("id", fact.get("fact_id"))
        member_facts = [mapping[fact_id] for mapping in facts_by_member if fact_id in mapping]
        claim_hashes = {member_fact.get("claim_sha256") for member_fact in member_facts}
        if len(claim_hashes) != 1:
            conflicts.append(
                {
                    "kind": "fact_claim_conflict",
                    "subject": subject,
                    "fact_id": fact_id,
                    "claim_sha256s": sorted(str(item) for item in claim_hashes),
                }
            )
            continue
        merged_fact = copy.deepcopy(member_facts[0])
        merged_fact["trust"] = merge_trust(
            member_facts,
            subject=f"{subject}#{fact_id}",
            conflicts=conflicts,
        )
        merged_facts.append(merged_fact)
    payload["facts"] = merged_facts
    return payload


def assemble_generation(
    shards: Sequence[ValidatedShard],
    *,
    generation_id: str,
    strict: bool = True,
) -> Generation:
    """Assemble validated shards into a logical generation."""

    if not isinstance(generation_id, str) or not generation_id:
        raise GenerationError("generation_id is required")
    if not shards:
        raise GenerationError("at least one shard is required")
    for shard in shards:
        if not isinstance(shard, ValidatedShard):
            raise GenerationError(
                "assemble_generation requires ValidatedShard inputs; call load_shard/validate_shard first"
            )
    raw_shards = [validated.shard for validated in shards]
    dataset_ids = [shard.dataset_id for shard in raw_shards]
    if len(set(dataset_ids)) != len(dataset_ids):
        raise GenerationError("duplicate dataset_id across shards")
    raw_shards = sorted(raw_shards, key=lambda shard: shard.dataset_id)

    conflicts: list[dict[str, Any]] = []
    grouped: dict[str, list[tuple[str, Mapping[str, Any]]]] = {}
    for shard in raw_shards:
        seen_in_shard: set[str] = set()
        for record in shard.records:
            entity_id = record.get("entity_id")
            if not isinstance(entity_id, str) or not entity_id:
                raise GenerationError(f"{shard.dataset_id}: record without entity_id")
            if entity_id in seen_in_shard:
                raise GenerationError(f"{shard.dataset_id}: duplicate entity_id {entity_id}")
            seen_in_shard.add(entity_id)
            grouped.setdefault(entity_id, []).append((shard.dataset_id, record))

    entities: dict[str, dict[str, Any]] = {}
    shared_count = 0
    build_scoped_count = 0
    for entity_id in sorted(grouped):
        members = grouped[entity_id]
        member_datasets = [dataset_id for dataset_id, _ in members]
        member_records = [record for _, record in members]
        profiles = {(record.get("domain"), record.get("record_kind")) for record in member_records}
        if len(profiles) != 1:
            conflicts.append(
                {
                    "kind": "entity_profile_conflict",
                    "entity_id": entity_id,
                    "dataset_ids": sorted(member_datasets),
                    "profiles": sorted([list(profile) for profile in profiles]),
                }
            )
            continue
        domain, record_kind = next(iter(profiles))
        shared = (domain, record_kind) in SHARED_PROFILES
        member_entries = [
            _member_entry(dataset_id, record)
            for dataset_id, record in members
        ]
        if shared:
            fingerprints = {shared_content_sha256(record) for record in member_records}
            if len(fingerprints) != 1:
                conflicts.append(
                    {
                        "kind": "shared_entity_content_conflict",
                        "entity_id": entity_id,
                        "dataset_ids": sorted(member_datasets),
                        "content_sha256s": sorted(fingerprints),
                    }
                )
                continue
            merged_trust = merge_trust(
                member_records,
                subject=entity_id,
                conflicts=conflicts,
            )
            entry = copy.deepcopy(member_records[0])
            entry.pop("claim_sha256", None)
            entry.pop("record_sha256", None)
            entry.pop("dataset_id", None)
            entry["sharing"] = "shared"
            entry["dataset_ids"] = sorted(member_datasets)
            entry["members"] = sorted(member_entries, key=lambda item: item["dataset_id"])
            entry["content_sha256"] = next(iter(fingerprints))
            applicability_scopes = sorted(
                {canonical_json(record["applicability"]) for record in member_records}
            )
            entry["applicability_scopes"] = [
                json.loads(raw) for raw in applicability_scopes
            ]
            if len(applicability_scopes) == 1:
                entry["applicability"] = member_records[0]["applicability"]
            else:
                entry.pop("applicability", None)
            entry["evidence_refs"] = sorted(
                {
                    ref
                    for record in member_records
                    for ref in record.get("evidence_refs", [])
                }
            )
            entry["trust"] = merged_trust
            entry["attestation_refs"] = _attestation_refs_from_trust(merged_trust)
            if domain == "semantic":
                entry["payload"] = _merge_semantic_fact_trust(
                    member_records,
                    subject=entity_id,
                    conflicts=conflicts,
                )
            # Explicit read-only projection contract: no new claim is created.
            entry["projection"] = {
                "schema": PROJECTION_SCHEMA,
                "is_new_claim": False,
                "claims": [
                    {
                        "dataset_id": member["dataset_id"],
                        "record_id": member["record_id"],
                        "claim_sha256": member["claim_sha256"],
                        "record_sha256": member["record_sha256"],
                        "attestation_refs": member["attestation_refs"],
                        "fact_attestation_refs": member["fact_attestation_refs"],
                    }
                    for member in entry["members"]
                ],
                "attestation_binding": "attestations apply only to the shard claim/fact claim hash they target",
                "scope_resolution": "resolve applicable member claim trust for the consumer context; the merged view is not itself attestable",
            }
            entities[entity_id] = entry
            shared_count += 1
        else:
            if len(members) != 1:
                conflicts.append(
                    {
                        "kind": "duplicate_build_scoped_entity",
                        "entity_id": entity_id,
                        "dataset_ids": sorted(member_datasets),
                    }
                )
                continue
            dataset_id, record = members[0]
            entry = copy.deepcopy(record)
            entry["sharing"] = "build_scoped"
            entry["dataset_ids"] = [dataset_id]
            entry["members"] = sorted(member_entries, key=lambda item: item["dataset_id"])
            entry["content_sha256"] = shared_content_sha256(record)
            entry["projection"] = None
            entities[entity_id] = entry
            build_scoped_count += 1

    # Composite-key alias index: (dataset_id, legacy_id) -> entity_id.
    aliases: dict[tuple[str, str], str] = {}
    alias_index: dict[str, dict[str, str]] = {}
    for shard in raw_shards:
        for alias in shard.compatibility_rows:
            legacy_id = alias.get("legacy_id")
            dataset_id = alias.get("dataset_id")
            target_ref = alias.get("target_ref")
            if not all(isinstance(value, str) and value for value in (legacy_id, dataset_id, target_ref)):
                raise GenerationError(f"{shard.dataset_id}: malformed compatibility row")
            if dataset_id != shard.dataset_id:
                conflicts.append(
                    {
                        "kind": "alias_dataset_mismatch",
                        "dataset_id": dataset_id,
                        "shard_dataset_id": shard.dataset_id,
                        "legacy_id": legacy_id,
                    }
                )
                continue
            if (dataset_id, legacy_id) in aliases:
                conflicts.append(
                    {
                        "kind": "duplicate_composite_alias",
                        "dataset_id": dataset_id,
                        "legacy_id": legacy_id,
                    }
                )
                continue
            if target_ref not in entities:
                conflicts.append(
                    {
                        "kind": "dangling_generation_alias",
                        "dataset_id": dataset_id,
                        "legacy_id": legacy_id,
                        "target_ref": target_ref,
                    }
                )
                continue
            aliases[(dataset_id, legacy_id)] = target_ref
            alias_index.setdefault(legacy_id, {})[dataset_id] = target_ref

    if conflicts and strict:
        raise GenerationConflictError(
            f"generation {generation_id} has {len(conflicts)} conflict(s)",
            conflicts,
        )

    shared_legacy_ids = sum(1 for mapping in alias_index.values() if len(mapping) > 1)
    common_legacy_ids = sum(1 for mapping in alias_index.values() if len(mapping) == len(raw_shards))
    shared_multi = sum(
        1
        for entry in entities.values()
        if entry.get("sharing") == "shared" and len(entry.get("dataset_ids", [])) > 1
    )
    counts = {
        "shards": len(raw_shards),
        "entities_total": len(entities),
        "entities_shared": shared_count,
        "entities_shared_across_shards": shared_multi,
        "entities_shared_single_shard": shared_count - shared_multi,
        "entities_build_scoped": build_scoped_count,
        "aliases_total": len(aliases),
        "legacy_ids_total": len(alias_index),
        "legacy_ids_shared_across_datasets": shared_legacy_ids,
        "legacy_ids_common_all_shards": common_legacy_ids,
        "conflicts": len(conflicts),
    }
    shard_metadata = [
        {
            "dataset_id": shard.dataset_id,
            "manifest_sha256": shard.manifest_sha256,
            "locator": {
                "kind": "sibling_directory",
                "path": shard.directory.name,
            },
            "rulesets": shard.manifest.get("rulesets"),
            "domains": {
                domain: {
                    "kind": info["kind"],
                    "record_count": info["record_count"],
                    "jsonl_sha256": info["jsonl_sha256"],
                    "fpk_sha256": info["fpk_sha256"],
                }
                for domain, info in sorted(shard.manifest["domains"].items())
            },
            "compatibility": shard.manifest.get("compatibility"),
        }
        for shard in raw_shards
    ]
    entity_entries = [entities[entity_id] for entity_id in sorted(entities)]
    alias_entries = [
        {"dataset_id": dataset_id, "legacy_id": legacy_id, "target_ref": aliases[(dataset_id, legacy_id)]}
        for dataset_id, legacy_id in sorted(aliases)
    ]
    manifest: dict[str, Any] = {
        "schema": "fission-kb/generation/1",
        "generation_id": generation_id,
        "projection_schema": PROJECTION_SCHEMA,
        "shards": shard_metadata,
        "counts": counts,
        "conflicts": conflicts,
        "entity_index_sha256": jcs_sha256(entity_entries),
        "alias_index_sha256": jcs_sha256(alias_entries),
    }
    return Generation(
        generation_id=generation_id,
        shards=shard_metadata,
        entities=entities,
        aliases=aliases,
        alias_index=alias_index,
        conflicts=conflicts,
        counts=counts,
        manifest=manifest,
    )


def resolve_legacy_alias(
    generation: Generation,
    legacy_id: str,
    *,
    dataset_id: str,
) -> str:
    """Resolve a legacy id only through the composite (dataset_id, legacy_id) key."""

    if not isinstance(dataset_id, str) or not dataset_id:
        raise GenerationError("dataset_id is required for legacy alias resolution")
    if not isinstance(legacy_id, str) or not legacy_id:
        raise GenerationError("legacy_id is required")
    key = (dataset_id, legacy_id)
    if key not in generation.aliases:
        raise GenerationError(
            f"no legacy alias for dataset_id={dataset_id!r} legacy_id={legacy_id!r}"
        )
    return generation.aliases[key]


def write_generation(generation: Generation, out_dir: Path) -> dict[str, Any]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    entity_entries = [generation.entities[entity_id] for entity_id in sorted(generation.entities)]
    alias_entries = [
        {
            "dataset_id": dataset_id,
            "legacy_id": legacy_id,
            "target_ref": target_ref,
        }
        for (dataset_id, legacy_id), target_ref in sorted(generation.aliases.items())
    ]
    entities_bytes = "".join(canonical_json(entry) + "\n" for entry in entity_entries).encode("utf-8")
    aliases_bytes = "".join(canonical_json(entry) + "\n" for entry in alias_entries).encode("utf-8")
    (out_dir / "generation-entities.jsonl").write_bytes(entities_bytes)
    (out_dir / "generation-aliases.jsonl").write_bytes(aliases_bytes)
    manifest = dict(generation.manifest)
    manifest["files"] = {
        "entities": {
            "path": "generation-entities.jsonl",
            "record_count": len(entity_entries),
            "sha256": _sha256_bytes(entities_bytes),
        },
        "aliases": {
            "path": "generation-aliases.jsonl",
            "record_count": len(alias_entries),
            "sha256": _sha256_bytes(aliases_bytes),
        },
    }
    manifest["counts"]["entities_total"] = len(entity_entries)
    manifest["counts"]["aliases_total"] = len(alias_entries)
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    (out_dir / "generation.json").write_bytes(manifest_bytes)
    return manifest
