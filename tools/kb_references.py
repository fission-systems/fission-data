"""Typed reference closure validation for FKB v2 records.

Checks that typed payload fields resolve to the correct domain and record kind
(for example ``symbol_ref`` -> SymbolDB symbol, ``instance_ref`` -> FunctionDB
instance, ``type_ref`` -> TypeDB structural, ``plan_ref`` -> RuntimeDB plan),
that ``payload.references`` exactly matches the sorted set of all declared
entity references, and that evidence/attestation/trust references close.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping

from kb_common import KBError


class ReferenceError(KBError):
    """A record contains a dangling, mistyped or inconsistent reference."""


# Payload field -> (allowed domain, allowed record kinds).
PAYLOAD_FIELD_RULES: dict[str, tuple[str, set[str]]] = {
    "compiler_ref": ("compiler", {"compiler"}),
    "symbol_ref": ("symbol", {"symbol"}),
    "symbol_refs": ("symbol", {"symbol"}),
    "definition_ref": ("function", {"definition"}),
    "definition_refs": ("function", {"definition"}),
    "instance_ref": ("function", {"instance"}),
    "instance_refs": ("function", {"instance"}),
    "associated_instance_refs": ("function", {"instance"}),
    "type_ref": ("type", {"structural"}),
    "type_refs": ("type", {"structural"}),
    "typelayout_refs": ("type", {"layout"}),
    "plan_ref": ("runtime", {"plan"}),
}
SCALAR_PAYLOAD_FIELDS = {
    "compiler_ref",
    "symbol_ref",
    "definition_ref",
    "instance_ref",
    "type_ref",
    "plan_ref",
}
LIST_PAYLOAD_FIELDS = set(PAYLOAD_FIELD_RULES) - SCALAR_PAYLOAD_FIELDS
PATTERN_TARGET_DOMAINS = {"function", "symbol", "type", "library"}


def _ensure_sorted_unique_strings(value: Any, field: str) -> list[str]:
    if not isinstance(value, (list, tuple)) or any(
        not isinstance(item, str) or not item for item in value
    ):
        raise ReferenceError(f"{field} must be a list of non-empty strings")
    items = list(value)
    if items != sorted(set(items)):
        raise ReferenceError(f"{field} must be sorted and unique")
    return items


def _collect_payload_typed_refs(record: Mapping[str, Any]) -> list[tuple[str, str, set[str]]]:
    """Return (field, ref, allowed domain/kinds) checks from present fields."""

    payload = record.get("payload")
    if not isinstance(payload, Mapping):
        raise ReferenceError("record payload must be an object")
    checks: list[tuple[str, str, set[str]]] = []
    for field, (domain, kinds) in PAYLOAD_FIELD_RULES.items():
        if field not in payload:
            continue
        value = payload[field]
        if field in SCALAR_PAYLOAD_FIELDS:
            if not isinstance(value, str) or not value:
                raise ReferenceError(f"payload.{field} must be a non-empty string")
            refs = [value]
        else:
            refs = _ensure_sorted_unique_strings(value, f"payload.{field}")
        for ref in refs:
            checks.append((f"payload.{field}", ref, {domain}))
            # Allowed kinds checked separately below by encoding in allowed pair.
    return checks


def expected_entity_references(record: Mapping[str, Any]) -> list[str]:
    """Compute the canonical sorted entity reference list for a record."""

    refs: set[str] = set()
    if "library_ref" in record:
        value = record["library_ref"]
        if not isinstance(value, str) or not value:
            raise ReferenceError("library_ref must be a non-empty string")
        refs.add(value)
    applicability = record.get("applicability", {})
    if not isinstance(applicability, Mapping):
        raise ReferenceError("applicability must be an object")
    for ref in _ensure_sorted_unique_strings(
        applicability.get("build_refs", []), "applicability.build_refs"
    ):
        refs.add(ref)
    payload = record.get("payload")
    if not isinstance(payload, Mapping):
        raise ReferenceError("record payload must be an object")
    for _, ref, _ in _collect_payload_typed_refs(record):
        refs.add(ref)
    if record.get("domain") == "pattern" and "targets" in payload:
        for ref in _ensure_sorted_unique_strings(payload["targets"], "payload.targets"):
            refs.add(ref)
    return sorted(refs)


def normalize_references(record: Mapping[str, Any]) -> list[str]:
    """Set payload.references to the canonical typed reference set (mutates)."""

    refs = expected_entity_references(record)
    payload = record.get("payload")
    if not isinstance(payload, dict):
        raise ReferenceError("record payload must be an object")
    payload["references"] = refs
    return refs


def validate_reference_closure(
    records: Iterable[Mapping[str, Any]],
    *,
    evidence_ids: Iterable[str] = (),
    attestation_ids: Iterable[str] = (),
    conflict_ids: Iterable[str] = (),
    extra_known_ids: Iterable[str] = (),
) -> dict[str, int]:
    """Validate typed, domain-aware reference closure and return stats."""

    record_list = list(records)
    index: dict[str, tuple[str, str]] = {}
    for record in record_list:
        entity_id = record.get("entity_id")
        if not isinstance(entity_id, str) or not entity_id:
            raise ReferenceError("record is missing entity_id")
        if entity_id in index:
            raise ReferenceError(f"duplicate entity_id {entity_id}")
        domain = record.get("domain")
        kind = record.get("record_kind")
        if not isinstance(domain, str) or not isinstance(kind, str):
            raise ReferenceError(f"record {entity_id}: missing domain/record_kind")
        index[entity_id] = (domain, kind)
    known_extra = set(extra_known_ids)
    evidence = set(evidence_ids)
    attestations = set(attestation_ids)
    conflicts = set(conflict_ids)
    checked_refs = 0

    for record in record_list:
        entity_id = record["entity_id"]

        def check_typed(field: str, ref: str, domain: str | None, kinds: set[str] | None) -> None:
            nonlocal checked_refs
            checked_refs += 1
            if ref not in index:
                if ref in known_extra:
                    return
                raise ReferenceError(f"record {entity_id}: {field} -> dangling {ref}")
            target_domain, target_kind = index[ref]
            if domain is not None and target_domain != domain:
                raise ReferenceError(
                    f"record {entity_id}: {field} -> {ref} targets {target_domain}, expected {domain}"
                )
            if kinds is not None and target_kind not in kinds:
                raise ReferenceError(
                    f"record {entity_id}: {field} -> {ref} targets kind {target_kind}, expected {sorted(kinds)}"
                )

        if "library_ref" in record:
            check_typed(
                "library_ref", record["library_ref"], "library", {"package", "variant"}
            )
        applicability = record.get("applicability", {})
        if not isinstance(applicability, Mapping):
            raise ReferenceError(f"record {entity_id}: applicability must be an object")
        for ref in _ensure_sorted_unique_strings(
            applicability.get("build_refs", []), f"record {entity_id} applicability.build_refs"
        ):
            check_typed("applicability.build_refs", ref, "compiler", {"build"})

        payload = record.get("payload")
        if not isinstance(payload, Mapping):
            raise ReferenceError(f"record {entity_id}: payload must be an object")
        for field, (domain, kinds) in PAYLOAD_FIELD_RULES.items():
            if field not in payload:
                continue
            value = payload[field]
            if field in SCALAR_PAYLOAD_FIELDS:
                if not isinstance(value, str) or not value:
                    raise ReferenceError(f"record {entity_id}: payload.{field} must be a string")
                check_typed(f"payload.{field}", value, domain, kinds)
            else:
                refs = _ensure_sorted_unique_strings(
                    value, f"record {entity_id} payload.{field}"
                )
                for ref in refs:
                    check_typed(f"payload.{field}", ref, domain, kinds)
        if record.get("domain") == "pattern" and "targets" in payload:
            for ref in _ensure_sorted_unique_strings(
                payload["targets"], f"record {entity_id} payload.targets"
            ):
                check_typed("payload.targets", ref, None, None)
                target_domain = index.get(ref, ("", ""))[0]
                if ref in index and target_domain not in PATTERN_TARGET_DOMAINS:
                    raise ReferenceError(
                        f"record {entity_id}: payload.targets -> {ref} has unsupported domain {target_domain}"
                    )

        if "references" not in payload:
            raise ReferenceError(f"record {entity_id}: payload.references is required")
        references = _ensure_sorted_unique_strings(
            payload["references"], f"record {entity_id} payload.references"
        )
        expected = expected_entity_references(record)
        if references != expected:
            missing = sorted(set(expected) - set(references))
            extra = sorted(set(references) - set(expected))
            raise ReferenceError(
                f"record {entity_id}: payload.references does not match typed references; "
                f"missing={missing} extra={extra}"
            )
        for ref in references:
            check_typed("payload.references", ref, None, None)

        for ref in record.get("evidence_refs", []):
            checked_refs += 1
            if ref not in evidence:
                raise ReferenceError(f"record {entity_id}: dangling evidence reference {ref}")
        for ref in record.get("attestation_refs", []):
            checked_refs += 1
            if ref not in attestations:
                raise ReferenceError(
                    f"record {entity_id}: dangling attestation reference {ref}"
                )
        trust = record.get("trust")
        if isinstance(trust, Mapping):
            for scope in trust.get("scopes", []):
                for ref in scope.get("attestation_refs", []):
                    checked_refs += 1
                    if ref not in attestations:
                        raise ReferenceError(
                            f"record {entity_id}: dangling trust attestation reference {ref}"
                        )
                for ref in scope.get("conflict_refs", []):
                    checked_refs += 1
                    if ref not in conflicts:
                        raise ReferenceError(
                            f"record {entity_id}: dangling conflict reference {ref}"
                        )
        if record.get("domain") == "semantic" and isinstance(payload.get("facts"), list):
            for fact in payload["facts"]:
                if not isinstance(fact, Mapping):
                    continue
                fact_trust = fact.get("trust")
                if isinstance(fact_trust, Mapping):
                    for scope in fact_trust.get("scopes", []):
                        for ref in scope.get("attestation_refs", []):
                            checked_refs += 1
                            if ref not in attestations:
                                raise ReferenceError(
                                    f"record {entity_id}: dangling fact attestation reference {ref}"
                                )
                        for ref in scope.get("conflict_refs", []):
                            checked_refs += 1
                            if ref not in conflicts:
                                raise ReferenceError(
                                    f"record {entity_id}: dangling fact conflict reference {ref}"
                                )
    return {"records": len(record_list), "references": checked_refs}


def validate_legacy_aliases(
    aliases: Iterable[Mapping[str, Any]],
    records: Iterable[Mapping[str, Any]],
) -> dict[str, str]:
    """Validate dataset-scoped compatibility alias rows against v2 records.

    Alias rows have ``legacy_id`` and ``target_ref`` (plus dataset metadata).
    Each legacy id is unique, maps to an existing v2 entity, and agrees with
    any record-level ``legacy_ids`` declaration in both directions.
    """

    record_list = list(records)
    index = {record["entity_id"]: record for record in record_list}
    alias_map: dict[str, str] = {}
    for alias in aliases:
        if not isinstance(alias, Mapping):
            raise ReferenceError("legacy alias row must be an object")
        legacy_id = alias.get("legacy_id")
        target_ref = alias.get("target_ref")
        if not isinstance(legacy_id, str) or not legacy_id:
            raise ReferenceError("legacy alias requires legacy_id")
        if not isinstance(target_ref, str) or not target_ref:
            raise ReferenceError(f"legacy alias {legacy_id}: target_ref required")
        if legacy_id in alias_map:
            raise ReferenceError(f"duplicate legacy alias {legacy_id}")
        if target_ref not in index:
            raise ReferenceError(f"legacy alias {legacy_id}: dangling target_ref {target_ref}")
        alias_map[legacy_id] = target_ref

    reverse_seen: dict[str, str] = {}
    for record in record_list:
        for legacy_id in record.get("legacy_ids", []):
            if legacy_id in reverse_seen:
                raise ReferenceError(f"legacy id {legacy_id} appears on multiple records")
            reverse_seen[legacy_id] = record["entity_id"]
            if alias_map.get(legacy_id) != record["entity_id"]:
                raise ReferenceError(
                    f"legacy id {legacy_id} on {record['entity_id']} is missing or maps elsewhere"
                )
    for legacy_id, target in alias_map.items():
        if legacy_id in reverse_seen and reverse_seen[legacy_id] != target:
            raise ReferenceError(f"legacy alias {legacy_id} target mismatch")
    return alias_map
