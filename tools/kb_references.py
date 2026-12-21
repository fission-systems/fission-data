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
# Pattern matches only nominate candidates. Toolchain-detection patterns may
# target a CompilerDB compiler descriptor, never a specific build.
PATTERN_TARGET_KINDS: dict[str, set[str] | None] = {
    "function": None,
    "symbol": None,
    "type": None,
    "library": None,
    "compiler": {"compiler"},
}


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
                if ref not in index:
                    continue
                target_domain, target_kind = index[ref]
                if target_domain not in PATTERN_TARGET_KINDS:
                    raise ReferenceError(
                        f"record {entity_id}: payload.targets -> {ref} has unsupported domain {target_domain}"
                    )
                allowed_kinds = PATTERN_TARGET_KINDS[target_domain]
                if allowed_kinds is not None and target_kind not in allowed_kinds:
                    raise ReferenceError(
                        f"record {entity_id}: payload.targets -> {ref} has unsupported kind "
                        f"{target_domain}/{target_kind}"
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

    Enforces exact bidirectional agreement between alias rows and record-level
    ``legacy_ids``, matching ``dataset_id``, namespace == legacy ID prefix, and
    only the supported mappings (``function:`` -> ``fnimpl:``, ``type:`` ->
    ``typelayout:``).
    """

    record_list = list(records)
    index = {record["entity_id"]: record for record in record_list}
    if len(index) != len(record_list):
        raise ReferenceError("duplicate entity_id while validating legacy aliases")

    # Allowed legacy namespace -> (target namespace, target domain, target kind).
    namespace_rules = {
        "function": ("fnimpl", "function", "implementation"),
        "type": ("typelayout", "type", "layout"),
    }

    alias_map: dict[str, str] = {}
    alias_namespaces: dict[str, str] = {}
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
        if ":" not in legacy_id:
            raise ReferenceError(f"malformed legacy id {legacy_id}")
        legacy_namespace = legacy_id.split(":", 1)[0]
        if legacy_namespace not in namespace_rules:
            raise ReferenceError(
                f"legacy alias {legacy_id}: unsupported namespace {legacy_namespace!r}"
            )
        alias_namespace = alias.get("namespace")
        if alias_namespace != legacy_namespace:
            raise ReferenceError(
                f"legacy alias {legacy_id}: namespace {alias_namespace!r} does not match ID prefix"
            )
        dataset_id = alias.get("dataset_id")
        if not isinstance(dataset_id, str) or not dataset_id:
            raise ReferenceError(f"legacy alias {legacy_id}: dataset_id required")
        if target_ref not in index:
            raise ReferenceError(f"legacy alias {legacy_id}: dangling target_ref {target_ref}")
        target_record = index[target_ref]
        if target_record.get("dataset_id") != dataset_id:
            raise ReferenceError(
                f"legacy alias {legacy_id}: dataset_id {dataset_id!r} does not match target record"
            )
        expected_prefix, expected_domain, expected_kind = namespace_rules[legacy_namespace]
        if not target_ref.startswith(expected_prefix + ":"):
            raise ReferenceError(
                f"legacy alias {legacy_id}: target_ref must use {expected_prefix}: namespace"
            )
        if target_record.get("domain") != expected_domain or target_record.get(
            "record_kind"
        ) != expected_kind:
            raise ReferenceError(
                f"legacy alias {legacy_id}: target record must be {expected_domain}/{expected_kind}"
            )
        alias_map[legacy_id] = target_ref
        alias_namespaces[legacy_id] = legacy_namespace

    # Record-declared legacy_ids must be unique and exactly equal the alias keys
    # targeting that record in the reverse direction.
    declared_by_record: dict[str, set[str]] = {}
    declared_owner: dict[str, str] = {}
    for record in record_list:
        legacy_ids = record.get("legacy_ids", [])
        if not isinstance(legacy_ids, list) or any(
            not isinstance(item, str) or not item for item in legacy_ids
        ):
            raise ReferenceError(
                f"record {record.get('entity_id')}: legacy_ids must be strings"
            )
        if legacy_ids != sorted(set(legacy_ids)):
            raise ReferenceError(
                f"record {record.get('entity_id')}: legacy_ids must be sorted and unique"
            )
        entity_id = record["entity_id"]
        declared_by_record[entity_id] = set(legacy_ids)
        for legacy_id in legacy_ids:
            if legacy_id in declared_owner:
                raise ReferenceError(
                    f"legacy id {legacy_id} appears on multiple records"
                )
            declared_owner[legacy_id] = entity_id
            if alias_map.get(legacy_id) != entity_id:
                raise ReferenceError(
                    f"legacy id {legacy_id} on {entity_id} is missing from alias table or maps elsewhere"
                )
            if ":" not in legacy_id or legacy_id.split(":", 1)[0] not in namespace_rules:
                raise ReferenceError(f"record {entity_id}: unsupported legacy id namespace {legacy_id}")
            expected_prefix, expected_domain, expected_kind = namespace_rules[
                legacy_id.split(":", 1)[0]
            ]
            if (
                record.get("domain") != expected_domain
                or record.get("record_kind") != expected_kind
                or not entity_id.startswith(expected_prefix + ":")
            ):
                raise ReferenceError(
                    f"record {entity_id}: legacy id {legacy_id} is only valid on {expected_domain}/{expected_kind}"
                )

    aliases_by_target: dict[str, set[str]] = {}
    for legacy_id, target_ref in alias_map.items():
        aliases_by_target.setdefault(target_ref, set()).add(legacy_id)
    all_targets = set(aliases_by_target) | set(declared_by_record)
    for entity_id in all_targets:
        declared = declared_by_record.get(entity_id, set())
        aliased = aliases_by_target.get(entity_id, set())
        if declared != aliased:
            raise ReferenceError(
                f"record {entity_id}: legacy_ids {sorted(declared)} do not exactly match alias table {sorted(aliased)}"
            )
    # Alias keys must equal the union of record-declared legacy IDs.
    if set(alias_map) != set(declared_owner):
        extra = sorted(set(alias_map) - set(declared_owner))
        raise ReferenceError(
            f"alias table contains legacy ids not declared by any record: {extra}"
        )
    return alias_map
