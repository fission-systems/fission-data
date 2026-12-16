"""Reference closure validation for FKB v2 records and provenance objects."""

from __future__ import annotations

from typing import Any, Iterable, Mapping

from kb_common import KBError


class ReferenceError(KBError):
    """A record contains a dangling reference."""


def validate_reference_closure(
    records: Iterable[Mapping[str, Any]],
    *,
    evidence_ids: Iterable[str] = (),
    attestation_ids: Iterable[str] = (),
    conflict_ids: Iterable[str] = (),
    extra_known_ids: Iterable[str] = (),
) -> dict[str, int]:
    """Validate all entity/reference ids resolve.

    Returns counts of checked records and references. Payloads declare
    cross-domain entity references in ``payload.references`` plus top-level
    ``library_ref`` and ``applicability.build_refs``. Evidence, attestation and
    trust-scope references are checked against the corresponding provenance
    id sets.
    """

    record_list = list(records)
    entity_ids = {record["entity_id"] for record in record_list}
    known = entity_ids | set(extra_known_ids)
    evidence = set(evidence_ids)
    attestations = set(attestation_ids)
    conflicts = set(conflict_ids)
    checked_refs = 0
    for record in record_list:
        entity_id = record.get("entity_id")
        refs: list[str] = []
        if "library_ref" in record:
            refs.append(record["library_ref"])
        refs.extend(record.get("applicability", {}).get("build_refs", []))
        refs.extend(record.get("payload", {}).get("references", []))
        for ref in refs:
            checked_refs += 1
            if ref not in known:
                raise ReferenceError(
                    f"record {entity_id}: dangling entity reference {ref}"
                )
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
    return {"records": len(record_list), "references": checked_refs}
