"""Canonical FPK2 index key extractors for FKB v2 domain rows.

These are production implementations of the extractor contract used by
``kb_registry.validate_fpk2_semantics``. They derive index keys only from the
canonical JSON row content (never from out-of-band state), so FPK2 tables can be
validated independently of how they were built.
"""

from __future__ import annotations

import json
from typing import Any, Callable

RowExtractor = Callable[[int, str], Any]


def _unique(values: list[str]) -> list[str]:
    """Canonical multi-key index values: unique per row, deterministic order."""

    return sorted(set(values))


def _first_build(record: dict[str, Any]) -> str | None:
    refs = record.get("applicability", {}).get("build_refs", [])
    if not refs:
        return None
    if len(refs) != 1:
        raise ValueError("single-valued build_ref index found multiple build_refs")
    return refs[0]


def extractors_for_kind(kind: int) -> dict[str, RowExtractor]:
    def load(text: str) -> dict[str, Any]:
        return json.loads(text)

    if kind == 20:
        def size(ordinal: int, text: str):
            payload = load(text)["payload"]
            return str(payload["size"]) if "size" in payload else None

        return {
            "primary": lambda o, t: load(t)["entity_id"],
            "code_sha256": lambda o, t: load(t)["payload"].get("code_sha256"),
            "normalized_code_sha256": lambda o, t: load(t)["payload"].get("normalized_code_sha256"),
            "size": size,
            "symbol": lambda o, t: load(t)["payload"].get("symbol_ref"),
            "build_ref": lambda o, t: _first_build(load(t)),
            "instance_ref": lambda o, t: load(t)["payload"].get("instance_ref"),
        }
    if kind == 21:
        return {
            "primary": lambda o, t: load(t)["entity_id"],
            "typelayout": lambda o, t: _unique(load(t)["payload"].get("typelayout_refs", [])),
            "name": lambda o, t: _unique(load(t)["payload"].get("names", [])),
            "symbol": lambda o, t: _unique(load(t)["payload"].get("symbol_refs", [])),
        }
    if kind == 22:
        return {
            "entity": lambda o, t: load(t)["entity_id"],
            "fact": lambda o, t: _unique([fact["id"] for fact in load(t)["payload"].get("facts", [])]),
            "predicate": lambda o, t: _unique([fact["predicate"] for fact in load(t)["payload"].get("facts", [])]),
            "trust_scope": lambda o, t: _unique(
                [scope["scope_id"] for scope in load(t)["trust"]["scopes"]]
                + [
                    scope["scope_id"]
                    for fact in load(t)["payload"].get("facts", [])
                    if isinstance(fact, dict)
                    for scope in fact.get("trust", {}).get("scopes", [])
                ]
            ),
        }
    if kind == 23:
        return {
            "primary": lambda o, t: load(t)["entity_id"],
            "mangled": lambda o, t: load(t)["payload"].get("mangled"),
            "definition": lambda o, t: _unique(load(t)["payload"].get("definition_refs", [])),
            "instance": lambda o, t: _unique(load(t)["payload"].get("instance_refs", [])),
            "scope": lambda o, t: load(t)["payload"].get("linkage_scope"),
        }
    if kind == 24:
        return {
            "primary": lambda o, t: load(t)["entity_id"],
            "name_version": lambda o, t: f'{load(t)["payload"]["name"]}:{load(t)["payload"]["version"]}',
            "component": lambda o, t: _unique(load(t)["payload"].get("components", [])),
        }
    if kind == 25:
        def is_build(record):
            return record["record_kind"] == "build"

        return {
            "primary": lambda o, t: load(t)["entity_id"],
            "compiler": lambda o, t: load(t)["payload"].get("compiler_ref"),
            "build": lambda o, t: load(t)["entity_id"] if is_build(load(t)) else None,
            "library": lambda o, t: load(t).get("library_ref") if is_build(load(t)) else None,
        }
    if kind == 26:
        return {
            "evidence": lambda o, t: load(t)["id"] if load(t)["id"].startswith("evidence:") else None,
            "attestation": lambda o, t: load(t)["id"] if load(t)["id"].startswith("attestation:") else None,
            "claim_target": lambda o, t: load(t).get("target_claim_sha256"),
        }
    if kind == 27:
        return {
            "primary": lambda o, t: load(t)["entity_id"],
            "scenario": lambda o, t: load(t)["payload"].get("scenario_id"),
            "build": lambda o, t: _first_build(load(t)),
            "contract": lambda o, t: load(t)["payload"].get("contract_id"),
        }
    if kind == 28:
        return {
            "primary": lambda o, t: load(t)["entity_id"],
            "kind": lambda o, t: load(t)["payload"].get("pattern_kind"),
            "target": lambda o, t: _unique(load(t)["payload"].get("targets", [])),
        }
    if kind == 29:
        return {
            "legacy_id": lambda o, t: load(t).get("legacy_id"),
        }
    raise ValueError(f"no canonical index extractors for kind {kind}")
