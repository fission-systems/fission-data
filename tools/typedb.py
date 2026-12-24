#!/usr/bin/env python3
"""Shared TypeDB constants and canonical hashes.

Used by the DWARF builder. The validator (rust/fission-data) computes the same
hashes and rejects records that disagree, so a change has to be made in both.

`structural_sha256` hashes a canonicalized definition structure: member names
and source type spellings are excluded, typedef aliases are expanded by the
builder into `canonical_type`, and named aggregate references remain
qualified-name references. `layout_sha256` hashes ABI layout size/alignment
and member offsets/sizes plus canonical member types. It is a canonical
definition comparison hash, not a complete nominal/recursive type-equivalence
decision procedure.
"""

from __future__ import annotations

import hashlib
import json

TYPE_FPK_KIND = 21
TYPE_KINDS = ("struct", "union", "enum", "typedef", "prototype")


def canonical_json(value: object) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )


def _hash_payload(payload: object) -> str:
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def structural_payload(record: dict) -> dict:
    fields = []
    for field in record.get("fields", []):
        item = {"canonical_type": field.get("canonical_type", "")}
        if field.get("bit_size") is not None:
            item["bit_size"] = field["bit_size"]
        fields.append(item)
    return {
        "kind": record.get("kind"),
        "fields": fields,
        "enumerator_values": sorted(
            item.get("value", 0) for item in record.get("enumerators", [])
        ),
        "underlying_type_canonical": record.get("underlying_type_canonical"),
        "return_type_canonical": record.get("return_type_canonical"),
        "parameter_canonical_types": [
            item.get("canonical_type", "") for item in record.get("parameters", [])
        ],
        "variadic": record.get("variadic", False),
    }


def layout_payload(record: dict) -> dict:
    layout = record.get("layout", {})
    fields = []
    for field in record.get("fields", []):
        item = {
            "offset": field.get("offset", 0),
            "size": field.get("size", 0),
            "canonical_type": field.get("canonical_type", ""),
        }
        if field.get("bit_offset") is not None:
            item["bit_offset"] = field["bit_offset"]
        if field.get("bit_size") is not None:
            item["bit_size"] = field["bit_size"]
        fields.append(item)
    return {
        "kind": record.get("kind"),
        "layout": {
            "size": layout.get("size", 0),
            "alignment": layout.get("alignment", 0),
        },
        "fields": fields,
    }


def compute_hashes(record: dict) -> tuple[str, str]:
    return (
        _hash_payload(structural_payload(record)),
        _hash_payload(layout_payload(record)),
    )
