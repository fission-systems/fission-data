#!/usr/bin/env python3
"""Shared TypeDB constants and canonical hashes.

Used by both the DWARF builder and tools/validate.py so structural and layout
hashes cannot drift between producer and validator.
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
        item = {"name": field.get("name", ""), "type": field.get("type", "")}
        if field.get("bit_size") is not None:
            item["bit_size"] = field["bit_size"]
        fields.append(item)
    return {
        "kind": record.get("kind"),
        "fields": fields,
        "enumerators": record.get("enumerators", []),
        "underlying_type": record.get("underlying_type"),
        "return_type": record.get("return_type"),
        "parameters": [
            {"name": item.get("name", ""), "type": item.get("type", "")}
            for item in record.get("parameters", [])
        ],
        "variadic": record.get("variadic", False),
    }


def layout_payload(record: dict) -> dict:
    fields = []
    for field in record.get("fields", []):
        item = {
            "offset": field.get("offset", 0),
            "size": field.get("size", 0),
        }
        if field.get("bit_offset") is not None:
            item["bit_offset"] = field["bit_offset"]
        if field.get("bit_size") is not None:
            item["bit_size"] = field["bit_size"]
        fields.append(item)
    return {
        "kind": record.get("kind"),
        "layout": record.get("layout", {"size": 0, "alignment": 0}),
        "fields": fields,
    }


def compute_hashes(record: dict) -> tuple[str, str]:
    return (
        _hash_payload(structural_payload(record)),
        _hash_payload(layout_payload(record)),
    )
