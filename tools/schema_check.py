#!/usr/bin/env python3
"""Validate catalog TOML documents against the public JSON Schemas.

The repository intentionally has no third-party Python dependencies. This is a
small validator for the JSON Schema 2020-12 subset used by schemas/*.json
(objects, arrays, strings, integers, required/additionalProperties, enum,
const, pattern, minimum/minLength/minItems, oneOf, local $ref, and basic uri
format checks). It fails loudly on schema keywords it does not implement so a
new schema feature cannot be silently ignored.

Usage:
  python3 tools/schema_check.py [--root DIR]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

from catalog import load_toml

SCHEMA_TARGETS = {
    "catalog/manifest.toml": "schemas/manifest.schema.json",
    "catalog/functions.toml": "schemas/functions.schema.json",
    "catalog/types.toml": "schemas/types.schema.json",
    "catalog/semantics.toml": "schemas/semantics.schema.json",
    "catalog/provenance.toml": "schemas/provenance.schema.json",
    "catalog/licenses.toml": "schemas/license.schema.json",
    "catalog/sources.toml": "schemas/sources.schema.json",
}

SUPPORTED_KEYWORDS = {
    "$schema",
    "$id",
    "$defs",
    "$ref",
    "title",
    "description",
    "type",
    "properties",
    "required",
    "additionalProperties",
    "items",
    "minItems",
    "minLength",
    "minimum",
    "pattern",
    "enum",
    "const",
    "oneOf",
    "format",
}


def _json_type_matches(value: Any, expected: str) -> bool:
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "null":
        return value is None
    raise ValueError(f"unsupported type {expected!r}")


def _resolve_ref(ref: str, root_schema: dict) -> dict:
    if not ref.startswith("#/"):
        raise ValueError(f"only local $ref is supported, got {ref!r}")
    target: Any = root_schema
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(target, dict) or part not in target:
            raise ValueError(f"unresolved $ref {ref!r}")
        target = target[part]
    if not isinstance(target, dict):
        raise ValueError(f"$ref {ref!r} does not point to a schema object")
    return target


def validate(
    value: Any, schema: dict, root_schema: dict | None = None, path: str = "$"
) -> list[str]:
    if root_schema is None:
        root_schema = schema
    unknown = set(schema) - SUPPORTED_KEYWORDS
    if unknown:
        raise ValueError(f"unsupported JSON Schema keyword(s) at {path}: {sorted(unknown)}")
    if "$ref" in schema:
        return validate(value, _resolve_ref(schema["$ref"], root_schema), root_schema, path)

    errors: list[str] = []
    if "const" in schema and value != schema["const"]:
        errors.append(f"{path}: expected {schema['const']!r}, got {value!r}")
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: value {value!r} is not one of {schema['enum']!r}")
    if "oneOf" in schema:
        branches = schema["oneOf"]
        matches = 0
        branch_errors: list[list[str]] = []
        for branch in branches:
            branch_result = validate(value, branch, root_schema, path)
            if branch_result:
                branch_errors.append(branch_result)
            else:
                matches += 1
        if matches != 1:
            detail = "; ".join(error[0] for error in branch_errors[:2])
            errors.append(
                f"{path}: value matches {matches} oneOf branches (detail: {detail})"
            )
    if "type" in schema:
        expected = schema["type"]
        types = [expected] if isinstance(expected, str) else expected
        if not any(_json_type_matches(value, item) for item in types):
            errors.append(f"{path}: expected type {types!r}, got {type(value).__name__}")
            return errors

    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            errors.append(f"{path}: shorter than {schema['minLength']} characters")
        if "pattern" in schema and re.search(schema["pattern"], value) is None:
            errors.append(f"{path}: {value!r} does not match pattern {schema['pattern']!r}")
        if schema.get("format") == "uri" and "://" not in value:
            errors.append(f"{path}: {value!r} is not a URI")

    if isinstance(value, int) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path}: {value} is below minimum {schema['minimum']}")

    if isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            errors.append(f"{path}: fewer than {schema['minItems']} items")
        if "items" in schema:
            for index, item in enumerate(value):
                errors.extend(validate(item, schema["items"], root_schema, f"{path}[{index}]"))

    if isinstance(value, dict):
        for key in schema.get("required", []):
            if key not in value:
                errors.append(f"{path}: missing required field {key!r}")
        properties = schema.get("properties", {})
        additional = schema.get("additionalProperties", True)
        for key, item in value.items():
            item_path = f"{path}.{key}"
            if key in properties:
                errors.extend(validate(item, properties[key], root_schema, item_path))
            elif additional is False:
                errors.append(f"{path}: unexpected field {key!r}")
            elif isinstance(additional, dict):
                errors.extend(validate(item, additional, root_schema, item_path))
    return errors


def validate_document(root: Path, document_path: str) -> list[str]:
    schema_path = SCHEMA_TARGETS[document_path]
    document = load_toml(root / document_path)
    schema = json.loads((root / schema_path).read_text(encoding="utf-8"))
    return validate(document, schema)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="repository root (default: parent of tools/)",
    )
    args = parser.parse_args()
    root = args.root.resolve()
    errors: list[str] = []
    for document_path in SCHEMA_TARGETS:
        for error in validate_document(root, document_path):
            errors.append(f"{document_path}: {error}")
    if errors:
        for error in errors:
            print(f"error: {error}", file=sys.stderr)
        print(f"\n{len(errors)} schema validation error(s)", file=sys.stderr)
        return 1
    print(f"ok: {len(SCHEMA_TARGETS)} catalog documents match their JSON Schemas")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
