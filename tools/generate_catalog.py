#!/usr/bin/env python3
"""Regenerate catalog/manifest.toml, functions.toml, types.toml and semantics.toml."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from catalog import (  # noqa: E402
    build_function_catalog,
    build_manifest,
    build_semantic_catalog,
    build_type_catalog,
    load_toml,
    render_function_catalog,
    render_manifest,
    render_semantic_catalog,
    render_type_catalog,
)


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    provenance = load_toml(root / "catalog" / "provenance.toml")
    provenance_by_id = {
        record["id"]: record for record in provenance["provenance"]
    }
    sources = load_toml(root / "catalog" / "sources.toml")

    document = build_manifest(root, provenance["provenance"])
    manifest_path = root / "catalog" / "manifest.toml"
    manifest_path.write_text(render_manifest(document), encoding="utf-8")

    functions = build_function_catalog(root, sources, provenance_by_id)
    functions_path = root / "catalog" / "functions.toml"
    functions_path.write_text(render_function_catalog(functions), encoding="utf-8")

    print(
        f"wrote {manifest_path.relative_to(root)}: "
        f"{len(document['dataset'])} datasets, "
        f"{sum(len(d['table']) for d in document['dataset'])} tables"
    )
    print(
        f"wrote {functions_path.relative_to(root)}: "
        f"{len(functions['dataset'])} FunctionDB datasets, "
        f"{sum(d['jsonl_records'] for d in functions['dataset'])} JSONL records"
    )

    types = build_type_catalog(root, sources, provenance_by_id)
    types_path = root / "catalog" / "types.toml"
    types_path.write_text(render_type_catalog(types), encoding="utf-8")
    print(
        f"wrote {types_path.relative_to(root)}: "
        f"{len(types['dataset'])} TypeDB datasets, "
        f"{sum(d['jsonl_records'] for d in types['dataset'])} JSONL records"
    )

    if sources.get("semantic_build"):
        semantics = build_semantic_catalog(root, sources, provenance_by_id)
        semantics_path = root / "catalog" / "semantics.toml"
        semantics_path.write_text(render_semantic_catalog(semantics), encoding="utf-8")
        print(
            f"wrote {semantics_path.relative_to(root)}: "
            f"{len(semantics['dataset'])} SemanticDB datasets, "
            f"{sum(d['jsonl_records'] for d in semantics['dataset'])} JSONL records"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
