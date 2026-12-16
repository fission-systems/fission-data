#!/usr/bin/env python3
"""Regenerate catalog/manifest.toml from the packs and provenance records."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from catalog import build_manifest, load_toml, render_manifest  # noqa: E402


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    provenance = load_toml(root / "catalog" / "provenance.toml")
    document = build_manifest(root, provenance["provenance"])
    output = root / "catalog" / "manifest.toml"
    output.write_text(render_manifest(document), encoding="utf-8")
    print(
        f"wrote {output.relative_to(root)}: "
        f"{len(document['dataset'])} datasets, "
        f"{sum(len(d['table']) for d in document['dataset'])} tables"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
