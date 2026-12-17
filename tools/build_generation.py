#!/usr/bin/env python3
"""Assemble FKB dataset variants into a logical generation manifest/index."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from kb_generation import assemble_generation, load_shard, write_generation  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--version-root",
        type=Path,
        default=ROOT / "datasets" / "fkb" / "zlib" / "1.3.1" / "linux-x86_64-gcc-13.3.0",
    )
    parser.add_argument(
        "--generation-id",
        default="phase1/zlib/1.3.1/linux-x86_64-gcc-13.3.0",
    )
    args = parser.parse_args()
    shard_dirs = sorted(
        path.parent
        for path in args.version_root.glob("*/dataset.json")
    )
    shards = [load_shard(directory) for directory in shard_dirs]
    generation = assemble_generation(shards, generation_id=args.generation_id)
    manifest = write_generation(generation, args.version_root)
    counts = manifest["counts"]
    print(
        f"assembled {manifest['generation_id']}: shards={counts['shards']} "
        f"entities={counts['entities_total']} (shared={counts['entities_shared']} "
        f"build_scoped={counts['entities_build_scoped']}) aliases={counts['aliases_total']} "
        f"shared_legacy_ids={counts['legacy_ids_shared_across_datasets']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
