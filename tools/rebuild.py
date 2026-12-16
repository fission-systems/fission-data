#!/usr/bin/env python3
"""Rebuild FPK tables from fetched upstream .fidbf inputs and compare them.

Runs the pinned packer, then requires every output table to match the checked-in
signatures/fid/ file byte for byte and the catalog/manifest.toml metadata.

Usage:
  python3 tools/rebuild.py --inputs DIR --packer PATH --out DIR
"""

from __future__ import annotations

import argparse
import hashlib
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from catalog import load_toml  # noqa: E402
from fpk import FpkError, inspect_fpk  # noqa: E402


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="repository root (default: parent of tools/)",
    )
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--packer", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    root = args.root.resolve()
    inputs = args.inputs.resolve()
    out_dir = args.out.resolve()
    manifest = load_toml(root / "catalog" / "manifest.toml")
    expected_tables = {
        Path(table["path"]).name: table
        for dataset in manifest["dataset"]
        for table in dataset["table"]
    }
    expected_stems = {dataset["id"].split("/", 1)[1] for dataset in manifest["dataset"]}

    input_stems = {path.name.removesuffix(".fidbf") for path in inputs.glob("*.fidbf")}
    errors: list[str] = []
    if input_stems != expected_stems:
        missing = sorted(expected_stems - input_stems)
        extra = sorted(input_stems - expected_stems)
        if missing:
            errors.append(f"missing {len(missing)} inputs, e.g. {missing[:3]}")
        if extra:
            errors.append(f"unexpected {len(extra)} inputs, e.g. {extra[:3]}")
    if errors:
        for error in errors:
            print(f"error: {error}", file=sys.stderr)
        return 1

    out_dir.mkdir(parents=True, exist_ok=True)
    for stale in out_dir.glob("*.fpk"):
        stale.unlink()

    print(f"packing {len(input_stems)} databases with {args.packer}")
    subprocess.run([str(args.packer), str(inputs), str(out_dir)], check=True)

    output_names = {path.name for path in out_dir.glob("*.fpk")}
    missing = sorted(set(expected_tables) - output_names)
    extra = sorted(output_names - set(expected_tables))
    if missing:
        errors.append(f"packer did not produce {len(missing)} tables, e.g. {missing[:3]}")
    if extra:
        errors.append(f"packer produced {len(extra)} unexpected tables, e.g. {extra[:3]}")

    mismatches = 0
    for name, expected in sorted(expected_tables.items()):
        rebuilt = out_dir / name
        committed = root / "signatures" / "fid" / name
        if not rebuilt.is_file():
            continue
        if not committed.is_file():
            errors.append(f"{name}: missing from signatures/fid/")
            continue
        rebuilt_sha = sha256_file(rebuilt)
        if rebuilt_sha != expected["sha256"]:
            errors.append(
                f"{name}: rebuilt sha256 {rebuilt_sha}, manifest pins {expected['sha256']}"
            )
            mismatches += 1
        committed_sha = sha256_file(committed)
        if rebuilt_sha != committed_sha:
            errors.append(
                f"{name}: rebuilt sha256 {rebuilt_sha}, committed {committed_sha}"
            )
            mismatches += 1
        if rebuilt_sha == committed_sha:
            try:
                info = inspect_fpk(rebuilt)
            except FpkError as exc:
                errors.append(f"{name}: rebuilt table invalid: {exc}")
                continue
            if (
                info.file_bytes != expected["bytes"]
                or info.record_count != expected["records"]
                or info.payload_sha256 != expected["payload_sha256"]
            ):
                errors.append(f"{name}: rebuilt metadata does not match manifest")

    if errors:
        for error in errors:
            print(f"error: {error}", file=sys.stderr)
        print(f"\n{len(errors)} rebuild error(s)", file=sys.stderr)
        return 1

    print(
        f"ok: {len(expected_tables)} tables rebuilt from "
        f"{len(input_stems)} upstream inputs are byte-identical"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
