#!/usr/bin/env python3
"""Validate fission-data catalogs, checksums, and FPK packs.

Usage:
  python3 tools/validate.py [--root DIR] [--release]

--release additionally enforces the redistribution policy: every shipped
dataset must have verified provenance and a resolved license, and the full
license text for every shipped license must be included in NOTICE (the only
license-bearing archive member accepted by Fission's resource installer).
"""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from catalog import (  # noqa: E402
    SCHEMA_VERSION,
    TABLE_ROLES,
    build_manifest,
    load_toml,
)
from fpk import FpkError, inspect_fpk  # noqa: E402
from schema_check import validate_document  # noqa: E402

PROVENANCE_STATUSES = {"verified", "identified", "unknown"}
LICENSE_STATUSES = {"verified", "unverified"}
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _parse_sums(path: Path, errors: list[str]) -> dict[str, str]:
    sums: dict[str, str] = {}
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        if len(line) < 67 or line[64:66] != "  ":
            errors.append(f"{path.name}:{lineno}: malformed checksum line")
            continue
        digest, name = line[:64], line[66:]
        if any(c not in "0123456789abcdef" for c in digest):
            errors.append(f"{path.name}:{lineno}: malformed sha256 {digest!r}")
            continue
        if name in sums:
            errors.append(f"{path.name}:{lineno}: duplicate entry for {name}")
            continue
        sums[name] = digest
    return sums


def _check_schema(root: Path, document_path: str, errors: list[str]) -> None:
    try:
        for error in validate_document(root, document_path):
            errors.append(f"{document_path}: schema: {error}")
    except (OSError, ValueError) as exc:
        errors.append(f"{document_path}: schema validation failed: {exc}")


def _validate_licenses(root: Path, errors: list[str]) -> dict[str, dict]:
    path = root / "catalog" / "licenses.toml"
    if not path.exists():
        errors.append("missing catalog/licenses.toml")
        return {}
    _check_schema(root, "catalog/licenses.toml", errors)
    document = load_toml(path)
    if document.get("schema_version") != SCHEMA_VERSION:
        errors.append("catalog/licenses.toml: unsupported schema_version")
    licenses: dict[str, dict] = {}
    for record in document.get("license", []):
        license_id = record.get("id")
        if not license_id:
            errors.append("catalog/licenses.toml: record without id")
            continue
        if license_id in licenses:
            errors.append(f"catalog/licenses.toml: duplicate id {license_id}")
        licenses[license_id] = record
        if record.get("spdx") != license_id:
            errors.append(
                f"catalog/licenses.toml: {license_id}: spdx {record.get('spdx')!r} "
                f"does not match id"
            )
        if record.get("status") not in LICENSE_STATUSES:
            errors.append(
                f"catalog/licenses.toml: {license_id}: invalid status "
                f"{record.get('status')!r}"
            )
        text = record.get("text")
        if text is not None and not (root / text).is_file():
            errors.append(
                f"catalog/licenses.toml: {license_id}: missing license text {text}"
            )
    return licenses


def _validate_provenance(
    root: Path, licenses: dict[str, dict], errors: list[str]
) -> dict[str, dict]:
    path = root / "catalog" / "provenance.toml"
    if not path.exists():
        errors.append("missing catalog/provenance.toml")
        return {}
    _check_schema(root, "catalog/provenance.toml", errors)
    document = load_toml(path)
    if document.get("schema_version") != SCHEMA_VERSION:
        errors.append("catalog/provenance.toml: unsupported schema_version")
    records: dict[str, dict] = {}
    for record in document.get("provenance", []):
        provenance_id = record.get("id")
        if not provenance_id:
            errors.append("catalog/provenance.toml: record without id")
            continue
        if provenance_id in records:
            errors.append(f"catalog/provenance.toml: duplicate id {provenance_id}")
        records[provenance_id] = record
        if record.get("status") not in PROVENANCE_STATUSES:
            errors.append(
                f"catalog/provenance.toml: {provenance_id}: invalid status "
                f"{record.get('status')!r}"
            )
        license_id = record.get("license")
        if license_id not in licenses:
            errors.append(
                f"catalog/provenance.toml: {provenance_id}: unknown license "
                f"{license_id!r}"
            )
        matches = record.get("matches")
        if not isinstance(matches, list) or not matches:
            errors.append(
                f"catalog/provenance.toml: {provenance_id}: matches must be a non-empty list"
            )
        for source in record.get("source_files", []):
            if not (root / source).is_file():
                errors.append(
                    f"catalog/provenance.toml: {provenance_id}: missing source file {source}"
                )
    return records


def _validate_sums(root: Path, errors: list[str]) -> dict[str, str]:
    path = root / "SHA256SUMS.fid"
    if not path.exists():
        errors.append("missing SHA256SUMS.fid")
        return {}
    sums = _parse_sums(path, errors)
    fid_dir = root / "signatures" / "fid"
    disk_files = {p.name for p in fid_dir.glob("*.fpk")} if fid_dir.is_dir() else set()
    for name, expected in sums.items():
        target = fid_dir / name
        if not target.is_file():
            errors.append(f"SHA256SUMS.fid lists missing file signatures/fid/{name}")
            continue
        actual = _sha256_file(target)
        if actual != expected:
            errors.append(
                f"signatures/fid/{name}: sha256 {actual}, SHA256SUMS.fid pins {expected}"
            )
    for name in sorted(disk_files - set(sums)):
        errors.append(f"signatures/fid/{name}: not listed in SHA256SUMS.fid")
    return {f"signatures/fid/{name}": digest for name, digest in sums.items()}


def _validate_manifest(
    root: Path,
    manifest: dict,
    provenance_records: dict[str, dict],
    licenses: dict[str, dict],
    errors: list[str],
) -> list[dict]:
    if manifest.get("schema_version") != SCHEMA_VERSION:
        errors.append("catalog/manifest.toml: unsupported schema_version")
    datasets = manifest.get("dataset", [])
    seen_ids: set[str] = set()
    seen_paths: set[str] = set()
    for dataset in datasets:
        dataset_id = dataset.get("id", "<missing id>")
        if dataset_id in seen_ids:
            errors.append(f"catalog/manifest.toml: duplicate dataset id {dataset_id}")
        seen_ids.add(dataset_id)

        if dataset.get("kind") != "fission.fid":
            errors.append(f"catalog/manifest.toml: {dataset_id}: unsupported kind")
        if dataset.get("format") != "fpk":
            errors.append(f"catalog/manifest.toml: {dataset_id}: unsupported format")
        provenance_id = dataset.get("provenance")
        provenance = provenance_records.get(provenance_id)
        if provenance is None:
            errors.append(
                f"catalog/manifest.toml: {dataset_id}: unknown provenance {provenance_id!r}"
            )
        else:
            license_id = provenance.get("license")
            if dataset.get("license") != license_id:
                errors.append(
                    f"catalog/manifest.toml: {dataset_id}: license "
                    f"{dataset.get('license')!r} does not match provenance {license_id!r}"
                )
            if license_id not in licenses:
                errors.append(
                    f"catalog/manifest.toml: {dataset_id}: license {license_id!r} "
                    f"not defined in catalog/licenses.toml"
                )

        tables = dataset.get("table", [])
        roles = {table.get("role") for table in tables}
        if roles != set(TABLE_ROLES):
            errors.append(
                f"catalog/manifest.toml: {dataset_id}: roles {sorted(roles)} "
                f"do not cover {sorted(TABLE_ROLES)}"
            )
        if len(tables) != len(TABLE_ROLES):
            errors.append(
                f"catalog/manifest.toml: {dataset_id}: expected {len(TABLE_ROLES)} "
                f"tables, found {len(tables)}"
            )
        for table in tables:
            rel_path = table.get("path", "")
            if rel_path in seen_paths:
                errors.append(
                    f"catalog/manifest.toml: duplicate table path {rel_path}"
                )
            seen_paths.add(rel_path)
            path = root / rel_path
            if not path.is_file():
                errors.append(
                    f"catalog/manifest.toml: {dataset_id}: missing table {rel_path}"
                )
                continue
            try:
                info = inspect_fpk(path)
            except FpkError as exc:
                errors.append(f"{rel_path}: {exc}")
                continue
            expected_fields = {
                "fp_kind": info.kind,
                "codec": info.codec,
                "bytes": info.file_bytes,
                "records": info.record_count,
                "sha256": info.file_sha256,
                "payload_sha256": info.payload_sha256,
            }
            for field, expected in expected_fields.items():
                if table.get(field) != expected:
                    errors.append(
                        f"catalog/manifest.toml: {dataset_id}: {rel_path} "
                        f"{field} is {table.get(field)!r}, expected {expected!r}"
                    )

    # The manifest must be exactly reproducible from the files and provenance.
    try:
        expected = build_manifest(root, list(provenance_records.values()))
    except (OSError, ValueError, FpkError) as exc:
        errors.append(f"cannot rebuild catalog manifest: {exc}")
    else:
        if manifest != expected:
            errors.append(
                "catalog/manifest.toml is out of date with the packs or provenance; "
                "run `python3 tools/generate_catalog.py`"
            )
    return datasets


def _validate_sources(
    root: Path,
    provenance_records: dict[str, dict],
    datasets: list[dict],
    errors: list[str],
) -> None:
    path = root / "catalog" / "sources.toml"
    if not path.exists():
        errors.append("missing catalog/sources.toml")
        return
    _check_schema(root, "catalog/sources.toml", errors)
    document = load_toml(path)
    if document.get("schema_version") != SCHEMA_VERSION:
        errors.append("catalog/sources.toml: unsupported schema_version")

    toolchain = document.get("toolchain", {})
    if not toolchain.get("fission_repository"):
        errors.append("catalog/sources.toml: missing toolchain.fission_repository")
    if not COMMIT_RE.match(toolchain.get("fission_commit", "")):
        errors.append("catalog/sources.toml: toolchain.fission_commit is not a 40-hex commit")
    for field in ("fission_crate", "packer_binary", "rust_version"):
        if not toolchain.get(field):
            errors.append(f"catalog/sources.toml: missing toolchain.{field}")

    sources: dict[str, dict] = {}
    for source in document.get("source", []):
        source_id = source.get("id")
        if not source_id:
            errors.append("catalog/sources.toml: source without id")
            continue
        if source_id in sources:
            errors.append(f"catalog/sources.toml: duplicate source id {source_id}")
        sources[source_id] = source
        if source_id not in provenance_records:
            errors.append(
                f"catalog/sources.toml: {source_id}: no matching provenance record"
            )
        if not source.get("repository"):
            errors.append(f"catalog/sources.toml: {source_id}: missing repository")
        if not source.get("revision"):
            errors.append(f"catalog/sources.toml: {source_id}: missing revision")
        if not COMMIT_RE.match(source.get("commit", "")):
            errors.append(f"catalog/sources.toml: {source_id}: commit is not 40-hex")
        kind = source.get("kind")
        if kind == "raw-files":
            template = source.get("url_template", "")
            if "{commit}" not in template or "{path}" not in template:
                errors.append(
                    f"catalog/sources.toml: {source_id}: url_template needs "
                    "{commit} and {path}"
                )
        elif kind == "release-zip":
            for field in ("archive_url", "archive_root"):
                if not source.get(field):
                    errors.append(
                        f"catalog/sources.toml: {source_id}: missing {field}"
                    )
            if not SHA256_RE.match(source.get("archive_sha256", "")):
                errors.append(
                    f"catalog/sources.toml: {source_id}: archive_sha256 is not 64-hex"
                )
            if not isinstance(source.get("archive_bytes"), int) or source["archive_bytes"] <= 0:
                errors.append(
                    f"catalog/sources.toml: {source_id}: invalid archive_bytes"
                )
        else:
            errors.append(
                f"catalog/sources.toml: {source_id}: unsupported kind {kind!r}"
            )

    for provenance_id in provenance_records:
        if provenance_id not in sources:
            errors.append(
                f"catalog/sources.toml: missing source for provenance {provenance_id}"
            )

    dataset_map = {dataset.get("id"): dataset for dataset in datasets}
    seen_datasets: set[str] = set()
    seen_paths: set[tuple[str, str]] = set()
    for item in document.get("input", []):
        dataset_id = item.get("dataset")
        source_id = item.get("source")
        if dataset_id in seen_datasets:
            errors.append(f"catalog/sources.toml: duplicate input for {dataset_id}")
        seen_datasets.add(dataset_id)
        dataset = dataset_map.get(dataset_id)
        if dataset is None:
            errors.append(
                f"catalog/sources.toml: input for unknown dataset {dataset_id!r}"
            )
        elif dataset.get("provenance") != source_id:
            errors.append(
                f"catalog/sources.toml: {dataset_id}: source {source_id!r} does not "
                f"match manifest provenance {dataset.get('provenance')!r}"
            )
        if source_id not in sources:
            errors.append(
                f"catalog/sources.toml: {dataset_id}: unknown source {source_id!r}"
            )
        source_path = item.get("path")
        if not isinstance(source_path, str) or not source_path:
            errors.append(f"catalog/sources.toml: {dataset_id}: missing path")
        elif (source_id, source_path) in seen_paths:
            errors.append(
                f"catalog/sources.toml: duplicate input path {source_path}"
            )
        else:
            seen_paths.add((source_id, source_path))
        if not SHA256_RE.match(item.get("sha256", "")):
            errors.append(
                f"catalog/sources.toml: {dataset_id}: sha256 is not 64-hex"
            )
        if not isinstance(item.get("bytes"), int) or item["bytes"] <= 0:
            errors.append(f"catalog/sources.toml: {dataset_id}: invalid bytes")

    for dataset_id in sorted(set(dataset_map) - seen_datasets):
        errors.append(
            f"catalog/sources.toml: no pinned input for dataset {dataset_id}"
        )


def _validate_release_license_texts(
    root: Path,
    provenance_records: dict[str, dict],
    licenses: dict[str, dict],
    datasets: list[dict],
    errors: list[str],
) -> None:
    notice_path = root / "NOTICE"
    if not notice_path.is_file():
        errors.append("release policy: missing NOTICE (license-bearing archive member)")
        return
    notice = notice_path.read_text(encoding="utf-8")
    used_licenses = sorted(
        {
            provenance_records.get(dataset.get("provenance"), {}).get("license")
            for dataset in datasets
            if provenance_records.get(dataset.get("provenance"), {}).get("license")
        }
    )
    for license_id in used_licenses:
        record = licenses.get(license_id, {})
        text_rel = record.get("text")
        if not text_rel:
            errors.append(
                f"release policy: license {license_id} has no text path for archive distribution"
            )
            continue
        text_path = root / text_rel
        if not text_path.is_file():
            continue
        text = text_path.read_text(encoding="utf-8").strip()
        if text not in notice:
            errors.append(
                f"release policy: full text of license {license_id} ({text_rel}) "
                "is not included in NOTICE, which is the only license-bearing "
                "archive member accepted by Fission's installer"
            )


def validate_repository(root: Path, release: bool = False) -> list[str]:
    errors: list[str] = []
    licenses = _validate_licenses(root, errors)
    provenance_records = _validate_provenance(root, licenses, errors)
    sums = _validate_sums(root, errors)

    manifest_path = root / "catalog" / "manifest.toml"
    if not manifest_path.exists():
        errors.append("missing catalog/manifest.toml")
        datasets: list[dict] = []
    else:
        _check_schema(root, "catalog/manifest.toml", errors)
        manifest = load_toml(manifest_path)
        datasets = _validate_manifest(
            root, manifest, provenance_records, licenses, errors
        )
        manifest_paths = {
            table.get("path")
            for dataset in manifest.get("dataset", [])
            for table in dataset.get("table", [])
        }
        for path in sorted(set(sums) - manifest_paths):
            errors.append(
                f"SHA256SUMS.fid lists {path}, not present in catalog/manifest.toml"
            )

    _validate_sources(root, provenance_records, datasets, errors)

    if release:
        blocked: list[str] = []
        for dataset in datasets:
            dataset_id = dataset.get("id", "<unknown>")
            provenance = provenance_records.get(dataset.get("provenance"), {})
            license_record = licenses.get(provenance.get("license"), {})
            if (
                provenance.get("status") != "verified"
                or license_record.get("status") != "verified"
                or license_record.get("spdx") == "NOASSERTION"
            ):
                blocked.append(dataset_id)
        if blocked:
            sample = ", ".join(sorted(blocked)[:3])
            errors.append(
                f"release policy: {len(blocked)} dataset(s) are not cleared for "
                f"redistribution (verified provenance and license required); "
                f"e.g. {sample}"
            )
        _validate_release_license_texts(
            root, provenance_records, licenses, datasets, errors
        )
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="repository root (default: parent of tools/)",
    )
    parser.add_argument(
        "--release",
        action="store_true",
        help="enforce redistribution policy for release artifacts",
    )
    args = parser.parse_args()

    errors = validate_repository(args.root.resolve(), release=args.release)
    if errors:
        for error in errors:
            print(f"error: {error}", file=sys.stderr)
        print(f"\n{len(errors)} validation error(s)", file=sys.stderr)
        return 1

    manifest = load_toml(args.root / "catalog" / "manifest.toml")
    print(
        f"ok: {len(manifest['dataset'])} datasets, "
        f"{sum(len(d['table']) for d in manifest['dataset'])} tables validated"
    )
    if args.release:
        print("ok: all datasets cleared for redistribution")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
