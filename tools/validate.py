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
import json
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from catalog import (  # noqa: E402
    SCHEMA_VERSION,
    TABLE_ROLES,
    build_function_catalog,
    build_manifest,
    build_semantic_catalog,
    build_type_catalog,
    load_toml,
)
from fpk import FpkError, inspect_fpk, read_zlib_row_records  # noqa: E402
from schema_check import validate as validate_schema  # noqa: E402
from schema_check import validate_document  # noqa: E402
from typedb import compute_hashes  # noqa: E402
from build_semanticdb import (  # noqa: E402
    build_dataset,
    extract_public_api,
    load_pinned_sources,
    parse_review_request_functions,
    render_outputs,
    render_review_request,
)
from semantic_policy import check_review  # noqa: E402
from semanticdb import NAMED_CONSTANTS, SEMANTIC_FPK_KIND, line_range_sha256  # noqa: E402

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
        maintenance = record.get("maintenance")
        if maintenance is not None and maintenance not in ("active", "frozen"):
            errors.append(
                f"catalog/provenance.toml: {provenance_id}: invalid maintenance "
                f"{maintenance!r}"
            )
        license_id = record.get("license")
        if license_id not in licenses:
            errors.append(
                f"catalog/provenance.toml: {provenance_id}: unknown license "
                f"{license_id!r}"
            )
        matches = record.get("matches")
        if not isinstance(matches, list):
            errors.append(
                f"catalog/provenance.toml: {provenance_id}: matches must be a list"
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
    if not COMMIT_RE.match(toolchain.get("function_consumer_fission_commit", "")):
        errors.append(
            "catalog/sources.toml: toolchain.function_consumer_fission_commit is not 40-hex"
        )
    if not SHA256_RE.match(
        toolchain.get("function_toolchain_image", "").rsplit("@sha256:", 1)[-1]
    ) or "@sha256:" not in toolchain.get("function_toolchain_image", ""):
        errors.append(
            "catalog/sources.toml: toolchain.function_toolchain_image is not digest-pinned"
        )
    if toolchain.get("function_toolchain_platform") != "linux/amd64":
        errors.append(
            "catalog/sources.toml: toolchain.function_toolchain_platform must be linux/amd64"
        )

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
        elif kind in ("release-zip", "source-archive"):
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


def _validate_functions(
    root: Path,
    provenance_records: dict[str, dict],
    licenses: dict[str, dict],
    errors: list[str],
) -> list[dict]:
    functions_path = root / "catalog" / "functions.toml"
    if not functions_path.exists():
        errors.append("missing catalog/functions.toml")
        return []
    _check_schema(root, "catalog/functions.toml", errors)
    document = load_toml(functions_path)
    if document.get("schema_version") != SCHEMA_VERSION:
        errors.append("catalog/functions.toml: unsupported schema_version")
    sources = load_toml(root / "catalog" / "sources.toml")
    builds = {spec["id"]: spec for spec in sources.get("function_build", [])}
    function_schema_path = root / "schemas" / "function.schema.json"
    function_schema = json.loads(function_schema_path.read_text(encoding="utf-8"))
    stats_schema = json.loads(
        (root / "schemas" / "function-stats.schema.json").read_text(encoding="utf-8")
    )
    datasets = document.get("dataset", [])

    toolchain = sources.get("toolchain", {})
    seen_ids: set[str] = set()
    for dataset in datasets:
        dataset_id = dataset.get("id", "<missing id>")
        if dataset_id in seen_ids:
            errors.append(f"catalog/functions.toml: duplicate dataset id {dataset_id}")
        seen_ids.add(dataset_id)
        spec = builds.get(dataset_id)
        if spec is None:
            errors.append(
                f"catalog/functions.toml: {dataset_id}: no matching [[function_build]] in catalog/sources.toml"
            )
            continue
        provenance_id = spec["source"]
        provenance = provenance_records.get(provenance_id, {})
        if dataset.get("provenance") != provenance_id:
            errors.append(
                f"catalog/functions.toml: {dataset_id}: provenance {dataset.get('provenance')!r} != {provenance_id!r}"
            )
        if dataset.get("license") != provenance.get("license"):
            errors.append(
                f"catalog/functions.toml: {dataset_id}: license {dataset.get('license')!r} does not match provenance {provenance.get('license')!r}"
            )
        for field in (
            "library",
            "library_version",
            "platform",
            "compiler",
            "compiler_version",
            "optimization",
            "flags",
            "toolchain_image",
        ):
            if dataset.get(field) != spec.get(field):
                errors.append(
                    f"catalog/functions.toml: {dataset_id}: {field} does not match catalog/sources.toml"
                )
        if spec.get("toolchain_image") != toolchain.get("function_toolchain_image"):
            errors.append(
                f"catalog/sources.toml: {dataset_id}: toolchain_image does not match toolchain.function_toolchain_image"
            )
        if dataset.get("kind") != "fission.function":
            errors.append(f"catalog/functions.toml: {dataset_id}: unsupported kind")

        jsonl_rel = spec["jsonl"]
        fpk_rel = spec["fpk"]
        if dataset.get("jsonl_path") != jsonl_rel:
            errors.append(
                f"catalog/functions.toml: {dataset_id}: jsonl_path does not match sources.toml"
            )
        if dataset.get("fpk_path") != fpk_rel:
            errors.append(
                f"catalog/functions.toml: {dataset_id}: fpk_path does not match sources.toml"
            )
        jsonl_path = root / jsonl_rel
        fpk_path = root / fpk_rel
        if not jsonl_path.is_file():
            errors.append(f"{dataset_id}: missing FunctionDB JSONL {jsonl_rel}")
            continue
        if not fpk_path.is_file():
            errors.append(f"{dataset_id}: missing FunctionDB FPK {fpk_rel}")
            continue

        jsonl_data = jsonl_path.read_bytes()
        if jsonl_data and not jsonl_data.endswith(b"\n"):
            errors.append(f"{dataset_id}: functions.jsonl must end with a newline")
        lines = jsonl_data.decode("utf-8").splitlines()
        if len(lines) != dataset.get("jsonl_records"):
            errors.append(
                f"catalog/functions.toml: {dataset_id}: jsonl_records is "
                f"{dataset.get('jsonl_records')!r}, file has {len(lines)}"
            )
        if len(jsonl_data) != dataset.get("jsonl_bytes"):
            errors.append(
                f"catalog/functions.toml: {dataset_id}: jsonl_bytes mismatch"
            )
        if hashlib.sha256(jsonl_data).hexdigest() != dataset.get("jsonl_sha256"):
            errors.append(
                f"catalog/functions.toml: {dataset_id}: jsonl_sha256 mismatch"
            )

        records: list[dict] = []
        seen_functions: set[tuple[str, str]] = set()
        seen_function_ids: set[str] = set()
        previous_sort_key: tuple[str, str, int] | None = None
        for lineno, line in enumerate(lines, 1):
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                errors.append(f"{dataset_id}:{lineno}: invalid JSON: {exc}")
                continue
            for error in validate_schema(record, function_schema, path=f"line {lineno}"):
                errors.append(f"{dataset_id}: {error}")
            if not isinstance(record, dict):
                continue
            records.append(record)
            if json.dumps(
                record, sort_keys=True, separators=(",", ":"), ensure_ascii=True
            ) != line:
                errors.append(
                    f"{dataset_id}:{lineno}: record is not canonical compact sorted-key JSON"
                )
            if record.get("dataset") != dataset_id:
                errors.append(
                    f"{dataset_id}:{lineno}: record dataset {record.get('dataset')!r} does not match"
                )
            expected_function_id = (
                f"function:{spec['library']}:{spec['library_version']}:"
                f"{spec['platform']}:{record.get('object')}:{record.get('symbol')}"
            )
            if record.get("function_id") != expected_function_id:
                errors.append(
                    f"{dataset_id}:{lineno}: function_id {record.get('function_id')!r} "
                    f"does not match {expected_function_id!r}"
                )
            if record.get("function_id") in seen_function_ids:
                errors.append(
                    f"{dataset_id}:{lineno}: duplicate function_id {record.get('function_id')!r}"
                )
            seen_function_ids.add(record.get("function_id"))
            if record.get("library") != {
                "name": spec["library"],
                "version": spec["library_version"],
                "license": provenance.get("license"),
            }:
                errors.append(
                    f"{dataset_id}:{lineno}: library metadata does not match catalog"
                )
            if record.get("build") != {
                "compiler": spec["compiler"],
                "compiler_version": spec["compiler_version"],
                "optimization": spec["optimization"],
                "flags": list(spec["flags"]),
            }:
                errors.append(
                    f"{dataset_id}:{lineno}: build metadata does not match catalog"
                )
            identity = (record.get("object"), record.get("symbol"))
            if identity in seen_functions:
                errors.append(
                    f"{dataset_id}:{lineno}: duplicate function {identity!r}"
                )
            seen_functions.add(identity)
            sort_key = (
                record.get("symbol", ""),
                record.get("object", ""),
                record.get("address", 0),
            )
            if previous_sort_key is not None and sort_key <= previous_sort_key:
                errors.append(
                    f"{dataset_id}:{lineno}: JSONL records are not strictly sorted by (symbol, object, address)"
                )
            previous_sort_key = sort_key
            source = record.get("source")
            if isinstance(source, dict) and str(source.get("file", "")).startswith("/"):
                errors.append(
                    f"{dataset_id}:{lineno}: source file must be relative, got {source.get('file')!r}"
                )
            relocations = record.get("relocations")
            if isinstance(relocations, list):
                if len(relocations) != record.get("relocation_count"):
                    errors.append(
                        f"{dataset_id}:{lineno}: relocation_count does not match relocations length"
                    )
                offsets = [
                    item.get("offset")
                    for item in relocations
                    if isinstance(item, dict)
                ]
                if offsets != sorted(offsets) or len(set(offsets)) != len(offsets):
                    errors.append(
                        f"{dataset_id}:{lineno}: relocations must have strictly increasing offsets"
                    )
                size = record.get("size", 0)
                for item in relocations:
                    if not isinstance(item, dict):
                        continue
                    offset = item.get("offset", 0)
                    width = item.get("width", 0)
                    if offset < 0 or offset + width > size:
                        errors.append(
                            f"{dataset_id}:{lineno}: relocation at {offset}+{width} exceeds function size {size}"
                        )

        if records and not any(record.get("binding") == "global" for record in records):
            errors.append(f"{dataset_id}: no global functions found")

        stats_path = jsonl_path.with_name("functions.stats.json")
        stats_rel = stats_path.relative_to(root).as_posix()
        if dataset.get("stats_path") != stats_rel:
            errors.append(
                f"catalog/functions.toml: {dataset_id}: stats_path does not match {stats_rel}"
            )
        if not stats_path.is_file():
            errors.append(f"{dataset_id}: missing FunctionDB stats {stats_rel}")
        else:
            stats_data = stats_path.read_bytes()
            if len(stats_data) != dataset.get("stats_bytes"):
                errors.append(
                    f"catalog/functions.toml: {dataset_id}: stats_bytes mismatch"
                )
            if hashlib.sha256(stats_data).hexdigest() != dataset.get("stats_sha256"):
                errors.append(
                    f"catalog/functions.toml: {dataset_id}: stats_sha256 mismatch"
                )
            try:
                stats = json.loads(stats_data)
            except json.JSONDecodeError as exc:
                errors.append(f"{dataset_id}: invalid functions.stats.json: {exc}")
            else:
                for error in validate_schema(stats, stats_schema, path="stats"):
                    errors.append(f"{dataset_id}: {error}")
                if isinstance(stats, dict):
                    if stats.get("dataset") != dataset_id:
                        errors.append(
                            f"{dataset_id}: stats dataset {stats.get('dataset')!r} does not match"
                        )
                    if stats.get("functions_emitted") != len(records):
                        errors.append(
                            f"{dataset_id}: stats functions_emitted "
                            f"{stats.get('functions_emitted')!r} != JSONL records {len(records)}"
                        )
                    if stats.get("function_symbols_total") != (
                        stats.get("named_function_symbols", 0)
                        + stats.get("unnamed_function_symbols", 0)
                    ):
                        errors.append(
                            f"{dataset_id}: stats function symbol breakdown is inconsistent"
                        )
                    if stats.get("named_function_symbols") != (
                        stats.get("functions_emitted", 0)
                        + stats.get("skipped_non_text", 0)
                        + stats.get("skipped_zero_size", 0)
                    ):
                        errors.append(
                            f"{dataset_id}: stats named symbol breakdown is inconsistent"
                        )
                    binding_counts = {
                        "functions_global": sum(
                            1 for item in records if item.get("binding") == "global"
                        ),
                        "functions_local": sum(
                            1 for item in records if item.get("binding") == "local"
                        ),
                        "functions_weak": sum(
                            1 for item in records if item.get("binding") == "weak"
                        ),
                    }
                    for field, actual in binding_counts.items():
                        if stats.get(field) != actual:
                            errors.append(
                                f"{dataset_id}: stats {field} is {stats.get(field)!r}, "
                                f"JSONL has {actual}"
                            )
                    relocation_total = sum(
                        item.get("relocation_count", 0)
                        for item in records
                        if isinstance(item, dict)
                    )
                    if stats.get("relocations_in_functions") != relocation_total:
                        errors.append(
                            f"{dataset_id}: stats relocations_in_functions does not match JSONL"
                        )
                    if stats.get("covered_bytes", 0) > stats.get("text_bytes", 0):
                        errors.append(
                            f"{dataset_id}: stats covered_bytes exceeds text_bytes"
                        )
                    omissions = stats.get("omissions", [])
                    if len(omissions) != (
                        stats.get("unnamed_function_symbols", 0)
                        + stats.get("skipped_non_text", 0)
                        + stats.get("skipped_zero_size", 0)
                    ):
                        errors.append(
                            f"{dataset_id}: stats omission list does not match counts"
                        )
                    by_object = stats.get("by_object", [])
                    if len(by_object) != stats.get("objects_total"):
                        errors.append(
                            f"{dataset_id}: stats objects_total does not match by_object"
                        )
                    if stats.get("objects_with_functions") != sum(
                        1
                        for item in by_object
                        if isinstance(item, dict)
                        and item.get("functions_emitted", 0) > 0
                    ):
                        errors.append(
                            f"{dataset_id}: stats objects_with_functions is inconsistent"
                        )
                    for field in (
                        "text_bytes",
                        "covered_bytes",
                        "function_symbols_total",
                        "functions_emitted",
                        "skipped_non_text",
                        "skipped_zero_size",
                        "relocations_total",
                        "relocations_in_functions",
                    ):
                        total = sum(
                            item.get(field, 0)
                            for item in by_object
                            if isinstance(item, dict)
                        )
                        if stats.get(field) != total:
                            errors.append(
                                f"{dataset_id}: stats {field} does not equal by_object sum"
                            )

        try:
            info = inspect_fpk(fpk_path)
        except FpkError as exc:
            errors.append(f"{dataset_id}: invalid FunctionDB FPK: {exc}")
            continue
        expected_fpk_meta = {
            "fpk_bytes": info.file_bytes,
            "fpk_sha256": info.file_sha256,
            "fpk_payload_sha256": info.payload_sha256,
            "fpk_records": info.record_count,
            "fpk_kind": info.kind,
            "fpk_codec": info.codec,
        }
        for field, expected in expected_fpk_meta.items():
            if dataset.get(field) != expected:
                errors.append(
                    f"catalog/functions.toml: {dataset_id}: {field} is "
                    f"{dataset.get(field)!r}, expected {expected!r}"
                )
        try:
            decoded = read_zlib_row_records(fpk_path.read_bytes())
        except (FpkError, UnicodeDecodeError) as exc:
            errors.append(f"{dataset_id}: cannot decode FunctionDB FPK: {exc}")
            continue
        expected_records = sorted(
            (
                f"{record.get('symbol')}|"
                + json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
                for record in records
            ),
            key=lambda item: item.split("|", 1)[0],
        )
        if decoded != expected_records:
            errors.append(
                f"{dataset_id}: FPK records do not match functions.jsonl "
                f"({len(decoded)} decoded vs {len(expected_records)} expected)"
            )
        if len(decoded) != len(lines):
            errors.append(f"{dataset_id}: FPK record count does not match JSONL")

    for build_id in sorted(set(builds) - seen_ids):
        errors.append(
            f"catalog/functions.toml: missing dataset for [[function_build]] {build_id}"
        )

    try:
        expected = build_function_catalog(root, sources, provenance_records)
    except (OSError, ValueError, FpkError) as exc:
        errors.append(f"cannot rebuild catalog/functions.toml: {exc}")
    else:
        if document != expected:
            errors.append(
                "catalog/functions.toml is out of date with FunctionDB outputs; "
                "run `python3 tools/generate_catalog.py`"
            )
    return datasets


def _validate_types(
    root: Path,
    provenance_records: dict[str, dict],
    licenses: dict[str, dict],
    errors: list[str],
) -> list[dict]:
    types_path = root / "catalog" / "types.toml"
    if not types_path.exists():
        errors.append("missing catalog/types.toml")
        return []
    _check_schema(root, "catalog/types.toml", errors)
    document = load_toml(types_path)
    if document.get("schema_version") != SCHEMA_VERSION:
        errors.append("catalog/types.toml: unsupported schema_version")
    sources = load_toml(root / "catalog" / "sources.toml")
    builds = {spec["id"]: spec for spec in sources.get("type_build", [])}
    type_schema = json.loads(
        (root / "schemas" / "type.schema.json").read_text(encoding="utf-8")
    )
    stats_schema = json.loads(
        (root / "schemas" / "type-stats.schema.json").read_text(encoding="utf-8")
    )
    toolchain = sources.get("toolchain", {})
    datasets = document.get("dataset", [])
    seen_ids: set[str] = set()

    for dataset in datasets:
        dataset_id = dataset.get("id", "<missing id>")
        if dataset_id in seen_ids:
            errors.append(f"catalog/types.toml: duplicate dataset id {dataset_id}")
        seen_ids.add(dataset_id)
        spec = builds.get(dataset_id)
        if spec is None:
            errors.append(
                f"catalog/types.toml: {dataset_id}: no matching [[type_build]]"
            )
            continue
        provenance_id = spec["source"]
        provenance = provenance_records.get(provenance_id, {})
        if dataset.get("provenance") != provenance_id:
            errors.append(
                f"catalog/types.toml: {dataset_id}: provenance mismatch"
            )
        if dataset.get("license") != provenance.get("license"):
            errors.append(f"catalog/types.toml: {dataset_id}: license mismatch")
        for field in (
            "library",
            "library_version",
            "platform",
            "compiler",
            "compiler_version",
            "optimization",
            "flags",
            "toolchain_image",
            "function_dataset",
        ):
            if dataset.get(field) != spec.get(field):
                errors.append(
                    f"catalog/types.toml: {dataset_id}: {field} does not match sources.toml"
                )
        if spec.get("toolchain_image") != toolchain.get("function_toolchain_image"):
            errors.append(
                f"catalog/types.toml: {dataset_id}: toolchain_image does not match pinned toolchain"
            )
        jsonl_rel = spec["jsonl"]
        fpk_rel = spec["fpk"]
        if dataset.get("jsonl_path") != jsonl_rel or dataset.get("fpk_path") != fpk_rel:
            errors.append(f"catalog/types.toml: {dataset_id}: output paths mismatch")
        jsonl_path = root / jsonl_rel
        fpk_path = root / fpk_rel
        if not jsonl_path.is_file():
            errors.append(f"{dataset_id}: missing TypeDB JSONL {jsonl_rel}")
            continue
        if not fpk_path.is_file():
            errors.append(f"{dataset_id}: missing TypeDB FPK {fpk_rel}")
            continue

        function_rel = (
            "databases/functions/"
            + spec["function_dataset"].removeprefix("functions/")
            + "/functions.jsonl"
        )
        function_path = root / function_rel
        function_ids: set[str] = set()
        if not function_path.is_file():
            errors.append(
                f"catalog/types.toml: {dataset_id}: missing FunctionDB dataset {function_rel}"
            )
        else:
            for line in function_path.read_text(encoding="utf-8").splitlines():
                try:
                    function_ids.add(json.loads(line)["function_id"])
                except (ValueError, KeyError):
                    errors.append(
                        f"catalog/types.toml: {dataset_id}: malformed FunctionDB reference {function_rel}"
                    )
                    break

        jsonl_data = jsonl_path.read_bytes()
        if jsonl_data and not jsonl_data.endswith(b"\n"):
            errors.append(f"{dataset_id}: types.jsonl must end with a newline")
        lines = jsonl_data.decode("utf-8").splitlines()
        if len(lines) != dataset.get("jsonl_records"):
            errors.append(f"catalog/types.toml: {dataset_id}: jsonl_records mismatch")
        if len(jsonl_data) != dataset.get("jsonl_bytes"):
            errors.append(f"catalog/types.toml: {dataset_id}: jsonl_bytes mismatch")
        if hashlib.sha256(jsonl_data).hexdigest() != dataset.get("jsonl_sha256"):
            errors.append(f"catalog/types.toml: {dataset_id}: jsonl_sha256 mismatch")

        records: list[dict] = []
        seen_type_ids: set[str] = set()
        previous_id: str | None = None
        for lineno, line in enumerate(lines, 1):
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                errors.append(f"{dataset_id}:{lineno}: invalid JSON: {exc}")
                continue
            for error in validate_schema(record, type_schema, path=f"line {lineno}"):
                errors.append(f"{dataset_id}: {error}")
            if not isinstance(record, dict):
                continue
            records.append(record)
            if json.dumps(
                record, sort_keys=True, separators=(",", ":"), ensure_ascii=True
            ) != line:
                errors.append(
                    f"{dataset_id}:{lineno}: record is not canonical compact JSON"
                )
            type_id = record.get("type_id", "")
            if type_id in seen_type_ids:
                errors.append(f"{dataset_id}:{lineno}: duplicate type_id {type_id}")
            seen_type_ids.add(type_id)
            if previous_id is not None and type_id <= previous_id:
                errors.append(
                    f"{dataset_id}:{lineno}: JSONL is not strictly sorted by type_id"
                )
            previous_id = type_id
            expected_type_id = (
                f"type:{spec['library']}:{spec['library_version']}:{spec['platform']}:"
                f"{record.get('kind')}:{record.get('qualified_name')}"
            )
            if type_id != expected_type_id:
                errors.append(
                    f"{dataset_id}:{lineno}: type_id {type_id!r} != {expected_type_id!r}"
                )
            if record.get("dataset") != dataset_id:
                errors.append(f"{dataset_id}:{lineno}: dataset field mismatch")
            if record.get("library") != {
                "name": spec["library"],
                "version": spec["library_version"],
                "license": provenance.get("license"),
            }:
                errors.append(f"{dataset_id}:{lineno}: library metadata mismatch")
            if record.get("build") != {
                "compiler": spec["compiler"],
                "compiler_version": spec["compiler_version"],
                "optimization": spec["optimization"],
                "flags": list(spec["flags"]),
            }:
                errors.append(f"{dataset_id}:{lineno}: build metadata mismatch")
            source = record.get("source", {})
            if isinstance(source, dict) and str(source.get("file", "")).startswith("/"):
                errors.append(f"{dataset_id}:{lineno}: source file must be relative")
            objects = record.get("objects", [])
            if objects != sorted(set(objects)):
                errors.append(f"{dataset_id}:{lineno}: objects must be sorted unique")
            associated = record.get("associated_function_ids", [])
            if associated != sorted(set(associated)):
                errors.append(
                    f"{dataset_id}:{lineno}: associated_function_ids must be sorted unique"
                )
            missing_functions = sorted(set(associated) - function_ids)
            if missing_functions:
                errors.append(
                    f"{dataset_id}:{lineno}: unknown FunctionDB ids {missing_functions[:3]}"
                )
            if record.get("kind") == "prototype":
                if not associated:
                    errors.append(
                        f"{dataset_id}:{lineno}: prototype has no associated_function_ids"
                    )
                if not record.get("return_type"):
                    errors.append(
                        f"{dataset_id}:{lineno}: prototype has no return_type"
                    )
            layout = record.get("layout", {})
            size = layout.get("size", 0)
            for field in record.get("fields", []):
                if not isinstance(field, dict):
                    continue
                offset = field.get("offset", 0)
                field_size = field.get("size", 0)
                if offset + field_size > size:
                    errors.append(
                        f"{dataset_id}:{lineno}: field {field.get('name')!r} exceeds layout size"
                    )
            expected_structural, expected_layout = compute_hashes(record)
            if record.get("structural_sha256") != expected_structural:
                errors.append(f"{dataset_id}:{lineno}: structural_sha256 mismatch")
            if record.get("layout_sha256") != expected_layout:
                errors.append(f"{dataset_id}:{lineno}: layout_sha256 mismatch")

        stats_path = jsonl_path.with_name("types.stats.json")
        stats_rel = stats_path.relative_to(root).as_posix()
        if dataset.get("stats_path") != stats_rel:
            errors.append(f"catalog/types.toml: {dataset_id}: stats_path mismatch")
        if not stats_path.is_file():
            errors.append(f"{dataset_id}: missing TypeDB stats {stats_rel}")
        else:
            stats_data = stats_path.read_bytes()
            if len(stats_data) != dataset.get("stats_bytes"):
                errors.append(f"catalog/types.toml: {dataset_id}: stats_bytes mismatch")
            if hashlib.sha256(stats_data).hexdigest() != dataset.get("stats_sha256"):
                errors.append(f"catalog/types.toml: {dataset_id}: stats_sha256 mismatch")
            try:
                stats = json.loads(stats_data)
            except json.JSONDecodeError as exc:
                errors.append(f"{dataset_id}: invalid types.stats.json: {exc}")
            else:
                for error in validate_schema(stats, stats_schema, path="stats"):
                    errors.append(f"{dataset_id}: {error}")
                if isinstance(stats, dict):
                    if stats.get("dataset") != dataset_id:
                        errors.append(f"{dataset_id}: stats dataset mismatch")
                    if stats.get("types_emitted") != len(records):
                        errors.append(f"{dataset_id}: stats types_emitted mismatch")
                    actual_kinds = Counter(record.get("kind") for record in records)
                    expected_by_kind = {
                        kind: actual_kinds.get(kind, 0)
                        for kind in sorted(actual_kinds)
                    }
                    if stats.get("by_kind") != expected_by_kind:
                        errors.append(f"{dataset_id}: stats by_kind mismatch")
                    by_object = stats.get("by_object", [])
                    if len(by_object) != stats.get("objects_total"):
                        errors.append(f"{dataset_id}: stats objects_total mismatch")
                    for field in (
                        "skipped_anonymous",
                        "skipped_external_file",
                        "skipped_missing_source",
                        "skipped_forward_declaration",
                        "skipped_non_library_subprogram",
                        "unresolved_type_refs",
                    ):
                        if stats.get(field) != sum(
                            item.get(field, 0)
                            for item in by_object
                            if isinstance(item, dict)
                        ):
                            errors.append(f"{dataset_id}: stats {field} sum mismatch")

        try:
            info = inspect_fpk(fpk_path)
        except FpkError as exc:
            errors.append(f"{dataset_id}: invalid TypeDB FPK: {exc}")
            continue
        for field, expected in {
            "fpk_bytes": info.file_bytes,
            "fpk_sha256": info.file_sha256,
            "fpk_payload_sha256": info.payload_sha256,
            "fpk_records": info.record_count,
            "fpk_kind": info.kind,
            "fpk_codec": info.codec,
        }.items():
            if dataset.get(field) != expected:
                errors.append(
                    f"catalog/types.toml: {dataset_id}: {field} is "
                    f"{dataset.get(field)!r}, expected {expected!r}"
                )
        try:
            decoded = read_zlib_row_records(fpk_path.read_bytes())
        except (FpkError, UnicodeDecodeError) as exc:
            errors.append(f"{dataset_id}: cannot decode TypeDB FPK: {exc}")
            continue
        expected_records = sorted(
            (
                f"{record.get('type_id')}|"
                + json.dumps(
                    record, sort_keys=True, separators=(",", ":"), ensure_ascii=True
                )
                for record in records
            ),
            key=lambda item: item.split("|", 1)[0],
        )
        if decoded != expected_records:
            errors.append(f"{dataset_id}: FPK records do not match types.jsonl")

    for build_id in sorted(set(builds) - seen_ids):
        errors.append(
            f"catalog/types.toml: missing dataset for [[type_build]] {build_id}"
        )
    try:
        expected = build_type_catalog(root, sources, provenance_records)
    except (OSError, ValueError, FpkError) as exc:
        errors.append(f"cannot rebuild catalog/types.toml: {exc}")
    else:
        if document != expected:
            errors.append(
                "catalog/types.toml is out of date with TypeDB outputs; "
                "run `python3 tools/generate_catalog.py`"
            )
    return datasets


def _validate_semantic_sources(
    spec: dict,
    source: dict,
    records: list[dict],
    inputs: Path,
    errors: list[str],
) -> None:
    prefix = spec["id"]
    try:
        files = load_pinned_sources(inputs, source)
    except (OSError, ValueError) as exc:
        errors.append(f"{prefix}: cannot read pinned sources: {exc}")
        return
    for record in records:
        for fact in record["facts"]:
            for item in fact["evidence"]:
                cited = f"{item['file']}:{item['line_start']}-{item['line_end']}"
                data = files.get(item["file"])
                if item["source"] != spec["source"]:
                    reason = f"cites unknown source {item['source']!r}"
                elif data is None:
                    reason = "file not in archive"
                else:
                    try:
                        digest = line_range_sha256(data, item["line_start"], item["line_end"])
                    except ValueError as exc:
                        reason = str(exc)
                    else:
                        reason = None if digest == item["sha256"] else "hash differs"
                if reason is not None:
                    errors.append(
                        f"{prefix}: {fact['fact_id']}: evidence {cited} does not match pinned source ({reason})"
                    )
    header = files.get("zlib.h") if spec["library"] == "zlib" else None
    if header is None:
        return
    declared = set(extract_public_api(header))
    annotated = {record["symbol"] for record in records}
    if declared != annotated:
        errors.append(
            f"{prefix}: public API differs from pinned zlib.h: "
            f"missing annotations {sorted(declared - annotated)}, "
            f"not declared {sorted(annotated - declared)}"
        )
    text = header.decode("utf-8", "replace")
    for name, value in NAMED_CONSTANTS["zlib"].items():
        match = re.search(rf"^#define\s+{name}\s+\(?(-?\d+)\)?", text, re.MULTILINE)
        if match is None or int(match.group(1)) != value:
            errors.append(f"{prefix}: named constant {name} does not match pinned zlib.h")


def _validate_semantics(
    root: Path,
    provenance_records: dict[str, dict],
    licenses: dict[str, dict],
    errors: list[str],
    inputs: Path | None = None,
) -> list[dict]:
    sources = load_toml(root / "catalog" / "sources.toml")
    builds = sources.get("semantic_build", [])
    catalog_path = root / "catalog" / "semantics.toml"
    if not builds:
        if catalog_path.exists():
            errors.append("catalog/semantics.toml exists but catalog/sources.toml has no semantic_build")
        return []
    if not catalog_path.exists():
        errors.append("missing catalog/semantics.toml")
        return []
    document = load_toml(catalog_path)
    record_schema = json.loads((root / "schemas" / "semantic.schema.json").read_text(encoding="utf-8"))
    stats_schema = json.loads((root / "schemas" / "semantic-stats.schema.json").read_text(encoding="utf-8"))
    catalog_schema = json.loads((root / "schemas" / "semantics.schema.json").read_text(encoding="utf-8"))
    for error in validate_schema(document, catalog_schema):
        errors.append(f"catalog/semantics.toml: schema: {error}")
    sources_by_id = {source["id"]: source for source in sources.get("source", [])}
    for spec in builds:
        prefix = spec["id"]
        try:
            records, stats, build_errors = build_dataset(root, spec)
        except (OSError, ValueError, KeyError) as exc:
            errors.append(f"{prefix}: build failed: {exc}")
            continue
        errors.extend(f"{prefix}: {error}" for error in build_errors)
        out_dir = root / spec["out_dir"]
        for name, expected in render_outputs(records, stats).items():
            path = out_dir / name
            rel = path.relative_to(root).as_posix()
            if not path.is_file():
                errors.append(f"{rel}: missing; run tools/build_semanticdb.py build")
            elif path.read_bytes() != expected:
                errors.append(f"{rel}: differs from rebuild; run tools/build_semanticdb.py build")
        jsonl_path = out_dir / "semantics.jsonl"
        if jsonl_path.is_file():
            for lineno, line in enumerate(jsonl_path.read_text(encoding="utf-8").splitlines(), 1):
                try:
                    record = json.loads(line)
                except json.JSONDecodeError as exc:
                    errors.append(f"{prefix}: semantics.jsonl line {lineno}: {exc}")
                    continue
                for error in validate_schema(record, record_schema, path=f"line {lineno}"):
                    errors.append(f"{prefix}: semantics.jsonl: {error}")
        for error in validate_schema(stats, stats_schema, path="stats"):
            errors.append(f"{prefix}: semantics.stats.json: {error}")
        fpk_path = out_dir / "semantics.fpk"
        if fpk_path.is_file():
            try:
                if inspect_fpk(fpk_path).kind != SEMANTIC_FPK_KIND:
                    errors.append(f"{prefix}: semantics.fpk must be FPK kind {SEMANTIC_FPK_KIND}")
            except FpkError as exc:
                errors.append(f"{prefix}: semantics.fpk: {exc}")
        prefix_name = f"semanticdb-{spec['library']}-{spec['library_version']}-"
        for request in sorted((root / "docs" / "reviews").glob(prefix_name + "*.md")):
            rel = request.relative_to(root).as_posix()
            text = request.read_text(encoding="utf-8")
            functions = parse_review_request_functions(text)
            review_round = request.stem[len(prefix_name):]
            try:
                expected = render_review_request(records, functions or [], review_round)
            except (ValueError, IndexError):
                expected = None
            if functions is None or expected != text:
                errors.append(f"{rel}: stale review request; regenerate with tools/build_semanticdb.py review-request")
        all_facts = {fact["fact_id"]: fact for record in records for fact in record["facts"]}
        reviews_dir = root / spec["reviews"]
        if reviews_dir.is_dir():
            for path in sorted(reviews_dir.glob("*.toml")):
                _, warnings = check_review(load_toml(path), all_facts)
                for warning in warnings:
                    print(f"warning: {prefix}: {warning}", file=sys.stderr)
        if inputs is not None:
            source = sources_by_id.get(spec["source"])
            if source is None:
                errors.append(f"{prefix}: unknown source {spec['source']!r}")
            else:
                _validate_semantic_sources(spec, source, records, inputs, errors)
    try:
        expected_catalog = build_semantic_catalog(root, sources, provenance_records)
    except (OSError, ValueError, FpkError) as exc:
        errors.append(f"catalog/semantics.toml: cannot regenerate: {exc}")
    else:
        if document != expected_catalog:
            errors.append(
                "catalog/semantics.toml: differs from regenerated catalog; run tools/generate_catalog.py"
            )
    return document.get("dataset", [])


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


def validate_repository(
    root: Path, release: bool = False, inputs: Path | None = None
) -> list[str]:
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

    lock_path = root / "catalog" / "frozen-fid.lock"
    if not lock_path.exists():
        errors.append("missing catalog/frozen-fid.lock")
    else:
        lock = load_toml(lock_path)
        sums_path = root / "SHA256SUMS.fid"
        if sums_path.is_file():
            sums_sha = _sha256_file(sums_path)
            if lock.get("sha256sums_sha256") != sums_sha:
                errors.append(
                    "legacy FID corpus is frozen: SHA256SUMS.fid changed; "
                    "new data must go to FunctionDB"
                )
        table_count = sum(len(dataset.get("table", [])) for dataset in datasets)
        if lock.get("dataset_count") != len(datasets) or lock.get("table_count") != table_count:
            errors.append(
                "legacy FID corpus is frozen: dataset/table count differs from "
                "catalog/frozen-fid.lock"
            )

    _validate_sources(root, provenance_records, datasets, errors)
    function_datasets = _validate_functions(
        root, provenance_records, licenses, errors
    )
    type_datasets = _validate_types(root, provenance_records, licenses, errors)
    semantic_datasets = _validate_semantics(
        root, provenance_records, licenses, errors, inputs=inputs
    )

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
            root,
            provenance_records,
            licenses,
            datasets + function_datasets + type_datasets + semantic_datasets,
            errors,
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
    parser.add_argument(
        "--inputs",
        type=Path,
        help="pinned upstream inputs (tools/fetch_sources.py --dest); enables "
        "SemanticDB citation and public-API checks",
    )
    args = parser.parse_args()

    errors = validate_repository(
        args.root.resolve(),
        release=args.release,
        inputs=args.inputs.resolve() if args.inputs else None,
    )
    if errors:
        for error in errors:
            print(f"error: {error}", file=sys.stderr)
        print(f"\n{len(errors)} validation error(s)", file=sys.stderr)
        return 1

    manifest = load_toml(args.root / "catalog" / "manifest.toml")
    functions = load_toml(args.root / "catalog" / "functions.toml")
    types = load_toml(args.root / "catalog" / "types.toml")
    print(
        f"ok: {len(manifest['dataset'])} datasets, "
        f"{sum(len(d['table']) for d in manifest['dataset'])} tables validated"
    )
    print(
        f"ok: {len(functions['dataset'])} FunctionDB datasets, "
        f"{sum(d['jsonl_records'] for d in functions['dataset'])} JSONL records validated"
    )
    print(
        f"ok: {len(types['dataset'])} TypeDB datasets, "
        f"{sum(d['jsonl_records'] for d in types['dataset'])} JSONL records validated"
    )
    semantics_path = args.root / "catalog" / "semantics.toml"
    if semantics_path.exists():
        semantics = load_toml(semantics_path)
        records = sum(d["jsonl_records"] for d in semantics["dataset"])
        facts = 0
        for dataset in semantics["dataset"]:
            stats = json.loads((args.root / dataset["stats_path"]).read_text(encoding="utf-8"))
            facts += stats["facts_total"]
        checked = " (citations checked)" if args.inputs else ""
        print(
            f"ok: {len(semantics['dataset'])} SemanticDB dataset(s), "
            f"{records} records, {facts} facts validated{checked}"
        )
    if args.release:
        print("ok: all datasets cleared for redistribution")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
