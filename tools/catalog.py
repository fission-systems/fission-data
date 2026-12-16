"""Shared helpers for generating and validating the fission-data catalog."""

from __future__ import annotations

import hashlib
import json
import tomllib
from pathlib import Path

from fpk import ROLE_BY_SUFFIX, inspect_fpk

SCHEMA_VERSION = 1
TABLE_ROLES = ("domain_paths", "functions", "libraries", "relations")


def load_toml(path: Path) -> dict:
    with path.open("rb") as f:
        return tomllib.load(f)


def discover_stems(root: Path) -> list[str]:
    fid_dir = root / "signatures" / "fid"
    stems: set[str] = set()
    for path in fid_dir.glob("*.fpk"):
        parts = path.name.split(".")
        if len(parts) < 3 or parts[-2] not in ROLE_BY_SUFFIX:
            raise ValueError(f"unexpected pack filename: {path.name}")
        stems.add(".".join(parts[:-2]))
    return sorted(stems)


def match_provenance(stem: str, provenance_records: list[dict]) -> dict:
    matches = [
        record
        for record in provenance_records
        if any(stem.startswith(prefix) for prefix in record["matches"])
    ]
    if len(matches) != 1:
        ids = [record["id"] for record in matches]
        raise ValueError(
            f"dataset {stem!r} matched {len(matches)} provenance records: {ids}"
        )
    return matches[0]


def build_manifest(root: Path, provenance_records: list[dict]) -> dict:
    datasets = []
    for stem in discover_stems(root):
        record = match_provenance(stem, provenance_records)
        tables = []
        for suffix, role in sorted(ROLE_BY_SUFFIX.items()):
            path = root / "signatures" / "fid" / f"{stem}.{suffix}.fpk"
            if not path.exists():
                raise ValueError(f"missing table {path.relative_to(root)}")
            info = inspect_fpk(path)
            tables.append(
                {
                    "path": path.relative_to(root).as_posix(),
                    "role": role,
                    "fp_kind": info.kind,
                    "codec": info.codec,
                    "bytes": info.file_bytes,
                    "records": info.record_count,
                    "sha256": info.file_sha256,
                    "payload_sha256": info.payload_sha256,
                }
            )
        tables.sort(key=lambda table: table["path"])
        datasets.append(
            {
                "id": f"fid/{stem}",
                "kind": "fission.fid",
                "format": "fpk",
                "provenance": record["id"],
                "license": record["license"],
                "table": tables,
            }
        )
    return {"schema_version": SCHEMA_VERSION, "dataset": datasets}


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _jsonl_stats(path: Path) -> tuple[int, int, str]:
    data = path.read_bytes()
    if not data:
        records = 0
    else:
        if not data.endswith(b"\n"):
            raise ValueError(f"{path}: JSONL must end with a newline")
        records = data.count(b"\n")
    return records, len(data), hashlib.sha256(data).hexdigest()


def build_function_catalog(
    root: Path,
    sources_document: dict,
    provenance_records: dict[str, dict],
) -> dict:
    datasets = []
    builds = sources_document.get("function_build", [])
    for spec in sorted(builds, key=lambda item: item["id"]):
        provenance_id = spec["source"]
        provenance = provenance_records.get(provenance_id)
        if provenance is None:
            raise ValueError(
                f"catalog/sources.toml: {spec['id']}: unknown source provenance {provenance_id!r}"
            )
        jsonl_path = root / spec["jsonl"]
        fpk_path = root / spec["fpk"]
        if not jsonl_path.is_file():
            raise ValueError(f"missing FunctionDB JSONL {spec['jsonl']}")
        if not fpk_path.is_file():
            raise ValueError(f"missing FunctionDB FPK {spec['fpk']}")
        jsonl_records, jsonl_bytes, jsonl_sha256 = _jsonl_stats(jsonl_path)
        stats_path = jsonl_path.with_name("functions.stats.json")
        if not stats_path.is_file():
            raise ValueError(
                f"missing FunctionDB stats {stats_path.relative_to(root).as_posix()}"
            )
        stats_data = stats_path.read_bytes()
        info = inspect_fpk(fpk_path)
        datasets.append(
            {
                "id": spec["id"],
                "kind": "fission.function",
                "library": spec["library"],
                "library_version": spec["library_version"],
                "platform": spec["platform"],
                "compiler": spec["compiler"],
                "compiler_version": spec["compiler_version"],
                "optimization": spec["optimization"],
                "flags": list(spec["flags"]),
                "toolchain_image": spec["toolchain_image"],
                "provenance": provenance_id,
                "license": provenance["license"],
                "jsonl_path": spec["jsonl"],
                "jsonl_bytes": jsonl_bytes,
                "jsonl_sha256": jsonl_sha256,
                "jsonl_records": jsonl_records,
                "stats_path": stats_path.relative_to(root).as_posix(),
                "stats_bytes": len(stats_data),
                "stats_sha256": hashlib.sha256(stats_data).hexdigest(),
                "fpk_path": spec["fpk"],
                "fpk_bytes": info.file_bytes,
                "fpk_sha256": info.file_sha256,
                "fpk_payload_sha256": info.payload_sha256,
                "fpk_records": info.record_count,
                "fpk_kind": info.kind,
                "fpk_codec": info.codec,
            }
        )
    return {"schema_version": SCHEMA_VERSION, "dataset": datasets}


def render_function_catalog(document: dict) -> str:
    lines = [
        "# Generated by tools/generate_catalog.py from catalog/sources.toml and",
        "# databases/functions/. Do not edit by hand; run",
        "# `python3 tools/generate_catalog.py` after rebuilding FunctionDB data.",
        "",
        f"schema_version = {document['schema_version']}",
        "",
    ]
    for dataset in document["dataset"]:
        lines.extend(
            [
                "[[dataset]]",
                f"id = {_quote(dataset['id'])}",
                f"kind = {_quote(dataset['kind'])}",
                f"library = {_quote(dataset['library'])}",
                f"library_version = {_quote(dataset['library_version'])}",
                f"platform = {_quote(dataset['platform'])}",
                f"compiler = {_quote(dataset['compiler'])}",
                f"compiler_version = {_quote(dataset['compiler_version'])}",
                f"optimization = {_quote(dataset['optimization'])}",
                "flags = ["
                + ", ".join(_quote(flag) for flag in dataset["flags"])
                + "]",
                f"toolchain_image = {_quote(dataset['toolchain_image'])}",
                f"provenance = {_quote(dataset['provenance'])}",
                f"license = {_quote(dataset['license'])}",
                f"jsonl_path = {_quote(dataset['jsonl_path'])}",
                f"jsonl_bytes = {dataset['jsonl_bytes']}",
                f"jsonl_sha256 = {_quote(dataset['jsonl_sha256'])}",
                f"jsonl_records = {dataset['jsonl_records']}",
                f"stats_path = {_quote(dataset['stats_path'])}",
                f"stats_bytes = {dataset['stats_bytes']}",
                f"stats_sha256 = {_quote(dataset['stats_sha256'])}",
                f"fpk_path = {_quote(dataset['fpk_path'])}",
                f"fpk_bytes = {dataset['fpk_bytes']}",
                f"fpk_sha256 = {_quote(dataset['fpk_sha256'])}",
                f"fpk_payload_sha256 = {_quote(dataset['fpk_payload_sha256'])}",
                f"fpk_records = {dataset['fpk_records']}",
                f"fpk_kind = {dataset['fpk_kind']}",
                f"fpk_codec = {dataset['fpk_codec']}",
                "",
            ]
        )
    return "\n".join(lines)


def build_type_catalog(
    root: Path,
    sources_document: dict,
    provenance_records: dict[str, dict],
) -> dict:
    datasets = []
    for spec in sorted(
        sources_document.get("type_build", []), key=lambda item: item["id"]
    ):
        provenance_id = spec["source"]
        provenance = provenance_records.get(provenance_id)
        if provenance is None:
            raise ValueError(
                f"catalog/sources.toml: {spec['id']}: unknown source provenance {provenance_id!r}"
            )
        jsonl_path = root / spec["jsonl"]
        fpk_path = root / spec["fpk"]
        if not jsonl_path.is_file():
            raise ValueError(f"missing TypeDB JSONL {spec['jsonl']}")
        if not fpk_path.is_file():
            raise ValueError(f"missing TypeDB FPK {spec['fpk']}")
        jsonl_records, jsonl_bytes, jsonl_sha256 = _jsonl_stats(jsonl_path)
        stats_path = jsonl_path.with_name("types.stats.json")
        if not stats_path.is_file():
            raise ValueError(
                f"missing TypeDB stats {stats_path.relative_to(root).as_posix()}"
            )
        stats_data = stats_path.read_bytes()
        info = inspect_fpk(fpk_path)
        datasets.append(
            {
                "id": spec["id"],
                "kind": "fission.type",
                "library": spec["library"],
                "library_version": spec["library_version"],
                "platform": spec["platform"],
                "compiler": spec["compiler"],
                "compiler_version": spec["compiler_version"],
                "optimization": spec["optimization"],
                "flags": list(spec["flags"]),
                "toolchain_image": spec["toolchain_image"],
                "function_dataset": spec["function_dataset"],
                "provenance": provenance_id,
                "license": provenance["license"],
                "jsonl_path": spec["jsonl"],
                "jsonl_bytes": jsonl_bytes,
                "jsonl_sha256": jsonl_sha256,
                "jsonl_records": jsonl_records,
                "stats_path": stats_path.relative_to(root).as_posix(),
                "stats_bytes": len(stats_data),
                "stats_sha256": hashlib.sha256(stats_data).hexdigest(),
                "fpk_path": spec["fpk"],
                "fpk_bytes": info.file_bytes,
                "fpk_sha256": info.file_sha256,
                "fpk_payload_sha256": info.payload_sha256,
                "fpk_records": info.record_count,
                "fpk_kind": info.kind,
                "fpk_codec": info.codec,
            }
        )
    return {"schema_version": SCHEMA_VERSION, "dataset": datasets}


def render_type_catalog(document: dict) -> str:
    lines = [
        "# Generated by tools/generate_catalog.py from catalog/sources.toml and",
        "# databases/types/. Do not edit by hand; run",
        "# `python3 tools/generate_catalog.py` after rebuilding TypeDB data.",
        "",
        f"schema_version = {document['schema_version']}",
        "",
    ]
    for dataset in document["dataset"]:
        lines.extend(
            [
                "[[dataset]]",
                f"id = {_quote(dataset['id'])}",
                f"kind = {_quote(dataset['kind'])}",
                f"library = {_quote(dataset['library'])}",
                f"library_version = {_quote(dataset['library_version'])}",
                f"platform = {_quote(dataset['platform'])}",
                f"compiler = {_quote(dataset['compiler'])}",
                f"compiler_version = {_quote(dataset['compiler_version'])}",
                f"optimization = {_quote(dataset['optimization'])}",
                "flags = ["
                + ", ".join(_quote(flag) for flag in dataset["flags"])
                + "]",
                f"toolchain_image = {_quote(dataset['toolchain_image'])}",
                f"function_dataset = {_quote(dataset['function_dataset'])}",
                f"provenance = {_quote(dataset['provenance'])}",
                f"license = {_quote(dataset['license'])}",
                f"jsonl_path = {_quote(dataset['jsonl_path'])}",
                f"jsonl_bytes = {dataset['jsonl_bytes']}",
                f"jsonl_sha256 = {_quote(dataset['jsonl_sha256'])}",
                f"jsonl_records = {dataset['jsonl_records']}",
                f"stats_path = {_quote(dataset['stats_path'])}",
                f"stats_bytes = {dataset['stats_bytes']}",
                f"stats_sha256 = {_quote(dataset['stats_sha256'])}",
                f"fpk_path = {_quote(dataset['fpk_path'])}",
                f"fpk_bytes = {dataset['fpk_bytes']}",
                f"fpk_sha256 = {_quote(dataset['fpk_sha256'])}",
                f"fpk_payload_sha256 = {_quote(dataset['fpk_payload_sha256'])}",
                f"fpk_records = {dataset['fpk_records']}",
                f"fpk_kind = {dataset['fpk_kind']}",
                f"fpk_codec = {dataset['fpk_codec']}",
                "",
            ]
        )
    return "\n".join(lines)


SEMANTIC_CATALOG_KEYS = (
    "id",
    "kind",
    "library",
    "library_version",
    "provenance",
    "license",
    "annotations",
    "reviews",
    "function_datasets",
    "type_datasets",
    "jsonl_path",
    "jsonl_bytes",
    "jsonl_sha256",
    "jsonl_records",
    "stats_path",
    "stats_bytes",
    "stats_sha256",
    "fpk_path",
    "fpk_bytes",
    "fpk_sha256",
    "fpk_payload_sha256",
    "fpk_records",
    "fpk_kind",
    "fpk_codec",
)


def build_semantic_catalog(
    root: Path,
    sources_document: dict,
    provenance_records: dict[str, dict],
) -> dict:
    datasets = []
    for spec in sorted(
        sources_document.get("semantic_build", []), key=lambda item: item["id"]
    ):
        provenance = provenance_records.get(spec["source"])
        if provenance is None:
            raise ValueError(
                f"catalog/sources.toml: {spec['id']}: unknown source provenance {spec['source']!r}"
            )
        out_dir = Path(spec["out_dir"])
        jsonl_rel = (out_dir / "semantics.jsonl").as_posix()
        stats_rel = (out_dir / "semantics.stats.json").as_posix()
        fpk_rel = (out_dir / "semantics.fpk").as_posix()
        for rel in (jsonl_rel, stats_rel, fpk_rel):
            if not (root / rel).is_file():
                raise ValueError(f"missing SemanticDB output {rel}")
        jsonl_records, jsonl_bytes, jsonl_sha256 = _jsonl_stats(root / jsonl_rel)
        stats_data = (root / stats_rel).read_bytes()
        info = inspect_fpk(root / fpk_rel)
        datasets.append(
            {
                "id": spec["id"],
                "kind": "fission.semantic",
                "library": spec["library"],
                "library_version": spec["library_version"],
                "provenance": spec["source"],
                "license": provenance["license"],
                "annotations": spec["annotations"],
                "reviews": spec["reviews"],
                "function_datasets": list(spec["function_datasets"]),
                "type_datasets": list(spec["type_datasets"]),
                "jsonl_path": jsonl_rel,
                "jsonl_bytes": jsonl_bytes,
                "jsonl_sha256": jsonl_sha256,
                "jsonl_records": jsonl_records,
                "stats_path": stats_rel,
                "stats_bytes": len(stats_data),
                "stats_sha256": hashlib.sha256(stats_data).hexdigest(),
                "fpk_path": fpk_rel,
                "fpk_bytes": info.file_bytes,
                "fpk_sha256": info.file_sha256,
                "fpk_payload_sha256": info.payload_sha256,
                "fpk_records": info.record_count,
                "fpk_kind": info.kind,
                "fpk_codec": info.codec,
            }
        )
    return {"schema_version": SCHEMA_VERSION, "dataset": datasets}


def render_semantic_catalog(document: dict) -> str:
    lines = [
        "# Generated by tools/generate_catalog.py from catalog/sources.toml and",
        "# databases/semantics/. Do not edit by hand; run",
        "# `python3 tools/generate_catalog.py` after rebuilding SemanticDB data.",
        "",
        f"schema_version = {document['schema_version']}",
        "",
    ]
    for dataset in document["dataset"]:
        lines.append("[[dataset]]")
        for key in SEMANTIC_CATALOG_KEYS:
            value = dataset[key]
            if isinstance(value, list):
                rendered = "[" + ", ".join(_quote(item) for item in value) + "]"
            elif isinstance(value, int):
                rendered = str(value)
            else:
                rendered = _quote(value)
            lines.append(f"{key} = {rendered}")
        lines.append("")
    return "\n".join(lines)


def _quote(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def render_manifest(document: dict) -> str:
    lines = [
        "# Generated by tools/generate_catalog.py from signatures/fid and",
        "# catalog/provenance.toml. Do not edit by hand; run",
        "# `python3 tools/generate_catalog.py` after changing data or provenance.",
        "",
        f"schema_version = {document['schema_version']}",
        "",
    ]
    for dataset in document["dataset"]:
        lines.extend(
            [
                "[[dataset]]",
                f"id = {_quote(dataset['id'])}",
                f"kind = {_quote(dataset['kind'])}",
                f"format = {_quote(dataset['format'])}",
                f"provenance = {_quote(dataset['provenance'])}",
                f"license = {_quote(dataset['license'])}",
            ]
        )
        for table in dataset["table"]:
            lines.extend(
                [
                    "",
                    "  [[dataset.table]]",
                    f"  path = {_quote(table['path'])}",
                    f"  role = {_quote(table['role'])}",
                    f"  fp_kind = {table['fp_kind']}",
                    f"  codec = {table['codec']}",
                    f"  bytes = {table['bytes']}",
                    f"  records = {table['records']}",
                    f"  sha256 = {_quote(table['sha256'])}",
                    f"  payload_sha256 = {_quote(table['payload_sha256'])}",
                ]
            )
        lines.append("")
    return "\n".join(lines)
