#!/usr/bin/env python3
"""Generate a deterministic synthetic FKB generation for read-path benchmarks.

The committed zlib generation has about 400 function implementations, which
is too small to show how the FPK2/generation read path scales. This tool
clones the real zlib shard records into ``R`` replicas and assembles one
logical generation from them:

- replica 0 is the committed zlib records, byte for byte;
- replica ``k >= 1`` rewrites every function/type/symbol/semantic entity id
  hash deterministically from ``(seed, k, old hash)``, suffixes zlib
  identifiers with ``_r<k>`` (names, legacy ids, semantic ids), and gives each
  function implementation fresh synthetic code bytes of the original size
  (relocation ranges zeroed, as in the committed object-file hashes), so
  ``code_sha256``/``normalized_code_sha256`` are real digests of known bytes;
- library, compiler/build, runtime, pattern and evidence rows are shared by
  all replicas and stay unchanged.

Every replicated record is re-sealed with the producer code path
(``build_zlib_v2.Builder.seal``: reference normalization, provenance
derivation, a fresh test attestation, trust materialization, claim and record
hashes). Semantic fact claim hashes and fact trust are recomputed the same way
``Builder.build_semantic`` does. Each replica is assembled with
``kb_generation.assemble_generation`` and the sorted per-replica outputs are
merged into the final shard JSONL/FPK2 tables and generation index files, so
memory stays bounded by one replica chunk plus one domain table.

``--validate`` additionally runs the full Python shard validation
(``kb_generation.load_shard``) on every output shard and re-assembles the
whole generation in one pass, checking that the entity and alias index
digests equal the streamed ones. Use it on small sizes; it holds everything
in memory.

The output also contains ``bench-probes.json`` (not referenced by any
manifest): synthetic function bytes for a deterministic sample of replicated
implementations, used by the Rust read-path benchmark for byte-level hits.

Generated data must never be committed; the default output location is under
the gitignored ``target/`` directory.

Usage:
  python3 tools/build_scale_generation.py --impls 10000
  python3 tools/build_scale_generation.py --impls 100000 --block-target 65536
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import heapq
import json
import math
import os
import re
import resource
import shutil
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Iterable, Iterator

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from build_functiondb import normalized_code_sample  # noqa: E402
from build_zlib_v2 import Builder  # noqa: E402
from fpk2 import pack_fpk2  # noqa: E402
from kb_common import canonical_json  # noqa: E402
from kb_extractors import extractors_for_kind  # noqa: E402
from kb_generation import (  # noqa: E402
    PROJECTION_SCHEMA,
    Shard,
    ValidatedShard,
    _load_raw_shard,
    assemble_generation,
    load_shard,
)
from kb_registry import load_registry, validate_fpk2_semantics  # noqa: E402
from kb_semantic import fact_claim_sha256  # noqa: E402

DEFAULT_SOURCE = ROOT / "datasets" / "fkb" / "zlib" / "1.3.1" / "linux-x86_64-gcc-13.3.0"
DEFAULT_OUT_PARENT = ROOT / "target" / "fkb-scale"
# Same row-block target as tools/build_zlib_v2.py.
PRODUCER_BLOCK_TARGET = 4096

REPLICATED_DOMAINS = ("function", "type", "symbol", "semantic")
DOMAIN_TABLES = {
    "function": (20, "functions"),
    "type": (21, "types"),
    "semantic": (22, "semantics"),
    "symbol": (23, "symbols"),
    "library": (24, "libraries"),
    "compiler": (25, "compilers"),
    "provenance": (26, "provenance"),
    "runtime": (27, "runtime"),
    "pattern": (28, "patterns"),
}
COMPATIBILITY_KIND = 29
DERIVED_FIELDS = ("trust", "attestation_refs", "claim_sha256", "record_sha256")
ENTITY_REF_RE = re.compile(
    r"^(fndef|fnimpl|fninst|symbol|typedef|typelayout):(.*):sha256:([0-9a-f]{64})$"
)
TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# References to shared, non-replicated objects keep their exact text.
SHARED_REF_PREFIXES = (
    "evidence:",
    "attestation:",
    "build:",
    "library:",
    "compiler:",
    "abi:",
    "runtime:",
    "observation:",
    "pattern:",
)
# Citation/source locations stay unchanged so evidence rows keep matching.
NO_RENAME_KEYS = {"evidence", "source"}
PROBE_TARGET = 1024
READER_MAX_SECTIONS = 65_535
READER_MAX_FILE_BYTES = 256 * 1024 * 1024


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_sorted_unique_strings(value: list[Any]) -> bool:
    return all(isinstance(item, str) for item in value) and value == sorted(set(value))


class ReplicaRewriter:
    """Deterministic id/name rewriting for one replica."""

    def __init__(self, seed: int, replica: int, vocabulary: frozenset[str]):
        self.replica = replica
        self.suffix = f"_r{replica}"
        self.hex_prefix = f"fkb-scale:{seed}:{replica}:".encode("ascii")
        self.vocabulary = vocabulary
        self.string_memo: dict[tuple[str, bool], str] = {}

    def new_hex(self, old_hex: str) -> str:
        return _sha256_hex(self.hex_prefix + old_hex.encode("ascii"))

    def _rename_token(self, match: re.Match[str]) -> str:
        token = match.group(0)
        return token + self.suffix if token in self.vocabulary else token

    def string(self, value: str, rename: bool) -> str:
        key = (value, rename)
        cached = self.string_memo.get(key)
        if cached is not None:
            return cached
        match = ENTITY_REF_RE.match(value)
        if match:
            prefix, middle, old_hex = match.groups()
            result = f"{prefix}:{middle}:sha256:{self.new_hex(old_hex)}"
        elif value.startswith("semantic:"):
            result = TOKEN_RE.sub(self._rename_token, value)
        elif rename and not value.startswith(SHARED_REF_PREFIXES):
            result = TOKEN_RE.sub(self._rename_token, value)
        else:
            result = value
        self.string_memo[key] = result
        return result

    def value(self, value: Any, rename: bool) -> Any:
        if isinstance(value, str):
            return self.string(value, rename)
        if isinstance(value, dict):
            return {
                key: self.value(child, rename and key not in NO_RENAME_KEYS)
                for key, child in value.items()
            }
        if isinstance(value, list):
            items = [self.value(item, rename) for item in value]
            if value and _is_sorted_unique_strings(value):
                items = sorted(set(items))
            return items
        return value


def synthetic_code(seed: int, entity_id: str, size: int) -> bytes:
    """Deterministic pseudo-random code bytes for one implementation."""

    out = bytearray()
    counter = 0
    base = f"fkb-scale-code:{seed}:{entity_id}:".encode("ascii")
    while len(out) < size:
        out += hashlib.sha256(base + str(counter).encode("ascii")).digest()
        counter += 1
    return bytes(out[:size])


def _relocation_ranges(payload: dict[str, Any]) -> list[tuple[int, int]]:
    ranges = []
    for relocation in payload.get("relocations", []) or []:
        offset = relocation.get("offset")
        width = relocation.get("width")
        if isinstance(offset, int) and isinstance(width, int) and width > 0:
            ranges.append((offset, offset + width))
    return ranges


def _zero_ranges(code: bytes, ranges: list[tuple[int, int]]) -> bytes:
    buffer = bytearray(code)
    for start, end in ranges:
        if end <= len(buffer):
            buffer[start:end] = bytes(end - start)
    return bytes(buffer)


def _fill_ranges(code: bytes, ranges: list[tuple[int, int]]) -> bytes:
    """Simulate linker-resolved relocations: non-zero bytes in each range."""

    buffer = bytearray(code)
    for start, end in ranges:
        if end <= len(buffer):
            buffer[start:end] = bytes((0xA5 + index) & 0xFF for index in range(end - start))
    return bytes(buffer)


def _sealer(evidence_rows: Iterable[dict[str, Any]]) -> SimpleNamespace:
    """Minimal object exposing the attributes used by ``Builder.seal``."""

    return SimpleNamespace(
        evidence={row["id"]: row for row in evidence_rows},
        attestations_by_id={},
        base_evidence_refs=[],
    )


def _identifies_by_bytes(size: int, ranges: list[tuple[int, int]]) -> bool:
    """Whether a lookup by bytes can name the function (FPK3 spec, section 10.2)."""

    masked = len({at for start, end in ranges for at in range(start, end)})
    return size - masked >= (32 if masked else 8)


def replicate_record(
    record: dict[str, Any],
    rewriter: ReplicaRewriter,
    sealer: SimpleNamespace,
    seed: int,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Rewrite one sealed shard record for a replica and re-seal it.

    Returns the sealed record and, for function implementations, a probe
    candidate with the synthetic code bytes.
    """

    original_evidence_refs = list(record.get("evidence_refs", []))
    draft: dict[str, Any] = {}
    for key, value in record.items():
        if key in DERIVED_FIELDS or key == "evidence_refs":
            continue
        if key == "payload":
            draft[key] = rewriter.value(value, rename=True)
        elif key == "legacy_ids":
            draft[key] = rewriter.value(value, rename=True)
        elif key in ("entity_id", "record_id"):
            draft[key] = rewriter.string(value, rename=True)
        else:
            draft[key] = copy.deepcopy(value)

    probe = None
    payload = draft["payload"]
    if draft["domain"] == "function" and draft["record_kind"] == "implementation":
        size = payload.get("size")
        if isinstance(size, int) and size > 0:
            ranges = _relocation_ranges(payload)
            raw = synthetic_code(seed, draft["entity_id"], size)
            normalized = _zero_ranges(raw, ranges)
            original_payload = record["payload"]
            if original_payload.get("code_sha256") == original_payload.get(
                "normalized_code_sha256"
            ):
                # Object-file bytes: relocation fields are already zero.
                raw = normalized
            if "code_sha256" in payload:
                payload["code_sha256"] = _sha256_hex(raw)
            if "normalized_code_sha256" in payload:
                payload["normalized_code_sha256"] = _sha256_hex(normalized)
            if "normalized_code_sample" in payload:
                payload["normalized_code_sample"] = normalized_code_sample(raw, ranges)
            probe = {
                "entity_id": draft["entity_id"],
                "dataset_id": draft["dataset_id"],
                "size": size,
                "raw_hex": raw.hex(),
                "linked_hex": _fill_ranges(normalized, ranges).hex(),
                "has_relocations": bool(ranges),
            }
            # A lookup of too little code could not hit.
            if not _identifies_by_bytes(size, ranges):
                probe = None

    if draft["domain"] == "semantic" and isinstance(payload.get("facts"), list):
        applicability = draft["applicability"]
        for fact in payload["facts"]:
            derivation = fact.get("trust", {}).get("derivation", "ai_assisted")
            fact.pop("trust", None)
            fact.pop("claim_sha256", None)
            claim = fact_claim_sha256(
                fact, subject_ref=draft["entity_id"], applicability=applicability
            )
            fact["trust"] = Builder._materialize_empty_trust(
                None, claim, derivation, applicability
            )
            fact["claim_sha256"] = claim

    sealed = Builder.seal(sealer, draft, extra_evidence=original_evidence_refs)
    return sealed, probe


def compatibility_rows(records: Iterable[dict[str, Any]], dataset_id: str) -> list[dict[str, Any]]:
    rows = []
    for record in records:
        for legacy_id in record.get("legacy_ids", []):
            rows.append(
                {
                    "legacy_id": legacy_id,
                    "target_ref": record["entity_id"],
                    "dataset_id": dataset_id,
                    "namespace": legacy_id.split(":", 1)[0],
                }
            )
    return sorted(rows, key=lambda row: row["legacy_id"])


# ---------------------------------------------------------------------------
# Worker state and chunk processing
# ---------------------------------------------------------------------------

_WORKER: dict[str, Any] = {}


def _load_sources(source_root: Path) -> list[Shard]:
    shard_dirs = sorted(path.parent for path in source_root.glob("*/dataset.json"))
    if not shard_dirs:
        raise SystemExit(f"no shards under {source_root}")
    return [_load_raw_shard(directory) for directory in shard_dirs]


def _vocabulary(shards: Iterable[Shard]) -> frozenset[str]:
    names: set[str] = set()
    for shard in shards:
        for record in shard.records:
            if record.get("domain") not in REPLICATED_DOMAINS:
                continue
            payload = record.get("payload", {})
            names.update(item for item in payload.get("names", []) if isinstance(item, str))
            for key in ("qualified_name", "canonical_name", "mangled", "symbol"):
                if isinstance(payload.get(key), str):
                    names.add(payload[key])
    tokens: set[str] = set()
    for name in names:
        tokens.update(TOKEN_RE.findall(name))
    return frozenset(token for token in tokens if len(token) >= 3)


def _init_worker(source_root: str, seed: int, generation_id: str) -> None:
    shards = _load_sources(Path(source_root))
    _WORKER["shards"] = shards
    _WORKER["vocabulary"] = _vocabulary(shards)
    _WORKER["seed"] = seed
    _WORKER["generation_id"] = generation_id


def _probe_selected(seed: int, entity_id: str, threshold: int) -> bool:
    digest = hashlib.sha256(f"fkb-scale-probe:{seed}:{entity_id}".encode("ascii")).digest()
    return int.from_bytes(digest[:4], "big") < threshold


def _write_tsv(path: Path, rows: list[tuple[str, str]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    rows.sort()
    with path.open("w", encoding="utf-8") as handle:
        for key, line in rows:
            handle.write(f"{key}\t{line}\n")


def _assemble_rows(
    shard_records: dict[str, list[dict[str, Any]]],
    shard_compat: dict[str, list[dict[str, Any]]],
    sources: list[Shard],
    generation_id: str,
) -> tuple[list[tuple[str, str]], list[tuple[str, str]], dict[str, Any]]:
    validated = [
        ValidatedShard(
            shard=Shard(
                dataset_id=source.dataset_id,
                directory=source.directory,
                manifest=source.manifest,
                manifest_sha256=source.manifest_sha256,
                records=tuple(shard_records[source.dataset_id]),
                evidence=(),
                compatibility_rows=tuple(shard_compat[source.dataset_id]),
            ),
            validation={},
        )
        for source in sources
    ]
    generation = assemble_generation(validated, generation_id=generation_id)
    entity_rows = [
        (entity_id, canonical_json(entry)) for entity_id, entry in generation.entities.items()
    ]
    alias_rows = [
        (
            f"{dataset_id}\t{legacy_id}",
            canonical_json(
                {"dataset_id": dataset_id, "legacy_id": legacy_id, "target_ref": target_ref}
            ),
        )
        for (dataset_id, legacy_id), target_ref in generation.aliases.items()
    ]
    return entity_rows, alias_rows, generation.counts


def build_chunk(task: tuple[int, list[int], str, int]) -> dict[str, Any]:
    """Build a chunk of replicas (or the shared base group when replicas == [])."""

    chunk_index, replicas, tmp_dir, probe_threshold = task
    sources: list[Shard] = _WORKER["shards"]
    seed: int = _WORKER["seed"]
    generation_id: str = _WORKER["generation_id"]
    out = Path(tmp_dir) / f"c{chunk_index:05d}"
    domain_rows: dict[tuple[str, str], list[tuple[str, str]]] = {}
    entity_rows: list[tuple[str, str]] = []
    alias_rows: list[tuple[str, str]] = []
    probes: list[tuple[str, str]] = []
    counts_total: dict[str, int] = {}

    groups: list[int | None] = list(replicas) if replicas else [None]
    for replica in groups:
        shard_records: dict[str, list[dict[str, Any]]] = {}
        shard_compat: dict[str, list[dict[str, Any]]] = {}
        for source in sources:
            records: list[dict[str, Any]] = []
            provenance: list[dict[str, Any]] = []
            if replica is None:
                # Shared base group: non-replicated domains and all provenance.
                records = [
                    record
                    for record in source.records
                    if record.get("domain") not in REPLICATED_DOMAINS
                ]
                provenance = list(source.evidence)
            elif replica == 0:
                records = [
                    record
                    for record in source.records
                    if record.get("domain") in REPLICATED_DOMAINS
                ]
            else:
                rewriter = ReplicaRewriter(seed, replica, _WORKER["vocabulary"])
                evidence_rows = [
                    row for row in source.evidence if row["id"].startswith("evidence:")
                ]
                sealer = _sealer(evidence_rows)
                for record in source.records:
                    if record.get("domain") not in REPLICATED_DOMAINS:
                        continue
                    sealed, probe = replicate_record(record, rewriter, sealer, seed)
                    records.append(sealed)
                    if probe is not None and _probe_selected(
                        seed, probe["entity_id"], probe_threshold
                    ):
                        probes.append((probe["entity_id"], json.dumps(probe, sort_keys=True)))
                provenance = list(sealer.attestations_by_id.values())
            compat = compatibility_rows(records, source.dataset_id)
            shard_records[source.dataset_id] = records
            shard_compat[source.dataset_id] = compat
            shard_name = source.directory.name
            for record in records:
                domain_rows.setdefault((shard_name, record["domain"]), []).append(
                    (record["entity_id"], canonical_json(record))
                )
            for row in provenance:
                domain_rows.setdefault((shard_name, "provenance"), []).append(
                    (row["id"], canonical_json(row))
                )
            for row in compat:
                domain_rows.setdefault((shard_name, "compatibility"), []).append(
                    (row["legacy_id"], canonical_json(row))
                )
        entities, aliases, counts = _assemble_rows(
            shard_records, shard_compat, sources, generation_id
        )
        entity_rows.extend(entities)
        alias_rows.extend(aliases)
        for key, value in counts.items():
            if key != "shards":
                counts_total[key] = counts_total.get(key, 0) + value

    for (shard_name, domain), rows in domain_rows.items():
        _write_tsv(out / shard_name / f"{domain}.tsv", rows)
    _write_tsv(out / "entities.tsv", entity_rows)
    _write_tsv(out / "aliases.tsv", alias_rows)
    _write_tsv(out / "probes.tsv", probes)
    return {"chunk": chunk_index, "counts": counts_total}


# ---------------------------------------------------------------------------
# Merge and pack
# ---------------------------------------------------------------------------


def _iter_tsv(path: Path) -> Iterator[str]:
    if not path.exists():
        return
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            yield line


def merged_lines(paths: list[Path]) -> Iterator[tuple[str, str]]:
    """Merge sorted ``key\\tjson`` files; yields (key, json) in key order.

    The tab sorts before every printable key character, so lexicographic line
    order equals key order (the same order as Python ``sorted`` on keys).
    """

    for line in heapq.merge(*(_iter_tsv(path) for path in paths)):
        key, _, text = line.rstrip("\n").rpartition("\t")
        yield key, text


def _index_specs(registry: dict[int, Any], kind: int) -> dict[str, dict[str, Any]]:
    return {
        name: {
            "key_type": spec["key_type"],
            "unique": spec["unique"],
            "cardinality": spec["cardinality"],
        }
        for name, spec in registry[kind]["indexes"].items()
    }


def pack_table(task: tuple[str, str, int, str, list[str], int, bool]) -> dict[str, Any]:
    """Write one shard table (JSONL + FPK2) from merged chunk files."""

    shard_dir, filename, kind, domain, chunk_files, block_target, validate = task
    registry = load_registry()
    extractors = extractors_for_kind(kind)
    index_names = list(registry[kind]["indexes"])
    jsonl_hash = hashlib.sha256()
    packed_rows = []
    previous_key = None
    with (Path(shard_dir) / f"{filename}.jsonl").open("wb") as handle:
        for key, text in merged_lines([Path(path) for path in chunk_files]):
            if key == previous_key:
                raise RuntimeError(f"{shard_dir}/{filename}: duplicate key {key}")
            previous_key = key
            data = (text + "\n").encode("utf-8")
            handle.write(data)
            jsonl_hash.update(data)
            if kind == COMPATIBILITY_KIND:
                indexes = {"legacy_id": json.loads(text)["legacy_id"]}
            else:
                indexes = {}
                for name in index_names:
                    value = extractors[name](0, text)
                    if value is not None:
                        indexes[name] = value
            packed_rows.append({"row": text, "indexes": indexes})
    table = pack_fpk2(kind, packed_rows, _index_specs(registry, kind), block_target=block_target)
    if validate:
        validate_fpk2_semantics(table, kind, extractors, registry=registry)
    (Path(shard_dir) / f"{filename}.fpk").write_bytes(table)
    return {
        "section_count": int.from_bytes(table[24:28], "little"),
        "fpk_bytes": len(table),
        "shard_dir": shard_dir,
        "domain": domain,
        "kind": kind,
        "filename": filename,
        "record_count": len(packed_rows),
        "jsonl_sha256": jsonl_hash.hexdigest(),
        "fpk_sha256": _sha256_hex(table),
    }


def write_index(path: Path, chunk_files: list[Path]) -> dict[str, Any]:
    """Stream a sorted generation index file and its file/JCS digests."""

    file_hash = hashlib.sha256()
    jcs_hash = hashlib.sha256(b"[")
    count = 0
    previous_key = None
    with path.open("wb") as handle:
        for key, text in merged_lines(chunk_files):
            if key == previous_key:
                raise RuntimeError(f"{path.name}: duplicate key {key}")
            previous_key = key
            data = text.encode("utf-8")
            handle.write(data + b"\n")
            file_hash.update(data + b"\n")
            if count:
                jcs_hash.update(b",")
            jcs_hash.update(data)
            count += 1
    jcs_hash.update(b"]")
    return {
        "path": path.name,
        "record_count": count,
        "sha256": file_hash.hexdigest(),
        "jcs_sha256": jcs_hash.hexdigest(),
    }


def _shard_manifest(source: Shard, tables: dict[str, dict[str, Any]]) -> dict[str, Any]:
    manifest = copy.deepcopy(dict(source.manifest))
    domains = {}
    for domain, (kind, filename) in DOMAIN_TABLES.items():
        table = tables[domain]
        domains[domain] = {
            "kind": kind,
            "format": "fpk2",
            "container": filename,
            "jsonl": f"{filename}.jsonl",
            "fpk": f"{filename}.fpk",
            "record_count": table["record_count"],
            "jsonl_sha256": table["jsonl_sha256"],
            "fpk_sha256": table["fpk_sha256"],
        }
    manifest["domains"] = domains
    compat = tables["compatibility"]
    manifest["compatibility"] = {
        "kind": COMPATIBILITY_KIND,
        "format": "fpk2",
        "container": "compatibility",
        "jsonl": "compatibility.jsonl",
        "fpk": "compatibility.fpk",
        "record_count": compat["record_count"],
        "jsonl_sha256": compat["jsonl_sha256"],
        "fpk_sha256": compat["fpk_sha256"],
    }
    return manifest


def _dump_manifest(manifest: dict[str, Any]) -> bytes:
    return (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _raise_open_file_limit() -> None:
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    wanted = 8192 if hard == resource.RLIM_INFINITY else min(hard, 8192)
    if soft < wanted:
        resource.setrlimit(resource.RLIMIT_NOFILE, (wanted, hard))


def validate_output(out_dir: Path, sources: list[Shard], generation_id: str, manifest: dict[str, Any]) -> None:
    """Full Python validation of every shard plus a one-pass re-assembly."""

    validated = []
    for source in sources:
        started = time.monotonic()
        validated.append(load_shard(out_dir / source.directory.name))
        print(
            f"  validated shard {source.directory.name} in {time.monotonic() - started:.1f}s",
            flush=True,
        )
    generation = assemble_generation(validated, generation_id=generation_id)
    if generation.manifest["entity_index_sha256"] != manifest["entity_index_sha256"]:
        raise SystemExit("validation failed: entity index digest differs from one-pass assembly")
    if generation.manifest["alias_index_sha256"] != manifest["alias_index_sha256"]:
        raise SystemExit("validation failed: alias index digest differs from one-pass assembly")
    if generation.manifest["shards"] != manifest["shards"]:
        raise SystemExit("validation failed: shard metadata differs from one-pass assembly")
    print("  one-pass assemble_generation digests match the streamed generation", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--impls", type=int, required=True, help="minimum function implementations")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--source-root", type=Path, default=DEFAULT_SOURCE)
    parser.add_argument("--out", type=Path, help="output generation directory")
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 1)
    parser.add_argument(
        "--block-target",
        type=int,
        default=PRODUCER_BLOCK_TARGET,
        help="FPK2 row-block target bytes (producer default 4096)",
    )
    parser.add_argument(
        "--replicas-per-chunk",
        type=int,
        help="replicas built per worker task (default: min(8, replicas / jobs))",
    )
    parser.add_argument("--validate", action="store_true", help="full Python validation (small sizes)")
    parser.add_argument("--force", action="store_true", help="replace an existing output directory")
    args = parser.parse_args()
    if args.impls <= 0:
        parser.error("--impls must be positive")

    started = time.monotonic()
    _raise_open_file_limit()
    sources = _load_sources(args.source_root)
    impls_per_replica = sum(
        1
        for source in sources
        for record in source.records
        if record.get("domain") == "function" and record.get("record_kind") == "implementation"
    )
    replicas = max(1, math.ceil(args.impls / impls_per_replica))
    generation_id = f"synthetic/fkb-scale/zlib-x{replicas}/seed-{args.seed}"
    out_dir = args.out or DEFAULT_OUT_PARENT / f"impls-{args.impls}-seed-{args.seed}-block-{args.block_target}"
    if out_dir.exists():
        if not args.force:
            raise SystemExit(f"{out_dir} exists; pass --force to replace it")
        shutil.rmtree(out_dir)
    tmp_dir = out_dir.parent / f".{out_dir.name}.tmp"
    if tmp_dir.exists():
        shutil.rmtree(tmp_dir)
    tmp_dir.mkdir(parents=True)
    out_dir.mkdir(parents=True)
    print(
        f"replicas={replicas} impls/replica={impls_per_replica} "
        f"target_impls={replicas * impls_per_replica} out={out_dir}",
        flush=True,
    )

    per_chunk = args.replicas_per_chunk or max(1, min(8, math.ceil(replicas / args.jobs)))
    probe_fraction = min(1.0, PROBE_TARGET / max(1, (replicas - 1) * impls_per_replica))
    probe_threshold = int(probe_fraction * 0xFFFFFFFF)
    tasks: list[tuple[int, list[int], str, int]] = [(0, [], str(tmp_dir), probe_threshold)]
    replica_ids = list(range(replicas))
    for offset in range(0, replicas, per_chunk):
        tasks.append((len(tasks), replica_ids[offset : offset + per_chunk], str(tmp_dir), probe_threshold))
    counts: dict[str, int] = {}
    with ProcessPoolExecutor(
        max_workers=args.jobs,
        initargs=(str(args.source_root), args.seed, generation_id),
        initializer=_init_worker,
    ) as pool:
        for done, result in enumerate(pool.map(build_chunk, tasks), start=1):
            for key, value in result["counts"].items():
                counts[key] = counts.get(key, 0) + value
            if done % max(1, len(tasks) // 10) == 0 or done == len(tasks):
                print(
                    f"  chunks {done}/{len(tasks)} ({time.monotonic() - started:.0f}s)",
                    flush=True,
                )
    replicate_seconds = time.monotonic() - started

    chunk_dirs = sorted(path for path in tmp_dir.iterdir() if path.is_dir())
    pack_tasks = []
    for source in sources:
        shard_dir = out_dir / source.directory.name
        shard_dir.mkdir(parents=True, exist_ok=True)
        tables = dict(DOMAIN_TABLES)
        tables["compatibility"] = (COMPATIBILITY_KIND, "compatibility")
        for domain, (kind, filename) in tables.items():
            files = [str(chunk / source.directory.name / f"{domain}.tsv") for chunk in chunk_dirs]
            pack_tasks.append(
                (str(shard_dir), filename, kind, domain, files, args.block_target, args.validate)
            )
    # Largest tables first for better packing parallelism.
    pack_tasks.sort(
        key=lambda task: -sum(Path(path).stat().st_size for path in task[4] if Path(path).exists())
    )
    table_results: dict[str, dict[str, dict[str, Any]]] = {}
    with ProcessPoolExecutor(max_workers=args.jobs) as pool:
        for result in pool.map(pack_table, pack_tasks):
            table_results.setdefault(result["shard_dir"], {})[result["domain"]] = result
    pack_seconds = time.monotonic() - started - replicate_seconds
    for shard_dir, results in sorted(table_results.items()):
        for domain, result in sorted(results.items()):
            # Default fission_kb::fpk2::ResourceLimits (rust/fission-kb/src/fpk2.rs).
            if result["section_count"] > READER_MAX_SECTIONS or result["fpk_bytes"] > READER_MAX_FILE_BYTES:
                print(
                    f"  warning: {Path(shard_dir).name}/{result['filename']}.fpk has "
                    f"{result['section_count']} sections and {result['fpk_bytes']} bytes; the "
                    "reference reader's default ResourceLimits will reject it",
                    flush=True,
                )
    largest = max(
        (result for results in table_results.values() for result in results.values()),
        key=lambda result: result["section_count"],
    )
    print(
        f"  largest table: {Path(largest['shard_dir']).name}/{largest['filename']}.fpk "
        f"sections={largest['section_count']} bytes={largest['fpk_bytes']}",
        flush=True,
    )

    shard_metadata = []
    for source in sorted(sources, key=lambda shard: shard.dataset_id):
        shard_dir = out_dir / source.directory.name
        shard_manifest = _shard_manifest(source, table_results[str(shard_dir)])
        manifest_bytes = _dump_manifest(shard_manifest)
        (shard_dir / "dataset.json").write_bytes(manifest_bytes)
        shard_metadata.append(
            {
                "dataset_id": source.dataset_id,
                "manifest_sha256": _sha256_hex(manifest_bytes),
                "locator": {"kind": "sibling_directory", "path": source.directory.name},
                "rulesets": shard_manifest.get("rulesets"),
                "domains": {
                    domain: {
                        "kind": info["kind"],
                        "record_count": info["record_count"],
                        "jsonl_sha256": info["jsonl_sha256"],
                        "fpk_sha256": info["fpk_sha256"],
                    }
                    for domain, info in sorted(shard_manifest["domains"].items())
                },
                "compatibility": shard_manifest.get("compatibility"),
            }
        )

    entities = write_index(
        out_dir / "generation-entities.jsonl", [chunk / "entities.tsv" for chunk in chunk_dirs]
    )
    aliases = write_index(
        out_dir / "generation-aliases.jsonl", [chunk / "aliases.tsv" for chunk in chunk_dirs]
    )
    counts["shards"] = len(sources)
    counts["entities_total"] = entities["record_count"]
    counts["aliases_total"] = aliases["record_count"]
    manifest = {
        "schema": "fission-kb/generation/1",
        "generation_id": generation_id,
        "projection_schema": PROJECTION_SCHEMA,
        "shards": shard_metadata,
        "counts": dict(sorted(counts.items())),
        "conflicts": [],
        "entity_index_sha256": entities["jcs_sha256"],
        "alias_index_sha256": aliases["jcs_sha256"],
        "files": {
            "entities": {key: entities[key] for key in ("path", "record_count", "sha256")},
            "aliases": {key: aliases[key] for key in ("path", "record_count", "sha256")},
        },
    }
    (out_dir / "generation.json").write_bytes(_dump_manifest(manifest))

    probes = [
        json.loads(text)
        for _, text in merged_lines([chunk / "probes.tsv" for chunk in chunk_dirs])
    ]
    (out_dir / "bench-probes.json").write_text(
        json.dumps(
            {
                "schema": "fission-kb/scale-bench-probes/1",
                "seed": args.seed,
                "replicas": replicas,
                "function_bytes": probes,
            },
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    shutil.rmtree(tmp_dir)
    total_seconds = time.monotonic() - started
    impl_count = counts.get("entities_build_scoped", 0)
    print(
        f"generation {generation_id}: entities={entities['record_count']} "
        f"aliases={aliases['record_count']} probes={len(probes)} "
        f"build_scoped={impl_count} replicate={replicate_seconds:.1f}s "
        f"pack={pack_seconds:.1f}s total={total_seconds:.1f}s",
        flush=True,
    )
    if args.validate:
        validate_output(out_dir, sources, generation_id, manifest)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
