"""FPK kind/index registry and FKB semantic validation for FPK2 tables.

FPK2's generic validator proves the container is structurally valid. This
module checks a table against the kind registry and verifies that every index
key is derived from the actual canonical row content, that index coverage is
complete, and that key types/uniqueness match the registry.
"""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any, Callable, Mapping

from fpk2 import (
    Fpk2Error,
    Fpk2Reader,
    KEY_TYPES,
    encode_key,
    open_fpk2,
)

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_REGISTRY = ROOT / "schemas" / "fpk-kinds.toml"


class RegistryError(ValueError):
    """Malformed kind/index registry document."""


class Fpk2SemanticError(ValueError):
    """An FPK2 table is structurally valid but violates its domain contract."""


CARDINALITIES = {"exactly_one", "zero_or_one", "zero_or_many", "one_or_many"}


def _cardinality_allows(cardinality: str, count: int) -> bool:
    if cardinality == "exactly_one":
        return count == 1
    if cardinality == "zero_or_one":
        return count in (0, 1)
    if cardinality == "one_or_many":
        return count >= 1
    if cardinality == "zero_or_many":
        return count >= 0
    raise RegistryError(f"unknown cardinality {cardinality!r}")


def load_registry(path: Path = DEFAULT_REGISTRY) -> dict[int, dict[str, Any]]:
    document = tomllib.loads(path.read_text(encoding="utf-8"))
    if document.get("schema_version") != 1:
        raise RegistryError("unsupported fpk-kinds schema_version")
    kinds: dict[int, dict[str, Any]] = {}
    domains: set[str] = set()
    for kind in document.get("kind", []):
        kind_id = kind.get("id")
        if isinstance(kind_id, bool) or not isinstance(kind_id, int) or not 0 <= kind_id <= 0xFFFF:
            raise RegistryError(f"invalid kind id {kind_id!r}")
        if kind_id in kinds:
            raise RegistryError(f"duplicate kind {kind_id}")
        domain = kind.get("domain")
        if not isinstance(domain, str) or not domain or domain in domains:
            raise RegistryError(f"kind {kind_id}: invalid or duplicate domain {domain!r}")
        domains.add(domain)
        formats = kind.get("allowed_formats")
        if not isinstance(formats, list) or not formats or any(f not in ("fpk1", "fpk2") for f in formats):
            raise RegistryError(f"kind {kind_id}: invalid allowed_formats")
        if len(set(formats)) != len(formats):
            raise RegistryError(f"kind {kind_id}: duplicate allowed_formats")
        index_list = kind.get("indexes")
        if not isinstance(index_list, list) or any(not isinstance(n, str) or not n for n in index_list):
            raise RegistryError(f"kind {kind_id}: invalid indexes list")
        if len(set(index_list)) != len(index_list):
            raise RegistryError(f"kind {kind_id}: duplicate index name in indexes")
        subtables = kind.get("index", [])
        if not isinstance(subtables, list):
            raise RegistryError(f"kind {kind_id}: index spec must be an array of tables")
        subtable_names = [entry.get("name") for entry in subtables]
        if subtable_names != index_list:
            raise RegistryError(
                f"kind {kind_id}: indexes list {index_list!r} does not match [[kind.index]] names {subtable_names!r}"
            )
        indexes: dict[str, dict[str, Any]] = {}
        for entry in subtables:
            name = entry["name"]
            key_type = entry.get("key_type")
            if key_type not in KEY_TYPES:
                raise RegistryError(f"kind {kind_id} index {name}: invalid key_type {key_type!r}")
            unique = entry.get("unique")
            if not isinstance(unique, bool):
                raise RegistryError(f"kind {kind_id} index {name}: unique must be boolean")
            cardinality = entry.get("cardinality")
            if cardinality not in CARDINALITIES:
                raise RegistryError(
                    f"kind {kind_id} index {name}: cardinality must be one of {sorted(CARDINALITIES)}"
                )
            indexes[name] = {
                "key_type": key_type,
                "unique": unique,
                "cardinality": cardinality,
            }
        fpk1_key = kind.get("fpk1_key")
        if "fpk1" in formats and (not isinstance(fpk1_key, str) or not fpk1_key):
            raise RegistryError(f"kind {kind_id}: fpk1 format requires fpk1_key")
        if "fpk2" in formats and not indexes:
            raise RegistryError(f"kind {kind_id}: fpk2 format requires at least one index")
        kinds[kind_id] = {
            "id": kind_id,
            "domain": domain,
            "status": kind.get("status"),
            "allowed_formats": set(formats),
            "fpk1_key": fpk1_key,
            "indexes": indexes,
            "raw_indexes": index_list,
        }
    if not kinds:
        raise RegistryError("registry has no kinds")
    return kinds


RowExtractor = Callable[[int, str], Any]


def validate_fpk2_semantics(
    table: bytes | Fpk2Reader,
    kind: int,
    extractors: Mapping[str, RowExtractor],
    *,
    registry: Mapping[int, dict[str, Any]] | None = None,
) -> Fpk2Reader:
    """Validate registry match and canonical index key derivation for a table.

    ``extractors`` maps every registered index name for ``kind`` to a function
    ``(row_ordinal, row_text) -> lookup key``. The function must be a pure
    canonical derivation from the row content. Validation requires:
    - the kind exists and allows FPK2;
    - the table's kind matches ``kind``;
    - the table's index set exactly matches the registry for the kind;
    - each index's key type and uniqueness flags match the registry;
    - for every index, the set of entries is exactly one entry per row and each
      key equals the extractor's canonical key for that row (sorted by raw key
      bytes then row ordinal).
    """

    registry = load_registry() if registry is None else registry
    spec = registry.get(kind)
    if spec is None:
        raise Fpk2SemanticError(f"kind {kind} is not in the FPK kind registry")
    if "fpk2" not in spec["allowed_formats"]:
        raise Fpk2SemanticError(f"kind {kind} does not allow the FPK2 format")
    if isinstance(table, (bytes, bytearray)):
        try:
            reader = open_fpk2(bytes(table))
        except Fpk2Error as exc:
            raise Fpk2SemanticError(f"invalid FPK2 container: {exc}") from exc
    elif isinstance(table, Fpk2Reader):
        reader = table
    else:
        raise Fpk2SemanticError("table must be FPK2 bytes or an Fpk2Reader")
    if reader.info.kind != kind:
        raise Fpk2SemanticError(
            f"FPK2 header kind {reader.info.kind} does not match requested kind {kind}"
        )
    expected_indexes = set(spec["indexes"].keys())
    actual_indexes = set(reader.info.indexes)
    if actual_indexes != expected_indexes:
        missing = sorted(expected_indexes - actual_indexes)
        extra = sorted(actual_indexes - expected_indexes)
        raise Fpk2SemanticError(
            f"kind {kind} index set mismatch; missing={missing} extra={extra}"
        )
    if set(extractors.keys()) != expected_indexes:
        raise Fpk2SemanticError("extractors must provide every registered index")
    for name in sorted(expected_indexes):
        expected = spec["indexes"][name]
        meta = reader.index_meta(name)
        if meta["key_type"] != expected["key_type"]:
            raise Fpk2SemanticError(
                f"kind {kind} index {name}: key_type {meta['key_type']} != registry {expected['key_type']}"
            )
        if meta["unique"] != expected["unique"]:
            raise Fpk2SemanticError(
                f"kind {kind} index {name}: unique {meta['unique']} != registry {expected['unique']}"
            )
        entries = reader.index_entries(name)
        cardinality = expected["cardinality"]
        expected_entries: list[tuple[bytes, int]] = []
        extractor = extractors[name]
        for ordinal in range(reader.info.record_count):
            row = reader.get_row(ordinal)
            try:
                raw_value = extractor(ordinal, row)
                if raw_value is None:
                    values = []
                elif isinstance(raw_value, (list, tuple)):
                    values = list(raw_value)
                else:
                    values = [raw_value]
            except (Fpk2Error, ValueError, KeyError, TypeError) as exc:
                raise Fpk2SemanticError(
                    f"kind {kind} index {name}: canonical key for row {ordinal} failed: {exc}"
                ) from exc
            if not _cardinality_allows(cardinality, len(values)):
                raise Fpk2SemanticError(
                    f"kind {kind} index {name}: row {ordinal} has {len(values)} keys, "
                    f"violates cardinality {cardinality}"
                )
            row_keys: list[bytes] = []
            for value in values:
                try:
                    key_bytes = encode_key(expected["key_type"], value)
                except (Fpk2Error, ValueError, KeyError, TypeError) as exc:
                    raise Fpk2SemanticError(
                        f"kind {kind} index {name}: canonical key for row {ordinal} failed: {exc}"
                    ) from exc
                if key_bytes in row_keys:
                    raise Fpk2SemanticError(
                        f"kind {kind} index {name}: duplicate key for row {ordinal}"
                    )
                row_keys.append(key_bytes)
                expected_entries.append((key_bytes, ordinal))
        expected_entries.sort(key=lambda item: (item[0], item[1]))
        if expected["unique"]:
            keys = [key for key, _ in expected_entries]
            if len(keys) != len(set(keys)):
                raise Fpk2SemanticError(
                    f"kind {kind} index {name}: extractor yields duplicate keys for unique index"
                )
        if entries != expected_entries:
            # Find the first differing entry for a useful diagnostic.
            for position, (actual, wanted) in enumerate(zip(entries, expected_entries)):
                if actual != wanted:
                    raise Fpk2SemanticError(
                        f"kind {kind} index {name}: entry {position} key/ordinal does not match row content"
                    )
            raise Fpk2SemanticError(
                f"kind {kind} index {name}: entries do not match canonical row keys"
            )
    return reader
