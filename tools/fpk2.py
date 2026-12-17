"""FPK2 writer, random-access reader and validator.

The normative physical format is documented in ``docs/FPK2_SPEC.md``. FPK2 is
the FKB v2 multi-index runtime container; FPK1 support stays in ``fpk.py``.
"""

from __future__ import annotations

import bisect
import hashlib
import struct
import zlib
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

MAGIC = b"FPK2"
VERSION = 1
HEADER_SIZE = 64
SECTION_ENTRY_SIZE = 96
SECTION_NAME_FIELD = 32
ALIGNMENT = 8
MAX_EXPANSION = 1024

CODEC_RAW = 0
CODEC_ZLIB = 1

SECTION_ROW_BLOCK = 1
SECTION_ROW_DIRECTORY = 2
SECTION_INDEX = 3

KEY_UTF8 = 1
KEY_BYTES = 2
KEY_SHA256 = 3
KEY_TYPES = {"utf8": KEY_UTF8, "bytes": KEY_BYTES, "sha256": KEY_SHA256}
KEY_TYPE_NAMES = {value: name for name, value in KEY_TYPES.items()}
INDEX_CARDINALITIES = {"exactly_one", "zero_or_one", "zero_or_many", "one_or_many"}

HEADER_STRUCT = struct.Struct("<4sHHHHIQIIQQ16s")
SECTION_STRUCT = struct.Struct("<HHHH32sQQQ32s")
ROW_DIR_STRUCT = struct.Struct("<QIIQ")
INDEX_HEADER_STRUCT = struct.Struct("<BBH4xQ")
INDEX_ENTRY_HEADER = struct.Struct("<I")
INDEX_ROW_STRUCT = struct.Struct("<Q")
assert HEADER_STRUCT.size == HEADER_SIZE
assert SECTION_STRUCT.size == SECTION_ENTRY_SIZE
assert ROW_DIR_STRUCT.size == 24
assert INDEX_HEADER_STRUCT.size == 16


class Fpk2Error(ValueError):
    """The bytes are not a valid FPK2 file or violate the format contract."""


@dataclass(frozen=True)
class Fpk2Section:
    section_type: int
    codec: int
    flags: int
    name: str
    offset: int
    stored_len: int
    raw_len: int
    sha256: str


@dataclass(frozen=True)
class Fpk2Info:
    file_bytes: int
    kind: int
    record_count: int
    block_target: int
    section_count: int
    index_count: int
    indexes: tuple[str, ...]
    file_sha256: str


def _align(value: int, alignment: int = ALIGNMENT) -> int:
    return (value + alignment - 1) // alignment * alignment


def _within_expansion(stored_len: int, raw_len: int) -> bool:
    return raw_len <= (stored_len + 64) * MAX_EXPANSION


def _encode_key(key_type: str, key: Any) -> bytes:
    if key_type == "utf8":
        if not isinstance(key, str) or not key:
            raise Fpk2Error("utf8 index key must be a non-empty string")
        return key.encode("utf-8")
    if key_type == "bytes":
        if not isinstance(key, (bytes, bytearray)) or not key:
            raise Fpk2Error("bytes index key must be non-empty bytes")
        return bytes(key)
    if key_type == "sha256":
        if not isinstance(key, str) or len(key) != 64:
            raise Fpk2Error("sha256 index key must be 64 lowercase hex characters")
        try:
            raw = bytes.fromhex(key)
        except ValueError as exc:
            raise Fpk2Error("sha256 index key must be lowercase hex") from exc
        if key != key.lower() or len(raw) != 32:
            raise Fpk2Error("sha256 index key must be 64 lowercase hex characters")
        return raw
    raise Fpk2Error(f"unknown key type {key_type!r}")


def _section_name(name: str) -> bytes:
    raw = name.encode("utf-8")
    if not raw or len(raw) > SECTION_NAME_FIELD:
        raise Fpk2Error(f"section name {name!r} must be 1..{SECTION_NAME_FIELD} UTF-8 bytes")
    return raw


def _pack_zlib(raw: bytes) -> bytes:
    return zlib.compress(raw, 9)


def _decompress_section(section: Fpk2Section, stored: bytes) -> bytes:
    if len(stored) != section.stored_len:
        raise Fpk2Error(f"section {section.name!r} stored length mismatch")
    if section.codec == CODEC_RAW:
        if section.stored_len != section.raw_len:
            raise Fpk2Error(f"raw section {section.name!r} length mismatch")
        raw = stored
    elif section.codec == CODEC_ZLIB:
        if not _within_expansion(section.stored_len, section.raw_len):
            raise Fpk2Error(f"section {section.name!r} expands beyond the format ratio")
        try:
            raw = zlib.decompress(stored)
        except zlib.error as exc:
            raise Fpk2Error(f"section {section.name!r} zlib error: {exc}") from exc
    else:
        raise Fpk2Error(f"unknown section codec {section.codec}")
    if len(raw) != section.raw_len:
        raise Fpk2Error(f"section {section.name!r} raw length mismatch")
    return raw


def pack_fpk2(
    kind: int,
    records: Sequence[Mapping[str, Any]],
    indexes: Mapping[str, Mapping[str, Any]],
    *,
    block_target: int = 65536,
) -> bytes:
    """Build a deterministic FPK2 file.

    Each record is ``{"row": str, "indexes": {index_name: key}}``. Index
    definitions are ``{"key_type": "utf8"|"bytes"|"sha256", "unique": bool}``.
    Row ordinals follow the input order; callers supply canonical ordering.
    """

    if isinstance(kind, bool) or not isinstance(kind, int) or not 0 <= kind <= 0xFFFF:
        raise Fpk2Error("kind must be an unsigned 16-bit integer")
    if isinstance(block_target, bool) or not isinstance(block_target, int) or block_target < 256:
        raise Fpk2Error("block_target must be an integer >= 256")
    if not isinstance(indexes, Mapping) or not indexes:
        raise Fpk2Error("at least one named index is required")
    normalized_indexes: dict[str, dict[str, Any]] = {}
    for name in sorted(indexes):
        if not isinstance(name, str) or not name or any(c in name for c in ":\n\r\t "):
            raise Fpk2Error(f"invalid index name {name!r}")
        spec = indexes[name]
        if not isinstance(spec, Mapping):
            raise Fpk2Error(f"index {name!r} spec must be an object")
        key_type = spec.get("key_type")
        if key_type not in KEY_TYPES:
            raise Fpk2Error(f"index {name!r} has unsupported key_type {key_type!r}")
        unique = spec.get("unique", True)
        if not isinstance(unique, bool):
            raise Fpk2Error(f"index {name!r} unique must be boolean")
        cardinality = spec.get("cardinality")
        if cardinality is not None and cardinality not in INDEX_CARDINALITIES:
            raise Fpk2Error(f"index {name!r} has unsupported cardinality {cardinality!r}")
        normalized_indexes[name] = {
            "key_type": key_type,
            "unique": unique,
            "cardinality": cardinality,
        }

    rows: list[str] = []
    index_entries: dict[str, list[tuple[bytes, int]]] = {name: [] for name in normalized_indexes}
    seen_unique: dict[str, set[bytes]] = {
        name: set() for name, spec in normalized_indexes.items() if spec["unique"]
    }
    for ordinal, record in enumerate(records):
        if not isinstance(record, Mapping):
            raise Fpk2Error("record must be an object")
        row = record.get("row")
        if not isinstance(row, str) or not row:
            raise Fpk2Error("record row must be a non-empty string")
        if "\n" in row or "\r" in row:
            raise Fpk2Error("record row must not contain literal newlines")
        row.encode("utf-8")
        keys = record.get("indexes", {})
        if not isinstance(keys, Mapping):
            raise Fpk2Error(f"record {ordinal} indexes must be an object")
        extra_keys = set(keys.keys()) - set(normalized_indexes)
        if extra_keys:
            raise Fpk2Error(
                f"record {ordinal} provides undeclared indexes: {sorted(extra_keys)}"
            )
        rows.append(row)
        for name, spec in normalized_indexes.items():
            raw_value = keys.get(name)
            if raw_value is None:
                values = []
            elif isinstance(raw_value, (list, tuple)):
                values = list(raw_value)
            else:
                values = [raw_value]
            cardinality = spec["cardinality"]
            if cardinality is not None:
                if cardinality == "exactly_one":
                    allowed = len(values) == 1
                elif cardinality == "zero_or_one":
                    allowed = len(values) in (0, 1)
                elif cardinality == "one_or_many":
                    allowed = len(values) >= 1
                else:  # zero_or_many
                    allowed = True
                if not allowed:
                    raise Fpk2Error(
                        f"record {ordinal} index {name!r} has {len(values)} keys, "
                        f"violates cardinality {cardinality}"
                    )
            row_keys: set[bytes] = set()
            for value in values:
                key_bytes = _encode_key(spec["key_type"], value)
                if key_bytes in row_keys:
                    raise Fpk2Error(
                        f"record {ordinal} index {name!r} repeats a key"
                    )
                row_keys.add(key_bytes)
                if spec["unique"]:
                    if key_bytes in seen_unique[name]:
                        raise Fpk2Error(f"unique index {name!r} has duplicate key")
                    seen_unique[name].add(key_bytes)
                index_entries[name].append((key_bytes, ordinal))

    if not rows:
        raise Fpk2Error("FPK2 table must contain at least one record")

    # Row blocks: greedy grouping by block_target, never splitting a row.
    blocks: list[list[str]] = []
    current: list[str] = []
    current_size = 0
    for row in rows:
        row_size = len(row.encode("utf-8")) + 1
        if current and current_size + row_size > block_target:
            blocks.append(current)
            current = []
            current_size = 0
        current.append(row)
        current_size += row_size
    if current:
        blocks.append(current)

    sections: list[dict[str, Any]] = []
    row_directory = bytearray()
    first_row = 0
    for block_index, block in enumerate(blocks):
        raw_rows = "".join(row + "\n" for row in block).encode("utf-8")
        stored = _pack_zlib(raw_rows)
        sections.append(
            {
                "type": SECTION_ROW_BLOCK,
                "codec": CODEC_ZLIB,
                "flags": 0,
                "name": f"row:{block_index:08d}",
                "stored": stored,
                "raw": raw_rows,
            }
        )
        row_directory.extend(
            ROW_DIR_STRUCT.pack(first_row, block_index, len(block), 0)
        )
        first_row += len(block)
    sections.append(
        {
            "type": SECTION_ROW_DIRECTORY,
            "codec": CODEC_RAW,
            "flags": 0,
            "name": "__row_directory",
            "stored": bytes(row_directory),
            "raw": bytes(row_directory),
        }
    )

    for name in sorted(index_entries):
        spec = normalized_indexes[name]
        entries = sorted(index_entries[name], key=lambda item: (item[0], item[1]))
        raw = bytearray()
        raw.extend(
            INDEX_HEADER_STRUCT.pack(
                KEY_TYPES[spec["key_type"]],
                0,
                1 if spec["unique"] else 0,
                len(entries),
            )
        )
        for key_bytes, ordinal in entries:
            raw.extend(INDEX_ENTRY_HEADER.pack(len(key_bytes)))
            raw.extend(key_bytes)
            raw.extend(INDEX_ROW_STRUCT.pack(ordinal))
        raw_bytes = bytes(raw)
        sections.append(
            {
                "type": SECTION_INDEX,
                "codec": CODEC_ZLIB,
                "flags": 0,
                "name": f"index:{name}",
                "stored": _pack_zlib(raw_bytes),
                "raw": raw_bytes,
            }
        )

    section_count = len(sections)
    section_dir_offset = HEADER_SIZE
    directory_end = section_dir_offset + section_count * SECTION_ENTRY_SIZE
    cursor = _align(directory_end)
    directory_entries = bytearray()
    payload = bytearray()
    for section in sections:
        name_bytes = _section_name(section["name"])
        stored = section["stored"]
        offset = cursor
        if offset > len(payload) + _align(directory_end):
            payload.extend(b"\0" * (offset - (_align(directory_end) + len(payload))))
        payload.extend(stored)
        cursor = _align(offset + len(stored))
        if cursor > _align(directory_end) + len(payload):
            payload.extend(b"\0" * (cursor - (_align(directory_end) + len(payload))))
        directory_entries.extend(
            SECTION_STRUCT.pack(
                section["type"],
                section["codec"],
                section["flags"],
                len(name_bytes),
                name_bytes.ljust(SECTION_NAME_FIELD, b"\0"),
                offset,
                len(stored),
                len(section["raw"]),
                hashlib.sha256(stored).digest(),
            )
        )
    # Padding between directory and first section.
    prefix_padding = b"\0" * (_align(directory_end) - directory_end)
    total_file_size = _align(directory_end) + len(payload)
    header = HEADER_STRUCT.pack(
        MAGIC,
        VERSION,
        HEADER_SIZE,
        kind,
        0,
        block_target,
        len(rows),
        section_count,
        len(normalized_indexes),
        section_dir_offset,
        total_file_size,
        b"\0" * 16,
    )
    data = bytes(header) + bytes(directory_entries) + prefix_padding + bytes(payload)
    if len(data) != total_file_size:
        raise AssertionError("internal FPK2 size mismatch")
    return data


class Fpk2Reader:
    """Validated FPK2 reader with lazy index and row-block loading.

    Decompressed row blocks and parsed indexes are cached with a bounded LRU
    (``cache_budget_bytes``); the row directory is always retained because it
    is needed to locate every row block. The cache budget counts decompressed
    payload bytes only and is not a process RSS guarantee.
    """

    def __init__(self, data: bytes, *, cache_budget_bytes: int = 32 * 1024 * 1024):
        if not isinstance(data, (bytes, bytearray)):
            raise Fpk2Error("FPK2 input must be bytes")
        if isinstance(cache_budget_bytes, bool) or not isinstance(cache_budget_bytes, int) or cache_budget_bytes < 0:
            raise Fpk2Error("cache_budget_bytes must be a non-negative integer")
        self._data = bytes(data)
        self._cache_budget_bytes = cache_budget_bytes
        self._cache_order: OrderedDict[str, int] = OrderedDict()
        self._cache_bytes = 0
        self._decompressed_cache: dict[int, bytes] = {}
        self._index_cache: dict[str, list[tuple[bytes, int]]] = {}
        self._row_block_cache: dict[int, list[str]] = {}
        self.loaded_row_blocks = 0
        self.loaded_indexes = 0
        self._parse()

    @property
    def info(self) -> Fpk2Info:
        return self._info

    @property
    def cache_bytes(self) -> int:
        return self._cache_bytes

    @property
    def cache_budget_bytes(self) -> int:
        return self._cache_budget_bytes

    def _forget_cache_key(self, key: str) -> None:
        if key.startswith("block:"):
            block_index = int(key.split(":", 1)[1])
            self._row_block_cache.pop(block_index, None)
            if block_index < len(self._row_blocks):
                section = self._row_blocks[block_index][0]
                self._decompressed_cache.pop(id(section), None)
        elif key.startswith("index:"):
            name = key.split(":", 1)[1]
            self._index_cache.pop(name, None)
            section = self._index_sections.get(name)
            if section is not None:
                self._decompressed_cache.pop(id(section), None)

    def _remember(self, key: str, size: int) -> None:
        if key in self._cache_order:
            self._cache_bytes -= self._cache_order.pop(key)
            self._cache_order[key] = size
            self._cache_bytes += size
        elif size <= self._cache_budget_bytes:
            self._cache_order[key] = size
            self._cache_bytes += size
        else:
            # A single entry larger than the whole budget is not cached, but is
            # still returned to the current caller.
            self._forget_cache_key(key)
            return
        while self._cache_bytes > self._cache_budget_bytes and self._cache_order:
            victim, victim_size = self._cache_order.popitem(last=False)
            self._cache_bytes -= victim_size
            self._forget_cache_key(victim)
        if key in self._cache_order:
            self._cache_order.move_to_end(key)

    def index_entries(self, name: str) -> list[tuple[bytes, int]]:
        """Return validated sorted (raw key bytes, row ordinal) entries.

        An index section is loaded lazily; duplicate keys are preserved in
        row-ordinal order. Callers must not mutate the returned list.
        """

        return list(self._parse_index(name))

    def _parse(self) -> None:
        data = self._data
        if len(data) < HEADER_SIZE:
            raise Fpk2Error("shorter than the 64-byte FPK2 header")
        (
            magic,
            version,
            header_size,
            kind,
            flags,
            block_target,
            record_count,
            section_count,
            index_count,
            section_dir_offset,
            total_file_size,
            reserved,
        ) = HEADER_STRUCT.unpack_from(data, 0)
        if magic != MAGIC:
            raise Fpk2Error(f"bad magic {magic!r}")
        if version != VERSION:
            raise Fpk2Error(f"unsupported FPK2 version {version}")
        if header_size != HEADER_SIZE:
            raise Fpk2Error("invalid FPK2 header size")
        if flags != 0:
            raise Fpk2Error("unsupported FPK2 header flags")
        if reserved != b"\0" * 16:
            raise Fpk2Error("non-zero reserved header bytes")
        if block_target < 256:
            raise Fpk2Error("invalid block target")
        if section_dir_offset != HEADER_SIZE:
            raise Fpk2Error("section directory must start at offset 64")
        if section_count == 0:
            raise Fpk2Error("FPK2 file has no sections")
        if total_file_size != len(data):
            raise Fpk2Error("file size does not match header total_file_size")
        if header_size + section_count * SECTION_ENTRY_SIZE > len(data) or (
            header_size + section_count * SECTION_ENTRY_SIZE > total_file_size
        ):
            raise Fpk2Error("section directory out of range")

        sections: list[Fpk2Section] = []
        names: set[str] = set()
        for index in range(section_count):
            offset_in_file = HEADER_SIZE + index * SECTION_ENTRY_SIZE
            (
                section_type,
                codec,
                sec_flags,
                name_len,
                raw_name,
                offset,
                stored_len,
                raw_len,
                digest,
            ) = SECTION_STRUCT.unpack_from(data, offset_in_file)
            if section_type not in (SECTION_ROW_BLOCK, SECTION_ROW_DIRECTORY, SECTION_INDEX):
                raise Fpk2Error(f"unknown section type {section_type}")
            if codec not in (CODEC_RAW, CODEC_ZLIB):
                raise Fpk2Error(f"unknown section codec {codec}")
            if sec_flags != 0:
                raise Fpk2Error("unsupported section flags")
            if not 1 <= name_len <= SECTION_NAME_FIELD:
                raise Fpk2Error("invalid section name length")
            name_field = raw_name[:name_len]
            if raw_name[name_len:] != b"\0" * (SECTION_NAME_FIELD - name_len):
                raise Fpk2Error("non-zero padding in section name")
            try:
                name = name_field.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise Fpk2Error("section name is not UTF-8") from exc
            if name in names:
                raise Fpk2Error(f"duplicate section name {name!r}")
            names.add(name)
            if offset % ALIGNMENT != 0:
                raise Fpk2Error(f"section {name!r} offset is not 8-byte aligned")
            if offset + stored_len > len(data) or offset < _align(
                HEADER_SIZE + section_count * SECTION_ENTRY_SIZE
            ):
                raise Fpk2Error(f"section {name!r} out of range")
            if codec == CODEC_RAW and stored_len != raw_len:
                raise Fpk2Error(f"raw section {name!r} length mismatch")
            if not _within_expansion(stored_len, raw_len):
                raise Fpk2Error(f"section {name!r} exceeds expansion ratio")
            stored = data[offset : offset + stored_len]
            if hashlib.sha256(stored).hexdigest() != digest.hex():
                raise Fpk2Error(f"section {name!r} digest mismatch")
            sections.append(
                Fpk2Section(
                    section_type=section_type,
                    codec=codec,
                    flags=sec_flags,
                    name=name,
                    offset=offset,
                    stored_len=stored_len,
                    raw_len=raw_len,
                    sha256=digest.hex(),
                )
            )

        # Sections must not overlap and all padding must be zero.
        ordered = sorted(sections, key=lambda section: section.offset)
        cursor = _align(HEADER_SIZE + section_count * SECTION_ENTRY_SIZE)
        if any(data[HEADER_SIZE + section_count * SECTION_ENTRY_SIZE : cursor]):
            raise Fpk2Error("non-zero directory padding")
        for section in ordered:
            if section.offset < cursor:
                raise Fpk2Error("overlapping FPK2 sections")
            if any(data[cursor : section.offset]):
                raise Fpk2Error("non-zero inter-section padding")
            cursor = _align(section.offset + section.stored_len)
        if any(data[cursor:total_file_size]):
            raise Fpk2Error("non-zero trailing padding")

        row_directories = [s for s in sections if s.section_type == SECTION_ROW_DIRECTORY]
        if len(row_directories) != 1 or row_directories[0].name != "__row_directory":
            raise Fpk2Error("exactly one __row_directory section is required")
        row_dir_section = row_directories[0]
        if row_dir_section.codec != CODEC_RAW:
            raise Fpk2Error("row directory must use raw codec")
        raw_dir = self._decode_section(row_dir_section)
        if len(raw_dir) % ROW_DIR_STRUCT.size != 0:
            raise Fpk2Error("row directory has a truncated entry")
        entries = [
            ROW_DIR_STRUCT.unpack_from(raw_dir, pos)
            for pos in range(0, len(raw_dir), ROW_DIR_STRUCT.size)
        ]
        row_block_sections = [
            s for s in sections if s.section_type == SECTION_ROW_BLOCK
        ]
        row_block_by_index = {i: s for i, s in enumerate(row_block_sections)}
        if len(entries) != len(row_block_sections) or not entries:
            raise Fpk2Error("row directory must cover every row block")
        block_sections_in_order: list[Fpk2Section] = []
        block_first_rows: list[int] = []
        block_row_counts: list[int] = []
        expected_first = 0
        referenced_blocks: set[int] = set()
        for first_row, block_index, row_count, reserved in entries:
            if reserved != 0:
                raise Fpk2Error("non-zero reserved row directory field")
            if first_row != expected_first:
                raise Fpk2Error("row directory first_row values are not contiguous")
            if row_count == 0:
                raise Fpk2Error("empty row block is not allowed")
            if block_index not in row_block_by_index:
                raise Fpk2Error("row directory references unknown row block")
            if block_index in referenced_blocks:
                raise Fpk2Error("row block referenced more than once")
            referenced_blocks.add(block_index)
            section = row_block_by_index[block_index]
            # Block index in the directory is the ordinal among row block sections.
            if section.name != f"row:{block_index:08d}":
                raise Fpk2Error("row block section name does not match its ordinal")
            block_sections_in_order.append(section)
            block_first_rows.append(first_row)
            block_row_counts.append(row_count)
            expected_first += row_count
        if expected_first != record_count:
            raise Fpk2Error("row directory counts do not sum to record_count")
        if len(referenced_blocks) != len(row_block_sections):
            raise Fpk2Error("unreferenced row block section")
        self._row_blocks = list(
            zip(block_sections_in_order, block_first_rows, block_row_counts)
        )
        self._first_rows = block_first_rows

        index_sections = {
            s.name[len("index:") :]: s
            for s in sections
            if s.section_type == SECTION_INDEX
        }
        for section in sections:
            if section.section_type == SECTION_INDEX:
                if not section.name.startswith("index:") or len(section.name) <= len("index:"):
                    raise Fpk2Error("invalid index section name")
            elif section.section_type == SECTION_ROW_BLOCK:
                if not section.name.startswith("row:"):
                    raise Fpk2Error("invalid row block section name")
        if len(index_sections) != index_count:
            raise Fpk2Error("index_count does not match index sections")
        if len(index_sections) != len(
            [s for s in sections if s.section_type == SECTION_INDEX]
        ):
            # Duplicate names were already rejected; this is defensive.
            raise Fpk2Error("duplicate index descriptor")
        self._index_sections = index_sections
        self._sections = sections
        self._index_meta: dict[str, dict[str, Any]] = {}
        self._info = Fpk2Info(
            file_bytes=len(data),
            kind=kind,
            record_count=record_count,
            block_target=block_target,
            section_count=section_count,
            index_count=index_count,
            indexes=tuple(sorted(index_sections)),
            file_sha256=hashlib.sha256(data).hexdigest(),
        )

    def _decode_section(self, section: Fpk2Section) -> bytes:
        cached = self._decompressed_cache.get(id(section))
        if cached is not None:
            return cached
        stored = self._data[section.offset : section.offset + section.stored_len]
        raw = _decompress_section(section, stored)
        self._decompressed_cache[id(section)] = raw
        return raw

    def _parse_index(self, name: str) -> list[tuple[bytes, int]]:
        if name in self._index_cache:
            return self._index_cache[name]
        if name not in self._index_sections:
            raise Fpk2Error(f"unknown index {name!r}")
        section = self._index_sections[name]
        raw = self._decode_section(section)
        if len(raw) < INDEX_HEADER_STRUCT.size:
            raise Fpk2Error(f"index {name!r} header is truncated")
        key_type, key_order, flags, entry_count = INDEX_HEADER_STRUCT.unpack_from(raw, 0)
        if key_type not in KEY_TYPE_NAMES:
            raise Fpk2Error(f"index {name!r} has unknown key type")
        if key_order != 0:
            raise Fpk2Error(f"index {name!r} has unsupported key order")
        if flags & ~0x01:
            raise Fpk2Error(f"index {name!r} has unknown flags")
        unique = bool(flags & 0x01)
        key_type_name = KEY_TYPE_NAMES[key_type]
        entries: list[tuple[bytes, int]] = []
        cursor = INDEX_HEADER_STRUCT.size
        previous: tuple[bytes, int] | None = None
        seen_keys: set[bytes] | None = set() if unique else None
        for _ in range(entry_count):
            if cursor + INDEX_ENTRY_HEADER.size > len(raw):
                raise Fpk2Error(f"index {name!r} entry header truncated")
            (key_len,) = INDEX_ENTRY_HEADER.unpack_from(raw, cursor)
            cursor += INDEX_ENTRY_HEADER.size
            if cursor + key_len + INDEX_ROW_STRUCT.size > len(raw):
                raise Fpk2Error(f"index {name!r} entry truncated")
            if key_len == 0 or (key_type == KEY_SHA256 and key_len != 32):
                raise Fpk2Error(f"index {name!r} has invalid key length")
            key_bytes = raw[cursor : cursor + key_len]
            cursor += key_len
            if key_type == KEY_UTF8:
                try:
                    key_bytes.decode("utf-8")
                except UnicodeDecodeError as exc:
                    raise Fpk2Error(f"index {name!r} has invalid UTF-8 key") from exc
            (row_ordinal,) = INDEX_ROW_STRUCT.unpack_from(raw, cursor)
            cursor += INDEX_ROW_STRUCT.size
            if row_ordinal >= self._info.record_count:
                raise Fpk2Error(f"index {name!r} row ordinal out of range")
            current = (key_bytes, row_ordinal)
            if previous is not None and current <= previous:
                raise Fpk2Error(f"index {name!r} is not strictly sorted")
            previous = current
            if seen_keys is not None:
                if key_bytes in seen_keys:
                    raise Fpk2Error(f"unique index {name!r} has duplicate key")
                seen_keys.add(key_bytes)
            entries.append(current)
        if cursor != len(raw):
            raise Fpk2Error(f"index {name!r} has trailing bytes")
        meta = {
            "key_type": key_type_name,
            "unique": unique,
            "entry_count": entry_count,
        }
        self._index_meta[name] = meta
        self._index_cache[name] = entries
        self.loaded_indexes += 1
        self._remember(f"index:{name}", section.raw_len)
        return entries

    def index_meta(self, name: str) -> dict[str, Any]:
        self._parse_index(name)
        return dict(self._index_meta[name])

    def _load_row_block(self, block_index: int) -> list[str]:
        if block_index in self._row_block_cache:
            return self._row_block_cache[block_index]
        section, first_row, row_count = self._row_blocks[block_index]
        raw = self._decode_section(section)
        if not raw.endswith(b"\n"):
            raise Fpk2Error(f"row block {block_index} is not newline terminated")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise Fpk2Error(f"row block {block_index} is not UTF-8") from exc
        rows = text[:-1].split("\n")
        if len(rows) != row_count or any(not row for row in rows):
            raise Fpk2Error(f"row block {block_index} row count mismatch")
        self._row_block_cache[block_index] = rows
        self.loaded_row_blocks += 1
        self._remember(f"block:{block_index}", section.raw_len)
        return rows

    def get_row(self, row_ordinal: int) -> str:
        if isinstance(row_ordinal, bool) or not isinstance(row_ordinal, int):
            raise Fpk2Error("row ordinal must be an integer")
        if row_ordinal < 0 or row_ordinal >= self._info.record_count:
            raise Fpk2Error("row ordinal out of range")
        block_index = bisect.bisect_right(self._first_rows, row_ordinal) - 1
        first_row = self._first_rows[block_index]
        rows = self._load_row_block(block_index)
        return rows[row_ordinal - first_row]

    def lookup(self, index_name: str, key: Any) -> list[str]:
        entries = self._parse_index(index_name)
        spec = self._index_meta[index_name]
        key_bytes = _encode_key(spec["key_type"], key)
        # Entries are sorted by (key_bytes, row_ordinal). Binary search lower bound.
        lo = 0
        hi = len(entries)
        while lo < hi:
            mid = (lo + hi) // 2
            if entries[mid][0] < key_bytes:
                lo = mid + 1
            else:
                hi = mid
        results: list[str] = []
        while lo < len(entries) and entries[lo][0] == key_bytes:
            results.append(self.get_row(entries[lo][1]))
            lo += 1
        return results

    def get_by_row_ordinal(self, row_ordinal: int) -> str:
        return self.get_row(row_ordinal)

    def iter_rows(self):
        for block_index, (_, first_row, row_count) in enumerate(self._row_blocks):
            rows = self._load_row_block(block_index)
            for offset in range(row_count):
                yield first_row + offset, rows[offset]

    def validate_deep(self) -> None:
        """Decompress and fully validate every row block and index."""

        for block_index in range(len(self._row_blocks)):
            self._load_row_block(block_index)
        for name in sorted(self._index_sections):
            self._parse_index(name)


def open_fpk2(
    data: bytes,
    *,
    deep: bool = False,
    cache_budget_bytes: int = 32 * 1024 * 1024,
) -> Fpk2Reader:
    reader = Fpk2Reader(data, cache_budget_bytes=cache_budget_bytes)
    if deep:
        reader.validate_deep()
    return reader


def validate_fpk2(data: bytes) -> Fpk2Info:
    reader = open_fpk2(data, deep=True)
    return reader.info


def encode_key(key_type: str, key: Any) -> bytes:
    """Encode a lookup key using the FPK2 index key-type rules."""

    return _encode_key(key_type, key)
