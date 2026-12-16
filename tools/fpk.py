"""Minimal, dependency-free validator for Fission FPK1 packs.

This mirrors the structural and digest checks in
`crates/fission-signatures/src/fpk.rs` in the Fission repository. It does not
decompress blocks; it verifies that the file is well formed and that its
payload and optional hash index match the SHA-256 digests stored beside them.
"""

from __future__ import annotations

import hashlib
import struct
import zlib
from dataclasses import dataclass
from pathlib import Path

MAGIC = b"FPK1"
HEADER_LEN = 72
HASH_INDEX_MAGIC = b"FIDX"
HASH_TRAILER_LEN = 56
HASH_DIR_LEN = 24
HASH_ENTRY_LEN = 12
MAX_EXPANSION = 1024

COMPRESS_ZLIB = 1
COMPRESS_ZSTD = 2
LAYOUT_ROW = 0 << 8
LAYOUT_COLUMNAR = 1 << 8

ROLE_BY_SUFFIX = {
    "dom": "domain_paths",
    "fn": "functions",
    "lib": "libraries",
    "rel": "relations",
}


class FpkError(ValueError):
    """The file is not a valid FPK1 pack or fails a digest check."""


@dataclass(frozen=True)
class FpkInfo:
    file_bytes: int
    file_sha256: str
    kind: int
    codec: int
    record_count: int
    block_count: int
    index_offset: int
    index_len: int
    payload_sha256: str
    has_hash_index: bool
    hash_entries: int | None


def _within_expansion(comp_len: int, raw_len: int) -> bool:
    return raw_len <= (comp_len + 64) * MAX_EXPANSION


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _u64(data: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", data, offset)[0]


def inspect_fpk_bytes(data: bytes) -> FpkInfo:
    if len(data) < HEADER_LEN:
        raise FpkError("shorter than the 72-byte header")
    if data[0:4] != MAGIC:
        raise FpkError(f"bad magic {data[0:4]!r}")

    kind, codec = struct.unpack_from("<HH", data, 4)
    if codec & 0xFF not in (COMPRESS_ZLIB, COMPRESS_ZSTD):
        raise FpkError(f"unknown codec {codec & 0xFF}")
    if codec & 0xFF00 not in (LAYOUT_ROW, LAYOUT_COLUMNAR):
        raise FpkError(f"unknown block layout {codec & 0xFF00}")

    record_count, block_count, index_offset, index_len = struct.unpack_from(
        "<QQQQ", data, 8
    )
    payload_sha256 = data[40:HEADER_LEN].hex()

    if index_offset + index_len > len(data) or index_offset < HEADER_LEN:
        raise FpkError("block index out of range")

    pos = index_offset
    end = index_offset + index_len
    next_block = HEADER_LEN
    entries = 0
    while pos < end:
        if pos + 4 > end:
            raise FpkError("truncated index entry")
        key_len = _u32(data, pos)
        pos += 4
        if pos + key_len + 16 > end:
            raise FpkError("truncated index entry")
        pos += key_len
        offset, comp_len, raw_len = struct.unpack_from("<QII", data, pos)
        pos += 16
        if offset + comp_len > index_offset:
            raise FpkError("block outside payload")
        if offset != next_block:
            raise FpkError("blocks are not contiguous")
        if not _within_expansion(comp_len, raw_len):
            raise FpkError("block expands beyond the format's ratio")
        next_block = offset + comp_len
        entries += 1
    if pos != end:
        raise FpkError("truncated index entry")
    if next_block != index_offset:
        raise FpkError("blocks do not fill the payload")
    if entries != block_count:
        raise FpkError(f"header claims {block_count} blocks, index has {entries}")

    actual_payload = hashlib.sha256(data[HEADER_LEN:index_offset]).hexdigest()
    if actual_payload != payload_sha256:
        raise FpkError("payload does not match its sha256")

    has_hash_index = False
    hash_entries: int | None = None
    if len(data) >= HASH_TRAILER_LEN:
        trailer = len(data) - HASH_TRAILER_LEN
        if data[trailer : trailer + 4] == HASH_INDEX_MAGIC:
            version = _u16(data, trailer + 4)
            if version != 2:
                raise FpkError(f"unknown hash index version {version}")
            hash_entries = _u64(data, trailer + 8)
            directory_offset = _u64(data, trailer + 16)
            if directory_offset > trailer:
                raise FpkError("hash directory out of range")
            chunks_start = index_offset + index_len
            if chunks_start > directory_offset:
                raise FpkError("hash chunks overlap the block index")
            directory = data[directory_offset:trailer]
            if len(directory) % HASH_DIR_LEN != 0:
                raise FpkError("hash directory is not a multiple of 24 bytes")
            next_chunk = chunks_start
            for i in range(0, len(directory), HASH_DIR_LEN):
                _first_key, offset, comp_len, count = struct.unpack_from(
                    "<QQII", directory, i
                )
                if offset != next_chunk:
                    raise FpkError("hash index chunks are not contiguous")
                if not _within_expansion(comp_len, count * HASH_ENTRY_LEN):
                    raise FpkError(
                        "hash index chunk expands beyond the format's ratio"
                    )
                next_chunk = offset + comp_len
            if next_chunk != directory_offset:
                raise FpkError("hash index chunks do not fill their region")
            actual_index = hashlib.sha256(
                data[chunks_start:directory_offset]
            ).hexdigest()
            if actual_index != data[trailer + 24 : trailer + HASH_TRAILER_LEN].hex():
                raise FpkError("hash index does not match its sha256")
            has_hash_index = True

    return FpkInfo(
        file_bytes=len(data),
        file_sha256=hashlib.sha256(data).hexdigest(),
        kind=kind,
        codec=codec,
        record_count=record_count,
        block_count=block_count,
        index_offset=index_offset,
        index_len=index_len,
        payload_sha256=payload_sha256,
        has_hash_index=has_hash_index,
        hash_entries=hash_entries,
    )


def inspect_fpk(path: Path) -> FpkInfo:
    return inspect_fpk_bytes(path.read_bytes())


def read_zlib_row_records(data: bytes) -> list[str]:
    """Decode a zlib+row FPK1 pack and return its records in payload order."""
    info = inspect_fpk_bytes(data)
    if info.codec & 0xFF != COMPRESS_ZLIB:
        raise FpkError(f"cannot decode codec {info.codec & 0xFF}; only zlib is supported")
    if info.codec & 0xFF00 != LAYOUT_ROW:
        raise FpkError(f"cannot decode layout {info.codec & 0xFF00}; only row is supported")
    records: list[str] = []
    pos = info.index_offset
    end = info.index_offset + info.index_len
    while pos < end:
        key_len = _u32(data, pos)
        pos += 4 + key_len
        offset, comp_len, raw_len = struct.unpack_from("<QII", data, pos)
        pos += 16
        try:
            raw = zlib.decompress(data[offset : offset + comp_len])
        except zlib.error as exc:
            raise FpkError(f"block at {offset} failed to decompress: {exc}") from exc
        if len(raw) != raw_len:
            raise FpkError(
                f"block at {offset} decoded to {len(raw)} bytes, header says {raw_len}"
            )
        records.extend(raw.decode("utf-8").splitlines())
    if len(records) != info.record_count:
        raise FpkError(
            f"decoded {len(records)} records, header says {info.record_count}"
        )
    return records
