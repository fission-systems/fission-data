#!/usr/bin/env python3
"""Deterministic writer for zlib+row FPK1 tables.

Used by the native FunctionDB build (and tested against tools/fpk.py). Fission's
runtime FpkReader reads the same format; this writer uses the zlib row layout
so it needs only the Python standard library. Records are sorted by their first
pipe-separated field and packed into independent compressed blocks.
"""

from __future__ import annotations

import hashlib
import struct
import zlib

MAGIC = b"FPK1"
HEADER_LEN = 72
CODEC_ZLIB_ROW = 1
BLOCK_TARGET_DEFAULT = 64 * 1024


def _key_of(record: str) -> str:
    return record.split("|", 1)[0]


def pack_records(
    records: list[str],
    kind: int,
    *,
    block_target: int = BLOCK_TARGET_DEFAULT,
) -> bytes:
    sorted_records = sorted(records, key=_key_of)
    groups: list[list[str]] = []
    current: list[str] = []
    size = 0
    last_key = None
    for record in sorted_records:
        key = _key_of(record)
        continues_run = current and key == last_key
        if size + len(record.encode("utf-8")) + 1 > block_target and current and not continues_run:
            groups.append(current)
            current = []
            size = 0
        current.append(record)
        last_key = key
        size += len(record.encode("utf-8")) + 1
    if current:
        groups.append(current)

    payload = bytearray()
    index = bytearray()
    for group in groups:
        raw = "".join(record + "\n" for record in group).encode("utf-8")
        compressed = zlib.compress(raw, 9)
        first_key = _key_of(group[0]).encode("utf-8")
        offset = HEADER_LEN + len(payload)
        index.extend(struct.pack("<I", len(first_key)))
        index.extend(first_key)
        index.extend(struct.pack("<QII", offset, len(compressed), len(raw)))
        payload.extend(compressed)

    header = bytearray()
    header.extend(MAGIC)
    header.extend(struct.pack("<HH", kind, CODEC_ZLIB_ROW))
    header.extend(struct.pack("<QQQQ", len(sorted_records), len(groups), HEADER_LEN + len(payload), len(index)))
    header.extend(hashlib.sha256(payload).digest())
    assert len(header) == HEADER_LEN
    return bytes(header + payload + index)
