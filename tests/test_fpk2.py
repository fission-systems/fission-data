from __future__ import annotations

import hashlib
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from fpk2 import (  # noqa: E402
    Fpk2Error,
    Fpk2Reader,
    SECTION_ROW_DIRECTORY,
    open_fpk2,
    pack_fpk2,
    validate_fpk2,
)


def sample_records(count: int = 8, *, unique: bool = True):
    records = []
    for i in range(count):
        digest = hashlib.sha256(f"code-{i % 3}".encode()).hexdigest()
        records.append(
            {
                "row": f'{{"id":"f{i:02d}","size":{100 + i},"blob":"' + ("x" * 200) + '"}',
                "indexes": {
                    "primary": f"f{i:02d}",
                    "code_sha256": digest,
                    "size": str(100 + i),
                    "build_ref": "build:zlib:1.3.1:O2",
                },
            }
        )
    return records


INDEXES = {
    "primary": {"key_type": "utf8", "unique": True},
    "code_sha256": {"key_type": "sha256", "unique": False},
    "size": {"key_type": "utf8", "unique": True},
    "build_ref": {"key_type": "utf8", "unique": False},
}


class Fpk2RoundtripTests(unittest.TestCase):
    def test_roundtrip_and_determinism(self):
        records = sample_records()
        data1 = pack_fpk2(20, records, INDEXES, block_target=512)
        data2 = pack_fpk2(20, records, INDEXES, block_target=512)
        self.assertEqual(data1, data2)
        self.assertTrue(data1.startswith(b"FPK2"))
        info = validate_fpk2(data1)
        self.assertEqual(info.kind, 20)
        self.assertEqual(info.record_count, len(records))
        self.assertEqual(info.indexes, tuple(sorted(INDEXES)))
        self.assertEqual(info.index_count, len(INDEXES))
        reader = Fpk2Reader(data1)
        self.assertEqual(
            [row for _, row in reader.iter_rows()], [r["row"] for r in records]
        )

    def test_duplicate_secondary_keys_are_preserved_in_row_order(self):
        records = sample_records()
        data = pack_fpk2(20, records, INDEXES, block_target=512)
        reader = open_fpk2(data)
        digest = hashlib.sha256(b"code-0").hexdigest()
        matches = reader.lookup("code_sha256", digest)
        expected = [
            record["row"]
            for record in records
            if record["indexes"]["code_sha256"] == digest
        ]
        self.assertEqual(len(expected), 3)
        self.assertEqual(matches, expected)

    def test_unique_index_rejects_duplicates(self):
        records = sample_records()
        records[1]["indexes"]["primary"] = records[0]["indexes"]["primary"]
        with self.assertRaises(Fpk2Error):
            pack_fpk2(20, records, INDEXES)


    def test_writer_enforces_optional_cardinality_spec(self):
        specs = {
            "multi": {
                "key_type": "utf8",
                "unique": True,
                "cardinality": "zero_or_many",
            },
            "required": {
                "key_type": "utf8",
                "unique": True,
                "cardinality": "exactly_one",
            },
        }
        records = [
            {
                "row": "r0",
                "indexes": {"multi": ["k1", "k2"], "required": "p0"},
            },
            {
                "row": "r1",
                "indexes": {"required": "p1"},
            },
        ]
        reader = open_fpk2(pack_fpk2(20, records, specs))
        self.assertEqual(reader.lookup("multi", "k1"), ["r0"])
        self.assertEqual(reader.lookup("multi", "k2"), ["r0"])
        self.assertEqual(reader.lookup("multi", "absent"), [])
        bad = [{"row": "r0", "indexes": {"multi": ["k1"]}}]
        with self.assertRaises(Fpk2Error):
            pack_fpk2(20, bad, specs)

    def test_missing_key_returns_empty(self):
        reader = open_fpk2(pack_fpk2(20, sample_records(), INDEXES))
        self.assertEqual(reader.lookup("primary", "missing"), [])
        with self.assertRaises(Fpk2Error):
            reader.lookup("unknown", "x")

    def test_point_lookup_is_lazy(self):
        records = sample_records(12)
        reader = open_fpk2(pack_fpk2(20, records, INDEXES, block_target=300))
        self.assertEqual(reader.loaded_indexes, 0)
        self.assertEqual(reader.loaded_row_blocks, 0)
        rows = reader.lookup("primary", "f00")
        self.assertEqual(rows, [records[0]["row"]])
        self.assertEqual(reader.loaded_indexes, 1)
        # With ~230-byte rows and a 300-byte target each block holds one row.
        self.assertEqual(reader.loaded_row_blocks, 1)
        # Repeated lookup uses cache and does not load another block.
        reader.lookup("primary", "f00")
        self.assertEqual(reader.loaded_row_blocks, 1)


    def test_bounded_cache_evicts_blocks_and_indexes(self):
        records = sample_records(12)
        data = pack_fpk2(20, records, INDEXES, block_target=300)
        # Budget 1 byte: every loaded block/index is immediately evicted.
        reader = open_fpk2(data, cache_budget_bytes=1)
        self.assertEqual(reader.cache_budget_bytes, 1)
        self.assertEqual(reader.cache_bytes, 0)
        self.assertEqual(reader.lookup("primary", "f00"), [records[0]["row"]])
        self.assertEqual(reader.lookup("primary", "f01"), [records[1]["row"]])
        self.assertEqual(reader.loaded_indexes, 2)
        self.assertEqual(reader.loaded_row_blocks, 2)
        self.assertEqual(reader.cache_bytes, 0)
        # With a generous budget the index and block stay cached.
        cached = open_fpk2(data)
        self.assertEqual(cached.lookup("primary", "f00"), [records[0]["row"]])
        reused = cached.lookup("primary", "f00")
        self.assertEqual(reused, [records[0]["row"]])
        self.assertEqual(cached.loaded_indexes, 1)
        self.assertEqual(cached.loaded_row_blocks, 1)
        self.assertGreater(cached.cache_bytes, 0)
        self.assertLessEqual(cached.cache_bytes, cached.cache_budget_bytes)

    def test_bytes_and_sha256_key_types(self):
        records = [
            {
                "row": "r1",
                "indexes": {"raw": b"\x00\x01", "hash": hashlib.sha256(b"a").hexdigest()},
            },
            {
                "row": "r2",
                "indexes": {"raw": b"\xff", "hash": hashlib.sha256(b"b").hexdigest()},
            },
        ]
        specs = {
            "raw": {"key_type": "bytes", "unique": True},
            "hash": {"key_type": "sha256", "unique": True},
        }
        reader = open_fpk2(pack_fpk2(23, records, specs))
        self.assertEqual(reader.lookup("raw", b"\xff"), ["r2"])
        self.assertEqual(reader.lookup("hash", hashlib.sha256(b"a").hexdigest()), ["r1"])

    def test_invalid_inputs(self):
        with self.assertRaises(Fpk2Error):
            pack_fpk2(20, [], INDEXES)
        records = sample_records(1)
        records[0]["row"] = "line\nbreak"
        with self.assertRaises(Fpk2Error):
            pack_fpk2(20, records, INDEXES)
        records = sample_records(1)
        records[0]["indexes"]["undeclared"] = "x"
        with self.assertRaises(Fpk2Error):
            pack_fpk2(20, records, INDEXES)
        with self.assertRaises(Fpk2Error):
            pack_fpk2(20, sample_records(1), {"primary": {"key_type": "utf8", "unique": False}})


class Fpk2ValidationTests(unittest.TestCase):
    def setUp(self):
        self.data = pack_fpk2(20, sample_records(), INDEXES, block_target=512)

    def test_truncation_and_bad_magic(self):
        with self.assertRaises(Fpk2Error):
            open_fpk2(self.data[:-1])
        with self.assertRaises(Fpk2Error):
            open_fpk2(b"FPK1" + self.data[4:])
        with self.assertRaises(Fpk2Error):
            open_fpk2(b"")

    def test_stored_section_tamper_is_detected(self):
        # Flip a byte inside the first section; section digest must reject it.
        directory_end = 64 + struct.unpack_from("<I", self.data, 24)[0] * 96
        tampered = bytearray(self.data)
        (first_offset,) = struct.unpack_from("<Q", self.data, 64 + 40)
        self.assertGreaterEqual(first_offset, directory_end)
        tampered[first_offset + 5] ^= 0xFF
        with self.assertRaises(Fpk2Error):
            open_fpk2(bytes(tampered))

    def test_header_reserved_and_flags_are_rejected(self):
        tampered = bytearray(self.data)
        tampered[48] = 1
        with self.assertRaises(Fpk2Error):
            open_fpk2(bytes(tampered))
        tampered = bytearray(self.data)
        tampered[10] = 1
        with self.assertRaises(Fpk2Error):
            open_fpk2(bytes(tampered))

    def test_non_zero_padding_is_rejected(self):
        # Find a padding byte between sections or at the end.
        tampered = bytearray(self.data)
        tampered[-1] = 1
        # Last byte may be part of data if already aligned; find a guaranteed
        # zero padding byte from the trailing padding test by appending nothing
        # instead construct a tiny file and locate its trailing padding.
        single = [
            {"row": "row-0", "indexes": {"primary": "r0"}},
        ]
        small = pack_fpk2(20, single, {"primary": {"key_type": "utf8", "unique": True}})
        if len(small) % 8 == 0:
            # Last section may end exactly at file end; use directory padding.
            pass
        tampered = bytearray(small)
        # Corrupt the first padding byte after the section directory if present.
        section_count = struct.unpack_from("<I", small, 24)[0]
        dir_end = 64 + section_count * 96
        if dir_end % 8:
            tampered[dir_end] = 1
            with self.assertRaises(Fpk2Error):
                open_fpk2(bytes(tampered))

    def test_corrupt_compressed_payload_with_matching_digest_fails_deep(self):
        # Rebuild section digest after corrupting the index stored bytes; only
        # deep validation catches the zlib/raw-length error.
        data = bytearray(self.data)
        section_count = struct.unpack_from("<I", data, 24)[0]
        index_section_pos = None
        for i in range(section_count):
            pos = 64 + i * 96
            (section_type,) = struct.unpack_from("<H", data, pos)
            if section_type == 3:
                index_section_pos = pos
                break
        self.assertIsNotNone(index_section_pos)
        pos = index_section_pos
        (offset,) = struct.unpack_from("<Q", data, pos + 40)
        (stored_len,) = struct.unpack_from("<Q", data, pos + 48)
        # Replace compressed bytes with zeros and fix the digest.
        data[offset : offset + stored_len] = b"\x00" * stored_len
        digest = hashlib.sha256(bytes(data[offset : offset + stored_len])).digest()
        data[pos + 64 : pos + 96] = digest
        reader = open_fpk2(bytes(data))
        with self.assertRaises(Fpk2Error):
            reader.validate_deep()

    def test_row_directory_required(self):
        data = bytearray(self.data)
        for i in range(struct.unpack_from("<I", data, 24)[0]):
            pos = 64 + i * 96
            (section_type,) = struct.unpack_from("<H", data, pos)
            if section_type == SECTION_ROW_DIRECTORY:
                struct.pack_into("<H", data, pos, 99)
                break
        with self.assertRaises(Fpk2Error):
            open_fpk2(bytes(data))


if __name__ == "__main__":
    unittest.main()
