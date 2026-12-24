from __future__ import annotations

import hashlib
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from fpk import FpkError, inspect_fpk_bytes, read_zlib_row_records  # noqa: E402
from fpk_pack import pack_records  # noqa: E402
from schema_check import SCHEMA_TARGETS, validate_document  # noqa: E402


def minimal_fpk(payload: bytes = b"hello") -> bytes:
    index_entry = struct.pack("<I", 1) + b"k"
    index_entry += struct.pack("<QII", 72, len(payload), len(payload))
    index_offset = 72 + len(payload)
    header = b"FPK1"
    header += struct.pack("<HH", 1, 1)  # kind, codec: zlib + row
    header += struct.pack("<QQQQ", 1, 1, index_offset, len(index_entry))
    header += hashlib.sha256(payload).digest()
    assert len(header) == 72
    return header + payload + index_entry


class FpkTests(unittest.TestCase):
    def test_valid_minimal_fpk(self) -> None:
        info = inspect_fpk_bytes(minimal_fpk())
        self.assertEqual(info.record_count, 1)
        self.assertEqual(info.block_count, 1)
        self.assertEqual(info.payload_sha256, hashlib.sha256(b"hello").hexdigest())

    def test_tampered_payload_is_rejected(self) -> None:
        data = bytearray(minimal_fpk())
        data[72] ^= 0x01
        with self.assertRaisesRegex(FpkError, "payload"):
            inspect_fpk_bytes(bytes(data))

    def test_bad_magic_is_rejected(self) -> None:
        with self.assertRaisesRegex(FpkError, "magic"):
            inspect_fpk_bytes(b"FPK0" + b"\0" * 68)

    def test_zlib_row_pack_round_trip(self) -> None:
        records = ["alpha|{\"n\":1}", "beta|{\"n\":2}", "alpha|{\"n\":3}"]
        image = pack_records(records, 20)
        info = inspect_fpk_bytes(image)
        self.assertEqual(info.kind, 20)
        self.assertEqual(info.record_count, 3)
        self.assertEqual(
            read_zlib_row_records(image),
            ["alpha|{\"n\":1}", "alpha|{\"n\":3}", "beta|{\"n\":2}"],
        )


class RepositoryLayoutTests(unittest.TestCase):
    """Validator behaviour is tested in rust/fission-data/tests."""

    def test_legacy_fid_corpus_is_gone(self) -> None:
        for path in (
            "signatures",
            "SHA256SUMS.fid",
            "catalog/manifest.toml",
            "catalog/frozen-fid.lock",
            "schemas/manifest.schema.json",
            "source/fid",
            "tools/rebuild.py",
            "licenses/threatrack-fidb-repo.LICENSE",
        ):
            self.assertFalse((ROOT / path).exists(), path)
        self.assertNotIn("catalog/manifest.toml", SCHEMA_TARGETS)

    def test_catalog_matches_json_schemas(self) -> None:
        for document_path in SCHEMA_TARGETS:
            self.assertEqual(validate_document(ROOT, document_path), [], document_path)


if __name__ == "__main__":
    unittest.main()
