from __future__ import annotations

import hashlib
import shutil
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from fpk import FpkError, inspect_fpk_bytes  # noqa: E402
from validate import validate_repository  # noqa: E402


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


class RepositoryValidationTests(unittest.TestCase):
    def test_repository_is_consistent(self) -> None:
        self.assertEqual(validate_repository(ROOT), [])

    def test_release_gate_blocks_unverified_legacy_data(self) -> None:
        errors = validate_repository(ROOT, release=True)
        self.assertEqual(len(errors), 1)
        self.assertIn("release policy: 47 dataset(s)", errors[0])

    def test_tampered_manifest_is_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shutil.copytree(ROOT / "catalog", root / "catalog")
            shutil.copy2(ROOT / "SHA256SUMS.fid", root / "SHA256SUMS.fid")
            (root / "source").symlink_to(ROOT / "source", target_is_directory=True)
            (root / "signatures").symlink_to(
                ROOT / "signatures", target_is_directory=True
            )
            manifest = root / "catalog" / "manifest.toml"
            text = manifest.read_text(encoding="utf-8")
            manifest.write_text(
                text.replace("bytes = 1153", "bytes = 1", 1), encoding="utf-8"
            )
            errors = validate_repository(root)
            self.assertTrue(
                any("bytes is 1, expected 1153" in error for error in errors),
                errors,
            )


if __name__ == "__main__":
    unittest.main()
