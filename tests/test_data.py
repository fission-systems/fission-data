from __future__ import annotations

import hashlib
import json
import shutil
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from fpk import FpkError, inspect_fpk_bytes, read_zlib_row_records  # noqa: E402
from fpk_pack import pack_records  # noqa: E402
from schema_check import SCHEMA_TARGETS, validate_document  # noqa: E402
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


class RepositoryValidationTests(unittest.TestCase):
    def test_repository_is_consistent(self) -> None:
        self.assertEqual(validate_repository(ROOT), [])

    def _temp_root(self) -> tuple[tempfile.TemporaryDirectory, Path]:
        tmp = tempfile.TemporaryDirectory()
        root = Path(tmp.name)
        shutil.copytree(ROOT / "catalog", root / "catalog")
        shutil.copytree(ROOT / "schemas", root / "schemas")
        shutil.copytree(ROOT / "licenses", root / "licenses")
        shutil.copy2(ROOT / "LICENSE", root / "LICENSE")
        shutil.copy2(ROOT / "NOTICE", root / "NOTICE")
        shutil.copy2(ROOT / "SHA256SUMS.fid", root / "SHA256SUMS.fid")
        (root / "source").symlink_to(ROOT / "source", target_is_directory=True)
        (root / "signatures").symlink_to(
            ROOT / "signatures", target_is_directory=True
        )
        shutil.copytree(ROOT / "databases", root / "databases")
        return tmp, root

    def test_release_gate_accepts_verified_data(self) -> None:
        self.assertEqual(validate_repository(ROOT, release=True), [])

    def test_release_gate_blocks_unverified_provenance(self) -> None:
        tmp, root = self._temp_root()
        self.addCleanup(tmp.cleanup)
        provenance = root / "catalog" / "provenance.toml"
        text = provenance.read_text(encoding="utf-8")
        provenance.write_text(
            text.replace('status = "verified"', 'status = "identified"', 1),
            encoding="utf-8",
        )
        errors = validate_repository(root, release=True)
        self.assertEqual(len(errors), 1)
        self.assertIn("release policy: 10 dataset(s)", errors[0])

    def test_tampered_manifest_is_detected(self) -> None:
        tmp, root = self._temp_root()
        self.addCleanup(tmp.cleanup)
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

    def test_missing_pinned_input_is_detected(self) -> None:
        tmp, root = self._temp_root()
        self.addCleanup(tmp.cleanup)
        sources = root / "catalog" / "sources.toml"
        text = sources.read_text(encoding="utf-8")
        marker = 'dataset = "fid/SDL-el-x86.LE.32.default"\n'
        start = text.index(marker)
        sources.write_text(text[:start], encoding="utf-8")
        errors = validate_repository(root)
        self.assertTrue(
            any("no pinned input for dataset" in error for error in errors),
            errors,
        )

    def test_catalog_matches_json_schemas(self) -> None:
        for document_path in SCHEMA_TARGETS:
            self.assertEqual(validate_document(ROOT, document_path), [], document_path)

    def test_schema_drift_is_rejected(self) -> None:
        tmp, root = self._temp_root()
        self.addCleanup(tmp.cleanup)
        licenses = root / "catalog" / "licenses.toml"
        text = licenses.read_text(encoding="utf-8")
        licenses.write_text(
            text.replace("schema_version = 1", "schema_version = 1\nbogus = true", 1),
            encoding="utf-8",
        )
        errors = validate_repository(root)
        self.assertTrue(
            any("schema:" in error and "bogus" in error for error in errors),
            errors,
        )

    def test_release_requires_license_texts_in_notice(self) -> None:
        tmp, root = self._temp_root()
        self.addCleanup(tmp.cleanup)
        notice = root / "NOTICE"
        text = notice.read_text(encoding="utf-8")
        mit = (ROOT / "licenses" / "threatrack-fidb-repo.LICENSE").read_text(
            encoding="utf-8"
        )
        notice.write_text(text.replace(mit.strip(), "MIT license text removed"), encoding="utf-8")
        errors = validate_repository(root, release=True)
        self.assertTrue(
            any("full text of license MIT" in error for error in errors),
            errors,
        )

    def test_functiondb_jsonl_tamper_is_detected(self) -> None:
        tmp, root = self._temp_root()
        self.addCleanup(tmp.cleanup)
        jsonl = (
            root
            / "databases"
            / "functions"
            / "zlib"
            / "1.3.1"
            / "linux-x86_64-gcc-13.3.0"
            / "O2"
            / "functions.jsonl"
        )
        text = jsonl.read_text(encoding="utf-8")
        jsonl.write_text(text.replace("adler32", "adler00", 1), encoding="utf-8")
        errors = validate_repository(root)
        self.assertTrue(
            any("jsonl_sha256 mismatch" in error for error in errors), errors
        )
        self.assertTrue(
            any("FPK records do not match functions.jsonl" in error for error in errors),
            errors,
        )

    def test_frozen_fid_policy_detects_checksum_changes(self) -> None:
        tmp, root = self._temp_root()
        self.addCleanup(tmp.cleanup)
        sums = root / "SHA256SUMS.fid"
        text = sums.read_text(encoding="utf-8")
        sums.write_text(text + "\n", encoding="utf-8")
        errors = validate_repository(root)
        self.assertTrue(
            any("legacy FID corpus is frozen" in error for error in errors), errors
        )

    def test_typedb_jsonl_tamper_is_detected(self) -> None:
        tmp, root = self._temp_root()
        self.addCleanup(tmp.cleanup)
        jsonl = (
            root
            / "databases"
            / "types"
            / "zlib"
            / "1.3.1"
            / "linux-x86_64-gcc-13.3.0"
            / "O2"
            / "types.jsonl"
        )
        text = jsonl.read_text(encoding="utf-8")
        jsonl.write_text(text.replace("z_stream_s", "z_stream_x", 1), encoding="utf-8")
        errors = validate_repository(root)
        self.assertTrue(
            any("jsonl_sha256 mismatch" in error for error in errors), errors
        )
        self.assertTrue(
            any("FPK records do not match types.jsonl" in error for error in errors),
            errors,
        )

    def test_functiondb_stats_tamper_is_detected(self) -> None:
        tmp, root = self._temp_root()
        self.addCleanup(tmp.cleanup)
        stats = (
            root
            / "databases"
            / "functions"
            / "zlib"
            / "1.3.1"
            / "linux-x86_64-gcc-13.3.0"
            / "O2"
            / "functions.stats.json"
        )
        data = json.loads(stats.read_text(encoding="utf-8"))
        data["functions_emitted"] = 1
        stats.write_text(json.dumps(data, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        errors = validate_repository(root)
        self.assertTrue(
            any("stats_sha256 mismatch" in error for error in errors), errors
        )
        self.assertTrue(
            any("stats functions_emitted" in error for error in errors), errors
        )

    def test_functiondb_quality_requires_global_functions(self) -> None:
        tmp, root = self._temp_root()
        self.addCleanup(tmp.cleanup)
        jsonl = (
            root
            / "databases"
            / "functions"
            / "zlib"
            / "1.3.1"
            / "linux-x86_64-gcc-13.3.0"
            / "O2"
            / "functions.jsonl"
        )
        lines = jsonl.read_text(encoding="utf-8").splitlines()
        for index, line in enumerate(lines):
            record = json.loads(line)
            record["binding"] = "local"
            lines[index] = json.dumps(
                record, sort_keys=True, separators=(",", ":"), ensure_ascii=True
            )
        jsonl.write_text("\n".join(lines) + "\n", encoding="utf-8")
        errors = validate_repository(root)
        self.assertTrue(
            any("no global functions found" in error for error in errors), errors
        )


if __name__ == "__main__":
    unittest.main()
