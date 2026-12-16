from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from build_zlib_v2 import Builder  # noqa: E402
from fpk2 import open_fpk2  # noqa: E402
from kb_common import parse_canonical_json  # noqa: E402
from kb_envelope import validate_record  # noqa: E402
from kb_extractors import extractors_for_kind  # noqa: E402
from kb_provenance import verify_evidence  # noqa: E402
from kb_references import validate_reference_closure  # noqa: E402
from kb_registry import load_registry, validate_fpk2_semantics  # noqa: E402

DATASET_DIR = ROOT / "datasets" / "fkb" / "zlib" / "1.3.1" / "linux-x86_64-gcc-13.3.0" / "O2"
REGISTRY = load_registry()
JSONL_BY_KIND = {
    20: "functions",
    21: "types",
    22: "semantics",
    23: "symbols",
    24: "libraries",
    25: "compilers",
    26: "provenance",
    27: "runtime",
    28: "patterns",
}


class Phase1ZlibVerticalSliceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads((DATASET_DIR / "dataset.json").read_text(encoding="utf-8"))
        cls.rows = {}
        for kind, name in JSONL_BY_KIND.items():
            lines = (DATASET_DIR / f"{name}.jsonl").read_text(encoding="utf-8").splitlines()
            cls.rows[kind] = [parse_canonical_json(line) for line in lines]

    def test_manifest_hashes_and_all_nine_domains(self):
        self.assertEqual(len(self.manifest["domains"]), 9)
        for domain, info in self.manifest["domains"].items():
            with self.subTest(domain=domain):
                kind = info["kind"]
                jsonl_bytes = (DATASET_DIR / info["jsonl"]).read_bytes()
                fpk_bytes = (DATASET_DIR / info["fpk"]).read_bytes()
                self.assertEqual(hashlib.sha256(jsonl_bytes).hexdigest(), info["jsonl_sha256"])
                self.assertEqual(hashlib.sha256(fpk_bytes).hexdigest(), info["fpk_sha256"])
                self.assertEqual(len(self.rows[kind]), info["record_count"])
                self.assertEqual(len(jsonl_bytes.splitlines()), info["record_count"])

    def test_fpk2_roundtrip_semantics_and_envelopes(self):
        evidence_ids = set()
        envelope_records = []
        for kind, name in JSONL_BY_KIND.items():
            with self.subTest(kind=kind, name=name):
                fpk_bytes = (DATASET_DIR / f"{name}.fpk").read_bytes()
                reader = open_fpk2(fpk_bytes, deep=True)
                self.assertEqual(reader.info.kind, kind)
                reader = validate_fpk2_semantics(
                    fpk_bytes, kind, extractors_for_kind(kind), registry=REGISTRY
                )
                decoded = [parse_canonical_json(row) for _, row in reader.iter_rows()]
                self.assertEqual(decoded, self.rows[kind])
                if kind == 26:
                    for evidence in decoded:
                        evidence_id = verify_evidence(evidence)
                        evidence_ids.add(evidence_id)
                else:
                    for record in decoded:
                        validate_record(record)
                        envelope_records.append(record)
        validate_reference_closure(
            envelope_records,
            evidence_ids=evidence_ids,
            attestation_ids=(),
        )

    def test_real_zlib_data_content_and_provenance(self):
        functions = self.rows[20]
        self.assertEqual(sum(1 for r in functions if r["record_kind"] == "implementation"), 130)
        self.assertEqual(sum(1 for r in functions if r["record_kind"] == "definition"), 130)
        self.assertEqual(sum(1 for r in functions if r["record_kind"] == "instance"), 130)
        types = self.rows[21]
        self.assertEqual(sum(1 for r in types if r["record_kind"] == "structural"), 178)
        self.assertEqual(sum(1 for r in types if r["record_kind"] == "layout"), 178)
        semantic = self.rows[22]
        self.assertEqual(len(semantic), 94)
        self.assertEqual(sum(len(r["payload"]["facts"]) for r in semantic), 146)
        for record in semantic:
            self.assertEqual(record["trust"]["scopes"][0]["verification"], "unverified")
            self.assertEqual(record["trust"]["scopes"][0]["consumer_policy"], "blocked")
        libraries = self.rows[24]
        self.assertEqual(libraries[0]["payload"]["name"], "zlib")
        self.assertEqual(libraries[0]["payload"]["version"], "1.3.1")
        self.assertEqual(len(libraries[0]["payload"]["public_api_symbols"]), 94)
        compilers = self.rows[25]
        compiler_ids = {r["entity_id"] for r in compilers if r["record_kind"] == "compiler"}
        build_record = next(r for r in compilers if r["record_kind"] == "build")
        self.assertIn(build_record["payload"]["compiler_ref"], compiler_ids)
        self.assertEqual(build_record["payload"]["flags"], ["-g", "-O2", "-fno-ident"])
        self.assertEqual(self.rows[23][0]["domain"], "symbol")
        self.assertEqual(len(self.rows[23]), 130)

        raw_path = ROOT / "fixtures" / "phase1" / "observations" / "zlib_compress_roundtrip.raw.json"
        raw = json.loads(raw_path.read_text(encoding="utf-8"))
        raw_sha = hashlib.sha256(raw_path.read_bytes()).hexdigest()
        observation = next(r for r in self.rows[27] if r["record_kind"] == "observation")
        self.assertEqual(observation["payload"]["raw_observation_sha256"], raw_sha)
        self.assertEqual(observation["payload"]["stdout"], raw["stdout"])
        self.assertIn("crc32=a4ec469b compressed=35 output=27", raw["stdout"])
        self.assertEqual(observation["payload"]["contract_result"], "pass")

        pattern = self.rows[28][0]["payload"]
        pattern_raw = json.loads(
            (ROOT / "fixtures" / "phase1" / "pattern" / "pattern_fixture.raw.json").read_text(encoding="utf-8")
        )
        positive = pattern_raw["functions"]["phase1_pattern_target"]
        negative = pattern_raw["functions"]["phase1_pattern_negative"]
        self.assertTrue(positive["bytes_hex"].startswith(pattern["pattern_hex"]))
        self.assertNotIn(pattern["pattern_hex"], negative["bytes_hex"])
        self.assertEqual(pattern["positive_bytes_sha256"], positive["sha256"])
        self.assertEqual(pattern["negative_bytes_sha256"], negative["sha256"])

        # Provenance contains real pinned archive/toolchain/license/citation evidence.
        kinds = {row["kind"] for row in self.rows[26]}
        self.assertTrue({"source-archive", "toolchain", "license", "runtime-raw-observation", "pattern-fixture", "source-citation"} <= kinds)

    def test_deterministic_rebuild_matches_committed_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "O2"
            Builder(out).build()
            committed = sorted(path.name for path in DATASET_DIR.iterdir())
            rebuilt = sorted(path.name for path in out.iterdir())
            self.assertEqual(committed, rebuilt)
            for name in committed:
                with self.subTest(file=name):
                    self.assertEqual((DATASET_DIR / name).read_bytes(), (out / name).read_bytes())


if __name__ == "__main__":
    unittest.main()
