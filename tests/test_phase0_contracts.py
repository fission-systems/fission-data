from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from catalog import load_toml  # noqa: E402
from fpk2 import KEY_TYPES  # noqa: E402
from kb_common import VersionAxes  # noqa: E402
from schema_check import validate as validate_schema  # noqa: E402

TARGET = {
    "architecture": "x86_64",
    "os": "linux",
    "binary_format": "elf",
    "endianness": "little",
    "pointer_width": 64,
    "data_model": "LP64",
    "abi_ref": "abi:sysv-amd64",
}


def load_schema(name: str) -> dict:
    return json.loads((ROOT / "schemas" / "common" / name).read_text(encoding="utf-8"))


class CommonSchemaTests(unittest.TestCase):
    def test_target_context_schema(self):
        schema = load_schema("target-context.schema.json")
        self.assertEqual(validate_schema(TARGET, schema), [])
        errors = validate_schema({k: v for k, v in TARGET.items() if k != "abi_ref"}, schema)
        self.assertTrue(errors)
        errors = validate_schema({**TARGET, "architecture": "mips"}, schema)
        self.assertTrue(errors)

    def test_version_axes_schema_and_module_agree(self):
        schema = load_schema("version-axes.schema.json")
        axes = VersionAxes("1.0.0", "1.0.0", "2.0.0", "1.0.0", "1.0.0").validate()
        self.assertEqual(validate_schema(axes.__dict__, schema), [])
        bad = dict(axes.__dict__)
        bad["pack_version"] = ""
        self.assertTrue(validate_schema(bad, schema))

    def test_trust_and_envelope_schema(self):
        trust_schema = load_schema("trust.schema.json")
        trust = {
            "origin": "source_verified",
            "derivation": "manual",
            "scopes": [
                {
                    "scope_id": "a" * 64,
                    "languages": ["c"],
                    "targets": [TARGET],
                    "build_refs": ["build:zlib:1.3.1:sha256:" + "b" * 64],
                    "verification": "tested",
                    "consumer_policy": "strong_hint",
                    "attestation_refs": ["attestation:test:sha256:" + "c" * 64],
                    "conflict_refs": [],
                }
            ],
        }
        self.assertEqual(validate_schema(trust, trust_schema), [])
        bad = json.loads(json.dumps(trust))
        bad["scopes"][0]["verification"] = "verified-by-vibes"
        self.assertTrue(validate_schema(bad, trust_schema))
        # Scoped trust with no scopes is rejected (blocked/unverified defaults
        # are a consumer lookup result, not an empty stored trust object).
        empty = {"origin": "unknown", "derivation": "manual", "scopes": []}
        self.assertTrue(validate_schema(empty, trust_schema))

        envelope_schema = load_schema("envelope-v2.schema.json")
        envelope = {
            "schema": "fission-kb/functions/2",
            "domain": "function",
            "record_kind": "implementation",
            "entity_id": "fnimpl:zlib:1.3.1:c:sha256:" + "d" * 64,
            "record_id": "fnimpl:zlib:1.3.1:c:sha256:" + "d" * 64,
            "legacy_ids": ["function:zlib:1.3.1:linux-x86_64:deflate.o:deflate"],
            "dataset_id": "functions/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2",
            "language": "c",
            "library_ref": "library:native:zlib:1.3.1",
            "applicability": {
                "languages": ["c"],
                "targets": [TARGET],
                "build_refs": ["build:zlib:1.3.1:sha256:" + "b" * 64],
            },
            "payload": {},
            "evidence_refs": ["evidence:source:sha256:" + "e" * 64],
            "attestation_refs": ["attestation:test:sha256:" + "c" * 64],
            "trust": trust,
            "claim_sha256": "f" * 64,
            "record_sha256": "1" * 64,
        }
        self.assertEqual(validate_schema(envelope, envelope_schema), [])
        # Independent target arrays are not part of v2 applicability.
        bad_env = json.loads(json.dumps(envelope))
        bad_env["applicability"] = {"languages": ["c"], "platforms": ["linux-x86_64"]}
        self.assertTrue(validate_schema(bad_env, envelope_schema))


class FpkRegistryTests(unittest.TestCase):
    def test_registry_matches_design(self):
        registry = load_toml(ROOT / "schemas" / "fpk-kinds.toml")
        self.assertEqual(registry["schema_version"], 1)
        kinds = registry["kind"]
        self.assertEqual([kind["id"] for kind in kinds], list(range(20, 30)))
        domains = [kind["domain"] for kind in kinds]
        self.assertEqual(
            domains,
            [
                "function",
                "type",
                "semantic",
                "symbol",
                "library",
                "compiler",
                "provenance",
                "runtime",
                "pattern",
                "compatibility",
            ],
        )
        for kind in kinds:
            self.assertIn("fpk2", kind["allowed_formats"])
            names = [index["name"] for index in kind["index"]]
            self.assertEqual(kind["indexes"], names, kind["domain"])
            self.assertEqual(len(names), len(set(names)), kind["domain"])
            for index in kind["index"]:
                self.assertIn(index["key_type"], KEY_TYPES)
                self.assertIsInstance(index["unique"], bool)
        self.assertEqual(kinds[0]["allowed_formats"], ["fpk1", "fpk2"])
        self.assertEqual(kinds[-1]["status"], "proposed")
        self.assertIn("legacy_id", kinds[-1]["indexes"])


class Phase0DocumentTests(unittest.TestCase):
    def test_fpk2_spec_and_design_reference_exist(self):
        spec = ROOT / "docs" / "FPK2_SPEC.md"
        self.assertTrue(spec.is_file())
        text = spec.read_text(encoding="utf-8")
        for heading in ("## 2. File layout", "## 3. Row storage", "## 4. Named index sections", "## 7. Versioning and compatibility"):
            self.assertIn(heading, text)
        design = (ROOT / "docs" / "KNOWLEDGE_BASE_DESIGN.md").read_text(encoding="utf-8")
        self.assertIn("FPK2_SPEC.md", design)
        self.assertIn("trust.scopes", design)
        self.assertIn("identity_ruleset_version", design)
        self.assertIn("observation:<library>:<version>:sha256:", design)


if __name__ == "__main__":
    unittest.main()
