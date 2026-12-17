from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from kb_common import jcs_sha256  # noqa: E402
from kb_envelope import (  # noqa: E402
    EnvelopeError,
    compute_claim_sha256,
    compute_record_sha256,
    load_profiles,
    validate_record,
)

TARGET = {
    "architecture": "x86_64",
    "os": "linux",
    "binary_format": "elf",
    "endianness": "little",
    "pointer_width": 64,
    "data_model": "LP64",
    "abi_ref": "abi:sysv-amd64",
}
BUILD_REF = "build:zlib:1.3.1:sha256:" + "b" * 64
LIBRARY_REF = "library:native:zlib:1.3.1"
EVIDENCE_REF = "evidence:source:sha256:" + "e" * 64
PROFILES = load_profiles()


def trust_for(applicability):
    scope_application = {
        key: value for key, value in applicability.items() if key in ("languages", "targets", "build_refs", "conditions")
    }
    return {
        "origin": "source_verified",
        "derivation": "deterministic_generated",
        "scopes": [
            {
                "scope_id": jcs_sha256(scope_application),
                **scope_application,
                "verification": "unverified",
                "consumer_policy": "blocked",
                "attestation_refs": [],
                "conflict_refs": [],
            }
        ],
    }


def seal(record):
    record["claim_sha256"] = compute_claim_sha256(record)
    record["record_sha256"] = compute_record_sha256(record)
    return record


def make_record(domain, record_kind, *, profile, overrides=None):
    applicability = {"languages": ["c"], "targets": [TARGET]}
    if profile["build_refs"] in ("required", "optional") and profile["id"] in ("function_implementation", "type_layout", "semantic", "runtime", "pattern"):
        if profile["build_refs"] == "required":
            applicability["build_refs"] = [BUILD_REF]
    record = {
        "schema": f"fission-kb/{domain}/2",
        "domain": domain,
        "record_kind": record_kind,
        "entity_id": f"{domain}:test:1:c:sha256:" + "a" * 64,
        "record_id": f"{domain}:test:1:c:sha256:" + "a" * 64,
        "dataset_id": "test/dataset",
        "language": "c",
        "applicability": applicability,
        "payload": {},
        "evidence_refs": [EVIDENCE_REF],
        "attestation_refs": [],
        "trust": trust_for(applicability),
    }
    if profile["library_ref"] in ("required", "optional"):
        record["library_ref"] = LIBRARY_REF
    if overrides:
        for key, value in overrides.items():
            if key == "applicability":
                record["applicability"] = value
                record["trust"] = trust_for(value)
            else:
                record[key] = value
    if "trust" not in record:
        record["trust"] = trust_for(record["applicability"])
    return seal(record)


class DomainProfileTests(unittest.TestCase):
    def test_every_profile_validates_when_contract_fields_match(self):
        self.assertEqual(len(PROFILES), 20)
        for (domain, kind), profile in PROFILES.items():
            if not profile["trust_envelope"]:
                continue
            with self.subTest(profile=profile["id"], domain=domain, kind=kind):
                record = make_record(domain, kind, profile=profile)
                self.assertIs(validate_record(record), record)

    def test_required_and_forbidden_ref_rules(self):
        required_library = [
            ("compiler", "build"),
            ("function", "definition"),
            ("function", "instance"),
            ("function", "implementation"),
            ("symbol", "symbol"),
            ("type", "structural"),
            ("type", "layout"),
            ("semantic", "record"),
            ("runtime", "observation"),
        ]
        for domain, kind in required_library:
            profile = PROFILES[(domain, kind)]
            record = make_record(domain, kind, profile=profile)
            del record["library_ref"]
            seal(record)
            with self.subTest(required_library=(domain, kind)):
                with self.assertRaises(EnvelopeError):
                    validate_record(record)

        forbidden_library = [
            ("library", "package"),
            ("compiler", "compiler"),
        ]
        for domain, kind in forbidden_library:
            profile = PROFILES[(domain, kind)]
            record = make_record(domain, kind, profile=profile)
            record["library_ref"] = LIBRARY_REF
            seal(record)
            with self.subTest(forbidden_library=(domain, kind)):
                with self.assertRaises(EnvelopeError):
                    validate_record(record)

        required_builds = [
            ("function", "implementation"),
            ("type", "layout"),
            ("runtime", "observation"),
        ]
        for domain, kind in required_builds:
            profile = PROFILES[(domain, kind)]
            record = make_record(domain, kind, profile=profile)
            record["applicability"].pop("build_refs")
            record["trust"] = trust_for(record["applicability"])
            seal(record)
            with self.subTest(required_build=(domain, kind)):
                with self.assertRaises(EnvelopeError):
                    validate_record(record)

        forbidden_builds = [
            ("compiler", "build"),
            ("library", "variant"),
            ("function", "definition"),
            ("symbol", "instance"),
            ("type", "structural"),
        ]
        for domain, kind in forbidden_builds:
            profile = PROFILES[(domain, kind)]
            record = make_record(domain, kind, profile=profile)
            record["applicability"]["build_refs"] = [BUILD_REF]
            record["trust"] = trust_for(record["applicability"])
            seal(record)
            with self.subTest(forbidden_build=(domain, kind)):
                with self.assertRaises(EnvelopeError):
                    validate_record(record)

    def test_provenance_primitives_are_not_trust_wrapped(self):
        profile = PROFILES[("provenance", "evidence")]
        primitive = {"schema": "fission-kb/provenance/2", "domain": "provenance", "record_kind": "evidence"}
        self.assertIs(validate_record(primitive), primitive)
        for field, value in (
            ("trust", {}),
            ("attestation_refs", []),
            ("claim_sha256", "a" * 64),
            ("record_sha256", "a" * 64),
        ):
            bad = {**primitive, field: value}
            with self.subTest(field=field):
                with self.assertRaises(EnvelopeError):
                    validate_record(bad)

    def test_hashes_include_legacy_ids_and_payload(self):
        profile = PROFILES[("function", "implementation")]
        record = make_record("function", "implementation", profile=profile)
        record["legacy_ids"] = ["function:zlib:1.3.1:linux-x86_64:a.o:f"]
        seal(record)
        validate_record(record)
        original_claim = record["claim_sha256"]
        # Changing legacy_ids without recomputing hashes is caught.
        tampered = copy.deepcopy(record)
        tampered["legacy_ids"] = ["function:zlib:1.3.1:linux-x86_64:b.o:g"]
        with self.assertRaises(EnvelopeError):
            validate_record(tampered)
        # Re-sealing changes the claim hash (legacy aliases are hash-bound).
        record["legacy_ids"] = ["function:zlib:1.3.1:linux-x86_64:b.o:g"]
        seal(record)
        self.assertNotEqual(record["claim_sha256"], original_claim)
        validate_record(record)
        with self.assertRaises(EnvelopeError):
            validate_record({**record, "payload": {"verification": "reviewed"}})

    def test_scope_hygiene_and_hash_checks(self):
        profile = PROFILES[("function", "definition")]
        record = make_record("function", "definition", profile=profile)
        # Overlapping scopes are rejected.
        record_x86 = copy.deepcopy(record)
        scope_a = {
            "scope_id": jcs_sha256({"languages": ["c"], "targets": [TARGET]}),
            "languages": ["c"],
            "targets": [TARGET],
            "verification": "tested",
            "consumer_policy": "strong_hint",
            "attestation_refs": [],
            "conflict_refs": [],
        }
        scope_b = {
            "scope_id": jcs_sha256({"languages": ["c"]}),
            "languages": ["c"],
            "verification": "reviewed",
            "consumer_policy": "hint",
            "attestation_refs": [],
            "conflict_refs": [],
        }
        record_x86["trust"]["scopes"] = [scope_a, scope_b]
        seal(record_x86)
        with self.assertRaises(EnvelopeError):
            validate_record(record_x86)
        # Scope exceeding record applicability is rejected.
        record_bad_scope = copy.deepcopy(record)
        bad_app = {"languages": ["cpp"], "targets": [TARGET]}
        record_bad_scope["trust"]["scopes"][0] = {
            "scope_id": jcs_sha256(bad_app),
            **bad_app,
            "verification": "unverified",
            "consumer_policy": "blocked",
            "attestation_refs": [],
            "conflict_refs": [],
        }
        seal(record_bad_scope)
        with self.assertRaises(EnvelopeError):
            validate_record(record_bad_scope)
        # Duplicate target tuples / missing languages are invalid applicability.
        duplicate = copy.deepcopy(record)
        duplicate["applicability"]["targets"] = [TARGET, TARGET]
        duplicate["trust"] = trust_for(duplicate["applicability"])
        seal(duplicate)
        with self.assertRaises(EnvelopeError):
            validate_record(duplicate)


if __name__ == "__main__":
    unittest.main()
