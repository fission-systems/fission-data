from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from kb_authority import AuthorityRegistry  # noqa: E402
from kb_common import jcs_sha256  # noqa: E402
from kb_provenance import (  # noqa: E402
    ProvenanceError,
    make_attestation,
    make_evidence,
    verify_attestations,
    verify_evidence,
)
from kb_trust import materialize_trust  # noqa: E402

CLAIM = jcs_sha256({"claim": "demo"})
RULESETS = {
    "schema_version": "2.0.0",
    "identity_ruleset_version": "1.0.0",
    "layout_ruleset_version": "1.0.0",
    "trust_policy_version": "1.0.0",
}
SCOPE = {
    "languages": ["c"],
    "targets": [
        {
            "architecture": "x86_64",
            "os": "linux",
            "binary_format": "elf",
            "endianness": "little",
            "pointer_width": 64,
            "data_model": "LP64",
            "abi_ref": "abi:sysv-amd64",
        }
    ],
}
HUMAN = {
    "authority_id": "reviewer-one",
    "name": "Reviewer One",
    "kind": "human",
    "independent": True,
}
TOOL = {
    "authority_id": "fixture-runner",
    "name": "fixture-runner",
    "kind": "tool",
    "independent": True,
}
AARCH_SCOPE = {
    "languages": ["c"],
    "targets": [
        {
            "architecture": "aarch64",
            "os": "linux",
            "binary_format": "elf",
            "endianness": "little",
            "pointer_width": 64,
            "data_model": "LP64",
            "abi_ref": "abi:aapcs64",
        }
    ],
}


class ProvenanceBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.evidence = make_evidence("source", {"file": "a.c", "line": 1})
        self.other_evidence = make_evidence("test-log", {"exit": 0})
        self.evidence_list = [self.evidence, self.other_evidence]
        self.registry = AuthorityRegistry.from_document(
            {
                "schema_version": 1,
                "registry_version": "test-1",
                "authorities": [
                    {
                        "id": "reviewer-one",
                        "name": "Reviewer One",
                        "kind": "human",
                        "roles": ["review"],
                        "scope": SCOPE,
                    },
                    {
                        "id": "fixture-runner",
                        "name": "fixture-runner",
                        "kind": "tool",
                        "roles": ["test", "proof"],
                        "scope": SCOPE,
                    },
                ],
            }
        )

    def attestation(self, kind="review", **overrides):
        values = {
            "kind": kind,
            "target_claim_sha256": CLAIM,
            "ruleset_hashes": RULESETS,
            "scope": SCOPE,
            "author": HUMAN if kind == "review" else TOOL,
            "evidence_refs": [self.evidence["id"]],
            "result": "approve",
            "status": "valid",
        }
        values.update(overrides)
        return make_attestation(
            values["kind"],
            values["target_claim_sha256"],
            values["ruleset_hashes"],
            values["scope"],
            author=values["author"],
            evidence_refs=values["evidence_refs"],
            result=values["result"],
            status=values["status"],
        )

    def verify(self, attestations, **kwargs):
        if "authority_registry" not in kwargs:
            kwargs["authority_registry"] = self.registry
        return verify_attestations(
            attestations,
            evidence_records=kwargs.pop("evidence_records", self.evidence_list),
            claim_sha256s=[CLAIM],
            rulesets=kwargs.pop("rulesets", RULESETS),
            **kwargs,
        )

    def test_valid_attestations_are_verified_and_sorted(self):
        review = self.attestation("review")
        test = self.attestation("test")
        result = self.verify([test, review])
        self.assertEqual(len(result), 2)
        self.assertEqual([a["id"] for a in result], sorted([review["id"], test["id"]]))
        self.assertEqual(result.evidence_ids, {e["id"] for e in self.evidence_list})

    def test_proof_and_test_accept_independent_tool_author(self):
        proof = self.attestation("proof")
        self.assertEqual(len(self.verify([proof])), 1)

    def test_tampered_attestation_or_evidence_is_rejected(self):
        attestation = self.attestation("review")
        tampered = dict(attestation)
        tampered["result"] = "reject"
        with self.assertRaises(ProvenanceError):
            self.verify([tampered])
        tampered = dict(attestation)
        tampered["id"] = "attestation:review:sha256:" + "0" * 64
        with self.assertRaises(ProvenanceError):
            self.verify([tampered])
        bad_evidence = dict(self.evidence)
        bad_evidence["payload"] = {"file": "a.c", "line": 2}
        with self.assertRaises(ProvenanceError):
            verify_evidence(bad_evidence)
        with self.assertRaises(ProvenanceError):
            self.verify([attestation], evidence_records=[self.other_evidence])

    def test_authorization_and_independence_are_enforced(self):
        cases = [
            {"author": {**HUMAN, "kind": "tool"}},  # review must be human
            {"author": {**TOOL, "independent": False}},
            {"author": {"name": "AI", "kind": "ai-assisted", "independent": True}},
            {"author": {"name": " ", "kind": "human", "independent": True}},
        ]
        for index, overrides in enumerate(cases):
            with self.subTest(case=index):
                attestation = self.attestation("review", **overrides)
                with self.assertRaises(ProvenanceError):
                    self.verify([attestation])

    def test_self_review_is_detected_after_name_normalization(self):
        attestation = self.attestation("review")
        with self.assertRaises(ProvenanceError):
            self.verify([attestation], claim_authors={CLAIM: ["  reviewer   ONE "]})
        # A different author remains valid.
        self.assertEqual(
            len(self.verify([attestation], claim_authors={CLAIM: ["Original Author"]})),
            1,
        )

    def test_stale_and_wrong_ruleset_attestations_are_not_active(self):
        stale = self.attestation("review", status="stale")
        wrong_ruleset = self.attestation(
            "test", ruleset_hashes={**RULESETS, "trust_policy_version": "2.0.0"}
        )
        result = self.verify([stale, wrong_ruleset])
        self.assertEqual(len(result), 0)

    def test_unknown_evidence_and_empty_evidence_are_rejected(self):
        missing = self.attestation("review", evidence_refs=["evidence:source:sha256:" + "0" * 64])
        with self.assertRaises(ProvenanceError):
            self.verify([missing])
        empty = make_attestation(
            "review",
            CLAIM,
            RULESETS,
            SCOPE,
            author=HUMAN,
            evidence_refs=[],
        )
        with self.assertRaises(ProvenanceError):
            self.verify([empty])


    def test_authority_registry_matches_actor_role_name_and_scope(self):
        # Unregistered authority id.
        att = self.attestation("review")
        bad = dict(att)
        bad["author"] = {**dict(att["author"]), "authority_id": "not-registered"}
        # Re-sign mutated body so integrity passes and authority check is reached.
        from kb_provenance import make_attestation

        resigned = make_attestation(
            "review",
            CLAIM,
            RULESETS,
            SCOPE,
            author=bad["author"],
            evidence_refs=[self.evidence["id"]],
        )
        with self.assertRaises(ProvenanceError):
            self.verify([resigned])

        # Name mismatch.
        wrong_name = {**HUMAN, "name": "Different Person"}
        with self.assertRaises(ProvenanceError):
            self.verify([self.attestation("review", author=wrong_name)])

        # Role not authorized for this actor.
        limited = AuthorityRegistry.from_document(
            {
                "schema_version": 1,
                "registry_version": "test-1",
                "authorities": [
                    {
                        "id": "reviewer-one",
                        "name": "Reviewer One",
                        "kind": "human",
                        "roles": ["test"],
                        "scope": SCOPE,
                    }
                ],
            }
        )
        with self.assertRaises(ProvenanceError):
            self.verify([self.attestation("review")], authority_registry=limited)

        # Kind mismatch: human author claiming a tool authority id.
        wrong_kind = {**HUMAN, "kind": "tool", "authority_id": "fixture-runner"}
        with self.assertRaises(ProvenanceError):
            self.verify([self.attestation("test", author=wrong_kind)])

        # Approval scope exceeds registered authority scope.
        with self.assertRaises(ProvenanceError):
            self.verify([self.attestation("review", scope=AARCH_SCOPE)])

    def test_verified_set_is_deeply_immutable(self):
        original = self.attestation("review")
        verified = self.verify([original])
        attestation = verified.attestations[0]
        for mutation in (
            lambda: attestation.__setitem__("status", "stale"),
            lambda: attestation["author"].__setitem__("name", "x"),
            lambda: attestation["evidence_refs"].append("extra"),
            lambda: attestation["scope"]["languages"].append("cpp"),
            lambda: verified.rulesets.__setitem__("trust_policy_version", "9.0.0"),
        ):
            with self.assertRaises((TypeError, AttributeError)):
                mutation()
        # Mutating the caller's original attestation after verification does
        # not affect the verified snapshot.
        original["scope"]["languages"].append("cpp")
        self.assertEqual(list(verified.attestations[0]["scope"]["languages"]), ["c"])

    def test_empty_authority_registry_grants_nothing(self):
        registry = AuthorityRegistry.from_document(
            {"schema_version": 1, "registry_version": "empty", "authorities": []}
        )
        self.assertEqual(dict(registry.authorities), {})
        with self.assertRaises(ProvenanceError):
            self.verify([self.attestation("review")], authority_registry=registry)

    def test_trust_refuses_unverified_raw_attestations(self):
        raw = [self.attestation("review")]
        claim = {
            "claim_sha256": CLAIM,
            "origin": "source_verified",
            "derivation": "manual",
            "applicability": SCOPE,
        }
        with self.assertRaises(Exception) as caught:
            materialize_trust(claim, raw, rulesets=RULESETS)
        self.assertIn("VerifiedAttestationSet", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
