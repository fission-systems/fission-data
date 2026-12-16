from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from kb_common import canonical_json, jcs_sha256  # noqa: E402
from kb_provenance import (  # noqa: E402
    make_attestation,
    make_evidence,
    verify_attestations,
)
from kb_trust import (  # noqa: E402
    applicability_intersection,
    find_conflicts,
    materialize_trust,
    normalize_scope,
    scope_covers,
    select_trust,
)

X86 = {
    "architecture": "x86_64",
    "os": "linux",
    "binary_format": "elf",
    "endianness": "little",
    "pointer_width": 64,
    "data_model": "LP64",
    "abi_ref": "abi:sysv-amd64",
}
AARCH = {
    "architecture": "aarch64",
    "os": "linux",
    "binary_format": "elf",
    "endianness": "little",
    "pointer_width": 64,
    "data_model": "LP64",
    "abi_ref": "abi:aapcs64",
}
RULESETS = {
    "schema_version": "2.0.0",
    "identity_ruleset_version": "1.0.0",
    "layout_ruleset_version": "1.0.0",
    "trust_policy_version": "1.0.0",
}
CLAIM_HASH = jcs_sha256({"claim": "demo"})


def claim(applicability, *, origin="source_verified", derivation="manual"):
    return {
        "claim_sha256": CLAIM_HASH,
        "origin": origin,
        "derivation": derivation,
        "applicability": applicability,
    }


EVIDENCE = make_evidence("source", {"file": "zlib.c", "sha256": "0" * 64})
AUTHOR = {"name": "Independent Reviewer", "kind": "human", "independent": True}


def attestation(
    kind="review",
    scope=None,
    *,
    status="valid",
    result="approve",
    rulesets=None,
    author=None,
    evidence_refs=None,
):
    return make_attestation(
        kind,
        CLAIM_HASH,
        RULESETS if rulesets is None else rulesets,
        scope or {"languages": ["c"], "targets": [X86]},
        author=AUTHOR if author is None else author,
        evidence_refs=[EVIDENCE["id"]] if evidence_refs is None else evidence_refs,
        result=result,
        status=status,
    )


def verified(attestations, *, evidence=(EVIDENCE,), claim_authors=None):
    return verify_attestations(
        attestations,
        evidence_records=evidence,
        claim_sha256s=[CLAIM_HASH],
        rulesets=RULESETS,
        claim_authors=claim_authors,
    )


def materialize(
    claim_value,
    attestations,
    *,
    conflicts=(),
    evidence=(EVIDENCE,),
    claim_authors=None,
    rulesets=None,
):
    if rulesets is not None and dict(rulesets) != dict(RULESETS):
        raise AssertionError("test helper expects the standard rulesets")
    return materialize_trust(
        claim_value,
        verified(attestations, evidence=evidence, claim_authors=claim_authors),
        conflicts=conflicts,
        rulesets=RULESETS,
    )


def conflict(scope, ident="conflict:1", status="active"):
    return {
        "id": ident,
        "target_claim_sha256": CLAIM_HASH,
        "scope": scope,
        "status": status,
    }


class ScopedTrustTests(unittest.TestCase):
    def test_partial_conflict_produces_disjoint_scoped_trust(self):
        test_attestation = attestation("test", {"languages": ["c"], "targets": [X86]})
        trust = materialize(
            claim({"languages": ["c"], "targets": [X86, AARCH]}),
            [test_attestation],
            conflicts=[conflict({"languages": ["c"], "targets": [AARCH]})],
            rulesets=RULESETS,
        )
        self.assertEqual(trust["origin"], "source_verified")
        self.assertEqual(len(trust["scopes"]), 2)
        by_arch = {scope["targets"][0]["architecture"]: scope for scope in trust["scopes"]}
        self.assertEqual(by_arch["x86_64"]["verification"], "tested")
        self.assertEqual(by_arch["x86_64"]["consumer_policy"], "strong_hint")
        self.assertEqual(by_arch["x86_64"]["conflict_refs"], [])
        self.assertEqual(by_arch["aarch64"]["verification"], "conflicting")
        self.assertEqual(by_arch["aarch64"]["consumer_policy"], "blocked")
        self.assertEqual(by_arch["aarch64"]["conflict_refs"], ["conflict:1"])
        # Scopes are disjoint and each scope_id commits to its applicability.
        scopes = [normalize_scope({k: v for k, v in s.items() if k in ("languages", "targets", "build_refs", "conditions")}) for s in trust["scopes"]]
        self.assertIsNone(applicability_intersection(
            {"languages": ["c"], "targets": [X86]},
            {"languages": ["c"], "targets": [AARCH]},
        ))
        self.assertEqual(len(scopes), 2)

        x86_result = select_trust(trust, {"languages": ["c"], "targets": [X86]})
        self.assertEqual(x86_result["verification"], "tested")
        self.assertEqual(x86_result["consumer_policy"], "strong_hint")
        self.assertEqual(x86_result["attestation_refs"], [test_attestation["id"]])
        self.assertIsNotNone(x86_result["scope_id"])
        aarch_result = select_trust(trust, {"languages": ["c"], "targets": [AARCH]})
        self.assertEqual(aarch_result["verification"], "conflicting")
        self.assertEqual(aarch_result["consumer_policy"], "blocked")

    def test_overlapping_attestation_and_conflict_split_only_intersection(self):
        trust = materialize(
            claim({"languages": ["c"], "targets": [X86, AARCH]}),
            [attestation("test", {"languages": ["c"], "targets": [X86, AARCH]})],
            conflicts=[conflict({"languages": ["c"], "targets": [X86]})],
            rulesets=RULESETS,
        )
        by_arch = {scope["targets"][0]["architecture"]: scope for scope in trust["scopes"]}
        self.assertEqual(by_arch["x86_64"]["consumer_policy"], "blocked")
        self.assertEqual(by_arch["aarch64"]["consumer_policy"], "strong_hint")

    def test_same_outcome_regions_merge(self):
        trust = materialize(
            claim({"languages": ["c"], "targets": [X86, AARCH]}),
            [attestation("test", {"languages": ["c"], "targets": [X86, AARCH]})],
            rulesets=RULESETS,
        )
        self.assertEqual(len(trust["scopes"]), 1)
        self.assertEqual(len(trust["scopes"][0]["targets"]), 2)
        self.assertEqual(trust["scopes"][0]["consumer_policy"], "strong_hint")

    def test_verification_levels_and_origin_caps(self):
        cases = [
            ("review", "reviewed", "hint", "source_verified"),
            ("test", "tested", "strong_hint", "source_verified"),
            ("proof", "proven", "authoritative", "source_verified"),
            ("review", "reviewed", "display_only", "identified"),
            ("proof", "proven", "display_only", "identified"),
            ("proof", "proven", "blocked", "unknown"),
        ]
        for kind, verification, policy, origin in cases:
            with self.subTest(kind=kind, origin=origin):
                trust = materialize(
                    claim({"languages": ["c"], "targets": [X86]}, origin=origin),
                    [attestation(kind)],
                    rulesets=RULESETS,
                )
                self.assertEqual(trust["scopes"][0]["verification"], verification)
                self.assertEqual(trust["scopes"][0]["consumer_policy"], policy)

    def test_stale_or_wrong_ruleset_attestations_are_ignored(self):
        trust = materialize(
            claim({"languages": ["c"], "targets": [X86]}),
            [
                attestation(status="stale"),
                attestation(rulesets={**RULESETS, "trust_policy_version": "2.0.0"}),
                attestation(result="reject"),
            ],
            rulesets=RULESETS,
        )
        self.assertEqual(trust["scopes"][0]["verification"], "unverified")
        self.assertEqual(trust["scopes"][0]["consumer_policy"], "blocked")
        self.assertEqual(trust["scopes"][0]["attestation_refs"], [])

    def test_unmatched_context_defaults_to_blocked(self):
        trust = materialize(
            claim({"languages": ["c"], "targets": [X86]}),
            [attestation("test")],
            rulesets=RULESETS,
        )
        unmatched = select_trust(trust, {"languages": ["c"], "targets": [AARCH]})
        self.assertEqual(unmatched["verification"], "unverified")
        self.assertEqual(unmatched["consumer_policy"], "blocked")
        self.assertEqual(unmatched["reason"], "unmatched")

    def test_scope_coverage_and_intersection(self):
        outer = normalize_scope({"languages": ["c", "cpp"], "targets": [X86, AARCH]})
        inner = normalize_scope({"languages": ["c"], "targets": [X86]})
        self.assertTrue(scope_covers(outer, inner))
        self.assertFalse(scope_covers(inner, outer))
        self.assertEqual(
            applicability_intersection(
                {"languages": ["c", "cpp"], "targets": [X86]},
                {"languages": ["c"], "targets": [X86, AARCH]},
            ),
            {"languages": ["c"], "targets": [X86]},
        )

    def test_find_conflicts_uses_overlap_and_value_equality(self):
        claims = [
            {
                "id": "claim:a",
                "target": "type:lib:1:c:struct:S",
                "aspect": "layout.size",
                "value": 16,
                "applicability": {"languages": ["c"], "targets": [X86, AARCH]},
            },
            {
                "id": "claim:b",
                "target": "type:lib:1:c:struct:S",
                "aspect": "layout.size",
                "value": 24,
                "applicability": {"languages": ["c"], "targets": [X86]},
            },
            {
                "id": "claim:c",
                "target": "type:lib:1:c:struct:S",
                "aspect": "layout.size",
                "value": 32,
                "applicability": {"languages": ["c"], "targets": [AARCH]},
            },
            {
                "id": "claim:d",
                "target": "type:lib:1:c:struct:S",
                "aspect": "layout.size",
                "value": 16,
                "applicability": {"languages": ["c"], "targets": [AARCH]},
            },
        ]
        conflicts = find_conflicts(claims)
        pairs = {tuple(c["claims"]) for c in conflicts}
        self.assertEqual(pairs, {("claim:a", "claim:b"), ("claim:a", "claim:c"), ("claim:c", "claim:d")})
        by_pair = {tuple(c["claims"]): c for c in conflicts}
        self.assertEqual(by_pair[("claim:a", "claim:b")]["scope"]["targets"], [X86])


if __name__ == "__main__":
    unittest.main()
