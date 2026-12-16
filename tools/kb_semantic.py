"""FKB v2 SemanticDB fact-level claim hashing.

Each semantic fact is an independently attestable claim. Its claim hash covers
the fact claim inputs and excludes author and derived fields (trust, legacy
v1 verification/analysis_use/fact_sha256). Record-level claim hashes cover the
sorted facts' claim content but exclude per-fact materialized trust.
"""

from __future__ import annotations

from typing import Any, Mapping

from kb_common import KBError, canonical_json, jcs_sha256

DERIVED_FACT_FIELDS = {
    "trust",
    "claim_sha256",
    "verification",
    "analysis_use",
    "fact_sha256",
}
EXCLUDED_CLAIM_FIELDS = DERIVED_FACT_FIELDS | {"author", "id", "fact_id"}


def fact_identifier(fact: Mapping[str, Any]) -> str:
    value = fact.get("id", fact.get("fact_id"))
    if not isinstance(value, str) or not value:
        raise KBError("semantic fact requires id/fact_id")
    return value


def fact_claim_preimage(
    fact: Mapping[str, Any],
    *,
    subject_ref: str,
    applicability: Mapping[str, Any],
) -> dict[str, Any]:
    """Return the canonical fact claim preimage bound to its parent record.

    ``subject_ref`` is the parent semantic entity id and ``applicability`` is
    the parent record applicability (language/target/build/conditions), so the
    same fact content under a different subject or applicability can never
    reuse an existing attestation.
    """

    if not isinstance(fact, Mapping):
        raise KBError("semantic fact must be an object")
    if not isinstance(subject_ref, str) or not subject_ref:
        raise KBError("semantic fact claim requires a non-empty subject_ref")
    if not isinstance(applicability, Mapping) or not applicability:
        raise KBError("semantic fact claim requires non-empty applicability")
    preimage: dict[str, Any] = {
        "fact_id": fact_identifier(fact),
        "subject_ref": subject_ref,
        "applicability": applicability,
    }
    for key in sorted(fact.keys()):
        if key in EXCLUDED_CLAIM_FIELDS:
            continue
        preimage[key] = fact[key]
    # Canonicalize/validate the claim payload early (no floats etc).
    canonical_json(preimage)
    return preimage


def fact_claim_sha256(
    fact: Mapping[str, Any],
    *,
    subject_ref: str,
    applicability: Mapping[str, Any],
) -> str:
    return jcs_sha256(
        fact_claim_preimage(
            fact, subject_ref=subject_ref, applicability=applicability
        )
    )
