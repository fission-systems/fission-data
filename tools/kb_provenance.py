"""Provenance verification boundary between immutable evidence and trust.

Trust materialization must never consume arbitrary caller-supplied dictionaries.
This module verifies content-addressed evidence objects and immutable
attestations (digest id, target claim, rule set, evidence references,
independent authorized author and self-review exclusion) and produces a
``VerifiedAttestationSet`` token. ``kb_trust.materialize_trust`` accepts only
that token for attestations. Origin/derivation claim metadata remains a
separate input contract; callers must derive it from verified source/license
provenance before constructing a claim.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Sequence

from kb_authority import AuthorityError, AuthorityRegistry, load_authority_registry
from kb_common import HEX64_RE, KBError, deep_freeze, jcs_sha256
from kb_trust import normalize_scope


class ProvenanceError(KBError):
    """Malformed, unauthorized or tampered provenance input."""


@dataclass(frozen=True)
class VerifiedAttestationSet:
    """Only provenance module may construct this verified attestation view.

    All nested attestation mappings, lists, sets and rule-set mappings are
    deeply immutable (``MappingProxyType``/tuples/frozensets). Callers cannot
    mutate verified evidence or policy inputs through this object.
    """

    attestations: tuple[Mapping[str, Any], ...]
    rulesets: Mapping[str, str]
    claim_sha256s: frozenset[str]
    evidence_ids: frozenset[str]
    authority_registry_sha256: str

    def __iter__(self):
        return iter(self.attestations)

    def __len__(self) -> int:
        return len(self.attestations)


def _evidence_digest(kind: str, payload: Any) -> str:
    return jcs_sha256({"kind": kind, "payload": payload})


def make_evidence(kind: str, payload: Any) -> dict[str, Any]:
    if not isinstance(kind, str) or not kind or ":" in kind:
        raise ProvenanceError("evidence kind must be a non-empty identifier")
    digest = _evidence_digest(kind, payload)
    return {
        "id": f"evidence:{kind}:sha256:{digest}",
        "kind": kind,
        "payload": payload,
    }


def verify_evidence(record: Mapping[str, Any]) -> str:
    if not isinstance(record, Mapping):
        raise ProvenanceError("evidence record must be an object")
    kind = record.get("kind")
    if not isinstance(kind, str) or not kind or ":" in kind:
        raise ProvenanceError("evidence kind is invalid")
    if "payload" not in record:
        raise ProvenanceError("evidence payload is required")
    digest = _evidence_digest(kind, record["payload"])
    expected_id = f"evidence:{kind}:sha256:{digest}"
    if record.get("id") != expected_id:
        raise ProvenanceError("evidence id does not match content digest")
    return expected_id


def _attestation_body(attestation: Mapping[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in attestation.items() if key != "id"}


def attestation_id(attestation: Mapping[str, Any]) -> str:
    if not isinstance(attestation, Mapping):
        raise ProvenanceError("attestation must be an object")
    kind = attestation.get("kind")
    if kind not in ("review", "test", "proof"):
        raise ProvenanceError(f"unsupported attestation kind {kind!r}")
    digest = jcs_sha256(_attestation_body(attestation))
    return f"attestation:{kind}:sha256:{digest}"


def make_attestation(
    kind: str,
    target_claim_sha256: str,
    ruleset_hashes: Mapping[str, str],
    scope: Mapping[str, Any],
    *,
    author: Mapping[str, Any],
    evidence_refs: Sequence[str],
    result: str = "approve",
    status: str = "valid",
) -> dict[str, Any]:
    """Build a digest-addressed attestation using the canonical body layout."""

    attestation = {
        "kind": kind,
        "target_claim_sha256": target_claim_sha256,
        "ruleset_hashes": dict(ruleset_hashes),
        "scope": copy.deepcopy(scope),
        "author": dict(author),
        "evidence_refs": list(evidence_refs),
        "result": result,
        "status": status,
    }
    attestation["id"] = attestation_id(attestation)
    return attestation


def _normalize_name(name: str) -> str:
    return " ".join(name.casefold().split())


SOURCE_VERIFIED_EVIDENCE_KINDS = {"source", "source-archive", "toolchain", "license"}
AI_AUTHORS = {"ai-assisted", "ai_assisted", "ai"}


def derive_origin(
    record: Mapping[str, Any],
    evidence_records: Iterable[Mapping[str, Any]],
) -> str:
    """Derive origin from referenced verified evidence, never from stored trust."""

    by_id = {}
    for evidence in evidence_records:
        evidence_id = evidence.get("id")
        if not isinstance(evidence_id, str):
            raise ProvenanceError("evidence record missing id while deriving origin")
        by_id[evidence_id] = evidence
    refs = record.get("evidence_refs")
    if not isinstance(refs, list):
        raise ProvenanceError("record evidence_refs must be a list")
    kinds = set()
    for ref in refs:
        if not isinstance(ref, str) or ref not in by_id:
            raise ProvenanceError(f"record references unknown evidence {ref!r} while deriving origin")
        kind = by_id[ref].get("kind")
        if not isinstance(kind, str) or not kind:
            raise ProvenanceError("evidence record missing kind while deriving origin")
        kinds.add(kind)
    if kinds & SOURCE_VERIFIED_EVIDENCE_KINDS:
        return "source_verified"
    if kinds:
        return "identified"
    return "unknown"


def derive_derivation(record: Mapping[str, Any]) -> str:
    """Derive derivation from record domain/kind/author content, not stored trust."""

    if record.get("domain") == "runtime" and record.get("record_kind") == "observation":
        return "measured"
    if record.get("domain") == "semantic":
        facts = record.get("payload", {}).get("facts", [])
        if isinstance(facts, list):
            for fact in facts:
                if not isinstance(fact, Mapping):
                    continue
                author = fact.get("author", {})
                if isinstance(author, Mapping) and author.get("kind") in AI_AUTHORS:
                    return "ai_assisted"
        return "manual"
    return "deterministic_generated"


def verify_record_provenance(
    record: Mapping[str, Any],
    evidence_records: Iterable[Mapping[str, Any]],
) -> tuple[str, str]:
    evidence_list = list(evidence_records)
    return (
        derive_origin(record, evidence_list),
        derive_derivation(record),
    )


def verify_attestations(
    attestations: Iterable[Mapping[str, Any]],
    *,
    evidence_records: Iterable[Mapping[str, Any]] | Mapping[str, Mapping[str, Any]],
    claim_sha256s: Iterable[str],
    rulesets: Mapping[str, str],
    claim_authors: Mapping[str, Sequence[str]] | None = None,
    authority_registry: AuthorityRegistry | None = None,
) -> VerifiedAttestationSet:
    """Verify provenance and authorization and return active valid attestations.

    Every input attestation is structurally and cryptographically checked,
    including independent reviewer/tool identity, self-review exclusion,
    evidence closure and rule set shape. Valid attestations whose status is
    stale or whose rule set no longer matches ``rulesets`` are excluded from
    the verified active set. Malformed or unauthorized attestations are errors.
    """

    registry = load_authority_registry() if authority_registry is None else authority_registry
    if not isinstance(registry, AuthorityRegistry):
        raise ProvenanceError("authority_registry must be an AuthorityRegistry")
    if not isinstance(rulesets, Mapping) or not rulesets or not all(
        isinstance(k, str) and k and isinstance(v, str) and v for k, v in rulesets.items()
    ):
        raise ProvenanceError("rulesets must be a non-empty string mapping")
    expected_rulesets = dict(rulesets)
    known_claims = set()
    for claim_sha in claim_sha256s:
        if not isinstance(claim_sha, str) or not HEX64_RE.match(claim_sha):
            raise ProvenanceError("claim_sha256s entries must be 64-hex digests")
        known_claims.add(claim_sha)
    if not known_claims:
        raise ProvenanceError("at least one target claim hash is required")
    authors_by_claim: dict[str, set[str]] = {}
    for claim_sha, names in (claim_authors or {}).items():
        if claim_sha not in known_claims:
            raise ProvenanceError("claim_authors references unknown claim hash")
        authors_by_claim[claim_sha] = {
            _normalize_name(name) for name in names if isinstance(name, str) and name.strip()
        }

    if isinstance(evidence_records, Mapping):
        evidence_iter = evidence_records.values()
    else:
        evidence_iter = evidence_records
    evidence_ids: set[str] = set()
    for record in evidence_iter:
        evidence_id = verify_evidence(record)
        if evidence_id in evidence_ids:
            raise ProvenanceError(f"duplicate evidence id {evidence_id}")
        evidence_ids.add(evidence_id)

    active: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for raw in attestations:
        if not isinstance(raw, Mapping):
            raise ProvenanceError("attestation must be an object")
        attestation = dict(raw)
        kind = attestation.get("kind")
        if kind not in ("review", "test", "proof"):
            raise ProvenanceError(f"unsupported attestation kind {kind!r}")
        expected_id = attestation_id(attestation)
        if attestation.get("id") != expected_id:
            raise ProvenanceError(
                f"attestation {attestation.get('id')!r} id does not match its content digest"
            )
        if expected_id in seen_ids:
            raise ProvenanceError(f"duplicate attestation id {expected_id}")
        seen_ids.add(expected_id)
        target = attestation.get("target_claim_sha256")
        if not isinstance(target, str) or target not in known_claims:
            raise ProvenanceError("attestation targets an unknown claim hash")
        attestation_rulesets = attestation.get("ruleset_hashes")
        if not isinstance(attestation_rulesets, Mapping) or not all(
            isinstance(k, str) and isinstance(v, str) and v
            for k, v in attestation_rulesets.items()
        ):
            raise ProvenanceError("attestation ruleset_hashes must be a string mapping")
        status = attestation.get("status", "valid")
        if status not in ("valid", "stale"):
            raise ProvenanceError(f"unsupported attestation status {status!r}")
        result = attestation.get("result", "approve")
        if result not in ("approve", "reject"):
            raise ProvenanceError(f"unsupported attestation result {result!r}")
        # Validate scope shape now so malformed scope cannot reach trust.
        raw_scope = attestation.get("scope", {})
        try:
            normalize_scope(raw_scope)
        except KBError as exc:
            raise ProvenanceError(f"attestation scope is invalid: {exc}") from exc
        evidence_refs = attestation.get("evidence_refs")
        if not isinstance(evidence_refs, list) or not evidence_refs:
            raise ProvenanceError("attestation requires at least one evidence_ref")
        if any(not isinstance(ref, str) or not ref for ref in evidence_refs):
            raise ProvenanceError("attestation evidence_refs must be strings")
        if evidence_refs != sorted(set(evidence_refs)):
            raise ProvenanceError("attestation evidence_refs must be sorted and unique")
        missing = [ref for ref in evidence_refs if ref not in evidence_ids]
        if missing:
            raise ProvenanceError(f"attestation references unknown evidence: {missing}")
        author = attestation.get("author")
        if not isinstance(author, Mapping):
            raise ProvenanceError("attestation author is required")
        name = author.get("name")
        author_kind = author.get("kind")
        independent = author.get("independent")
        if not isinstance(name, str) or not name.strip():
            raise ProvenanceError("attestation author name is required")
        if author_kind not in ("human", "tool"):
            raise ProvenanceError(
                "attestation author must be an independent human or tool; "
                "AI-assisted authors are not accepted as verification authority"
            )
        if kind == "review" and author_kind != "human":
            raise ProvenanceError("independent human review attestation requires a human author")
        if independent is not True:
            raise ProvenanceError("attestation author must declare independence")
        try:
            registry.authorize(
                authority_id=author.get("authority_id"),
                name=name,
                kind=author_kind,
                role=kind,
                scope=raw_scope,
            )
        except AuthorityError as exc:
            raise ProvenanceError(str(exc)) from exc
        normalized_author = _normalize_name(name)
        if normalized_author in authors_by_claim.get(target, set()):
            raise ProvenanceError("self-review or self-attestation is not allowed")
        if status != "valid" or dict(attestation_rulesets) != expected_rulesets:
            continue
        # normalized scope is validated; store canonical dict back for clarity.
        canonical_attestation = dict(attestation)
        canonical_attestation["ruleset_hashes"] = dict(attestation_rulesets)
        active.append(canonical_attestation)

    active.sort(key=lambda item: item["id"])
    return VerifiedAttestationSet(
        attestations=tuple(deep_freeze(item) for item in active),
        rulesets=deep_freeze(expected_rulesets),
        claim_sha256s=frozenset(known_claims),
        evidence_ids=frozenset(evidence_ids),
        authority_registry_sha256=registry.registry_sha256,
    )
