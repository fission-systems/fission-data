"""Semantic validator for envelope v2 domain profiles and derived hashes.

The JSON Schema in ``schemas/common/envelope-v2.schema.json`` validates the
common shape. This module enforces the stricter cross-field contract that JSON
Schema alone cannot express: profile-specific required/forbidden refs, target
context validity, disjoint trust scopes, hash preimages and absence of authored
derived fields in payloads.
"""

from __future__ import annotations

import json
import tomllib
from pathlib import Path
from typing import Any, Mapping

from kb_common import (
    HEX64_RE,
    KBError,
    canonical_json,
    jcs_sha256,
    validate_languages,
    validate_target_context,
)
from kb_semantic import fact_claim_sha256
from kb_trust import intersect_scopes, normalize_scope, scope_covers, scope_to_applicability
from schema_check import validate as validate_json_schema

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PROFILES = ROOT / "schemas" / "common" / "domain-profiles.toml"
TRUST_SCHEMA = ROOT / "schemas" / "common" / "trust.schema.json"
AUTHORED_FORBIDDEN_KEYS = {
    "trust",
    "claim_sha256",
    "record_sha256",
    "verification",
    "consumer_policy",
    "analysis_use",
}
SCOPE_DIMENSIONS = ("languages", "targets", "build_refs", "conditions")


class EnvelopeError(KBError):
    """An envelope v2 record violates its domain profile or hash contract."""


def load_profiles(path: Path = DEFAULT_PROFILES) -> dict[tuple[str, str], dict[str, Any]]:
    document = tomllib.loads(path.read_text(encoding="utf-8"))
    if document.get("schema_version") != 1:
        raise EnvelopeError("unsupported domain profile schema_version")
    profiles: dict[tuple[str, str], dict[str, Any]] = {}
    for profile in document.get("profile", []):
        profile_id = profile.get("id")
        domain = profile.get("domain")
        kinds = profile.get("record_kinds")
        if not isinstance(profile_id, str) or not isinstance(domain, str):
            raise EnvelopeError("profile id/domain must be strings")
        if profile.get("library_ref") not in ("required", "forbidden", "optional"):
            raise EnvelopeError(f"profile {profile_id}: invalid library_ref rule")
        if profile.get("build_refs") not in ("required", "forbidden", "optional"):
            raise EnvelopeError(f"profile {profile_id}: invalid build_refs rule")
        if not isinstance(profile.get("trust_envelope"), bool):
            raise EnvelopeError(f"profile {profile_id}: trust_envelope must be boolean")
        if not isinstance(kinds, list) or not kinds:
            raise EnvelopeError(f"profile {profile_id}: record_kinds must be non-empty")
        for kind in kinds:
            key = (domain, kind)
            if key in profiles:
                raise EnvelopeError(f"duplicate domain/record_kind profile {key}")
            profiles[key] = {**profile, "record_kind": kind}
    if not profiles:
        raise EnvelopeError("no domain profiles defined")
    return profiles


_DEFAULT = load_profiles()
_TRUST_SCHEMA = json.loads(TRUST_SCHEMA.read_text(encoding="utf-8"))


def _require_string(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise EnvelopeError(f"{field} must be a non-empty string")
    return value


def _require_string_list(value: Any, field: str, *, non_empty: bool = True) -> list[str]:
    if not isinstance(value, list) or (non_empty and not value):
        raise EnvelopeError(f"{field} must be a {'non-empty ' if non_empty else ''}list")
    if any(not isinstance(item, str) or not item for item in value):
        raise EnvelopeError(f"{field} entries must be non-empty strings")
    if len(set(value)) != len(value):
        raise EnvelopeError(f"{field} contains duplicate entries")
    return value


def _validate_applicability(raw: Any, field: str = "applicability") -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise EnvelopeError(f"{field} must be an object")
    unknown = set(raw) - set(SCOPE_DIMENSIONS)
    if unknown:
        raise EnvelopeError(f"{field} has unknown fields: {sorted(unknown)}")
    result: dict[str, Any] = {}
    if "languages" not in raw:
        raise EnvelopeError(f"{field}.languages is required")
    result["languages"] = validate_languages(raw["languages"])
    if "targets" in raw:
        targets = raw["targets"]
        if not isinstance(targets, list) or not targets:
            raise EnvelopeError(f"{field}.targets must be a non-empty list")
        canonical_targets: set[str] = set()
        result["targets"] = []
        for target in targets:
            canonical = canonical_json(validate_target_context(target))
            if canonical in canonical_targets:
                raise EnvelopeError(f"{field}.targets contains a duplicate target tuple")
            canonical_targets.add(canonical)
            result["targets"].append(validate_target_context(target))
    for name in ("build_refs", "conditions"):
        if name in raw:
            result[name] = _require_string_list(raw[name], f"{field}.{name}")
    return result


def _scan_forbidden_payload(value: Any, path: str) -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            if key in AUTHORED_FORBIDDEN_KEYS:
                raise EnvelopeError(
                    f"payload contains authored derived field {path}.{key}"
                )
            _scan_forbidden_payload(child, f"{path}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _scan_forbidden_payload(child, f"{path}[{index}]")


def _record_claim_payload(record: Mapping[str, Any]) -> Any:
    payload = record.get("payload")
    if record.get("domain") == "semantic" and isinstance(payload, Mapping):
        facts = payload.get("facts")
        if isinstance(facts, list):
            claim_facts = []
            for fact in facts:
                if isinstance(fact, Mapping):
                    claim_facts.append(
                        {key: value for key, value in fact.items() if key != "trust"}
                    )
                else:
                    claim_facts.append(fact)
            payload = {**payload, "facts": claim_facts}
    return payload


def claim_preimage(record: Mapping[str, Any]) -> dict[str, Any]:
    """Return the canonical claim object hashed into claim_sha256.

    For SemanticDB records, per-fact materialized trust is excluded from the
    record claim preimage; fact claim inputs (and their claim hashes) remain.
    """

    preimage: dict[str, Any] = {}
    for field in (
        "schema",
        "domain",
        "record_kind",
        "entity_id",
        "record_id",
        "legacy_ids",
        "dataset_id",
        "language",
        "library_ref",
        "applicability",
        "payload",
        "evidence_refs",
    ):
        if field in record:
            value = record[field]
            if field in ("legacy_ids", "evidence_refs"):
                value = sorted(set(value))
            elif field == "payload":
                value = _record_claim_payload(record)
            preimage[field] = value
    return preimage


def compute_claim_sha256(record: Mapping[str, Any]) -> str:
    return jcs_sha256(claim_preimage(record))


def compute_record_sha256(record: Mapping[str, Any]) -> str:
    without = dict(record)
    without.pop("record_sha256", None)
    return jcs_sha256(without)


def _validate_trust(trust: Any, record_scope: Any) -> None:
    errors = validate_json_schema(trust, _TRUST_SCHEMA)
    if errors:
        raise EnvelopeError("trust schema: " + "; ".join(errors))
    scopes = trust["scopes"]
    normalized_scopes = []
    for scope in scopes:
        applicability = {
            key: scope[key] for key in SCOPE_DIMENSIONS if key in scope
        }
        if not applicability:
            raise EnvelopeError("trust scope must constrain at least one dimension")
        demanded_scope = normalize_scope(applicability)
        if scope["scope_id"] != jcs_sha256(applicability):
            raise EnvelopeError(f"trust scope {scope['scope_id']} does not match scope_id hash")
        if scope["attestation_refs"] != sorted(set(scope["attestation_refs"])):
            raise EnvelopeError("trust scope attestation_refs must be sorted and unique")
        if scope["conflict_refs"] != sorted(set(scope["conflict_refs"])):
            raise EnvelopeError("trust scope conflict_refs must be sorted and unique")
        # Scopes are subsets of record applicability when the record has one.
        if record_scope is not None and not scope_covers(record_scope, demanded_scope):
            raise EnvelopeError(f"trust scope {scope['scope_id']} exceeds record applicability")
        normalized_scopes.append(demanded_scope)
    for i in range(len(normalized_scopes)):
        for j in range(i + 1, len(normalized_scopes)):
            if intersect_scopes(normalized_scopes[i], normalized_scopes[j]) is not None:
                raise EnvelopeError("trust scopes overlap; scopes must be disjoint partitions")


def validate_record(
    record: Mapping[str, Any],
    *,
    profiles: Mapping[tuple[str, str], dict[str, Any]] | None = None,
    verify_hashes: bool = True,
) -> Mapping[str, Any]:
    """Validate one envelope v2 record against its profile and derived contract."""

    if not isinstance(record, Mapping):
        raise EnvelopeError("record must be an object")
    profile_table = _DEFAULT if profiles is None else profiles
    domain = record.get("domain")
    kind = record.get("record_kind")
    profile = profile_table.get((domain, kind))  # type: ignore[arg-type]
    if profile is None:
        raise EnvelopeError(f"no domain profile for domain={domain!r} record_kind={kind!r}")

    if not profile["trust_envelope"]:
        for forbidden in ("trust", "attestation_refs", "claim_sha256", "record_sha256"):
            if forbidden in record:
                raise EnvelopeError(
                    f"provenance primitive must not carry trust-envelope field {forbidden}"
                )
        return record

    required = (
        "schema",
        "domain",
        "record_kind",
        "entity_id",
        "record_id",
        "dataset_id",
        "language",
        "applicability",
        "payload",
        "evidence_refs",
        "attestation_refs",
        "trust",
        "claim_sha256",
        "record_sha256",
    )
    for field in required:
        if field not in record:
            raise EnvelopeError(f"missing required envelope field {field}")
    if not isinstance(record["schema"], str) or not record["schema"].startswith("fission-kb/") or not record["schema"].endswith("/2"):
        raise EnvelopeError("schema must be fission-kb/<domain>/2")
    for field in ("entity_id", "record_id", "dataset_id"):
        _require_string(record[field], field)
    language = record["language"]
    if language not in {"c", "cpp", "rust", "go", "multi"}:
        raise EnvelopeError(f"unsupported language {language!r}")
    if not isinstance(record["payload"], Mapping):
        raise EnvelopeError("payload must be an object")
    if domain == "semantic":
        non_fact_payload = {
            key: value for key, value in record["payload"].items() if key != "facts"
        }
        _scan_forbidden_payload(non_fact_payload, "payload")
    else:
        _scan_forbidden_payload(record["payload"], "payload")
    if "legacy_ids" in record:
        legacy_ids = _require_string_list(record["legacy_ids"], "legacy_ids")
        if legacy_ids != sorted(set(legacy_ids)):
            raise EnvelopeError("legacy_ids must be sorted and unique")
    evidence = _require_string_list(record["evidence_refs"], "evidence_refs")
    if evidence != sorted(set(evidence)):
        raise EnvelopeError("evidence_refs must be sorted and unique")
    attestations = _require_string_list(
        record["attestation_refs"], "attestation_refs", non_empty=False
    )
    if attestations != sorted(set(attestations)):
        raise EnvelopeError("attestation_refs must be sorted and unique")

    applicability = _validate_applicability(record["applicability"])
    # Profile rules for refs.
    if profile["library_ref"] == "required":
        if "library_ref" not in record:
            raise EnvelopeError(f"profile {profile['id']} requires library_ref")
        _require_string(record["library_ref"], "library_ref")
    elif profile["library_ref"] == "forbidden":
        if "library_ref" in record:
            raise EnvelopeError(f"profile {profile['id']} forbids library_ref")
    elif profile["library_ref"] == "optional" and "library_ref" in record:
        _require_string(record["library_ref"], "library_ref")

    build_refs_present = "build_refs" in record["applicability"] or "build_refs" in record
    if "build_refs" in record:
        raise EnvelopeError("build_refs belongs in applicability, not top level")
    if profile["build_refs"] == "required":
        if not applicability.get("build_refs"):
            raise EnvelopeError(f"profile {profile['id']} requires applicability.build_refs")
    elif profile["build_refs"] == "forbidden":
        if build_refs_present:
            raise EnvelopeError(f"profile {profile['id']} forbids applicability.build_refs")
    elif profile["build_refs"] == "optional":
        pass

    # Trust validation and scope containment. Build a record scope from the
    # record's applicability; required build_refs are enforced by the profile.
    record_scope_applicability = {
        key: value for key, value in applicability.items() if value
    }
    record_scope = normalize_scope(record_scope_applicability)
    _validate_trust(record["trust"], record_scope)
    if domain == "semantic" and "facts" in record["payload"]:
        facts = record["payload"]["facts"]
        if not isinstance(facts, list):
            raise EnvelopeError("semantic payload facts must be a list")
        seen_fact_ids: set[str] = set()
        for index, fact in enumerate(facts):
            if not isinstance(fact, Mapping):
                raise EnvelopeError(f"semantic fact {index} must be an object")
            fact_id = fact.get("id", fact.get("fact_id"))
            if not isinstance(fact_id, str) or not fact_id:
                raise EnvelopeError(f"semantic fact {index} requires id/fact_id")
            if fact_id in seen_fact_ids:
                raise EnvelopeError(f"duplicate semantic fact id {fact_id}")
            seen_fact_ids.add(fact_id)
            cleaned_fact = {
                key: value
                for key, value in fact.items()
                if key not in ("trust", "claim_sha256")
            }
            _scan_forbidden_payload(cleaned_fact, f"payload.facts[{index}]")
            fact_claim = fact.get("claim_sha256")
            if not isinstance(fact_claim, str) or not HEX64_RE.match(fact_claim):
                raise EnvelopeError(f"semantic fact {fact_id} requires claim_sha256")
            try:
                expected_fact_claim = fact_claim_sha256(
                    fact,
                    subject_ref=record["entity_id"],
                    applicability=record["applicability"],
                )
            except KBError as exc:
                raise EnvelopeError(f"semantic fact {fact_id}: {exc}") from exc
            if fact_claim != expected_fact_claim:
                raise EnvelopeError(f"semantic fact {fact_id}: claim_sha256 mismatch")
            if "trust" not in fact:
                raise EnvelopeError(f"semantic fact {fact_id} requires trust")
            _validate_trust(fact["trust"], record_scope)
    # Attestation refs must be accounted for by at least one trust scope.
    scope_refs = {
        ref for scope in record["trust"]["scopes"] for ref in scope["attestation_refs"]
    }
    if set(attestations) != scope_refs:
        raise EnvelopeError("attestation_refs must match the union of trust scope attestation_refs")

    if not isinstance(record["claim_sha256"], str) or not HEX64_RE.match(record["claim_sha256"]):
        raise EnvelopeError("claim_sha256 must be 64 lowercase hex characters")
    if not isinstance(record["record_sha256"], str) or not HEX64_RE.match(record["record_sha256"]):
        raise EnvelopeError("record_sha256 must be 64 lowercase hex characters")
    if verify_hashes:
        if record["claim_sha256"] != compute_claim_sha256(record):
            raise EnvelopeError("claim_sha256 does not match canonical claim preimage")
        if record["record_sha256"] != compute_record_sha256(record):
            raise EnvelopeError("record_sha256 does not match final record")
    return record

def validate_record_against_provenance(
    record: Mapping[str, Any],
    *,
    evidence_records: Any,
    attestations: Any,
    authority_registry: Any,
    rulesets: Mapping[str, str],
    conflicts_by_claim: Mapping[str, Any] | None = None,
    claim_authors: Mapping[str, Any] | None = None,
) -> Mapping[str, Any]:
    """Validate envelope hashes and independently recompute record/fact trust.

    The stored ``trust`` object (record-level and every fact-level trust) must
    equal the deterministic materialization from the verified attestation set
    and conflicts for that claim hash. Any omitted, extra, stale, tampered or
    wrong-scope trust outcome is rejected.
    """

    validate_record(record)
    from kb_provenance import verify_attestations, verify_record_provenance  # local import avoids cycle
    from kb_trust import materialize_trust

    claim_hashes = [record["claim_sha256"]]
    if record.get("domain") == "semantic" and "facts" in record["payload"]:
        for fact in record["payload"]["facts"]:
            claim_hashes.append(fact["claim_sha256"])
    if len(set(claim_hashes)) != len(claim_hashes):
        raise EnvelopeError("record and semantic facts must have unique claim hashes")
    try:
        relevant_attestations = [
            attestation
            for attestation in attestations
            if isinstance(attestation, Mapping)
            and attestation.get("target_claim_sha256") in set(claim_hashes)
        ]
        verified = verify_attestations(
            relevant_attestations,
            evidence_records=evidence_records,
            claim_sha256s=claim_hashes,
            rulesets=rulesets,
            claim_authors=claim_authors,
            authority_registry=authority_registry,
        )
    except KBError as exc:
        raise EnvelopeError(f"provenance verification failed: {exc}") from exc
    conflicts_by_claim = conflicts_by_claim or {}

    def check_trust(
        claim_sha: str,
        origin: str,
        derivation: str,
        applicability: Mapping[str, Any],
        stored_trust: Any,
        label: str,
    ) -> None:
        expected = materialize_trust(
            {
                "claim_sha256": claim_sha,
                "origin": origin,
                "derivation": derivation,
                "applicability": applicability,
            },
            verified,
            conflicts=conflicts_by_claim.get(claim_sha, ()),
            rulesets=rulesets,
        )
        if expected != stored_trust:
            raise EnvelopeError(
                f"{label}: trust does not match independent recomputation from verified attestations"
            )

    try:
        derived_origin, derived_derivation = verify_record_provenance(
            record, evidence_records
        )
    except KBError as exc:
        raise EnvelopeError(f"provenance derivation failed: {exc}") from exc
    trust = record["trust"]
    if trust["origin"] != derived_origin:
        raise EnvelopeError(
            f"record trust origin {trust['origin']!r} does not match derived origin {derived_origin!r}"
        )
    if trust["derivation"] != derived_derivation:
        raise EnvelopeError(
            f"record trust derivation {trust['derivation']!r} does not match derived derivation {derived_derivation!r}"
        )
    check_trust(
        record["claim_sha256"],
        derived_origin,
        derived_derivation,
        record["applicability"],
        trust,
        "record trust",
    )
    if record.get("domain") == "semantic" and "facts" in record["payload"]:
        for fact in record["payload"]["facts"]:
            fact_trust = fact["trust"]
            if fact_trust["origin"] != derived_origin:
                raise EnvelopeError(
                    f"semantic fact {fact.get('id', fact.get('fact_id'))}: origin mismatch"
                )
            if fact_trust["derivation"] != derived_derivation:
                raise EnvelopeError(
                    f"semantic fact {fact.get('id', fact.get('fact_id'))}: derivation mismatch"
                )
            check_trust(
                fact["claim_sha256"],
                derived_origin,
                derived_derivation,
                record["applicability"],
                fact_trust,
                f"semantic fact {fact.get('id', fact.get('fact_id'))} trust",
            )
    return record
