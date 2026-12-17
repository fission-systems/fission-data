"""Deterministic FKB trust materialization with scope partitions.

Implements design section 3: trust is derived from verified immutable
attestations and conflict sets, partitioned into disjoint applicability scopes,
and consumers resolve the scope matching their target/build/condition context.
Unmatched contexts default to unverified/blocked.

Verification responsibility is deliberately separated: this module accepts
attestations only as a ``VerifiedAttestationSet`` from ``kb_provenance``. Raw
caller-supplied attestations cannot directly determine consumer policy.
"""

from __future__ import annotations

import itertools
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Sequence

from kb_common import (
    HEX64_RE,
    KBError,
    canonical_json,
    jcs_sha256,
    validate_languages,
    validate_target_context,
)

ORIGINS = {"unknown", "identified", "source_verified"}
DERIVATIONS = {"manual", "deterministic_generated", "ai_assisted", "measured"}
VERIFICATION_RANK = {
    "unverified": 0,
    "reviewed": 2,
    "tested": 3,
    "proven": 4,
    "conflicting": -1,
}
ATTESTATION_KIND = {
    "review": "reviewed",
    "test": "tested",
    "proof": "proven",
}
POLICY_RANK = {
    "blocked": 0,
    "display_only": 1,
    "hint": 2,
    "strong_hint": 3,
    "authoritative": 4,
}
BASE_POLICY = {
    "conflicting": "blocked",
    "unverified": "blocked",
    "reviewed": "hint",
    "tested": "strong_hint",
    "proven": "authoritative",
}
ORIGIN_CAP = {
    "unknown": "blocked",
    "identified": "display_only",
    "source_verified": "authoritative",
}
DIMENSIONS = ("languages", "targets", "build_refs", "conditions")


@dataclass(frozen=True)
class Scope:
    """A product scope; None means unconstrained on that dimension."""

    languages: frozenset[str] | None = None
    targets: frozenset[str] | None = None
    build_refs: frozenset[str] | None = None
    conditions: frozenset[str] | None = None

    def dimension(self, name: str) -> frozenset[str] | None:
        return getattr(self, name)


def _string_list(value: Any, field: str) -> frozenset[str]:
    if not isinstance(value, (list, tuple)) or not value:
        raise KBError(f"scope {field} must be a non-empty list")
    if any(not isinstance(item, str) or not item for item in value):
        raise KBError(f"scope {field} entries must be non-empty strings")
    return frozenset(value)


def normalize_scope(applicability: Mapping[str, Any]) -> Scope:
    if not isinstance(applicability, Mapping):
        raise KBError("applicability must be an object")
    unknown = set(applicability) - set(DIMENSIONS)
    if unknown:
        raise KBError(f"unknown applicability fields: {sorted(unknown)}")
    languages = (
        frozenset(validate_languages(applicability["languages"]))
        if "languages" in applicability
        else None
    )
    targets = None
    if "targets" in applicability:
        raw_targets = applicability["targets"]
        if not isinstance(raw_targets, (list, tuple)) or not raw_targets:
            raise KBError("scope targets must be a non-empty list")
        targets = frozenset(
            canonical_json(validate_target_context(target)) for target in raw_targets
        )
    build_refs = (
        _string_list(applicability["build_refs"], "build_refs")
        if "build_refs" in applicability
        else None
    )
    conditions = (
        _string_list(applicability["conditions"], "conditions")
        if "conditions" in applicability
        else None
    )
    return Scope(languages, targets, build_refs, conditions)


def scope_to_applicability(scope: Scope) -> dict[str, Any]:
    result: dict[str, Any] = {}
    if scope.languages is not None:
        result["languages"] = sorted(scope.languages)
    if scope.targets is not None:
        result["targets"] = [
            validate_target_context(_loads_target(raw)) for raw in sorted(scope.targets)
        ]
    if scope.build_refs is not None:
        result["build_refs"] = sorted(scope.build_refs)
    if scope.conditions is not None:
        result["conditions"] = sorted(scope.conditions)
    return result


def _loads_target(raw: str) -> dict[str, Any]:
    import json

    return json.loads(raw)


def scope_id(scope: Scope) -> str:
    return jcs_sha256(scope_to_applicability(scope))


def scope_is_empty(scope: Scope) -> bool:
    for name in DIMENSIONS:
        value = scope.dimension(name)
        if value is not None and not value:
            return True
    return False


def intersect_scopes(a: Scope, b: Scope) -> Scope | None:
    values: dict[str, frozenset[str] | None] = {}
    for name in DIMENSIONS:
        left = a.dimension(name)
        right = b.dimension(name)
        if left is None:
            value = right
        elif right is None:
            value = left
        else:
            value = left & right
            if not value:
                return None
        values[name] = value
    return Scope(**values)


def scope_covers(outer: Scope, inner: Scope) -> bool:
    """Return True when every context in ``inner`` is also in ``outer``."""

    for name in DIMENSIONS:
        left = outer.dimension(name)
        right = inner.dimension(name)
        if left is None:
            continue
        if right is None or not right <= left:
            return False
    return True


def applicability_intersection(a: Mapping[str, Any], b: Mapping[str, Any]) -> dict[str, Any] | None:
    result = intersect_scopes(normalize_scope(a), normalize_scope(b))
    return None if result is None else scope_to_applicability(result)


def _valid_attestations(
    attestations: Sequence[Mapping[str, Any]],
    claim_sha256: str,
    rulesets: Mapping[str, str],
) -> list[dict[str, Any]]:
    valid: list[dict[str, Any]] = []
    for attestation in attestations:
        if not isinstance(attestation, Mapping):
            raise KBError("attestation must be an object")
        if attestation.get("target_claim_sha256") != claim_sha256:
            continue
        if attestation.get("status", "valid") != "valid":
            continue
        if attestation.get("result", "approve") != "approve":
            continue
        if dict(attestation.get("ruleset_hashes")) != dict(rulesets):
            continue
        kind = attestation.get("kind")
        if kind not in ATTESTATION_KIND:
            raise KBError(f"unsupported attestation kind {kind!r}")
        valid.append(
            {
                "id": attestation.get("id"),
                "verification": ATTESTATION_KIND[kind],
                "scope": normalize_scope(attestation.get("scope", {})),
            }
        )
    return valid


def max_consumer_policy(origin: str, verification: str) -> str:
    """Return the maximum consumer policy allowed by verification and origin."""

    if origin not in ORIGINS:
        raise KBError(f"unsupported origin {origin!r}")
    if verification not in POLICY_BASE:
        raise KBError(f"unsupported verification {verification!r}")
    base = POLICY_BASE[verification]
    cap = ORIGIN_CAP[origin]
    return base if POLICY_RANK[base] <= POLICY_RANK[cap] else cap


POLICY_BASE = {
    "conflicting": "blocked",
    "unverified": "blocked",
    "reviewed": "hint",
    "tested": "strong_hint",
    "proven": "authoritative",
}


def validate_consumer_policy(origin: str, verification: str, policy: str) -> str:
    """Fail closed when a stored policy exceeds the origin/verification ceiling."""

    if policy not in POLICY_RANK:
        raise KBError(f"unsupported consumer_policy {policy!r}")
    ceiling = max_consumer_policy(origin, verification)
    if POLICY_RANK[policy] > POLICY_RANK[ceiling]:
        raise KBError(
            f"consumer_policy {policy!r} exceeds ceiling {ceiling!r} for "
            f"origin={origin!r} verification={verification!r}"
        )
    return policy


def _policy_for(verification: str, origin: str) -> str:
    base = BASE_POLICY[verification]
    cap = ORIGIN_CAP[origin]
    return base if POLICY_RANK[base] <= POLICY_RANK[cap] else cap


def _evaluate_cell(
    cell: Scope,
    attestations: Sequence[Mapping[str, Any]],
    conflicts: Sequence[Mapping[str, Any]],
    origin: str,
) -> dict[str, Any]:
    conflict_refs = sorted(
        conflict["id"]
        for conflict in conflicts
        if intersect_scopes(conflict["scope"], cell) is not None
    )
    if conflict_refs:
        return {
            "verification": "conflicting",
            "consumer_policy": "blocked",
            "attestation_refs": [],
            "conflict_refs": conflict_refs,
        }
    covering = [att for att in attestations if scope_covers(att["scope"], cell)]
    if not covering:
        return {
            "verification": "unverified",
            "consumer_policy": "blocked",
            "attestation_refs": [],
            "conflict_refs": [],
        }
    best_rank = max(VERIFICATION_RANK[att["verification"]] for att in covering)
    best = next(
        verification
        for verification, rank in VERIFICATION_RANK.items()
        if rank == best_rank and verification != "unverified"
    )
    # Keep attestations that support the winning verification level (including
    # equal-rank attestations from the same kind and broader valid attestations
    # are still evidence references for the scope).
    refs = sorted(att["id"] for att in covering if att["id"] is not None)
    return {
        "verification": best,
        "consumer_policy": _policy_for(best, origin),
        "attestation_refs": refs,
        "conflict_refs": [],
    }


def _merge_regions(regions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Greedily merge regions differing in exactly one dimension with equal outcome."""

    changed = True
    while changed:
        changed = False
        for i in range(len(regions)):
            for j in range(i + 1, len(regions)):
                a = regions[i]
                b = regions[j]
                if a["outcome"] != b["outcome"]:
                    continue
                a_values = a["values"]
                b_values = b["values"]
                differing = []
                compatible = True
                for name in DIMENSIONS:
                    av = a_values.get(name)
                    bv = b_values.get(name)
                    if av == bv:
                        continue
                    if av is None or bv is None:
                        compatible = False
                        break
                    differing.append(name)
                if not compatible or len(differing) != 1:
                    continue
                dim = differing[0]
                merged_values = dict(a_values)
                merged_values[dim] = a_values[dim] | b_values[dim]
                merged = {"values": merged_values, "outcome": a["outcome"]}
                regions[i] = merged
                del regions[j]
                changed = True
                break
            if changed:
                break
    return regions


def materialize_trust(
    claim: Mapping[str, Any],
    attestations: Any,
    *,
    conflicts: Sequence[Mapping[str, Any]] = (),
    rulesets: Mapping[str, str],
) -> dict[str, Any]:
    """Derive scoped trust for one claim (record or fact).

    ``claim`` needs ``claim_sha256``, ``origin``, ``derivation`` and
    ``applicability``. ``attestations`` must be a verified attestation set
    produced by ``kb_provenance.verify_attestations``; raw lists/dicts are
    rejected. Conflicts must carry ``id``, ``target_claim_sha256`` and
    ``scope``. Claims and verified attestations are inputs; the returned
    object is entirely derived.
    """

    from kb_provenance import VerifiedAttestationSet

    if not isinstance(claim, Mapping):
        raise KBError("claim must be an object")
    if not isinstance(attestations, VerifiedAttestationSet):
        raise KBError(
            "attestations must be a VerifiedAttestationSet produced by "
            "kb_provenance.verify_attestations"
        )
    if dict(attestations.rulesets) != dict(rulesets):
        raise KBError("verified attestation rulesets do not match materialization rulesets")
    claim_sha = claim.get("claim_sha256")
    if not isinstance(claim_sha, str) or len(claim_sha) != 64:
        raise KBError("claim_sha256 must be a 64-hex digest")
    origin = claim.get("origin")
    derivation = claim.get("derivation")
    if origin not in ORIGINS:
        raise KBError(f"unsupported origin {origin!r}")
    if derivation not in DERIVATIONS:
        raise KBError(f"unsupported derivation {derivation!r}")
    claim_scope = normalize_scope(claim.get("applicability", {}))
    if scope_is_empty(claim_scope):
        raise KBError("claim applicability must not be empty")
    if not isinstance(rulesets, Mapping) or not rulesets:
        raise KBError("rulesets must be a non-empty mapping")

    if claim_sha not in attestations.claim_sha256s:
        raise KBError("claim hash is not covered by the verified attestation set")
    valid_att = _valid_attestations(attestations.attestations, claim_sha, rulesets)
    active_conflicts: list[dict[str, Any]] = []
    for conflict in conflicts:
        if not isinstance(conflict, Mapping):
            raise KBError("conflict must be an object")
        if conflict.get("target_claim_sha256") != claim_sha:
            continue
        if conflict.get("status", "active") != "active":
            continue
        scope = normalize_scope(conflict.get("scope", {}))
        if intersect_scopes(scope, claim_scope) is None:
            continue
        active_conflicts.append(
            {"id": conflict.get("id"), "scope": scope, "raw": conflict}
        )

    # Atomic boundaries from the claim and every scoped input.
    input_scopes = [att["scope"] for att in valid_att] + [
        conflict["scope"] for conflict in active_conflicts
    ]
    if not input_scopes:
        atom_lists: dict[str, list[str | None]] = {}
        for name in DIMENSIONS:
            values = claim_scope.dimension(name)
            atom_lists[name] = sorted(values) if values is not None else [None]
    else:
        atom_lists = {}
        for name in DIMENSIONS:
            claim_values = claim_scope.dimension(name)
            input_values: set[str] = set()
            for scope in input_scopes:
                values = scope.dimension(name)
                if values is not None:
                    input_values |= set(values)
            if claim_values is not None:
                pool = set(claim_values)
                if input_values:
                    pool |= claim_values & input_values
                atom_lists[name] = sorted(claim_values)
            elif input_values:
                atom_lists[name] = sorted(input_values)
            else:
                atom_lists[name] = [None]

    # Only include cells within the claim scope.
    cells: list[dict[str, Any]] = []
    for combo in itertools.product(*(atom_lists[name] for name in DIMENSIONS)):
        values = {name: (frozenset([val]) if val is not None else None) for name, val in zip(DIMENSIONS, combo)}
        cell_scope = Scope(**values)
        if intersect_scopes(cell_scope, claim_scope) is None:
            continue
        # If the claim leaves a dimension unconstrained but inputs constrain it,
        # the explicit boundary values cover only those values; the remaining
        # universal region keeps the default blocked outcome unless already
        # represented by a boundary-free cell.
        outcome = _evaluate_cell(cell_scope, valid_att, active_conflicts, origin)
        cells.append({"values": values, "outcome": outcome})

    merged = _merge_regions(cells)
    scopes: list[dict[str, Any]] = []
    for region in merged:
        scope = Scope(**region["values"])
        applicability = scope_to_applicability(scope)
        outcome = region["outcome"]
        scopes.append(
            {
                "scope_id": jcs_sha256(applicability),
                **applicability,
                "verification": outcome["verification"],
                "consumer_policy": outcome["consumer_policy"],
                "attestation_refs": outcome["attestation_refs"],
                "conflict_refs": outcome["conflict_refs"],
            }
        )
    scopes.sort(key=lambda item: canonical_json({k: v for k, v in item.items() if k not in ("verification", "consumer_policy", "attestation_refs", "conflict_refs", "scope_id")}))
    return {"origin": origin, "derivation": derivation, "scopes": scopes}


def select_trust(
    trust: Mapping[str, Any], context: Mapping[str, Any]
) -> dict[str, Any]:
    """Resolve the trust scope applicable to a consumer context."""

    query = normalize_scope(context)
    matches: list[dict[str, Any]] = []
    for scope in trust.get("scopes", []):
        applicability = {
            key: scope[key] for key in DIMENSIONS if key in scope
        }
        scope_value = normalize_scope(applicability)
        if scope_covers(scope_value, query):
            matches.append(scope)
    if len(matches) != 1:
        return {
            "verification": "unverified",
            "consumer_policy": "blocked",
            "scope_id": None,
            "attestation_refs": [],
            "conflict_refs": [],
            "reason": "unmatched" if not matches else "ambiguous",
        }
    match = matches[0]
    return {
        "verification": match["verification"],
        "consumer_policy": match["consumer_policy"],
        "scope_id": match["scope_id"],
        "attestation_refs": list(match.get("attestation_refs", [])),
        "conflict_refs": list(match.get("conflict_refs", [])),
    }


def canonical_conflict_record(
    conflict: Mapping[str, Any],
    claim_sha256s: Mapping[str, str],
) -> dict[str, Any]:
    """Turn a ``find_conflicts`` descriptor into a canonical conflict record.

    The canonical record binds every participating claim id to its claim hash
    and normalizes the conflict scope, so downstream projections do not depend
    on object ordering or loosely structured dictionaries.
    """

    if not isinstance(conflict, Mapping):
        raise KBError("conflict descriptor must be an object")
    claims = conflict.get("claims")
    if not isinstance(claims, (list, tuple)) or len(claims) < 2 or any(
        not isinstance(claim_id, str) or not claim_id for claim_id in claims
    ):
        raise KBError("conflict claims must contain at least two claim ids")
    if len(set(claims)) != len(claims):
        raise KBError("conflict claims must be unique")
    bound: dict[str, str] = {}
    for claim_id in sorted(claims):
        if claim_id not in claim_sha256s:
            raise KBError(f"conflict claim {claim_id!r} has no claim hash mapping")
        claim_sha = claim_sha256s[claim_id]
        if not isinstance(claim_sha, str) or not HEX64_RE.match(claim_sha):
            raise KBError(f"conflict claim {claim_id!r} has invalid claim hash")
        bound[claim_id] = claim_sha
    target = conflict.get("target")
    aspect = conflict.get("aspect")
    if not isinstance(target, str) or not target or not isinstance(aspect, str) or not aspect:
        raise KBError("conflict requires string target and aspect")
    status = conflict.get("status", "active")
    if status not in ("active", "resolved"):
        raise KBError(f"unsupported conflict status {status!r}")
    scope = scope_to_applicability(normalize_scope(conflict.get("scope", {})))
    conflict_id = conflict.get("id")
    if not isinstance(conflict_id, str) or not conflict_id:
        raise KBError("conflict id is required")
    return {
        "schema": "fission-kb/conflict/1",
        "id": conflict_id,
        "claims": sorted(claims),
        "claim_sha256s": bound,
        "target": target,
        "aspect": aspect,
        "scope": scope,
        "status": status,
    }


def project_conflicts_for_claim(
    conflicts: Sequence[Mapping[str, Any]],
    *,
    claim_id: str,
    claim_sha256: str,
) -> list[dict[str, Any]]:
    """Project canonical conflict records into claim-scoped materializer inputs."""

    if not isinstance(claim_id, str) or not claim_id:
        raise KBError("claim_id is required for conflict projection")
    if not isinstance(claim_sha256, str) or not HEX64_RE.match(claim_sha256):
        raise KBError("claim_sha256 is required for conflict projection")
    projected: list[dict[str, Any]] = []
    for conflict in conflicts:
        if not isinstance(conflict, Mapping) or conflict.get("schema") != "fission-kb/conflict/1":
            raise KBError("conflicts must be canonical fission-kb/conflict/1 records")
        claims = conflict.get("claims")
        bound = conflict.get("claim_sha256s")
        if not isinstance(claims, (list, tuple)) or not isinstance(bound, Mapping):
            raise KBError("malformed canonical conflict record")
        if claim_id not in claims:
            continue
        if bound.get(claim_id) != claim_sha256:
            raise KBError("conflict claim hash mapping does not match the projected claim")
        projected.append(
            {
                "id": conflict["id"],
                "target_claim_sha256": claim_sha256,
                "scope": conflict["scope"],
                "status": conflict.get("status", "active"),
            }
        )
    projected.sort(key=lambda item: item["id"])
    return projected


def find_conflicts(claims: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Detect incompatible claims over overlapping applicability scopes.

    Each claim must have ``id``, ``target``, ``aspect``, ``value`` and
    ``applicability``. Returns deterministic conflict descriptors without
    selecting a winner.
    """

    from collections import defaultdict

    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for claim in claims:
        target = claim.get("target")
        aspect = claim.get("aspect")
        if not isinstance(target, str) or not isinstance(aspect, str):
            raise KBError("claims require string target and aspect for conflict detection")
        grouped[(target, aspect)].append(claim)

    conflicts: list[dict[str, Any]] = []
    for (target, aspect), group in sorted(grouped.items()):
        ordered = sorted(group, key=lambda c: c["id"])
        for i in range(len(ordered)):
            for j in range(i + 1, len(ordered)):
                a = ordered[i]
                b = ordered[j]
                if canonical_json(a.get("value")) == canonical_json(b.get("value")):
                    continue
                overlap = intersect_scopes(
                    normalize_scope(a["applicability"]), normalize_scope(b["applicability"])
                )
                if overlap is not None:
                    conflict_scope = scope_to_applicability(overlap)
                    conflicts.append(
                        {
                            "id": "conflict:"
                            + jcs_sha256({"claims": [a["id"], b["id"]], "scope": conflict_scope})[:32],
                            "claims": [a["id"], b["id"]],
                            "target": target,
                            "aspect": aspect,
                            "scope": conflict_scope,
                        }
                    )
    return conflicts
