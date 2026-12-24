#!/usr/bin/env python3
"""SemanticDB verification policy.

Derives each fact's `verification` and `analysis_use` from hash-bound human
review records and from conflicts between facts. Used by the builder; the
validator (rust/fission-data) applies the same rules to its own rebuild.
Conditions are compared syntactically only; nothing is evaluated.
See docs/SEMANTIC_MODEL.md for the normative rules.
"""

from __future__ import annotations

import math
import re

from semanticdb import NAMED_CONSTANTS, PREDICATES, atom_operand, fact_key, fact_target

COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
DECISIONS = ("approve", "reject", "needs_change")
INFINITY = float("inf")


def _resolve(literal: object) -> object:
    for constants in NAMED_CONSTANTS.values():
        if isinstance(literal, str) and literal in constants:
            return constants[literal]
    return literal


def _interval(atom: dict) -> tuple[float, float] | None:
    op = atom.get("op")
    value = _resolve(atom.get("value"))
    if not isinstance(value, int) or isinstance(value, bool):
        return None
    return {
        "eq": (value, value),
        "lt": (-INFINITY, value - 1),
        "le": (-INFINITY, value),
        "gt": (value + 1, INFINITY),
        "ge": (value, INFINITY),
    }.get(op)


def _atoms_disjoint(a: dict, b: dict) -> bool:
    operand = atom_operand(a)
    if operand is None or operand.startswith("build:") or operand != atom_operand(b):
        return False
    ops = {a["op"], b["op"]}
    if ops == {"is_null", "not_null"}:
        return True
    if ops == {"eq", "ne"}:
        return _resolve(a.get("value")) == _resolve(b.get("value"))
    left, right = _interval(a), _interval(b)
    if left is None or right is None:
        return False
    return left[1] < right[0] or right[1] < left[0]


def _conjunction(condition: dict) -> list[dict] | None:
    if "any_of" in condition:
        return None
    if "all_of" in condition:
        return list(condition["all_of"])
    return [condition]


def provably_disjoint(a: dict, b: dict) -> bool:
    scope_a, scope_b = a["scope"], b["scope"]
    if (
        scope_a["platforms"]
        and scope_b["platforms"]
        and set(scope_a["platforms"]).isdisjoint(scope_b["platforms"])
    ):
        return True
    # build_conditions name an exact build configuration ([] = the default
    # configuration), so different sets never describe the same binary.
    if set(scope_a["build_conditions"]) != set(scope_b["build_conditions"]):
        return True
    if a.get("condition") is None or b.get("condition") is None:
        return False
    atoms_a = _conjunction(a["condition"])
    atoms_b = _conjunction(b["condition"])
    if atoms_a is None or atoms_b is None:
        return False
    return any(_atoms_disjoint(x, y) for x in atoms_a for y in atoms_b)


def scope_covers(outer: dict | None, inner: dict) -> bool:
    if outer is None:
        return False
    if not set(inner["platforms"]) <= set(outer["platforms"]):
        return False
    if set(outer["build_conditions"]) != set(inner["build_conditions"]):
        return False
    # A verification scope does not record which condition was exercised, so
    # only verification over all inputs can cover a claim.
    return outer["inputs"] == "all"


def check_review(
    review: dict, facts_by_id: dict[str, dict]
) -> tuple[list[str], list[str]]:
    review_id = review.get("review_id", "<unknown>")
    errors: list[str] = []
    warnings: list[str] = []
    reviewer = review.get("reviewer", {})
    if reviewer.get("kind") != "human":
        errors.append(f"{review_id}: reviewer.kind must be 'human'")
    if review.get("independence", {}).get("authored_reviewed_facts") is not False:
        errors.append(f"{review_id}: independence.authored_reviewed_facts must be false")
    if review.get("method") != "source_review":
        errors.append(f"{review_id}: method must be 'source_review'")
    if not COMMIT_RE.match(str(review.get("annotation_commit", ""))):
        errors.append(f"{review_id}: annotation_commit must be a 40-hex git commit")
    for entry in review.get("entry", []):
        entry_fact_id = entry.get("fact_id")
        decision = entry.get("decision")
        if decision not in DECISIONS:
            errors.append(f"{review_id}: {entry_fact_id}: invalid decision {decision!r}")
        fact = facts_by_id.get(entry_fact_id)
        if fact is None:
            errors.append(f"{review_id}: unknown fact {entry_fact_id}")
            continue
        if entry.get("fact_sha256") != fact["fact_sha256"]:
            warnings.append(f"{review_id}: stale review of {entry_fact_id}")
            continue
        if decision == "approve" and _person(fact["author"]["name"]) == _person(reviewer.get("name")):
            errors.append(
                f"{review_id}: reviewer is the author of approved fact {entry_fact_id}"
            )
    return errors, warnings


def _person(name: object) -> str:
    """Normalize a person name for the self-approval check."""
    return " ".join(str(name or "").split()).casefold()


def _must_values_incompatible(predicate: str, a: object, b: object) -> bool:
    """Whether two `must` values for the same fact key cannot both hold."""
    kind = PREDICATES[predicate]
    if kind == "constants":
        return not set(a) & set(b)
    if kind == "range":
        # A missing bound is unbounded on that side.
        low_a, high_a = a.get("min", -math.inf), a.get("max", math.inf)
        low_b, high_b = b.get("min", -math.inf), b.get("max", math.inf)
        return high_a < low_b or high_b < low_a
    if kind in ("return_kind", "ownership"):
        return a != b
    if kind == "lifecycle":
        return a.get("resource") != b.get("resource")
    if kind == "memory_access":
        return "unknown" not in (a["extent"], b["extent"]) and a["extent"] != b["extent"]
    return False


def _conflicting_ids(facts: list[dict]) -> set[str]:
    conflicting: set[str] = set()
    for index, a in enumerate(facts):
        for b in facts[index + 1 :]:
            if a["certainty"] == b["certainty"] == "must":
                if (
                    fact_key(a) == fact_key(b)
                    and _must_values_incompatible(a["predicate"], a["value"], b["value"])
                    and not provably_disjoint(a, b)
                ):
                    conflicting.update((a["fact_id"], b["fact_id"]))
                continue
            if {a["certainty"], b["certainty"]} != {"must", "never"}:
                continue
            if fact_key(a) != fact_key(b):
                # A target-less `never` denies every target of the predicate.
                never, must = (a, b) if a["certainty"] == "never" else (b, a)
                if never["predicate"] != must["predicate"] or fact_target(never) is not None:
                    continue
            if not provably_disjoint(a, b):
                conflicting.update((a["fact_id"], b["fact_id"]))
    return conflicting


def analysis_use(fact: dict, resolved: bool) -> str:
    status = fact["verification"]["status"]
    if not resolved or fact["certainty"] == "unknown":
        return "blocked"
    if status == "reviewed":
        return "hint"
    if status in ("tested", "proven"):
        if scope_covers(fact["verification"]["scope"], fact["scope"]):
            return "scoped"
        return "blocked"
    return "blocked"


def derive_verification(
    facts: list[dict],
    reviews: list[dict],
    resolved: bool,
    all_facts_by_id: dict[str, dict] | None = None,
) -> dict:
    """Derive verification for `facts` (one record).

    Review validity is judged against `all_facts_by_id` (every fact in the
    dataset) so that a review covering several records is not rejected for
    entries outside this record; defaults to `facts` alone.
    """
    facts_by_id = {fact["fact_id"]: fact for fact in facts}
    validity_index = all_facts_by_id if all_facts_by_id is not None else facts_by_id
    counters = {"stale_reviews": 0, "needs_change": 0}
    decisions: dict[str, list[tuple[str, str]]] = {}
    for review in reviews:
        errors, _ = check_review(review, validity_index)
        for entry in review.get("entry", []):
            fact = facts_by_id.get(entry.get("fact_id"))
            if fact is None:
                continue
            if entry.get("fact_sha256") != fact["fact_sha256"]:
                counters["stale_reviews"] += 1
                continue
            if errors:
                continue
            if entry["decision"] == "needs_change":
                counters["needs_change"] += 1
            decisions.setdefault(fact["fact_id"], []).append(
                (entry["decision"], review["review_id"])
            )
    conflicting = _conflicting_ids(facts)
    for fact in facts:
        entries = decisions.get(fact["fact_id"], [])
        if fact["fact_id"] in conflicting or any(d == "reject" for d, _ in entries):
            verification = {"status": "conflicting", "method": "none", "scope": None, "review_ids": []}
        elif any(d == "needs_change" for d, _ in entries):
            # An open change request on the current claim withholds promotion.
            verification = {"status": "unverified", "method": "none", "scope": None, "review_ids": []}
        elif any(d == "approve" for d, _ in entries):
            verification = {
                "status": "reviewed",
                "method": "source_review",
                "scope": fact["scope"],
                "review_ids": sorted({rid for d, rid in entries if d == "approve"}),
            }
        else:
            verification = {"status": "unverified", "method": "none", "scope": None, "review_ids": []}
        fact["verification"] = verification
        fact["analysis_use"] = analysis_use(fact, resolved)
    return counters
