from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from semantic_policy import (  # noqa: E402
    analysis_use,
    check_review,
    derive_verification,
    provably_disjoint,
)
from semanticdb import fact_id, fact_sha256  # noqa: E402

SID = "semantic:zlib:1.3.1:deflateInit_"
AUTHOR = "Claude (Anthropic)"


def make_fact(
    predicate: str,
    certainty: str,
    value: object = None,
    condition: dict | None = None,
    tag: str | None = None,
    platforms: tuple[str, ...] = ("linux-x86_64",),
    author: str = AUTHOR,
) -> dict:
    fact = {
        "predicate": predicate,
        "certainty": certainty,
        "value": value,
        "condition": condition,
        "scope": {
            "inputs": "condition" if condition else "all",
            "platforms": list(platforms),
            "build_conditions": [],
        },
        "evidence": [
            {
                "kind": "source",
                "source": "zlib-1.3.1",
                "file": "deflate.c",
                "line_start": 1,
                "line_end": 2,
                "sha256": "b" * 64,
            }
        ],
        "author": {"name": author, "kind": "ai-assisted"},
    }
    if tag is not None:
        fact["condition_tag"] = tag
    fact["fact_id"] = fact_id(SID, fact)
    fact["fact_sha256"] = fact_sha256(fact)
    return fact


def make_review(fact: dict, decision: str = "approve", **overrides: object) -> dict:
    review = {
        "schema_version": 1,
        "review_id": "r1",
        "reviewer": {"name": "Alice", "kind": "human", "affiliation": "Example"},
        "independence": {"authored_reviewed_facts": False, "statement": "Did not author."},
        "date": "2027-01-05",
        "method": "source_review",
        "source": "zlib-1.3.1",
        "annotation_commit": "a" * 40,
        "entry": [
            {
                "fact_id": fact["fact_id"],
                "fact_sha256": fact["fact_sha256"],
                "decision": decision,
                "comment": "Checked against cited lines.",
            }
        ],
    }
    review.update(overrides)
    return review


def cond(operand: str, op: str, value: object = None) -> dict:
    atom: dict = {"return": "value"} if operand == "return" else {"param": operand}
    atom["op"] = op
    if value is not None:
        atom["value"] = value
    return atom


class DisjointnessTests(unittest.TestCase):
    def test_disjoint_status_codes(self) -> None:
        a = make_fact("effects.allocation", "must", "heap", cond("return", "eq", "Z_OK"), "ok")
        b = make_fact("effects.allocation", "never", "heap", cond("return", "ne", "Z_OK"), "fail")
        self.assertTrue(provably_disjoint(a, b))
        derive_verification([a, b], [], resolved=True)
        self.assertEqual(a["verification"]["status"], "unverified")
        self.assertEqual(b["verification"]["status"], "unverified")

    def test_overlapping_ranges_conflict(self) -> None:
        a = make_fact("effects.allocation", "must", "heap", cond("level", "ge", 0), "lo")
        b = make_fact("effects.allocation", "never", "heap", cond("level", "le", 9), "hi")
        self.assertFalse(provably_disjoint(a, b))
        derive_verification([a, b], [], resolved=True)
        for fact in (a, b):
            self.assertEqual(fact["verification"]["status"], "conflicting")
            self.assertEqual(fact["analysis_use"], "blocked")

    def test_non_intersecting_ranges_are_disjoint(self) -> None:
        a = make_fact("effects.allocation", "must", "heap", cond("level", "gt", 9), "hi")
        b = make_fact("effects.allocation", "never", "heap", cond("level", "le", 9), "lo")
        self.assertTrue(provably_disjoint(a, b))

    def test_null_checks_are_disjoint(self) -> None:
        a = make_fact("effects.allocation", "must", "heap", cond("strm", "not_null"), "nn")
        b = make_fact("effects.allocation", "never", "heap", cond("strm", "is_null"), "n")
        self.assertTrue(provably_disjoint(a, b))

    def test_any_of_is_never_disjoint(self) -> None:
        a = make_fact(
            "effects.allocation", "must", "heap",
            {"any_of": [cond("return", "eq", "Z_OK")]}, "a",
        )
        b = make_fact("effects.allocation", "never", "heap", cond("return", "ne", "Z_OK"), "b")
        self.assertFalse(provably_disjoint(a, b))

    def test_disjoint_platforms(self) -> None:
        a = make_fact("effects.allocation", "must", "heap", platforms=("linux-x86_64",))
        b = make_fact("effects.allocation", "never", "heap", platforms=("windows-x86_64",))
        self.assertTrue(provably_disjoint(a, b))

    def test_different_build_configurations_are_disjoint(self) -> None:
        a = make_fact("effects.global_state_write", "never", "global")
        b = make_fact("effects.global_state_write", "must", "global")
        b["scope"]["build_conditions"] = ["zlib.dynamic_crc_table"]
        self.assertTrue(provably_disjoint(a, b))
        derive_verification([a, b], [], resolved=True)
        self.assertEqual(a["verification"]["status"], "unverified")

    def test_unconditional_overlaps_conditional(self) -> None:
        a = make_fact("effects.allocation", "never", "heap")
        b = make_fact("effects.allocation", "must", "heap", cond("return", "eq", "Z_OK"), "ok")
        derive_verification([a, b], [], resolved=True)
        self.assertEqual(a["verification"]["status"], "conflicting")
        self.assertEqual(b["verification"]["status"], "conflicting")

    def test_untargeted_never_conflicts_with_targeted_must(self) -> None:
        a = make_fact("effects.allocation", "never")
        b = make_fact("effects.allocation", "must", "heap")
        derive_verification([a, b], [], resolved=True)
        self.assertEqual(a["verification"]["status"], "conflicting")
        self.assertEqual(b["verification"]["status"], "conflicting")
        self.assertEqual(b["analysis_use"], "blocked")

    def test_untargeted_must_allows_targeted_never(self) -> None:
        a = make_fact("effects.allocation", "must")
        b = make_fact("effects.allocation", "never", "heap")
        derive_verification([a, b], [], resolved=True)
        self.assertEqual(a["verification"]["status"], "unverified")
        self.assertEqual(b["verification"]["status"], "unverified")

    def test_must_status_values_without_common_value_conflict(self) -> None:
        a = make_fact("return.status_values", "must", ["Z_OK"])
        b = make_fact("return.status_values", "must", ["Z_STREAM_ERROR"], cond("strm", "is_null"), "strm_null")
        derive_verification([a, b], [], resolved=True)
        self.assertEqual(a["verification"]["status"], "conflicting")
        self.assertEqual(b["verification"]["status"], "conflicting")

    def test_must_status_values_refinement_is_consistent(self) -> None:
        a = make_fact("return.status_values", "must", ["Z_OK", "Z_STREAM_ERROR"])
        b = make_fact("return.status_values", "must", ["Z_STREAM_ERROR"], cond("strm", "is_null"), "strm_null")
        derive_verification([a, b], [], resolved=True)
        self.assertEqual(a["verification"]["status"], "unverified")

    def test_must_disjoint_ranges_conflict(self) -> None:
        a = make_fact("return.range", "must", {"min": 0, "max": 9})
        b = make_fact("return.range", "must", {"min": 10, "max": 20}, cond("len", "eq", 0), "len0")
        derive_verification([a, b], [], resolved=True)
        self.assertEqual(a["verification"]["status"], "conflicting")

    def test_must_one_sided_ranges(self) -> None:
        cases = (
            ({"min": 0}, {"max": -1}, "conflicting"),
            ({"min": 0}, {"max": 0}, "unverified"),
            ({"max": 9}, {"min": 5, "max": 20}, "unverified"),
            ({"max": 9}, {"min": 10}, "conflicting"),
            ({"min": 0}, {"min": 100}, "unverified"),
        )
        for first, second, expected in cases:
            a = make_fact("return.range", "must", first)
            b = make_fact("return.range", "must", second, cond("len", "eq", 0), "len0")
            derive_verification([a, b], [], resolved=True)
            self.assertEqual(a["verification"]["status"], expected, (first, second))

    def test_must_different_return_kinds_conflict(self) -> None:
        a = make_fact("return.kind", "must", "status_code")
        b = make_fact("return.kind", "must", "pointer", cond("strm", "is_null"), "strm_null")
        derive_verification([a, b], [], resolved=True)
        self.assertEqual(a["verification"]["status"], "conflicting")

    def test_must_concrete_extents_that_differ_conflict(self) -> None:
        a = make_fact("memory.reads", "must", {"target": "param:version", "extent": "bytes:1"})
        b = make_fact("memory.reads", "must", {"target": "param:version", "extent": "bytes:8"}, cond("level", "eq", 0), "l0")
        c = make_fact("memory.reads", "must", {"target": "param:version", "extent": "unknown"}, cond("level", "eq", 1), "l1")
        derive_verification([a, b, c], [], resolved=True)
        self.assertEqual(a["verification"]["status"], "conflicting")
        self.assertEqual(c["verification"]["status"], "unverified")

    def test_must_lifecycle_resources_that_differ_conflict(self) -> None:
        a = make_fact("lifecycle.creates", "must", {"handle": "param:strm", "resource": "zlib.z_stream_state"})
        b = make_fact("lifecycle.creates", "must", {"handle": "param:strm", "resource": "zlib.gz_state"}, cond("level", "eq", 0), "l0")
        derive_verification([a, b], [], resolved=True)
        self.assertEqual(a["verification"]["status"], "conflicting")

    def test_must_different_values_on_disjoint_scopes_do_not_conflict(self) -> None:
        a = make_fact("return.status_values", "must", ["Z_OK"], cond("strm", "not_null"), "strm_ok")
        b = make_fact("return.status_values", "must", ["Z_STREAM_ERROR"], cond("strm", "is_null"), "strm_null")
        derive_verification([a, b], [], resolved=True)
        self.assertEqual(a["verification"]["status"], "unverified")

    def test_different_targets_do_not_conflict(self) -> None:
        a = make_fact("memory.writes", "must", {"target": "param:strm", "extent": "unknown"})
        b = make_fact("memory.writes", "never", {"target": "param:version", "extent": "unknown"})
        derive_verification([a, b], [], resolved=True)
        self.assertEqual(a["verification"]["status"], "unverified")


class ReviewTests(unittest.TestCase):
    def test_valid_human_review_marks_reviewed(self) -> None:
        fact = make_fact("return.kind", "must", "status_code")
        review = make_review(fact)
        errors, warnings = check_review(review, {fact["fact_id"]: fact})
        self.assertEqual((errors, warnings), ([], []))
        counters = derive_verification([fact], [review], resolved=True)
        self.assertEqual(fact["verification"]["status"], "reviewed")
        self.assertEqual(fact["verification"]["method"], "source_review")
        self.assertEqual(fact["verification"]["review_ids"], ["r1"])
        self.assertEqual(fact["verification"]["scope"], fact["scope"])
        self.assertEqual(fact["analysis_use"], "hint")
        self.assertEqual(counters, {"stale_reviews": 0, "needs_change": 0})

    def test_stale_review_is_ignored(self) -> None:
        fact = make_fact("return.kind", "must", "status_code")
        review = make_review(fact)
        review["entry"][0]["fact_sha256"] = "0" * 64
        errors, warnings = check_review(review, {fact["fact_id"]: fact})
        self.assertEqual(errors, [])
        self.assertEqual(len(warnings), 1)
        self.assertIn("stale", warnings[0])
        counters = derive_verification([fact], [review], resolved=True)
        self.assertEqual(fact["verification"]["status"], "unverified")
        self.assertEqual(fact["analysis_use"], "blocked")
        self.assertEqual(counters["stale_reviews"], 1)

    def test_ai_reviewer_is_invalid(self) -> None:
        fact = make_fact("return.kind", "must", "status_code")
        review = make_review(fact, reviewer={"name": "Bot", "kind": "ai", "affiliation": ""})
        errors, _ = check_review(review, {fact["fact_id"]: fact})
        self.assertTrue(errors)
        derive_verification([fact], [review], resolved=True)
        self.assertEqual(fact["verification"]["status"], "unverified")

    def test_self_review_is_invalid(self) -> None:
        fact = make_fact("return.kind", "must", "status_code")
        review = make_review(fact, reviewer={"name": AUTHOR, "kind": "human", "affiliation": ""})
        errors, _ = check_review(review, {fact["fact_id"]: fact})
        self.assertTrue(any("author" in error for error in errors), errors)
        derive_verification([fact], [review], resolved=True)
        self.assertEqual(fact["verification"]["status"], "unverified")

    def test_independence_must_be_declared(self) -> None:
        fact = make_fact("return.kind", "must", "status_code")
        review = make_review(fact, independence={"authored_reviewed_facts": True, "statement": ""})
        errors, _ = check_review(review, {fact["fact_id"]: fact})
        self.assertTrue(errors)

    def test_unknown_fact_and_bad_commit_are_errors(self) -> None:
        fact = make_fact("return.kind", "must", "status_code")
        review = make_review(fact, annotation_commit="HEAD")
        review["entry"].append(
            {"fact_id": SID + "#nope", "fact_sha256": "0" * 64, "decision": "approve", "comment": ""}
        )
        errors, _ = check_review(review, {fact["fact_id"]: fact})
        self.assertEqual(len(errors), 2, errors)

    def test_review_spanning_records_stays_valid(self) -> None:
        fact = make_fact("return.kind", "must", "status_code")
        other = dict(make_fact("return.kind", "must", "value"))
        other["fact_id"] = "semantic:zlib:1.3.1:crc32#return.kind"
        review = make_review(fact)
        review["entry"].append(
            {"fact_id": other["fact_id"], "fact_sha256": other["fact_sha256"], "decision": "approve", "comment": ""}
        )
        all_facts = {fact["fact_id"]: fact, other["fact_id"]: other}
        derive_verification([fact], [review], resolved=True, all_facts_by_id=all_facts)
        self.assertEqual(fact["verification"]["status"], "reviewed")

    def test_reject_makes_conflicting(self) -> None:
        fact = make_fact("return.kind", "must", "status_code")
        derive_verification([fact], [make_review(fact, "reject")], resolved=True)
        self.assertEqual(fact["verification"]["status"], "conflicting")
        self.assertEqual(fact["analysis_use"], "blocked")

    def test_needs_change_withholds_promotion_despite_approval(self) -> None:
        fact = make_fact("return.kind", "must", "status_code")
        approve = make_review(fact)
        objection = make_review(
            fact, "needs_change", review_id="r2",
            reviewer={"name": "Bob", "kind": "human", "affiliation": "Example"},
        )
        counters = derive_verification([fact], [approve, objection], resolved=True)
        self.assertEqual(fact["verification"]["status"], "unverified")
        self.assertEqual(fact["analysis_use"], "blocked")
        self.assertEqual(counters["needs_change"], 1)

    def test_self_approval_detected_despite_case_and_spacing(self) -> None:
        fact = make_fact("return.kind", "must", "status_code")
        review = make_review(fact, reviewer={"name": "  claude  (ANTHROPIC) ", "kind": "human", "affiliation": "x"})
        errors, _ = check_review(review, {fact["fact_id"]: fact})
        self.assertTrue(any("author" in e for e in errors), errors)

    def test_needs_change_is_counted(self) -> None:
        fact = make_fact("return.kind", "must", "status_code")
        counters = derive_verification([fact], [make_review(fact, "needs_change")], resolved=True)
        self.assertEqual(fact["verification"]["status"], "unverified")
        self.assertEqual(counters["needs_change"], 1)


class AnalysisUseTests(unittest.TestCase):
    def test_unresolved_is_blocked(self) -> None:
        fact = make_fact("return.kind", "must", "status_code")
        derive_verification([fact], [make_review(fact)], resolved=False)
        self.assertEqual(fact["verification"]["status"], "reviewed")
        self.assertEqual(fact["analysis_use"], "blocked")

    def test_unknown_certainty_is_blocked(self) -> None:
        fact = make_fact("return.kind", "unknown")
        derive_verification([fact], [make_review(fact)], resolved=True)
        self.assertEqual(fact["analysis_use"], "blocked")

    def test_tested_scope_must_cover_claim(self) -> None:
        fact = make_fact("effects.allocation", "never", "heap")
        narrow = dict(fact["scope"], inputs="condition")
        fact["verification"] = {"status": "tested", "method": "harness", "scope": narrow, "review_ids": []}
        self.assertEqual(analysis_use(fact, resolved=True), "blocked")
        fact["verification"]["scope"] = dict(fact["scope"])
        self.assertEqual(analysis_use(fact, resolved=True), "scoped")
        fact["verification"]["scope"] = dict(fact["scope"], platforms=["windows-x86_64"])
        self.assertEqual(analysis_use(fact, resolved=True), "blocked")
        fact["verification"]["scope"] = dict(fact["scope"], build_conditions=["zlib.z_solo"])
        self.assertEqual(analysis_use(fact, resolved=True), "blocked")

    def test_conditional_verification_scope_covers_nothing(self) -> None:
        fact = make_fact("effects.allocation", "never", "heap", cond("strm", "is_null"), "strm_null")
        other = dict(fact["scope"], inputs="condition")
        fact["verification"] = {"status": "tested", "method": "harness", "scope": other, "review_ids": []}
        self.assertEqual(analysis_use(fact, resolved=True), "blocked")
        fact["verification"]["scope"] = dict(fact["scope"], inputs="all")
        self.assertEqual(analysis_use(fact, resolved=True), "scoped")


if __name__ == "__main__":
    unittest.main()
