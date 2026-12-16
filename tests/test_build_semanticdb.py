from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import build_semanticdb  # noqa: E402
from build_semanticdb import build_dataset, extract_public_api, render_outputs  # noqa: E402
from fpk import inspect_fpk_bytes, read_zlib_row_records  # noqa: E402
from semantic_fixtures import annotation, make_repo  # noqa: E402
from typedb import canonical_json  # noqa: E402


class BuilderTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.spec = make_repo(self.root)
        self.annotations = self.root / self.spec["annotations"]

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def build(self) -> tuple[list[dict], dict, list[str]]:
        return build_dataset(self.root, self.spec)

    def record(self, records: list[dict], symbol: str) -> dict:
        return next(record for record in records if record["symbol"] == symbol)

    def test_extract_public_api_includes_commented_macros(self) -> None:
        header = (
            b"ZEXTERN int ZEXPORT deflate(z_streamp strm, int flush);\n"
            b"/* ZEXTERN int ZEXPORT deflateInit(z_streamp strm, int level); */\n"
            b"ZEXTERN int ZEXPORT deflate OF((z_streamp strm, int flush));\n"
        )
        self.assertEqual(extract_public_api(header), ["deflate", "deflateInit"])

    def test_clean_fixture_builds_without_errors(self) -> None:
        records, stats, errors = self.build()
        self.assertEqual(errors, [])
        self.assertEqual([r["symbol"] for r in records], ["deflateInit", "deflateInit_", "zlibVersion"])
        self.assertEqual(stats["api_entries"], 3)
        self.assertEqual(stats["resolved"], 2)

    def test_resolved_record_gets_all_variant_ids(self) -> None:
        records, _, _ = self.build()
        record = self.record(records, "zlibVersion")
        self.assertEqual(record["semantic_id"], "semantic:zlib:1.3.1:zlibVersion")
        self.assertEqual(
            record["references"],
            {
                "resolution": "resolved",
                "function_ids": ["function:zlib:1.3.1:linux-x86_64:zutil.o:zlibVersion"],
                "prototype_ids": ["type:zlib:1.3.1:linux-x86_64:prototype:zlibVersion"],
            },
        )
        self.assertEqual(record["library"], {"name": "zlib", "version": "1.3.1", "license": "Zlib"})
        fact = record["facts"][0]
        self.assertEqual(fact["fact_id"], "semantic:zlib:1.3.1:zlibVersion#return.kind")
        self.assertIsNone(fact["condition"])
        self.assertEqual(fact["verification"]["status"], "unverified")
        self.assertEqual(fact["analysis_use"], "blocked")

    def test_macro_unresolved_record(self) -> None:
        records, stats, _ = self.build()
        self.assertEqual(
            self.record(records, "deflateInit")["references"],
            {
                "resolution": "unresolved",
                "function_ids": [],
                "prototype_ids": [],
                "unresolved_reason": "macro",
                "macro_target": "deflateInit_",
            },
        )
        self.assertEqual(stats["unresolved"], {"macro": 1, "platform_specific": 0, "not_in_functiondb": 0})

    def test_false_unresolved_and_missing_reason_fail(self) -> None:
        (self.annotations / "zlibVersion.toml").write_text(
            annotation("zlibVersion", extra='\n[unresolved]\nreason = "not_in_functiondb"\n', resolved=False)
        )
        (self.annotations / "ghost.toml").write_text(annotation("ghost"))
        _, _, errors = self.build()
        self.assertTrue(any("zlibVersion" in e and "declared unresolved" in e for e in errors), errors)
        self.assertTrue(any("ghost" in e and "no FunctionDB match" in e for e in errors), errors)

    def test_unknown_macro_target_fails(self) -> None:
        (self.annotations / "deflateInit.toml").write_text(
            annotation("deflateInit", extra='\n[unresolved]\nreason = "macro"\nmacro_target = "nope_"\n', resolved=False)
        )
        _, _, errors = self.build()
        self.assertTrue(any("macro_target" in e for e in errors), errors)

    def test_file_stem_must_match_symbol(self) -> None:
        (self.annotations / "other.toml").write_text(annotation("deflateInit_"))
        _, _, errors = self.build()
        self.assertTrue(any("other.toml" in e for e in errors), errors)

    def test_missing_predicate_is_not_synthesized(self) -> None:
        records, stats, _ = self.build()
        self.assertEqual(len(self.record(records, "zlibVersion")["facts"]), 1)
        self.assertEqual(self.record(records, "deflateInit_")["facts"], [])
        self.assertEqual(stats["records_with_facts"], 1)
        self.assertEqual(stats["unknown_rate"], round(9 / 10, 6))
        self.assertEqual(stats["conflict_rate"], 0.0)

    def test_outputs_are_deterministic(self) -> None:
        records, stats, _ = self.build()
        first = render_outputs(records, stats)
        records2, stats2, _ = self.build()
        self.assertEqual(first, render_outputs(records2, stats2))
        self.assertEqual(inspect_fpk_bytes(first["semantics.fpk"]).kind, 22)
        jsonl_lines = first["semantics.jsonl"].decode().splitlines()
        self.assertEqual([json.loads(line)["symbol"] for line in jsonl_lines], ["deflateInit", "deflateInit_", "zlibVersion"])
        self.assertEqual(
            read_zlib_row_records(first["semantics.fpk"]),
            [f"{json.loads(line)['semantic_id']}|{canonical_json(json.loads(line))}" for line in jsonl_lines],
        )
        self.assertEqual(jsonl_lines, [canonical_json(json.loads(line)) for line in jsonl_lines])

    def test_authored_verification_is_rejected(self) -> None:
        path = self.annotations / "zlibVersion.toml"
        path.write_text(path.read_text() + 'verification = { status = "reviewed" }\n')
        _, _, errors = self.build()
        self.assertTrue(any("verification" in e for e in errors), errors)

    def test_unresolved_record_must_not_carry_facts(self) -> None:
        from semantic_fixtures import zlib_version_fact

        (self.annotations / "deflateInit.toml").write_text(
            annotation(
                "deflateInit",
                extra='\n[unresolved]\nreason = "macro"\nmacro_target = "deflateInit_"\n' + zlib_version_fact(),
                resolved=False,
            )
        )
        _, _, errors = self.build()
        self.assertTrue(any("deflateInit" in e and "facts" in e for e in errors), errors)

    def test_duplicate_fact_id_fails(self) -> None:
        from semantic_fixtures import zlib_version_fact

        path = self.annotations / "zlibVersion.toml"
        path.write_text(path.read_text() + zlib_version_fact())
        _, _, errors = self.build()
        self.assertTrue(any("duplicate" in e for e in errors), errors)

    def test_review_derives_reviewed_status(self) -> None:
        records, _, _ = self.build()
        fact = self.record(records, "zlibVersion")["facts"][0]
        reviews = self.root / self.spec["reviews"]
        reviews.mkdir(parents=True)
        (reviews / "zlib-1.3.1-r1-alice.toml").write_text(
            'schema_version = 1\nreview_id = "zlib-1.3.1-r1-alice"\n'
            'reviewer = { name = "Alice", kind = "human", affiliation = "Example" }\n'
            'independence = { authored_reviewed_facts = false, statement = "Did not author." }\n'
            f'date = "2027-01-05"\nmethod = "source_review"\nsource = "zlib-1.3.1"\nannotation_commit = "{"a" * 40}"\n\n'
            f'[[entry]]\nfact_id = "{fact["fact_id"]}"\nfact_sha256 = "{fact["fact_sha256"]}"\n'
            'decision = "approve"\ncomment = "ok"\n'
        )
        records, stats, errors = self.build()
        self.assertEqual(errors, [])
        fact = self.record(records, "zlibVersion")["facts"][0]
        self.assertEqual(fact["verification"]["status"], "reviewed")
        self.assertEqual(fact["analysis_use"], "hint")
        self.assertEqual(stats["reviews_total"], 1)


class CliTests(unittest.TestCase):
    def test_build_writes_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            spec = make_repo(root)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(build_semanticdb.main(["build", "--root", str(root)]), 0)
            out = root / spec["out_dir"]
            for name in ("semantics.jsonl", "semantics.fpk", "semantics.stats.json"):
                self.assertTrue((out / name).is_file(), name)


if __name__ == "__main__":
    unittest.main()
