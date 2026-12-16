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
import validate  # noqa: E402
from catalog import build_semantic_catalog, render_semantic_catalog  # noqa: E402
from catalog import load_toml  # noqa: E402
from schema_check import validate as validate_schema  # noqa: E402
from semantic_fixtures import ZLIB_H, ZUTIL_C, annotation, make_repo, write_archive  # noqa: E402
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
        self.assertEqual(
            stats["coverage"],
            {
                "reference_resolution_rate": round(2 / 3, 6),
                "fact_authoring_rate": round(1 / 3, 6),
                "reviewed_record_rate": 0.0,
                "verified_fact_rate": 0.0,
                "usable_fact_rate": 0.0,
            },
        )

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
        self.assertEqual(stats["coverage"]["reviewed_record_rate"], round(1 / 3, 6))
        self.assertEqual(stats["coverage"]["verified_fact_rate"], 1.0)
        self.assertEqual(stats["coverage"]["usable_fact_rate"], 1.0)


class CorpusTests(unittest.TestCase):
    """Pins corpus facts whose unconditional form would overclaim."""

    def _fact(self, symbol: str, predicate: str) -> list[dict]:
        path = ROOT / "databases/semantics/zlib/1.3.1/semantics.jsonl"
        for line in path.read_text(encoding="utf-8").splitlines():
            record = json.loads(line)
            if record["symbol"] == symbol:
                return [f for f in record["facts"] if f["predicate"] == predicate]
        self.fail(f"no record for {symbol}")

    def test_returns_normally_is_conditional_where_inputs_can_hang_or_fault(self) -> None:
        # x2nmodp never terminates for a negative len2 (crc32.c:176-187);
        # adler32_z reads buf[0] before its NULL check when len == 1.
        expected = {
            "crc32_combine": {"param": "len2", "op": "ge", "value": 0},
            "adler32": {"param": "buf", "op": "not_null"},
        }
        for symbol, atom in expected.items():
            facts = self._fact(symbol, "properties.returns_normally")
            self.assertTrue(facts, symbol)
            for fact in facts:
                self.assertEqual(fact["condition"], atom, symbol)


    def test_must_access_through_nullable_pointer_requires_not_null(self) -> None:
        # compress2 and uncompress2 dereference destLen first (compress.c:29,
        # uncompr.c:36); a NULL destLen faults before any write.
        for symbol, predicate in (
            ("compress", "memory.reads"),
            ("compress", "memory.writes"),
            ("uncompress", "memory.reads"),
        ):
            facts = [f for f in self._fact(symbol, predicate) if f["value"]["target"] == "param:destLen"]
            self.assertTrue(facts, (symbol, predicate))
            for fact in facts:
                self.assertEqual(fact["condition"], {"param": "destLen", "op": "not_null"}, symbol)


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


class ValidatorTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.inputs = self.root / "upstream" / "inputs"
        sha, size = write_archive(self.inputs)
        self.spec = make_repo(self.root, sha, size)
        self.regenerate()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def regenerate(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(build_semanticdb.main(["build", "--root", str(self.root)]), 0)
        sources = load_toml(self.root / "catalog" / "sources.toml")
        provenance = {r["id"]: r for r in load_toml(self.root / "catalog" / "provenance.toml")["provenance"]}
        (self.root / "catalog" / "semantics.toml").write_text(
            render_semantic_catalog(build_semantic_catalog(self.root, sources, provenance))
        )

    def errors(self, inputs: Path | None = None) -> list[str]:
        provenance = {r["id"]: r for r in load_toml(self.root / "catalog" / "provenance.toml")["provenance"]}
        errors: list[str] = []
        with contextlib.redirect_stderr(io.StringIO()):
            validate._validate_semantics(self.root, provenance, {}, errors, inputs=inputs)
        return errors

    def test_clean_repository_has_no_errors(self) -> None:
        self.assertEqual(self.errors(), [])
        self.assertEqual(self.errors(self.inputs), [])

    def test_catalog_roundtrip(self) -> None:
        document = load_toml(self.root / "catalog" / "semantics.toml")
        schema = json.loads((ROOT / "schemas" / "semantics.schema.json").read_text())
        self.assertEqual(validate_schema(document, schema), [])
        self.assertEqual(document["dataset"][0]["fpk_kind"], 22)
        self.assertEqual(document["dataset"][0]["kind"], "fission.semantic")

    def test_tampered_jsonl_detected(self) -> None:
        path = self.root / self.spec["out_dir"] / "semantics.jsonl"
        data = bytearray(path.read_bytes())
        data[10] ^= 0x01
        path.write_bytes(bytes(data))
        self.assertTrue(any("differs from rebuild" in e for e in self.errors()), self.errors())

    def test_stale_catalog_detected(self) -> None:
        path = self.root / self.spec["annotations"] / "deflateInit_.toml"
        path.write_text(path.read_text().replace("compression.configure", "uncategorized"))
        with contextlib.redirect_stdout(io.StringIO()):
            build_semanticdb.main(["build", "--root", str(self.root)])
        self.assertTrue(any("catalog/semantics.toml" in e for e in self.errors()), self.errors())

    def test_citation_mismatch_detected(self) -> None:
        path = self.root / self.spec["annotations"] / "zlibVersion.toml"
        text = path.read_text()
        sha = text.split('sha256 = "')[1].split('"')[0]
        path.write_text(text.replace(sha, "f" * 64))
        self.regenerate()
        errors = self.errors(self.inputs)
        self.assertTrue(any("does not match pinned source" in e and "zutil.c:2-4" in e for e in errors), errors)

    def test_citation_past_end_of_file_detected(self) -> None:
        path = self.root / self.spec["annotations"] / "zlibVersion.toml"
        path.write_text(path.read_text().replace("line_end = 4", "line_end = 40"))
        self.regenerate()
        errors = self.errors(self.inputs)
        self.assertTrue(any("does not match pinned source" in e and "zutil.c:2-40" in e for e in errors), errors)

    def test_public_api_set_mismatch_detected(self) -> None:
        sha, size = write_archive(
            self.inputs,
            {"zlib.h": ZLIB_H + b"ZEXTERN int ZEXPORT extra(void);\n", "zutil.c": ZUTIL_C},
        )
        self._repin(sha, size)
        self.assertTrue(any("public API" in e and "extra" in e for e in self.errors(self.inputs)))

    def test_named_constant_value_mismatch_detected(self) -> None:
        sha, size = write_archive(
            self.inputs,
            {"zlib.h": ZLIB_H.replace(b"Z_DEFLATED   8", b"Z_DEFLATED   9"), "zutil.c": ZUTIL_C},
        )
        self._repin(sha, size)
        self.assertTrue(any("Z_DEFLATED" in e for e in self.errors(self.inputs)))

    def test_cite_prints_evidence_line(self) -> None:
        from semanticdb import line_range_sha256

        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = build_semanticdb.main([
                "cite", "--root", str(self.root), "--inputs", str(self.inputs),
                "--source", "zlib-1.3.1", "zutil.c", "2", "4",
            ])
        self.assertEqual(status, 0)
        sha = line_range_sha256(ZUTIL_C, 2, 4)
        self.assertEqual(
            out.getvalue(),
            '{ kind = "source", source = "zlib-1.3.1", file = "zutil.c", '
            f'line_start = 2, line_end = 4, sha256 = "{sha}" }}\n',
        )
        self.assertIn("return ZLIB_VERSION;", err.getvalue())

    def test_cite_rejects_bad_range(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            status = build_semanticdb.main([
                "cite", "--root", str(self.root), "--inputs", str(self.inputs),
                "--source", "zlib-1.3.1", "zutil.c", "3", "99",
            ])
        self.assertEqual(status, 1)

    def test_review_request_is_deterministic_and_lists_hashes(self) -> None:
        records, _, _ = build_dataset(self.root, self.spec)
        first = build_semanticdb.render_review_request(records, ["zlibVersion"], "r1")
        self.assertEqual(first, build_semanticdb.render_review_request(records, ["zlibVersion"], "r1"))
        facts = next(r for r in records if r["symbol"] == "zlibVersion")["facts"]
        for fact in facts:
            self.assertIn(fact["fact_sha256"], first)
        self.assertEqual(first.count("[[entry]]"), len(facts))
        self.assertIn("<!-- functions: zlibVersion -->", first)
        self.assertIn('review_id = "zlib-1.3.1-r1-<reviewer-slug>"', first)

    def test_review_request_rejects_unknown_function(self) -> None:
        records, _, _ = build_dataset(self.root, self.spec)
        with self.assertRaises(ValueError):
            build_semanticdb.render_review_request(records, ["nope"], "r1")

    def test_review_request_reports_citation_past_end_of_file(self) -> None:
        path = self.root / self.spec["annotations"] / "zlibVersion.toml"
        path.write_text(path.read_text().replace("line_end = 4", "line_end = 40"))
        self.regenerate()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(stderr):
            code = build_semanticdb.main([
                "review-request", "--root", str(self.root), "--functions", "zlibVersion",
                "--round", "r1", "--inputs", str(self.inputs),
            ])
        self.assertEqual(code, 1)
        self.assertIn("zutil.c:2-40", stderr.getvalue())

    def test_stale_review_request_detected(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(
                build_semanticdb.main(["review-request", "--root", str(self.root), "--functions", "zlibVersion", "--round", "r1"]),
                0,
            )
        request = self.root / "docs" / "reviews" / "semanticdb-zlib-1.3.1-r1.md"
        self.assertTrue(request.is_file())
        self.assertEqual(self.errors(), [])
        path = self.root / self.spec["annotations"] / "zlibVersion.toml"
        path.write_text(path.read_text().replace('value = "static_string"', 'value = "pointer"'))
        self.regenerate()
        self.assertTrue(any("stale review request" in e for e in self.errors()), self.errors())

    def _repin(self, sha: str, size: int) -> None:
        path = self.root / "catalog" / "sources.toml"
        text = path.read_text()
        old_sha = text.split('archive_sha256 = "')[1].split('"')[0]
        old_size = text.split("archive_bytes = ")[1].split("\n")[0]
        path.write_text(
            text.replace(old_sha, sha).replace(f"archive_bytes = {old_size}", f"archive_bytes = {size}")
        )


if __name__ == "__main__":
    unittest.main()
