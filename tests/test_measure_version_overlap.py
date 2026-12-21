from __future__ import annotations

import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from kb_identity import fndef_id, symbol_id, typedef_id  # noqa: E402
from measure_version_overlap import (  # noqa: E402
    IDENTITY_RULESET,
    SourceTree,
    body_anchored,
    classify_fact,
    declaration_for,
    definition_texts,
    digest_of,
    find_function_definitions,
    find_line_block,
    mask_branches,
    mask_c,
    overlap,
    percent,
    public_api,
    recite_evidence,
    shared_signatures,
    source_status,
    split_lines,
)

KR_SOURCE = """\
/* compress a buffer */
int ZEXPORT compress2(dest, destLen, level)
    Bytef *dest;
    uLongf *destLen;
    int level;
{
    int err = helper(level); /* { not a brace } */
    return err;
}

local int helper OF((int level));
"""

ANSI_SOURCE = """\
/* compress a buffer */
int ZEXPORT compress2(Bytef *dest, uLongf *destLen, int level) {
    int err = helper(level); /* { not a brace } */
    return err;
}

local int helper(int level);
"""

ANSI_SOURCE_BODY = """\
{
    int err = helper(level); /* { not a brace } */
    return err;
}"""


def cite(lines: list[bytes], start: int, end: int, name: str) -> dict:
    data = b"".join(line + b"\n" for line in lines[start - 1 : end])
    return {
        "file": name,
        "line_start": start,
        "line_end": end,
        "sha256": hashlib.sha256(data).hexdigest(),
    }


class OverlapArithmeticTest(unittest.TestCase):
    def test_overlap_counts_and_percentages_relative_to_each_side(self):
        result = overlap({"a", "b", "c", "d"}, {"c", "d", "e"})
        self.assertEqual(result["shared"], 2)
        self.assertEqual(result["old_only"], 2)
        self.assertEqual(result["new_only"], 1)
        self.assertEqual(result["union"], 5)
        self.assertEqual(result["shared_pct_of_old"], 50.0)
        self.assertEqual(result["shared_pct_of_new"], 66.7)

    def test_percent_of_empty_denominator_is_zero(self):
        self.assertEqual(percent(3, 0), 0.0)

    def test_digest_of_drops_library_and_version(self):
        declaration = {"kind": "function", "name": "f"}
        old = fndef_id("zlib", "1.2.13", "c", IDENTITY_RULESET, declaration)
        new = fndef_id("zlib", "1.3.1", "c", IDENTITY_RULESET, declaration)
        self.assertNotEqual(old, new)
        self.assertEqual(digest_of(old), digest_of(new))
        self.assertTrue(digest_of(old).startswith("fndef:"))

    def test_typedef_and_symbol_digests_are_version_free(self):
        declaration = {"kind": "type", "qualified_name": "z_stream_s", "structural_sha256": "0" * 64}
        self.assertEqual(
            digest_of(typedef_id("zlib", "1.2.13", "c", IDENTITY_RULESET, declaration)),
            digest_of(typedef_id("zlib", "1.3.1", "c", IDENTITY_RULESET, declaration)),
        )
        self.assertEqual(
            digest_of(symbol_id("zlib", "1.2.13", "c-plain", canonical_name="crc32", linkage_scope="exported")),
            digest_of(symbol_id("zlib", "1.3.1", "c-plain", canonical_name="crc32", linkage_scope="exported")),
        )


class DeclarationTest(unittest.TestCase):
    def test_static_declaration_scope_includes_object_and_source(self):
        row = {"binding": "local", "object": "gzread.o", "symbol": "gz_look", "source": {"file": "gzread.c"}}
        declaration = declaration_for("zlib", row, ((("ptr(struct:gz_state)"),), "i32", False))
        self.assertEqual(declaration["scope"]["object"], "gzread.o")
        self.assertEqual(declaration["params"], [{"type": "ptr(struct:gz_state)"}])
        self.assertEqual(declaration["return_type"], "i32")

    def test_missing_prototype_uses_unknown_return(self):
        row = {"binding": "global", "object": "a.o", "symbol": "f", "source": {"file": "a.c"}}
        declaration = declaration_for("zlib", row, None)
        self.assertEqual(declaration["params"], [])
        self.assertEqual(declaration["return_type"], "unknown")

    def test_shared_signatures_reject_variant_disagreement(self):
        def prototype(return_type: str) -> dict:
            return {
                "kind": "prototype",
                "parameters": [{"canonical_type": "i32", "name": "x"}],
                "return_type_canonical": return_type,
                "associated_function_ids": ["function:zlib:1.3.1:linux-x86_64:a.o:f"],
            }

        self.assertEqual(
            shared_signatures({"O0": [prototype("i32")], "O2": [prototype("i32")]}),
            {("a.o", "f"): (("i32",), "i32", False)},
        )
        with self.assertRaises(ValueError):
            shared_signatures({"O0": [prototype("i32")], "O2": [prototype("u32")]})


class CSourceTest(unittest.TestCase):
    def test_mask_c_keeps_length_and_newlines(self):
        text = 'int a; /* x\n y */ char *s = "{";\n#define X {\nint b;\n'
        masked = mask_c(text)
        self.assertEqual(len(masked), len(text))
        self.assertEqual(masked.count("\n"), text.count("\n"))
        self.assertNotIn("{", masked)
        self.assertIn("int b;", masked)

    def test_mask_branches_strategies(self):
        text = "#ifdef A\nfirst {\n#else\nsecond {\n#endif\nafter\n"
        self.assertIn("first", mask_branches(text, "first"))
        self.assertNotIn("second", mask_branches(text, "first"))
        self.assertIn("second", mask_branches(text, "last"))
        self.assertNotIn("first", mask_branches(text, "last"))
        self.assertEqual(mask_branches(text, "all"), text)
        self.assertIn("after", mask_branches(text, "last"))
        with self.assertRaises(ValueError):
            mask_branches(text, "middle")

    def test_finds_kr_and_ansi_definitions_and_skips_prototypes(self):
        kr = find_function_definitions(KR_SOURCE)
        ansi = find_function_definitions(ANSI_SOURCE)
        self.assertEqual(sorted(kr), ["compress2"])
        self.assertEqual(sorted(ansi), ["compress2"])

    def test_header_rewrite_keeps_identical_body(self):
        old_full, old_body = definition_texts(KR_SOURCE, "compress2")
        new_full, new_body = definition_texts(ANSI_SOURCE, "compress2")
        self.assertNotEqual(old_full, new_full)
        self.assertEqual(old_body, new_body)
        self.assertEqual(new_body, ANSI_SOURCE_BODY)
        self.assertEqual(source_status(KR_SOURCE, ANSI_SOURCE, "compress2"), "identical_body_header_changed")
        self.assertEqual(source_status(ANSI_SOURCE, ANSI_SOURCE, "compress2"), "identical_definition")
        self.assertEqual(source_status(ANSI_SOURCE, ANSI_SOURCE, "missing"), "definition_not_found")

    def test_clone_suffix_is_stripped(self):
        self.assertIsNotNone(definition_texts(ANSI_SOURCE, "compress2.constprop.0"))

    def test_definition_only_in_else_branch_is_found(self):
        text = "#ifdef ASM\nint other(void);\n#else\nint f(int x) {\n    return x;\n}\n#endif\n"
        self.assertIsNotNone(definition_texts(text, "f"))

    def test_public_api_handles_of_and_z_arg(self):
        header = (
            "ZEXTERN int ZEXPORT deflate OF((z_streamp strm, int flush));\n"
            "ZEXTERN int ZEXPORTVA gzprintf Z_ARG((gzFile file, const char *format, ...));\n"
            "ZEXTERN uLong ZEXPORT crc32(uLong crc, const Bytef *buf, uInt len);\n"
        )
        self.assertEqual(public_api(header), ["crc32", "deflate", "gzprintf"])


class EvidenceTest(unittest.TestCase):
    def test_find_line_block_any_offset(self):
        lines = [b"a", b"b", b"c", b"a", b"b"]
        self.assertEqual(find_line_block(lines, [b"a", b"b"]), [1, 4])
        self.assertEqual(find_line_block(lines, [b"b", b"c"]), [2])
        self.assertEqual(find_line_block(lines, [b"x"]), [])
        self.assertEqual(find_line_block(lines, []), [])

    def test_split_lines_matches_line_range_hash_convention(self):
        self.assertEqual(split_lines(b"a\nb\n"), [b"a", b"b"])
        self.assertEqual(split_lines(b"a\nb"), [b"a", b"b"])

    def test_recite_evidence_statuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_root, new_root = Path(tmp, "old"), Path(tmp, "new")
            old_root.mkdir()
            new_root.mkdir()
            old_text = "\n\n" + KR_SOURCE + "int g;\nint g;\n"
            new_text = ANSI_SOURCE + "int g;\nint g;\nint changed;\n"
            (old_root / "c.c").write_text(old_text)
            (new_root / "c.c").write_text(new_text)
            old_tree, new_tree = SourceTree(old_root), SourceTree(new_root)
            new_lines = new_tree.lines("c.c")

            body = recite_evidence(cite(new_lines, 3, 4, "c.c"), new_tree, old_tree)
            self.assertEqual(body["status"], "unique")
            self.assertFalse(body["same_lines"])

            twice = recite_evidence(cite(new_lines, 8, 8, "c.c"), new_tree, old_tree)
            self.assertEqual(twice["status"], "ambiguous")

            whole = recite_evidence(cite(new_lines, 2, 5, "c.c"), new_tree, old_tree)
            self.assertEqual(whole["status"], "not_found")
            self.assertTrue(whole["spans_function_header"])
            self.assertTrue(whole["body_segments_found"])

            changed = recite_evidence(cite(new_lines, 10, 10, "c.c"), new_tree, old_tree)
            self.assertEqual(changed["status"], "not_found")
            self.assertFalse(changed["spans_function_header"])

            bad = cite(new_lines, 3, 4, "c.c")
            bad["sha256"] = "0" * 64
            with self.assertRaises(ValueError):
                recite_evidence(bad, new_tree, old_tree)

            (new_root / "only_new.h").write_text("x\n")
            missing = recite_evidence(cite([b"x"], 1, 1, "only_new.h"), new_tree, old_tree)
            self.assertEqual(missing["status"], "file_missing")

    def test_fact_classification(self):
        unique = {"status": "unique"}
        ambiguous = {"status": "ambiguous"}
        header_only = {"status": "not_found", "spans_function_header": True, "body_segments_found": True}
        changed = {"status": "not_found", "spans_function_header": False}
        self.assertEqual(classify_fact([]), "no_evidence")
        self.assertEqual(classify_fact([unique]), "recitable_unique")
        self.assertEqual(classify_fact([unique, ambiguous]), "recitable_ambiguous")
        self.assertEqual(classify_fact([unique, header_only]), "manual_review")
        self.assertTrue(body_anchored([unique, header_only]))
        self.assertFalse(body_anchored([unique, changed]))
        self.assertFalse(body_anchored([]))


if __name__ == "__main__":
    unittest.main()
