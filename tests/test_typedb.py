from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import build_typedb  # noqa: E402
from schema_check import validate as validate_schema  # noqa: E402
from typedb import compute_hashes  # noqa: E402

FILE_TABLE = """
 The File Name Table (offset 0x34, lines 3, columns 2):
  Entry\tDir\tName
  0\t0\t(indirect line string, offset: 0x1): test.c
  1\t0\t(indirect line string, offset: 0x10): test.h

"""

INFO = """
Contents of the .debug_info section:

  Compilation Unit @ offset 0:
   Length:        0x100 (32-bit)
   Version:       5
   Unit Type:     DW_UT_compile (1)
   Abbrev Offset: 0
   Pointer Size:  8
 <0><c>: Abbrev Number: 1 (DW_TAG_compile_unit)
    <d>   DW_AT_name        : (indirect line string, offset: 0): test.c
 <1><10>: Abbrev Number: 2 (DW_TAG_base_type)
    <11>   DW_AT_byte_size   : 4
    <12>   DW_AT_encoding    : 5\t(signed)
    <13>   DW_AT_name        : (indirect string, offset: 0): int
 <1><20>: Abbrev Number: 2 (DW_TAG_base_type)
    <21>   DW_AT_byte_size   : 1
    <22>   DW_AT_encoding    : 8\t(unsigned char)
    <23>   DW_AT_name        : (indirect string, offset: 5): unsigned char
 <1><30>: Abbrev Number: 3 (DW_TAG_typedef)
    <31>   DW_AT_name        : (indirect string, offset: 10): Byte
    <32>   DW_AT_decl_file   : 1
    <33>   DW_AT_decl_line   : 3
    <34>   DW_AT_type        : <0x20>
 <1><40>: Abbrev Number: 4 (DW_TAG_pointer_type)
    <41>   DW_AT_byte_size   : 8
    <42>   DW_AT_type        : <0x30>
 <1><50>: Abbrev Number: 5 (DW_TAG_enumeration_type)
    <51>   DW_AT_byte_size   : 4
    <52>   DW_AT_type        : <0x10>
    <53>   DW_AT_decl_file   : 1
    <54>   DW_AT_decl_line   : 5
 <2><58>: Abbrev Number: 6 (DW_TAG_enumerator)
    <59>   DW_AT_name        : (indirect string, offset: 20): FIRST
    <5a>   DW_AT_const_value : 0
 <2><60>: Abbrev Number: 6 (DW_TAG_enumerator)
    <61>   DW_AT_name        : (indirect string, offset: 26): SECOND
    <62>   DW_AT_const_value : 1
 <1><70>: Abbrev Number: 3 (DW_TAG_typedef)
    <71>   DW_AT_name        : (indirect string, offset: 30): state
    <72>   DW_AT_decl_file   : 1
    <73>   DW_AT_decl_line   : 6
    <74>   DW_AT_type        : <0x50>
 <1><80>: Abbrev Number: 7 (DW_TAG_structure_type)
    <81>   DW_AT_name        : (indirect string, offset: 36): foo
    <82>   DW_AT_byte_size   : 16
    <83>   DW_AT_decl_file   : 1
    <84>   DW_AT_decl_line   : 8
 <2><90>: Abbrev Number: 8 (DW_TAG_member)
    <91>   DW_AT_name        : (indirect string, offset: 40): a
    <92>   DW_AT_type        : <0x40>
    <93>   DW_AT_data_member_location: 0
 <2><a0>: Abbrev Number: 8 (DW_TAG_member)
    <a1>   DW_AT_name        : (indirect string, offset: 42): b
    <a2>   DW_AT_type        : <0x10>
    <a3>   DW_AT_data_member_location: 8
 <1><b0>: Abbrev Number: 9 (DW_TAG_subprogram)
    <b1>   DW_AT_external    : 1
    <b2>   DW_AT_name        : (indirect string, offset: 44): foo_func
    <b3>   DW_AT_decl_file   : 1
    <b4>   DW_AT_decl_line   : 10
    <b5>   DW_AT_type        : <0x10>
 <2><c0>: Abbrev Number: 10 (DW_TAG_formal_parameter)
    <c1>   DW_AT_name        : (indirect string, offset: 52): x
    <c2>   DW_AT_type        : <0x40>
"""


class TypeDbExtractorTests(unittest.TestCase):
    def test_extracts_synthetic_types_and_prototype(self) -> None:
        spec = {
            "id": "types/test/1/linux-x86_64-gcc-13.3.0/O2",
            "library": "test",
            "library_version": "1",
            "platform": "linux-x86_64",
            "compiler": "gcc",
            "compiler_version": "13.3.0",
            "optimization": "O2",
            "flags": ["-g", "-O2"],
            "license": "MIT",
        }
        function_ids = {"foo_func": ["function:test:1:linux-x86_64:test.o:foo_func"]}

        def fake_run_quiet(command, cwd=None, env=None):
            if "--debug-dump=rawline" in command:
                return FILE_TABLE
            return INFO

        with mock.patch.object(build_typedb, "run_quiet", side_effect=fake_run_quiet):
            records, stats = build_typedb.extract_typedb_from_object(
                Path("/tmp/test.o"),
                "test.o",
                spec,
                {"test.c", "test.h"},
                function_ids,
            )
        by_key = {
            (record["kind"], record["qualified_name"]): record for record in records
        }
        self.assertIn(("typedef", "Byte"), by_key)
        self.assertIn(("typedef", "state"), by_key)
        self.assertIn(("struct", "foo"), by_key)
        self.assertIn(("prototype", "foo_func"), by_key)
        byte = by_key[("typedef", "Byte")]
        self.assertEqual(byte["underlying_type_canonical"], "u8")
        state = by_key[("typedef", "state")]
        self.assertEqual(
            state["enumerators"],
            [{"name": "FIRST", "value": 0}, {"name": "SECOND", "value": 1}],
        )
        foo = by_key[("struct", "foo")]
        self.assertEqual(foo["layout"], {"size": 16, "alignment": 8, "alignment_source": "inferred"})
        self.assertEqual(foo["fields"][0]["type"], "Byte*")
        self.assertEqual(foo["fields"][0]["canonical_type"], "ptr(u8)")
        self.assertEqual(foo["fields"][1]["canonical_type"], "i32")
        proto = by_key[("prototype", "foo_func")]
        self.assertEqual(proto["return_type"], "int")
        self.assertEqual(proto["return_type_canonical"], "i32")
        self.assertEqual(proto["parameters"][0]["canonical_type"], "ptr(u8)")
        self.assertEqual(proto["layout"]["alignment_source"], "none")
        self.assertEqual(proto["associated_function_ids"], function_ids["foo_func"])
        schema = json.loads(
            (ROOT / "schemas" / "type.schema.json").read_text(encoding="utf-8")
        )
        for record in records:
            self.assertEqual(validate_schema(record, schema), [], record["type_id"])
        self.assertGreater(stats["named_types_emitted"], 0)

    def test_explicit_dwarf_alignment_is_marked(self) -> None:
        info = INFO.replace(
            "    <84>   DW_AT_decl_line   : 8\n",
            "    <84>   DW_AT_decl_line   : 8\n    <85>   DW_AT_alignment   : 16\n",
        )
        spec = {
            "id": "types/test/1/linux-x86_64-gcc-13.3.0/O2",
            "library": "test",
            "library_version": "1",
            "platform": "linux-x86_64",
            "compiler": "gcc",
            "compiler_version": "13.3.0",
            "optimization": "O2",
            "flags": ["-g", "-O2"],
            "license": "MIT",
        }

        def fake_run_quiet(command, cwd=None, env=None):
            return FILE_TABLE if "--debug-dump=rawline" in command else info

        with mock.patch.object(build_typedb, "run_quiet", side_effect=fake_run_quiet):
            records, _ = build_typedb.extract_typedb_from_object(
                Path("/tmp/test.o"), "test.o", spec, {"test.c", "test.h"}, {}
            )
        foo = next(record for record in records if record["qualified_name"] == "foo")
        self.assertEqual(foo["layout"]["alignment"], 16)
        self.assertEqual(foo["layout"]["alignment_source"], "dwarf")

    def test_structural_hash_ignores_names_and_layout_but_layout_hash_does_not(self) -> None:
        base = {
            "kind": "struct",
            "fields": [
                {"name": "a", "canonical_type": "u32", "offset": 0, "size": 4},
                {"name": "b", "canonical_type": "u8", "offset": 4, "size": 1},
            ],
            "enumerators": [],
            "layout": {"size": 8, "alignment": 4, "alignment_source": "inferred"},
            "underlying_type_canonical": None,
            "return_type_canonical": None,
            "parameters": [],
            "variadic": False,
        }
        renamed = {
            **base,
            "fields": [
                {"name": "renamed_a", "canonical_type": "u32", "offset": 0, "size": 4},
                {"name": "renamed_b", "canonical_type": "u8", "offset": 4, "size": 1},
            ],
        }
        relocated = {
            **base,
            "fields": [
                {"name": "a", "canonical_type": "u32", "offset": 8, "size": 4},
                {"name": "b", "canonical_type": "u8", "offset": 12, "size": 1},
            ],
            "layout": {"size": 16, "alignment": 4, "alignment_source": "inferred"},
        }
        struct_base, layout_base = compute_hashes(base)
        struct_renamed, layout_renamed = compute_hashes(renamed)
        struct_relocated, layout_relocated = compute_hashes(relocated)
        self.assertEqual(struct_base, struct_renamed)
        self.assertEqual(layout_base, layout_renamed)
        self.assertEqual(struct_base, struct_relocated)
        self.assertNotEqual(layout_base, layout_relocated)

    def test_merge_prefers_complete_layout(self) -> None:
        complete = {
            "type_id": "type:test:1:linux-x86_64:typedef:foo",
            "kind": "typedef",
            "structural_sha256": "a" * 64,
            "layout_sha256": "b" * 64,
            "layout": {"size": 8, "alignment": 4, "alignment_source": "inferred"},
            "objects": ["a.o"],
            "associated_function_ids": [],
        }
        incomplete = {
            **complete,
            "layout_sha256": "c" * 64,
            "layout": {"size": 0, "alignment": 1, "alignment_source": "inferred"},
            "objects": ["b.o"],
        }
        merged, duplicates = build_typedb.merge_records([incomplete, complete])
        self.assertEqual(duplicates, 1)
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["layout"]["size"], 8)
        self.assertEqual(merged[0]["objects"], ["a.o", "b.o"])

        conflict = {
            **complete,
            "objects": ["c.o"],
            "layout_sha256": "d" * 64,
            "layout": {"size": 16, "alignment": 8, "alignment_source": "inferred"},
        }
        with self.assertRaisesRegex(ValueError, "conflicting layout"):
            build_typedb.merge_records([complete, conflict])


if __name__ == "__main__":
    unittest.main()
