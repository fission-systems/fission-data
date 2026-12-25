//! The TypeDB extractor. The cases of the Python extractor's tests
//! (`test_typedb.py`) are here under the same names without the `test_` prefix.
//!
//! `fixtures/typedb/shapes` holds the `readelf` dumps of its three C files,
//! compiled with `-g -O2 -fno-ident` in the pinned GCC 13.3.0 image, and
//! `fixtures/typedb/odd` a hand-written dump of cases a compiler rarely
//! writes. The expected files of both were written by the Python builder
//! (`build_typedb.py`), which the Rust builder replaced.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use fission_data::compile::Plan;
use fission_data::fpk::{inspect_bytes, sha256_hex};
use fission_data::json::parse;
use fission_data::schema;
use fission_data::text::load_json;
use fission_data::typedb::{
    build, compute_hashes, extract_object, merge_records, parse_dies, parse_file_table, ObjectStats,
};
use fission_data::value::Value;

use crate::support::{self, Entry, Fake};

const FILE_TABLE: &str = "
 The File Name Table (offset 0x34, lines 3, columns 2):
  Entry\tDir\tName
  0\t0\t(indirect line string, offset: 0x1): test.c
  1\t0\t(indirect line string, offset: 0x10): test.h

";

const INFO: &str = "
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
";

fn spec() -> Value {
    Value::table([
        ("id", Value::str("types/test/1/linux-x86_64-gcc-13.3.0/O2")),
        ("library", Value::str("test")),
        ("library_version", Value::str("1")),
        ("platform", Value::str("linux-x86_64")),
        ("compiler", Value::str("gcc")),
        ("compiler_version", Value::str("13.3.0")),
        ("optimization", Value::str("O2")),
        ("flags", Value::List(["-g", "-O2"].map(Value::str).to_vec())),
    ])
}

fn extract(info: &str, function_ids: &HashMap<String, Vec<String>>) -> (Vec<Value>, ObjectStats) {
    let library_files = BTreeSet::from(["test.c".to_owned(), "test.h".to_owned()]);
    extract_object(
        info,
        &parse_file_table(FILE_TABLE),
        "test.o",
        &spec(),
        &Value::str("MIT"),
        &library_files,
        function_ids,
    )
    .unwrap()
}

fn text<'a>(record: &'a Value, key: &str) -> &'a str {
    record.at(key).unwrap().as_str().unwrap()
}

fn record<'a>(records: &'a [Value], kind: &str, name: &str) -> &'a Value {
    records
        .iter()
        .find(|record| text(record, "kind") == kind && text(record, "qualified_name") == name)
        .unwrap_or_else(|| panic!("no {kind} {name}"))
}

fn value(json: &str) -> Value {
    parse(json).unwrap()
}

#[test]
fn extracts_synthetic_types_and_prototype() {
    let function_ids = HashMap::from([(
        "foo_func".to_owned(),
        vec!["function:test:1:linux-x86_64:test.o:foo_func".to_owned()],
    )]);
    let (records, stats) = extract(INFO, &function_ids);
    let byte = record(&records, "typedef", "Byte");
    assert_eq!(text(byte, "underlying_type_canonical"), "u8");
    let state = record(&records, "typedef", "state");
    assert_eq!(
        *state.at("enumerators").unwrap(),
        value(r#"[{"name":"FIRST","value":0},{"name":"SECOND","value":1}]"#)
    );
    let foo = record(&records, "struct", "foo");
    assert_eq!(
        *foo.at("layout").unwrap(),
        value(r#"{"size":16,"alignment":8,"alignment_source":"inferred"}"#)
    );
    let fields = foo.at("fields").unwrap().items().unwrap();
    assert_eq!(text(&fields[0], "type"), "Byte*");
    assert_eq!(text(&fields[0], "canonical_type"), "ptr(u8)");
    assert_eq!(text(&fields[1], "canonical_type"), "i32");
    let prototype = record(&records, "prototype", "foo_func");
    assert_eq!(text(prototype, "return_type"), "int");
    assert_eq!(text(prototype, "return_type_canonical"), "i32");
    let parameters = prototype.at("parameters").unwrap().items().unwrap();
    assert_eq!(text(&parameters[0], "canonical_type"), "ptr(u8)");
    assert_eq!(
        text(prototype.at("layout").unwrap(), "alignment_source"),
        "none"
    );
    assert_eq!(
        *prototype.at("associated_function_ids").unwrap(),
        value(r#"["function:test:1:linux-x86_64:test.o:foo_func"]"#)
    );
    let schema =
        load_json(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas/type.schema.json"))
            .unwrap();
    for record in &records {
        assert_eq!(
            schema::validate(record, &schema, "$").unwrap(),
            Vec::<String>::new(),
            "{}",
            text(record, "type_id")
        );
    }
    assert!(stats.named_types_emitted > 0);
}

#[test]
fn explicit_dwarf_alignment_is_marked() {
    let info = INFO.replace(
        "    <84>   DW_AT_decl_line   : 8\n",
        "    <84>   DW_AT_decl_line   : 8\n    <85>   DW_AT_alignment   : 16\n",
    );
    assert_ne!(info, INFO);
    let (records, _) = extract(&info, &HashMap::new());
    let layout = record(&records, "struct", "foo").at("layout").unwrap();
    assert_eq!(*layout.at("alignment").unwrap(), Value::Int(16));
    assert_eq!(text(layout, "alignment_source"), "dwarf");
}

#[test]
fn structural_hash_ignores_names_and_layout_but_layout_hash_does_not() {
    let base = |names: [&str; 2], offsets: [u8; 2], size: u8| {
        compute_hashes(&value(&format!(
            r#"{{"kind":"struct","fields":[
                {{"name":"{}","canonical_type":"u32","offset":{},"size":4}},
                {{"name":"{}","canonical_type":"u8","offset":{},"size":1}}],
                "enumerators":[],
                "layout":{{"size":{size},"alignment":4,"alignment_source":"inferred"}},
                "underlying_type_canonical":null,"return_type_canonical":null,
                "parameters":[],"variadic":false}}"#,
            names[0], offsets[0], names[1], offsets[1]
        )))
        .unwrap()
    };
    let original = base(["a", "b"], [0, 4], 8);
    let renamed = base(["renamed_a", "renamed_b"], [0, 4], 8);
    let relocated = base(["a", "b"], [8, 12], 16);
    assert_eq!(original, renamed);
    assert_eq!(original.0, relocated.0);
    assert_ne!(original.1, relocated.1);
}

fn typedef(objects: &str, layout_digit: char, size: u8, alignment: u8) -> Value {
    value(&format!(
        r#"{{"type_id":"type:test:1:linux-x86_64:typedef:foo","kind":"typedef",
            "structural_sha256":"{}","layout_sha256":"{}",
            "layout":{{"size":{size},"alignment":{alignment},"alignment_source":"inferred"}},
            "objects":["{objects}"],"associated_function_ids":[]}}"#,
        "a".repeat(64),
        String::from(layout_digit).repeat(64),
    ))
}

#[test]
fn merge_prefers_complete_layout() {
    let complete = typedef("a.o", 'b', 8, 4);
    let incomplete = typedef("b.o", 'c', 0, 1);
    let (merged, duplicates) = merge_records(vec![incomplete, complete.clone()]).unwrap();
    assert_eq!(duplicates, 1);
    assert_eq!(merged.len(), 1);
    assert_eq!(
        *merged[0].at("layout").unwrap().at("size").unwrap(),
        Value::Int(8)
    );
    assert_eq!(*merged[0].at("objects").unwrap(), value(r#"["a.o","b.o"]"#));

    let error = merge_records(vec![complete.clone(), typedef("c.o", 'd', 16, 8)]).unwrap_err();
    assert_eq!(
        error.to_string(),
        "conflicting layout for type:test:1:linux-x86_64:typedef:foo in ['a.o'] vs ['c.o']"
    );

    let mut other = typedef("c.o", 'b', 8, 4);
    other
        .as_map_mut()
        .unwrap()
        .insert("structural_sha256".to_owned(), Value::str("e".repeat(64)));
    let error = merge_records(vec![complete, other]).unwrap_err();
    assert_eq!(
        error.to_string(),
        "conflicting definitions for type:test:1:linux-x86_64:typedef:foo in ['a.o'] vs ['c.o']"
    );
}

#[test]
fn dies_are_grouped_by_unit_and_unknown_tags_join_the_die_before() {
    let groups = parse_dies(
        " <0><c>: Abbrev Number: 1 (DW_TAG_compile_unit)\n\
         \x20   <d>   DW_AT_name        : a.c\n\
         \x20<1><10>: Abbrev Number: 2 (DW_TAG_member)\n\
         \x20   <11>   DW_AT_data_member_location: 4\n\
         \x20<1><20>: Abbrev Number: 3 (DW_TAG_GNU_call_site)\n\
         \x20   <21>   DW_AT_data_member_location: 8\n\
         \x20   <22>   DW_AT_GNU_vector  : 1\n\
         \x20<1><30>: Abbrev Number: 0\n\
         \x20<0><40>: Abbrev Number: 1 (DW_TAG_compile_unit)\n\
         \x20   <41>   DW_AT_name        :   b.c  \n",
    );
    assert_eq!(groups.len(), 2);
    let summary: Vec<(usize, u64, &str)> = groups[0]
        .iter()
        .map(|die| (die.depth, die.offset, die.tag.as_str()))
        .collect();
    assert_eq!(
        summary,
        [(0, 0xc, "DW_TAG_compile_unit"), (1, 0x10, "DW_TAG_member")]
    );
    // The call site is not read, so its attributes overwrite the member's.
    assert_eq!(groups[0][1].attrs["DW_AT_data_member_location"], "8");
    assert!(!groups[0][1].attrs.contains_key("DW_AT_GNU_vector"));
    assert_eq!(groups[1][0].attrs["DW_AT_name"], "b.c");
}

#[test]
fn the_file_table_keeps_base_names_until_its_blank_line() {
    let dump = fs::read_to_string(fixture("odd/odd.rawline.txt")).unwrap();
    let files = parse_file_table(&dump);
    let expected = [(0, "odd.c"), (1, "odd.h"), (2, "stdio.h"), (3, "other.h")];
    assert_eq!(
        files,
        expected
            .map(|(index, name)| (index, name.to_owned()))
            .into()
    );
}

/// DWARF 4 tables have a time and a size column, which the pattern takes into
/// the name, so that no file of a library matches.
#[test]
fn a_dwarf_4_file_table_keeps_its_columns_in_the_names() {
    let files = parse_file_table(
        " The File Name Table (offset 0x2c):\n\
         \x20 Entry\tDir\tTime\tSize\tName\n\
         \x20 1\t0\t0\t0\tshapes.c\n\n",
    );
    assert_eq!(files[&1], "0\t0\tshapes.c");
}

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn fixture(name: &str) -> PathBuf {
    repository().join("fixtures/typedb").join(name)
}

/// A dataset of `fixtures/typedb/<case>` built by the whole stage with the
/// toolchain faked: `readelf` answers with the committed dumps.
struct Case {
    name: &'static str,
    library: &'static str,
    objects: &'static [&'static str],
    sources: &'static [&'static str],
}

const SHAPES: Case = Case {
    name: "shapes",
    library: "shapes",
    objects: &["other.o", "shapes.o"],
    sources: &["other.c", "shapes.c", "shapes.h"],
};

const ODD: Case = Case {
    name: "odd",
    library: "odd",
    objects: &["odd.o"],
    sources: &["odd.c", "odd.h", "odd2.c"],
};

struct Built {
    out: tempfile::TempDir,
    fake: Fake,
    report: Vec<String>,
    result: fission_data::error::Result<()>,
}

impl Built {
    fn read(&self, name: &str) -> Vec<u8> {
        fs::read(self.out.path().join("out").join(name)).unwrap()
    }
}

fn build_case(case: &Case, with_functions: bool) -> Built {
    let data = support::archive(&[
        Entry::Directory("pkg-1.0/"),
        Entry::File("pkg-1.0/configure", b"#!/bin/sh\n"),
    ]);
    let inputs = support::inputs(&data);
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("catalog")).unwrap();
    fs::write(
        root.path().join("catalog/provenance.toml"),
        "[[provenance]]\nid = \"pkg-1.0\"\nlicense = \"Apache-2.0\"\n",
    )
    .unwrap();
    let out = tempfile::tempdir().unwrap();
    if with_functions {
        let dataset = out.path().join("databases/functions").join(case.library);
        fs::create_dir_all(&dataset).unwrap();
        fs::copy(
            fixture(case.name).join("functions.jsonl"),
            dataset.join("functions.jsonl"),
        )
        .unwrap();
    }

    let objects: Vec<(&str, Vec<u8>)> = case
        .objects
        .iter()
        .map(|name| (*name, b"object".to_vec()))
        .collect();
    let mut fake = Fake::new(&objects);
    fake.files = case.sources.iter().map(|name| (*name).to_owned()).collect();
    for object in case.objects {
        let stem = object.strip_suffix(".o").unwrap();
        for kind in ["info", "rawline"] {
            let dump =
                fs::read_to_string(fixture(case.name).join(format!("{stem}.{kind}.txt"))).unwrap();
            fake.dumps.insert(((*object).to_owned(), kind), dump);
        }
    }

    let mut spec = spec();
    for (key, value) in [
        (
            "id",
            format!("types/{}/1.0/linux-x86_64-gcc-13.3.0/O2", case.library),
        ),
        ("source", "pkg-1.0".to_owned()),
        ("function_dataset", format!("functions/{}", case.library)),
        ("library", case.library.to_owned()),
        ("library_version", "1.0".to_owned()),
        ("jsonl", "out/types.jsonl".to_owned()),
        ("fpk", "out/types.fpk".to_owned()),
    ] {
        spec.as_map_mut()
            .unwrap()
            .insert(key.to_owned(), Value::Str(value));
    }
    spec.as_map_mut().unwrap().insert(
        "flags".to_owned(),
        Value::List(["-g", "-O2", "-fno-ident"].map(Value::str).to_vec()),
    );
    let plan = Plan {
        image: "example.invalid/gcc@sha256:0000".to_owned(),
        platform: "linux/amd64".to_owned(),
        builds: vec![(spec, support::source(&data))],
    };
    let mut report = Vec::new();
    let result = build(
        root.path(),
        &plan,
        inputs.path(),
        out.path(),
        &fake,
        &mut |line| report.push(line.to_owned()),
    );
    Built {
        out,
        fake,
        report,
        result,
    }
}

/// Compares the three files with those the Python builder wrote.
fn matches_python(case: &Case, built: &Built, fpk_sha256: &str) {
    for name in ["types.jsonl", "types.stats.json"] {
        let expected = fs::read(fixture(case.name).join(name)).unwrap();
        assert!(
            built.read(name) == expected,
            "{name} differs:\n{}",
            String::from_utf8_lossy(&built.read(name))
        );
    }
    let fpk = built.read("types.fpk");
    assert_eq!(sha256_hex(&fpk), fpk_sha256);
    assert_eq!(inspect_bytes(&fpk).unwrap().kind, 21);
}

#[test]
fn a_compiled_library_builds_the_files_of_the_python_builder() {
    let built = build_case(&SHAPES, true);
    built.result.as_ref().unwrap();
    matches_python(
        &SHAPES,
        &built,
        "1653210dc86c7944585adfc73a394c122bc3d06e20c8f599fd60e9e47313266b",
    );
    assert_eq!(
        built.report,
        [
            "types/shapes/1.0/linux-x86_64-gcc-13.3.0/O2: 34 types, jsonl=38364 bytes, \
          fpk=5299 bytes, merged_duplicates=9"
        ]
    );
    let programs = built.fake.programs();
    assert_eq!(
        programs,
        [
            "tar",
            "gcc",
            "./configure",
            "make",
            "ar",
            "readelf",
            "readelf",
            "readelf",
            "readelf"
        ]
    );
    let calls = built.fake.calls.borrow();
    assert_eq!(
        calls[5].command,
        [
            "readelf",
            "--debug-dump=info",
            "/tmp/functiondb-build/pkg-1.0/other.o"
        ]
    );
    assert_eq!(calls[5].cwd, "/tmp/functiondb-build/pkg-1.0");
}

#[test]
fn rare_dwarf_forms_build_the_files_of_the_python_builder() {
    let built = build_case(&ODD, true);
    built.result.as_ref().unwrap();
    matches_python(
        &ODD,
        &built,
        "b0fa0b347c972be0ece971d0d02aef28321c7bd043f9548d8d0e11706e489083",
    );
}

#[test]
fn a_type_build_needs_the_function_records_first() {
    let built = build_case(&ODD, false);
    let error = built.result.unwrap_err();
    assert_eq!(
        error.to_string(),
        format!(
            "missing FunctionDB JSONL {}; build FunctionDB first",
            built
                .out
                .path()
                .join("databases/functions/odd/functions.jsonl")
                .display()
        )
    );
    assert!(!built.out.path().join("out").exists());
}
