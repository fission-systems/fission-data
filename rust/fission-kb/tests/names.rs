//! Names-only images built from COFF libraries (`fission_kb::names`).

#![cfg(feature = "writer")]

use std::collections::BTreeSet;

use fission_kb::fpk3::reader::Fpk3Reader;
use fission_kb::fpk3::reader::OpenOptions;
use fission_kb::names::coff::read_library;
use fission_kb::names::{build, windows_x64_target, Built, Input};
use fission_kb::resolver::{FunctionMatch, KnowledgeResolver};
use fission_kb::target::ConsumerContext;

const AMD64: u16 = 0x8664;
const I386: u16 = 0x14c;
/// `IMAGE_REL_AMD64_REL32`.
const REL32: u16 = 4;
const EXTERNAL: u8 = 2;
const STATIC: u8 = 3;

struct Function {
    name: &'static str,
    storage: u8,
    code: Vec<u8>,
    relocations: Vec<(u32, u16)>,
}

fn function(name: &'static str, code: Vec<u8>) -> Function {
    Function {
        name,
        storage: EXTERNAL,
        code,
        relocations: Vec::new(),
    }
}

/// Deterministic code bytes that do not end in padding.
fn code(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|index| seed.wrapping_add((index as u8).wrapping_mul(7)) % 0xc0)
        .collect()
}

/// A COFF object with every function in one code section, 16-byte aligned and
/// padded with `int3`.
fn object(machine: u16, functions: &[Function]) -> Vec<u8> {
    let mut text = Vec::new();
    let mut symbols = Vec::new();
    let mut relocations = Vec::new();
    let mut strings = vec![0_u8; 4];
    for item in functions {
        while text.len() % 16 != 0 {
            text.push(0xcc);
        }
        let start = text.len() as u32;
        text.extend_from_slice(&item.code);
        for (offset, kind) in &item.relocations {
            relocations.extend_from_slice(&(start + offset).to_le_bytes());
            relocations.extend_from_slice(&0_u32.to_le_bytes());
            relocations.extend_from_slice(&kind.to_le_bytes());
        }
        if item.name.len() <= 8 {
            let mut short = [0_u8; 8];
            short[..item.name.len()].copy_from_slice(item.name.as_bytes());
            symbols.extend_from_slice(&short);
        } else {
            symbols.extend_from_slice(&0_u32.to_le_bytes());
            symbols.extend_from_slice(&(strings.len() as u32).to_le_bytes());
            strings.extend_from_slice(item.name.as_bytes());
            strings.push(0);
        }
        symbols.extend_from_slice(&start.to_le_bytes());
        symbols.extend_from_slice(&1_i16.to_le_bytes());
        symbols.extend_from_slice(&0x20_u16.to_le_bytes()); // function
        symbols.extend_from_slice(&[item.storage, 0]);
    }
    while text.len() % 16 != 0 {
        text.push(0xcc);
    }
    let strings_len = strings.len() as u32;
    strings[..4].copy_from_slice(&strings_len.to_le_bytes());

    let raw = 20 + 40;
    let relocations_at = raw + text.len();
    let symbols_at = relocations_at + relocations.len();
    let mut out = Vec::new();
    out.extend_from_slice(&machine.to_le_bytes());
    out.extend_from_slice(&1_u16.to_le_bytes()); // sections
    out.extend_from_slice(&0_u32.to_le_bytes()); // time
    out.extend_from_slice(&(symbols_at as u32).to_le_bytes());
    out.extend_from_slice(&(functions.len() as u32).to_le_bytes());
    out.extend_from_slice(&[0; 4]); // optional header size, characteristics
    out.extend_from_slice(b".text\0\0\0");
    out.extend_from_slice(&[0; 8]); // virtual size and address
    out.extend_from_slice(&(text.len() as u32).to_le_bytes());
    out.extend_from_slice(&(raw as u32).to_le_bytes());
    out.extend_from_slice(&(relocations_at as u32).to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes()); // line numbers
    out.extend_from_slice(&((relocations.len() / 10) as u16).to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0x6000_0020_u32.to_le_bytes()); // code, execute, read
    out.extend_from_slice(&text);
    out.extend_from_slice(&relocations);
    out.extend_from_slice(&symbols);
    out.extend_from_slice(&strings);
    out
}

fn archive(members: &[Vec<u8>]) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    for (index, member) in members.iter().enumerate() {
        let name = format!("m{index}.obj/");
        let header = format!(
            "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            0,
            0,
            0,
            644,
            member.len()
        );
        assert_eq!(header.len(), 60);
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(member);
        if member.len() % 2 == 1 {
            out.push(b'\n');
        }
    }
    out
}

fn input(data: Vec<u8>) -> Input {
    Input {
        library: "testcrt".into(),
        version: "1.0".into(),
        file: "testcrt.lib".into(),
        data,
    }
}

fn built(functions: &[Function]) -> Built {
    build(&[input(archive(&[object(AMD64, functions)]))]).unwrap()
}

/// Open the image with full validation, as Fission does without a pinned root.
fn resolver(built: &Built) -> KnowledgeResolver {
    KnowledgeResolver::from_fpk3(
        Fpk3Reader::from_bytes(built.image.clone(), &OpenOptions::default()).unwrap(),
    )
}

fn identify(resolver: &KnowledgeResolver, bytes: &[u8]) -> Vec<FunctionMatch> {
    let context = ConsumerContext::new("c", windows_x64_target());
    resolver.identify_function_bytes(bytes, &context).unwrap()
}

fn usable_names(resolver: &KnowledgeResolver, bytes: &[u8]) -> BTreeSet<String> {
    identify(resolver, bytes)
        .into_iter()
        .filter(FunctionMatch::is_analysis_usable)
        .filter_map(|found| found.symbol_name)
        .collect()
}

#[test]
fn reads_functions_between_symbols_and_drops_padding() {
    let mut first = function("memcpy_like", code(1, 40));
    first.relocations = vec![(8, REL32)];
    let mut second = function("helper", code(2, 36));
    second.storage = STATIC;
    let library = read_library(&archive(&[object(AMD64, &[first, second])])).unwrap();

    let found = &library.functions;
    assert_eq!(found.len(), 2);
    assert_eq!(found[0].name, "memcpy_like");
    assert!(found[0].global);
    assert_eq!((found[0].address, found[0].code.len()), (0, 40));
    assert_eq!(found[0].relocations.len(), 1);
    assert_eq!(found[0].relocations[0].offset, 8);
    assert_eq!(found[0].relocations[0].width, 4);
    assert_eq!(found[0].relocations[0].kind, REL32);
    assert_eq!(found[1].name, "helper");
    assert!(!found[1].global);
    assert_eq!((found[1].address, found[1].code.len()), (48, 36));
    assert_eq!(found[0].member, "m0.obj#0");
}

#[test]
fn counts_members_that_are_not_x64_objects() {
    let mut import = vec![0, 0, 0xff, 0xff, 0, 0];
    import.extend_from_slice(&AMD64.to_le_bytes());
    import.extend_from_slice(&[0; 12]);
    import.extend_from_slice(b"f\0k.dll\0");
    let other = object(I386, &[function("f", code(3, 40))]);
    let library = read_library(&archive(&[import, other])).unwrap();

    assert!(library.functions.is_empty());
    assert_eq!(library.skipped.get("import"), Some(&1));
    assert_eq!(library.skipped.get("other_machine"), Some(&1));
}

/// Archive members are only 2-byte aligned.
#[test]
fn reads_a_member_at_any_even_offset() {
    let short = b"xx".to_vec();
    let library = read_library(&archive(&[
        short,
        object(AMD64, &[function("f", code(1, 40))]),
    ]))
    .unwrap();

    assert_eq!(library.functions.len(), 1, "{:?}", library.skipped);
}

#[test]
fn rejects_data_that_is_not_an_archive() {
    assert!(read_library(b"MZ not a library").is_err());
}

#[test]
fn identifies_a_library_function_in_linked_bytes() {
    let original = code(1, 40);
    let mut item = function("memcpy_like", original.clone());
    item.relocations = vec![(8, REL32)];
    let built = built(&[item]);
    let resolver = resolver(&built);
    let mut linked = original;
    linked[8..12].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);

    let found = identify(&resolver, &linked);

    assert_eq!(found.len(), 1);
    assert_eq!(found[0].symbol_name.as_deref(), Some("memcpy_like"));
    assert_eq!(found[0].trust.verification, "tested");
    assert_eq!(found[0].trust.consumer_policy, "hint");
    assert_eq!(built.report.functions, 1);
    assert_eq!(built.report.usable, 1);
}

#[test]
fn a_c_plus_plus_consumer_is_served_too() {
    let original = code(4, 40);
    let built = built(&[function("?f@@YAXXZ", original.clone())]);
    let context = ConsumerContext::new("cpp", windows_x64_target());

    let found = resolver(&built)
        .identify_function_bytes(&original, &context)
        .unwrap();

    assert_eq!(found.len(), 1);
    assert!(found[0].is_analysis_usable());
}

/// MinGW C++ libraries and Rust standard libraries go into Windows images too:
/// their names are tagged as what they are, and Rust programs are served.
#[test]
fn tags_the_names_of_mingw_and_rust_libraries() {
    let symbols = [
        ("copy_bytes", "c", "c-plain"),
        ("?f@@YAXXZ", "cpp", "msvc"),
        ("_ZN3foo3barEv", "cpp", "itanium"),
        (
            "_ZN3std2io5stdio6_print17h0123456789abcdefE",
            "rust",
            "rust-legacy",
        ),
        ("_RNvC7mycrate4main", "rust", "rust-v0"),
    ];
    let functions: Vec<Function> = symbols
        .iter()
        .enumerate()
        .map(|(index, (name, ..))| function(name, code(index as u8 * 9 + 1, 40)))
        .collect();
    let built = built(&functions);
    let resolver = resolver(&built);

    for (name, language, scheme) in symbols {
        let symbol = built
            .records
            .iter()
            .find(|record| record["payload"]["canonical_name"] == name)
            .unwrap_or_else(|| panic!("no symbol {name}"));
        assert_eq!(symbol["language"], language, "{name}");
        assert_eq!(symbol["payload"]["scheme"], scheme, "{name}");
    }
    // Whatever the program is written in, its libraries are linked into it.
    for language in ["c", "cpp", "rust"] {
        let context = ConsumerContext::new(language, windows_x64_target());
        let found = resolver
            .identify_function_bytes(&code(1, 40), &context)
            .unwrap();
        assert!(
            found.iter().any(FunctionMatch::is_analysis_usable),
            "{language}"
        );
    }
}

#[test]
fn identical_code_under_two_names_is_not_usable() {
    let built = built(&[
        function("first", code(5, 40)),
        function("second", code(5, 40)),
    ]);
    let resolver = resolver(&built);

    assert_eq!(identify(&resolver, &code(5, 40)).len(), 2);
    assert!(usable_names(&resolver, &code(5, 40)).is_empty());
    assert_eq!(built.report.usable, 0);
    assert_eq!(built.report.confusable, 2);
}

/// `masked` ignores bytes 8..12, so it also matches `plain`. If only `plain`
/// were blocked, its bytes would be identified as `masked`.
#[test]
fn a_mask_that_matches_another_function_blocks_both() {
    let mut relocated = code(6, 40);
    relocated[8..12].fill(0);
    let mut plain = relocated.clone();
    plain[8..12].copy_from_slice(&[1, 2, 3, 4]);
    let mut masked = function("masked", relocated.clone());
    masked.relocations = vec![(8, REL32)];
    let built = built(&[masked, function("plain", plain.clone())]);
    let resolver = resolver(&built);

    assert!(usable_names(&resolver, &plain).is_empty());
    assert!(usable_names(&resolver, &relocated).is_empty());
    assert_eq!(built.report.confusable, 2);
}

#[test]
fn leaves_out_functions_with_too_little_code() {
    let built = built(&[function("tiny", code(7, 6)), function("big", code(8, 40))]);

    assert_eq!(built.report.functions, 2);
    assert_eq!(built.report.identifiable, 1);
    assert!(identify(&resolver(&built), &code(7, 6)).is_empty());
    let text = serde_json::to_string(&built.records).unwrap();
    assert!(!text.contains("tiny"));
}

/// Objects of link-time code generation hold no code. They start as import
/// entries do, with a header that names no machine.
#[test]
fn a_library_of_link_time_code_generation_holds_no_coff_to_read() {
    let mut anonymous = vec![0, 0, 0xff, 0xff, 1, 0];
    anonymous.resize(64, 0);

    let message = build(&[input(archive(&[anonymous]))])
        .err()
        .expect("nothing to identify")
        .to_string();

    assert!(message.contains("not_coff: 1"), "{message}");
}

#[test]
fn identifiers_follow_the_python_identity_rules() {
    let built = built(&[
        function("memcpy_like", code(1, 40)),
        function("?f@@YAXXZ", code(4, 40)),
    ]);
    let ids: BTreeSet<&str> = built
        .records
        .iter()
        .filter_map(|record| record["entity_id"].as_str())
        .collect();

    // Computed with the Python identity rules that `identity` replaced.
    for id in [
        "symbol:testcrt:1.0:c-plain:sha256:3929d627df34a4b6363ad61527384f8fcc5cd52f9032d3d77184016a3c0257d4",
        "fndef:testcrt:1.0:c:sha256:5928f9eb693f786a880399e470f8577ae1a127b11eaeed06e023bbc9fd78802e",
        "fninst:testcrt:1.0:c:sha256:9fba9a70ca81fdc5f5a6cbdd2781a9e8f76b1b091a63b873cce5b0fcb75d2bde",
        "symbol:testcrt:1.0:msvc:sha256:f368f6e7484c300357c45f38616fde263f31b316fa60c35ee71362304e7bb0b5",
        "fndef:testcrt:1.0:cpp:sha256:e61ae16dddb1fd4d80a6a209a417e6d2fc4b613d7c4009afda96fd5df18bfc49",
        "fninst:testcrt:1.0:cpp:sha256:38f1afaf0588f3e9bd2e646a8137d5d894585815609cfa406a435b2e6b905436",
        "library:native:testcrt:1.0",
    ] {
        assert!(ids.contains(id), "missing {id}");
    }
}

#[test]
fn the_same_inputs_give_the_same_image() {
    let functions = || [function("memcpy_like", code(1, 40))];

    assert_eq!(
        built(&functions()).root_sha256,
        built(&functions()).root_sha256
    );
}

#[test]
fn refuses_a_library_name_that_would_break_identifiers() {
    let mut bad = input(archive(&[object(AMD64, &[function("f", code(1, 40))])]));
    bad.library = "a:b".into();

    assert!(build(&[bad]).is_err());
}

#[test]
fn the_command_writes_an_image_with_its_records() {
    let directory = std::env::temp_dir().join(format!("fkb-names-test-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let library = directory.join("testcrt.lib");
    let image = directory.join("names.fpk3");
    let members = [object(AMD64, &[function("memcpy_like", code(1, 40))])];
    std::fs::write(&library, archive(&members)).unwrap();
    let argument = format!("testcrt@1.0={}", library.display());

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_fpk3"))
        .args(["names", "--output"])
        .arg(&image)
        .arg(argument)
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["usable"], 1);
    let root = report["root_sha256"].as_str().unwrap();
    let options = OpenOptions::with_expected_root_hex(root).unwrap();
    KnowledgeResolver::open_fpk3(&image, &options).unwrap();
    for sidecar in ["names.fpk3.records.jsonl", "names.fpk3.provenance.jsonl"] {
        let text = std::fs::read_to_string(directory.join(sidecar)).unwrap();
        assert!(text.lines().count() > 0, "{sidecar} is empty");
    }
    std::fs::remove_dir_all(&directory).unwrap();
}
