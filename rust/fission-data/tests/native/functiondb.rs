//! The FunctionDB extractor. The cases of the Python extractor's tests
//! (`test_elf_extractor.py`) are here under the same names without the `test_`
//! prefix.

use std::fs;
use std::path::Path;

use fission_data::compile::plan;
use fission_data::fpk::{inspect_bytes, pack_records, sha256_hex};
use fission_data::functiondb::{
    build, extract, normalized_code_sample, resolve_sources, Fixup, Function, Omission,
};
use fission_data::json::{canonical, indented, parse};
use fission_data::schema;
use fission_data::text::load_json;

use crate::support::{self, Elf, Entry, Fake, NamedSym, SectionSpec, Sections};

fn zeroed(code: &[u8], ranges: &[std::ops::Range<usize>]) -> String {
    let mut normalized = code.to_vec();
    for range in ranges {
        normalized[range.clone()].fill(0);
    }
    sha256_hex(&normalized)
}

fn omission(symbol: &str, reason: &'static str) -> Omission {
    Omission {
        object: "sample.o".to_owned(),
        symbol: symbol.to_owned(),
        reason,
    }
}

#[test]
fn extracts_functions_relocations_and_omission_stats() {
    let text: Vec<u8> = (1..25).collect();
    let data = Elf {
        text: &text,
        symbols: &[
            ("func_a", 2, 1, 1, 0, 8),
            ("zero_fn", 2, 0, 1, 8, 0),
            ("data_sym", 1, 1, 1, 8, 4),
            ("undef_fn", 2, 1, 0, 0, 4),
            ("", 2, 0, 1, 8, 0),
            ("func_b", 2, 2, 1, 16, 4),
        ],
        relocations: &[
            (2, 4, "func_b", -4),
            (18, 2, "func_a", -4),
            (100, 4, "func_a", -4),
        ],
        ..Elf::default()
    }
    .build();
    let (functions, stats) = extract(&data, "sample.o").unwrap();
    let names: Vec<&str> = functions.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["func_a", "func_b"]);
    assert_eq!(functions[0].binding, "global");
    assert_eq!(functions[1].binding, "weak");
    assert_eq!((functions[0].address, functions[0].size), (0, 8));
    let fixup = |kind| Fixup {
        offset: 2,
        kind,
        width: 4,
    };
    assert_eq!(functions[0].relocations, [fixup(4)]);
    assert_eq!(functions[1].relocations, [fixup(2)]);
    assert_eq!(functions[0].code_sha256, sha256_hex(&text[..8]));
    let range = 2..6;
    assert_eq!(
        functions[0].normalized_code_sha256,
        zeroed(&text[..8], std::slice::from_ref(&range))
    );
    assert_ne!(
        functions[0].code_sha256,
        functions[0].normalized_code_sha256
    );
    assert_eq!(stats.function_symbols_total, 5);
    assert_eq!(stats.named_function_symbols, 4);
    assert_eq!(stats.unnamed_function_symbols, 1);
    assert_eq!(stats.functions_emitted, 2);
    assert_eq!(stats.functions_global, 1);
    assert_eq!(stats.functions_weak, 1);
    assert_eq!(stats.functions_local, 0);
    assert_eq!(stats.skipped_non_text, 1);
    assert_eq!(stats.skipped_zero_size, 1);
    assert_eq!(stats.relocations_total, 3);
    assert_eq!(stats.relocations_in_functions, 2);
    assert_eq!(stats.covered_bytes, 12);
    assert_eq!(stats.text_bytes, text.len() as u64);
    assert_eq!(
        stats.omissions,
        [
            omission("", "unnamed"),
            omission("undef_fn", "non_text"),
            omission("zero_fn", "zero_size"),
        ]
    );
}

#[test]
fn masks_relocation_by_type_width() {
    let text = [0xaa; 16];
    let data = Elf {
        text: &text,
        symbols: &[("f", 2, 1, 1, 0, 16)],
        relocations: &[(3, 1, "f", 0), (12, 14, "f", 0)],
        ..Elf::default()
    }
    .build();
    let (functions, stats) = extract(&data, "mask.o").unwrap();
    assert_eq!(functions.len(), 1);
    assert_eq!(
        functions[0].normalized_code_sha256,
        zeroed(&text, &[3..11, 12..13])
    );
    assert_eq!(stats.relocations_total, 2);
}

/// Every width of the table, one function each, and a relocation that is cut
/// at the end of its function.
#[test]
fn each_relocation_type_has_its_width() {
    for (kind, width) in [
        (1, 8),
        (2, 4),
        (3, 4),
        (4, 4),
        (9, 4),
        (10, 4),
        (11, 4),
        (12, 2),
        (13, 2),
        (14, 1),
        (15, 1),
        (24, 8),
        (41, 4),
        (42, 4),
    ] {
        let data = Elf {
            text: &[0xaa; 12],
            symbols: &[("f", 2, 1, 1, 0, 12)],
            relocations: &[(0, kind, "f", 0), (11, kind, "f", 0)],
            ..Elf::default()
        }
        .build();
        let function = &extract(&data, "w.o").unwrap().0[0];
        let widths: Vec<u64> = function.relocations.iter().map(|f| f.width).collect();
        assert_eq!(widths, [width, width], "type {kind}");
        let width = usize::try_from(width).unwrap();
        assert_eq!(
            function.normalized_code_sha256,
            zeroed(&[0xaa; 12], &[0..width, 11..12]),
            "type {kind}"
        );
    }
}

#[test]
fn code_sample_skips_relocated_bytes() {
    let code: Vec<u8> = (0..16).collect();
    // Twelve bytes are left: 0-3 and 8-15. Eight evenly spaced ones.
    assert_eq!(normalized_code_sample(&code, &[(4, 8)]), "000203090a0c0d0f");
    // Overlapping and touching ranges are one.
    assert_eq!(
        normalized_code_sample(&code, &[(6, 8), (4, 7), (4, 6)]),
        normalized_code_sample(&code, &[(4, 8)])
    );
}

#[test]
fn code_sample_of_a_short_function_ends_in_zeros() {
    let code = [0xe9, 1, 2, 3, 4];
    assert_eq!(
        normalized_code_sample(&code, &[(1, 5)]),
        format!("e9{}", "00".repeat(7))
    );
    assert_eq!(
        normalized_code_sample(&code, &[]),
        format!("e901020304{}", "00".repeat(3))
    );
}

#[test]
fn code_sample_does_not_depend_on_the_linker() {
    let text: Vec<u8> = (1..33).collect();
    let mut linked = text.clone();
    linked[8..12].fill(0xff);
    let samples = [&text, &linked].map(|body| {
        let data = Elf {
            text: body,
            symbols: &[("f", 2, 1, 1, 0, 32), ("g", 0, 1, 0, 0, 0)],
            relocations: &[(8, 4, "g", -4)],
            ..Elf::default()
        }
        .build();
        extract(&data, "x.o").unwrap().0[0]
            .normalized_code_sample
            .clone()
    });
    assert_eq!(samples[0], samples[1]);
    assert_eq!(samples[0], normalized_code_sample(&text, &[(8, 12)]));
}

#[test]
fn missing_text_section_returns_empty_stats() {
    // Such an object needs no symbol table either.
    for symtab in [true, false] {
        let data = Elf {
            text_section: false,
            symtab,
            ..Elf::default()
        }
        .build();
        let (functions, stats) = extract(&data, "empty.o").unwrap();
        assert!(functions.is_empty());
        assert_eq!(stats.functions_emitted, 0);
        assert_eq!(stats.text_bytes, 0);
        assert_eq!(stats.object, "empty.o");
    }
}

#[test]
fn rejects_non_elf_non_little_endian_and_non_x86_64() {
    let rejection = |data: &[u8]| extract(data, "bad.o").unwrap_err().to_string();
    let expected = "bad.o: expected ELF64 little-endian";
    assert_eq!(rejection(b"not an elf"), expected);
    for (class, data) in [(1, 1), (2, 2)] {
        let elf = Elf {
            text: &[0x90],
            class,
            data,
            ..Elf::default()
        };
        assert_eq!(rejection(&elf.build()), expected);
    }
    let arm = Elf {
        text: &[0x90],
        machine: 183,
        ..Elf::default()
    };
    assert_eq!(rejection(&arm.build()), "bad.o: not x86_64 (e_machine=183)");
}

#[test]
fn rejects_missing_symtab() {
    let data = Elf {
        text: &[0x90],
        symtab: false,
        ..Elf::default()
    }
    .build();
    assert_eq!(
        extract(&data, "bad.o").unwrap_err().to_string(),
        "bad.o: missing .symtab"
    );
}

#[test]
fn rejects_function_extending_past_text() {
    for (value, size) in [(4, 8), (u64::MAX, 2)] {
        let data = Elf {
            text: &[0x90; 8],
            symbols: &[("too_big", 2, 1, 1, value, size)],
            ..Elf::default()
        }
        .build();
        assert_eq!(
            extract(&data, "bad.o").unwrap_err().to_string(),
            "bad.o:too_big extends past .text"
        );
    }
}

fn at(address: u64, name: &str) -> Function {
    Function {
        name: name.to_owned(),
        binding: "global".to_owned(),
        section: 1,
        address,
        size: 1,
        code_sha256: String::new(),
        normalized_code_sha256: String::new(),
        normalized_code_sample: String::new(),
        relocations: Vec::new(),
    }
}

#[test]
fn resolve_sources_normalizes_paths_and_parses_discriminator() {
    let functions = [at(0x10, "fn_a"), at(0x20, "fn_b")];
    let output = "fn_a\n/tmp/src/foo.c:12\nfn_b\n/outside/bar.h:99 (discriminator 2)\n";
    let resolved = resolve_sources(output, "/tmp/src/obj.o", &functions, "/tmp/src").unwrap();
    assert_eq!(resolved[&0x10], ("foo.c".to_owned(), 12));
    assert_eq!(resolved[&0x20], ("bar.h".to_owned(), 99));
}

#[test]
fn paths_outside_the_source_tree_are_reduced_to_the_file_name() {
    for (location, file) in [
        ("/usr/include/string.h:1", "string.h"),
        ("/tmp/srcx/a.c:1", "a.c"),
        ("/tmp/src/sub/a.c:1", "sub/a.c"),
        ("??:0", "??"),
        ("relative/b.c:1", "b.c"),
        ("/dir/.:1", "dir"),
        ("/:1", ""),
    ] {
        let functions = [at(0, "f")];
        let output = format!("f\n{location}\n");
        let resolved = resolve_sources(&output, "o", &functions, "/tmp/src").unwrap();
        assert_eq!(resolved[&0].0, file, "{location}");
    }
}

#[test]
fn addr2line_output_that_does_not_fit_the_functions_is_rejected() {
    let functions = [at(0, "f")];
    let resolve = |output: &str| resolve_sources(output, "/s/o.o", &functions, "/s").unwrap_err();
    assert_eq!(
        resolve("f\n").to_string(),
        "addr2line returned 1 lines for 1 functions"
    );
    assert_eq!(
        resolve("warning\nf\n/s/a.c:1\n").to_string(),
        "addr2line returned 3 lines for 1 functions"
    );
    for location in ["??:?", "a.c", "a.c:1x", "a.c:99999999999999999999999"] {
        assert_eq!(
            resolve(&format!("f\n{location}\n")).to_string(),
            format!("/s/o.o:f: cannot parse addr2line output '{location}'")
        );
    }
}

const TARGET: &str = r#"schema_version = 1

[[target]]
id = "x86_64-linux"
platform = "linux-x86_64"
container_platform = "linux/amd64"
triples = ["x86_64-linux-gnu", "x86_64-unknown-linux-gnu"]
architecture = "x86_64"
os = "linux"
abi = "sysv"
endianness = "little"
pointer_bits = 64
"#;

const LIBRARY: &str = r#"
[[library]]
name = "pkg"
version = "1.0"
language = "c"
source = "pkg-1.0"
datasets = ["functions"]
toolchains = ["gcc-13.3.0"]
targets = ["x86_64-linux"]
optimizations = ["O2"]
flags = ["-g", "-O2", "-fno-ident"]
configure = ["./configure", "--static"]
make = ["make", "-j1", "libz.a", "CFLAGS={flags}"]
archive = "libz.a"
"#;

#[test]
fn unknown_relocation_type_is_rejected() {
    let data = Elf {
        text: &[0xaa; 8],
        symbols: &[("f", 2, 1, 1, 0, 8)],
        relocations: &[(0, 9999, "f", 0)],
        ..Elf::default()
    }
    .build();
    assert_eq!(
        extract(&data, "w.o").unwrap_err().to_string(),
        "w.o: unknown relocation type 9999"
    );
}

#[test]
fn extracts_functions_from_every_executable_progbits_section() {
    let text = [0x11; 8];
    let hot = [0x22; 8];
    let init = [0x33; 4];
    let data = [0x44; 8];
    let note = [0x55; 4];
    let sections = [
        SectionSpec {
            name: ".text",
            kind: 1,
            flags: 0x6,
            data: &text,
            relocations: &[],
        },
        SectionSpec {
            name: ".text.hot",
            kind: 1,
            flags: 0x6,
            data: &hot,
            relocations: &[(2, 4, "plain", -4)],
        },
        SectionSpec {
            name: ".init",
            kind: 1,
            flags: 0x6,
            data: &init,
            relocations: &[],
        },
        SectionSpec {
            name: ".data",
            kind: 1,
            flags: 0x3,
            data: &data,
            relocations: &[],
        },
        SectionSpec {
            name: ".bss.exec",
            kind: 8,
            flags: 0x6,
            data: &[],
            relocations: &[],
        },
        SectionSpec {
            name: ".note.exec",
            kind: 7,
            flags: 0x6,
            data: &note,
            relocations: &[],
        },
    ];
    let symbols = [
        NamedSym {
            name: "plain",
            kind: 2,
            binding: 1,
            section: ".text",
            value: 0,
            size: 8,
        },
        NamedSym {
            name: "hot",
            kind: 2,
            binding: 1,
            section: ".text.hot",
            value: 0,
            size: 8,
        },
        NamedSym {
            name: "init_fn",
            kind: 2,
            binding: 1,
            section: ".init",
            value: 0,
            size: 4,
        },
        NamedSym {
            name: "data_fn",
            kind: 2,
            binding: 1,
            section: ".data",
            value: 0,
            size: 8,
        },
        NamedSym {
            name: "nobits_fn",
            kind: 2,
            binding: 1,
            section: ".bss.exec",
            value: 0,
            size: 4,
        },
        NamedSym {
            name: "note_fn",
            kind: 2,
            binding: 1,
            section: ".note.exec",
            value: 0,
            size: 4,
        },
    ];
    let data = Sections {
        sections: &sections,
        symbols: &symbols,
    }
    .build();
    let (functions, stats) = extract(&data, "sections.o").unwrap();
    let names: Vec<&str> = functions.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["plain", "hot", "init_fn"]);
    assert_eq!(
        functions[1].relocations,
        [Fixup {
            offset: 2,
            kind: 4,
            width: 4
        }]
    );
    assert_eq!(functions[1].code_sha256, sha256_hex(&hot));
    assert_eq!(functions[2].code_sha256, sha256_hex(&init));
    assert_eq!(stats.text_bytes, 20);
    assert_eq!(stats.functions_emitted, 3);
    assert_eq!(stats.skipped_non_text, 3);
    assert_eq!(stats.relocations_total, 1);
    assert_eq!(stats.relocations_in_functions, 1);
    assert_eq!(
        stats.omissions,
        [
            Omission {
                object: "sections.o".to_owned(),
                symbol: "data_fn".to_owned(),
                reason: "non_text",
            },
            Omission {
                object: "sections.o".to_owned(),
                symbol: "nobits_fn".to_owned(),
                reason: "non_text",
            },
            Omission {
                object: "sections.o".to_owned(),
                symbol: "note_fn".to_owned(),
                reason: "non_text",
            },
        ]
    );
}

#[test]
fn aliases_and_weak_symbols_are_emitted_separately() {
    let code = [0xaa; 16];
    let sections = [SectionSpec {
        name: ".text.foo",
        kind: 1,
        flags: 0x6,
        data: &code,
        relocations: &[(4, 4, "other", -4)],
    }];
    let symbols = [
        NamedSym {
            name: "foo",
            kind: 2,
            binding: 1,
            section: ".text.foo",
            value: 0,
            size: 12,
        },
        NamedSym {
            name: "foo_alias",
            kind: 2,
            binding: 2,
            section: ".text.foo",
            value: 0,
            size: 12,
        },
        NamedSym {
            name: "other",
            kind: 0,
            binding: 1,
            section: "",
            value: 0,
            size: 0,
        },
    ];
    let data = Sections {
        sections: &sections,
        symbols: &symbols,
    }
    .build();
    let (functions, stats) = extract(&data, "alias.o").unwrap();
    assert_eq!(functions.len(), 2);
    assert_eq!(functions[0].name, "foo");
    assert_eq!(functions[0].binding, "global");
    assert_eq!(functions[1].name, "foo_alias");
    assert_eq!(functions[1].binding, "weak");
    assert_eq!(functions[0].code_sha256, functions[1].code_sha256);
    assert_eq!(
        functions[0].normalized_code_sha256,
        functions[1].normalized_code_sha256
    );
    assert_eq!(
        functions[0].relocations,
        [Fixup {
            offset: 4,
            kind: 4,
            width: 4
        }]
    );
    assert_eq!(functions[0].relocations, functions[1].relocations);
    assert_eq!(stats.functions_global, 1);
    assert_eq!(stats.functions_weak, 1);
    assert_eq!(stats.relocations_total, 1);
    assert_eq!(stats.relocations_in_functions, 2);
}

#[test]
fn a_libcore_like_member_extracts_subsections_and_relocations() {
    let hot = [0x11; 16];
    let cold = [0x22; 8];
    let sections = [
        SectionSpec {
            name: ".text",
            kind: 1,
            flags: 0x6,
            data: &[],
            relocations: &[],
        },
        SectionSpec {
            name: ".text._RNvNtCsiNekjdl96nZ_4core3fmt5write",
            kind: 1,
            flags: 0x6,
            data: &hot,
            relocations: &[(4, 2, "callee", -4), (8, 10, "callee", 0)],
        },
        SectionSpec {
            name: ".text.unlikely._RNvNtCsiNekjdl96nZ_4core9panicking5panic",
            kind: 1,
            flags: 0x6,
            data: &cold,
            relocations: &[(0, 1, "callee", 0)],
        },
        SectionSpec {
            name: ".llvmbc",
            kind: 1,
            flags: 0x80000000,
            data: &[0x33],
            relocations: &[],
        },
    ];
    let symbols = [
        NamedSym {
            name: "_RNvNtCsiNekjdl96nZ_4core3fmt5write",
            kind: 2,
            binding: 1,
            section: ".text._RNvNtCsiNekjdl96nZ_4core3fmt5write",
            value: 0,
            size: 16,
        },
        NamedSym {
            name: "_RINvNtCsiNekjdl96nZ_4core3fmt5writeC3f16E",
            kind: 2,
            binding: 2,
            section: ".text._RNvNtCsiNekjdl96nZ_4core3fmt5write",
            value: 0,
            size: 16,
        },
        NamedSym {
            name: "_RNvNtCsiNekjdl96nZ_4core9panicking5panic",
            kind: 2,
            binding: 0,
            section: ".text.unlikely._RNvNtCsiNekjdl96nZ_4core9panicking5panic",
            value: 0,
            size: 8,
        },
        NamedSym {
            name: "not_code",
            kind: 2,
            binding: 1,
            section: ".llvmbc",
            value: 0,
            size: 1,
        },
        NamedSym {
            name: "callee",
            kind: 0,
            binding: 1,
            section: "",
            value: 0,
            size: 0,
        },
    ];
    let data = Sections {
        sections: &sections,
        symbols: &symbols,
    }
    .build();
    let (functions, stats) = extract(&data, "core.rcgu.o").unwrap();
    let names: Vec<&str> = functions.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "_RNvNtCsiNekjdl96nZ_4core3fmt5write",
            "_RINvNtCsiNekjdl96nZ_4core3fmt5writeC3f16E",
            "_RNvNtCsiNekjdl96nZ_4core9panicking5panic",
        ]
    );
    assert_eq!(functions[0].binding, "global");
    assert_eq!(functions[1].binding, "weak");
    assert_eq!(functions[2].binding, "local");
    assert_eq!(functions[0].code_sha256, functions[1].code_sha256);
    assert_eq!(
        functions[0].relocations,
        [
            Fixup {
                offset: 4,
                kind: 2,
                width: 4
            },
            Fixup {
                offset: 8,
                kind: 10,
                width: 4
            }
        ]
    );
    assert_eq!(
        functions[2].relocations,
        [Fixup {
            offset: 0,
            kind: 1,
            width: 8
        }]
    );
    assert_eq!(stats.text_bytes, 24);
    assert_eq!(stats.functions_emitted, 3);
    assert_eq!(stats.skipped_non_text, 1);
    assert_eq!(stats.relocations_total, 3);
    assert_eq!(stats.relocations_in_functions, 5);
}

fn assert_record_schema(record: &fission_data::value::Value) {
    let schema = load_json(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas/function.schema.json"),
    )
    .unwrap();
    assert_eq!(
        schema::validate(record, &schema, "line 1").unwrap(),
        Vec::<String>::new()
    );
}

#[test]
fn an_object_without_debug_line_omits_the_source_and_runs_no_addr2line() {
    let repository = Repository::new();
    let out = tempfile::tempdir().unwrap();
    let data = Elf {
        text: &[0x90; 8],
        symbols: &[("asm_fn", 2, 1, 1, 0, 8)],
        ..Elf::default()
    }
    .build();
    let mut tools = Fake::new(&[("a.o", data)]);
    tools.image = "docker.io/library/gcc:13.3.0@sha256:\
                   1d71f0f3450214bef38fe09e6f610fb6cca90cf97b43f4ce845bfc32a4168818"
        .to_owned();
    repository.build(out.path(), &tools).unwrap();
    let jsonl = fs::read_to_string(
        out.path()
            .join("databases/functions/pkg/1.0/linux-x86_64-gcc-13.3.0/O2/functions.jsonl"),
    )
    .unwrap();
    let record = parse(jsonl.trim()).unwrap();
    assert!(record.entry("source").unwrap().is_none());
    assert_record_schema(&record);
    assert!(!tools.programs().contains(&"addr2line".to_owned()));
}

#[test]
fn a_missing_line_location_omits_the_source() {
    let repository = Repository::new();
    let out = tempfile::tempdir().unwrap();
    let data = Elf {
        text: &[0x90; 8],
        symbols: &[("asm_fn", 2, 1, 1, 0, 8)],
        debug_line: true,
        ..Elf::default()
    }
    .build();
    let mut tools = Fake::new(&[("a.o", data)]);
    tools.image = "docker.io/library/gcc:13.3.0@sha256:\
                   1d71f0f3450214bef38fe09e6f610fb6cca90cf97b43f4ce845bfc32a4168818"
        .to_owned();
    tools
        .lines
        .insert("a.o".to_owned(), "asm_fn\n??:0\n".to_owned());
    repository.build(out.path(), &tools).unwrap();
    let jsonl = fs::read_to_string(
        out.path()
            .join("databases/functions/pkg/1.0/linux-x86_64-gcc-13.3.0/O2/functions.jsonl"),
    )
    .unwrap();
    let record = parse(jsonl.trim()).unwrap();
    assert!(record.entry("source").unwrap().is_none());
    assert_record_schema(&record);
}

#[test]
fn a_dwarf_less_libc_like_member_extracts_weak_alias_in_a_subsection() {
    let code = [0x90; 32];
    let sections = [
        SectionSpec {
            name: ".text",
            kind: 1,
            flags: 0x6,
            data: &[],
            relocations: &[],
        },
        SectionSpec {
            name: ".text.__crypt_r",
            kind: 1,
            flags: 0x6,
            data: &code,
            relocations: &[
                (0, 1, "ext", 0),
                (10, 4, "ext", -4),
                (16, 10, "ext", 0),
                (20, 11, "ext", 0),
                (24, 2, "ext", -4),
            ],
        },
    ];
    let symbols = [
        NamedSym {
            name: "__crypt_r",
            kind: 2,
            binding: 1,
            section: ".text.__crypt_r",
            value: 0,
            size: 32,
        },
        NamedSym {
            name: "crypt_r",
            kind: 2,
            binding: 2,
            section: ".text.__crypt_r",
            value: 0,
            size: 32,
        },
        NamedSym {
            name: "ext",
            kind: 0,
            binding: 1,
            section: "",
            value: 0,
            size: 0,
        },
    ];
    let data = Sections {
        sections: &sections,
        symbols: &symbols,
    }
    .build();
    let repository = Repository::new();
    let out = tempfile::tempdir().unwrap();
    let mut tools = Fake::new(&[("crypt_r.o", data)]);
    tools.image = "docker.io/library/gcc:13.3.0@sha256:\
                   1d71f0f3450214bef38fe09e6f610fb6cca90cf97b43f4ce845bfc32a4168818"
        .to_owned();
    repository.build(out.path(), &tools).unwrap();
    let jsonl = fs::read_to_string(
        out.path()
            .join("databases/functions/pkg/1.0/linux-x86_64-gcc-13.3.0/O2/functions.jsonl"),
    )
    .unwrap();
    let records: Vec<_> = jsonl.lines().map(|line| parse(line).unwrap()).collect();
    assert_eq!(records.len(), 2);
    let names: Vec<&str> = records
        .iter()
        .map(|record| record.at("symbol").unwrap().as_str().unwrap())
        .collect();
    assert_eq!(names, ["__crypt_r", "crypt_r"]);
    assert_eq!(
        records[0].at("binding").unwrap().as_str().unwrap(),
        "global"
    );
    assert_eq!(records[1].at("binding").unwrap().as_str().unwrap(), "weak");
    for record in &records {
        assert!(record.entry("source").unwrap().is_none());
        assert_record_schema(record);
        assert_eq!(record.at("relocations").unwrap().items().unwrap().len(), 5);
    }
    assert!(!tools.programs().contains(&"addr2line".to_owned()));
    let stats =
        parse(
            &fs::read_to_string(out.path().join(
                "databases/functions/pkg/1.0/linux-x86_64-gcc-13.3.0/O2/functions.stats.json",
            ))
            .unwrap(),
        )
        .unwrap();
    assert_eq!(stats.at("functions_emitted").unwrap().to_string(), "2");
    assert_eq!(stats.at("functions_global").unwrap().to_string(), "1");
    assert_eq!(stats.at("functions_weak").unwrap().to_string(), "1");
}

/// A repository whose only build is that of [`support::spec`], with its
/// inputs.
struct Repository {
    root: tempfile::TempDir,
    inputs: tempfile::TempDir,
}

impl Repository {
    fn new() -> Self {
        let archive = support::archive(&[
            Entry::Directory("pkg-1.0/"),
            Entry::File("pkg-1.0/configure", b"#!/bin/sh\n"),
        ]);
        let root = tempfile::tempdir().unwrap();
        for directory in ["catalog", "schemas", "toolchains", "licenses"] {
            fs::create_dir_all(root.path().join(directory)).unwrap();
        }
        let source_tree = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        fs::copy(
            source_tree.join("schemas/matrix.schema.json"),
            root.path().join("schemas/matrix.schema.json"),
        )
        .unwrap();
        fs::copy(
            source_tree.join("toolchains/toolchains.toml"),
            root.path().join("toolchains/toolchains.toml"),
        )
        .unwrap();
        let sources = format!(
            r#"[toolchain]
fission_repository = "https://example.invalid/Fission"
rust_version = "1.100.1"
function_consumer_fission_commit = "{}"
function_toolchain_image = "{}"
function_toolchain_platform = "linux/amd64"

[[source]]
id = "pkg-1.0"
kind = "source-archive"
repository = "https://example.invalid/pkg"
revision = "v1.0"
commit = "{}"
archive_url = "https://example.invalid/releases/pkg-1.0.tar.gz"
archive_sha256 = "{}"
archive_bytes = {}
archive_root = "pkg-1.0"
"#,
            "0".repeat(40),
            support::IMAGE,
            "0".repeat(40),
            sha256_hex(&archive),
            archive.len()
        );
        fs::write(root.path().join("catalog/sources.toml"), sources).unwrap();
        fs::write(
            root.path().join("catalog/matrix.toml"),
            format!("{TARGET}{LIBRARY}"),
        )
        .unwrap();
        fs::write(
            root.path().join("catalog/provenance.toml"),
            "[[provenance]]\nid = \"pkg-1.0\"\nstatus = \"verified\"\n\
             license = \"Zlib\"\n",
        )
        .unwrap();
        fs::write(
            root.path().join("catalog/licenses.toml"),
            "[[license]]\nid = \"Zlib\"\nspdx = \"Zlib\"\nstatus = \"verified\"\n\
             text = \"licenses/pkg.LICENSE\"\n",
        )
        .unwrap();
        fs::write(root.path().join("licenses/pkg.LICENSE"), "test license\n").unwrap();
        Self {
            root,
            inputs: support::inputs(&archive),
        }
    }

    fn replace(&self, file: &str, old: &str, new: &str) {
        let path = self.root.path().join(file);
        let content = fs::read_to_string(&path).unwrap();
        assert!(content.contains(old), "{file}: no {old:?}");
        fs::write(path, content.replacen(old, new, 1)).unwrap();
    }

    fn build(&self, out: &Path, tools: &Fake) -> Result<Vec<String>, String> {
        let plan = plan(self.root.path()).map_err(|error| error.to_string())?;
        let mut lines = Vec::new();
        build(
            self.root.path(),
            &plan,
            self.inputs.path(),
            out,
            tools,
            &mut |line| lines.push(line.to_owned()),
        )
        .map_err(|error| error.to_string())?;
        Ok(lines)
    }
}

/// `b.o` holds `alpha` and a local `beta`, `a.o` another `beta`, `c.o` no
/// code.
fn library() -> Fake {
    let text: Vec<u8> = (0..32).collect();
    let b = Elf {
        text: &text,
        symbols: &[("beta", 2, 0, 1, 0, 8), ("alpha", 2, 1, 1, 8, 24)],
        relocations: &[(10, 4, "beta", -4)],
        debug_line: true,
        ..Elf::default()
    }
    .build();
    let a = Elf {
        text: &text,
        symbols: &[("beta", 2, 1, 1, 16, 8)],
        debug_line: true,
        ..Elf::default()
    }
    .build();
    let c = Elf {
        text_section: false,
        ..Elf::default()
    }
    .build();
    let mut tools = Fake::new(&[("b.o", b), ("a.o", a), ("c.o", c)]);
    let source = "/tmp/functiondb-build/pkg-1.0";
    tools.lines.insert(
        "b.o".to_owned(),
        format!("beta\n{source}/b.c:3\nalpha\n{source}/b.c:9\n"),
    );
    tools
        .lines
        .insert("a.o".to_owned(), "beta\n/usr/include/a.h:5\n".to_owned());
    tools.image = "docker.io/library/gcc:13.3.0@sha256:\
                   1d71f0f3450214bef38fe09e6f610fb6cca90cf97b43f4ce845bfc32a4168818"
        .to_owned();
    tools
}

#[test]
fn a_dataset_is_written_as_jsonl_fpk_and_statistics() {
    let repository = Repository::new();
    let out = tempfile::tempdir().unwrap();
    let tools = library();
    let lines = repository.build(out.path(), &tools).unwrap();

    let directory = out
        .path()
        .join("databases/functions/pkg/1.0/linux-x86_64-gcc-13.3.0/O2");
    let jsonl = fs::read_to_string(directory.join("functions.jsonl")).unwrap();
    let records: Vec<&str> = jsonl.lines().collect();
    assert!(jsonl.ends_with('\n'));
    // Sorted by symbol, then object, then address.
    let order: Vec<(String, String)> = records
        .iter()
        .map(|line| {
            let record = parse(line).unwrap();
            assert_eq!(canonical(&record).unwrap(), *line);
            let text = |key: &str| record.at(key).unwrap().as_str().unwrap().to_owned();
            (text("symbol"), text("object"))
        })
        .collect();
    let expected = [("alpha", "b.o"), ("beta", "a.o"), ("beta", "b.o")];
    assert_eq!(order, expected.map(|(s, o)| (s.to_owned(), o.to_owned())));
    let code: Vec<u8> = (8..32).collect();
    let mut normalized = code.clone();
    normalized[2..6].fill(0);
    let first = format!(
        "{{\"address\":8,\"binding\":\"global\",\"build\":{{\"compiler\":\"gcc\",\
         \"compiler_version\":\"13.3.0\",\"flags\":[\"-g\",\"-O2\",\"-fno-ident\"],\
         \"optimization\":\"O2\"}},\"code_sha256\":\"{}\",\
         \"dataset\":\"functions/pkg/1.0/linux-x86_64-gcc-13.3.0/O2\",\
         \"function_id\":\"function:pkg:1.0:linux-x86_64:b.o:alpha\",\
         \"library\":{{\"license\":\"Zlib\",\"name\":\"pkg\",\"version\":\"1.0\"}},\
         \"normalized_code_sample\":\"{}\",\"normalized_code_sha256\":\"{}\",\
         \"object\":\"b.o\",\"relocation_count\":1,\
         \"relocations\":[{{\"offset\":2,\"type\":4,\"width\":4}}],\"schema_version\":1,\
         \"size\":24,\"source\":{{\"file\":\"b.c\",\"line\":9}},\"symbol\":\"alpha\",\
         \"target\":{{\"abi\":\"sysv\",\"architecture\":\"x86_64\",\
         \"endianness\":\"little\",\"os\":\"linux\",\"pointer_bits\":64}}}}",
        sha256_hex(&code),
        normalized_code_sample(&code, &[(2, 6)]),
        sha256_hex(&normalized),
    );
    assert_eq!(records[0], first);

    let fpk = fs::read(directory.join("functions.fpk")).unwrap();
    let rows: Vec<String> = ["alpha", "beta", "beta"]
        .iter()
        .zip(&records)
        .map(|(symbol, line)| format!("{symbol}|{line}"))
        .collect();
    assert_eq!(inspect_bytes(&fpk).unwrap().kind, 20);
    assert!(fpk == pack_records(&rows, 20));

    let text = fs::read_to_string(directory.join("functions.stats.json")).unwrap();
    let stats = parse(&text).unwrap();
    assert_eq!(indented(&stats).unwrap() + "\n", text);
    let expected = parse(
        r#"{"schema_version": 1,
            "dataset": "functions/pkg/1.0/linux-x86_64-gcc-13.3.0/O2",
            "objects_total": 3, "objects_with_functions": 2,
            "text_bytes": 64, "covered_bytes": 40,
            "function_symbols_total": 3, "named_function_symbols": 3,
            "unnamed_function_symbols": 0, "functions_emitted": 3,
            "functions_global": 2, "functions_local": 1, "functions_weak": 0,
            "skipped_non_text": 0, "skipped_zero_size": 0,
            "relocations_total": 1, "relocations_in_functions": 1,
            "omissions": [],
            "by_object": [
              {"object": "a.o", "text_bytes": 32, "covered_bytes": 8,
               "function_symbols_total": 1, "functions_emitted": 1,
               "skipped_non_text": 0, "skipped_zero_size": 0,
               "relocations_total": 0, "relocations_in_functions": 0},
              {"object": "b.o", "text_bytes": 32, "covered_bytes": 32,
               "function_symbols_total": 2, "functions_emitted": 2,
               "skipped_non_text": 0, "skipped_zero_size": 0,
               "relocations_total": 1, "relocations_in_functions": 1},
              {"object": "c.o", "text_bytes": 0, "covered_bytes": 0,
               "function_symbols_total": 0, "functions_emitted": 0,
               "skipped_non_text": 0, "skipped_zero_size": 0,
               "relocations_total": 0, "relocations_in_functions": 0}]}"#,
    )
    .unwrap();
    assert_eq!(stats, expected);

    assert_eq!(
        lines,
        [format!(
            "functions/pkg/1.0/linux-x86_64-gcc-13.3.0/O2: 3 functions, jsonl={} bytes, \
             fpk={} bytes, skipped_non_text=0, skipped_zero_size=0",
            jsonl.len(),
            fpk.len()
        )]
    );
    let addr2line: Vec<(String, String)> = tools
        .calls
        .borrow()
        .iter()
        .filter(|call| call.command[0] == "addr2line")
        .map(|call| (call.cwd.clone(), call.command.join(" ")))
        .collect();
    let source = "/tmp/functiondb-build/pkg-1.0";
    assert_eq!(
        addr2line,
        [
            format!("addr2line -f -e {source}/.fkb-objects/a.o 0x10"),
            format!("addr2line -f -e {source}/.fkb-objects/b.o 0x0 0x8"),
        ]
        .map(|command| (source.to_owned(), command))
    );
}

#[test]
fn a_duplicate_function_is_rejected() {
    let repository = Repository::new();
    let out = tempfile::tempdir().unwrap();
    let data = Elf {
        text: &[0x90; 16],
        symbols: &[("twice", 2, 0, 1, 0, 8), ("twice", 2, 0, 1, 8, 8)],
        ..Elf::default()
    }
    .build();
    let mut tools = Fake::new(&[("a.o", data)]);
    tools.image = "docker.io/library/gcc:13.3.0@sha256:\
                   1d71f0f3450214bef38fe09e6f610fb6cca90cf97b43f4ce845bfc32a4168818"
        .to_owned();
    let location = "twice\n/s/a.c:1\n".repeat(2);
    tools.lines.insert("a.o".to_owned(), location);
    assert_eq!(
        repository.build(out.path(), &tools).unwrap_err(),
        "functions/pkg/1.0/linux-x86_64-gcc-13.3.0/O2: duplicate function ('a.o', 'twice')"
    );
}

#[test]
fn another_platform_is_rejected() {
    let repository = Repository::new();
    repository.replace(
        "catalog/matrix.toml",
        "platform = \"linux-x86_64\"",
        "platform = \"linux-aarch64\"",
    );
    let out = tempfile::tempdir().unwrap();
    assert_eq!(
        repository.build(out.path(), &library()).unwrap_err(),
        "unsupported platform 'linux-aarch64'"
    );
}

#[test]
fn a_source_without_provenance_is_rejected() {
    let repository = Repository::new();
    repository.replace(
        "catalog/provenance.toml",
        "id = \"pkg-1.0\"",
        "id = \"other\"",
    );
    let out = tempfile::tempdir().unwrap();
    let tools = library();
    assert_eq!(
        repository.build(out.path(), &tools).unwrap_err(),
        "catalog/matrix.toml: source pkg-1.0 has no provenance record"
    );
    assert!(tools.programs().is_empty());
}

#[test]
fn a_catalog_without_function_builds_is_only_reported() {
    let repository = Repository::new();
    fs::write(repository.root.path().join("catalog/matrix.toml"), TARGET).unwrap();
    let out = tempfile::tempdir().unwrap();
    let tools = library();
    assert_eq!(
        repository.build(out.path(), &tools).unwrap(),
        ["no [[function_build]] entries in catalog/matrix.toml"]
    );
    assert!(tools.programs().is_empty());
    assert!(fs::read_dir(out.path()).unwrap().next().is_none());
}
