//! Names-only images built from ELF objects and archives (`fission_kb::names`).
//! Every input is assembled here byte by byte.

#![cfg(feature = "writer")]

use std::collections::BTreeSet;

use fission_kb::fpk3::reader::{Fpk3Reader, OpenOptions};
use fission_kb::names::elf::{read_library, Binding, ElfFunction, ElfLibrary, Machine};
use fission_kb::names::{build, linux_aarch64_target, linux_x64_target, targets, Built, Input};
use fission_kb::resolver::{FunctionMatch, KnowledgeResolver};
use fission_kb::target::{ConsumerContext, TargetContext};

const EM_386: u16 = 3;
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;
const ET_REL: u16 = 1;
const ET_DYN: u16 = 3;
const SYSV: u8 = 0;
const FREEBSD: u8 = 9;

const LOCAL: u8 = 0;
const GLOBAL: u8 = 1;
const WEAK: u8 = 2;
const NOTYPE: u8 = 0;
const FUNC: u8 = 2;
const IFUNC: u8 = 10;

const PROGBITS: u32 = 1;
const CREL: u32 = 0x4000_0014;
const ALLOC: u64 = 0x2;
const EXEC: u64 = 0x6;

const PC32: u32 = 2;
const PLT32: u32 = 4;
const TLSLD: u32 = 20;
const GOTPCRELX: u32 = 41;
const REX_GOTPCRELX: u32 = 42;
const ADR_PREL_PG_HI21: u32 = 275;
const ADD_ABS_LO12_NC: u32 = 277;
const CALL26: u32 = 283;
const TLSGD_ADR_PAGE21: u32 = 513;
const TLSGD_ADD_LO12_NC: u32 = 514;

#[derive(Clone)]
struct Section {
    name: String,
    data: Vec<u8>,
    /// `(offset, type)`, against an undefined symbol.
    relocations: Vec<(u64, u32)>,
    flags: u64,
}

#[derive(Clone)]
struct Symbol {
    name: String,
    section: usize,
    value: u64,
    size: u64,
    bind: u8,
    kind: u8,
}

#[derive(Clone)]
struct Object {
    machine: u16,
    file_type: u16,
    os_abi: u8,
    sections: Vec<Section>,
    symbols: Vec<Symbol>,
    /// `(signature symbol, member sections)` of COMDAT groups.
    groups: Vec<(String, Vec<usize>)>,
    /// Type of the relocation sections; `SHT_RELA` unless a test changes it.
    relocation_section_type: u32,
}

impl Object {
    fn new(machine: u16) -> Self {
        Self {
            machine,
            file_type: ET_REL,
            os_abi: SYSV,
            sections: Vec::new(),
            symbols: Vec::new(),
            groups: Vec::new(),
            relocation_section_type: 4,
        }
    }

    fn section(&mut self, name: &str, data: &[u8]) -> usize {
        self.sections.push(Section {
            name: name.to_owned(),
            data: data.to_vec(),
            relocations: Vec::new(),
            flags: EXEC,
        });
        self.sections.len() - 1
    }

    fn symbol(&mut self, name: &str, section: usize, value: u64, size: u64, bind: u8, kind: u8) {
        self.symbols.push(Symbol {
            name: name.to_owned(),
            section,
            value,
            size,
            bind,
            kind,
        });
    }

    /// A section of its own that holds one sized function, as
    /// `-ffunction-sections` writes it.
    fn function(&mut self, name: &str, bind: u8, code: &[u8]) -> usize {
        let section = self.section(&format!(".text.{name}"), code);
        self.symbol(name, section, 0, code.len() as u64, bind, FUNC);
        section
    }

    fn relocation(&mut self, section: usize, offset: u64, kind: u32) {
        self.sections[section].relocations.push((offset, kind));
    }

    fn bytes(&self) -> Vec<u8> {
        struct Header {
            name: String,
            kind: u32,
            flags: u64,
            data: Vec<u8>,
            link: u32,
            info: u32,
            entry: u64,
        }
        let plain = |name: &str, kind, flags, data| Header {
            name: name.to_owned(),
            kind,
            flags,
            data,
            link: 0,
            info: 0,
            entry: 0,
        };
        let mut headers = vec![plain("", 0, 0, Vec::new())];
        let grouped: BTreeSet<usize> = self
            .groups
            .iter()
            .flat_map(|(_, members)| members.iter().copied())
            .collect();
        for (index, section) in self.sections.iter().enumerate() {
            let group = if grouped.contains(&index) { 0x200 } else { 0 };
            headers.push(plain(
                &section.name,
                PROGBITS,
                section.flags | group,
                section.data.clone(),
            ));
        }
        // Symbols: the null one, locals, then the rest and one undefined one.
        let mut ordered: Vec<&Symbol> = self.symbols.iter().filter(|s| s.bind == LOCAL).collect();
        let locals = ordered.len() as u32 + 1;
        ordered.extend(self.symbols.iter().filter(|s| s.bind != LOCAL));
        let mut strings = vec![0_u8];
        let mut table = vec![0_u8; 24];
        let entry = |table: &mut Vec<u8>, strings: &mut Vec<u8>, symbol: Option<&Symbol>| {
            let (name, section, value, size, info) = match symbol {
                Some(s) => (
                    s.name.as_str(),
                    s.section as u16 + 1,
                    s.value,
                    s.size,
                    s.bind << 4 | s.kind,
                ),
                None => ("external", 0, 0, 0, GLOBAL << 4),
            };
            table.extend_from_slice(&(strings.len() as u32).to_le_bytes());
            strings.extend_from_slice(name.as_bytes());
            strings.push(0);
            table.extend_from_slice(&[info, 0]);
            table.extend_from_slice(&section.to_le_bytes());
            table.extend_from_slice(&value.to_le_bytes());
            table.extend_from_slice(&size.to_le_bytes());
        };
        for symbol in &ordered {
            entry(&mut table, &mut strings, Some(symbol));
        }
        entry(&mut table, &mut strings, None);
        let external = ordered.len() as u64 + 1;

        let relocated: Vec<usize> = (0..self.sections.len())
            .filter(|index| !self.sections[*index].relocations.is_empty())
            .collect();
        let symtab = (headers.len() + relocated.len()) as u32;
        for index in relocated {
            let mut data = Vec::new();
            for (offset, kind) in &self.sections[index].relocations {
                data.extend_from_slice(&offset.to_le_bytes());
                data.extend_from_slice(&(external << 32 | u64::from(*kind)).to_le_bytes());
                data.extend_from_slice(&0_i64.to_le_bytes());
            }
            headers.push(Header {
                link: symtab,
                info: index as u32 + 1,
                entry: 24,
                ..plain(
                    &format!(".rela{}", self.sections[index].name),
                    self.relocation_section_type,
                    0x40,
                    data,
                )
            });
        }
        headers.push(Header {
            link: symtab + 1,
            info: locals,
            entry: 24,
            ..plain(".symtab", 2, 0, table)
        });
        headers.push(plain(".strtab", 3, 0, strings));
        for (signature, members) in &self.groups {
            let symbol = ordered
                .iter()
                .position(|s| &s.name == signature)
                .expect("signature symbol")
                + 1;
            let mut data = 1_u32.to_le_bytes().to_vec(); // GRP_COMDAT
            for member in members {
                data.extend_from_slice(&(*member as u32 + 1).to_le_bytes());
            }
            headers.push(Header {
                link: symtab,
                info: symbol as u32,
                entry: 4,
                ..plain(".group", 17, 0, data)
            });
        }
        headers.push(plain(".shstrtab", 3, 0, Vec::new()));
        let mut names = vec![0_u8];
        let name_offsets: Vec<u32> = headers
            .iter()
            .map(|header| {
                let offset = names.len() as u32;
                names.extend_from_slice(header.name.as_bytes());
                names.push(0);
                offset
            })
            .collect();
        headers.last_mut().expect("shstrtab").data = names;

        let mut body = Vec::new();
        let offsets: Vec<u64> = headers
            .iter()
            .map(|header| {
                while body.len() % 8 != 0 {
                    body.push(0);
                }
                let offset = 64 + body.len() as u64;
                body.extend_from_slice(&header.data);
                offset
            })
            .collect();
        while body.len() % 8 != 0 {
            body.push(0);
        }

        let mut out = b"\x7fELF\x02\x01\x01".to_vec();
        out.push(self.os_abi);
        out.extend_from_slice(&[0; 8]);
        out.extend_from_slice(&self.file_type.to_le_bytes());
        out.extend_from_slice(&self.machine.to_le_bytes());
        out.extend_from_slice(&1_u32.to_le_bytes());
        out.extend_from_slice(&[0; 16]); // entry, program headers
        out.extend_from_slice(&(64 + body.len() as u64).to_le_bytes());
        out.extend_from_slice(&[0; 4]); // flags
        for value in [
            64_u16,
            0,
            0,
            64,
            headers.len() as u16,
            headers.len() as u16 - 1,
        ] {
            out.extend_from_slice(&value.to_le_bytes());
        }
        assert_eq!(out.len(), 64);
        out.extend_from_slice(&body);
        for ((header, name), offset) in headers.iter().zip(name_offsets).zip(offsets) {
            out.extend_from_slice(&name.to_le_bytes());
            out.extend_from_slice(&header.kind.to_le_bytes());
            out.extend_from_slice(&header.flags.to_le_bytes());
            out.extend_from_slice(&0_u64.to_le_bytes()); // address
            out.extend_from_slice(&offset.to_le_bytes());
            out.extend_from_slice(&(header.data.len() as u64).to_le_bytes());
            out.extend_from_slice(&header.link.to_le_bytes());
            out.extend_from_slice(&header.info.to_le_bytes());
            out.extend_from_slice(&4_u64.to_le_bytes()); // alignment
            out.extend_from_slice(&header.entry.to_le_bytes());
        }
        out
    }
}

fn member_header(name: &str, size: usize) -> Vec<u8> {
    let header = format!(
        "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
        format!("{name}/"),
        0,
        0,
        0,
        644,
        size
    );
    assert_eq!(header.len(), 60);
    header.into_bytes()
}

fn archive(members: &[Vec<u8>]) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    for (index, member) in members.iter().enumerate() {
        out.extend(member_header(&format!("m{index}.o"), member.len()));
        out.extend_from_slice(member);
        if member.len() % 2 == 1 {
            out.push(b'\n');
        }
    }
    out
}

/// A thin archive names its members' files and holds none of their bytes.
fn thin_archive(members: usize) -> Vec<u8> {
    let mut out = b"!<thin>\n".to_vec();
    for index in 0..members {
        out.extend(member_header(&format!("m{index}.o"), 100));
    }
    out
}

/// x86-64 code of `len` bytes that ends in `ret` and holds no padding byte.
fn x64(seed: u8, len: usize) -> Vec<u8> {
    let mut code: Vec<u8> = (0..len)
        .map(|index| seed.wrapping_add((index as u8).wrapping_mul(7)) % 0x80)
        .collect();
    code[len - 1] = 0xc3;
    code
}

fn words(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

/// `count` AArch64 instructions that end in `ret`: `add` of registers.
fn a64(seed: u32, count: usize) -> Vec<u8> {
    let mut code: Vec<u32> = (0..count as u32)
        .map(|index| 0x8b00_0000 | ((seed + index) % 31) << 16 | (index % 31))
        .collect();
    code[count - 1] = 0xd65f_03c0;
    words(&code)
}

fn read(object: &Object) -> ElfLibrary {
    read_library(&archive(&[object.bytes()])).unwrap()
}

fn named<'a>(library: &'a ElfLibrary, name: &str) -> &'a ElfFunction {
    library
        .functions
        .iter()
        .find(|function| function.name == name)
        .unwrap_or_else(|| panic!("no function {name} in {:?}", library.functions))
}

fn skipped(library: &ElfLibrary, reason: &str) -> u64 {
    library.skipped.get(reason).copied().unwrap_or(0)
}

#[test]
fn reads_sized_functions_with_their_bindings() {
    let mut object = Object::new(EM_X86_64);
    let mut text = x64(1, 40);
    text.resize(48, 0x90);
    text.extend(x64(2, 36));
    text.resize(96, 0x90);
    text.extend(x64(3, 48));
    let section = object.section(".text", &text);
    object.symbol("first", section, 0, 40, GLOBAL, FUNC);
    object.symbol("helper", section, 48, 36, LOCAL, FUNC);
    object.symbol("weakly", section, 96, 48, WEAK, FUNC);
    // Assembler labels are not names of anything.
    object.symbol(".Linside", section, 8, 0, LOCAL, NOTYPE);

    let library = read(&object);

    assert_eq!(library.functions.len(), 3, "{:?}", library.skipped);
    assert_eq!(library.machines, BTreeSet::from([Machine::X86_64]));
    let first = named(&library, "first");
    assert_eq!((first.address, first.code.len()), (0, 40));
    assert_eq!(first.binding, Binding::Global);
    assert_eq!(first.section, ".text");
    assert_eq!(first.member, "m0.o#0");
    assert!(first.aliases.is_empty());
    assert_eq!(named(&library, "helper").binding, Binding::Local);
    let weakly = named(&library, "weakly");
    assert_eq!(weakly.binding, Binding::Weak);
    assert_eq!((weakly.address, weakly.code.len()), (96, 48));
}

#[test]
fn reads_every_code_section_and_comdat_group() {
    let mut object = Object::new(EM_X86_64);
    object.function("one", GLOBAL, &x64(1, 40));
    object.function("two", GLOBAL, &x64(2, 40));
    let inline = object.function("_Z6inlinev", WEAK, &x64(3, 40));
    object.groups.push(("_Z6inlinev".into(), vec![inline]));
    let data = object.section(".rodata", &x64(4, 40));
    object.sections[data].flags = ALLOC;
    object.symbol("in_data", data, 0, 40, GLOBAL, FUNC);

    let library = read(&object);

    let found: Vec<(&str, &str)> = library
        .functions
        .iter()
        .map(|f| (f.name.as_str(), f.section.as_str()))
        .collect();
    assert_eq!(
        found,
        [
            ("one", ".text.one"),
            ("two", ".text.two"),
            ("_Z6inlinev", ".text._Z6inlinev"),
        ]
    );
}

#[test]
fn a_function_of_size_zero_ends_where_the_next_one_starts() {
    let mut object = Object::new(EM_X86_64);
    let mut text = x64(1, 13);
    // Alignment padding as the assembler writes it.
    text.extend([0x0f, 0x1f, 0x00]);
    text.extend(x64(2, 20));
    let section = object.section(".text", &text);
    object.symbol("start", section, 0, 0, GLOBAL, FUNC);
    object.symbol("next", section, 16, 0, GLOBAL, FUNC);
    // A label in the middle of a function does not end it.
    object.symbol("middle", section, 4, 0, GLOBAL, NOTYPE);
    // `jmp` ends a function; what follows it here is padding.
    let mut jumps = x64(3, 12);
    jumps[10] = 0xeb;
    jumps[11] = 0xfe;
    jumps.extend([0x90, 0x90, 0xcc]);
    let section = object.section(".text.jumps", &jumps);
    object.symbol("jumps", section, 0, 0, GLOBAL, FUNC);
    // Bytes that look like padding stay when the code before them does not
    // end a function.
    let mut open = x64(4, 12);
    open[11] = 0x05;
    open.push(0x90);
    let section = object.section(".text.open", &open);
    object.symbol("open", section, 0, 0, GLOBAL, FUNC);

    let library = read(&object);

    assert_eq!(named(&library, "start").code, text[..13]);
    assert_eq!(named(&library, "next").code.len(), 20);
    assert_eq!(named(&library, "jumps").code.len(), 12);
    assert_eq!(named(&library, "open").code.len(), 13);
    assert_eq!(skipped(&library, "untyped_symbol"), 1);
}

#[test]
fn a_function_of_size_zero_inside_a_sized_one_ends_with_it() {
    let mut object = Object::new(EM_X86_64);
    let mut text = x64(1, 40);
    text.extend(x64(2, 8));
    let section = object.section(".text", &text);
    object.symbol("outer", section, 0, 40, GLOBAL, FUNC);
    object.symbol("entry", section, 16, 0, GLOBAL, FUNC);

    let library = read(&object);

    assert_eq!(named(&library, "outer").code.len(), 40);
    assert_eq!(named(&library, "entry").code.len(), 24);
}

#[test]
fn aarch64_padding_is_nops_and_zero_words() {
    let mut object = Object::new(EM_AARCH64);
    let mut text = a64(1, 6);
    text.extend(words(&[0xd503_201f, 0, 0]));
    let section = object.section(".text", &text);
    object.symbol("$x", section, 0, 0, LOCAL, NOTYPE);
    object.symbol("start", section, 0, 0, GLOBAL, FUNC);

    let library = read(&object);

    let start = named(&library, "start");
    assert_eq!(start.code.len(), 24);
    assert!(start.aliases.is_empty(), "{:?}", start.aliases);
}

#[test]
fn aliases_are_one_function_under_its_strongest_name() {
    let mut object = Object::new(EM_X86_64);
    let copy = object.function("__stpcpy", GLOBAL, &x64(1, 40));
    object.symbol("stpcpy", copy, 0, 40, WEAK, FUNC);
    let jump = object.function("__setjmp", GLOBAL, &x64(2, 40));
    object.symbol("setjmp", jump, 0, 40, GLOBAL, FUNC);
    object.symbol("_setjmp", jump, 0, 40, GLOBAL, FUNC);
    // Hand-written assembly: a label on the function's first instruction.
    let call = object.section(".text.cp", &x64(3, 40));
    object.symbol("__cp_begin", call, 0, 0, GLOBAL, NOTYPE);
    object.symbol("__syscall_cp_asm", call, 0, 0, GLOBAL, FUNC);
    let torn = object.function("long_name", GLOBAL, &x64(4, 40));
    object.symbol("short_name", torn, 0, 20, GLOBAL, FUNC);

    let library = read(&object);

    assert_eq!(library.functions.len(), 3, "{:?}", library.functions);
    let copy = named(&library, "__stpcpy");
    assert_eq!(copy.aliases, ["stpcpy"]);
    assert_eq!(copy.binding, Binding::Global);
    assert_eq!(named(&library, "setjmp").aliases, ["__setjmp", "_setjmp"]);
    assert_eq!(named(&library, "__syscall_cp_asm").aliases, ["__cp_begin"]);
    assert_eq!(skipped(&library, "conflicting_sizes"), 1);
}

#[test]
fn leaves_out_what_is_not_a_plain_function() {
    let mut object = Object::new(EM_X86_64);
    object.function("plain", GLOBAL, &x64(1, 40));
    let resolver = object.section(".text.resolver", &x64(2, 40));
    object.symbol("memcpy", resolver, 0, 40, GLOBAL, IFUNC);
    let label = object.section(".text.label", &x64(3, 40));
    object.symbol("_start", label, 0, 0, GLOBAL, NOTYPE);
    // The linker joins the `.init` of several objects into one function.
    let init = object.section(".init", &x64(4, 12));
    object.symbol("_init", init, 0, 0, GLOBAL, FUNC);
    let short = object.section(".text.short", &x64(5, 8));
    object.symbol("past", short, 0, 9, GLOBAL, FUNC);

    let library = read(&object);

    assert_eq!(library.functions.len(), 1, "{:?}", library.functions);
    assert_eq!(skipped(&library, "ifunc"), 1);
    assert_eq!(skipped(&library, "untyped_symbol"), 1);
    assert_eq!(skipped(&library, "section_fragment"), 1);
    assert_eq!(skipped(&library, "unreadable"), 1);
}

/// A function that cannot be reached, such as one that is only
/// `__builtin_unreachable()`, has no code: its symbol is at the end of its
/// section.
#[test]
fn a_function_without_code_is_not_a_damaged_one() {
    let mut object = Object::new(EM_X86_64);
    object.function("plain", GLOBAL, &x64(1, 40));
    let empty = object.section(".text.never", &[]);
    object.symbol("never", empty, 0, 0, GLOBAL, FUNC);
    let ends = object.function("ends", GLOBAL, &x64(2, 40));
    object.symbol("after_ends", ends, 40, 0, GLOBAL, FUNC);

    let library = read(&object);

    assert_eq!(library.functions.len(), 2, "{:?}", library.functions);
    assert_eq!(skipped(&library, "unreadable"), 0, "{:?}", library.skipped);
}

#[test]
fn counts_members_that_are_not_readable_elf_by_reason() {
    let mut good = Object::new(EM_X86_64);
    good.function("f", GLOBAL, &x64(1, 40));
    let mut shared = good.clone();
    shared.file_type = ET_DYN;
    let mut other = good.clone();
    other.machine = EM_386;
    let mut freebsd = good.clone();
    freebsd.os_abi = FREEBSD;
    let mut lto = Object::new(EM_X86_64);
    let text = lto.section(".text", &[]);
    lto.symbol("__gnu_lto_slim", text, 0, 1, GLOBAL, NOTYPE);

    let library = read_library(&archive(&[
        b"not an object".to_vec(),
        b"BC\xc0\xde bitcode".to_vec(),
        [0xde, 0xc0, 0x17, 0x0b, 0, 0, 0, 0].to_vec(),
        shared.bytes(),
        other.bytes(),
        freebsd.bytes(),
        lto.bytes(),
        good.bytes(),
    ]))
    .unwrap();

    assert_eq!(library.functions.len(), 1, "{:?}", library.skipped);
    assert_eq!(library.functions[0].member, "m7.o#7");
    for (reason, count) in [
        ("not_elf", 1),
        ("llvm_bitcode", 2),
        ("not_relocatable", 1),
        ("other_machine", 1),
        ("other_os", 1),
        ("gcc_lto", 1),
    ] {
        assert_eq!(skipped(&library, reason), count, "{reason}");
    }
}

#[test]
fn counts_the_members_of_a_thin_archive() {
    let library = read_library(&thin_archive(3)).unwrap();

    assert!(library.functions.is_empty());
    assert_eq!(skipped(&library, "thin_archive_member"), 3);
}

#[test]
fn reads_an_object_that_is_in_no_archive() {
    let mut object = Object::new(EM_AARCH64);
    object.function("alone", GLOBAL, &a64(1, 16));

    let library = read_library(&object.bytes()).unwrap();

    assert_eq!(library.functions.len(), 1, "{:?}", library.skipped);
    assert_eq!(library.machines, BTreeSet::from([Machine::Aarch64]));
}

#[test]
fn rejects_data_that_is_neither_an_archive_nor_an_object() {
    assert!(read_library(b"MZ not a library").is_err());
}

/// The mask of a relocation at offset 16 of a 64-byte function, as
/// `(offset, width)`, or `None` if the function is rejected.
fn mask_of(machine: u16, kind: u32) -> Option<Vec<(u32, u8)>> {
    let mut object = Object::new(machine);
    let code = if machine == EM_X86_64 {
        x64(1, 64)
    } else {
        a64(1, 16)
    };
    let section = object.function("f", GLOBAL, &code);
    object.relocation(section, 16, kind);
    let library = read(&object);
    let rejected = skipped(&library, "unknown_relocation");
    match library.functions.as_slice() {
        [] => {
            assert_eq!(rejected, 1, "type {kind}: {:?}", library.skipped);
            None
        }
        [function] => {
            assert_eq!(rejected, 0);
            Some(
                function
                    .relocations
                    .iter()
                    .map(|r| {
                        assert_eq!(u32::from(r.kind), kind);
                        (r.offset, r.width)
                    })
                    .collect(),
            )
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn x86_64_masks_cover_what_the_linker_may_rewrite() {
    // Field width, per the psABI relocation table.
    let fields: [(u8, &[u32]); 4] = [
        (8, &[1, 17, 18, 24, 25, 27, 28, 29, 31, 33]),
        (4, &[2, 3, 4, 10, 11, 21, 23, 26, 32]),
        (2, &[12, 13]),
        (1, &[14, 15]),
    ];
    for (width, kinds) in fields {
        for kind in kinds {
            assert_eq!(
                mask_of(EM_X86_64, *kind),
                Some(vec![(16, width)]),
                "type {kind}"
            );
        }
    }
    // Relocations that let the linker rewrite the instruction around the
    // field: `(type, first byte, width)`.
    for (kind, offset, width) in [
        (9, 13, 7),   // GOTPCREL
        (19, 12, 16), // TLSGD: the whole sequence
        (20, 13, 12), // TLSLD: the whole sequence
        (22, 13, 7),  // GOTTPOFF
        (34, 13, 7),  // GOTPC32_TLSDESC
        (35, 16, 2),  // TLSDESC_CALL marks `call *(%rax)`
        (41, 14, 6),  // GOTPCRELX
        (42, 13, 7),  // REX_GOTPCRELX
        (43, 12, 8),  // CODE_4_*
        (44, 12, 8),
        (45, 12, 8),
        (46, 11, 9), // CODE_5_*
        (47, 11, 9),
        (48, 11, 9),
        (49, 10, 10), // CODE_6_*
        (50, 10, 10),
        (51, 10, 10),
    ] {
        assert_eq!(
            mask_of(EM_X86_64, kind),
            Some(vec![(offset, width)]),
            "type {kind}"
        );
    }
    // `NONE` changes nothing.
    assert_eq!(mask_of(EM_X86_64, 0), Some(vec![]));
}

/// Dynamic, deprecated and unallocated types are never guessed.
#[test]
fn x86_64_rejects_a_function_with_an_unknown_relocation() {
    for kind in [5, 6, 7, 8, 16, 30, 36, 37, 38, 39, 40, 52, 250] {
        assert_eq!(mask_of(EM_X86_64, kind), None, "type {kind}");
    }
}

#[test]
fn aarch64_masks_whole_instructions_and_data_fields() {
    for (width, kinds) in [
        (8_u8, &[257_u32, 260, 307][..]),
        (4, &[258, 261, 308, 314, 315]),
        (2, &[259, 262]),
    ] {
        for kind in kinds {
            assert_eq!(
                mask_of(EM_AARCH64, *kind),
                Some(vec![(16, width)]),
                "type {kind}"
            );
        }
    }
    // Every static relocation that patches an instruction.
    let instructions = (263..=280)
        .chain(282..=293)
        .chain(299..=306)
        .chain(309..=313)
        .chain([513, 515, 516, 518])
        .chain(520..=573);
    for kind in instructions {
        assert_eq!(
            mask_of(EM_AARCH64, kind),
            Some(vec![(16, 4)]),
            "type {kind}"
        );
    }
    // The `bl __tls_get_addr; nop` after these is rewritten with them.
    for kind in [512, 514, 517, 519] {
        assert_eq!(
            mask_of(EM_AARCH64, kind),
            Some(vec![(16, 12)]),
            "type {kind}"
        );
    }
    for kind in [0, 256] {
        assert_eq!(mask_of(EM_AARCH64, kind), Some(vec![]), "type {kind}");
    }
}

#[test]
fn aarch64_rejects_a_function_with_an_unknown_relocation() {
    for kind in [
        281, 294, 298, 316, 317, 574, 580, 598, 1025, 1026, 1027, 1031,
    ] {
        assert_eq!(mask_of(EM_AARCH64, kind), None, "type {kind}");
    }
}

#[test]
fn rejects_a_function_whose_relocations_do_not_fit_it() {
    let mut object = Object::new(EM_X86_64);
    let section = object.function("cut", GLOBAL, &x64(1, 40));
    object.relocation(section, 37, PC32);
    // A field that starts before the function and reaches into it.
    let section = object.section(".text.straddled", &x64(2, 48));
    object.symbol("straddled", section, 8, 40, GLOBAL, FUNC);
    object.relocation(section, 6, PC32);

    let library = read(&object);

    assert!(library.functions.is_empty(), "{:?}", library.functions);
    assert_eq!(skipped(&library, "relocation_past_end"), 2);
}

/// A rewritten window never reaches before its function: a `jmp *foo@GOTPCREL`
/// at offset 0 has two bytes before its field.
#[test]
fn a_window_starts_no_earlier_than_its_function() {
    let mut object = Object::new(EM_X86_64);
    let section = object.function("thunk", GLOBAL, &x64(1, 40));
    object.relocation(section, 2, 9);

    let library = read(&object);

    let thunk = named(&library, "thunk");
    assert_eq!(
        (thunk.relocations[0].offset, thunk.relocations[0].width),
        (0, 6)
    );
}

#[test]
fn rejects_a_misaligned_instruction_relocation() {
    let mut object = Object::new(EM_AARCH64);
    let section = object.function("f", GLOBAL, &a64(1, 16));
    object.relocation(section, 6, CALL26);

    let library = read(&object);

    assert!(library.functions.is_empty());
    assert_eq!(skipped(&library, "misaligned_relocation"), 1);
}

/// Compact relocations are not read, so their functions are not either: an
/// unread relocation would be an unmasked field.
#[test]
fn rejects_functions_with_compact_relocations() {
    let mut object = Object::new(EM_X86_64);
    let section = object.function("f", GLOBAL, &x64(1, 40));
    object.relocation(section, 8, PC32);
    object.relocation_section_type = CREL;

    let library = read(&object);

    assert!(library.functions.is_empty());
    assert_eq!(skipped(&library, "unknown_relocation"), 1);
}

fn input(library: &str, data: Vec<u8>) -> Input {
    Input {
        library: library.into(),
        version: "1.0".into(),
        file: format!("lib{library}.a"),
        data,
    }
}

fn built(objects: &[Object]) -> Built {
    let members: Vec<Vec<u8>> = objects.iter().map(Object::bytes).collect();
    build(&[input("test", archive(&members))]).unwrap()
}

fn resolver(built: &Built) -> KnowledgeResolver {
    KnowledgeResolver::from_fpk3(
        Fpk3Reader::from_bytes(built.image.clone(), &OpenOptions::default()).unwrap(),
    )
}

fn identify(
    resolver: &KnowledgeResolver,
    target: TargetContext,
    language: &str,
    bytes: &[u8],
) -> Vec<FunctionMatch> {
    let context = ConsumerContext::new(language, target);
    resolver.identify_function_bytes(bytes, &context).unwrap()
}

fn usable(matches: &[FunctionMatch]) -> BTreeSet<&str> {
    matches
        .iter()
        .filter(|found| found.is_analysis_usable())
        .filter_map(|found| found.symbol_name.as_deref())
        .collect()
}

/// `mov foo@GOTPCREL(%rip), %rax` is linked as `lea foo(%rip), %rax`: a byte
/// before the relocation field changes too.
#[test]
fn identifies_a_relaxed_x86_64_function_in_linked_bytes() {
    let mut code = x64(1, 48);
    code[5..12].copy_from_slice(&[0x48, 0x8b, 0x05, 0, 0, 0, 0]);
    let mut object = Object::new(EM_X86_64);
    let section = object.function("loads", GLOBAL, &code);
    object.relocation(section, 8, REX_GOTPCRELX);
    object.relocation(section, 20, PLT32);
    let built = built(&[object]);
    let mut linked = code;
    linked[5..12].copy_from_slice(&[0x48, 0x8d, 0x05, 9, 9, 9, 9]);
    linked[20..24].copy_from_slice(&[1, 2, 3, 4]);

    let found = identify(&resolver(&built), linux_x64_target(), "c", &linked);

    assert_eq!(usable(&found), BTreeSet::from(["loads"]));
    assert_eq!(found[0].trust.verification, "tested");
    assert_eq!(found[0].trust.consumer_policy, "hint");
    assert_eq!(built.target, linux_x64_target());
    assert_eq!(built.report.usable, 1);
}

/// A call gets its offset, and `adrp; add` is linked as `nop; adr`.
#[test]
fn identifies_a_relaxed_aarch64_function_in_linked_bytes() {
    let mut code = a64(1, 16);
    code[8..12].copy_from_slice(&words(&[0x9000_0000])); // adrp x0
    code[12..16].copy_from_slice(&words(&[0x9100_0000])); // add x0, x0
    code[24..28].copy_from_slice(&words(&[0x9400_0000])); // bl
    let mut object = Object::new(EM_AARCH64);
    let section = object.function("calls", GLOBAL, &code);
    object.relocation(section, 8, ADR_PREL_PG_HI21);
    object.relocation(section, 12, ADD_ABS_LO12_NC);
    object.relocation(section, 24, CALL26);
    let built = built(&[object]);
    let mut linked = code.clone();
    linked[8..12].copy_from_slice(&words(&[0xd503_201f]));
    linked[12..16].copy_from_slice(&words(&[0x1000_1230]));
    linked[24..28].copy_from_slice(&words(&[0x9400_0123]));

    let resolver = resolver(&built);
    let found = identify(&resolver, linux_aarch64_target(), "c", &linked);

    assert_eq!(usable(&found), BTreeSet::from(["calls"]));
    assert_eq!(built.target, linux_aarch64_target());
    // One byte of an instruction that no relocation covers.
    linked[0] ^= 1;
    assert!(identify(&resolver, linux_aarch64_target(), "c", &linked).is_empty());
}

/// The local-dynamic sequence of code built with `-fno-plt`: a linker rewrites
/// all 13 bytes of it, one more than the sequence through the PLT has, and the
/// windows of the two relocations overlap.
#[test]
fn identifies_a_function_whose_rewritten_windows_overlap() {
    let mut code = x64(1, 64);
    // lea x@tlsld(%rip), %rdi; call *__tls_get_addr@GOTPCREL(%rip)
    code[8..21].copy_from_slice(&[0x48, 0x8d, 0x3d, 0, 0, 0, 0, 0xff, 0x15, 0, 0, 0, 0]);
    let mut object = Object::new(EM_X86_64);
    let section = object.function("local_dynamic", GLOBAL, &code);
    object.relocation(section, 11, TLSLD);
    object.relocation(section, 17, GOTPCRELX);
    let built = built(&[object]);
    let mut linked = code;
    // data16 data16 data16 mov %fs:0, %rax, one `data16` longer.
    linked[8..21].copy_from_slice(&[
        0x66, 0x66, 0x66, 0x66, 0x64, 0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0,
    ]);

    let resolver = resolver(&built);
    let found = identify(&resolver, linux_x64_target(), "c", &linked);

    assert_eq!(usable(&found), BTreeSet::from(["local_dynamic"]));
    linked[21] ^= 1;
    assert!(identify(&resolver, linux_x64_target(), "c", &linked).is_empty());
}

/// The general-dynamic sequence of AArch64 is rewritten through the `nop`
/// after the call, which has no relocation of its own. The linked words are
/// those that GNU ld 2.40 writes.
#[test]
fn identifies_a_relaxed_aarch64_thread_local_sequence() {
    let mut code = a64(1, 16);
    // adrp x0; add x0, x0; bl __tls_get_addr; nop
    code[8..24].copy_from_slice(&words(&[
        0x9000_0000,
        0x9100_0000,
        0x9400_0000,
        0xd503_201f,
    ]));
    let mut object = Object::new(EM_AARCH64);
    let section = object.function("general_dynamic", GLOBAL, &code);
    object.relocation(section, 8, TLSGD_ADR_PAGE21);
    object.relocation(section, 12, TLSGD_ADD_LO12_NC);
    object.relocation(section, 16, CALL26);
    let built = built(&[object]);
    let mut linked = code.clone();
    // movz x0, #0, lsl #16; movk x0, #0x14; mrs x1, tpidr_el0; add x0, x1, x0
    linked[8..24].copy_from_slice(&words(&[
        0xd2a0_0000,
        0xf280_0280,
        0xd53b_d041,
        0x8b00_0020,
    ]));

    let found = identify(&resolver(&built), linux_aarch64_target(), "c", &linked);

    assert_eq!(usable(&found), BTreeSet::from(["general_dynamic"]));
}

/// A stub that loads a constant and returns is two instructions on AArch64, 8
/// bytes, which any program has. On x86-64 such a stub is below the limit.
#[test]
fn two_aarch64_instructions_are_too_little_to_name() {
    let stub = words(&[0x5280_00e0, 0xd65f_03c0]); // mov w0, #7; ret
    let longer = words(&[0x5280_00e0, 0x1100_0400, 0xd65f_03c0]); // and add
    let mut object = Object::new(EM_AARCH64);
    object.function("seven", GLOBAL, &stub);
    object.function("eight", GLOBAL, &longer);
    let aarch64 = built(&[object]);
    let resolver_a64 = resolver(&aarch64);

    assert!(identify(&resolver_a64, linux_aarch64_target(), "c", &stub).is_empty());
    let found = identify(&resolver_a64, linux_aarch64_target(), "c", &longer);
    assert_eq!(usable(&found), BTreeSet::from(["eight"]));
    assert_eq!(aarch64.report.functions, 2);
    assert_eq!(aarch64.report.identifiable, 1);

    let code = x64(3, 8);
    let mut object = Object::new(EM_X86_64);
    object.function("eight_bytes", GLOBAL, &code);
    let x86_64 = built(&[object]);
    let found = identify(&resolver(&x86_64), linux_x64_target(), "c", &code);
    assert_eq!(usable(&found), BTreeSet::from(["eight_bytes"]));
}

#[test]
fn tags_c_plus_plus_and_rust_symbols() {
    let symbols = [
        ("copy_bytes", "c", "c-plain"),
        ("_ZN3foo3barEv", "cpp", "itanium"),
        (
            "_ZN3std2io5stdio6_print17h0123456789abcdefE",
            "rust",
            "rust-legacy",
        ),
        ("_RNvC7mycrate4main", "rust", "rust-v0"),
    ];
    let mut object = Object::new(EM_X86_64);
    for (index, (name, ..)) in symbols.iter().enumerate() {
        object.function(name, GLOBAL, &x64(index as u8 * 9 + 1, 40));
    }
    let built = built(&[object]);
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
        let found = identify(&resolver, linux_x64_target(), language, &x64(1, 40));
        assert_eq!(usable(&found), BTreeSet::from(["copy_bytes"]), "{language}");
    }
}

/// rustc writes `::` inside generic arguments as `..`, and LLVM adds suffixes
/// after a `.`: neither ends the symbol. A C++ name can hold what looks like a
/// hash, but goes on with its parameters.
#[test]
fn tags_legacy_rust_symbols_that_hold_dots() {
    let symbols = [
        (
            "_ZN42_$LT$$RF$T$u20$as$u20$core..fmt..Debug$GT$3fmt17h0123456789abcdefE",
            "rust",
            "rust-legacy",
        ),
        (
            "_ZN4core3ptr13drop_in_place17h0123456789abcdefE.llvm.12345ABCDE",
            "rust",
            "rust-legacy",
        ),
        ("_ZN3foo17h0123456789abcdefEv", "cpp", "itanium"),
    ];
    let mut object = Object::new(EM_X86_64);
    for (index, (name, ..)) in symbols.iter().enumerate() {
        object.function(name, GLOBAL, &x64(index as u8 * 9 + 1, 40));
    }

    let built = built(&[object]);

    for (name, language, scheme) in symbols {
        let symbol = built
            .records
            .iter()
            .find(|record| record["payload"]["canonical_name"] == name)
            .unwrap_or_else(|| panic!("no symbol {name}"));
        assert_eq!(symbol["language"], language, "{name}");
        assert_eq!(symbol["payload"]["scheme"], scheme, "{name}");
    }
}

#[test]
fn records_aliases_and_the_section_of_an_implementation() {
    let mut object = Object::new(EM_X86_64);
    let section = object.function("__stpcpy", GLOBAL, &x64(1, 40));
    object.symbol("stpcpy", section, 0, 40, WEAK, FUNC);
    let built = built(&[object]);

    let implementation = built
        .records
        .iter()
        .find(|record| record["record_kind"] == "implementation")
        .unwrap();

    assert_eq!(implementation["payload"]["aliases"][0], "stpcpy");
    assert_eq!(implementation["payload"]["binding"], "global");
    assert_eq!(built.report.functions, 1);
    assert_eq!(built.report.usable, 1);
}

/// An inline function is in every object that uses it; the linker keeps one.
#[test]
fn copies_of_a_comdat_function_keep_their_name() {
    let mut object = Object::new(EM_X86_64);
    let section = object.function("_Z6inlinev", WEAK, &x64(1, 40));
    object.groups.push(("_Z6inlinev".into(), vec![section]));
    let built = built(&[object.clone(), object]);

    let found = identify(&resolver(&built), linux_x64_target(), "cpp", &x64(1, 40));

    assert_eq!(found.len(), 2);
    assert_eq!(usable(&found), BTreeSet::from(["_Z6inlinev"]));
    assert_eq!(built.report.confusable, 0);
}

#[test]
fn identical_code_under_two_names_is_not_usable() {
    let mut object = Object::new(EM_X86_64);
    object.function("first", GLOBAL, &x64(1, 40));
    object.function("second", GLOBAL, &x64(1, 40));
    let built = built(&[object]);

    let found = identify(&resolver(&built), linux_x64_target(), "c", &x64(1, 40));

    assert_eq!(found.len(), 2);
    assert!(usable(&found).is_empty());
    assert_eq!(built.report.confusable, 2);
}

/// LLVM counts out the names of the code that it outlines anew in each object,
/// so the name an image would give is not the one a program has there.
#[test]
fn a_name_that_the_outliner_counted_out_is_not_usable() {
    let outlined = [
        "OUTLINED_FUNCTION_0",
        "OUTLINED_FUNCTION_2_13",
        "OUTLINED_FUNCTION_3.content.4242",
        "OUTLINED_FUNCTION_4.llvm.99",
    ];
    let named = [
        "OUTLINED_FUNCTION_",
        "OUTLINED_FUNCTION_table",
        "OUTLINED_FUNCTION_1_2_3",
        "MY_OUTLINED_FUNCTION_1",
    ];
    let mut object = Object::new(EM_AARCH64);
    for (seed, name) in outlined.iter().chain(&named).enumerate() {
        object.function(name, LOCAL, &a64(seed as u32, 8));
    }
    let built = built(&[object]);
    let resolver = resolver(&built);

    for (seed, name) in outlined.iter().chain(&named).enumerate() {
        let found = identify(&resolver, linux_aarch64_target(), "c", &a64(seed as u32, 8));
        let expected = if named.contains(name) {
            BTreeSet::from([*name])
        } else {
            BTreeSet::new()
        };
        assert_eq!(found.len(), 1, "{name}");
        assert_eq!(usable(&found), expected, "{name}");
    }
    assert_eq!(built.report.usable, 4);
    assert_eq!(built.report.confusable, 4);
}

/// Code that a program has at a function's address can as well be an outlined
/// fragment with the same bytes, so the fragment stays in the image.
#[test]
fn an_outlined_fragment_still_blocks_a_function_with_its_bytes() {
    let mut object = Object::new(EM_AARCH64);
    object.function("real", GLOBAL, &a64(1, 8));
    object.function("OUTLINED_FUNCTION_0", LOCAL, &a64(1, 8));
    let built = built(&[object]);

    let found = identify(&resolver(&built), linux_aarch64_target(), "c", &a64(1, 8));

    assert_eq!(found.len(), 2);
    assert!(usable(&found).is_empty());
    assert_eq!(built.report.confusable, 2);
}

#[test]
fn refuses_inputs_of_different_targets() {
    let mut x86 = Object::new(EM_X86_64);
    x86.function("f", GLOBAL, &x64(1, 40));
    let mut arm = Object::new(EM_AARCH64);
    arm.function("g", GLOBAL, &a64(1, 16));
    let coff_header = {
        // An x86-64 COFF object with no sections and no symbols.
        let mut bytes = 0x8664_u16.to_le_bytes().to_vec();
        bytes.resize(20, 0);
        bytes
    };

    let one_archive = build(&[input("both", archive(&[x86.bytes(), arm.bytes()]))]);
    let two_inputs = build(&[
        input("x86", archive(&[x86.bytes()])),
        input("arm", archive(&[arm.bytes()])),
    ]);
    let two_formats = build(&[input("coff", archive(&[coff_header, x86.bytes()]))]);

    for refused in [one_archive, two_inputs, two_formats] {
        let message = refused.err().expect("mixed targets").to_string();
        assert!(message.contains("mixed targets"), "{message}");
    }
}

#[test]
fn says_why_nothing_was_read() {
    let bitcode = archive(&[b"BC\xc0\xde bitcode".to_vec()]);
    for (data, reason) in [
        (thin_archive(2), "thin_archive_member: 2"),
        (bitcode, "llvm_bitcode: 1"),
    ] {
        let message = build(&[input("unread", data)])
            .err()
            .expect("nothing to identify")
            .to_string();

        assert!(message.contains(reason), "{message}");
    }
}

#[test]
fn the_command_picks_the_target_from_elf_inputs() {
    let directory = std::env::temp_dir().join(format!("fkb-names-elf-test-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let library = directory.join("libtest.a");
    let image = directory.join("names.fpk3");
    let mut object = Object::new(EM_AARCH64);
    object.function("alone", GLOBAL, &a64(1, 16));
    std::fs::write(&library, archive(&[object.bytes()])).unwrap();

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_fpk3"))
        .args(["names", "--output"])
        .arg(&image)
        .arg(format!("test@1.0={}", library.display()))
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["usable"], 1);
    assert_eq!(report["target"]["architecture"], "aarch64");
    assert_eq!(report["target"]["os"], "linux");
    std::fs::remove_dir_all(&directory).unwrap();
}

/// Inputs whose parts point at the same bytes over and over. What a reader
/// copies from them is bounded by their size, so each one is refused.
fn refused_as_repetitive(data: &[u8]) {
    match read_library(data) {
        Ok(library) => panic!(
            "read {} functions and {} skips from {} bytes",
            library.functions.len(),
            library.skipped.values().sum::<u64>(),
            data.len()
        ),
        Err(error) => assert!(error.to_string().contains("repeat"), "{error}"),
    }
}

fn u64_at(data: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(data[at..at + 8].try_into().unwrap())
}

/// Offset of the section header of type `kind` in an object of `Object::bytes`.
fn section_header(object: &[u8], kind: u32) -> usize {
    let table = u64_at(object, 40) as usize;
    let count = usize::from(u16::from_le_bytes([object[60], object[61]]));
    (0..count)
        .map(|index| table + index * 64)
        .find(|at| object[at + 4..at + 8] == kind.to_le_bytes())
        .unwrap_or_else(|| panic!("no section of type {kind}"))
}

#[test]
fn functions_that_overlap_do_not_multiply_the_code() {
    let code = x64(1, 0x8000);
    let mut object = Object::new(EM_X86_64);
    let section = object.section(".text", &code);
    for start in 0..400_u64 {
        let size = code.len() as u64 - start;
        object.symbol(&format!("f{start}"), section, start, size, GLOBAL, FUNC);
    }

    refused_as_repetitive(&object.bytes());
}

/// Hand-written assembly gives a few entry points to one body.
#[test]
fn reads_entry_points_that_share_a_body() {
    let code = x64(1, 4096);
    let mut object = Object::new(EM_X86_64);
    let section = object.section(".text", &code);
    for (name, start) in [("mempcpy", 0), ("memcpy", 8), ("memmove", 16)] {
        object.symbol(name, section, start, 4096 - start, GLOBAL, FUNC);
    }

    let library = read(&object);

    assert_eq!(library.functions.len(), 3);
    assert_eq!(named(&library, "memmove").code, code[16..]);
}

#[test]
fn relocation_sections_that_share_their_entries_are_refused() {
    let mut object = Object::new(EM_X86_64);
    let section = object.function("f", GLOBAL, &x64(1, 4096));
    for entry in 0..1000 {
        object.relocation(section, entry * 4, PC32);
    }
    let mut data = object.bytes();
    // 100 more headers of the same relocation section.
    let header = section_header(&data, 4);
    let copy = data[header..header + 64].to_vec();
    for _ in 0..100 {
        data.extend_from_slice(&copy);
    }
    let count = u16::from_le_bytes([data[60], data[61]]) + 100;
    data[60..62].copy_from_slice(&count.to_le_bytes());

    refused_as_repetitive(&data);
}

#[test]
fn a_long_name_shared_by_many_symbols_is_refused() {
    let long = "n".repeat(20_000);
    let mut object = Object::new(EM_X86_64);
    let section = object.section(".text", &x64(1, 4096));
    object.symbol(&long, section, 0, 16, GLOBAL, FUNC);
    for start in 1..200 {
        object.symbol("short", section, start * 16, 16, GLOBAL, FUNC);
    }
    let mut data = object.bytes();
    // Every symbol takes the name of the first one.
    let header = section_header(&data, 2);
    let offset = u64_at(&data, header + 24) as usize;
    let size = u64_at(&data, header + 32) as usize;
    let name = data[offset + 24..offset + 28].to_vec();
    for symbol in (offset + 48..offset + size).step_by(24) {
        data[symbol..symbol + 4].copy_from_slice(&name);
    }

    refused_as_repetitive(&data);
}

/// An AIX big archive is read through a table of member offsets, which can
/// name one member any number of times.
#[test]
fn a_member_listed_over_and_over_is_refused() {
    let object = {
        let mut object = Object::new(EM_X86_64);
        object.function("f", GLOBAL, &x64(1, 4096));
        object.bytes()
    };
    let member = |name: &str, content: &[u8]| {
        let mut out = format!(
            "{:<20}{:<20}{:<20}{:<12}{:<12}{:<12}{:<12}{:<4}{name}",
            content.len(),
            0,
            0,
            0,
            0,
            0,
            644,
            name.len()
        )
        .into_bytes();
        if out.len() % 2 == 1 {
            out.push(0);
        }
        out.extend_from_slice(b"`\n");
        out.extend_from_slice(content);
        if out.len() % 2 == 1 {
            out.push(0);
        }
        out
    };
    const FILE_HEADER: usize = 128;
    let first = member("m0", &object);
    let entries = 100;
    let mut table = format!("{entries:<20}").into_bytes();
    for _ in 0..entries {
        table.extend_from_slice(format!("{FILE_HEADER:<20}").as_bytes());
    }
    let mut data = b"<bigaf>\n".to_vec();
    for offset in [FILE_HEADER + first.len(), 0, 0, FILE_HEADER, FILE_HEADER, 0] {
        data.extend_from_slice(format!("{offset:<20}").as_bytes());
    }
    assert_eq!(data.len(), FILE_HEADER);
    data.extend_from_slice(&first);
    data.extend(member("", &table));

    refused_as_repetitive(&data);
}

/// A function that only makes a system call is bytes that every runtime has
/// under a name of its own: Go's `runtime.osyield` is musl's `thrd_yield`.
#[test]
fn a_bare_system_call_is_too_little_to_name() {
    const ENDBR64: [u8; 4] = [0xf3, 0x0f, 0x1e, 0xfa];
    // mov $24, %eax; syscall; ret
    let plain = [0xb8, 24, 0, 0, 0, 0x0f, 0x05, 0xc3].to_vec();
    let marked = [ENDBR64.as_slice(), &plain].concat();
    // xor %eax, %eax is the number of `read`.
    let zero = [ENDBR64.as_slice(), &[0x31, 0xc0, 0x0f, 0x05, 0xc3]].concat();
    // mov $24, %eax; syscall; neg %eax; ret
    let more = [0xb8, 24, 0, 0, 0, 0x0f, 0x05, 0xf7, 0xd8, 0xc3].to_vec();
    let mut object = Object::new(EM_X86_64);
    for (name, code) in [("plain", &plain), ("marked", &marked), ("zero", &zero)] {
        object.function(name, GLOBAL, code);
    }
    object.function("more", GLOBAL, &more);
    let x86_64 = built(&[object]);
    let resolver_x86 = resolver(&x86_64);

    for code in [&plain, &marked, &zero] {
        assert!(identify(&resolver_x86, linux_x64_target(), "c", code).is_empty());
    }
    let found = identify(&resolver_x86, linux_x64_target(), "c", &more);
    assert_eq!(usable(&found), BTreeSet::from(["more"]));
    assert_eq!(x86_64.report.identifiable, 1);

    const SVC: u32 = 0xd400_0001;
    const RET: u32 = 0xd65f_03c0;
    const BTI_C: u32 = 0xd503_245f;
    let stubs = [
        // mov x8, #124 as compilers write it, mov w8, and as Go writes it.
        words(&[0xd280_0f88, SVC, RET]),
        words(&[0x5280_0f88, SVC, RET]),
        words(&[0xb27e_13e8, SVC, RET]),
        words(&[BTI_C, 0xd280_0f88, SVC, RET]),
    ];
    // ... svc #0; neg x0, x0; ret
    let more = words(&[0xd280_0f88, SVC, 0xcb00_03e0, RET]);
    let mut object = Object::new(EM_AARCH64);
    for (index, code) in stubs.iter().enumerate() {
        object.function(&format!("stub{index}"), GLOBAL, code);
    }
    object.function("more", GLOBAL, &more);
    let aarch64 = built(&[object]);
    let resolver_a64 = resolver(&aarch64);

    for code in &stubs {
        assert!(identify(&resolver_a64, linux_aarch64_target(), "c", code).is_empty());
    }
    let found = identify(&resolver_a64, linux_aarch64_target(), "c", &more);
    assert_eq!(usable(&found), BTreeSet::from(["more"]));
    assert_eq!(aarch64.report.identifiable, 1);
}

#[test]
fn the_report_counts_each_input_on_its_own() {
    let shared = x64(7, 40);
    let mut first = Object::new(EM_X86_64);
    first.function("one", GLOBAL, &x64(1, 40));
    first.function("shared_a", GLOBAL, &shared);
    let mut second = Object::new(EM_X86_64);
    second.function("shared_b", GLOBAL, &shared);

    let built = build(&[
        input("a", archive(&[first.bytes()])),
        input("b", archive(&[second.bytes(), b"not an object".to_vec()])),
    ])
    .unwrap();

    let counts: Vec<[u64; 4]> = built
        .report
        .inputs
        .iter()
        .map(|one| [one.functions, one.identifiable, one.usable, one.confusable])
        .collect();
    assert_eq!(counts, [[2, 2, 1, 1], [1, 1, 0, 1]]);
    assert!(built.report.inputs[0].skipped.is_empty());
    assert_eq!(
        built.report.inputs[1].skipped, built.report.skipped,
        "the only skipped member is in the second input"
    );
    assert_eq!(built.report.skipped["not_elf"], 1);
}

#[test]
fn tells_the_targets_of_a_library() {
    let mut x86 = Object::new(EM_X86_64);
    x86.function("one", GLOBAL, &x64(1, 40));
    assert_eq!(
        targets(&archive(&[x86.bytes()])).unwrap(),
        [linux_x64_target()]
    );
    let mut arm = Object::new(EM_AARCH64);
    arm.function("one", GLOBAL, &a64(1, 8));
    assert_eq!(targets(&arm.bytes()).unwrap(), [linux_aarch64_target()]);
    assert!(targets(b"!<arch>\n").unwrap().is_empty());
    assert!(targets(b"neither").is_err());
}
