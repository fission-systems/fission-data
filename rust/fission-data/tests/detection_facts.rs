//! What is read from a binary, and what a fixture keeps of it.

use fission_data::detection::facts::{Binary, Needles};
use fission_kb::detection::{BinaryFormat, RuleSet};

const SHT_PROGBITS: u32 = 1;
const SHT_STRTAB: u32 = 3;
const SHT_NOBITS: u32 = 8;
const SHT_GNU_VERNEED: u32 = 0x6fff_fffe;

struct Section {
    name: &'static str,
    kind: u32,
    link: u32,
    info: u32,
    data: Vec<u8>,
}

/// A 64-bit little-endian x86-64 ELF file with the sections and a `.shstrtab`.
fn elf(mut sections: Vec<Section>) -> Vec<u8> {
    let mut names = vec![0_u8];
    let mut name_offsets = Vec::new();
    for section in &sections {
        name_offsets.push(names.len() as u32);
        names.extend_from_slice(section.name.as_bytes());
        names.push(0);
    }
    name_offsets.push(names.len() as u32);
    names.extend_from_slice(b".shstrtab\0");
    sections.push(Section {
        name: ".shstrtab",
        kind: SHT_STRTAB,
        link: 0,
        info: 0,
        data: names,
    });

    let mut body = Vec::new();
    let mut offsets = Vec::new();
    for section in &sections {
        while body.len() % 8 != 0 {
            body.push(0);
        }
        offsets.push(64 + body.len() as u64);
        if section.kind != SHT_NOBITS {
            body.extend_from_slice(&section.data);
        }
    }
    while body.len() % 8 != 0 {
        body.push(0);
    }

    let mut file = Vec::new();
    file.extend_from_slice(b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0");
    file.extend_from_slice(&2_u16.to_le_bytes()); // ET_EXEC
    file.extend_from_slice(&62_u16.to_le_bytes()); // EM_X86_64
    file.extend_from_slice(&1_u32.to_le_bytes());
    file.extend_from_slice(&0_u64.to_le_bytes()); // entry
    file.extend_from_slice(&0_u64.to_le_bytes()); // program headers
    file.extend_from_slice(&(64 + body.len() as u64).to_le_bytes());
    file.extend_from_slice(&0_u32.to_le_bytes());
    for half in [64_u16, 56, 0, 64, sections.len() as u16 + 1] {
        file.extend_from_slice(&half.to_le_bytes());
    }
    file.extend_from_slice(&(sections.len() as u16).to_le_bytes());
    file.extend_from_slice(&body);
    file.extend_from_slice(&[0; 64]); // the null section header
    for ((section, name), offset) in sections.iter().zip(&name_offsets).zip(&offsets) {
        file.extend_from_slice(&name.to_le_bytes());
        file.extend_from_slice(&section.kind.to_le_bytes());
        file.extend_from_slice(&0_u64.to_le_bytes()); // flags
        file.extend_from_slice(&0_u64.to_le_bytes()); // address
        file.extend_from_slice(&offset.to_le_bytes());
        file.extend_from_slice(&(section.data.len() as u64).to_le_bytes());
        file.extend_from_slice(&section.link.to_le_bytes());
        file.extend_from_slice(&section.info.to_le_bytes());
        file.extend_from_slice(&1_u64.to_le_bytes());
        file.extend_from_slice(&0_u64.to_le_bytes());
    }
    file
}

fn section(name: &'static str, data: &[u8]) -> Section {
    Section {
        name,
        kind: SHT_PROGBITS,
        link: 0,
        info: 0,
        data: data.to_vec(),
    }
}

/// A file that requires `versions` of one library.
fn elf_requiring(versions: &[&str], comment: &[u8]) -> Vec<u8> {
    let mut strings = b"\0libc.so.6\0".to_vec();
    let mut verneed = Vec::new();
    verneed.extend_from_slice(&1_u16.to_le_bytes());
    verneed.extend_from_slice(&(versions.len() as u16).to_le_bytes());
    verneed.extend_from_slice(&1_u32.to_le_bytes()); // vn_file
    verneed.extend_from_slice(&16_u32.to_le_bytes()); // vn_aux
    verneed.extend_from_slice(&0_u32.to_le_bytes()); // vn_next
    for (index, version) in versions.iter().enumerate() {
        let name = strings.len() as u32;
        strings.extend_from_slice(version.as_bytes());
        strings.push(0);
        let next: u32 = if index + 1 == versions.len() { 0 } else { 16 };
        verneed.extend_from_slice(&0_u32.to_le_bytes()); // vna_hash
        verneed.extend_from_slice(&0_u16.to_le_bytes()); // vna_flags
        verneed.extend_from_slice(&(index as u16 + 2).to_le_bytes());
        verneed.extend_from_slice(&name.to_le_bytes());
        verneed.extend_from_slice(&next.to_le_bytes());
    }
    elf(vec![
        section(".comment", comment),
        Section {
            name: ".dynstr",
            kind: SHT_STRTAB,
            link: 0,
            info: 0,
            data: strings,
        },
        Section {
            name: ".gnu.version_r",
            kind: SHT_GNU_VERNEED,
            link: 2,
            info: 1,
            data: verneed,
        },
    ])
}

fn rules(json: &str) -> RuleSet {
    RuleSet::from_json(
        format!(r#"{{"schema":"fission-kb/detection-rules/1","rules":{json}}}"#).as_bytes(),
    )
    .unwrap()
}

fn comment_rules() -> RuleSet {
    rules(
        r#"[{"id":"gcc-elf","target":{"compiler":"gcc"},"binary_format":"elf",
             "requires":[{"section_string":{"section":".comment","contains":"GCC: ("}}],
             "version":{"in_string_after":") "}}]"#,
    )
}

#[test]
fn an_elf_file_gives_its_sections_and_required_versions() {
    let data = elf_requiring(
        &["GLIBC_2.34", "GLIBC_2.2.5"],
        b"GCC: (GNU) 14.4.0\0Linker: LLD 1.0\0",
    );
    let binary = Binary::parse(&data).unwrap();
    assert_eq!(binary.format, BinaryFormat::Elf);
    assert_eq!(binary.architecture, "x86_64");
    assert_eq!(binary.required_versions, ["GLIBC_2.34", "GLIBC_2.2.5"]);
    assert_eq!(binary.rich_header, None);
    assert_eq!(binary.linker_version, None);
    let comment = binary
        .sections
        .iter()
        .find(|section| section.name == ".comment")
        .unwrap();
    assert_eq!(comment.bytes, b"GCC: (GNU) 14.4.0\0Linker: LLD 1.0\0");
    let matches = comment_rules().matches(&binary.facts()).unwrap();
    assert_eq!(matches[0].version.as_deref(), Some("14.4.0"));
}

#[test]
fn a_file_that_is_no_supported_binary_is_refused() {
    for data in [&b"not a binary"[..], &[0_u8; 100], b"\x7fELF"] {
        assert!(Binary::parse(data).is_err(), "{data:?}");
    }
}

#[test]
fn pruning_keeps_the_strings_that_a_rule_can_match_and_nothing_else() {
    let data = elf(vec![
        section(
            ".comment",
            b"GCC: (GNU) 14.4.0\0Linker: LLD 1.0\0GCC: (GNU) 14.4.0\0",
        ),
        section(".rodata", b"GCC: (GNU) 9.9.9\0"),
    ]);
    let binary = Binary::parse(&data).unwrap();
    let pruned = binary.pruned(&Needles::of(&comment_rules()).unwrap());
    let kept: Vec<(&str, &[u8])> = pruned
        .sections
        .iter()
        .map(|section| (section.name.as_str(), section.bytes.as_slice()))
        .collect();
    // `.rodata` is not a section that a rule looks at.
    assert_eq!(kept, [(".comment", &b"GCC: (GNU) 14.4.0\0"[..])]);
}

#[test]
fn a_long_string_is_cut_around_what_a_rule_looks_for() {
    let mut long = "a".repeat(5000);
    long.push_str("GCC: (GNU) 14.4.0");
    long.push_str(&"b".repeat(5000));
    let data = elf(vec![section(".comment", long.as_bytes())]);
    let binary = Binary::parse(&data).unwrap();
    let rules = comment_rules();
    let pruned = binary.pruned(&Needles::of(&rules).unwrap());
    assert!(pruned.sections[0].bytes.len() < 1200);
    assert_eq!(
        rules.matches(&pruned.facts()).unwrap()[0].version,
        rules.matches(&binary.facts()).unwrap()[0].version
    );
}

#[test]
fn needles_are_those_of_every_condition() {
    let with_exclusion = rules(
        r#"[{"id":"gcc-elf","target":{"compiler":"gcc"},"binary_format":"elf",
             "requires":[{"section_string":{"section":".comment","contains":"GCC: ("}}],
             "excludes":[{"section_string":{"section":".go.buildinfo","equals":" Go buildinf:"}}]}]"#,
    );
    let data = elf(vec![
        section(".comment", b"GCC: (GNU) 14.4.0\0"),
        section(".go.buildinfo", b"\xff Go buildinf:\x08\x02other"),
    ]);
    let binary = Binary::parse(&data).unwrap();
    let pruned = binary.pruned(&Needles::of(&with_exclusion).unwrap());
    assert!(with_exclusion.matches(&pruned.facts()).unwrap().is_empty());
    assert_ne!(
        Needles::of(&with_exclusion)
            .unwrap()
            .sha256(BinaryFormat::Elf),
        Needles::of(&comment_rules())
            .unwrap()
            .sha256(BinaryFormat::Elf)
    );
}

#[test]
fn the_digest_of_a_format_covers_the_conditions_of_that_format_only() {
    let both = rules(
        r#"[{"id":"gcc-elf","target":{"compiler":"gcc"},"binary_format":"elf",
             "requires":[{"section_string":{"section":".comment","contains":"GCC: ("}}],
             "version":{"in_string_after":") "}},
            {"id":"gcc-pe","target":{"compiler":"gcc"},"binary_format":"pe",
             "requires":[{"section_string":{"section":".rdata","contains":"GCC: ("}}]}]"#,
    );
    let digest = |rules: &RuleSet, format| Needles::of(rules).unwrap().sha256(format);
    assert_eq!(
        digest(&both, BinaryFormat::Elf),
        digest(&comment_rules(), BinaryFormat::Elf)
    );
    assert_ne!(
        digest(&both, BinaryFormat::Pe),
        digest(&comment_rules(), BinaryFormat::Pe)
    );
}

#[test]
fn facts_survive_the_fixture_form() {
    let data = elf_requiring(&["GLIBC_2.34"], b"GCC: (GNU) 14.4.0\0");
    let binary = Binary::parse(&data).unwrap();
    let pruned = binary.pruned(&Needles::of(&comment_rules()).unwrap());
    let value = pruned.to_value().unwrap();
    assert_eq!(Binary::from_value(&value).unwrap(), pruned);
}
