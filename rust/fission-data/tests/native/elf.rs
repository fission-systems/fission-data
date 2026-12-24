//! The shared ELF object reader. The cases follow
//! `tests/test_elf_extractor.py`.

use fission_data::elf::{Object, Relocation, Symbol};

use crate::support::Elf;

fn rejection(data: &[u8]) -> String {
    let parsed = Object::parse(data, "bad.o").and_then(|object| {
        let symbols = object.symbols()?;
        let text = object.section(".text").map_or(0, |(index, _)| index);
        object.relocations(text)?;
        Ok(symbols)
    });
    parsed.unwrap_err().to_string()
}

fn sample() -> Vec<u8> {
    Elf {
        text: &[0x90; 16],
        symbols: &[("first", 2, 1, 1, 0, 8), ("second", 2, 2, 1, 8, 8)],
        relocations: &[(2, 4, "second", -4), (10, 2, "first", -4)],
        ..Elf::default()
    }
    .build()
}

/// The offset of field `field` (in bytes) of section header `index`.
fn header_field(data: &[u8], index: usize, field: usize) -> usize {
    let table = u64::from_le_bytes(data[40..48].try_into().unwrap()) as usize;
    table + 64 * index + field
}

fn put(data: &mut [u8], offset: usize, value: &[u8]) {
    data[offset..offset + value.len()].copy_from_slice(value);
}

#[test]
fn sections_symbols_and_relocations_are_read() {
    let data = sample();
    let object = Object::parse(&data, "sample.o").unwrap();
    let (index, text) = object.section(".text").unwrap();
    assert_eq!(index, 1);
    assert_eq!(object.contents(text), [0x90; 16]);
    assert!(object.section(".bss").is_none());
    let symbols = object.symbols().unwrap();
    assert_eq!(symbols.len(), 3, "with the null symbol");
    assert_eq!(
        symbols[2],
        Symbol {
            name: "second".to_owned(),
            kind: 2,
            binding: 2,
            section: 1,
            value: 8,
            size: 8,
        }
    );
    assert_eq!(
        object.relocations(index).unwrap(),
        [
            Relocation { offset: 2, kind: 4 },
            Relocation {
                offset: 10,
                kind: 2
            },
        ]
    );
    assert!(object.relocations(index + 1).unwrap().is_empty());
}

#[test]
fn non_elf_non_little_endian_and_non_x86_64_are_rejected() {
    let expected = "bad.o: expected ELF64 little-endian";
    let text = [0x90];
    for data in [
        b"not an elf".to_vec(),
        b"\x7fELF".to_vec(),
        Vec::new(),
        Elf {
            text: &text,
            class: 1,
            ..Elf::default()
        }
        .build(),
        Elf {
            text: &text,
            data: 2,
            ..Elf::default()
        }
        .build(),
    ] {
        assert_eq!(rejection(&data), expected);
    }
    let arm = Elf {
        text: &text,
        machine: 183,
        ..Elf::default()
    };
    assert_eq!(rejection(&arm.build()), "bad.o: not x86_64 (e_machine=183)");
}

#[test]
fn an_unexpected_section_header_size_is_rejected() {
    let mut data = sample();
    put(&mut data, 58, &40_u16.to_le_bytes());
    assert_eq!(rejection(&data), "bad.o: unexpected section header size 40");
}

#[test]
fn a_missing_symbol_table_is_rejected() {
    let data = Elf {
        text: &[0x90],
        symtab: false,
        ..Elf::default()
    }
    .build();
    assert_eq!(rejection(&data), "bad.o: missing .symtab");
}

#[test]
fn an_unterminated_name_is_rejected() {
    let mut data = sample();
    let names = u16::from_le_bytes(data[62..64].try_into().unwrap()).into();
    let size = header_field(&data, names, 32);
    let length = u64::from_le_bytes(data[size..size + 8].try_into().unwrap());
    put(&mut data, size, &(length - 1).to_le_bytes());
    assert_eq!(rejection(&data), "unterminated string in ELF string table");
}

#[test]
fn structures_outside_the_file_are_rejected() {
    let base = sample();
    let changed = |offset: usize, value: &[u8]| {
        let mut data = base.clone();
        put(&mut data, offset, value);
        rejection(&data)
    };
    assert_eq!(rejection(&base[..40]), "bad.o: truncated ELF header");
    assert_eq!(
        rejection(&base[..base.len() - 1]),
        "bad.o: section header 5 is outside the file"
    );
    assert_eq!(
        changed(62, &99_u16.to_le_bytes()),
        "bad.o: section name table index 99 is out of range"
    );
    // The symbol table: its string table index, then its size.
    assert_eq!(
        changed(header_field(&base, 3, 40), &99_u32.to_le_bytes()),
        "bad.o: symbol string table index 99 is out of range"
    );
    // A symbol table that claims to be longer reads other bytes as symbols
    // until a name is not there, as `tools/build_functiondb.py` does.
    assert_eq!(
        changed(header_field(&base, 3, 32), &u64::MAX.to_le_bytes()),
        "unterminated string in ELF string table"
    );
    let past_end = changed(header_field(&base, 4, 32), &u64::MAX.to_le_bytes());
    assert!(past_end.ends_with("is outside the file"), "{past_end}");
    // With nothing but the table left to read, the symbol itself is outside.
    let symtab = header_field(&base, 3, 24);
    assert_eq!(
        changed(symtab, &(base.len() as u64 - 8).to_le_bytes()),
        "bad.o: symbol 0 is outside the file"
    );
}

/// Section contents are cut at the end of the file, as a Python slice is.
#[test]
fn contents_are_cut_at_the_end_of_the_file() {
    let mut data = sample();
    let size = header_field(&data, 1, 32);
    put(&mut data, size, &u64::MAX.to_le_bytes());
    let object = Object::parse(&data, "long.o").unwrap();
    let (_, text) = object.section(".text").unwrap();
    assert_eq!(object.contents(text).len(), data.len() - 64);
}
