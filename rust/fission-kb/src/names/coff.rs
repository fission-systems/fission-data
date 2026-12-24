//! Functions of x86-64 COFF libraries.
//!
//! COFF symbols have no size. A function ends at the next function symbol of
//! its section, or at the end of the section, without the `int3` padding.

use std::collections::{BTreeMap, BTreeSet};

use object::read::archive::ArchiveFile;
use object::{
    Architecture, FileKind, Object, ObjectSection, ObjectSymbol, RelocationFlags, SectionKind,
    SymbolKind,
};

use crate::error::{Error, Result};

const INT3: u8 = 0xcc;

/// One field that the linker fills in.
#[derive(Debug, Clone, Copy)]
pub struct Relocation {
    /// From the start of the function.
    pub offset: u32,
    /// `IMAGE_REL_AMD64_*`.
    pub kind: u16,
    pub width: u8,
}

#[derive(Debug, Clone)]
pub struct CoffFunction {
    pub name: String,
    pub global: bool,
    /// Archive member, as `name#index`.
    pub member: String,
    /// Offset in the member's code section.
    pub address: u64,
    pub code: Vec<u8>,
    /// Ascending by offset.
    pub relocations: Vec<Relocation>,
}

#[derive(Debug, Clone, Default)]
pub struct CoffLibrary {
    pub functions: Vec<CoffFunction>,
    /// Members and functions that were not read, by reason.
    pub skipped: BTreeMap<String, u64>,
}

impl CoffLibrary {
    fn skip(&mut self, reason: &str) {
        *self.skipped.entry(reason.to_owned()).or_default() += 1;
    }
}

fn invalid(error: impl std::fmt::Display) -> Error {
    Error::Generation(format!("not a readable library: {error}"))
}

/// Size of the field of an `IMAGE_REL_AMD64_*` relocation. `None` for types
/// whose field this reader does not know.
fn width(kind: u16) -> Option<u8> {
    match kind {
        0x1 => Some(8),       // ADDR64
        0x2..=0x9 => Some(4), // ADDR32, ADDR32NB, REL32..REL32_5
        0xa => Some(2),       // SECTION
        0xb | 0xd => Some(4), // SECREL, TOKEN
        0xc => Some(1),       // SECREL7
        _ => None,
    }
}

/// Read every function of the x86-64 objects in the archive `data`.
pub fn read_library(data: &[u8]) -> Result<CoffLibrary> {
    let archive = ArchiveFile::parse(data).map_err(invalid)?;
    let mut library = CoffLibrary::default();
    for (index, member) in archive.members().enumerate() {
        let member = member.map_err(invalid)?;
        let content = member.data(data).map_err(invalid)?;
        match FileKind::parse(content) {
            Ok(FileKind::Coff | FileKind::CoffBig) => {}
            Ok(FileKind::CoffImport) => {
                library.skip("import");
                continue;
            }
            // Among others, objects of link-time code generation.
            _ => {
                library.skip("not_coff");
                continue;
            }
        }
        let name = String::from_utf8_lossy(member.name()).into_owned();
        read_object(content, &format!("{name}#{index}"), &mut library);
    }
    Ok(library)
}

fn read_object(data: &[u8], member: &str, library: &mut CoffLibrary) {
    let Ok(object) = object::File::parse(data) else {
        library.skip("unreadable");
        return;
    };
    if object.architecture() != Architecture::X86_64 {
        library.skip("other_machine");
        return;
    }
    let mut symbols = BTreeMap::new();
    for symbol in object.symbols() {
        let (SymbolKind::Text, Some(section)) = (symbol.kind(), symbol.section_index()) else {
            continue;
        };
        let Ok(name) = symbol.name_bytes() else {
            library.skip("unnamed_symbol");
            continue;
        };
        symbols
            .entry(section.0)
            .or_insert_with(BTreeSet::new)
            .insert((
                symbol.address(),
                String::from_utf8_lossy(name).into_owned(),
                symbol.is_global(),
            ));
    }
    for section in object.sections() {
        let Some(symbols) = symbols.get(&section.index().0) else {
            continue;
        };
        if section.kind() != SectionKind::Text {
            continue;
        }
        let Ok(content) = section.data() else {
            library.skip("unreadable");
            continue;
        };
        let mut relocations: Vec<(u64, u16)> = section
            .relocations()
            .filter_map(|(offset, relocation)| match relocation.flags() {
                // Type 0 marks a relocation that the linker ignores.
                RelocationFlags::Coff { typ } if typ != 0 => Some((offset, typ)),
                _ => None,
            })
            .collect();
        relocations.sort_unstable();
        let starts: BTreeSet<u64> = symbols.iter().map(|(address, ..)| *address).collect();
        for (address, name, global) in symbols {
            let end = starts
                .range(address + 1..)
                .next()
                .copied()
                .unwrap_or(content.len() as u64);
            let Some(body) = content.get(*address as usize..end as usize) else {
                library.skip("unreadable");
                continue;
            };
            let first = relocations.partition_point(|(offset, _)| offset < address);
            let inside = &relocations[first..];
            let inside = &inside[..inside.partition_point(|(offset, _)| *offset < end)];
            let Some(inside) = inside
                .iter()
                .map(|(offset, kind)| {
                    Some(Relocation {
                        offset: u32::try_from(offset - address).ok()?,
                        kind: *kind,
                        width: width(*kind)?,
                    })
                })
                .collect::<Option<Vec<_>>>()
            else {
                library.skip("unknown_relocation");
                continue;
            };
            // Padding is dropped, but never a byte that the linker fills in.
            let floor = inside
                .iter()
                .map(|relocation| relocation.offset as usize + usize::from(relocation.width))
                .max()
                .unwrap_or(0);
            if floor > body.len() {
                library.skip("relocation_past_end");
                continue;
            }
            let mut len = body.len();
            while len > floor && body[len - 1] == INT3 {
                len -= 1;
            }
            if len == 0 {
                continue;
            }
            library.functions.push(CoffFunction {
                name: name.clone(),
                global: *global,
                member: member.to_owned(),
                address: *address,
                code: body[..len].to_vec(),
                relocations: inside,
            });
        }
    }
}
