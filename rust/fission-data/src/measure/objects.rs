//! The objects of `ar` archives and the functions of an object.

use std::collections::HashSet;

use crate::elf::Object;
use crate::error::{Error, Result};

const ARCHIVE_MAGIC: &[u8] = b"!<arch>\n";
const MEMBER_HEADER: usize = 60;
/// Members that are tables of the archive itself.
const TABLES: [&[u8]; 3] = [b"/", b"//", b"/SYM64/"];
/// `e_type` of a relocatable object and `e_machine` of x86-64.
const RELOCATABLE_X86_64: [u8; 4] = [1, 0, 62, 0];
const SHT_SYMTAB: u32 = 2;
const SHF_EXECINSTR: u64 = 4;
const STT_FUNC: u8 = 2;

/// The objects of an `ar` archive, without its symbol and name tables. Other
/// files, thin archives included, have none.
pub fn members(data: &[u8]) -> Result<Vec<&[u8]>> {
    let mut found = Vec::new();
    if !data.starts_with(ARCHIVE_MAGIC) {
        return Ok(found);
    }
    let mut at = ARCHIVE_MAGIC.len();
    while let Some(header) = data.get(at..at + MEMBER_HEADER) {
        let size: usize = std::str::from_utf8(&header[48..58])
            .ok()
            .and_then(|field| field.trim().parse().ok())
            .ok_or_else(|| Error::value(format!("invalid archive member size at byte {at}")))?;
        let start = at + MEMBER_HEADER;
        let end = start.saturating_add(size).min(data.len());
        if !TABLES.contains(&header[..16].trim_ascii_end()) {
            found.push(&data[start..end]);
        }
        at = start + size + size % 2;
    }
    Ok(found)
}

pub(super) struct Function<'a> {
    pub name: String,
    /// Index of the section that holds the code.
    pub section: usize,
    /// Offset in that section.
    pub start: u64,
    pub size: u64,
    /// The bytes of the function that are in the file.
    pub code: &'a [u8],
}

/// The functions of an x86-64 object in symbol order, one for aliases of the
/// same code, and the object. Other files have none.
pub(super) fn functions(data: &[u8]) -> Result<Option<(Object<'_>, Vec<Function<'_>>)>> {
    // An object without section headers has no symbols either.
    if data.get(16..20) != Some(&RELOCATABLE_X86_64) || data.get(60..62) == Some(&[0, 0]) {
        return Ok(None);
    }
    if !data.starts_with(b"\x7fELF\x02\x01") {
        return Ok(None);
    }
    let object = Object::parse(data, "archive member")?;
    let sections = object.sections();
    if sections.iter().all(|section| section.kind != SHT_SYMTAB) {
        return Ok(None);
    }
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    for symbol in object.symbols()? {
        let index = usize::from(symbol.section);
        if symbol.kind != STT_FUNC || symbol.size == 0 || index == 0 {
            continue;
        }
        let Some(home) = sections.get(index) else {
            continue;
        };
        if home.flags & SHF_EXECINSTR == 0 || !seen.insert((index, symbol.value, symbol.size)) {
            continue;
        }
        let clamp =
            |offset: u128| usize::try_from(offset).map_or(data.len(), |o| o.min(data.len()));
        let start = u128::from(home.offset) + u128::from(symbol.value);
        let code = &data[clamp(start)..clamp(start + u128::from(symbol.size))];
        found.push(Function {
            name: symbol.name,
            section: index,
            start: symbol.value,
            size: symbol.size,
            code,
        });
    }
    Ok(Some((object, found)))
}
