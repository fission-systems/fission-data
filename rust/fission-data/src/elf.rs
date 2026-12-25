//! The shared reader of ELF64 little-endian relocatable objects for x86-64,
//! as the compile stage produces them.
//!
//! It accepts and rejects what the reader of the first, Python, builder did:
//! the contents of a section are cut at the end of the file, a name is read to
//! its NUL, and a header, symbol or relocation outside the file is an error.

use std::collections::HashMap;

use crate::error::{Error, Result};

const MAGIC: &[u8] = b"\x7fELF";
const CLASS_64: u8 = 2;
const LITTLE_ENDIAN: u8 = 1;
const EM_X86_64: u16 = 62;
const HEADER_SIZE: usize = 64;
const SECTION_HEADER_SIZE: u16 = 64;
const SYMBOL_SIZE: usize = 24;
const SHT_SYMTAB: u32 = 2;
const SHT_RELA: u32 = 4;
const SHT_REL: u32 = 9;
const RELA_SIZE: usize = 24;
const REL_SIZE: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub name: String,
    /// `sh_type`.
    pub kind: u32,
    /// `sh_flags`.
    pub flags: u64,
    /// Where the section is loaded, zero in a relocatable object.
    pub address: u64,
    pub offset: u64,
    pub size: u64,
    pub link: u32,
    pub info: u32,
    pub entry_size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Symbol {
    pub name: String,
    /// The type half of `st_info`.
    pub kind: u8,
    /// The binding half of `st_info`.
    pub binding: u8,
    /// `st_shndx`.
    pub section: u16,
    pub value: u64,
    pub size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Relocation {
    pub offset: u64,
    /// The type half of `r_info`.
    pub kind: u32,
}

/// An object file whose section headers have been read.
#[derive(Debug)]
pub struct Object<'a> {
    data: &'a [u8],
    name: &'a str,
    sections: Vec<Section>,
}

/// The `N` bytes at `offset`, if the file holds them.
fn bytes<const N: usize>(data: &[u8], offset: u128) -> Option<[u8; N]> {
    let start = usize::try_from(offset).ok()?;
    data.get(start..start.checked_add(N)?)?.try_into().ok()
}

fn u16_at(raw: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(std::array::from_fn(|i| raw[offset + i]))
}

fn u32_at(raw: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(std::array::from_fn(|i| raw[offset + i]))
}

fn u64_at(raw: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(std::array::from_fn(|i| raw[offset + i]))
}

/// The part of the file from `start` up to `end`, both cut at its end.
fn cut(data: &[u8], start: u128, end: u128) -> &[u8] {
    let clamp = |offset: u128| usize::try_from(offset).map_or(data.len(), |o| o.min(data.len()));
    data.get(clamp(start)..clamp(end)).unwrap_or_default()
}

/// The NUL-terminated string at `offset` of a string table.
fn string(data: &[u8], table: &Section, offset: u32) -> Result<String> {
    let start = u128::from(table.offset) + u128::from(offset);
    let end = u128::from(table.offset) + u128::from(table.size);
    let text = cut(data, start, end);
    let length = text
        .iter()
        .position(|&byte| byte == 0)
        .ok_or_else(|| Error::value("unterminated string in ELF string table"))?;
    Ok(String::from_utf8_lossy(&text[..length]).into_owned())
}

impl<'a> Object<'a> {
    /// Reads the headers of `data`; `name` is the object's name in messages.
    pub fn parse(data: &'a [u8], name: &'a str) -> Result<Self> {
        let invalid = |problem: String| Error::value(format!("{name}: {problem}"));
        if !data.starts_with(MAGIC)
            || data.get(4) != Some(&CLASS_64)
            || data.get(5) != Some(&LITTLE_ENDIAN)
        {
            return Err(invalid("expected ELF64 little-endian".to_owned()));
        }
        let header: [u8; HEADER_SIZE] =
            bytes(data, 0).ok_or_else(|| invalid("truncated ELF header".to_owned()))?;
        let machine = u16_at(&header, 18);
        if machine != EM_X86_64 {
            return Err(invalid(format!("not x86_64 (e_machine={machine})")));
        }
        let entry_size = u16_at(&header, 58);
        if entry_size != SECTION_HEADER_SIZE {
            return Err(invalid(format!(
                "unexpected section header size {entry_size}"
            )));
        }
        let table = u128::from(u64_at(&header, 40));
        let count = u16_at(&header, 60);
        let names = u16_at(&header, 62);

        let mut sections = Vec::new();
        let mut name_offsets = Vec::new();
        for index in 0..count {
            let offset = table + u128::from(index) * u128::from(entry_size);
            let raw: [u8; 64] = bytes(data, offset)
                .ok_or_else(|| invalid(format!("section header {index} is outside the file")))?;
            name_offsets.push(u32_at(&raw, 0));
            sections.push(Section {
                name: String::new(),
                kind: u32_at(&raw, 4),
                flags: u64_at(&raw, 8),
                address: u64_at(&raw, 16),
                offset: u64_at(&raw, 24),
                size: u64_at(&raw, 32),
                link: u32_at(&raw, 40),
                info: u32_at(&raw, 44),
                entry_size: u64_at(&raw, 56),
            });
        }
        let name_table = sections
            .get(usize::from(names))
            .cloned()
            .ok_or_else(|| invalid(format!("section name table index {names} is out of range")))?;
        for (section, offset) in sections.iter_mut().zip(name_offsets) {
            section.name = string(data, &name_table, offset)?;
        }
        Ok(Self {
            data,
            name,
            sections,
        })
    }

    fn invalid(&self, problem: &str) -> Error {
        Error::value(format!("{}: {problem}", self.name))
    }

    /// The section headers, in table order.
    pub fn sections(&self) -> &[Section] {
        &self.sections
    }

    /// The last section with this name, and its index.
    pub fn section(&self, name: &str) -> Option<(usize, &Section)> {
        self.sections
            .iter()
            .enumerate()
            .rfind(|(_, section)| section.name == name)
    }

    /// The bytes of a section.
    pub fn contents(&self, section: &Section) -> &'a [u8] {
        let start = u128::from(section.offset);
        cut(self.data, start, start + u128::from(section.size))
    }

    /// The entries of the first symbol table.
    pub fn symbols(&self) -> Result<Vec<Symbol>> {
        let table = self
            .sections
            .iter()
            .find(|section| section.kind == SHT_SYMTAB)
            .ok_or_else(|| self.invalid("missing .symtab"))?;
        let strings = usize::try_from(table.link)
            .ok()
            .and_then(|link| self.sections.get(link))
            .ok_or_else(|| {
                self.invalid(&format!(
                    "symbol string table index {} is out of range",
                    table.link
                ))
            })?;
        let entry_size = match table.entry_size {
            0 => SYMBOL_SIZE as u64,
            size => size,
        };
        let mut symbols = Vec::new();
        for index in 0..table.size / entry_size {
            let offset = u128::from(table.offset) + u128::from(index) * u128::from(entry_size);
            let raw: [u8; SYMBOL_SIZE] = bytes(self.data, offset)
                .ok_or_else(|| self.invalid(&format!("symbol {index} is outside the file")))?;
            let name = match u32_at(&raw, 0) {
                0 => String::new(),
                offset => string(self.data, strings, offset)?,
            };
            symbols.push(Symbol {
                name,
                kind: raw[4] & 0x0f,
                binding: raw[4] >> 4,
                section: u16_at(&raw, 6),
                value: u64_at(&raw, 8),
                size: u64_at(&raw, 16),
            });
        }
        Ok(symbols)
    }

    /// The relocations of section `target`, in table order.
    pub fn relocations(&self, target: usize) -> Result<Vec<Relocation>> {
        let mut relocations = Vec::new();
        for section in &self.sections {
            let entry_size = match section.kind {
                SHT_RELA => RELA_SIZE,
                SHT_REL => REL_SIZE,
                _ => continue,
            };
            if usize::try_from(section.info) != Ok(target) {
                continue;
            }
            self.entries(section, entry_size, &mut relocations)?;
        }
        Ok(relocations)
    }

    /// The relocations of the RELA sections, by the index of the section they
    /// apply to, in one pass over the headers.
    pub fn rela_by_section(&self) -> Result<HashMap<usize, Vec<Relocation>>> {
        let mut found = HashMap::new();
        for section in &self.sections {
            if section.kind == SHT_RELA {
                let target = section.info as usize;
                self.entries(section, RELA_SIZE, found.entry(target).or_default())?;
            }
        }
        Ok(found)
    }

    /// Appends the entries of a relocation section.
    fn entries(
        &self,
        section: &Section,
        entry_size: usize,
        relocations: &mut Vec<Relocation>,
    ) -> Result<()> {
        let mut offset = u128::from(section.offset);
        let end = offset + u128::from(section.size);
        while offset < end {
            // The whole entry is in the file, the addend of RELA included.
            let complete = usize::try_from(offset)
                .ok()
                .and_then(|start| self.data.get(start..start.checked_add(entry_size)?));
            let raw = complete.ok_or_else(|| {
                self.invalid(&format!(
                    "relocation at offset {offset} is outside the file"
                ))
            })?;
            relocations.push(Relocation {
                offset: u64_at(raw, 0),
                kind: (u64_at(raw, 8) & 0xffff_ffff) as u32,
            });
            offset += entry_size as u128;
        }
        Ok(())
    }
}
