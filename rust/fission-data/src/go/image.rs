//! A minimal ELF64 little-endian image reader used by the Go metadata
//! parsers.
//!
//! Only what the Go extractor needs is decoded: the program headers map
//! virtual addresses to file bytes, and the optional section table is used
//! for names and for `.go.buildinfo`. A stripped binary without section
//! headers still parses, because the pclntab, moduledata and build info are
//! found by scanning loaded segments.

use crate::error::{Error, Result};

const ELF_MAGIC: &[u8] = b"\x7fELF";
const CLASS_64: u8 = 2;
const LITTLE_ENDIAN: u8 = 1;
const EV_CURRENT: u8 = 1;
const HEADER_SIZE: usize = 64;
const PROGRAM_HEADER_SIZE: u16 = 56;
const SECTION_HEADER_SIZE: u16 = 64;
const PT_LOAD: u32 = 1;
const SHT_SYMTAB: u32 = 2;
const SHT_NOBITS: u32 = 8;
const SHN_XINDEX: u16 = 0xffff;
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;

/// A loadable segment as it is stored in the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment {
    pub offset: u64,
    pub vaddr: u64,
    pub file_size: u64,
    pub mem_size: u64,
    pub flags: u32,
}

/// A section header, when the image has section headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub name: String,
    pub kind: u32,
    pub flags: u64,
    pub address: u64,
    pub offset: u64,
    pub size: u64,
    pub link: u32,
    pub info: u32,
    pub entry_size: u64,
}

fn u16_at(data: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        data.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn u32_at(data: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        data.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn u64_at(data: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        data.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
    ))
}

fn checked_table(
    data: &[u8],
    offset: u64,
    entry_size: u64,
    count: u64,
    what: &str,
) -> Result<usize> {
    let start =
        usize::try_from(offset).map_err(|_| Error::value(format!("{what} is out of range")))?;
    let size = entry_size
        .checked_mul(count)
        .ok_or_else(|| Error::value(format!("{what} size overflows")))?;
    let size =
        usize::try_from(size).map_err(|_| Error::value(format!("{what} size is out of range")))?;
    let end = start
        .checked_add(size)
        .ok_or_else(|| Error::value(format!("{what} size overflows")))?;
    if data.get(start..end).is_none() {
        return Err(Error::value(format!("{what} is outside the file")));
    }
    Ok(start)
}

fn range_inside(data: &[u8], offset: u64, size: u64, what: &str) -> Result<()> {
    let start =
        usize::try_from(offset).map_err(|_| Error::value(format!("{what} is out of range")))?;
    let size =
        usize::try_from(size).map_err(|_| Error::value(format!("{what} is out of range")))?;
    let end = start
        .checked_add(size)
        .ok_or_else(|| Error::value(format!("{what} size overflows")))?;
    if data.get(start..end).is_none() {
        return Err(Error::value(format!("{what} is outside the file")));
    }
    Ok(())
}

/// A NUL-terminated string inside `table`, starting at `offset`.
fn string_at(table: &[u8], offset: u64, what: &str) -> Result<String> {
    let start = usize::try_from(offset)
        .map_err(|_| Error::value(format!("{what} offset is out of range")))?;
    if start >= table.len() {
        return Err(Error::value(format!("{what} offset is outside the table")));
    }
    let tail = &table[start..];
    let end = tail
        .iter()
        .position(|&byte| byte == 0)
        .ok_or_else(|| Error::value(format!("{what} is not terminated")))?;
    std::str::from_utf8(&tail[..end])
        .map(str::to_owned)
        .map_err(|_| Error::value(format!("{what} is not UTF-8")))
}

/// An ELF64 little-endian executable, shared object or relocatable image that
/// the Go metadata parsers can address.
#[derive(Debug)]
pub struct Image<'a> {
    data: &'a [u8],
    machine: u16,
    entry: u64,
    segments: Vec<Segment>,
    sections: Vec<Section>,
}

impl<'a> Image<'a> {
    /// Parses an ELF64 little-endian image for x86-64 or AArch64.
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        if data.len() < HEADER_SIZE {
            return Err(Error::value("truncated ELF header"));
        }
        if !data.starts_with(ELF_MAGIC) {
            return Err(Error::value("expected an ELF image"));
        }
        if data[4] != CLASS_64 || data[5] != LITTLE_ENDIAN {
            return Err(Error::value("expected ELF64 little-endian"));
        }
        if data[6] != EV_CURRENT {
            return Err(Error::value("unsupported ELF identification version"));
        }
        let header = &data[..HEADER_SIZE];
        let object_type = u16_at(header, 16).ok_or_else(|| Error::value("truncated ELF header"))?;
        if !matches!(object_type, 1 | 2 | 3) {
            return Err(Error::value(format!(
                "unsupported ELF object type {object_type}"
            )));
        }
        let machine = u16_at(header, 18).ok_or_else(|| Error::value("truncated ELF header"))?;
        if !matches!(machine, EM_X86_64 | EM_AARCH64) {
            return Err(Error::value(format!("unsupported ELF machine {machine}")));
        }
        let entry = u64_at(header, 24).ok_or_else(|| Error::value("truncated ELF header"))?;
        let program_offset =
            u64_at(header, 32).ok_or_else(|| Error::value("truncated ELF header"))?;
        let section_offset =
            u64_at(header, 40).ok_or_else(|| Error::value("truncated ELF header"))?;
        let header_size = u16_at(header, 52).ok_or_else(|| Error::value("truncated ELF header"))?;
        if header_size as usize != HEADER_SIZE {
            return Err(Error::value(format!(
                "unexpected ELF header size {header_size}"
            )));
        }
        let program_entry_size =
            u16_at(header, 54).ok_or_else(|| Error::value("truncated ELF header"))?;
        let program_count =
            u16_at(header, 56).ok_or_else(|| Error::value("truncated ELF header"))?;
        let section_entry_size =
            u16_at(header, 58).ok_or_else(|| Error::value("truncated ELF header"))?;
        let section_count =
            u16_at(header, 60).ok_or_else(|| Error::value("truncated ELF header"))?;
        let section_names =
            u16_at(header, 62).ok_or_else(|| Error::value("truncated ELF header"))?;

        if program_count > 0 && program_entry_size != PROGRAM_HEADER_SIZE {
            return Err(Error::value(format!(
                "unexpected ELF program header size {program_entry_size}"
            )));
        }
        if section_count > 0 && section_offset != 0 && section_entry_size != SECTION_HEADER_SIZE {
            return Err(Error::value(format!(
                "unexpected ELF section header size {section_entry_size}"
            )));
        }

        let mut segments = Vec::new();
        if program_count > 0 {
            let table = checked_table(
                data,
                program_offset,
                u64::from(program_entry_size),
                u64::from(program_count),
                "program header table",
            )?;
            for index in 0..usize::from(program_count) {
                let at = table + index * usize::from(program_entry_size);
                let raw = &data[at..at + usize::from(program_entry_size)];
                let kind =
                    u32_at(raw, 0).ok_or_else(|| Error::value("truncated program header"))?;
                if kind != PT_LOAD {
                    continue;
                }
                let flags =
                    u32_at(raw, 4).ok_or_else(|| Error::value("truncated program header"))?;
                let offset =
                    u64_at(raw, 8).ok_or_else(|| Error::value("truncated program header"))?;
                let vaddr =
                    u64_at(raw, 16).ok_or_else(|| Error::value("truncated program header"))?;
                let file_size =
                    u64_at(raw, 32).ok_or_else(|| Error::value("truncated program header"))?;
                let mem_size =
                    u64_at(raw, 40).ok_or_else(|| Error::value("truncated program header"))?;
                if file_size > mem_size {
                    return Err(Error::value(format!(
                        "load segment {index} has a file size larger than its memory size"
                    )));
                }
                vaddr
                    .checked_add(file_size)
                    .ok_or_else(|| Error::value("load segment address overflows"))?;
                range_inside(data, offset, file_size, "load segment")?;
                segments.push(Segment {
                    offset,
                    vaddr,
                    file_size,
                    mem_size,
                    flags,
                });
            }
        }
        if segments.is_empty() {
            return Err(Error::value("ELF image has no loadable segments"));
        }

        let mut sections = Vec::new();
        if section_count > 0 && section_offset != 0 {
            let table = checked_table(
                data,
                section_offset,
                u64::from(section_entry_size),
                u64::from(section_count),
                "section header table",
            )?;
            let mut raw_sections = Vec::new();
            let mut name_offsets = Vec::new();
            for index in 0..usize::from(section_count) {
                let at = table + index * usize::from(section_entry_size);
                let raw = &data[at..at + usize::from(section_entry_size)];
                let name =
                    u32_at(raw, 0).ok_or_else(|| Error::value("truncated section header"))?;
                let kind =
                    u32_at(raw, 4).ok_or_else(|| Error::value("truncated section header"))?;
                let flags =
                    u64_at(raw, 8).ok_or_else(|| Error::value("truncated section header"))?;
                let address =
                    u64_at(raw, 16).ok_or_else(|| Error::value("truncated section header"))?;
                let offset =
                    u64_at(raw, 24).ok_or_else(|| Error::value("truncated section header"))?;
                let size =
                    u64_at(raw, 32).ok_or_else(|| Error::value("truncated section header"))?;
                let link =
                    u32_at(raw, 40).ok_or_else(|| Error::value("truncated section header"))?;
                let info =
                    u32_at(raw, 44).ok_or_else(|| Error::value("truncated section header"))?;
                let entry_size =
                    u64_at(raw, 56).ok_or_else(|| Error::value("truncated section header"))?;
                if kind != SHT_NOBITS {
                    range_inside(data, offset, size, "section contents")?;
                }
                name_offsets.push(name);
                raw_sections.push(Section {
                    name: String::new(),
                    kind,
                    flags,
                    address,
                    offset,
                    size,
                    link,
                    info,
                    entry_size,
                });
            }
            let name_index = match section_names {
                SHN_XINDEX => {
                    // e_shnum and e_shstrndx use their extended values in
                    // section 0; the Go metadata does not need more than the
                    // ordinary 16-bit table.
                    return Err(Error::value(
                        "extended ELF section indices are not supported",
                    ));
                }
                index => usize::from(index),
            };
            let name_table = if name_index == 0 && raw_sections.len() == 1 {
                // A single null section has no name table; its name is empty.
                &[][..]
            } else {
                let table_section = raw_sections
                    .get(name_index)
                    .ok_or_else(|| Error::value("section name table index is out of range"))?;
                let start = usize::try_from(table_section.offset)
                    .map_err(|_| Error::value("section name table is out of range"))?;
                let size = usize::try_from(table_section.size)
                    .map_err(|_| Error::value("section name table is out of range"))?;
                data.get(start..start + size)
                    .ok_or_else(|| Error::value("section name table is outside the file"))?
            };
            for (section, offset) in raw_sections.iter_mut().zip(name_offsets) {
                if offset == 0 {
                    section.name = String::new();
                } else {
                    section.name = string_at(name_table, u64::from(offset), "section name")?;
                }
            }
            sections = raw_sections;
        }

        Ok(Self {
            data,
            machine,
            entry,
            segments,
            sections,
        })
    }

    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    pub fn machine(&self) -> u16 {
        self.machine
    }

    pub fn architecture(&self) -> &'static str {
        match self.machine {
            EM_X86_64 => "x86_64",
            EM_AARCH64 => "aarch64",
            _ => "unknown",
        }
    }

    pub fn entry(&self) -> u64 {
        self.entry
    }

    pub fn segments(&self) -> &[Segment] {
        &self.segments
    }

    pub fn sections(&self) -> &[Section] {
        &self.sections
    }

    pub fn section(&self, name: &str) -> Option<&Section> {
        self.sections.iter().find(|section| section.name == name)
    }

    pub fn section_bytes(&self, section: &Section) -> Option<&'a [u8]> {
        if section.kind == SHT_NOBITS {
            return Some(&[]);
        }
        let start = usize::try_from(section.offset).ok()?;
        let size = usize::try_from(section.size).ok()?;
        self.data.get(start..start.checked_add(size)?)
    }

    /// Whether the image still has a static symbol table.
    pub fn has_symbol_table(&self) -> bool {
        self.sections
            .iter()
            .any(|section| section.kind == SHT_SYMTAB)
    }

    /// The file bytes mapped at `address`, if the whole range is loaded.
    pub fn read(&self, address: u64, length: u64) -> Option<&'a [u8]> {
        let end = address.checked_add(length)?;
        for segment in &self.segments {
            let segment_end = segment.vaddr.checked_add(segment.file_size)?;
            if address >= segment.vaddr && end <= segment_end {
                let offset = segment.offset.checked_add(address - segment.vaddr)?;
                let start = usize::try_from(offset).ok()?;
                let length = usize::try_from(length).ok()?;
                return self.data.get(start..start.checked_add(length)?);
            }
        }
        None
    }

    /// The file bytes mapped at `address`, or an error naming the address.
    pub fn slice(&self, address: u64, length: u64) -> Result<&'a [u8]> {
        self.read(address, length).ok_or_else(|| {
            Error::value(format!(
                "address {address:#x} with length {length:#x} is not mapped"
            ))
        })
    }

    /// The bytes from `address` to the end of its loaded segment.
    pub fn slice_to_segment_end(&self, address: u64) -> Result<&'a [u8]> {
        for segment in &self.segments {
            let segment_end = segment
                .vaddr
                .checked_add(segment.file_size)
                .ok_or_else(|| Error::value("load segment address overflows"))?;
            if address >= segment.vaddr && address <= segment_end {
                let remaining = segment_end - address;
                return self.slice(address, remaining);
            }
        }
        Err(Error::value(format!("address {address:#x} is not mapped")))
    }

    pub fn is_mapped(&self, address: u64, length: u64) -> bool {
        self.read(address, length).is_some()
    }

    pub fn read_u8(&self, address: u64) -> Result<u8> {
        Ok(self.slice(address, 1)?[0])
    }

    pub fn read_u16(&self, address: u64) -> Result<u16> {
        let bytes = self.slice(address, 2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    pub fn read_u32(&self, address: u64) -> Result<u32> {
        let bytes = self.slice(address, 4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    pub fn read_i32(&self, address: u64) -> Result<i32> {
        Ok(self.read_u32(address)? as i32)
    }

    pub fn read_u64(&self, address: u64) -> Result<u64> {
        let bytes = self.slice(address, 8)?;
        Ok(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    /// Reads a pointer-sized little-endian integer.
    pub fn read_uint(&self, address: u64, size: u8) -> Result<u64> {
        match size {
            4 => Ok(u64::from(self.read_u32(address)?)),
            8 => self.read_u64(address),
            _ => Err(Error::value(format!("unsupported pointer size {size}"))),
        }
    }
}
