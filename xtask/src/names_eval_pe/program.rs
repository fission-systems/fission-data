//! The code of an x86-64 PE program and the functions that its exception
//! directory (`.pdata`) lists. The program is read, never run.

use std::collections::BTreeMap;

use fission_data::error::{Error, Result};
use object::pe::{IMAGE_DIRECTORY_ENTRY_EXCEPTION, IMAGE_FILE_MACHINE_AMD64};
use object::read::pe::{ImageNtHeaders, PeFile64};
use object::{LittleEndian, Object, ObjectSection};

/// One `RUNTIME_FUNCTION`.
#[derive(Debug, Clone, Copy)]
pub struct Entry {
    pub begin: u32,
    pub end: u32,
    /// For chained unwind information, the begin of the entry that this one
    /// continues.
    pub continues: Option<u32>,
}

/// The functions of an exception directory, by their begin, and the number of
/// chained entries that do not continue the end of their function.
///
/// A chained entry is not a function. Those that follow their function without
/// a gap, as the parts that save registers late do, are part of it.
pub fn function_ranges(entries: &[Entry]) -> (BTreeMap<u32, u32>, u64) {
    let continues: BTreeMap<u32, Option<u32>> = entries
        .iter()
        .map(|entry| (entry.begin, entry.continues))
        .collect();
    let mut functions: BTreeMap<u32, u32> = entries
        .iter()
        .filter(|entry| entry.continues.is_none())
        .map(|entry| (entry.begin, entry.end))
        .collect();
    let mut chained: Vec<&Entry> = entries
        .iter()
        .filter(|entry| entry.continues.is_some())
        .collect();
    chained.sort_by_key(|entry| entry.begin);
    let mut apart = 0;
    for entry in chained {
        let mut root = entry.continues;
        // A chain is no longer than the table, so a loop ends too.
        for _ in 0..entries.len() {
            match root.and_then(|at| continues.get(&at).copied().flatten()) {
                Some(next) => root = Some(next),
                None => break,
            }
        }
        match root.and_then(|at| functions.get_mut(&at).map(|end| (at, end))) {
            Some((begin, end)) if (begin..=*end).contains(&entry.begin) => {
                *end = (*end).max(entry.end);
            }
            _ => apart += 1,
        }
    }
    (functions, apart)
}

pub struct Program {
    /// `TimeDateStamp` of the file header.
    pub timestamp: u32,
    /// The image base.
    pub base: u64,
    /// The sections: RVA and the bytes that the file has.
    sections: Vec<(u32, Vec<u8>)>,
    /// The functions of the exception directory: begin and end.
    pub functions: BTreeMap<u32, u32>,
    /// Chained entries apart from their function.
    pub apart: u64,
}

/// `UNW_FLAG_CHAININFO`.
const CHAINED: u8 = 4;

impl Program {
    pub fn read(data: &[u8]) -> Result<Self> {
        let invalid =
            |error: object::Error| Error::value(format!("cannot read the program: {error}"));
        let file = PeFile64::parse(data).map_err(invalid)?;
        let header = file.nt_headers().file_header();
        if header.machine.get(LittleEndian) != IMAGE_FILE_MACHINE_AMD64 {
            return Err(Error::value("the program is not for x86-64"));
        }
        let base = file.relative_address_base();
        let mut sections = Vec::new();
        for section in file.sections() {
            let rva = section
                .address()
                .checked_sub(base)
                .and_then(|rva| u32::try_from(rva).ok())
                .ok_or_else(|| Error::value("a section is outside the image"))?;
            sections.push((rva, section.data().map_err(invalid)?.to_vec()));
        }
        let mut program = Self {
            timestamp: header.time_date_stamp.get(LittleEndian),
            base,
            sections,
            functions: BTreeMap::new(),
            apart: 0,
        };
        let table = match file.data_directory(IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
            Some(directory) => directory
                .data(data, &file.section_table())
                .map_err(invalid)?,
            None => &[],
        };
        let mut entries = Vec::new();
        for raw in table.chunks_exact(12) {
            let [begin, end, unwind] = [0, 4, 8].map(|at| word(&raw[at..]));
            if begin >= end {
                continue;
            }
            entries.push(Entry {
                begin,
                end,
                continues: program.continued(unwind)?,
            });
        }
        (program.functions, program.apart) = function_ranges(&entries);
        Ok(program)
    }

    /// The bytes from `begin` to `end`, if one section holds them all.
    pub fn bytes(&self, begin: u32, end: u32) -> Option<&[u8]> {
        let length = end.checked_sub(begin)? as usize;
        self.sections.iter().find_map(|(rva, data)| {
            let from = begin.checked_sub(*rva)? as usize;
            data.get(from..from.checked_add(length)?)
        })
    }

    fn read_at(&self, at: u32) -> Result<&[u8]> {
        at.checked_add(4)
            .and_then(|end| self.bytes(at, end))
            .ok_or_else(|| Error::value("unwind information is outside the image"))
    }

    /// The begin of the entry that the unwind information at `unwind`
    /// continues, if it is chained.
    fn continued(&self, unwind: u32) -> Result<Option<u32>> {
        // An odd address is that of another entry, which this one continues.
        if unwind & 1 != 0 {
            return Ok(Some(word(self.read_at(unwind - 1)?)));
        }
        let header = self.read_at(unwind)?;
        if header[0] >> 3 & CHAINED == 0 {
            return Ok(None);
        }
        // The unwind codes, an even number of them, come before the entry.
        let codes = u32::from(header[2]).next_multiple_of(2);
        let entry = unwind.saturating_add(4 + codes * 2);
        Ok(Some(word(self.read_at(entry)?)))
    }
}

/// The little-endian word at the start of `bytes`, which has at least four.
fn word(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

#[cfg(test)]
mod tests {
    use super::super::fixture;
    use super::*;

    fn entry(begin: u32, end: u32, continues: Option<u32>) -> Entry {
        Entry {
            begin,
            end,
            continues,
        }
    }

    #[test]
    fn joins_chained_entries_to_their_function() {
        let entries = [
            entry(0x1000, 0x1010, None),
            entry(0x1010, 0x1020, Some(0x1000)),
            // Chained to a chained entry.
            entry(0x1020, 0x1030, Some(0x1010)),
            entry(0x1040, 0x1050, None),
            // Apart from the function that it continues.
            entry(0x1100, 0x1110, Some(0x1040)),
            // Continues nothing, and continues itself.
            entry(0x1120, 0x1130, Some(0x9000)),
            entry(0x1140, 0x1150, Some(0x1140)),
        ];
        let (functions, apart) = function_ranges(&entries);
        assert_eq!(
            functions,
            BTreeMap::from([(0x1000, 0x1030), (0x1040, 0x1050)])
        );
        assert_eq!(apart, 3);
    }

    #[test]
    fn reads_the_code_and_exception_directory_of_a_program() {
        let text: Vec<u8> = (0..0x60).collect();
        let pe = fixture::pe(
            7,
            &text,
            &[
                fixture::Unwind::function(0x1000, 0x1020),
                fixture::Unwind::chained(0x1020, 0x1030, 0),
                fixture::Unwind::chained(0x1030, 0x1040, 1).with_odd_codes(),
                fixture::Unwind::function(0x1040, 0x1060),
            ],
        );
        let program = Program::read(&pe).unwrap();
        assert_eq!(program.timestamp, 7);
        assert_eq!(program.base, fixture::BASE);
        assert_eq!(
            program.functions,
            BTreeMap::from([(0x1000, 0x1040), (0x1040, 0x1060)])
        );
        assert_eq!(program.apart, 0);
        assert_eq!(program.bytes(0x1004, 0x1008), Some(&[4, 5, 6, 7][..]));
        assert_eq!(program.bytes(0x1050, 0x1070), None);
        assert_eq!(program.bytes(0x10, 0x20), None);
    }

    #[test]
    fn refuses_a_file_that_is_not_an_x86_64_program() {
        assert!(Program::read(b"MZ").is_err());
        let mut other = fixture::pe(7, &[0xc3], &[]);
        other[fixture::MACHINE_AT] = 0x4c;
        other[fixture::MACHINE_AT + 1] = 0x01;
        assert!(Program::read(&other).is_err());
    }
}
