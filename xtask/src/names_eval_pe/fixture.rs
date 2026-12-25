//! Programs, libraries and maps made for the tests. None of their bytes come
//! from a compiler or a linker.

/// The image base of the programs.
pub const BASE: u64 = 0x1_4000_0000;
/// The RVA of the code.
pub const TEXT: u32 = 0x1000;
const RDATA: u32 = 0x3000;
/// Where the file header has the machine.
pub const MACHINE_AT: usize = 68;
/// `IMAGE_REL_AMD64_REL32`.
const REL32: u16 = 4;

/// Deterministic code bytes that do not end in padding.
pub fn code(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|index| seed.wrapping_add((index as u8).wrapping_mul(7)) % 0xc0)
        .collect()
}

/// One entry of the exception directory.
#[derive(Clone, Copy)]
pub struct Unwind {
    begin: u32,
    end: u32,
    /// The index of the entry that this one continues.
    continues: Option<usize>,
    codes: u8,
}

impl Unwind {
    pub fn function(begin: u32, end: u32) -> Self {
        Self {
            begin,
            end,
            continues: None,
            codes: 0,
        }
    }

    pub fn chained(begin: u32, end: u32, continues: usize) -> Self {
        Self {
            continues: Some(continues),
            ..Self::function(begin, end)
        }
    }

    /// With one unwind code, which is padded to two.
    pub fn with_odd_codes(self) -> Self {
        Self { codes: 1, ..self }
    }
}

fn put(out: &mut [u8], at: usize, bytes: &[u8]) {
    out[at..at + bytes.len()].copy_from_slice(bytes);
}

/// A PE32+ program with `text` at `TEXT` and an exception directory.
pub fn pe(timestamp: u32, text: &[u8], unwinds: &[Unwind]) -> Vec<u8> {
    // Unwind information first, then the table.
    let mut rdata = Vec::new();
    let mut infos = Vec::new();
    let mut entries = Vec::new();
    for unwind in unwinds {
        let info = RDATA + rdata.len() as u32;
        infos.push(info);
        let flags = if unwind.continues.is_some() { 4 } else { 0 };
        rdata.extend_from_slice(&[1 | flags << 3, 0, unwind.codes, 0]);
        rdata.resize(
            rdata.len() + usize::from(unwind.codes.next_multiple_of(2)) * 2,
            0,
        );
        if let Some(parent) = unwind.continues {
            for word in [unwinds[parent].begin, unwinds[parent].end, infos[parent]] {
                rdata.extend_from_slice(&word.to_le_bytes());
            }
        }
        for word in [unwind.begin, unwind.end, info] {
            entries.extend_from_slice(&word.to_le_bytes());
        }
    }
    let table = (RDATA + rdata.len() as u32, entries.len() as u32);
    rdata.extend_from_slice(&entries);
    rdata.resize(rdata.len().max(1), 0);

    let aligned = |len: usize| len.next_multiple_of(0x200);
    let text_at = 0x200;
    let rdata_at = text_at + aligned(text.len());
    let mut out = vec![0; rdata_at + aligned(rdata.len())];
    put(&mut out, 0, b"MZ");
    put(&mut out, 0x3c, &64_u32.to_le_bytes());
    put(&mut out, 64, b"PE\0\0");
    put(&mut out, MACHINE_AT, &0x8664_u16.to_le_bytes());
    put(&mut out, 70, &2_u16.to_le_bytes()); // sections
    put(&mut out, 72, &timestamp.to_le_bytes());
    put(&mut out, 84, &240_u16.to_le_bytes()); // optional header
    put(&mut out, 86, &0x22_u16.to_le_bytes()); // executable, large addresses
    let optional = 88;
    put(&mut out, optional, &0x20b_u16.to_le_bytes());
    put(&mut out, optional + 24, &BASE.to_le_bytes());
    put(&mut out, optional + 32, &0x1000_u32.to_le_bytes());
    put(&mut out, optional + 36, &0x200_u32.to_le_bytes());
    put(&mut out, optional + 56, &0x5000_u32.to_le_bytes());
    put(&mut out, optional + 60, &0x200_u32.to_le_bytes());
    put(&mut out, optional + 108, &16_u32.to_le_bytes());
    // The fourth data directory is the exception directory.
    if table.1 > 0 {
        put(&mut out, optional + 112 + 3 * 8, &table.0.to_le_bytes());
        put(&mut out, optional + 112 + 3 * 8 + 4, &table.1.to_le_bytes());
    }
    let sections = [
        (b".text\0\0\0", text.len(), TEXT, text_at, 0x6000_0020_u32),
        (b".rdata\0\0", rdata.len(), RDATA, rdata_at, 0x4000_0040),
    ];
    for (index, (name, size, rva, at, characteristics)) in sections.into_iter().enumerate() {
        let header = optional + 240 + index * 40;
        put(&mut out, header, name);
        put(&mut out, header + 8, &(size as u32).to_le_bytes());
        put(&mut out, header + 12, &rva.to_le_bytes());
        put(&mut out, header + 16, &(aligned(size) as u32).to_le_bytes());
        put(&mut out, header + 20, &(at as u32).to_le_bytes());
        put(&mut out, header + 36, &characteristics.to_le_bytes());
    }
    put(&mut out, text_at, text);
    put(&mut out, rdata_at, &rdata);
    out
}

/// A symbol line of a map.
pub struct Line {
    /// Offset in the code.
    pub offset: u32,
    pub name: &'static str,
    pub function: bool,
    /// `Lib:Object`, or `Object`.
    pub origin: &'static str,
}

pub fn line(offset: u32, name: &'static str, origin: &'static str) -> Line {
    Line {
        offset,
        name,
        function: true,
        origin,
    }
}

/// The map of a program with `len` bytes of code.
pub fn map(timestamp: u32, len: u32, lines: &[Line]) -> String {
    let mut out = format!(
        " app\r\n\r\n Timestamp is {timestamp:08x} (made for a test)\r\n\r\n \
         Preferred load address is {BASE:016x}\r\n\r\n \
         Start         Length     Name                   Class\r\n \
         0001:00000000 {len:08x}H .text$mn                CODE\r\n\r\n  \
         Address         Publics by Value              Rva+Base               Lib:Object\r\n\r\n"
    );
    for line in lines {
        out.push_str(&format!(
            " 0001:{:08x}       {}       {:016x} {}   {}\r\n",
            line.offset,
            line.name,
            BASE + u64::from(TEXT + line.offset),
            if line.function { "f" } else { " " },
            line.origin,
        ));
    }
    out
}

/// A COFF library of one object with every function in one code section,
/// 16-byte aligned and padded with `int3`. Each function has the offsets of
/// its `REL32` relocations.
pub fn library(functions: &[(&str, Vec<u8>, &[u32])]) -> Vec<u8> {
    let mut text = Vec::new();
    let mut symbols = Vec::new();
    let mut relocations = Vec::new();
    let mut strings = vec![0_u8; 4];
    for (name, body, fields) in functions {
        text.resize(text.len().next_multiple_of(16), 0xcc);
        let start = text.len() as u32;
        text.extend_from_slice(body);
        for offset in *fields {
            relocations.extend_from_slice(&(start + offset).to_le_bytes());
            relocations.extend_from_slice(&0_u32.to_le_bytes());
            relocations.extend_from_slice(&REL32.to_le_bytes());
        }
        // A name of the string table.
        symbols.extend_from_slice(&0_u32.to_le_bytes());
        symbols.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        strings.extend_from_slice(name.as_bytes());
        strings.push(0);
        symbols.extend_from_slice(&start.to_le_bytes());
        symbols.extend_from_slice(&1_i16.to_le_bytes()); // section
        symbols.extend_from_slice(&0x20_u16.to_le_bytes()); // function
        symbols.extend_from_slice(&[2, 0]); // external
    }
    text.resize(text.len().next_multiple_of(16), 0xcc);
    let strings_len = strings.len() as u32;
    strings[..4].copy_from_slice(&strings_len.to_le_bytes());

    let raw = 20 + 40;
    let relocations_at = raw + text.len();
    let symbols_at = relocations_at + relocations.len();
    let mut object = Vec::new();
    object.extend_from_slice(&0x8664_u16.to_le_bytes());
    object.extend_from_slice(&1_u16.to_le_bytes()); // sections
    object.extend_from_slice(&0_u32.to_le_bytes()); // time
    object.extend_from_slice(&(symbols_at as u32).to_le_bytes());
    object.extend_from_slice(&(functions.len() as u32).to_le_bytes());
    object.extend_from_slice(&[0; 4]); // optional header size, characteristics
    object.extend_from_slice(b".text\0\0\0");
    object.extend_from_slice(&[0; 8]); // virtual size and address
    object.extend_from_slice(&(text.len() as u32).to_le_bytes());
    object.extend_from_slice(&(raw as u32).to_le_bytes());
    object.extend_from_slice(&(relocations_at as u32).to_le_bytes());
    object.extend_from_slice(&0_u32.to_le_bytes()); // line numbers
    object.extend_from_slice(&((relocations.len() / 10) as u16).to_le_bytes());
    object.extend_from_slice(&0_u16.to_le_bytes());
    object.extend_from_slice(&0x6000_0020_u32.to_le_bytes()); // code, execute, read
    object.extend_from_slice(&text);
    object.extend_from_slice(&relocations);
    object.extend_from_slice(&symbols);
    object.extend_from_slice(&strings);

    let header = format!(
        "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
        "m0.obj/",
        0,
        0,
        0,
        644,
        object.len()
    );
    let mut archive = b"!<arch>\n".to_vec();
    archive.extend_from_slice(header.as_bytes());
    archive.extend_from_slice(&object);
    archive.resize(archive.len().next_multiple_of(2), b'\n');
    archive
}
