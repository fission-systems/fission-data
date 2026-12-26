//! Go `pclntab` parsing and PC-value table decoding.
//!
//! The format follows `runtime/symtab.go`, `runtime/runtime2.go` and
//! `debug/gosym/pclntab.go` for the `go1.16`, `go1.18` and `go1.20` pclntab
//! versions. The Go 1.12 and earlier format is rejected: it is not emitted by
//! any pinned toolchain and has a different symbol encoding.

use crate::error::{Error, Result};

const GO12_MAGIC: u32 = 0xffff_fffb;
const GO116_MAGIC: u32 = 0xffff_fffa;
const GO118_MAGIC: u32 = 0xffff_fff0;
const GO120_MAGIC: u32 = 0xffff_fff1;

/// The pclntab layout version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    /// Go 1.16 and 1.17: functab entries are pointer-sized and absolute.
    Go116,
    /// Go 1.18 and 1.19: functab entries are 32-bit offsets.
    Go118,
    /// Go 1.20 and later: the `type:`/`go:` generated prefix change.
    Go120,
}

impl Version {
    pub fn magic(self) -> u32 {
        match self {
            Self::Go116 => GO116_MAGIC,
            Self::Go118 => GO118_MAGIC,
            Self::Go120 => GO120_MAGIC,
        }
    }

    /// The label used in reports.
    pub fn name(self) -> &'static str {
        match self {
            Self::Go116 => "go1.16",
            Self::Go118 => "go1.18",
            Self::Go120 => "go1.20",
        }
    }

    fn header_size(self, ptr_size: u8) -> usize {
        match self {
            Self::Go116 => 8 + 7 * usize::from(ptr_size),
            Self::Go118 | Self::Go120 => 8 + 8 * usize::from(ptr_size),
        }
    }

    fn functab_field_size(self, ptr_size: u8) -> usize {
        match self {
            Self::Go116 => usize::from(ptr_size),
            Self::Go118 | Self::Go120 => 4,
        }
    }

    fn func_fixed_size(self, ptr_size: u8) -> usize {
        match self {
            Self::Go116 => usize::from(ptr_size) + 40,
            Self::Go118 | Self::Go120 => 44,
        }
    }

    fn has_header_text_start(self) -> bool {
        matches!(self, Self::Go118 | Self::Go120)
    }
}

/// The raw `pcHeader` fields as they were found in the image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PcHeader {
    pub version: Version,
    pub min_lc: u8,
    pub ptr_size: u8,
    pub nfunc: u64,
    pub nfiles: u64,
    pub header_text_start: u64,
    pub funcname_offset: u64,
    pub cu_offset: u64,
    pub filetab_offset: u64,
    pub pctab_offset: u64,
    pub pcln_offset: u64,
}

/// One function entry from the function table and its `_func` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Function {
    pub entry: u64,
    pub end: u64,
    pub entry_off: u32,
    pub name: String,
    pub name_off: i32,
    pub args: i32,
    pub defer_return: u32,
    /// Offset into `pctab` of the stack-pointer delta table, or 0.
    pub pcsp: u32,
    /// Offset into `pctab` of the file table, or 0.
    pub pcfile: u32,
    /// Offset into `pctab` of the line table, or 0.
    pub pcln: u32,
    pub npcdata: u32,
    /// Index of this function's compilation unit in `cutab`.
    pub cu_offset: u32,
    pub start_line: i32,
    pub func_id: u8,
    pub flag: u8,
    pub nfuncdata: u8,
    /// Offsets into `pctab` for `npcdata` PC-data tables.
    pub pcdata: Vec<u32>,
    /// Offsets from `gofunc` for `nfuncdata` function-data entries.
    pub funcdata: Vec<u32>,
}

/// A decoded PC-value table range: `value` applies to `[start, end)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PcRange {
    pub start: u64,
    pub end: u64,
    pub value: i32,
}

/// A source location resolved from the file and line tables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Location {
    pub file: String,
    pub line: Option<i32>,
}

fn u32_le(data: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        data.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn i32_le(data: &[u8], offset: usize) -> Option<i32> {
    Some(u32_le(data, offset)? as i32)
}

fn read_uint(data: &[u8], offset: usize, size: u8) -> Result<u64> {
    match size {
        4 => u32_le(data, offset)
            .map(u64::from)
            .ok_or_else(|| Error::value("pclntab field is outside the table")),
        8 => {
            let bytes = data
                .get(
                    offset
                        ..offset
                            .checked_add(8)
                            .ok_or_else(|| Error::value("pclntab offset overflows"))?,
                )
                .ok_or_else(|| Error::value("pclntab field is outside the table"))?;
            Ok(u64::from_le_bytes(bytes.try_into().map_err(|_| {
                Error::value("short pointer field in pclntab")
            })?))
        }
        _ => Err(Error::value(format!("unsupported pointer size {size}"))),
    }
}

fn usize_of(value: u64, what: &str) -> Result<usize> {
    usize::try_from(value).map_err(|_| Error::value(format!("{what} is out of range")))
}

fn checked_region_end(
    offsets: &[usize],
    start: usize,
    data_len: usize,
    what: &str,
) -> Result<usize> {
    let end = offsets
        .iter()
        .copied()
        .filter(|offset| *offset > start)
        .min()
        .unwrap_or(data_len)
        .min(data_len);
    if end < start {
        return Err(Error::value(format!("{what} region is reversed")));
    }
    Ok(end)
}

fn c_string<'a>(data: &'a [u8], start: usize, end: usize, what: &str) -> Result<(&'a str, usize)> {
    if start > end || end > data.len() {
        return Err(Error::value(format!("{what} is outside the table")));
    }
    let slice = &data[start..end];
    let length = slice
        .iter()
        .position(|&byte| byte == 0)
        .ok_or_else(|| Error::value(format!("{what} is not NUL-terminated")))?;
    let text = std::str::from_utf8(&slice[..length])
        .map_err(|_| Error::value(format!("{what} is not UTF-8")))?;
    Ok((text, start + length + 1))
}

fn read_uvarint32(data: &[u8], position: &mut usize, what: &str) -> Result<u32> {
    let mut value: u32 = 0;
    for index in 0..5 {
        let byte = *data
            .get(*position)
            .ok_or_else(|| Error::value(format!("truncated varint in {what}")))?;
        *position += 1;
        if index == 4 && byte > 0x0f {
            return Err(Error::value(format!("varint overflows u32 in {what}")));
        }
        value |= u32::from(byte & 0x7f) << (7 * index);
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(Error::value(format!("varint is too long in {what}")))
}

/// Parses the `pcHeader` at the start of `data`.
pub fn parse_header(data: &[u8]) -> Result<PcHeader> {
    if data.len() < 16 {
        return Err(Error::value("truncated pclntab header"));
    }
    let magic = u32_le(data, 0).ok_or_else(|| Error::value("truncated pclntab header"))?;
    let version = match magic {
        GO120_MAGIC => Version::Go120,
        GO118_MAGIC => Version::Go118,
        GO116_MAGIC => Version::Go116,
        GO12_MAGIC => return Err(Error::value("legacy Go 1.12 pclntab is not supported")),
        _ => {
            if magic.swap_bytes() == GO120_MAGIC
                || magic.swap_bytes() == GO118_MAGIC
                || magic.swap_bytes() == GO116_MAGIC
            {
                return Err(Error::value("big-endian pclntab is not supported"));
            }
            return Err(Error::value(format!(
                "unsupported pclntab magic {magic:#x}"
            )));
        }
    };
    if data[4] != 0 || data[5] != 0 {
        return Err(Error::value("pclntab header padding is not zero"));
    }
    let min_lc = data[6];
    if !matches!(min_lc, 1 | 2 | 4) {
        return Err(Error::value(format!(
            "invalid pclntab instruction quantum {min_lc}"
        )));
    }
    let ptr_size = data[7];
    if !matches!(ptr_size, 4 | 8) {
        return Err(Error::value(format!(
            "invalid pclntab pointer size {ptr_size}"
        )));
    }
    let header_size = version.header_size(ptr_size);
    if data.len() < header_size {
        return Err(Error::value("truncated pclntab header"));
    }
    let word = |index: usize| -> Result<u64> {
        read_uint(data, 8 + index * usize::from(ptr_size), ptr_size)
    };
    let nfunc = word(0)?;
    let nfiles = word(1)?;
    let (header_text_start, funcname_offset, cu_offset, filetab_offset, pctab_offset, pcln_offset) =
        if version.has_header_text_start() {
            (word(2)?, word(3)?, word(4)?, word(5)?, word(6)?, word(7)?)
        } else {
            (0, word(2)?, word(3)?, word(4)?, word(5)?, word(6)?)
        };
    Ok(PcHeader {
        version,
        min_lc,
        ptr_size,
        nfunc,
        nfiles,
        header_text_start,
        funcname_offset,
        cu_offset,
        filetab_offset,
        pctab_offset,
        pcln_offset,
    })
}

/// A parsed Go pclntab. `data` starts at the `pcHeader`.
#[derive(Debug)]
pub struct Pclntab<'a> {
    data: &'a [u8],
    header: PcHeader,
    text_start: u64,
    funcname_offset: usize,
    cu_offset: usize,
    filetab_offset: usize,
    pctab_offset: usize,
    pcln_offset: usize,
    funcname_end: usize,
    cu_end: usize,
    filetab_end: usize,
    pctab_end: usize,
    pcln_end: usize,
    functions: Vec<Function>,
}

impl<'a> Pclntab<'a> {
    /// Parses a pclntab whose first byte is the `pcHeader`.
    ///
    /// `text_start` overrides the header's text base. Go 1.26 and later no
    /// longer store the text base in the header (the field is zero and the
    /// moduledata's `text` is authoritative), so a caller with the ELF image
    /// should pass it; for older tables, `None` uses the header value.
    pub fn parse(data: &'a [u8], text_start: Option<u64>) -> Result<Self> {
        let header = parse_header(data)?;
        let offsets = [
            header.funcname_offset,
            header.cu_offset,
            header.filetab_offset,
            header.pctab_offset,
            header.pcln_offset,
        ];
        let mut starts = Vec::with_capacity(offsets.len());
        for (value, what) in
            offsets
                .iter()
                .zip(["funcnametab", "cutab", "filetab", "pctab", "pclntab"])
        {
            let start = usize_of(*value, what)?;
            if start >= data.len() {
                return Err(Error::value(format!(
                    "{what} offset {start:#x} is outside the pclntab"
                )));
            }
            starts.push(start);
        }
        let funcname_offset = starts[0];
        let cu_offset = starts[1];
        let filetab_offset = starts[2];
        let pctab_offset = starts[3];
        let pcln_offset = starts[4];
        let funcname_end = checked_region_end(&starts, funcname_offset, data.len(), "funcnametab")?;
        let cu_end = checked_region_end(&starts, cu_offset, data.len(), "cutab")?;
        let filetab_end = checked_region_end(&starts, filetab_offset, data.len(), "filetab")?;
        let pctab_end = checked_region_end(&starts, pctab_offset, data.len(), "pctab")?;
        let pcln_end = data.len();

        let nfunc = usize_of(header.nfunc, "function count")?;
        if nfunc == 0 {
            return Err(Error::value("pclntab has no functions"));
        }
        let field_size = header.version.functab_field_size(header.ptr_size);
        let ftab_entries = nfunc
            .checked_mul(2)
            .and_then(|count| count.checked_add(1))
            .ok_or_else(|| Error::value("function table size overflows"))?;
        let ftab_bytes = ftab_entries
            .checked_mul(field_size)
            .ok_or_else(|| Error::value("function table size overflows"))?;
        let available = data
            .len()
            .checked_sub(pcln_offset)
            .ok_or_else(|| Error::value("pclntab offset is outside the table"))?;
        if ftab_bytes > available {
            return Err(Error::value("function table does not fit in the pclntab"));
        }
        // A function needs at least its function-table pair, so this bounds
        // allocation by the input size.
        if nfunc > data.len() / field_size.max(1) / 2 {
            return Err(Error::value("function count exceeds the pclntab size"));
        }

        let read_ftab_entry = |index: usize| -> Result<(u64, usize)> {
            let field_at = |field: usize| -> Result<usize> {
                pcln_offset
                    .checked_add(
                        index
                            .checked_mul(2)
                            .and_then(|pair| pair.checked_add(field))
                            .and_then(|word| word.checked_mul(field_size))
                            .ok_or_else(|| Error::value("function table index overflows"))?,
                    )
                    .ok_or_else(|| Error::value("function table index overflows"))
            };
            let entry = read_uint(
                data,
                field_at(0)?,
                if header.version == Version::Go116 {
                    header.ptr_size
                } else {
                    4
                },
            )?;
            let funcoff = if index < nfunc {
                usize_of(
                    read_uint(
                        data,
                        field_at(1)?,
                        if header.version == Version::Go116 {
                            header.ptr_size
                        } else {
                            4
                        },
                    )?,
                    "function offset",
                )?
            } else {
                0
            };
            Ok((entry, funcoff))
        };

        let mut table_entries = Vec::with_capacity(nfunc + 1);
        for index in 0..=nfunc {
            let (entry, funcoff) = if index < nfunc {
                read_ftab_entry(index)?
            } else {
                let sentinel = read_uint(
                    data,
                    pcln_offset
                        .checked_add(
                            2usize
                                .checked_mul(nfunc)
                                .and_then(|count| count.checked_mul(field_size))
                                .ok_or_else(|| Error::value("function table size overflows"))?,
                        )
                        .ok_or_else(|| Error::value("function table size overflows"))?,
                    if header.version == Version::Go116 {
                        header.ptr_size
                    } else {
                        4
                    },
                )?;
                (sentinel, 0)
            };
            if let Some(previous) = table_entries.last() {
                let (previous_entry, _): (u64, usize) = *previous;
                if entry < previous_entry {
                    return Err(Error::value("function table is not sorted by PC"));
                }
            }
            table_entries.push((entry, funcoff));
        }

        let resolved_text_start = match header.version {
            Version::Go116 => match text_start {
                Some(value) if value != 0 => value,
                _ => table_entries[0].0,
            },
            Version::Go118 | Version::Go120 => {
                if let Some(value) = text_start {
                    if header.header_text_start != 0 && header.header_text_start != value {
                        return Err(Error::value(
                            "pclntab text start disagrees with the image text address",
                        ));
                    }
                    if value == 0 {
                        return Err(Error::value("pclntab text start is zero"));
                    }
                    value
                } else if header.header_text_start != 0 {
                    header.header_text_start
                } else {
                    return Err(Error::value(
                        "pclntab has no text start; it must come from moduledata",
                    ));
                }
            }
        };

        let fixed_size = header.version.func_fixed_size(header.ptr_size);
        let mut functions = Vec::with_capacity(nfunc);
        for index in 0..nfunc {
            let (entry_raw, funcoff) = table_entries[index];
            let (next_raw, _) = table_entries[index + 1];
            let (entry, entry_off, end) = match header.version {
                Version::Go116 => {
                    let entry = entry_raw;
                    let end = next_raw;
                    if end < entry {
                        return Err(Error::value("function range is reversed"));
                    }
                    let entry_off = entry
                        .checked_sub(resolved_text_start)
                        .and_then(|offset| u32::try_from(offset).ok())
                        .ok_or_else(|| Error::value("function entry is before text start"))?;
                    (entry, entry_off, end)
                }
                Version::Go118 | Version::Go120 => {
                    let entry_off = u32::try_from(entry_raw)
                        .map_err(|_| Error::value("function entry offset overflows u32"))?;
                    let next_off = u32::try_from(next_raw)
                        .map_err(|_| Error::value("function end offset overflows u32"))?;
                    if next_off < entry_off {
                        return Err(Error::value("function range is reversed"));
                    }
                    let entry = resolved_text_start
                        .checked_add(u64::from(entry_off))
                        .ok_or_else(|| Error::value("function entry address overflows"))?;
                    let end = resolved_text_start
                        .checked_add(u64::from(next_off))
                        .ok_or_else(|| Error::value("function end address overflows"))?;
                    (entry, entry_off, end)
                }
            };
            if funcoff >= available {
                return Err(Error::value("function record is outside the pclntab"));
            }
            let record_end = funcoff
                .checked_add(fixed_size)
                .ok_or_else(|| Error::value("function record size overflows"))?;
            if record_end > available {
                return Err(Error::value("truncated function record in pclntab"));
            }
            let record = &data[pcln_offset + funcoff..pcln_offset + record_end];
            let (record_entry_off, name_off) = match header.version {
                Version::Go116 => {
                    let entry_in_record = read_uint(record, 0, header.ptr_size)?;
                    if entry_in_record != entry {
                        return Err(Error::value(
                            "function record entry disagrees with the function table",
                        ));
                    }
                    let name_off = i32_le(record, usize::from(header.ptr_size))
                        .ok_or_else(|| Error::value("truncated function record"))?;
                    (entry_off, name_off)
                }
                Version::Go118 | Version::Go120 => {
                    let record_off = u32_le(record, 0)
                        .ok_or_else(|| Error::value("truncated function record"))?;
                    if record_off != entry_off {
                        return Err(Error::value(
                            "function record entry disagrees with the function table",
                        ));
                    }
                    let name_off = i32_le(record, 4)
                        .ok_or_else(|| Error::value("truncated function record"))?;
                    (record_off, name_off)
                }
            };
            let cursor = match header.version {
                Version::Go116 => usize::from(header.ptr_size),
                Version::Go118 | Version::Go120 => 4,
            };
            let args = i32_le(record, cursor + 4)
                .ok_or_else(|| Error::value("truncated function record"))?;
            let defer_return = u32_le(record, cursor + 8)
                .ok_or_else(|| Error::value("truncated function record"))?;
            let pcsp = u32_le(record, cursor + 12)
                .ok_or_else(|| Error::value("truncated function record"))?;
            let pcfile = u32_le(record, cursor + 16)
                .ok_or_else(|| Error::value("truncated function record"))?;
            let pcln_offset_value = u32_le(record, cursor + 20)
                .ok_or_else(|| Error::value("truncated function record"))?;
            let npcdata = u32_le(record, cursor + 24)
                .ok_or_else(|| Error::value("truncated function record"))?;
            let cu_offset = u32_le(record, cursor + 28)
                .ok_or_else(|| Error::value("truncated function record"))?;
            let start_line = i32_le(record, cursor + 32)
                .ok_or_else(|| Error::value("truncated function record"))?;
            let func_id = record[cursor + 36];
            let flag = record[cursor + 37];
            let nfuncdata = record[cursor + 39];
            let name_off_usize = usize::try_from(name_off)
                .map_err(|_| Error::value("function name offset is negative"))?;
            let name_start = funcname_offset
                .checked_add(name_off_usize)
                .ok_or_else(|| Error::value("function name offset overflows"))?;
            if name_start >= funcname_end {
                return Err(Error::value("function name offset is outside funcnametab"));
            }
            let (name, _) = c_string(data, name_start, funcname_end, "function name")?;
            if name.is_empty() {
                return Err(Error::value("function has an empty name"));
            }
            for (offset, table) in [
                (pcsp, "pcsp"),
                (pcfile, "pcfile"),
                (pcln_offset_value, "pcln"),
            ] {
                if offset != 0 && usize_of(u64::from(offset), table)? >= pctab_end - pctab_offset {
                    return Err(Error::value(format!(
                        "function {table} offset is outside pctab"
                    )));
                }
            }
            let arrays_start = record_end;
            let pcdata_bytes = usize::try_from(npcdata)
                .ok()
                .and_then(|count| count.checked_mul(4))
                .ok_or_else(|| Error::value("pcdata count overflows"))?;
            let funcdata_bytes = usize::from(nfuncdata)
                .checked_mul(4)
                .ok_or_else(|| Error::value("funcdata count overflows"))?;
            let arrays_end = arrays_start
                .checked_add(pcdata_bytes)
                .and_then(|at| at.checked_add(funcdata_bytes))
                .ok_or_else(|| Error::value("function arrays overflow"))?;
            if arrays_end > available {
                return Err(Error::value("function pcdata is outside the pclntab"));
            }
            let mut pcdata = Vec::with_capacity(usize::try_from(npcdata).unwrap_or(0));
            for item in 0..usize::try_from(npcdata).unwrap_or(0) {
                let at = pcln_offset + arrays_start + item * 4;
                pcdata.push(u32_le(data, at).ok_or_else(|| Error::value("truncated pcdata"))?);
            }
            let mut funcdata = Vec::with_capacity(usize::from(nfuncdata));
            let funcdata_start = arrays_start + pcdata_bytes;
            for item in 0..usize::from(nfuncdata) {
                let at = pcln_offset + funcdata_start + item * 4;
                funcdata.push(u32_le(data, at).ok_or_else(|| Error::value("truncated funcdata"))?);
            }
            functions.push(Function {
                entry,
                end,
                entry_off: record_entry_off,
                name: name.to_owned(),
                name_off,
                args,
                defer_return,
                pcsp,
                pcfile,
                pcln: pcln_offset_value,
                npcdata,
                cu_offset,
                start_line,
                func_id,
                flag,
                nfuncdata,
                pcdata,
                funcdata,
            });
        }

        Ok(Self {
            data,
            header,
            text_start: resolved_text_start,
            funcname_offset,
            cu_offset,
            filetab_offset,
            pctab_offset,
            pcln_offset,
            funcname_end,
            cu_end,
            filetab_end,
            pctab_end,
            pcln_end,
            functions,
        })
    }

    pub fn header(&self) -> &PcHeader {
        &self.header
    }

    pub fn version(&self) -> Version {
        self.header.version
    }

    pub fn version_name(&self) -> &'static str {
        self.header.version.name()
    }

    pub fn ptr_size(&self) -> u8 {
        self.header.ptr_size
    }

    pub fn min_lc(&self) -> u8 {
        self.header.min_lc
    }

    pub fn nfunc(&self) -> usize {
        self.functions.len()
    }

    pub fn nfiles(&self) -> u64 {
        self.header.nfiles
    }

    pub fn header_text_start(&self) -> u64 {
        self.header.header_text_start
    }

    pub fn text_start(&self) -> u64 {
        self.text_start
    }

    pub fn data_len(&self) -> usize {
        self.data.len()
    }

    pub fn funcname_offset(&self) -> usize {
        self.funcname_offset
    }

    pub fn cu_offset(&self) -> usize {
        self.cu_offset
    }

    pub fn filetab_offset(&self) -> usize {
        self.filetab_offset
    }

    pub fn pctab_offset(&self) -> usize {
        self.pctab_offset
    }

    pub fn pcln_offset(&self) -> usize {
        self.pcln_offset
    }

    pub fn funcname_table(&self) -> &'a [u8] {
        &self.data[self.funcname_offset..self.funcname_end]
    }

    pub fn cu_table(&self) -> &'a [u8] {
        &self.data[self.cu_offset..self.cu_end]
    }

    pub fn file_table(&self) -> &'a [u8] {
        &self.data[self.filetab_offset..self.filetab_end]
    }

    pub fn pc_table_bytes(&self) -> &'a [u8] {
        &self.data[self.pctab_offset..self.pctab_end]
    }

    pub fn pcln_table(&self) -> &'a [u8] {
        &self.data[self.pcln_offset..self.pcln_end]
    }

    pub fn functions(&self) -> &[Function] {
        &self.functions
    }

    /// The function whose `[entry, end)` range contains `pc`.
    pub fn function_at(&self, pc: u64) -> Option<&Function> {
        let index = self
            .functions
            .partition_point(|function| function.entry <= pc);
        if index == 0 {
            return None;
        }
        let function = &self.functions[index - 1];
        (pc < function.end).then_some(function)
    }

    /// The first function with exactly this name.
    pub fn function_named(&self, name: &str) -> Option<&Function> {
        self.functions.iter().find(|function| function.name == name)
    }

    /// Decodes the PC-value table at `offset` into address ranges.
    pub fn pc_table(&self, function: &Function, offset: u32) -> Result<Vec<PcRange>> {
        if offset == 0 {
            return Ok(Vec::new());
        }
        let start = self
            .pctab_offset
            .checked_add(
                usize::try_from(offset)
                    .map_err(|_| Error::value("pc table offset is out of range"))?,
            )
            .ok_or_else(|| Error::value("pc table offset overflows"))?;
        if start >= self.pctab_end {
            return Err(Error::value("pc table offset is outside pctab"));
        }
        let bytes = &self.data[start..self.pctab_end];
        let mut position = 0usize;
        let mut pc = function.entry;
        let mut value: i64 = -1;
        let mut first = true;
        let mut ranges = Vec::new();
        loop {
            if position >= bytes.len() {
                return Err(Error::value("unterminated pc table"));
            }
            let uvdelta = read_uvarint32(bytes, &mut position, "pc table")?;
            if uvdelta == 0 && !first {
                return Ok(ranges);
            }
            let delta = if uvdelta & 1 != 0 {
                -1 - i64::from(uvdelta >> 1)
            } else {
                i64::from(uvdelta >> 1)
            };
            value = value
                .checked_add(delta)
                .ok_or_else(|| Error::value("pc table value overflows"))?;
            if i32::try_from(value).is_err() {
                return Err(Error::value("pc table value overflows i32"));
            }
            let pcdelta = read_uvarint32(bytes, &mut position, "pc table")?;
            let advance = u64::from(pcdelta)
                .checked_mul(u64::from(self.header.min_lc))
                .ok_or_else(|| Error::value("pc delta overflows"))?;
            let next = pc
                .checked_add(advance)
                .ok_or_else(|| Error::value("pc table address overflows"))?;
            if next > pc {
                ranges.push(PcRange {
                    start: pc,
                    end: next,
                    value: value as i32,
                });
            }
            pc = next;
            first = false;
        }
    }

    /// The value of a PC-value table at `pc`.
    pub fn pc_value(&self, function: &Function, offset: u32, pc: u64) -> Result<Option<i32>> {
        let ranges = self.pc_table(function, offset)?;
        Ok(ranges
            .into_iter()
            .find(|range| range.start <= pc && pc < range.end)
            .map(|range| range.value))
    }

    pub fn pc_sp(&self, function: &Function) -> Result<Vec<PcRange>> {
        self.pc_table(function, function.pcsp)
    }

    pub fn pc_file(&self, function: &Function) -> Result<Vec<PcRange>> {
        self.pc_table(function, function.pcfile)
    }

    pub fn pc_line(&self, function: &Function) -> Result<Vec<PcRange>> {
        self.pc_table(function, function.pcln)
    }

    /// The file name for the file index of a function's compilation unit.
    pub fn file_name(&self, function: &Function, file_no: i32) -> Result<Option<&'a str>> {
        let Ok(file_no) = u32::try_from(file_no) else {
            return Ok(None);
        };
        if function.cu_offset == u32::MAX {
            return Ok(None);
        }
        let index = function
            .cu_offset
            .checked_add(file_no)
            .ok_or_else(|| Error::value("compilation unit file index overflows"))?;
        let cutab_len = self.cu_end - self.cu_offset;
        let byte_index = usize::try_from(index)
            .ok()
            .and_then(|index| index.checked_mul(4))
            .ok_or_else(|| Error::value("cutab index overflows"))?;
        if byte_index + 4 > cutab_len {
            return Err(Error::value("cutab index is outside cutab"));
        }
        let file_offset = u32_le(self.data, self.cu_offset + byte_index)
            .ok_or_else(|| Error::value("cutab entry is outside the table"))?;
        if file_offset == u32::MAX {
            return Ok(None);
        }
        let start = self.filetab_offset + usize_of(u64::from(file_offset), "filetab offset")?;
        if start >= self.filetab_end {
            return Err(Error::value("filetab offset is outside filetab"));
        }
        let (name, _) = c_string(self.data, start, self.filetab_end, "file name")?;
        Ok(Some(name))
    }

    /// Resolves the source file and line at `pc` within `function`.
    pub fn location(&self, function: &Function, pc: u64) -> Result<Option<Location>> {
        let Some(file_no) = self.pc_value(function, function.pcfile, pc)? else {
            return Ok(None);
        };
        let Some(line) = self.pc_value(function, function.pcln, pc)? else {
            return Ok(None);
        };
        let file = self
            .file_name(function, file_no)?
            .ok_or_else(|| Error::value("function file index has no file name"))?;
        Ok(Some(Location {
            file: file.to_owned(),
            line: Some(line),
        }))
    }

    /// The NUL-terminated strings in the file table.
    pub fn files(&self) -> Result<Vec<&'a str>> {
        let bytes = &self.data[self.filetab_offset..self.filetab_end];
        if bytes.is_empty() {
            return Ok(Vec::new());
        }
        let mut files = Vec::new();
        let mut start = 0usize;
        while start < bytes.len() {
            let tail = &bytes[start..];
            let Some(length) = tail.iter().position(|&byte| byte == 0) else {
                return Err(Error::value("unterminated file name in filetab"));
            };
            if length > 0 {
                let text = std::str::from_utf8(&tail[..length])
                    .map_err(|_| Error::value("file name is not UTF-8"))?;
                files.push(text);
            }
            start += length + 1;
        }
        Ok(files)
    }

    pub fn funcname_bytes(&self) -> usize {
        self.funcname_end - self.funcname_offset
    }

    pub fn cu_bytes(&self) -> usize {
        self.cu_end - self.cu_offset
    }

    pub fn filetab_bytes(&self) -> usize {
        self.filetab_end - self.filetab_offset
    }

    pub fn pctab_bytes(&self) -> usize {
        self.pctab_end - self.pctab_offset
    }

    pub fn pclntable_bytes(&self) -> usize {
        self.pcln_end - self.pcln_offset
    }
}
