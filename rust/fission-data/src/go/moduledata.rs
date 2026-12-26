//! Locating and decoding Go's `runtime.moduledata`.
//!
//! The structure is the one built by `cmd/link/internal/ld/symtab.go`. Three
//! layouts are recognised: the Go 1.20-1.25 layout, Go 1.26 (which adds
//! `epclntab` before `textsectmap`) and Go 1.27 (which replaces the
//! `typelinks` slice with a contiguous `typedesclen` region and also records
//! the itab range).

use crate::error::{Error, Result};
use crate::go::buildinfo::BuildInfo;
use crate::go::image::Image;
use crate::go::pclntab::{PcHeader, Version};
use crate::go::GoVersion;

/// A `(address, length)` span in the image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub address: u64,
    pub len: u64,
}

impl Span {
    fn end(self) -> Option<u64> {
        self.address.checked_add(self.len)
    }
}

/// The moduledata layout generations supported here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    /// Go 1.20 through 1.25.
    Go120,
    /// Go 1.26: `epclntab` was inserted before the slices.
    Go126,
    /// Go 1.27+: `typedesclen`, itab range and contiguous type descriptors.
    Go127,
}

/// The fields of `runtime.moduledata` needed by the extractors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleData {
    pub layout: Layout,
    pub address: u64,
    pub pc_header: u64,
    pub funcnametab: Span,
    pub cutab: Span,
    pub filetab: Span,
    pub pctab: Span,
    pub pclntable: Span,
    pub ftab: Span,
    pub find_functab: u64,
    pub min_pc: u64,
    pub max_pc: u64,
    pub text: u64,
    pub etext: u64,
    pub types: u64,
    pub etypes: u64,
    pub typedesclen: Option<u64>,
    pub rodata: u64,
    pub gofunc: u64,
    pub epclntab: Option<u64>,
    pub typelinks: Option<Span>,
    pub itab_offset: Option<u64>,
    pub itab_size: Option<u64>,
}

fn read_span(image: &Image<'_>, address: u64, offset: u64, what: &str) -> Result<Span> {
    let base = address
        .checked_add(offset)
        .ok_or_else(|| Error::value("moduledata field address overflows"))?;
    let pointer = image.read_u64(base)?;
    let len = image.read_u64(base + 8)?;
    let span = Span {
        address: pointer,
        len,
    };
    if (pointer == 0 && len != 0) || span.end().is_none() {
        return Err(Error::value(format!("moduledata {what} slice is invalid")));
    }
    Ok(span)
}

fn validate_span(image: &Image<'_>, span: Span, what: &str) -> Result<()> {
    let end = span
        .end()
        .ok_or_else(|| Error::value(format!("moduledata {what} overflows")))?;
    if end < span.address {
        return Err(Error::value(format!("moduledata {what} is invalid")));
    }
    if span.len > 0 && !image.is_mapped(span.address, span.len) {
        return Err(Error::value(format!(
            "moduledata {what} is outside the image"
        )));
    }
    Ok(())
}

fn parse_candidate(
    image: &Image<'_>,
    header: &PcHeader,
    pcheader_addr: u64,
    address: u64,
    layout: Layout,
) -> Result<ModuleData> {
    let need = match layout {
        Layout::Go120 => 368u64,
        Layout::Go126 => 376u64,
        Layout::Go127 => 384u64,
    };
    if !image.is_mapped(address, need) {
        return Err(Error::value("moduledata candidate is truncated"));
    }
    let pc_header = image.read_u64(address)?;
    if pc_header != pcheader_addr {
        return Err(Error::value("moduledata pcHeader does not match"));
    }
    let funcnametab = read_span(image, address, 8, "funcnametab")?;
    let cutab = read_span(image, address, 32, "cutab")?;
    let filetab = read_span(image, address, 56, "filetab")?;
    let pctab = read_span(image, address, 80, "pctab")?;
    let pclntable = read_span(image, address, 104, "pclntable")?;
    let ftab = read_span(image, address, 128, "ftab")?;
    let find_functab = image.read_u64(address + 152)?;
    let min_pc = image.read_u64(address + 160)?;
    let max_pc = image.read_u64(address + 168)?;
    let text = image.read_u64(address + 176)?;
    let etext = image.read_u64(address + 184)?;
    let types = image.read_u64(address + 296)?;
    let (etypes, typedesclen, rodata, gofunc, epclntab, typelinks, itab_offset, itab_size) =
        match layout {
            Layout::Go120 => (
                image.read_u64(address + 304)?,
                None,
                image.read_u64(address + 312)?,
                image.read_u64(address + 320)?,
                None,
                Some(read_span(image, address, 352, "typelinks")?),
                None,
                None,
            ),
            Layout::Go126 => (
                image.read_u64(address + 304)?,
                None,
                image.read_u64(address + 312)?,
                image.read_u64(address + 320)?,
                Some(image.read_u64(address + 328)?),
                Some(read_span(image, address, 360, "typelinks")?),
                None,
                None,
            ),
            Layout::Go127 => (
                image.read_u64(address + 312)?,
                Some(image.read_u64(address + 304)?),
                image.read_u64(address + 336)?,
                image.read_u64(address + 344)?,
                Some(image.read_u64(address + 352)?),
                None,
                Some(image.read_u64(address + 320)?),
                Some(image.read_u64(address + 328)?),
            ),
        };

    for (span, what) in [
        (funcnametab, "funcnametab"),
        (cutab, "cutab"),
        (filetab, "filetab"),
        (pctab, "pctab"),
        (pclntable, "pclntable"),
        (ftab, "ftab"),
    ] {
        validate_span(image, span, what)?;
    }
    if funcnametab.address
        != pcheader_addr
            .checked_add(header.funcname_offset)
            .ok_or_else(|| Error::value("pclntab offset overflows"))?
        || cutab.address
            != pcheader_addr
                .checked_add(header.cu_offset)
                .ok_or_else(|| Error::value("pclntab offset overflows"))?
        || filetab.address
            != pcheader_addr
                .checked_add(header.filetab_offset)
                .ok_or_else(|| Error::value("pclntab offset overflows"))?
        || pctab.address
            != pcheader_addr
                .checked_add(header.pctab_offset)
                .ok_or_else(|| Error::value("pclntab offset overflows"))?
        || pclntable.address
            != pcheader_addr
                .checked_add(header.pcln_offset)
                .ok_or_else(|| Error::value("pclntab offset overflows"))?
    {
        return Err(Error::value(
            "moduledata tables do not match the pclntab header",
        ));
    }
    if ftab.address != pclntable.address {
        return Err(Error::value("moduledata ftab does not start pclntable"));
    }
    if header.header_text_start != 0 && header.header_text_start != text {
        return Err(Error::value(
            "moduledata text disagrees with the pclntab header",
        ));
    }
    if layout == Layout::Go120 && header.header_text_start == 0 {
        return Err(Error::value("Go 1.20 pclntab header has no text start"));
    }
    if text == 0 || etext <= text || !image.is_mapped(text, etext - text) {
        return Err(Error::value("moduledata text range is invalid"));
    }
    if types == 0 || etypes <= types || !image.is_mapped(types, etypes - types) {
        return Err(Error::value("moduledata type range is invalid"));
    }
    if let Some(length) = typedesclen {
        if length < u64::from(header.ptr_size) || length > etypes - types {
            return Err(Error::value("moduledata typedesclen is invalid"));
        }
        if !image.is_mapped(types, length) {
            return Err(Error::value("moduledata type descriptors are unmapped"));
        }
    }
    if let Some(span) = typelinks {
        validate_span(image, span, "typelinks")?;
        let bytes = span
            .len
            .checked_mul(4)
            .ok_or_else(|| Error::value("typelinks length overflows"))?;
        if span.len > 0 && !image.is_mapped(span.address, bytes) {
            return Err(Error::value("moduledata typelinks is outside the image"));
        }
    }
    if header.ptr_size != 8 {
        return Err(Error::value("runtime type metadata needs 64-bit pointers"));
    }
    if header.nfunc == 0 {
        return Err(Error::value("moduledata has no functions"));
    }
    if ftab.len
        != header
            .nfunc
            .checked_add(1)
            .ok_or_else(|| Error::value("function count overflows"))?
    {
        return Err(Error::value("moduledata function table length is wrong"));
    }
    if header.version == Version::Go116 {
        return Err(Error::value(
            "runtime type metadata requires Go 1.20 or later pclntab",
        ));
    }
    let field_size = 4u64;
    let nfunc = usize::try_from(header.nfunc)
        .map_err(|_| Error::value("function count is out of range"))?;
    let ftab_bytes = ftab
        .len
        .checked_mul(2 * field_size)
        .ok_or_else(|| Error::value("function table size overflows"))?;
    if !image.is_mapped(ftab.address, ftab_bytes) {
        return Err(Error::value("moduledata function table is unmapped"));
    }
    let read_entry = |offset: u64| -> Result<u64> {
        Ok(u64::from(
            image.read_u32(ftab.address + offset * 2 * field_size)?,
        ))
    };
    let first_entry = read_entry(0)?;
    let last_entry = read_entry(
        u64::try_from(nfunc - 1).map_err(|_| Error::value("function count is out of range"))?,
    )?;
    let sentinel = read_entry(
        u64::try_from(nfunc).map_err(|_| Error::value("function count is out of range"))?,
    )?;
    if sentinel < last_entry || last_entry < first_entry {
        return Err(Error::value("moduledata function table is unsorted"));
    }
    let expected_min = text
        .checked_add(first_entry)
        .ok_or_else(|| Error::value("function address overflows"))?;
    let expected_max = text
        .checked_add(sentinel)
        .ok_or_else(|| Error::value("function address overflows"))?;
    if min_pc != expected_min || max_pc != expected_max {
        return Err(Error::value(
            "moduledata minpc/maxpc disagree with the function table",
        ));
    }
    Ok(ModuleData {
        layout,
        address,
        pc_header,
        funcnametab,
        cutab,
        filetab,
        pctab,
        pclntable,
        ftab,
        find_functab,
        min_pc,
        max_pc,
        text,
        etext,
        types,
        etypes,
        typedesclen,
        rodata,
        gofunc,
        epclntab,
        typelinks,
        itab_offset,
        itab_size,
    })
}

fn layouts(version: Option<&BuildInfo>) -> Vec<Layout> {
    match version.and_then(|info| GoVersion::parse(&info.go_version)) {
        Some(version) if version.minor >= 27 => vec![Layout::Go127],
        Some(version) if version.minor == 26 => vec![Layout::Go126],
        Some(version) if version.minor >= 20 => vec![Layout::Go120],
        Some(_) => Vec::new(),
        None => vec![Layout::Go120, Layout::Go126, Layout::Go127],
    }
}

/// Finds the first `runtime.moduledata` that validates against `header`.
pub(crate) fn find(
    image: &Image<'_>,
    header: &PcHeader,
    pcheader_addr: u64,
    build_info: Option<&BuildInfo>,
) -> Result<ModuleData> {
    if header.version == Version::Go116 {
        return Err(Error::value(
            "runtime type metadata requires Go 1.20 or later pclntab",
        ));
    }
    let candidates = layouts(build_info);
    if candidates.is_empty() {
        return Err(Error::value(
            "runtime type metadata requires Go 1.20 or later",
        ));
    }
    for segment in image.segments() {
        if segment.file_size < 8 {
            continue;
        }
        let bytes = image.slice(segment.vaddr, segment.file_size)?;
        let first = if segment.vaddr % 8 == 0 {
            0
        } else {
            (8 - segment.vaddr % 8) as usize
        };
        let mut offset = first;
        while offset + 8 <= bytes.len() {
            let pointer = u64::from_le_bytes(
                bytes[offset..offset + 8]
                    .try_into()
                    .map_err(|_| Error::value("short moduledata pointer scan"))?,
            );
            if pointer == pcheader_addr {
                let address = segment.vaddr + offset as u64;
                for &layout in &candidates {
                    if let Ok(module) =
                        parse_candidate(image, header, pcheader_addr, address, layout)
                    {
                        return Ok(module);
                    }
                }
            }
            offset += 8;
        }
    }
    Err(Error::value(
        "no valid runtime.moduledata was found in the image",
    ))
}
