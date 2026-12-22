//! FPK3 container assembly: segment order, extents, page digests, directory
//! and header (FPK3 spec, section 2).

use std::io::{Seek, SeekFrom, Write};

use sha2::{Digest as _, Sha256};

use super::scratch::Scratch;
use super::WriteError;

const MAGIC: &[u8; 4] = b"FPK3";
const FORMAT_VERSION: u16 = 1;
const HEADER_SIZE: usize = 128;
const DIRECTORY_ENTRY_SIZE: usize = 64;
const NONE: u32 = u32::MAX;

pub(super) const FLAG_REQUIRED: u32 = 1;
pub(super) const FLAG_COLD: u32 = 1 << 1;
pub(super) const CODEC_RAW: u16 = 0;
pub(super) const CODEC_ZLIB_BLOCKS: u16 = 1;

pub(super) const SEGMENT_META: u16 = 1;
pub(super) const SEGMENT_PAGE_DIGESTS: u16 = 2;

pub(super) enum SegmentData {
    Bytes(Vec<u8>),
    /// A block table followed by the compressed blocks.
    Blocks {
        table: Vec<u8>,
        blocks: Scratch,
    },
}

impl SegmentData {
    fn len(&self) -> u64 {
        match self {
            Self::Bytes(bytes) => bytes.len() as u64,
            Self::Blocks { table, blocks } => table.len() as u64 + blocks.len(),
        }
    }

    /// Append `len` bytes at `offset` to `out`.
    fn read(&self, offset: u64, len: usize, out: &mut Vec<u8>) -> std::io::Result<()> {
        let (memory, blocks) = match self {
            Self::Bytes(bytes) => (bytes, None),
            Self::Blocks { table, blocks } => (table, Some(blocks)),
        };
        let start = (offset as usize).min(memory.len());
        let end = (start + len).min(memory.len());
        out.extend_from_slice(&memory[start..end]);
        let rest = len - (end - start);
        match blocks {
            Some(blocks) if rest > 0 => {
                let read = offset + (end - start) as u64;
                blocks.read(read - memory.len() as u64, rest, out)
            }
            _ => Ok(()),
        }
    }
}

/// One segment before layout.
pub(super) struct Segment {
    pub segment_type: u16,
    /// `StrId` of the name for named segments.
    pub name: Option<u32>,
    pub codec: u16,
    pub flags: u32,
    pub data: SegmentData,
    /// `(row_count, row_size)` for row tables.
    pub rows: Option<(u64, u32)>,
}

impl Segment {
    pub fn raw(segment_type: u16, data: Vec<u8>) -> Self {
        Self::with_data(segment_type, SegmentData::Bytes(data))
    }

    pub fn with_data(segment_type: u16, data: SegmentData) -> Self {
        Self {
            segment_type,
            name: None,
            codec: CODEC_RAW,
            flags: FLAG_REQUIRED,
            data,
            rows: None,
        }
    }

    pub fn rows(segment_type: u16, row_size: u32, data: Vec<u8>) -> Self {
        let row_count = (data.len() / row_size as usize) as u64;
        debug_assert_eq!(data.len() % row_size as usize, 0);
        Self {
            rows: Some((row_count, row_size)),
            ..Self::raw(segment_type, data)
        }
    }

    fn sort_key(&self) -> (u16, u32) {
        (self.segment_type, self.name.unwrap_or(NONE))
    }
}

fn round_up(value: u64, page_size: u64) -> u64 {
    value.div_ceil(page_size) * page_size
}

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn duplicate_segment(segments: &[Segment]) -> Option<(u16, u32)> {
    segments
        .windows(2)
        .find(|pair| pair[0].sort_key() == pair[1].sort_key())
        .map(|pair| pair[0].sort_key())
}

/// Lay out `segments` (`META` included, `PAGE_DIGESTS` excluded), write the
/// complete image to `out` and return its root digest.
///
/// Segments are written one page at a time. The header, the directory and
/// `PAGE_DIGESTS` depend on the pages, so they are written last.
pub(super) fn write<W: Write + Seek>(
    mut segments: Vec<Segment>,
    page_size: u32,
    entity_count: u64,
    out: &mut W,
) -> Result<[u8; 32], WriteError> {
    let page = u64::from(page_size);
    let page_len = page_size as usize;
    segments.sort_by_key(Segment::sort_key);
    if let Some(key) = duplicate_segment(&segments) {
        return Err(WriteError::Invalid(format!("duplicate segment {key:?}")));
    }
    let position = segments
        .iter()
        .position(|segment| segment.segment_type > SEGMENT_PAGE_DIGESTS)
        .unwrap_or(segments.len());
    let total_pages: u64 = segments
        .iter()
        .map(|segment| segment.data.len().div_ceil(page))
        .sum();
    // Filled in below, in directory order.
    let page_digests = Segment::rows(SEGMENT_PAGE_DIGESTS, 32, vec![0; total_pages as usize * 32]);
    segments.insert(position, page_digests);

    let segment_count = segments.len();
    if !(2..=1024).contains(&segment_count) {
        return Err(WriteError::Invalid(format!(
            "segment count {segment_count} outside 2..=1024"
        )));
    }
    let directory_end = round_up(
        (HEADER_SIZE + segment_count * DIRECTORY_ENTRY_SIZE) as u64,
        page,
    );

    let mut directory = Vec::with_capacity(directory_end as usize - HEADER_SIZE);
    let mut offset = directory_end;
    let mut first_page = 0_u64;
    let mut page_table_offset = 0;
    let mut page_table = Vec::with_capacity(total_pages as usize * 32);
    let mut buffer = Vec::with_capacity(page_len);
    out.seek(SeekFrom::Start(directory_end))?;
    for segment in &segments {
        let stored_len = segment.data.len();
        let page_count = if segment.segment_type == SEGMENT_PAGE_DIGESTS {
            0
        } else {
            stored_len.div_ceil(page)
        };
        let (row_count, row_size) = segment.rows.unwrap_or((0, 0));
        directory.extend_from_slice(&segment.segment_type.to_le_bytes());
        directory.extend_from_slice(&segment.codec.to_le_bytes());
        directory.extend_from_slice(&segment.flags.to_le_bytes());
        directory.extend_from_slice(&offset.to_le_bytes());
        directory.extend_from_slice(&stored_len.to_le_bytes());
        directory.extend_from_slice(&row_count.to_le_bytes());
        directory.extend_from_slice(&row_size.to_le_bytes());
        directory.extend_from_slice(&segment.name.unwrap_or(NONE).to_le_bytes());
        directory.extend_from_slice(&first_page.to_le_bytes());
        directory.extend_from_slice(&page_count.to_le_bytes());
        directory.extend_from_slice(&0_u64.to_le_bytes());
        if segment.segment_type == SEGMENT_PAGE_DIGESTS {
            page_table_offset = offset;
        }
        let mut read = 0;
        while read < stored_len {
            let len = (stored_len - read).min(page) as usize;
            buffer.clear();
            segment.data.read(read, len, &mut buffer)?;
            // A segment's last page includes its zero padding.
            buffer.resize(page_len, 0);
            out.write_all(&buffer)?;
            if segment.segment_type != SEGMENT_PAGE_DIGESTS {
                page_table.extend_from_slice(&sha256(&buffer));
            }
            read += len as u64;
        }
        offset += round_up(stored_len, page);
        first_page += page_count;
    }
    let total_file_size = offset;
    page_table.resize(round_up(page_table.len() as u64, page) as usize, 0);
    directory.resize(directory_end as usize - HEADER_SIZE, 0);

    let mut header = Vec::with_capacity(HEADER_SIZE);
    header.extend_from_slice(MAGIC);
    header.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    header.extend_from_slice(&(HEADER_SIZE as u16).to_le_bytes());
    header.extend_from_slice(&0_u32.to_le_bytes());
    header.extend_from_slice(&(segment_count as u32).to_le_bytes());
    header.extend_from_slice(&page_size.to_le_bytes());
    header.extend_from_slice(&0_u32.to_le_bytes());
    header.extend_from_slice(&total_file_size.to_le_bytes());
    header.extend_from_slice(&entity_count.to_le_bytes());
    header.extend_from_slice(&sha256(&directory));
    header.extend_from_slice(&sha256(&page_table));
    header.resize(HEADER_SIZE, 0);
    out.seek(SeekFrom::Start(page_table_offset))?;
    out.write_all(&page_table)?;
    out.rewind()?;
    out.write_all(&header)?;
    out.write_all(&directory)?;
    out.flush()?;
    Ok(sha256(&header))
}
