//! FPK3 container assembly: segment order, extents, page digests, directory
//! and header (FPK3 spec, section 2).

use sha2::{Digest as _, Sha256};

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

/// One segment before layout.
pub(super) struct Segment {
    pub segment_type: u16,
    /// `StrId` of the name for named segments.
    pub name: Option<u32>,
    pub codec: u16,
    pub flags: u32,
    pub data: Vec<u8>,
    /// `(row_count, row_size)` for row tables.
    pub rows: Option<(u64, u32)>,
}

impl Segment {
    pub fn raw(segment_type: u16, data: Vec<u8>) -> Self {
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

/// Lay out `segments` (`META` included, `PAGE_DIGESTS` excluded) into a
/// complete image.
pub(super) fn assemble(
    mut segments: Vec<Segment>,
    page_size: u32,
    entity_count: u64,
) -> Result<Vec<u8>, WriteError> {
    let page = u64::from(page_size);
    let page_len = page_size as usize;
    segments.sort_by_key(Segment::sort_key);
    for pair in segments.windows(2) {
        if pair[0].sort_key() == pair[1].sort_key() {
            return Err(WriteError::Invalid(format!(
                "duplicate segment {:?}",
                pair[0].sort_key()
            )));
        }
    }

    // Page digests of every segment except PAGE_DIGESTS, in directory order.
    // Each segment's last page includes its zero padding.
    let mut page_digests = Vec::new();
    for segment in &segments {
        for chunk in segment.data.chunks(page_len) {
            if chunk.len() == page_len {
                page_digests.extend_from_slice(&sha256(chunk));
            } else {
                let mut padded = vec![0_u8; page_len];
                padded[..chunk.len()].copy_from_slice(chunk);
                page_digests.extend_from_slice(&sha256(&padded));
            }
        }
    }
    let position = segments
        .iter()
        .position(|segment| segment.segment_type > SEGMENT_PAGE_DIGESTS)
        .unwrap_or(segments.len());
    segments.insert(
        position,
        Segment::rows(SEGMENT_PAGE_DIGESTS, 32, page_digests),
    );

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

    let mut directory = Vec::with_capacity(segment_count * DIRECTORY_ENTRY_SIZE);
    let mut offset = directory_end;
    let mut first_page = 0_u64;
    let mut placements = Vec::with_capacity(segment_count);
    for segment in &segments {
        let stored_len = segment.data.len() as u64;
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
        placements.push(offset);
        offset += round_up(stored_len, page);
        first_page += page_count;
    }
    let total_file_size = offset;

    let mut image = vec![
        0_u8;
        usize::try_from(total_file_size).map_err(|_| {
            WriteError::Invalid("image does not fit in memory".into())
        })?
    ];
    image[HEADER_SIZE..HEADER_SIZE + directory.len()].copy_from_slice(&directory);
    let mut page_table_sha256 = [0_u8; 32];
    for (segment, start) in segments.iter().zip(&placements) {
        let start = *start as usize;
        image[start..start + segment.data.len()].copy_from_slice(&segment.data);
        if segment.segment_type == SEGMENT_PAGE_DIGESTS {
            let extent = round_up(segment.data.len() as u64, page) as usize;
            page_table_sha256 = sha256(&image[start..start + extent]);
        }
    }
    let directory_sha256 = sha256(&image[HEADER_SIZE..directory_end as usize]);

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
    header.extend_from_slice(&directory_sha256);
    header.extend_from_slice(&page_table_sha256);
    header.resize(HEADER_SIZE, 0);
    image[..HEADER_SIZE].copy_from_slice(&header);
    Ok(image)
}

/// SHA-256 of the 128-byte header: the image's root digest.
#[must_use]
pub fn root_digest(image: &[u8]) -> [u8; 32] {
    sha256(&image[..HEADER_SIZE.min(image.len())])
}
