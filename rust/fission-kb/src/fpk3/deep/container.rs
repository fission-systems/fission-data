//! Header, segment directory and page digest chain (spec sections 2 and 8.1).

use sha2::{Digest, Sha256};

use super::error::Fpk3Error;
use super::spec::{self, seg};
use super::Limits;

type Result<T> = std::result::Result<T, Fpk3Error>;

/// Little-endian field readers over slices whose length the caller has
/// already checked. Out-of-range reads yield zero instead of panicking.
pub(crate) fn le_u16(bytes: &[u8], offset: usize) -> u16 {
    let mut buffer = [0_u8; 2];
    if let Some(slice) = offset.checked_add(2).and_then(|end| bytes.get(offset..end)) {
        buffer.copy_from_slice(slice);
    }
    u16::from_le_bytes(buffer)
}

pub(crate) fn le_u32(bytes: &[u8], offset: usize) -> u32 {
    let mut buffer = [0_u8; 4];
    if let Some(slice) = offset.checked_add(4).and_then(|end| bytes.get(offset..end)) {
        buffer.copy_from_slice(slice);
    }
    u32::from_le_bytes(buffer)
}

pub(crate) fn le_u64(bytes: &[u8], offset: usize) -> u64 {
    let mut buffer = [0_u8; 8];
    if let Some(slice) = offset.checked_add(8).and_then(|end| bytes.get(offset..end)) {
        buffer.copy_from_slice(slice);
    }
    u64::from_le_bytes(buffer)
}

pub(crate) fn digest_at(bytes: &[u8], offset: usize) -> [u8; 32] {
    let mut buffer = [0_u8; 32];
    if let Some(slice) = offset
        .checked_add(32)
        .and_then(|end| bytes.get(offset..end))
    {
        buffer.copy_from_slice(slice);
    }
    buffer
}

/// Bytes `[start, start + len)` of `bytes`, with every step checked.
pub(crate) fn slice_at<'a>(
    bytes: &'a [u8],
    start: u64,
    len: u64,
    what: &'static str,
) -> Result<&'a [u8]> {
    let end = start.checked_add(len).ok_or(Fpk3Error::Overflow { what })?;
    let available = u64::try_from(bytes.len()).map_err(|_| Fpk3Error::Overflow { what })?;
    let truncated = Fpk3Error::Truncated {
        what,
        needed: end,
        available,
    };
    let start = usize::try_from(start).map_err(|_| truncated.clone())?;
    let end = usize::try_from(end).map_err(|_| truncated.clone())?;
    bytes.get(start..end).ok_or(truncated)
}

pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

pub(crate) fn round_up(value: u64, page_size: u64) -> Option<u64> {
    let remainder = value.checked_rem(page_size)?;
    if remainder == 0 {
        Some(value)
    } else {
        value.checked_add(page_size - remainder)
    }
}

fn require_zero(bytes: &[u8], base: u64, region: &'static str) -> Result<()> {
    match bytes.iter().position(|byte| *byte != 0) {
        None => Ok(()),
        Some(position) => Err(Fpk3Error::NonZeroPadding {
            region,
            offset: base.saturating_add(u64::try_from(position).unwrap_or(u64::MAX)),
        }),
    }
}

/// One validated directory entry.
#[derive(Debug, Clone)]
pub(crate) struct Segment {
    pub(crate) index: u32,
    pub(crate) segment_type: u16,
    pub(crate) offset: u64,
    pub(crate) stored_len: u64,
    pub(crate) row_count: u64,
    pub(crate) name: u32,
    pub(crate) first_page: u64,
    pub(crate) page_count: u64,
}

/// The validated container: header, directory and verified pages.
pub(crate) struct Container<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) root: [u8; 32],
    pub(crate) page_size: u32,
    pub(crate) entity_count: u64,
    pub(crate) total_pages: u64,
    pub(crate) segments: Vec<Segment>,
}

impl<'a> Container<'a> {
    /// The stored bytes of a segment (padding excluded).
    pub(crate) fn data(&self, segment: &Segment) -> Result<&'a [u8]> {
        slice_at(
            self.bytes,
            segment.offset,
            segment.stored_len,
            "segment data",
        )
    }

    /// The single segment of a non-named type. Presence was checked when
    /// the directory was parsed.
    pub(crate) fn single(&self, segment_type: u16) -> Result<&Segment> {
        self.segments
            .iter()
            .find(|segment| segment.segment_type == segment_type)
            .ok_or_else(|| Fpk3Error::MissingSegment {
                segment: spec::segment_kind(segment_type)
                    .map_or("unknown", |kind| kind.name)
                    .to_owned(),
            })
    }

    pub(crate) fn rows(&self, segment_type: u16) -> Result<u64> {
        self.single(segment_type).map(|segment| segment.row_count)
    }
}

/// Run spec section 8.2 steps 1-4 and the `Full` page pass: header, root
/// digest, directory digest and rules, page table digest, every page digest.
pub(crate) fn open<'a>(bytes: &'a [u8], limits: &Limits) -> Result<Container<'a>> {
    let header = slice_at(bytes, 0, spec::HEADER_SIZE, "header")?;
    let mut magic = [0_u8; 4];
    magic.copy_from_slice(header.get(0..4).unwrap_or(&[0; 4]));
    if magic != spec::MAGIC {
        return Err(Fpk3Error::BadMagic { found: magic });
    }
    let version = le_u16(header, 4);
    if version != spec::FORMAT_VERSION {
        return Err(Fpk3Error::UnsupportedVersion { found: version });
    }
    let header_size = le_u16(header, 6);
    if u64::from(header_size) != spec::HEADER_SIZE {
        return Err(Fpk3Error::InvalidHeader {
            field: "header_size",
            value: u64::from(header_size),
        });
    }
    let flags = le_u32(header, 8);
    if flags != 0 {
        return Err(Fpk3Error::InvalidHeader {
            field: "flags",
            value: u64::from(flags),
        });
    }
    let segment_count = le_u32(header, 12);
    if !(spec::MIN_SEGMENTS..=spec::MAX_SEGMENTS).contains(&segment_count) {
        return Err(Fpk3Error::InvalidHeader {
            field: "segment_count",
            value: u64::from(segment_count),
        });
    }
    let max_segments = limits.max_segments.min(spec::MAX_SEGMENTS);
    if segment_count > max_segments {
        return Err(Fpk3Error::LimitExceeded {
            what: "segment_count",
            value: u64::from(segment_count),
            limit: u64::from(max_segments),
        });
    }
    let page_size = le_u32(header, 16);
    if !page_size.is_power_of_two()
        || !(spec::MIN_PAGE_SIZE..=spec::MAX_PAGE_SIZE).contains(&page_size)
    {
        return Err(Fpk3Error::InvalidHeader {
            field: "page_size",
            value: u64::from(page_size),
        });
    }
    let page = u64::from(page_size);
    let reserved0 = le_u32(header, 20);
    if reserved0 != 0 {
        return Err(Fpk3Error::NonZeroPadding {
            region: "header reserved0",
            offset: 20,
        });
    }
    let total_file_size = le_u64(header, 24);
    if total_file_size > limits.max_file_size {
        return Err(Fpk3Error::LimitExceeded {
            what: "total_file_size",
            value: total_file_size,
            limit: limits.max_file_size,
        });
    }
    if total_file_size % page != 0 {
        return Err(Fpk3Error::InvalidHeader {
            field: "total_file_size",
            value: total_file_size,
        });
    }
    let actual = u64::try_from(bytes.len()).map_err(|_| Fpk3Error::Overflow {
        what: "file length",
    })?;
    if total_file_size != actual {
        return Err(Fpk3Error::FileSizeMismatch {
            header: total_file_size,
            actual,
        });
    }
    let entity_count = le_u64(header, 32);
    if entity_count >= u64::from(spec::NONE) {
        return Err(Fpk3Error::InvalidHeader {
            field: "entity_count",
            value: entity_count,
        });
    }
    let directory_sha256 = digest_at(header, 40);
    let page_table_sha256 = digest_at(header, 72);
    require_zero(header.get(104..128).unwrap_or(&[]), 104, "header reserved")?;
    let root = sha256(header);

    // Directory extent: entries, then zero padding to the next page boundary.
    let directory_len = u64::from(segment_count)
        .checked_mul(spec::DIRECTORY_ENTRY_SIZE)
        .ok_or(Fpk3Error::Overflow { what: "directory" })?;
    let entries_end = spec::HEADER_SIZE
        .checked_add(directory_len)
        .ok_or(Fpk3Error::Overflow { what: "directory" })?;
    let directory_end = round_up(entries_end, page).ok_or(Fpk3Error::Overflow {
        what: "directory extent",
    })?;
    let directory_extent = slice_at(
        bytes,
        spec::HEADER_SIZE,
        directory_end - spec::HEADER_SIZE,
        "directory extent",
    )?;
    if sha256(directory_extent) != directory_sha256 {
        return Err(Fpk3Error::DirectoryDigestMismatch);
    }
    let entries = directory_extent
        .get(..usize::try_from(directory_len).unwrap_or(usize::MAX))
        .ok_or(Fpk3Error::Truncated {
            what: "directory",
            needed: entries_end,
            available: actual,
        })?;
    require_zero(
        directory_extent.get(entries.len()..).unwrap_or(&[]),
        entries_end,
        "directory padding",
    )?;

    let segments = parse_directory(entries, page, directory_end, total_file_size)?;
    let total_pages = segments
        .iter()
        .try_fold(0_u64, |sum, segment| sum.checked_add(segment.page_count))
        .ok_or(Fpk3Error::Overflow { what: "page count" })?;

    let container = Container {
        bytes,
        root,
        page_size,
        entity_count,
        total_pages,
        segments,
    };
    verify_pages(&container, page, &page_table_sha256, limits)?;
    Ok(container)
}

fn directory_error(index: u32, detail: impl Into<String>) -> Fpk3Error {
    Fpk3Error::InvalidDirectory {
        segment: index,
        detail: detail.into(),
    }
}

fn parse_directory(
    entries: &[u8],
    page: u64,
    directory_end: u64,
    total_file_size: u64,
) -> Result<Vec<Segment>> {
    let mut segments: Vec<Segment> = Vec::with_capacity(entries.len() / 64);
    let mut next_offset = directory_end;
    let mut next_page = 0_u64;
    for (position, entry) in entries.chunks_exact(64).enumerate() {
        let index = u32::try_from(position).map_err(|_| Fpk3Error::Overflow {
            what: "segment index",
        })?;
        let segment_type = le_u16(entry, 0);
        let codec = le_u16(entry, 2);
        let flags = le_u32(entry, 4);
        let offset = le_u64(entry, 8);
        let stored_len = le_u64(entry, 16);
        let row_count = le_u64(entry, 24);
        let row_size = le_u32(entry, 32);
        let name = le_u32(entry, 36);
        let first_page = le_u64(entry, 40);
        let page_count = le_u64(entry, 48);
        if le_u64(entry, 56) != 0 {
            return Err(Fpk3Error::NonZeroPadding {
                region: "directory entry reserved",
                offset: spec::HEADER_SIZE
                    .saturating_add(u64::from(index).saturating_mul(64))
                    .saturating_add(56),
            });
        }
        // Order by (segment_type, name); only KEY_INDEX may repeat a type.
        if let Some(previous) = segments.last() {
            let previous_key = (previous.segment_type, previous.name);
            if (segment_type, name) <= previous_key {
                if segment_type == previous.segment_type && segment_type != seg::KEY_INDEX {
                    return Err(Fpk3Error::DuplicateSegment {
                        segment: index,
                        segment_type,
                    });
                }
                return Err(directory_error(
                    index,
                    "segments are not ordered by (segment_type, name)",
                ));
            }
        }

        if flags & !(spec::FLAG_REQUIRED | spec::FLAG_COLD) != 0 {
            return Err(directory_error(
                index,
                "undefined segment_flags bits are set",
            ));
        }
        let required = flags & spec::FLAG_REQUIRED != 0;
        let cold = flags & spec::FLAG_COLD != 0;
        let kind = spec::segment_kind(segment_type);
        match kind {
            None => {
                if required {
                    return Err(Fpk3Error::UnknownRequiredSegment {
                        segment: index,
                        segment_type,
                    });
                }
                if codec > spec::CODEC_ZSTD_RESERVED {
                    return Err(directory_error(index, format!("unknown codec {codec}")));
                }
                // An unknown optional segment is ignored, but it must still
                // be a well-formed row table or blob.
                if row_size == 0 {
                    if row_count != 0 {
                        return Err(directory_error(index, "row_count without row_size"));
                    }
                } else if !row_size.is_power_of_two() || !(8..=256).contains(&row_size) {
                    return Err(directory_error(
                        index,
                        "row_size is not a power of two in 8..=256",
                    ));
                } else if row_count.checked_mul(u64::from(row_size)) != Some(stored_len) {
                    return Err(directory_error(index, "row_count * row_size != stored_len"));
                }
            }
            Some(kind) => {
                if !required {
                    return Err(directory_error(index, "required flag is not set"));
                }
                let is_cold = segment_type == seg::COLD_RECORDS;
                if cold != is_cold {
                    return Err(directory_error(
                        index,
                        "cold flag must be set only on COLD_RECORDS",
                    ));
                }
                let expected_codec = if is_cold {
                    spec::CODEC_ZLIB
                } else {
                    spec::CODEC_RAW
                };
                if codec != expected_codec {
                    return Err(directory_error(
                        index,
                        format!("codec {codec}, expected {expected_codec}"),
                    ));
                }
                if kind.row_size == 0 {
                    if row_count != 0 || row_size != 0 {
                        return Err(directory_error(
                            index,
                            "row_count and row_size must be 0 for a segment that is not a row table",
                        ));
                    }
                } else {
                    if row_size != kind.row_size {
                        return Err(directory_error(
                            index,
                            format!("row_size {row_size}, expected {}", kind.row_size),
                        ));
                    }
                    let product =
                        row_count
                            .checked_mul(u64::from(row_size))
                            .ok_or(Fpk3Error::Overflow {
                                what: "row_count * row_size",
                            })?;
                    if product != stored_len {
                        return Err(directory_error(index, "row_count * row_size != stored_len"));
                    }
                    // Every index into a row table is a u32 below NONE.
                    if segment_type != seg::PAGE_DIGESTS && row_count > u64::from(spec::NONE) {
                        return Err(Fpk3Error::LimitExceeded {
                            what: "row table indexes",
                            value: row_count,
                            limit: u64::from(spec::NONE),
                        });
                    }
                }
                let named = segment_type == seg::KEY_INDEX;
                if named && name == spec::NONE {
                    return Err(directory_error(index, "KEY_INDEX must have a name"));
                }
                if !named && name != spec::NONE {
                    return Err(directory_error(
                        index,
                        "only KEY_INDEX segments have a name",
                    ));
                }
            }
        }

        // Geometry: contiguous, page aligned extents.
        if offset % page != 0 {
            return Err(directory_error(
                index,
                format!("offset {offset} is not page aligned"),
            ));
        }
        if offset != next_offset {
            return Err(directory_error(
                index,
                format!("offset {offset}, expected {next_offset} (segments must be contiguous)"),
            ));
        }
        let extent = round_up(stored_len, page).ok_or(Fpk3Error::Overflow {
            what: "segment extent",
        })?;
        let end = offset.checked_add(extent).ok_or(Fpk3Error::Overflow {
            what: "segment end",
        })?;
        if end > total_file_size {
            return Err(directory_error(
                index,
                "segment extent runs past total_file_size",
            ));
        }
        let pages = extent / page;
        let expected_page_count = if segment_type == seg::PAGE_DIGESTS {
            0
        } else {
            pages
        };
        if page_count != expected_page_count {
            return Err(directory_error(
                index,
                format!("page_count {page_count}, expected {expected_page_count}"),
            ));
        }
        if first_page != next_page {
            return Err(directory_error(
                index,
                format!("first_page {first_page}, expected {next_page}"),
            ));
        }

        next_offset = end;
        next_page = next_page
            .checked_add(page_count)
            .ok_or(Fpk3Error::Overflow { what: "page count" })?;
        segments.push(Segment {
            index,
            segment_type,
            offset,
            stored_len,
            row_count,
            name,
            first_page,
            page_count,
        });
    }
    if next_offset != total_file_size {
        return Err(directory_error(
            u32::try_from(segments.len()).unwrap_or(u32::MAX),
            format!(
                "the last extent ends at {next_offset}, not at total_file_size {total_file_size}"
            ),
        ));
    }
    for kind in spec::SEGMENT_KINDS {
        if kind.segment_type == seg::KEY_INDEX {
            continue;
        }
        if !segments
            .iter()
            .any(|segment| segment.segment_type == kind.segment_type)
        {
            return Err(Fpk3Error::MissingSegment {
                segment: kind.name.to_owned(),
            });
        }
    }
    Ok(segments)
}

fn verify_pages(
    container: &Container<'_>,
    page: u64,
    page_table_sha256: &[u8; 32],
    limits: &Limits,
) -> Result<()> {
    let meta = container.single(seg::META)?;
    if meta.stored_len == 0 {
        return Err(Fpk3Error::InvalidLayout {
            segment: "META",
            detail: "META must not be empty".into(),
        });
    }
    let max_meta = limits.max_meta_len.min(spec::MAX_META_LEN);
    if meta.stored_len > max_meta {
        return Err(Fpk3Error::LimitExceeded {
            what: "META length",
            value: meta.stored_len,
            limit: max_meta,
        });
    }
    let table = container.single(seg::PAGE_DIGESTS)?;
    if table.row_count != container.total_pages {
        return Err(Fpk3Error::InvalidDirectory {
            segment: table.index,
            detail: format!(
                "PAGE_DIGESTS has {} rows for {} pages",
                table.row_count, container.total_pages
            ),
        });
    }
    let table_extent_len = round_up(table.stored_len, page).ok_or(Fpk3Error::Overflow {
        what: "PAGE_DIGESTS extent",
    })?;
    let table_extent = slice_at(
        container.bytes,
        table.offset,
        table_extent_len,
        "PAGE_DIGESTS extent",
    )?;
    if sha256(table_extent) != *page_table_sha256 {
        return Err(Fpk3Error::PageTableDigestMismatch);
    }
    let digests = container.data(table)?;
    for segment in &container.segments {
        if segment.segment_type == seg::PAGE_DIGESTS {
            continue;
        }
        for page_index in 0..segment.page_count {
            let page_offset = page_index
                .checked_mul(page)
                .and_then(|delta| segment.offset.checked_add(delta))
                .ok_or(Fpk3Error::Overflow {
                    what: "page offset",
                })?;
            let bytes = slice_at(container.bytes, page_offset, page, "page")?;
            let number = segment
                .first_page
                .checked_add(page_index)
                .ok_or(Fpk3Error::Overflow {
                    what: "page number",
                })?;
            let row = number
                .checked_mul(spec::DIGEST_SIZE)
                .ok_or(Fpk3Error::Overflow {
                    what: "page digest row",
                })?;
            let expected = slice_at(digests, row, spec::DIGEST_SIZE, "PAGE_DIGESTS row")?;
            if sha256(bytes).as_slice() != expected {
                return Err(Fpk3Error::PageDigestMismatch {
                    segment: segment.index,
                    page: number,
                });
            }
        }
        // Zero padding after the stored data, inside the verified extent.
        let pages_len = segment
            .page_count
            .checked_mul(page)
            .ok_or(Fpk3Error::Overflow { what: "extent" })?;
        let padding_len = pages_len.saturating_sub(segment.stored_len);
        let padding_start = segment
            .offset
            .checked_add(segment.stored_len)
            .ok_or(Fpk3Error::Overflow { what: "padding" })?;
        let padding = slice_at(container.bytes, padding_start, padding_len, "padding")?;
        require_zero(padding, padding_start, "segment padding")?;
    }
    let padding_len = table_extent_len.saturating_sub(table.stored_len);
    let padding_start = table
        .offset
        .checked_add(table.stored_len)
        .ok_or(Fpk3Error::Overflow { what: "padding" })?;
    let padding = slice_at(container.bytes, padding_start, padding_len, "padding")?;
    require_zero(padding, padding_start, "segment padding")?;
    Ok(())
}
