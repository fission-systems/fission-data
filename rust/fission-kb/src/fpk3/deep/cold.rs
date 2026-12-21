//! `COLD_RECORDS` (spec section 14): block table, bounded zlib inflation and
//! block contents.

use flate2::{Decompress, FlushDecompress, Status};
use serde_json::Value;

use crate::canonical::parse_canonical_json;

use super::container::{le_u32, le_u64, slice_at};
use super::error::Fpk3Error;
use super::spec::{self, seg};
use super::tables::Image;
use super::Limits;

type Result<T> = std::result::Result<T, Fpk3Error>;

const TABLE_HEADER: u64 = 8;
const ENTRY_SIZE: u64 = 32;

#[derive(Debug, Clone, Copy)]
struct Block {
    stored_offset: u64,
    stored_len: u32,
    raw_len: u32,
    first_entity: u32,
    entity_count: u32,
}

fn cold_error(block: u64, detail: impl Into<String>) -> Fpk3Error {
    Fpk3Error::InvalidColdRecords {
        block,
        detail: detail.into(),
    }
}

/// Inflate one zlib stream into exactly `raw_len` bytes.
///
/// The output buffer is allocated once with room for `raw_len + 1` bytes
/// (`raw_len` is already bounded by the 16 MiB limit) and never grows, so a
/// stream that expands further cannot allocate more. The stream must reach
/// its end, including the Adler-32 trailer, exactly at the end of `stored`.
pub(crate) fn inflate(stored: &[u8], raw_len: usize, block: u64) -> Result<Vec<u8>> {
    let error = |detail: String| Fpk3Error::Decompression { block, detail };
    let capacity = raw_len
        .checked_add(1)
        .ok_or(Fpk3Error::Overflow { what: "raw_len" })?;
    let mut output = Vec::with_capacity(capacity);
    let mut decompress = Decompress::new(true);
    let mut finished = false;
    while output.len() < capacity {
        let consumed = usize::try_from(decompress.total_in()).unwrap_or(usize::MAX);
        let input = stored.get(consumed..).unwrap_or(&[]);
        let before = (decompress.total_in(), decompress.total_out());
        let status = decompress
            .decompress_vec(input, &mut output, FlushDecompress::Finish)
            .map_err(|failure| error(format!("corrupt zlib stream: {failure}")))?;
        if status == Status::StreamEnd {
            finished = true;
            break;
        }
        if (decompress.total_in(), decompress.total_out()) == before {
            break;
        }
    }
    if output.len() != raw_len {
        return Err(error(format!(
            "inflates to {}{} bytes, raw_len is {raw_len}",
            output.len(),
            if output.len() > raw_len { "+" } else { "" }
        )));
    }
    if !finished {
        return Err(error("the zlib stream is truncated".into()));
    }
    let consumed = usize::try_from(decompress.total_in()).unwrap_or(usize::MAX);
    if consumed != stored.len() {
        return Err(error(format!(
            "{} bytes follow the end of the zlib stream",
            stored.len().saturating_sub(consumed)
        )));
    }
    Ok(output)
}

/// Validate `COLD_RECORDS`. Returns the block count and, when `keep` is
/// set, every record line (without its newline) in `EntityIx` order.
pub(crate) fn check(
    image: &Image<'_>,
    limits: &Limits,
    keep: bool,
) -> Result<(u64, Option<Vec<String>>)> {
    let segment = image.container.single(seg::COLD_RECORDS)?;
    let data = image.container.data(segment)?;
    let data_len = u64::try_from(data.len()).map_err(|_| Fpk3Error::Overflow {
        what: "COLD_RECORDS",
    })?;
    let head = slice_at(data, 0, TABLE_HEADER, "COLD_RECORDS")
        .map_err(|_| cold_error(0, "missing block_count"))?;
    let block_count = le_u64(head, 0);
    let entity_count = u64::try_from(image.entities.len()).unwrap_or(u64::MAX);
    if block_count > entity_count {
        return Err(cold_error(
            block_count,
            format!("{block_count} blocks for {entity_count} entities; every block holds one"),
        ));
    }
    let table_len = block_count
        .checked_mul(ENTRY_SIZE)
        .and_then(|len| len.checked_add(TABLE_HEADER))
        .ok_or(Fpk3Error::Overflow {
            what: "COLD_RECORDS block table",
        })?;
    if table_len > data_len {
        return Err(cold_error(0, "the block table runs past the segment"));
    }
    let table = slice_at(data, TABLE_HEADER, table_len - TABLE_HEADER, "COLD_RECORDS")?;
    let declared = image
        .meta
        .counts
        .iter()
        .find(|(name, _)| name == "cold_blocks")
        .map(|(_, value)| *value);
    if declared != Some(block_count) {
        return Err(Fpk3Error::InvalidMeta {
            detail: format!(
                "META.counts.cold_blocks is {declared:?}, the segment holds {block_count}"
            ),
        });
    }

    // The block table: contiguous blocks after the table, contiguous
    // entities from 0, all checked before anything is inflated.
    let max_raw = limits.max_cold_block_len.min(spec::MAX_COLD_BLOCK_RAW_LEN);
    let mut blocks = Vec::with_capacity(table.len() / 32);
    let mut next_offset = table_len;
    let mut next_entity = 0_u64;
    for (number, entry) in table.chunks_exact(32).enumerate() {
        let number = u64::try_from(number).unwrap_or(u64::MAX);
        let block = Block {
            stored_offset: le_u64(entry, 0),
            stored_len: le_u32(entry, 8),
            raw_len: le_u32(entry, 12),
            first_entity: le_u32(entry, 16),
            entity_count: le_u32(entry, 20),
        };
        if le_u64(entry, 24) != 0 {
            return Err(Fpk3Error::NonZeroPadding {
                region: "COLD_RECORDS block entry reserved",
                offset: number,
            });
        }
        if block.stored_offset != next_offset {
            return Err(cold_error(
                number,
                format!(
                    "stored_offset {}, expected {next_offset}",
                    block.stored_offset
                ),
            ));
        }
        if u64::from(block.first_entity) != next_entity {
            return Err(cold_error(
                number,
                format!(
                    "first_entity {}, expected {next_entity}",
                    block.first_entity
                ),
            ));
        }
        if block.entity_count == 0 {
            return Err(cold_error(number, "a block holds at least one entity"));
        }
        let stored_len = u64::from(block.stored_len);
        let raw_len = u64::from(block.raw_len);
        let guard = stored_len
            .checked_add(spec::EXPANSION_SLACK)
            .and_then(|len| len.checked_mul(spec::EXPANSION_RATIO))
            .ok_or(Fpk3Error::Overflow {
                what: "expansion guard",
            })?;
        if raw_len > guard {
            return Err(Fpk3Error::ExpansionLimit {
                block: number,
                raw_len,
                stored_len,
            });
        }
        if raw_len > max_raw {
            return Err(Fpk3Error::LimitExceeded {
                what: "cold block raw_len",
                value: raw_len,
                limit: max_raw,
            });
        }
        next_offset = next_offset
            .checked_add(stored_len)
            .ok_or(Fpk3Error::Overflow {
                what: "block offset",
            })?;
        next_entity = next_entity
            .checked_add(u64::from(block.entity_count))
            .ok_or(Fpk3Error::Overflow { what: "entities" })?;
        if next_offset > data_len {
            return Err(cold_error(number, "the block runs past the segment"));
        }
        if next_entity > entity_count {
            return Err(cold_error(number, "the block runs past the last entity"));
        }
        blocks.push(block);
    }
    if next_offset != data_len {
        return Err(cold_error(
            block_count,
            format!("the last block ends at {next_offset}, the segment at {data_len}"),
        ));
    }
    if next_entity != entity_count {
        return Err(cold_error(
            block_count,
            format!("blocks cover {next_entity} of {entity_count} entities"),
        ));
    }

    let target = image.meta.cold_block_target;
    let mut lines_out = keep.then(|| Vec::with_capacity(image.entities.len()));
    let mut previous_raw: Option<u64> = None;
    for (number, block) in blocks.iter().enumerate() {
        let number = u64::try_from(number).unwrap_or(u64::MAX);
        let stored = slice_at(
            data,
            block.stored_offset,
            u64::from(block.stored_len),
            "COLD_RECORDS block",
        )?;
        let raw_len =
            usize::try_from(block.raw_len).map_err(|_| Fpk3Error::Overflow { what: "raw_len" })?;
        let raw = inflate(stored, raw_len, number)?;
        let text = std::str::from_utf8(&raw).map_err(|_| Fpk3Error::InvalidUtf8 {
            segment: "COLD_RECORDS",
            item: number,
        })?;
        let Some(body) = text.strip_suffix('\n') else {
            return Err(cold_error(number, "a block ends with a newline"));
        };
        let lines: Vec<&str> = body.split('\n').collect();
        if u64::try_from(lines.len()).ok() != Some(u64::from(block.entity_count)) {
            return Err(cold_error(
                number,
                format!(
                    "{} lines for entity_count {}",
                    lines.len(),
                    block.entity_count
                ),
            ));
        }
        // Greedy fill up to cold_block_target raw bytes (section 14).
        let raw_len = u64::from(block.raw_len);
        if raw_len > target && block.entity_count != 1 {
            return Err(cold_error(
                number,
                format!(
                    "{raw_len} raw bytes exceed cold_block_target {target} with more than one record"
                ),
            ));
        }
        let first_line_len = lines
            .first()
            .map_or(0, |line| u64::try_from(line.len()).unwrap_or(u64::MAX))
            .saturating_add(1);
        if let Some(previous) = previous_raw {
            if previous.saturating_add(first_line_len) <= target {
                return Err(cold_error(
                    number,
                    "the first record fits in the previous block, which is not filled greedily",
                ));
            }
        }
        previous_raw = Some(raw_len);
        for (offset, line) in lines.iter().enumerate() {
            let entity = u64::from(block.first_entity)
                .saturating_add(u64::try_from(offset).unwrap_or(u64::MAX));
            let value = parse_canonical_json(line.as_bytes()).map_err(|error| {
                cold_error(
                    number,
                    format!("entity {entity}: not canonical JSON: {error}"),
                )
            })?;
            let entity_id = value
                .as_object()
                .and_then(|object| object.get("entity_id"))
                .and_then(Value::as_str)
                .ok_or_else(|| cold_error(number, format!("entity {entity}: no entity_id")))?;
            let expected = image.entity_id(u32::try_from(entity).unwrap_or(spec::NONE));
            if entity_id != expected {
                return Err(cold_error(
                    number,
                    format!(
                        "entity {entity}: record {entity_id:?} differs from ENTITIES ref {expected:?}"
                    ),
                ));
            }
            if let Some(out) = lines_out.as_mut() {
                out.push((*line).to_owned());
            }
        }
    }
    Ok((block_count, lines_out))
}
