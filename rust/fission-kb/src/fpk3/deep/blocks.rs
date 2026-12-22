//! The compressed-block layout that `PAYLOADS` and `COLD_RECORDS` share
//! (spec section 5.6): block table, bounded zlib inflation and greedy fill.

use flate2::{Decompress, FlushDecompress, Status};

use super::container::{le_u32, le_u64, slice_at};
use super::error::Fpk3Error;
use super::spec;

type Result<T> = std::result::Result<T, Fpk3Error>;

const TABLE_HEADER: u64 = 8;
const ENTRY_SIZE: u64 = 32;

#[derive(Debug, Clone, Copy)]
pub(crate) struct Block {
    pub(crate) stored_offset: u64,
    pub(crate) stored_len: u32,
    pub(crate) raw_len: u32,
    pub(crate) first_entity: u32,
    pub(crate) entity_count: u32,
}

/// Inflate one zlib stream into exactly `raw_len` bytes.
///
/// The output buffer is allocated once with room for `raw_len + 1` bytes
/// (`raw_len` is already bounded by the 16 MiB limit) and never grows, so a
/// stream that expands further cannot allocate more. The stream must reach
/// its end, including the Adler-32 trailer, exactly at the end of `stored`.
pub(crate) fn inflate(
    segment: &'static str,
    stored: &[u8],
    raw_len: usize,
    block: u64,
) -> Result<Vec<u8>> {
    let error = |detail: String| Fpk3Error::Decompression {
        segment,
        block,
        detail,
    };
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

/// A validated block table and the segment it belongs to.
pub(crate) struct Blocks<'a> {
    segment: &'static str,
    data: &'a [u8],
    /// `META.writer` fill target in raw bytes.
    target: u64,
    pub(crate) blocks: Vec<Block>,
}

impl<'a> Blocks<'a> {
    /// Check the block table: contiguous blocks after the table, contiguous
    /// entities from 0, every length bounded. Nothing is inflated yet.
    pub(crate) fn parse(
        segment: &'static str,
        data: &'a [u8],
        entity_count: u64,
        max_raw: u64,
        target: u64,
    ) -> Result<Self> {
        let error = |block: u64, detail: &str| Fpk3Error::InvalidBlock {
            segment,
            block,
            detail: detail.into(),
        };
        let data_len =
            u64::try_from(data.len()).map_err(|_| Fpk3Error::Overflow { what: segment })?;
        let head = slice_at(data, 0, TABLE_HEADER, segment)
            .map_err(|_| error(0, "missing block_count"))?;
        let block_count = le_u64(head, 0);
        if block_count > entity_count {
            return Err(error(
                block_count,
                &format!("{block_count} blocks for {entity_count} entities; every block holds one"),
            ));
        }
        let table_len = block_count
            .checked_mul(ENTRY_SIZE)
            .and_then(|len| len.checked_add(TABLE_HEADER))
            .ok_or(Fpk3Error::Overflow {
                what: "block table",
            })?;
        if table_len > data_len {
            return Err(error(0, "the block table runs past the segment"));
        }
        let table = slice_at(data, TABLE_HEADER, table_len - TABLE_HEADER, segment)?;
        // The block table: contiguous blocks after the table, contiguous
        // entities from 0, all checked before anything is inflated.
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
                    region: "block entry reserved",
                    offset: number,
                });
            }
            if block.stored_offset != next_offset {
                return Err(error(
                    number,
                    &format!(
                        "stored_offset {}, expected {next_offset}",
                        block.stored_offset
                    ),
                ));
            }
            if u64::from(block.first_entity) != next_entity {
                return Err(error(
                    number,
                    &format!(
                        "first_entity {}, expected {next_entity}",
                        block.first_entity
                    ),
                ));
            }
            if block.entity_count == 0 {
                return Err(error(number, "a block holds at least one entity"));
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
                    segment,
                    block: number,
                    raw_len,
                    stored_len,
                });
            }
            if raw_len > max_raw {
                return Err(Fpk3Error::LimitExceeded {
                    what: "block raw_len",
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
                return Err(error(number, "the block runs past the segment"));
            }
            if next_entity > entity_count {
                return Err(error(number, "the block runs past the last entity"));
            }
            blocks.push(block);
        }
        if next_offset != data_len {
            return Err(error(
                block_count,
                &format!("the last block ends at {next_offset}, the segment at {data_len}"),
            ));
        }
        if next_entity != entity_count {
            return Err(error(
                block_count,
                &format!("blocks cover {next_entity} of {entity_count} entities"),
            ));
        }

        Ok(Self {
            segment,
            data,
            target,
            blocks,
        })
    }

    pub(crate) fn error(&self, block: u64, detail: impl Into<String>) -> Fpk3Error {
        Fpk3Error::InvalidBlock {
            segment: self.segment,
            block,
            detail: detail.into(),
        }
    }

    /// The raw bytes of block `number`.
    pub(crate) fn raw(&self, number: u64, block: &Block) -> Result<Vec<u8>> {
        let stored = slice_at(
            self.data,
            block.stored_offset,
            u64::from(block.stored_len),
            self.segment,
        )?;
        let raw_len =
            usize::try_from(block.raw_len).map_err(|_| Fpk3Error::Overflow { what: "raw_len" })?;
        inflate(self.segment, stored, raw_len, number)
    }

    /// Greedy fill up to the target: a block over it holds one entity, and
    /// the first entity of a block, which adds `first_cost` raw bytes, did
    /// not fit in the block before.
    pub(crate) fn check_fill(&self, number: u64, block: &Block, first_cost: u64) -> Result<()> {
        let raw_len = u64::from(block.raw_len);
        let target = self.target;
        if raw_len > target && block.entity_count != 1 {
            return Err(self.error(
                number,
                format!("{raw_len} raw bytes exceed the target {target} with more than one entity"),
            ));
        }
        let previous = number
            .checked_sub(1)
            .and_then(|previous| self.blocks.get(usize::try_from(previous).ok()?));
        if previous.is_some_and(|previous| {
            u64::from(previous.raw_len).saturating_add(first_cost) <= target
        }) {
            return Err(self.error(
                number,
                "the first entity fits in the previous block, which is not filled greedily",
            ));
        }
        Ok(())
    }
}
