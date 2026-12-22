//! `PAYLOADS` (spec section 12): the contents of its blocks.

use crate::canonical::parse_canonical_json;

use super::blocks::Blocks;
use super::container::{le_u32, slice_at};
use super::error::Fpk3Error;
use super::spec::{self, seg, NONE};
use super::tables::Image;
use super::Limits;

type Result<T> = std::result::Result<T, Fpk3Error>;

/// Check the blocks and pass every payload to `payload` in `EntityIx`
/// order, one inflated block at a time. An entity without one gets an empty
/// slice. Returns the block count.
pub(crate) fn visit(
    image: &Image<'_>,
    limits: &Limits,
    mut payload: impl FnMut(u32, &[u8]) -> Result<()>,
) -> Result<u64> {
    let blocks = Blocks::parse(
        "PAYLOADS",
        image
            .container
            .data(image.container.single(seg::PAYLOADS)?)?,
        u64::try_from(image.entities.len()).unwrap_or(u64::MAX),
        limits.max_payload_block_len.min(spec::MAX_BLOCK_RAW_LEN),
        image.meta.payload_block_target,
    )?;
    for (number, block) in blocks.blocks.iter().enumerate() {
        let number = u64::try_from(number).unwrap_or(u64::MAX);
        let raw = blocks.raw(number, block)?;
        let raw_len = u64::from(block.raw_len);
        let base = (u64::from(block.entity_count) + 1) * 4;
        if base > raw_len {
            return Err(blocks.error(number, "the offset table runs past the block"));
        }
        let offsets = slice_at(&raw, 0, base, "PAYLOADS block")?;
        let bytes = slice_at(&raw, base, raw_len - base, "PAYLOADS block")?;
        let ends: Vec<u32> = offsets.chunks_exact(4).map(|end| le_u32(end, 0)).collect();
        if ends.first() != Some(&0)
            || ends.last().map(|end| u64::from(*end)) != Some(raw_len - base)
        {
            return Err(blocks.error(
                number,
                "the offsets must run from 0 to the end of the block",
            ));
        }
        if !ends.is_sorted() {
            return Err(blocks.error(number, "the offsets must not decrease"));
        }
        for (slot, (start, end)) in ends.iter().zip(ends.iter().skip(1)).enumerate() {
            let (start, end) = (u64::from(*start), u64::from(*end));
            if slot == 0 {
                blocks.check_fill(number, block, 4 + end - start)?;
            }
            let entity = u32::try_from(slot)
                .ok()
                .and_then(|slot| block.first_entity.checked_add(slot))
                .ok_or(Fpk3Error::Overflow { what: "entities" })?;
            let stored = usize::try_from(entity)
                .ok()
                .and_then(|entity| image.entities.get(entity))
                .map_or(NONE, |row| row.payload_block);
            let expected = if start == end {
                NONE
            } else {
                u32::try_from(number).unwrap_or(NONE)
            };
            if stored != expected {
                return Err(Fpk3Error::InvalidValue {
                    segment: "ENTITIES",
                    row: u64::from(entity),
                    field: "payload_block",
                    detail: format!("is {stored}, expected {expected}"),
                });
            }
            payload(
                entity,
                slice_at(bytes, start, end - start, "PAYLOADS block")?,
            )?;
        }
    }
    Ok(u64::try_from(blocks.blocks.len()).unwrap_or(u64::MAX))
}

/// Validate `PAYLOADS`, including that every payload is canonical JSON.
pub(crate) fn check(image: &Image<'_>, limits: &Limits) -> Result<()> {
    let count = visit(image, limits, |entity, payload| {
        if payload.is_empty() {
            return Ok(());
        }
        if std::str::from_utf8(payload).is_err() {
            return Err(Fpk3Error::InvalidUtf8 {
                segment: "PAYLOADS",
                item: u64::from(entity),
            });
        }
        parse_canonical_json(payload)
            .map(|_| ())
            .map_err(|error| Fpk3Error::InvalidValue {
                segment: "PAYLOADS",
                row: u64::from(entity),
                field: "payload",
                detail: format!("not canonical JSON: {error}"),
            })
    })?;
    image.meta.check_count("payload_blocks", count)
}
