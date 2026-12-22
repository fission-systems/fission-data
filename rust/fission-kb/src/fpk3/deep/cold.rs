//! `COLD_RECORDS` (spec section 14): the contents of its blocks.

use serde_json::Value;

use crate::canonical::parse_canonical_json;

use super::blocks::Blocks;
use super::error::Fpk3Error;
use super::spec::{self, seg};
use super::tables::Image;
use super::Limits;

type Result<T> = std::result::Result<T, Fpk3Error>;

/// Validate `COLD_RECORDS`. Returns the block count and, when `keep` is
/// set, every record line (without its newline) in `EntityIx` order.
pub(crate) fn check(
    image: &Image<'_>,
    limits: &Limits,
    keep: bool,
) -> Result<(u64, Option<Vec<String>>)> {
    let blocks = Blocks::parse(
        "COLD_RECORDS",
        image
            .container
            .data(image.container.single(seg::COLD_RECORDS)?)?,
        u64::try_from(image.entities.len()).unwrap_or(u64::MAX),
        limits.max_cold_block_len.min(spec::MAX_BLOCK_RAW_LEN),
        image.meta.cold_block_target,
    )?;
    let block_count = u64::try_from(blocks.blocks.len()).unwrap_or(u64::MAX);
    image.meta.check_count("cold_blocks", block_count)?;
    let mut lines_out = keep.then(|| Vec::with_capacity(image.entities.len()));
    for (number, block) in blocks.blocks.iter().enumerate() {
        let number = u64::try_from(number).unwrap_or(u64::MAX);
        let raw = blocks.raw(number, block)?;
        let text = std::str::from_utf8(&raw).map_err(|_| Fpk3Error::InvalidUtf8 {
            segment: "COLD_RECORDS",
            item: number,
        })?;
        let Some(body) = text.strip_suffix('\n') else {
            return Err(blocks.error(number, "a block ends with a newline"));
        };
        let lines: Vec<&str> = body.split('\n').collect();
        if u64::try_from(lines.len()).ok() != Some(u64::from(block.entity_count)) {
            return Err(blocks.error(
                number,
                format!(
                    "{} lines for entity_count {}",
                    lines.len(),
                    block.entity_count
                ),
            ));
        }
        let first_line_len = lines
            .first()
            .map_or(0, |line| u64::try_from(line.len()).unwrap_or(u64::MAX))
            .saturating_add(1);
        blocks.check_fill(number, block, first_line_len)?;
        for (offset, line) in lines.iter().enumerate() {
            let entity = u64::from(block.first_entity)
                .saturating_add(u64::try_from(offset).unwrap_or(u64::MAX));
            let value = parse_canonical_json(line.as_bytes()).map_err(|error| {
                blocks.error(
                    number,
                    format!("entity {entity}: not canonical JSON: {error}"),
                )
            })?;
            let entity_id = value
                .as_object()
                .and_then(|object| object.get("entity_id"))
                .and_then(Value::as_str)
                .ok_or_else(|| blocks.error(number, format!("entity {entity}: no entity_id")))?;
            let expected = image.entity_id(u32::try_from(entity).unwrap_or(spec::NONE));
            if entity_id != expected {
                return Err(blocks.error(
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
