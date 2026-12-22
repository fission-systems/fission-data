//! The FPK3 `Deep` validator (spec section 8.4) and the build-time
//! equivalence check (spec section 15).
//!
//! This module is an independent implementation of `docs/FPK3_SPEC.md`. It
//! shares no layout code or constants with the FPK3 writer, so that a wrong
//! offset, size, sort order or enum value in one is caught by the other.
//!
//! Every input is untrusted: all reads are bounds-checked, all arithmetic on
//! file data is checked, and every violation is an [`Fpk3Error`].

pub(crate) mod blocks;
pub(crate) mod container;
mod digests;
mod equivalence;
mod error;
pub(crate) mod meta;
mod payloads;
pub(crate) mod spec;
mod tables;

use std::path::Path;

pub use equivalence::EquivalenceReport;
pub use error::Fpk3Error;

/// Resource limits for validation (spec section 17).
///
/// The limits that the format itself fixes (at most 1,024 segments, `META`
/// at most 1 MiB, a string or payload block at most 16 MiB) can only be
/// tightened: a larger value here still enforces the normative bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// Largest accepted `total_file_size`. Default 64 GiB.
    pub max_file_size: u64,
    /// Largest accepted `segment_count`. Default and ceiling 1,024.
    pub max_segments: u32,
    /// Largest accepted `META`. Default and ceiling 1 MiB.
    pub max_meta_len: u64,
    /// Largest accepted single string. Default and ceiling 16 MiB.
    pub max_string_len: u64,
    /// Largest accepted raw length of one payload block. Default and ceiling 16 MiB.
    pub max_payload_block_len: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_file_size: 64 << 30,
            max_segments: spec::MAX_SEGMENTS,
            max_meta_len: spec::MAX_META_LEN,
            max_string_len: spec::MAX_STRING_LEN,
            max_payload_block_len: spec::MAX_BLOCK_RAW_LEN,
        }
    }
}

/// One directory entry of a validated image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentSummary {
    pub segment_type: u16,
    /// The `KEY_INDEX` name, or the section 3 name of the type, or `None`
    /// for an unknown optional segment.
    pub name: Option<String>,
    pub offset: u64,
    pub stored_len: u64,
    pub row_count: u64,
    pub page_count: u64,
}

/// The result of a successful `Deep` validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeepReport {
    /// SHA-256 of the 128 header bytes: the root of the digest chain.
    pub root_sha256: [u8; 32],
    pub page_size: u32,
    pub file_size: u64,
    pub entity_count: u64,
    /// Pages covered by `PAGE_DIGESTS`.
    pub page_count: u64,
    pub generation_id: String,
    pub segments: Vec<SegmentSummary>,
}

impl DeepReport {
    /// The root digest as lowercase hex.
    #[must_use]
    pub fn root_sha256_hex(&self) -> String {
        tables::hex(&self.root_sha256)
    }
}

/// Validate an FPK3 image in `Deep` mode: the full digest chain, every page,
/// `META`, and every structural invariant of spec section 8.4.
///
/// A successful result means the image is self-consistent
/// (`StructurallyValid`), not that it is authentic (spec section 8.4).
pub fn validate_deep(bytes: &[u8], limits: &Limits) -> Result<DeepReport, Fpk3Error> {
    Ok(report(&validate_image(bytes, limits)?))
}

/// Spec section 15, steps 1-3: `Deep` validation, the digests of the
/// generation files, and re-derivation of every stored field from the
/// canonical records of `generation_dir`.
///
/// This is [`check_equivalence`] without step 4, for generation directories
/// whose physical shards are not available.
pub fn check_projection(
    bytes: &[u8],
    generation_dir: &Path,
) -> Result<EquivalenceReport, Fpk3Error> {
    let image = validate_image(bytes, &Limits::default())?;
    equivalence::project(&image, generation_dir, report(&image))
}

/// Spec section 15, steps 1-4: everything [`check_projection`] checks, then
/// `VerifiedGeneration::load` over the generation directory and its shards,
/// and a check that `META.source` records the verified shard manifest digests.
pub fn check_equivalence(
    bytes: &[u8],
    generation_dir: &Path,
) -> Result<EquivalenceReport, Fpk3Error> {
    let image = validate_image(bytes, &Limits::default())?;
    let mut result = equivalence::project(&image, generation_dir, report(&image))?;
    result.shards_verified = equivalence::verify_shards(&image, generation_dir)?;
    Ok(result)
}

fn validate_image<'a>(bytes: &'a [u8], limits: &Limits) -> Result<tables::Image<'a>, Fpk3Error> {
    let container = container::open(bytes, limits)?;
    let meta_segment = container.single(spec::seg::META)?;
    let meta = meta::parse(container.data(meta_segment)?, container.page_size)?;
    let image = tables::decode(container, meta, limits)?;
    digests::check(&image)?;
    payloads::check(&image, limits)?;
    Ok(image)
}

fn report(image: &tables::Image<'_>) -> DeepReport {
    let container = &image.container;
    DeepReport {
        root_sha256: container.root,
        page_size: container.page_size,
        file_size: u64::try_from(container.bytes.len()).unwrap_or(u64::MAX),
        entity_count: container.entity_count,
        page_count: container.total_pages,
        generation_id: image.meta.generation_id.clone(),
        segments: container
            .segments
            .iter()
            .map(|segment| SegmentSummary {
                segment_type: segment.segment_type,
                name: if segment.segment_type == spec::seg::KEY_INDEX {
                    Some(image.string(segment.name).to_owned())
                } else {
                    spec::segment_kind(segment.segment_type).map(|kind| kind.name.to_owned())
                },
                offset: segment.offset,
                stored_len: segment.stored_len,
                row_count: segment.row_count,
                page_count: segment.page_count,
            })
            .collect(),
    }
}
