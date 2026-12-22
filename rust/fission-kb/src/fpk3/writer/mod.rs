//! FPK3 image writer (FPK3 spec; FKB-PERF-04).
//!
//! The writer compiles a verified canonical generation into one FPK3 image.
//! It shares no layout code with the `Deep` validator: both follow
//! `docs/FPK3_SPEC.md` independently, so a layout mistake in one is caught by
//! the other (spec section 15).
//!
//! [`write_generation`] verifies a generation directory and compiles it.
//! [`ImageBuilder`] does the second half: it takes records one at a time and
//! trusts them.

mod builder;
mod container;
mod intern;
mod project;
mod scratch;

use std::fmt;
use std::io::Cursor;
use std::path::Path;

use serde_json::{json, Map, Value};

use crate::canonical::{canonical_json, sha256_hex};
use crate::generation::{GenerationReader, VerifiedGeneration};
pub use builder::{ImageBuilder, ImageSource, PreparedRecord, ShardSource};
use container::{CODEC_ZLIB_BLOCKS, FLAG_COLD, FLAG_REQUIRED, SEGMENT_META};
use project::{DOMAINS, SHARINGS};
pub use scratch::ScratchSpace;

/// Writer name recorded in `META.writer`.
pub const WRITER_NAME: &str = "fission-kb/fpk3";
/// `miniz_oxide` version, pinned exactly in `Cargo.toml`; a test keeps them equal.
pub const COMPRESSOR_VERSION: &str = "0.9.1";

const NONE: u32 = u32::MAX;
const MAX_ITEM_BYTES: usize = 16 * 1024 * 1024;
const MAX_META_BYTES: usize = 1024 * 1024;
const ZLIB_LEVEL: u8 = 9;

const SEGMENT_STRINGS: u16 = 10;
const SEGMENT_DIGESTS: u16 = 11;
const SEGMENT_REFS: u16 = 12;
const SEGMENT_LISTS: u16 = 13;
const SEGMENT_TARGETS: u16 = 14;
const SEGMENT_DATASETS: u16 = 15;
const SEGMENT_DIGEST_INDEX: u16 = 16;
const SEGMENT_ENTITIES: u16 = 20;
const SEGMENT_APPLICABILITY: u16 = 21;
const SEGMENT_TRUST: u16 = 22;
const SEGMENT_TRUST_SCOPES: u16 = 23;
const SEGMENT_CLAIMS: u16 = 24;
const SEGMENT_FUNCTION_IMPLS: u16 = 30;
const SEGMENT_RELOCATIONS: u16 = 31;
const SEGMENT_MASK_GROUPS: u16 = 32;
const SEGMENT_MASK_MEMBERS: u16 = 33;
const SEGMENT_MASK_INTERVALS: u16 = 34;
const SEGMENT_TYPE_LAYOUTS: u16 = 35;
const SEGMENT_KEY_INDEX: u16 = 40;
const SEGMENT_PAYLOADS: u16 = 50;
const SEGMENT_ALIASES: u16 = 51;
const SEGMENT_COLD_RECORDS: u16 = 60;

/// Version 1 named indexes: `(name, key kind, value kind)` (section 11).
const INDEXES: &[(&str, &str, &str)] = &[
    ("entity.kind", "enum", "entity"),
    ("function.code_sha256", "digest", "impl_row"),
    ("function.normalized_code_sha256", "digest", "impl_row"),
    ("semantic.symbol", "str", "entity"),
    ("symbol.name", "str", "entity"),
    ("type.layout_by_type", "entity", "entity"),
    ("type.name", "str", "entity"),
];

/// Layout parameters. Output is byte-identical for equal parameters, input
/// and compressor version (spec section 16).
#[derive(Debug, Clone, Copy)]
pub struct WriterOptions {
    pub page_size: u32,
    /// Raw bytes a `PAYLOADS` block is filled up to.
    pub payload_block_target: u32,
    /// Raw bytes a `COLD_RECORDS` block is filled up to.
    pub cold_block_target: u32,
}

impl Default for WriterOptions {
    fn default() -> Self {
        Self {
            page_size: 16_384,
            payload_block_target: 16_384,
            cold_block_target: 65_536,
        }
    }
}

#[derive(Debug)]
pub enum WriteError {
    /// The generation failed to load or verify.
    Generation(crate::Error),
    /// The generation cannot be represented faithfully in FPK3.
    Invalid(String),
    /// Scratch space or the output failed.
    Io(std::io::Error),
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Generation(error) => write!(f, "generation: {error}"),
            Self::Invalid(message) => write!(f, "invalid input for FPK3: {message}"),
            Self::Io(error) => write!(f, "writing the image: {error}"),
        }
    }
}

impl std::error::Error for WriteError {}

impl From<crate::Error> for WriteError {
    fn from(error: crate::Error) -> Self {
        Self::Generation(error)
    }
}

impl From<std::io::Error> for WriteError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

/// A written image and its root digest.
pub struct WrittenImage {
    pub bytes: Vec<u8>,
    pub root_sha256: [u8; 32],
}

fn invalid(message: impl Into<String>) -> WriteError {
    WriteError::Invalid(message.into())
}

fn u32_len(len: usize, what: &str) -> Result<u32, WriteError> {
    u32::try_from(len).map_err(|_| invalid(format!("{what} exceeds the u32 index space")))
}

fn put(buffer: &mut Vec<u8>, words: &[u32]) {
    for word in words {
        buffer.extend_from_slice(&word.to_le_bytes());
    }
}

fn enums_value() -> Value {
    let mut domains = Map::new();
    let mut kinds = Map::new();
    for (domain, number, record_kinds) in DOMAINS {
        domains.insert((*domain).into(), json!(number));
        let table: Map<String, Value> = record_kinds
            .iter()
            .map(|(kind, number)| ((*kind).into(), json!(number)))
            .collect();
        kinds.insert((*domain).into(), Value::Object(table));
    }
    let sharing: Map<String, Value> = SHARINGS
        .iter()
        .map(|(name, number)| ((*name).into(), json!(number)))
        .collect();
    json!({"domain": domains, "record_kind": kinds, "sharing": sharing})
}

/// Compile the generation in `directory` into an FPK3 image.
///
/// The generation is loaded with [`VerifiedGeneration::load`], so the
/// cross-shard checks of spec section 15 step 4 run here, once.
pub fn write_generation(
    directory: &Path,
    options: &WriterOptions,
) -> Result<WrittenImage, WriteError> {
    let mut builder = ImageBuilder::new(options, &ScratchSpace::Memory)?;
    let verified = VerifiedGeneration::load(directory)?;
    let generation = verified.generation();
    for ((dataset_id, legacy_id), target) in generation.aliases() {
        builder.alias(dataset_id, legacy_id, target)?;
    }
    let entity_count = generation.entities().count();
    let entities = generation.manifest().files.entities.clone();
    let source = image_source(directory, generation)?;
    // The records are read again one by one, which needs far less memory
    // than the loaded generation.
    drop(verified);

    let text = std::fs::read(directory.join(&entities.path))?;
    if sha256_hex(&text) != entities.sha256 {
        return Err(invalid("entity file changed while the image was written"));
    }
    let text =
        std::str::from_utf8(&text).map_err(|_| invalid("the entity file is not valid UTF-8"))?;
    let mut added = 0;
    for line in text.split('\n').filter(|line| !line.is_empty()) {
        let record: Value = serde_json::from_str(line).map_err(crate::Error::from)?;
        builder.add(PreparedRecord::new(&record, line)?)?;
        added += 1;
    }
    if added != entity_count {
        return Err(invalid(
            "entity file and generation disagree on entity count",
        ));
    }
    let mut image = Cursor::new(Vec::new());
    let root_sha256 = builder.finish(&source, &mut image)?;
    Ok(WrittenImage {
        bytes: image.into_inner(),
        root_sha256,
    })
}

/// Locators come from the manifest JSON itself, so keys the typed manifest
/// does not model are kept.
fn image_source(
    directory: &Path,
    generation: &GenerationReader,
) -> Result<ImageSource, WriteError> {
    let manifest = generation.manifest();
    let bytes = std::fs::read(directory.join("generation.json"))?;
    if sha256_hex(&bytes) != generation.manifest_sha256() {
        return Err(invalid(
            "generation.json changed while the image was written",
        ));
    }
    let value: Value = serde_json::from_slice(&bytes).map_err(crate::Error::from)?;
    let locator = |dataset_id: &str| {
        value["shards"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|shard| shard["dataset_id"] == dataset_id)
            .and_then(|shard| shard.get("locator"))
            .cloned()
            .ok_or_else(|| invalid(format!("shard {dataset_id} has no locator")))
    };
    Ok(ImageSource {
        generation_id: manifest.generation_id.clone(),
        generation_manifest_sha256: generation.manifest_sha256().to_owned(),
        entity_index_sha256: manifest.entity_index_sha256.clone(),
        alias_index_sha256: manifest.alias_index_sha256.clone(),
        shards: manifest
            .shards
            .iter()
            .map(|shard| {
                Ok(ShardSource {
                    dataset_id: shard.dataset_id.clone(),
                    manifest_sha256: shard.manifest_sha256.clone(),
                    locator: locator(&shard.dataset_id)?,
                })
            })
            .collect::<Result<_, WriteError>>()?,
    })
}
