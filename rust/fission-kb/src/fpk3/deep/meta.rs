//! `META` (spec section 4): exact keys, schema, enums, indexes, writer and
//! counts.

use serde_json::{Map, Value};

use crate::canonical::parse_canonical_json;

use super::error::Fpk3Error;
use super::spec::{self, KeyKind, ValueKind};

type Result<T> = std::result::Result<T, Fpk3Error>;

/// One `META.source.shards` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SourceShard {
    pub(crate) dataset_id: String,
    pub(crate) manifest_sha256: String,
}

/// `META.source`.
#[derive(Debug, Clone)]
pub(crate) struct Source {
    pub(crate) generation_manifest_sha256: String,
    pub(crate) entity_index_sha256: String,
    pub(crate) alias_index_sha256: String,
    pub(crate) shards: Vec<SourceShard>,
}

/// One `META.indexes` declaration.
#[derive(Debug, Clone)]
pub(crate) struct IndexDecl {
    pub(crate) name: String,
    pub(crate) key: KeyKind,
    pub(crate) value: ValueKind,
}

/// Parsed and checked `META`.
#[derive(Debug, Clone)]
pub(crate) struct Meta {
    pub(crate) generation_id: String,
    pub(crate) source: Source,
    pub(crate) indexes: Vec<IndexDecl>,
    pub(crate) payload_block_target: u64,
    pub(crate) cold_block_target: u64,
    pub(crate) counts: Vec<(String, u64)>,
}

impl Meta {
    /// Compare one `META.counts` entry with the counted value.
    pub(crate) fn check_count(&self, key: &str, actual: u64) -> Result<()> {
        let declared = self
            .counts
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| *value);
        if declared == Some(actual) {
            return Ok(());
        }
        Err(meta_error(format!(
            "META.counts.{key} is {declared:?}, the segment holds {actual}"
        )))
    }
}

fn meta_error(detail: impl Into<String>) -> Fpk3Error {
    Fpk3Error::InvalidMeta {
        detail: detail.into(),
    }
}

fn exact_keys<'a>(value: &'a Value, keys: &[&str], what: &str) -> Result<&'a Map<String, Value>> {
    let object = value
        .as_object()
        .ok_or_else(|| meta_error(format!("{what} must be an object")))?;
    if object.len() != keys.len() || keys.iter().any(|key| !object.contains_key(*key)) {
        let mut found: Vec<&str> = object.keys().map(String::as_str).collect();
        found.sort_unstable();
        return Err(meta_error(format!(
            "{what} must have exactly the keys {keys:?}, found {found:?}"
        )));
    }
    Ok(object)
}

fn string<'a>(object: &'a Map<String, Value>, key: &str, what: &str) -> Result<&'a str> {
    object
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| meta_error(format!("{what}.{key} must be a string")))
}

fn integer(object: &Map<String, Value>, key: &str, what: &str) -> Result<u64> {
    object
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| meta_error(format!("{what}.{key} must be a non-negative integer")))
}

pub(crate) fn is_digest_hex(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn digest(object: &Map<String, Value>, key: &str, what: &str) -> Result<String> {
    let text = string(object, key, what)?;
    if !is_digest_hex(text) {
        return Err(meta_error(format!(
            "{what}.{key} must be 64 lowercase hex characters"
        )));
    }
    Ok(text.to_owned())
}

/// The compiled copy of the section 4.1 enum table, in `META` form.
pub(crate) fn compiled_enums() -> Value {
    let mut domain = Map::new();
    let mut record_kind = Map::new();
    for (name, value, kinds) in spec::DOMAINS {
        domain.insert((*name).to_owned(), Value::from(*value));
        let mut kind_map = Map::new();
        for (kind, kind_value) in *kinds {
            kind_map.insert((*kind).to_owned(), Value::from(*kind_value));
        }
        record_kind.insert((*name).to_owned(), Value::Object(kind_map));
    }
    let mut sharing = Map::new();
    for (name, value) in spec::SHARING {
        sharing.insert((*name).to_owned(), Value::from(*value));
    }
    let mut enums = Map::new();
    enums.insert("domain".to_owned(), Value::Object(domain));
    enums.insert("record_kind".to_owned(), Value::Object(record_kind));
    enums.insert("sharing".to_owned(), Value::Object(sharing));
    Value::Object(enums)
}

/// Parse `META` and check everything that does not need other segments.
pub(crate) fn parse(bytes: &[u8], header_page_size: u32) -> Result<Meta> {
    let value = parse_canonical_json(bytes)
        .map_err(|error| meta_error(format!("not canonical JSON: {error}")))?;
    let top = exact_keys(
        &value,
        &[
            "schema",
            "generation_id",
            "source",
            "enums",
            "indexes",
            "writer",
            "counts",
        ],
        "META",
    )?;
    let schema = string(top, "schema", "META")?;
    if schema != spec::META_SCHEMA {
        return Err(meta_error(format!("unsupported schema {schema:?}")));
    }
    let generation_id = string(top, "generation_id", "META")?.to_owned();
    if generation_id.is_empty() {
        return Err(meta_error("generation_id must not be empty"));
    }

    let source_value = top.get("source").unwrap_or(&Value::Null);
    let source_object = exact_keys(
        source_value,
        &[
            "generation_manifest_sha256",
            "entity_index_sha256",
            "alias_index_sha256",
            "shards",
        ],
        "META.source",
    )?;
    let shards_value = source_object
        .get("shards")
        .and_then(Value::as_array)
        .ok_or_else(|| meta_error("META.source.shards must be an array"))?;
    let mut shards = Vec::with_capacity(shards_value.len());
    for shard in shards_value {
        let object = exact_keys(
            shard,
            &["dataset_id", "manifest_sha256"],
            "META.source.shards[]",
        )?;
        let dataset_id = string(object, "dataset_id", "META.source.shards[]")?.to_owned();
        let manifest_sha256 = digest(object, "manifest_sha256", "META.source.shards[]")?;
        if let Some(previous) = shards.last() {
            let previous: &SourceShard = previous;
            if previous.dataset_id.as_bytes() >= dataset_id.as_bytes() {
                return Err(meta_error(
                    "META.source.shards must be sorted by dataset_id without duplicates",
                ));
            }
        }
        shards.push(SourceShard {
            dataset_id,
            manifest_sha256,
        });
    }
    let source = Source {
        generation_manifest_sha256: digest(
            source_object,
            "generation_manifest_sha256",
            "META.source",
        )?,
        entity_index_sha256: digest(source_object, "entity_index_sha256", "META.source")?,
        alias_index_sha256: digest(source_object, "alias_index_sha256", "META.source")?,
        shards,
    };

    if top.get("enums") != Some(&compiled_enums()) {
        return Err(meta_error(
            "META.enums differs from the compiled enum table of format version 1",
        ));
    }

    let indexes_value = top
        .get("indexes")
        .and_then(Value::as_array)
        .ok_or_else(|| meta_error("META.indexes must be an array"))?;
    if indexes_value.len() != spec::INDEX_REGISTRY.len() {
        return Err(meta_error(format!(
            "META.indexes declares {} indexes; format version 1 defines {}",
            indexes_value.len(),
            spec::INDEX_REGISTRY.len()
        )));
    }
    let mut indexes = Vec::with_capacity(indexes_value.len());
    for (declared, (name, key, value)) in indexes_value.iter().zip(spec::INDEX_REGISTRY) {
        let object = exact_keys(declared, &["name", "key", "value"], "META.indexes[]")?;
        let declared_name = string(object, "name", "META.indexes[]")?;
        let declared_key = string(object, "key", "META.indexes[]")?;
        let declared_value = string(object, "value", "META.indexes[]")?;
        if declared_name != *name
            || declared_key != spec::key_kind_name(*key)
            || declared_value != spec::value_kind_name(*value)
        {
            return Err(meta_error(format!(
                "META.indexes entry {declared_name:?} ({declared_key} -> {declared_value}) \
                 does not match the registry entry {name:?} ({} -> {}) at this position",
                spec::key_kind_name(*key),
                spec::value_kind_name(*value)
            )));
        }
        indexes.push(IndexDecl {
            name: declared_name.to_owned(),
            key: *key,
            value: *value,
        });
    }

    let writer = exact_keys(
        top.get("writer").unwrap_or(&Value::Null),
        &[
            "name",
            "version",
            "compressor",
            "page_size",
            "payload_block_target",
            "cold_block_target",
        ],
        "META.writer",
    )?;
    for key in ["name", "version"] {
        if string(writer, key, "META.writer")?.is_empty() {
            return Err(meta_error(format!("META.writer.{key} must not be empty")));
        }
    }
    let compressor = exact_keys(
        writer.get("compressor").unwrap_or(&Value::Null),
        &["name", "version", "level", "strategy"],
        "META.writer.compressor",
    )?;
    for key in ["name", "version", "strategy"] {
        if string(compressor, key, "META.writer.compressor")?.is_empty() {
            return Err(meta_error(format!(
                "META.writer.compressor.{key} must not be empty"
            )));
        }
    }
    let level = integer(compressor, "level", "META.writer.compressor")?;
    if level != 9 {
        return Err(meta_error(format!(
            "META.writer.compressor.level is {level}; section 16 requires zlib level 9"
        )));
    }
    let page_size = integer(writer, "page_size", "META.writer")?;
    if page_size != u64::from(header_page_size) {
        return Err(meta_error(format!(
            "META.writer.page_size {page_size} differs from the header page_size {header_page_size}"
        )));
    }
    let positive = |key: &str| match integer(writer, key, "META.writer")? {
        0 => Err(meta_error(format!("META.writer.{key} must be positive"))),
        value => Ok(value),
    };
    let payload_block_target = positive("payload_block_target")?;
    let cold_block_target = positive("cold_block_target")?;

    let count_keys: Vec<&str> = spec::COUNT_KEYS.iter().map(|(key, _)| *key).collect();
    let counts_object = exact_keys(
        top.get("counts").unwrap_or(&Value::Null),
        &count_keys,
        "META.counts",
    )?;
    let mut counts = Vec::with_capacity(count_keys.len());
    for key in count_keys {
        counts.push((key.to_owned(), integer(counts_object, key, "META.counts")?));
    }

    Ok(Meta {
        generation_id,
        source,
        indexes,
        payload_block_target,
        cold_block_target,
        counts,
    })
}
