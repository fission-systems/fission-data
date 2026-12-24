//! The deterministic FPK2 writer. The format is normative in
//! `docs/FPK2_SPEC.md`; the reader is `fission_kb::fpk2`.
//!
//! Index sections and row blocks are zlib level 9, so the bytes are those of
//! the committed tables.

use std::collections::{BTreeMap, BTreeSet};

use fission_kb::fpk2::{
    Fpk2Error, Fpk2Reader, ResourceLimits, ALIGNMENT, CODEC_RAW, CODEC_ZLIB, FORMAT_VERSION,
    HEADER_SIZE, KEY_BYTES, KEY_SHA256, KEY_UTF8, MAGIC, SECTION_ENTRY_SIZE, SECTION_INDEX,
    SECTION_NAME_FIELD, SECTION_ROW_BLOCK, SECTION_ROW_DIRECTORY,
};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::fpk::{compress, decompress};
use crate::kb::common::repr_strings;
use crate::repr::repr_str;
use crate::value::Value;

/// The smallest row block size a table can ask for.
pub const MIN_BLOCK_TARGET: u32 = 256;

fn fail(message: impl Into<String>) -> Error {
    Error::fpk(message)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    Utf8,
    Bytes,
    Sha256,
}

impl KeyType {
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "utf8" => Some(Self::Utf8),
            "bytes" => Some(Self::Bytes),
            "sha256" => Some(Self::Sha256),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Utf8 => "utf8",
            Self::Bytes => "bytes",
            Self::Sha256 => "sha256",
        }
    }

    /// The `KEY_*` constant of the format.
    pub fn code(self) -> u8 {
        match self {
            Self::Utf8 => KEY_UTF8,
            Self::Bytes => KEY_BYTES,
            Self::Sha256 => KEY_SHA256,
        }
    }
}

/// How many keys of an index each row has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cardinality {
    ExactlyOne,
    ZeroOrOne,
    ZeroOrMany,
    OneOrMany,
}

impl Cardinality {
    pub const NAMES: [&'static str; 4] =
        ["exactly_one", "one_or_many", "zero_or_many", "zero_or_one"];

    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "exactly_one" => Some(Self::ExactlyOne),
            "zero_or_one" => Some(Self::ZeroOrOne),
            "zero_or_many" => Some(Self::ZeroOrMany),
            "one_or_many" => Some(Self::OneOrMany),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::ExactlyOne => "exactly_one",
            Self::ZeroOrOne => "zero_or_one",
            Self::ZeroOrMany => "zero_or_many",
            Self::OneOrMany => "one_or_many",
        }
    }

    pub fn allows(self, count: usize) -> bool {
        match self {
            Self::ExactlyOne => count == 1,
            Self::ZeroOrOne => count <= 1,
            Self::OneOrMany => count >= 1,
            Self::ZeroOrMany => true,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct IndexSpec {
    pub key_type: KeyType,
    pub unique: bool,
    pub cardinality: Option<Cardinality>,
}

/// A lookup key of a row before it is encoded.
#[derive(Debug, Clone)]
pub enum IndexValue {
    Text(String),
    Bytes(Vec<u8>),
    /// A value that no key type admits.
    Other,
}

impl From<&Value> for IndexValue {
    fn from(value: &Value) -> Self {
        match value {
            Value::Str(text) => Self::Text(text.clone()),
            _ => Self::Other,
        }
    }
}

/// The bytes of pairs of hex digits, which ASCII white space may separate.
fn hex_pairs(text: &str) -> Option<Vec<u8>> {
    let is_space = |c: u8| c.is_ascii_whitespace() || c == b'\x0b';
    let mut bytes = Vec::new();
    let mut rest = text.as_bytes();
    loop {
        while rest.first().copied().is_some_and(is_space) {
            rest = &rest[1..];
        }
        let [high, low, tail @ ..] = rest else {
            return rest.is_empty().then_some(bytes);
        };
        let digit = |c: u8| char::from(c).to_digit(16);
        bytes.push(u8::try_from(digit(*high)? * 16 + digit(*low)?).ok()?);
        rest = tail;
    }
}

/// The bytes of a key as an index stores them.
pub fn encode_key(key_type: KeyType, value: &IndexValue) -> Result<Vec<u8>> {
    match key_type {
        KeyType::Utf8 => match value {
            IndexValue::Text(text) if !text.is_empty() => Ok(text.as_bytes().to_vec()),
            _ => Err(fail("utf8 index key must be a non-empty string")),
        },
        KeyType::Bytes => match value {
            IndexValue::Bytes(bytes) if !bytes.is_empty() => Ok(bytes.clone()),
            _ => Err(fail("bytes index key must be non-empty bytes")),
        },
        KeyType::Sha256 => {
            let lowercase = "sha256 index key must be 64 lowercase hex characters";
            let IndexValue::Text(text) = value else {
                return Err(fail(lowercase));
            };
            if text.chars().count() != 64 {
                return Err(fail(lowercase));
            }
            let raw =
                hex_pairs(text).ok_or_else(|| fail("sha256 index key must be lowercase hex"))?;
            if raw.len() != 32 || text.chars().any(char::is_uppercase) {
                return Err(fail(lowercase));
            }
            Ok(raw)
        }
    }
}

/// One row and the keys it is found by.
#[derive(Debug, Clone)]
pub struct Record {
    pub row: String,
    pub indexes: BTreeMap<String, Vec<IndexValue>>,
}

struct Section {
    kind: u16,
    codec: u16,
    name: String,
    raw_len: usize,
    stored: Vec<u8>,
}

impl Section {
    fn zlib(kind: u16, name: String, raw: &[u8]) -> Self {
        Self {
            kind,
            codec: CODEC_ZLIB,
            name,
            raw_len: raw.len(),
            stored: compress(raw),
        }
    }
}

fn align(value: usize) -> usize {
    value.div_ceil(ALIGNMENT) * ALIGNMENT
}

/// Keys and the ordinals of their rows.
type Entries = Vec<(Vec<u8>, u64)>;

/// The sorted `(key, row)` entries of every index.
fn index_entries(
    records: &[Record],
    indexes: &BTreeMap<String, IndexSpec>,
) -> Result<BTreeMap<String, Entries>> {
    let mut entries: BTreeMap<String, Entries> = indexes
        .keys()
        .map(|name| (name.clone(), Vec::new()))
        .collect();
    let mut seen: BTreeMap<&str, BTreeSet<Vec<u8>>> = BTreeMap::new();
    for (ordinal, record) in records.iter().enumerate() {
        if record.row.is_empty() {
            return Err(fail("record row must be a non-empty string"));
        }
        if record.row.contains(['\n', '\r']) {
            return Err(fail("record row must not contain literal newlines"));
        }
        let extra: Vec<&str> = record
            .indexes
            .keys()
            .filter(|name| !indexes.contains_key(*name))
            .map(String::as_str)
            .collect();
        if !extra.is_empty() {
            return Err(fail(format!(
                "record {ordinal} provides undeclared indexes: {}",
                repr_strings(extra)
            )));
        }
        for (name, spec) in indexes {
            let shown = repr_str(name);
            let values = record.indexes.get(name).map_or(&[][..], Vec::as_slice);
            if let Some(cardinality) = spec.cardinality {
                if !cardinality.allows(values.len()) {
                    return Err(fail(format!(
                        "record {ordinal} index {shown} has {} keys, violates cardinality {}",
                        values.len(),
                        cardinality.name()
                    )));
                }
            }
            let mut row_keys = BTreeSet::new();
            for value in values {
                let key = encode_key(spec.key_type, value)?;
                if !row_keys.insert(key.clone()) {
                    return Err(fail(format!(
                        "record {ordinal} index {shown} repeats a key"
                    )));
                }
                if spec.unique && !seen.entry(name).or_default().insert(key.clone()) {
                    return Err(fail(format!("unique index {shown} has duplicate key")));
                }
                entries
                    .get_mut(name)
                    .into_iter()
                    .for_each(|list| list.push((key.clone(), ordinal as u64)));
            }
        }
    }
    if records.is_empty() {
        return Err(fail("FPK2 table must contain at least one record"));
    }
    for list in entries.values_mut() {
        list.sort_unstable();
    }
    Ok(entries)
}

/// Row blocks of at most `block_target` bytes, never splitting a row, and the
/// directory that finds them.
fn row_sections(records: &[Record], block_target: usize) -> Vec<Section> {
    let mut blocks: Vec<(String, u32)> = Vec::new();
    for record in records {
        let size = record.row.len() + 1;
        match blocks.last_mut() {
            Some((text, rows)) if text.len() + size <= block_target => {
                text.push_str(&record.row);
                text.push('\n');
                *rows += 1;
            }
            _ => blocks.push((format!("{}\n", record.row), 1)),
        }
    }
    let mut sections = Vec::new();
    let mut directory = Vec::new();
    let mut first_row = 0u64;
    for (index, (text, rows)) in (0u32..).zip(&blocks) {
        sections.push(Section::zlib(
            SECTION_ROW_BLOCK,
            format!("row:{index:08}"),
            text.as_bytes(),
        ));
        directory.extend_from_slice(&first_row.to_le_bytes());
        directory.extend_from_slice(&index.to_le_bytes());
        directory.extend_from_slice(&rows.to_le_bytes());
        directory.extend_from_slice(&0u64.to_le_bytes());
        first_row += u64::from(*rows);
    }
    sections.push(Section {
        kind: SECTION_ROW_DIRECTORY,
        codec: CODEC_RAW,
        name: "__row_directory".to_owned(),
        raw_len: directory.len(),
        stored: directory,
    });
    sections
}

fn index_section(name: &str, spec: IndexSpec, entries: &[(Vec<u8>, u64)]) -> Section {
    let mut raw = vec![spec.key_type.code(), 0];
    raw.extend_from_slice(&u16::from(spec.unique).to_le_bytes());
    raw.extend_from_slice(&[0; 4]);
    raw.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    for (key, ordinal) in entries {
        // A key is a part of a row, far below 4 GiB.
        raw.extend_from_slice(&(key.len() as u32).to_le_bytes());
        raw.extend_from_slice(key);
        raw.extend_from_slice(&ordinal.to_le_bytes());
    }
    Section::zlib(SECTION_INDEX, format!("index:{name}"), &raw)
}

/// Builds an FPK2 file. Row ordinals follow the order of `records`; callers
/// give a canonical order.
pub fn pack_fpk2(
    kind: u16,
    records: &[Record],
    indexes: &BTreeMap<String, IndexSpec>,
    block_target: u32,
) -> Result<Vec<u8>> {
    if block_target < MIN_BLOCK_TARGET {
        return Err(fail("block_target must be an integer >= 256"));
    }
    if indexes.is_empty() {
        return Err(fail("at least one named index is required"));
    }
    if let Some(name) = indexes
        .keys()
        .find(|name| name.is_empty() || name.contains([':', '\n', '\r', '\t', ' ']))
    {
        return Err(fail(format!("invalid index name {}", repr_str(name))));
    }
    let entries = index_entries(records, indexes)?;
    let mut sections = row_sections(records, block_target as usize);
    for (name, entries) in &entries {
        sections.push(index_section(name, indexes[name], entries));
    }

    let data_start = align(HEADER_SIZE + sections.len() * SECTION_ENTRY_SIZE);
    let mut directory = Vec::new();
    let mut payload = Vec::new();
    for section in &sections {
        let name = section.name.as_bytes();
        if name.is_empty() || name.len() > SECTION_NAME_FIELD {
            return Err(fail(format!(
                "section name {} must be 1..{SECTION_NAME_FIELD} UTF-8 bytes",
                repr_str(&section.name)
            )));
        }
        let offset = data_start + payload.len();
        payload.extend_from_slice(&section.stored);
        payload.resize(align(payload.len()), 0);
        for field in [section.kind, section.codec, 0, name.len() as u16] {
            directory.extend_from_slice(&field.to_le_bytes());
        }
        let mut padded = [0; SECTION_NAME_FIELD];
        padded[..name.len()].copy_from_slice(name);
        directory.extend_from_slice(&padded);
        for field in [offset, section.stored.len(), section.raw_len] {
            directory.extend_from_slice(&(field as u64).to_le_bytes());
        }
        directory.extend_from_slice(&Sha256::digest(&section.stored));
    }

    let total = data_start + payload.len();
    let mut data = Vec::with_capacity(total);
    data.extend_from_slice(MAGIC);
    for field in [FORMAT_VERSION, HEADER_SIZE as u16, kind, 0] {
        data.extend_from_slice(&field.to_le_bytes());
    }
    data.extend_from_slice(&block_target.to_le_bytes());
    data.extend_from_slice(&(records.len() as u64).to_le_bytes());
    data.extend_from_slice(&(sections.len() as u32).to_le_bytes());
    data.extend_from_slice(&(indexes.len() as u32).to_le_bytes());
    data.extend_from_slice(&(HEADER_SIZE as u64).to_le_bytes());
    data.extend_from_slice(&(total as u64).to_le_bytes());
    data.extend_from_slice(&[0; 16]);
    data.extend_from_slice(&directory);
    data.resize(data_start, 0);
    data.extend_from_slice(&payload);
    Ok(data)
}

/// What zlib says about the section `name`, if it cannot be decompressed.
fn zlib_error(data: &[u8], name: &str) -> Option<String> {
    let count = u32::from_le_bytes(data.get(24..28)?.try_into().ok()?) as usize;
    let number = |at: usize| -> Option<usize> {
        usize::try_from(u64::from_le_bytes(data.get(at..at + 8)?.try_into().ok()?)).ok()
    };
    for index in 0..count {
        let entry = HEADER_SIZE + index * SECTION_ENTRY_SIZE;
        let length = usize::from(u16::from_le_bytes(
            data.get(entry + 6..entry + 8)?.try_into().ok()?,
        ));
        let field = data.get(entry + 8..entry + 8 + length.min(SECTION_NAME_FIELD))?;
        if repr_str(std::str::from_utf8(field).ok()?) != name {
            continue;
        }
        let offset = number(entry + 40)?;
        let stored = data.get(offset..offset.checked_add(number(entry + 48)?)?)?;
        return decompress(stored).err();
    }
    None
}

/// A reader error as an error of this crate. The decompressor of the reader
/// describes a damaged stream differently from zlib, whose words are kept.
pub fn reader_error(error: &Fpk2Error, data: &[u8]) -> Error {
    let message = error.to_string();
    let damaged = message.strip_prefix("section ").and_then(|rest| {
        rest.split_once(" zlib error: ")
            .map(|(name, _)| name)
            .or_else(|| rest.strip_suffix(" raw length mismatch"))
    });
    if let Some(name) = damaged {
        if let Some(reason) = zlib_error(data, name) {
            return fail(format!("section {name} zlib error: {reason}"));
        }
    }
    fail(message)
}

/// Opens a table that was made here or is being validated, so without the
/// resource limits for untrusted input.
pub fn open(data: &[u8]) -> Result<Fpk2Reader<'_>> {
    let limits = ResourceLimits {
        max_file_bytes: usize::MAX,
        max_record_count: u64::MAX,
        max_section_count: u32::MAX,
        max_uncompressed_section_bytes: usize::MAX,
        max_index_entries: u64::MAX,
    };
    Fpk2Reader::open_with_limits(data, 32 * 1024 * 1024, limits)
        .map_err(|error| reader_error(&error, data))
}
