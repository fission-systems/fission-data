//! FPK2 container reader, validator and lazy multi-index lookup.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::io::Read;
use std::sync::Arc;

use flate2::read::ZlibDecoder;

use crate::canonical::sha256_hex;

type IndexEntries = Arc<Vec<(Vec<u8>, u64)>>;

pub const MAGIC: &[u8; 4] = b"FPK2";
pub const FORMAT_VERSION: u16 = 1;
pub const HEADER_SIZE: usize = 64;
pub const SECTION_ENTRY_SIZE: usize = 96;
pub const SECTION_NAME_FIELD: usize = 32;
pub const ALIGNMENT: usize = 8;
pub const MAX_EXPANSION: usize = 1024;

pub const CODEC_RAW: u16 = 0;
pub const CODEC_ZLIB: u16 = 1;

pub const SECTION_ROW_BLOCK: u16 = 1;
pub const SECTION_ROW_DIRECTORY: u16 = 2;
pub const SECTION_INDEX: u16 = 3;

pub const KEY_UTF8: u8 = 1;
pub const KEY_BYTES: u8 = 2;
pub const KEY_SHA256: u8 = 3;

const ROW_DIR_ENTRY_SIZE: usize = 24;
const INDEX_HEADER_SIZE: usize = 16;
const DEFAULT_CACHE_BUDGET: usize = 32 * 1024 * 1024;

/// Absolute parser resource limits for untrusted/external FPK2 files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceLimits {
    pub max_file_bytes: usize,
    pub max_record_count: u64,
    pub max_section_count: u32,
    pub max_uncompressed_section_bytes: usize,
    pub max_index_entries: u64,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: 256 * 1024 * 1024,
            max_record_count: 10_000_000,
            max_section_count: 65_535,
            max_uncompressed_section_bytes: 128 * 1024 * 1024,
            max_index_entries: 16_000_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fpk2Error {
    message: String,
}

impl Fpk2Error {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for Fpk2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Fpk2Error {}

fn error<T>(message: impl Into<String>) -> Result<T, Fpk2Error> {
    Err(Fpk2Error::new(message))
}

/// A section or index name, quoted as the messages of this format do.
fn quoted(name: &str) -> String {
    let quote = if name.contains('\'') && !name.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::from(quote);
    for c in name.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            '\0'..='\x1f' | '\x7f'..='\u{a0}' => out.push_str(&format!("\\x{:02x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

/// The leading bytes of a file that is not FPK2.
fn quoted_bytes(bytes: &[u8]) -> String {
    let quote = if bytes.contains(&b'\'') && !bytes.contains(&b'"') {
        b'"'
    } else {
        b'\''
    };
    let mut out = format!("b{}", char::from(quote));
    for &byte in bytes {
        match byte {
            b'\\' => out.push_str("\\\\"),
            b'\t' => out.push_str("\\t"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            byte if byte == quote => {
                out.push('\\');
                out.push(char::from(byte));
            }
            b' '..=b'~' => out.push(char::from(byte)),
            byte => out.push_str(&format!("\\x{byte:02x}")),
        }
    }
    out.push(char::from(quote));
    out
}

fn align(value: usize, alignment: usize) -> usize {
    value.div_ceil(alignment) * alignment
}

fn within_expansion(stored_len: usize, raw_len: usize) -> bool {
    raw_len <= (stored_len.saturating_add(64)).saturating_mul(MAX_EXPANSION)
}

fn read_u16(data: &[u8], offset: usize) -> Result<u16, Fpk2Error> {
    let bytes: [u8; 2] = data
        .get(offset..offset + 2)
        .ok_or_else(|| Fpk2Error::new("truncated u16"))?
        .try_into()
        .map_err(|_| Fpk2Error::new("truncated u16"))?;
    Ok(u16::from_le_bytes(bytes))
}

fn read_u32(data: &[u8], offset: usize) -> Result<u32, Fpk2Error> {
    let bytes: [u8; 4] = data
        .get(offset..offset + 4)
        .ok_or_else(|| Fpk2Error::new("truncated u32"))?
        .try_into()
        .map_err(|_| Fpk2Error::new("truncated u32"))?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_u64(data: &[u8], offset: usize) -> Result<u64, Fpk2Error> {
    let bytes: [u8; 8] = data
        .get(offset..offset + 8)
        .ok_or_else(|| Fpk2Error::new("truncated u64"))?
        .try_into()
        .map_err(|_| Fpk2Error::new("truncated u64"))?;
    Ok(u64::from_le_bytes(bytes))
}

fn hex_bytes(hex: &str) -> Result<Vec<u8>, Fpk2Error> {
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return error("sha256 key must be 64 lowercase hex characters");
    }
    let mut output = Vec::with_capacity(32);
    for chunk in hex.as_bytes().chunks(2) {
        let text = std::str::from_utf8(chunk).map_err(|_| Fpk2Error::new("invalid hex"))?;
        let byte = u8::from_str_radix(text, 16).map_err(|_| Fpk2Error::new("invalid hex"))?;
        output.push(byte);
    }
    Ok(output)
}

/// Header/reader metadata for one FPK2 table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fpk2Info {
    pub file_bytes: usize,
    pub file_sha256: String,
    pub kind: u16,
    pub record_count: u64,
    pub block_target: u32,
    pub section_count: u32,
    pub index_count: u32,
    pub indexes: Vec<String>,
}

#[derive(Debug, Clone)]
struct Section {
    section_type: u16,
    codec: u16,
    name: String,
    offset: usize,
    stored_len: usize,
    raw_len: usize,
}

#[derive(Debug, Clone)]
struct RowBlock {
    section_index: usize,
    row_count: u64,
}

#[derive(Debug, Clone)]
struct IndexMeta {
    key_type: u8,
    unique: bool,
    entry_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum CacheKey {
    Block(usize),
    Index(String),
}

/// Key supplied to an index lookup. The variant must match the index key type.
pub enum IndexKey<'a> {
    Utf8(&'a str),
    Bytes(&'a [u8]),
    Sha256Hex(&'a str),
}

/// FPK2 reader with lazy index/row-block loading and a bounded LRU cache.
pub struct Fpk2Reader<'a> {
    data: &'a [u8],
    info: Fpk2Info,
    sections: Vec<Section>,
    row_blocks: Vec<RowBlock>,
    block_first_rows: Vec<u64>,
    index_sections: BTreeMap<String, usize>,
    index_meta: HashMap<String, IndexMeta>,
    index_cache: HashMap<String, IndexEntries>,
    row_cache: HashMap<usize, Arc<Vec<String>>>,
    lru: VecDeque<(CacheKey, usize)>,
    cache_bytes: usize,
    cache_budget_bytes: usize,
    limits: ResourceLimits,
    loaded_row_blocks: usize,
    loaded_indexes: usize,
}

impl<'a> Fpk2Reader<'a> {
    pub fn open(data: &'a [u8]) -> Result<Self, Fpk2Error> {
        Self::open_with_cache(data, DEFAULT_CACHE_BUDGET)
    }

    pub fn open_with_cache(data: &'a [u8], cache_budget_bytes: usize) -> Result<Self, Fpk2Error> {
        Self::open_with_limits(data, cache_budget_bytes, ResourceLimits::default())
    }

    pub fn open_with_limits(
        data: &'a [u8],
        cache_budget_bytes: usize,
        limits: ResourceLimits,
    ) -> Result<Self, Fpk2Error> {
        if data.len() > limits.max_file_bytes {
            return error("FPK2 file exceeds resource limit max_file_bytes");
        }
        if data.len() < HEADER_SIZE {
            return error("shorter than the 64-byte FPK2 header");
        }
        if &data[0..4] != MAGIC {
            return error(format!("bad magic {}", quoted_bytes(&data[0..4])));
        }
        let version = read_u16(data, 4)?;
        if version != FORMAT_VERSION {
            return error(format!("unsupported FPK2 version {version}"));
        }
        let header_size = read_u16(data, 6)?;
        if header_size as usize != HEADER_SIZE {
            return error("invalid FPK2 header size");
        }
        let kind = read_u16(data, 8)?;
        if read_u16(data, 10)? != 0 {
            return error("unsupported FPK2 header flags");
        }
        if data[48..64].iter().any(|byte| *byte != 0) {
            return error("non-zero reserved header bytes");
        }
        let block_target = read_u32(data, 12)?;
        if block_target < 256 {
            return error("invalid block target");
        }
        let record_count = read_u64(data, 16)?;
        let section_count = read_u32(data, 24)?;
        let index_count = read_u32(data, 28)?;
        let section_dir_offset = read_u64(data, 32)?;
        if section_dir_offset as usize != HEADER_SIZE {
            return error("section directory must start at offset 64");
        }
        if section_count == 0 {
            return error("FPK2 file has no sections");
        }
        let total_file_size = read_u64(data, 40)?;
        if total_file_size as usize != data.len() {
            return error("file size does not match header total_file_size");
        }
        if record_count > limits.max_record_count {
            return error("FPK2 record_count exceeds resource limit max_record_count");
        }
        if section_count > limits.max_section_count {
            return error("FPK2 section_count exceeds resource limit max_section_count");
        }
        let directory_end = HEADER_SIZE
            .checked_add(section_count as usize * SECTION_ENTRY_SIZE)
            .ok_or_else(|| Fpk2Error::new("section directory overflow"))?;
        if directory_end > data.len() {
            return error("section directory out of range");
        }

        let mut sections = Vec::with_capacity(section_count as usize);
        let mut names = std::collections::HashSet::new();
        let minimum_offset = align(directory_end, ALIGNMENT);
        for index in 0..section_count as usize {
            let pos = HEADER_SIZE + index * SECTION_ENTRY_SIZE;
            let section_type = read_u16(data, pos)?;
            let codec = read_u16(data, pos + 2)?;
            if !matches!(
                section_type,
                SECTION_ROW_BLOCK | SECTION_ROW_DIRECTORY | SECTION_INDEX
            ) {
                return error(format!("unknown section type {section_type}"));
            }
            if !matches!(codec, CODEC_RAW | CODEC_ZLIB) {
                return error(format!("unknown section codec {codec}"));
            }
            if read_u16(data, pos + 4)? != 0 {
                return error("unsupported section flags");
            }
            let name_len = read_u16(data, pos + 6)? as usize;
            if !(1..=SECTION_NAME_FIELD).contains(&name_len) {
                return error("invalid section name length");
            }
            let name_field = &data[pos + 8..pos + 8 + SECTION_NAME_FIELD];
            if name_field[name_len..].iter().any(|byte| *byte != 0) {
                return error("non-zero padding in section name");
            }
            let name = std::str::from_utf8(&name_field[..name_len])
                .map_err(|_| Fpk2Error::new("section name is not UTF-8"))?
                .to_owned();
            if !names.insert(name.clone()) {
                return error(format!("duplicate section name {}", quoted(&name)));
            }
            let offset = read_u64(data, pos + 40)? as usize;
            let stored_len = read_u64(data, pos + 48)? as usize;
            let raw_len = read_u64(data, pos + 56)? as usize;
            if raw_len > limits.max_uncompressed_section_bytes {
                return error(format!(
                    "section {} exceeds resource limit max_uncompressed_section_bytes",
                    quoted(&name)
                ));
            }
            let digest = &data[pos + 64..pos + 96];
            if offset % ALIGNMENT != 0 {
                return error(format!(
                    "section {} offset is not 8-byte aligned",
                    quoted(&name)
                ));
            }
            if offset < minimum_offset
                || offset
                    .checked_add(stored_len)
                    .is_none_or(|end| end > data.len())
            {
                return error(format!("section {} out of range", quoted(&name)));
            }
            if codec == CODEC_RAW && stored_len != raw_len {
                return error(format!("raw section {} length mismatch", quoted(&name)));
            }
            if !within_expansion(stored_len, raw_len) {
                return error(format!("section {} exceeds expansion ratio", quoted(&name)));
            }
            let stored = &data[offset..offset + stored_len];
            let actual = hex_bytes(&sha256_hex(stored))?;
            if actual != digest {
                return error(format!("section {} digest mismatch", quoted(&name)));
            }
            sections.push(Section {
                section_type,
                codec,
                name,
                offset,
                stored_len,
                raw_len,
            });
        }

        validate_padding(data, &sections, directory_end, total_file_size as usize)?;

        let row_directory_indices: Vec<usize> = sections
            .iter()
            .enumerate()
            .filter(|(_, section)| section.section_type == SECTION_ROW_DIRECTORY)
            .map(|(index, _)| index)
            .collect();
        if row_directory_indices.len() != 1
            || sections[row_directory_indices[0]].name != "__row_directory"
        {
            return error("exactly one __row_directory section is required");
        }
        let row_directory = &sections[row_directory_indices[0]];
        if row_directory.codec != CODEC_RAW {
            return error("row directory must use raw codec");
        }
        let raw_dir = &data[row_directory.offset..row_directory.offset + row_directory.stored_len];
        if raw_dir.len() % ROW_DIR_ENTRY_SIZE != 0 {
            return error("row directory has a truncated entry");
        }
        let row_block_section_indices: Vec<usize> = sections
            .iter()
            .enumerate()
            .filter(|(_, section)| section.section_type == SECTION_ROW_BLOCK)
            .map(|(index, _)| index)
            .collect();
        if row_block_section_indices.len() != raw_dir.len() / ROW_DIR_ENTRY_SIZE
            || raw_dir.is_empty()
        {
            return error("row directory must cover every row block");
        }
        let mut row_blocks = Vec::new();
        let mut first_rows = Vec::new();
        let mut expected_first = 0_u64;
        let mut referenced = std::collections::HashSet::new();
        for position in (0..raw_dir.len()).step_by(ROW_DIR_ENTRY_SIZE) {
            let first_row = read_u64(raw_dir, position)?;
            let block_index = read_u32(raw_dir, position + 8)? as usize;
            let row_count = read_u32(raw_dir, position + 12)? as u64;
            let reserved = read_u64(raw_dir, position + 16)?;
            if reserved != 0 {
                return error("non-zero reserved row directory field");
            }
            if first_row != expected_first {
                return error("row directory first_row values are not contiguous");
            }
            if row_count == 0 {
                return error("empty row block is not allowed");
            }
            if block_index >= row_block_section_indices.len() {
                return error("row directory references unknown row block");
            }
            if !referenced.insert(block_index) {
                return error("row block referenced more than once");
            }
            let section_index = row_block_section_indices[block_index];
            if sections[section_index].name != format!("row:{block_index:08}") {
                return error("row block section name does not match its ordinal");
            }
            row_blocks.push(RowBlock {
                section_index,
                row_count,
            });
            first_rows.push(first_row);
            expected_first = expected_first
                .checked_add(row_count)
                .ok_or_else(|| Fpk2Error::new("row count overflow"))?;
        }
        if expected_first != record_count {
            return error("row directory counts do not sum to record_count");
        }
        if referenced.len() != row_block_section_indices.len() {
            return error("unreferenced row block section");
        }

        let mut index_sections = BTreeMap::new();
        for (index, section) in sections.iter().enumerate() {
            match section.section_type {
                SECTION_INDEX => {
                    let Some(name) = section.name.strip_prefix("index:") else {
                        return error("invalid index section name");
                    };
                    if name.is_empty() {
                        return error("invalid index section name");
                    }
                    if index_sections.insert(name.to_owned(), index).is_some() {
                        return error("duplicate index section");
                    }
                }
                SECTION_ROW_BLOCK if !section.name.starts_with("row:") => {
                    return error("invalid row block section name");
                }
                SECTION_ROW_BLOCK => {}
                _ => {}
            }
        }
        if index_sections.len() != index_count as usize {
            return error("index_count does not match index sections");
        }
        let info = Fpk2Info {
            file_bytes: data.len(),
            file_sha256: sha256_hex(data),
            kind,
            record_count,
            block_target,
            section_count,
            index_count,
            indexes: index_sections.keys().cloned().collect(),
        };
        Ok(Self {
            data,
            info,
            sections,
            row_blocks,
            block_first_rows: first_rows,
            index_sections,
            index_meta: HashMap::new(),
            index_cache: HashMap::new(),
            row_cache: HashMap::new(),
            lru: VecDeque::new(),
            cache_bytes: 0,
            cache_budget_bytes,
            limits,
            loaded_row_blocks: 0,
            loaded_indexes: 0,
        })
    }

    pub fn info(&self) -> &Fpk2Info {
        &self.info
    }

    pub fn cache_bytes(&self) -> usize {
        self.cache_bytes
    }

    pub fn cache_budget_bytes(&self) -> usize {
        self.cache_budget_bytes
    }

    pub fn loaded_row_blocks(&self) -> usize {
        self.loaded_row_blocks
    }

    pub fn loaded_indexes(&self) -> usize {
        self.loaded_indexes
    }

    fn decode_section(&self, section: &Section) -> Result<Vec<u8>, Fpk2Error> {
        let stored = &self.data[section.offset..section.offset + section.stored_len];
        let raw = match section.codec {
            CODEC_RAW => {
                if stored.len() != section.raw_len {
                    return error(format!(
                        "raw section {} length mismatch",
                        quoted(&section.name)
                    ));
                }
                stored.to_vec()
            }
            CODEC_ZLIB => {
                if section.raw_len > self.limits.max_uncompressed_section_bytes {
                    return error(format!(
                        "section {} exceeds resource limit max_uncompressed_section_bytes",
                        quoted(&section.name)
                    ));
                }
                if !within_expansion(stored.len(), section.raw_len) {
                    return error(format!(
                        "section {} expands beyond the format ratio",
                        quoted(&section.name)
                    ));
                }
                let mut decoder = ZlibDecoder::new(stored);
                let mut decoded = Vec::new();
                decoded
                    .try_reserve(section.raw_len.saturating_add(1))
                    .map_err(|_| Fpk2Error::new("allocation failed while decompressing section"))?;
                decoder
                    .by_ref()
                    .take(section.raw_len as u64 + 1)
                    .read_to_end(&mut decoded)
                    .map_err(|zlib_error| {
                        Fpk2Error::new(format!(
                            "section {} zlib error: {zlib_error}",
                            quoted(&section.name)
                        ))
                    })?;
                if decoded.len() != section.raw_len {
                    return error(format!(
                        "section {} raw length mismatch",
                        quoted(&section.name)
                    ));
                }
                if decoder.total_in() != stored.len() as u64 {
                    return error(format!(
                        "section {} has bytes after its zlib stream",
                        quoted(&section.name)
                    ));
                }
                decoded
            }
            _ => return error("unknown section codec"),
        };
        if raw.len() != section.raw_len {
            return error(format!(
                "section {} raw length mismatch",
                quoted(&section.name)
            ));
        }
        Ok(raw)
    }

    fn evict_key(&mut self, key: &CacheKey) {
        match key {
            CacheKey::Block(block_index) => {
                self.row_cache.remove(block_index);
            }
            CacheKey::Index(name) => {
                self.index_cache.remove(name);
            }
        }
    }

    fn touch(&mut self, key: &CacheKey) {
        if let Some(position) = self.lru.iter().position(|(existing, _)| existing == key) {
            if let Some(entry) = self.lru.remove(position) {
                self.lru.push_back(entry);
            }
        }
    }

    fn remember(&mut self, key: CacheKey, size: usize) {
        if size > self.cache_budget_bytes {
            return;
        }
        while self.cache_bytes + size > self.cache_budget_bytes {
            let Some((victim, victim_size)) = self.lru.pop_front() else {
                break;
            };
            self.cache_bytes -= victim_size;
            self.evict_key(&victim);
        }
        self.cache_bytes += size;
        self.lru.push_back((key, size));
    }

    fn load_row_block(&mut self, block_index: usize) -> Result<Arc<Vec<String>>, Fpk2Error> {
        if let Some(rows) = self.row_cache.get(&block_index).cloned() {
            self.touch(&CacheKey::Block(block_index));
            return Ok(rows);
        }
        let block = self
            .row_blocks
            .get(block_index)
            .cloned()
            .ok_or_else(|| Fpk2Error::new("row block out of range"))?;
        let section = &self.sections[block.section_index];
        let raw = self.decode_section(section)?;
        if !raw.ends_with(b"\n") {
            return error(format!("row block {block_index} is not newline terminated"));
        }
        let text = std::str::from_utf8(&raw)
            .map_err(|_| Fpk2Error::new(format!("row block {block_index} is not UTF-8")))?;
        let row_count = usize::try_from(block.row_count)
            .map_err(|_| Fpk2Error::new("row count exceeds addressable memory"))?;
        let mut rows = Vec::new();
        rows.try_reserve(row_count)
            .map_err(|_| Fpk2Error::new("allocation failed while loading row block"))?;
        for row in text[..text.len() - 1].split('\n') {
            rows.push(row.to_owned());
        }
        if rows.len() as u64 != block.row_count || rows.iter().any(String::is_empty) {
            return error(format!("row block {block_index} row count mismatch"));
        }
        self.loaded_row_blocks += 1;
        let rows = Arc::new(rows);
        if section.raw_len <= self.cache_budget_bytes {
            self.row_cache.insert(block_index, Arc::clone(&rows));
            self.remember(CacheKey::Block(block_index), section.raw_len);
        }
        Ok(rows)
    }

    pub fn get_row(&mut self, ordinal: u64) -> Result<String, Fpk2Error> {
        if ordinal >= self.info.record_count {
            return error("row ordinal out of range");
        }
        let position = self
            .block_first_rows
            .partition_point(|first| *first <= ordinal);
        if position == 0 {
            return error("row ordinal precedes first block");
        }
        let block_index = position - 1;
        let first_row = self.block_first_rows[block_index];
        let rows = self.load_row_block(block_index)?;
        rows.get((ordinal - first_row) as usize)
            .cloned()
            .ok_or_else(|| Fpk2Error::new("row ordinal outside block row count"))
    }

    fn parse_index(&mut self, name: &str) -> Result<IndexEntries, Fpk2Error> {
        if let Some(entries) = self.index_cache.get(name).cloned() {
            self.touch(&CacheKey::Index(name.to_owned()));
            return Ok(entries);
        }
        let section_index = *self
            .index_sections
            .get(name)
            .ok_or_else(|| Fpk2Error::new(format!("unknown index {}", quoted(name))))?;
        let section = self.sections[section_index].clone();
        let shown = quoted(name);
        let raw = self.decode_section(&section)?;
        if raw.len() < INDEX_HEADER_SIZE {
            return error(format!("index {shown} header is truncated"));
        }
        let key_type = raw[0];
        let key_order = raw[1];
        let flags = read_u16(&raw, 2)?;
        if raw[4..8].iter().any(|byte| *byte != 0) {
            return error(format!("index {shown} has non-zero reserved bytes"));
        }
        let entry_count = read_u64(&raw, 8)?;
        if !matches!(key_type, KEY_UTF8 | KEY_BYTES | KEY_SHA256) {
            return error(format!("index {shown} has unknown key type"));
        }
        if key_order != 0 {
            return error(format!("index {shown} has unsupported key order"));
        }
        if flags & !0x01 != 0 {
            return error(format!("index {shown} has unknown flags"));
        }
        let unique = flags & 0x01 != 0;
        if entry_count > self.limits.max_index_entries {
            return error(format!(
                "index {shown} entry count exceeds resource limit max_index_entries"
            ));
        }
        let entry_capacity = usize::try_from(entry_count)
            .map_err(|_| Fpk2Error::new("index entry count exceeds addressable memory"))?;
        let mut cursor = INDEX_HEADER_SIZE;
        let mut entries = Vec::new();
        // An entry takes at least 13 bytes, whatever the header claims.
        entries
            .try_reserve(entry_capacity.min(raw.len() / 13))
            .map_err(|_| Fpk2Error::new("allocation failed while loading index"))?;
        let mut previous: Option<(Vec<u8>, u64)> = None;
        let mut keys = std::collections::HashSet::new();
        for _ in 0..entry_count {
            if cursor + 4 > raw.len() {
                return error(format!("index {shown} entry header truncated"));
            }
            let key_len = read_u32(&raw, cursor)? as usize;
            cursor += 4;
            if cursor + key_len + 8 > raw.len() {
                return error(format!("index {shown} entry truncated"));
            }
            if key_len == 0 || (key_type == KEY_SHA256 && key_len != 32) {
                return error(format!("index {shown} has invalid key length"));
            }
            let key = raw[cursor..cursor + key_len].to_vec();
            cursor += key_len;
            if key_type == KEY_UTF8 && std::str::from_utf8(&key).is_err() {
                return error(format!("index {shown} has invalid UTF-8 key"));
            }
            let ordinal = read_u64(&raw, cursor)?;
            cursor += 8;
            if ordinal >= self.info.record_count {
                return error(format!("index {shown} row ordinal out of range"));
            }
            if let Some(previous) = &previous {
                if (&key, ordinal) <= (&previous.0, previous.1) {
                    return error(format!("index {shown} is not strictly sorted"));
                }
            }
            previous = Some((key.clone(), ordinal));
            if unique && !keys.insert(key.clone()) {
                return error(format!("unique index {shown} has duplicate key"));
            }
            entries.push((key, ordinal));
        }
        if cursor != raw.len() {
            return error(format!("index {shown} has trailing bytes"));
        }
        self.index_meta.insert(
            name.to_owned(),
            IndexMeta {
                key_type,
                unique,
                entry_count,
            },
        );
        self.loaded_indexes += 1;
        let entries = Arc::new(entries);
        if section.raw_len <= self.cache_budget_bytes {
            self.index_cache
                .insert(name.to_owned(), Arc::clone(&entries));
            self.remember(CacheKey::Index(name.to_owned()), section.raw_len);
        }
        Ok(entries)
    }

    pub fn lookup(
        &mut self,
        index_name: &str,
        key: IndexKey<'_>,
    ) -> Result<Vec<String>, Fpk2Error> {
        let entries = self.parse_index(index_name)?;
        let meta = self
            .index_meta
            .get(index_name)
            .ok_or_else(|| Fpk2Error::new("index metadata missing"))?;
        let key_bytes = match (meta.key_type, key) {
            (KEY_UTF8, IndexKey::Utf8(value)) => {
                if value.is_empty() {
                    return error("utf8 index key must be non-empty");
                }
                value.as_bytes().to_vec()
            }
            (KEY_BYTES, IndexKey::Bytes(value)) => {
                if value.is_empty() {
                    return error("bytes index key must be non-empty");
                }
                value.to_vec()
            }
            (KEY_SHA256, IndexKey::Sha256Hex(value)) => hex_bytes(value)?,
            _ => return error("lookup key variant does not match index key type"),
        };
        let start = entries.partition_point(|(candidate, _)| candidate < &key_bytes);
        let mut output = Vec::new();
        for (candidate, ordinal) in &entries[start..] {
            if candidate != &key_bytes {
                break;
            }
            output.push(self.get_row(*ordinal)?);
        }
        Ok(output)
    }

    /// The validated `(key bytes, row ordinal)` entries of an index, sorted.
    pub fn index_entries(&mut self, index_name: &str) -> Result<IndexEntries, Fpk2Error> {
        self.parse_index(index_name)
    }

    /// The key type of an index: one of the `KEY_*` constants.
    pub fn index_key_type(&mut self, index_name: &str) -> Result<u8, Fpk2Error> {
        self.parse_index(index_name)?;
        Ok(self
            .index_meta
            .get(index_name)
            .map_or(0, |meta| meta.key_type))
    }

    pub fn index_entry_count(&mut self, index_name: &str) -> Result<u64, Fpk2Error> {
        self.parse_index(index_name)?;
        Ok(self
            .index_meta
            .get(index_name)
            .map_or(0, |meta| meta.entry_count))
    }

    pub fn index_is_unique(&mut self, index_name: &str) -> Result<bool, Fpk2Error> {
        self.parse_index(index_name)?;
        Ok(self
            .index_meta
            .get(index_name)
            .is_some_and(|meta| meta.unique))
    }

    pub fn collect_rows(&mut self) -> Result<Vec<String>, Fpk2Error> {
        let mut rows = Vec::with_capacity(self.info.record_count as usize);
        for ordinal in 0..self.info.record_count {
            rows.push(self.get_row(ordinal)?);
        }
        Ok(rows)
    }

    pub fn validate_deep(&mut self) -> Result<(), Fpk2Error> {
        for block_index in 0..self.row_blocks.len() {
            self.load_row_block(block_index)?;
        }
        let names: Vec<String> = self.index_sections.keys().cloned().collect();
        for name in names {
            self.parse_index(&name)?;
        }
        Ok(())
    }
}

fn validate_padding(
    data: &[u8],
    sections: &[Section],
    directory_end: usize,
    total_file_size: usize,
) -> Result<(), Fpk2Error> {
    let mut ordered: Vec<&Section> = sections.iter().collect();
    ordered.sort_by_key(|section| section.offset);
    let mut cursor = align(directory_end, ALIGNMENT);
    if data[directory_end..cursor].iter().any(|byte| *byte != 0) {
        return error("non-zero directory padding");
    }
    for section in ordered {
        if section.offset < cursor {
            return error("overlapping FPK2 sections");
        }
        if data[cursor..section.offset].iter().any(|byte| *byte != 0) {
            return error("non-zero inter-section padding");
        }
        let end = section.offset + section.stored_len;
        cursor = align(end, ALIGNMENT);
        if cursor > total_file_size {
            return error("section padding extends past file end");
        }
        if data[end..cursor].iter().any(|byte| *byte != 0) {
            return error("non-zero section padding");
        }
    }
    if data[cursor..total_file_size].iter().any(|byte| *byte != 0) {
        return error("non-zero trailing padding");
    }
    Ok(())
}
