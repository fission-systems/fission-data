//! FPK1 packs: the structural and digest checks of
//! `crates/fission-signatures/src/fpk.rs` in Fission, the record decoder and
//! the deterministic writer. Ports of `tools/fpk.py` and `tools/fpk_pack.py`.

use std::io::Write as _;
use std::path::Path;

use sha2::{Digest, Sha256};
use zlib_rs::{Inflate, InflateError, InflateFlush, Status};

use crate::error::{Error, Result};
use crate::repr::repr_bytes;
use crate::text::{decode, read_bytes, split_lines};

const MAGIC: &[u8] = b"FPK1";
const HEADER_LEN: usize = 72;
const HASH_INDEX_MAGIC: &[u8] = b"FIDX";
const HASH_TRAILER_LEN: usize = 56;
const HASH_DIR_LEN: usize = 24;
const HASH_ENTRY_LEN: u64 = 12;
const MAX_EXPANSION: u64 = 1024;

const COMPRESS_ZLIB: u16 = 1;
const COMPRESS_ZSTD: u16 = 2;
const LAYOUT_ROW: u16 = 0 << 8;
const LAYOUT_COLUMNAR: u16 = 1 << 8;
const CODEC_ZLIB_ROW: u16 = 1;
const BLOCK_TARGET: usize = 64 * 1024;

pub fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    pub file_bytes: u64,
    pub file_sha256: String,
    pub kind: u16,
    pub codec: u16,
    pub record_count: u64,
    pub block_count: u64,
    pub index_offset: usize,
    pub index_len: usize,
    pub payload_sha256: String,
}

fn u16_at(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([data[offset], data[offset + 1]])
}

fn u32_at(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(std::array::from_fn(|i| data[offset + i]))
}

fn u64_at(data: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(std::array::from_fn(|i| data[offset + i]))
}

fn within_expansion(comp_len: u64, raw_len: u64) -> bool {
    raw_len <= (comp_len + 64) * MAX_EXPANSION
}

/// Checks that the file is well formed and that its payload and optional hash
/// index match the digests stored beside them. Blocks are not decompressed.
pub fn inspect_bytes(data: &[u8]) -> Result<Info> {
    if data.len() < HEADER_LEN {
        return Err(Error::fpk("shorter than the 72-byte header"));
    }
    if &data[..4] != MAGIC {
        return Err(Error::fpk(format!("bad magic {}", repr_bytes(&data[..4]))));
    }
    let (kind, codec) = (u16_at(data, 4), u16_at(data, 6));
    if ![COMPRESS_ZLIB, COMPRESS_ZSTD].contains(&(codec & 0xff)) {
        return Err(Error::fpk(format!("unknown codec {}", codec & 0xff)));
    }
    if ![LAYOUT_ROW, LAYOUT_COLUMNAR].contains(&(codec & 0xff00)) {
        return Err(Error::fpk(format!(
            "unknown block layout {}",
            codec & 0xff00
        )));
    }
    let record_count = u64_at(data, 8);
    let block_count = u64_at(data, 16);
    let index_offset = u64_at(data, 24);
    let index_len = u64_at(data, 32);
    let payload_sha256 = hex(&data[40..HEADER_LEN]);

    if u128::from(index_offset) + u128::from(index_len) > data.len() as u128
        || index_offset < HEADER_LEN as u64
    {
        return Err(Error::fpk("block index out of range"));
    }
    // Both fit: their sum is within the file.
    let (index_offset, index_len) = (index_offset as usize, index_len as usize);

    let mut pos = index_offset;
    let end = index_offset + index_len;
    let mut next_block = HEADER_LEN as u64;
    let mut entries = 0u64;
    let truncated = || Error::fpk("truncated index entry");
    while pos < end {
        if pos + 4 > end {
            return Err(truncated());
        }
        let key_len = u32_at(data, pos) as usize;
        pos += 4;
        if pos + key_len + 16 > end {
            return Err(truncated());
        }
        pos += key_len;
        let offset = u64_at(data, pos);
        let comp_len = u64::from(u32_at(data, pos + 8));
        let raw_len = u64::from(u32_at(data, pos + 12));
        pos += 16;
        if u128::from(offset) + u128::from(comp_len) > index_offset as u128 {
            return Err(Error::fpk("block outside payload"));
        }
        if offset != next_block {
            return Err(Error::fpk("blocks are not contiguous"));
        }
        if !within_expansion(comp_len, raw_len) {
            return Err(Error::fpk("block expands beyond the format's ratio"));
        }
        next_block = offset + comp_len;
        entries += 1;
    }
    if next_block != index_offset as u64 {
        return Err(Error::fpk("blocks do not fill the payload"));
    }
    if entries != block_count {
        return Err(Error::fpk(format!(
            "header claims {block_count} blocks, index has {entries}"
        )));
    }
    if sha256_hex(&data[HEADER_LEN..index_offset]) != payload_sha256 {
        return Err(Error::fpk("payload does not match its sha256"));
    }
    if data.len() >= HASH_TRAILER_LEN {
        check_hash_index(data, end)?;
    }

    Ok(Info {
        file_bytes: data.len() as u64,
        file_sha256: sha256_hex(data),
        kind,
        codec,
        record_count,
        block_count,
        index_offset,
        index_len,
        payload_sha256,
    })
}

fn check_hash_index(data: &[u8], chunks_start: usize) -> Result<()> {
    let trailer = data.len() - HASH_TRAILER_LEN;
    if &data[trailer..trailer + 4] != HASH_INDEX_MAGIC {
        return Ok(());
    }
    let version = u16_at(data, trailer + 4);
    if version != 2 {
        return Err(Error::fpk(format!("unknown hash index version {version}")));
    }
    let directory_offset = u64_at(data, trailer + 16);
    if directory_offset > trailer as u64 {
        return Err(Error::fpk("hash directory out of range"));
    }
    let directory_offset = directory_offset as usize;
    if chunks_start > directory_offset {
        return Err(Error::fpk("hash chunks overlap the block index"));
    }
    let directory = &data[directory_offset..trailer];
    if directory.len() % HASH_DIR_LEN != 0 {
        return Err(Error::fpk("hash directory is not a multiple of 24 bytes"));
    }
    let mut next_chunk = chunks_start as u128;
    for entry in directory.chunks(HASH_DIR_LEN) {
        let offset = u64_at(entry, 8);
        let comp_len = u64::from(u32_at(entry, 16));
        let count = u64::from(u32_at(entry, 20));
        if u128::from(offset) != next_chunk {
            return Err(Error::fpk("hash index chunks are not contiguous"));
        }
        if !within_expansion(comp_len, count * HASH_ENTRY_LEN) {
            return Err(Error::fpk(
                "hash index chunk expands beyond the format's ratio",
            ));
        }
        next_chunk = u128::from(offset) + u128::from(comp_len);
    }
    if next_chunk != directory_offset as u128 {
        return Err(Error::fpk("hash index chunks do not fill their region"));
    }
    if sha256_hex(&data[chunks_start..directory_offset]) != hex(&data[trailer + 24..]) {
        return Err(Error::fpk("hash index does not match its sha256"));
    }
    Ok(())
}

pub fn inspect(path: &Path) -> Result<Info> {
    inspect_bytes(&read_bytes(path)?)
}

/// Decompresses one zlib stream; bytes after its end are ignored.
pub(crate) fn decompress(input: &[u8]) -> std::result::Result<Vec<u8>, String> {
    let mut inflate = Inflate::new(true, 15);
    let mut output = Vec::new();
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let consumed = inflate.total_in() as usize;
        let before = inflate.total_out();
        let status = inflate.decompress(&input[consumed..], &mut buffer, InflateFlush::NoFlush);
        let written = (inflate.total_out() - before) as usize;
        output.extend_from_slice(&buffer[..written]);
        match status {
            Ok(Status::StreamEnd) => return Ok(output),
            Ok(_) if written > 0 || inflate.total_in() as usize > consumed => {}
            Ok(_) => {
                return Err(
                    "Error -5 while decompressing data: incomplete or truncated stream".to_owned(),
                )
            }
            Err(InflateError::NeedDict { .. }) => {
                return Err("Error 2 while decompressing data".to_owned())
            }
            Err(error) => {
                let message = inflate.error_message().unwrap_or("invalid input data");
                return Err(format!(
                    "Error {} while decompressing data: {message}",
                    match error {
                        InflateError::StreamError => -2,
                        InflateError::MemError => -4,
                        _ => -3,
                    }
                ));
            }
        }
    }
}

/// Decodes a zlib+row pack and returns its records in payload order.
pub fn read_zlib_row_records(data: &[u8]) -> Result<Vec<String>> {
    let info = inspect_bytes(data)?;
    if info.codec & 0xff != COMPRESS_ZLIB {
        return Err(Error::fpk(format!(
            "cannot decode codec {}; only zlib is supported",
            info.codec & 0xff
        )));
    }
    if info.codec & 0xff00 != LAYOUT_ROW {
        return Err(Error::fpk(format!(
            "cannot decode layout {}; only row is supported",
            info.codec & 0xff00
        )));
    }
    let mut records = Vec::new();
    let mut pos = info.index_offset;
    let end = info.index_offset + info.index_len;
    while pos < end {
        pos += 4 + u32_at(data, pos) as usize;
        let offset = u64_at(data, pos) as usize;
        let comp_len = u32_at(data, pos + 8) as usize;
        let raw_len = u32_at(data, pos + 12) as usize;
        pos += 16;
        let raw = decompress(&data[offset..offset + comp_len]).map_err(|error| {
            Error::fpk(format!("block at {offset} failed to decompress: {error}"))
        })?;
        if raw.len() != raw_len {
            return Err(Error::fpk(format!(
                "block at {offset} decoded to {} bytes, header says {raw_len}",
                raw.len()
            )));
        }
        records.extend(split_lines(decode(&raw)?).into_iter().map(str::to_owned));
    }
    if records.len() as u64 != info.record_count {
        return Err(Error::fpk(format!(
            "decoded {} records, header says {}",
            records.len(),
            info.record_count
        )));
    }
    Ok(records)
}

/// The first `|`-separated field of a record, its sort and index key.
pub fn key_of(record: &str) -> &str {
    record.split('|').next().unwrap_or(record)
}

/// The zlib stream of `raw` at level 9, as the committed packs hold it.
#[must_use]
pub fn compress(raw: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    encoder
        .write_all(raw)
        .and_then(|()| encoder.finish())
        .expect("writing into a Vec cannot fail")
}

/// Packs records into a zlib+row table, sorted by key, in independent blocks.
pub fn pack_records(records: &[String], kind: u16) -> Vec<u8> {
    let mut sorted: Vec<&str> = records.iter().map(String::as_str).collect();
    sorted.sort_by_key(|record| key_of(record));

    let mut groups: Vec<Vec<&str>> = Vec::new();
    let mut current: Vec<&str> = Vec::new();
    let mut size = 0;
    let mut last_key = None;
    for &record in &sorted {
        let key = key_of(record);
        let continues_run = !current.is_empty() && Some(key) == last_key;
        if size + record.len() + 1 > BLOCK_TARGET && !current.is_empty() && !continues_run {
            groups.push(std::mem::take(&mut current));
            size = 0;
        }
        current.push(record);
        last_key = Some(key);
        size += record.len() + 1;
    }
    if !current.is_empty() {
        groups.push(current);
    }

    let mut payload = Vec::new();
    let mut index = Vec::new();
    for group in &groups {
        let raw: String = group.iter().flat_map(|record| [record, "\n"]).collect();
        let compressed = compress(raw.as_bytes());
        let first_key = key_of(group[0]).as_bytes();
        index.extend((first_key.len() as u32).to_le_bytes());
        index.extend(first_key);
        index.extend(((HEADER_LEN + payload.len()) as u64).to_le_bytes());
        index.extend((compressed.len() as u32).to_le_bytes());
        index.extend((raw.len() as u32).to_le_bytes());
        payload.extend(compressed);
    }

    let mut out = MAGIC.to_vec();
    out.extend(kind.to_le_bytes());
    out.extend(CODEC_ZLIB_ROW.to_le_bytes());
    out.extend((sorted.len() as u64).to_le_bytes());
    out.extend((groups.len() as u64).to_le_bytes());
    out.extend(((HEADER_LEN + payload.len()) as u64).to_le_bytes());
    out.extend((index.len() as u64).to_le_bytes());
    out.extend(Sha256::digest(&payload));
    out.extend(payload);
    out.extend(index);
    out
}
