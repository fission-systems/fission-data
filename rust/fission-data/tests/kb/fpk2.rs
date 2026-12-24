//! The FPK2 writer, read back with the reader of `fission-kb`.

use std::collections::BTreeMap;

use fission_data::error::Result;
use fission_data::kb::common::sha256_hex;
use fission_data::kb::fpk2::{pack_fpk2, Cardinality, IndexSpec, IndexValue, KeyType, Record};
use fission_kb::fpk2::{Fpk2Reader, IndexKey, SECTION_INDEX, SECTION_ROW_DIRECTORY};
use sha2::{Digest, Sha256};

fn text(value: impl Into<String>) -> Vec<IndexValue> {
    vec![IndexValue::Text(value.into())]
}

fn record(row: impl Into<String>, indexes: &[(&str, Vec<IndexValue>)]) -> Record {
    Record {
        row: row.into(),
        indexes: indexes
            .iter()
            .map(|(name, values)| ((*name).to_owned(), values.clone()))
            .collect(),
    }
}

fn digest(text: &str) -> String {
    sha256_hex(text.as_bytes())
}

fn sample(count: usize) -> Vec<Record> {
    (0..count)
        .map(|i| {
            let row = format!(
                r#"{{"id":"f{i:02}","size":{},"blob":"{}"}}"#,
                100 + i,
                "x".repeat(200)
            );
            record(
                row,
                &[
                    ("primary", text(format!("f{i:02}"))),
                    ("code_sha256", text(digest(&format!("code-{}", i % 3)))),
                    ("size", text((100 + i).to_string())),
                    ("build_ref", text("build:zlib:1.3.1:O2")),
                ],
            )
        })
        .collect()
}

fn specs(list: &[(&str, KeyType, bool)]) -> BTreeMap<String, IndexSpec> {
    list.iter()
        .map(|&(name, key_type, unique)| {
            let spec = IndexSpec {
                key_type,
                unique,
                cardinality: None,
            };
            (name.to_owned(), spec)
        })
        .collect()
}

fn sample_specs() -> BTreeMap<String, IndexSpec> {
    specs(&[
        ("primary", KeyType::Utf8, true),
        ("code_sha256", KeyType::Sha256, false),
        ("size", KeyType::Utf8, true),
        ("build_ref", KeyType::Utf8, false),
    ])
}

fn pack(records: &[Record], block_target: u32) -> Result<Vec<u8>> {
    pack_fpk2(20, records, &sample_specs(), block_target)
}

fn packed() -> Vec<u8> {
    pack(&sample(8), 512).unwrap()
}

fn lookup(reader: &mut Fpk2Reader<'_>, index: &str, key: &str) -> Vec<String> {
    reader.lookup(index, IndexKey::Utf8(key)).unwrap()
}

/// The position of the directory entry of the first section of a type.
fn entry_of(data: &[u8], section_type: u16) -> usize {
    let count = u32::from_le_bytes(data[24..28].try_into().unwrap()) as usize;
    (0..count)
        .map(|i| 64 + i * 96)
        .find(|&at| data[at..at + 2] == section_type.to_le_bytes())
        .unwrap()
}

fn number(data: &[u8], at: usize) -> usize {
    usize::try_from(u64::from_le_bytes(data[at..at + 8].try_into().unwrap())).unwrap()
}

#[test]
fn a_table_round_trips_and_is_deterministic() {
    let records = sample(8);
    let data = pack(&records, 512).unwrap();
    assert!(data == pack(&records, 512).unwrap());
    assert!(data.starts_with(b"FPK2"));
    let mut reader = Fpk2Reader::open(&data).unwrap();
    reader.validate_deep().unwrap();
    assert_eq!(reader.info().kind, 20);
    assert_eq!(reader.info().record_count, 8);
    assert_eq!(
        reader.info().indexes,
        ["build_ref", "code_sha256", "primary", "size"]
    );
    assert_eq!(reader.info().index_count, 4);
    let rows: Vec<String> = records.into_iter().map(|record| record.row).collect();
    assert_eq!(reader.collect_rows().unwrap(), rows);
}

#[test]
fn a_duplicate_secondary_key_finds_its_rows_in_order() {
    let records = sample(8);
    let data = pack(&records, 512).unwrap();
    let mut reader = Fpk2Reader::open(&data).unwrap();
    let found = reader
        .lookup("code_sha256", IndexKey::Sha256Hex(&digest("code-0")))
        .unwrap();
    let expected: Vec<String> = records
        .into_iter()
        .step_by(3)
        .map(|record| record.row)
        .collect();
    assert_eq!(expected.len(), 3);
    assert_eq!(found, expected);
}

#[test]
fn a_unique_index_rejects_duplicates() {
    let mut records = sample(8);
    records[1].indexes.insert("primary".to_owned(), text("f00"));
    assert!(pack(&records, 4096).is_err());
}

#[test]
fn the_writer_enforces_a_declared_cardinality() {
    let spec = |cardinality| IndexSpec {
        key_type: KeyType::Utf8,
        unique: true,
        cardinality: Some(cardinality),
    };
    let specs = BTreeMap::from([
        ("multi".to_owned(), spec(Cardinality::ZeroOrMany)),
        ("required".to_owned(), spec(Cardinality::ExactlyOne)),
    ]);
    let two = vec![IndexValue::Text("k1".into()), IndexValue::Text("k2".into())];
    let records = [
        record("r0", &[("multi", two), ("required", text("p0"))]),
        record("r1", &[("required", text("p1"))]),
    ];
    let data = pack_fpk2(20, &records, &specs, 4096).unwrap();
    let mut reader = Fpk2Reader::open(&data).unwrap();
    assert_eq!(lookup(&mut reader, "multi", "k1"), ["r0"]);
    assert_eq!(lookup(&mut reader, "multi", "k2"), ["r0"]);
    assert!(lookup(&mut reader, "multi", "absent").is_empty());
    let missing = [record("r0", &[("multi", text("k1"))])];
    assert!(pack_fpk2(20, &missing, &specs, 4096).is_err());
}

#[test]
fn a_missing_key_finds_nothing_and_an_unknown_index_is_an_error() {
    let data = pack(&sample(8), 4096).unwrap();
    let mut reader = Fpk2Reader::open(&data).unwrap();
    assert!(lookup(&mut reader, "primary", "missing").is_empty());
    assert!(reader.lookup("unknown", IndexKey::Utf8("x")).is_err());
}

#[test]
fn a_point_lookup_loads_one_index_and_one_block() {
    let records = sample(12);
    let data = pack(&records, 300).unwrap();
    let mut reader = Fpk2Reader::open(&data).unwrap();
    assert_eq!(reader.loaded_indexes(), 0);
    assert_eq!(reader.loaded_row_blocks(), 0);
    for _ in 0..2 {
        assert_eq!(
            lookup(&mut reader, "primary", "f00"),
            [records[0].row.as_str()]
        );
        assert_eq!(reader.loaded_indexes(), 1);
        // A row is over 200 bytes, so each block holds one.
        assert_eq!(reader.loaded_row_blocks(), 1);
    }
}

#[test]
fn the_cache_stays_within_its_budget() {
    let records = sample(12);
    let data = pack(&records, 300).unwrap();
    let mut evicting = Fpk2Reader::open_with_cache(&data, 1).unwrap();
    for (i, record) in records.iter().enumerate().take(2) {
        let key = format!("f{i:02}");
        assert_eq!(
            lookup(&mut evicting, "primary", &key),
            [record.row.as_str()]
        );
    }
    assert_eq!(evicting.cache_budget_bytes(), 1);
    assert_eq!(evicting.cache_bytes(), 0);
    assert_eq!(evicting.loaded_row_blocks(), 2);

    let mut cached = Fpk2Reader::open(&data).unwrap();
    lookup(&mut cached, "primary", "f00");
    lookup(&mut cached, "primary", "f00");
    assert_eq!(cached.loaded_indexes(), 1);
    assert_eq!(cached.loaded_row_blocks(), 1);
    assert!(cached.cache_bytes() > 0);
    assert!(cached.cache_bytes() <= cached.cache_budget_bytes());
}

#[test]
fn bytes_and_sha256_keys() {
    let records = [
        record(
            "r1",
            &[
                ("raw", vec![IndexValue::Bytes(vec![0, 1])]),
                ("hash", text(digest("a"))),
            ],
        ),
        record(
            "r2",
            &[
                ("raw", vec![IndexValue::Bytes(vec![0xff])]),
                ("hash", text(digest("b"))),
            ],
        ),
    ];
    let specs = specs(&[
        ("raw", KeyType::Bytes, true),
        ("hash", KeyType::Sha256, true),
    ]);
    let data = pack_fpk2(23, &records, &specs, 4096).unwrap();
    let mut reader = Fpk2Reader::open(&data).unwrap();
    let by_bytes = reader.lookup("raw", IndexKey::Bytes(&[0xff])).unwrap();
    assert_eq!(by_bytes, ["r2"]);
    let by_hash = reader
        .lookup("hash", IndexKey::Sha256Hex(&digest("a")))
        .unwrap();
    assert_eq!(by_hash, ["r1"]);
}

#[test]
fn the_writer_rejects_invalid_input() {
    assert!(pack(&[], 4096).is_err());
    let mut broken = sample(1);
    broken[0].row = "line\nbreak".into();
    assert!(pack(&broken, 4096).is_err());
    let mut undeclared = sample(1);
    undeclared[0]
        .indexes
        .insert("undeclared".to_owned(), text("x"));
    assert!(pack(&undeclared, 4096).is_err());
    let primary_only = specs(&[("primary", KeyType::Utf8, false)]);
    assert!(pack_fpk2(20, &sample(1), &primary_only, 4096).is_err());
}

#[test]
fn truncation_and_a_bad_magic_are_rejected() {
    let data = packed();
    assert!(Fpk2Reader::open(&data[..data.len() - 1]).is_err());
    let other = [b"FPK1".as_slice(), &data[4..]].concat();
    assert!(Fpk2Reader::open(&other).is_err());
    assert!(Fpk2Reader::open(b"").is_err());
}

#[test]
fn a_changed_section_is_detected() {
    let mut data = packed();
    let first = number(&data, 64 + 40);
    let count = u32::from_le_bytes(data[24..28].try_into().unwrap()) as usize;
    assert!(first >= 64 + count * 96);
    data[first + 5] ^= 0xff;
    assert!(Fpk2Reader::open(&data).is_err());
}

#[test]
fn reserved_bytes_and_flags_are_rejected() {
    for at in [48, 10] {
        let mut data = packed();
        data[at] = 1;
        assert!(Fpk2Reader::open(&data).is_err(), "byte {at}");
    }
}

#[test]
fn trailing_padding_must_be_zero() {
    let mut data = packed();
    data.extend([0; 8]);
    let size = u64::try_from(data.len()).unwrap();
    data[40..48].copy_from_slice(&size.to_le_bytes());
    assert!(Fpk2Reader::open(&data).is_ok());
    *data.last_mut().unwrap() = 1;
    assert!(Fpk2Reader::open(&data).is_err());
}

#[test]
fn section_alignment_padding_must_be_zero() {
    let data = packed();
    let count = u32::from_le_bytes(data[24..28].try_into().unwrap()) as usize;
    let mut ends: Vec<usize> = (0..count)
        .map(|i| 64 + i * 96)
        .map(|entry| number(&data, entry + 40) + number(&data, entry + 48))
        .collect();
    ends.sort_unstable();
    let (last, earlier) = ends.split_last().unwrap();
    // A section in the middle and the last one, each followed by padding.
    let middle = earlier.iter().find(|end| *end % 8 != 0).unwrap();
    assert_ne!(last % 8, 0);
    for end in [middle, last] {
        for at in *end..end.next_multiple_of(8) {
            let mut changed = data.clone();
            changed[at] = 1;
            let error = Fpk2Reader::open(&changed).err().map(|e| e.to_string());
            assert_eq!(
                error.as_deref(),
                Some("non-zero section padding"),
                "byte {at}"
            );
        }
    }
}

#[test]
fn a_corrupt_stream_with_a_matching_digest_fails_deep_validation() {
    let mut data = packed();
    let entry = entry_of(&data, SECTION_INDEX);
    let offset = number(&data, entry + 40);
    let length = number(&data, entry + 48);
    data[offset..offset + length].fill(0);
    let digest = Sha256::digest(&data[offset..offset + length]);
    data[entry + 64..entry + 96].copy_from_slice(&digest);
    let failed = Fpk2Reader::open(&data).and_then(|mut reader| reader.validate_deep());
    assert!(failed.is_err());
}

#[test]
fn nothing_follows_the_stream_of_a_compressed_section() {
    let data = packed();
    let count = u32::from_le_bytes(data[24..28].try_into().unwrap()) as usize;
    // The last section is an index, with room for a byte before the file ends.
    let (entry, end) = (0..count)
        .map(|i| 64 + i * 96)
        .map(|entry| (entry, number(&data, entry + 40) + number(&data, entry + 48)))
        .max_by_key(|(_, end)| *end)
        .unwrap();
    assert_ne!(end % 8, 0);
    let mut changed = data.clone();
    changed[end] = 0x5a;
    let offset = number(&data, entry + 40);
    let stored = end + 1 - offset;
    changed[entry + 48..entry + 56].copy_from_slice(&(stored as u64).to_le_bytes());
    let digest = Sha256::digest(&changed[offset..=end]);
    changed[entry + 64..entry + 96].copy_from_slice(&digest);
    let mut reader = Fpk2Reader::open(&changed).unwrap();
    let error = reader.validate_deep().unwrap_err().to_string();
    assert!(
        error.ends_with("has bytes after its zlib stream"),
        "{error}"
    );
}

#[test]
fn the_row_directory_is_required() {
    let mut data = packed();
    let entry = entry_of(&data, SECTION_ROW_DIRECTORY);
    data[entry..entry + 2].copy_from_slice(&99_u16.to_le_bytes());
    assert!(Fpk2Reader::open(&data).is_err());
}
