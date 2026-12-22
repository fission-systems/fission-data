//! FPK3 writer (FKB-PERF-04): determinism, compressor pinning and the
//! container invariants a writer must establish, checked on the committed
//! zlib generation.
#![cfg(feature = "writer")]

use std::path::PathBuf;

use fission_kb::fpk3::deep::{check_equivalence, validate_deep, Limits};
use fission_kb::fpk3::writer::{
    write_generation, ImageBuilder, ImageSource, PreparedRecord, ScratchSpace, ShardSource,
    WriteError, WriterOptions, COMPRESSOR_VERSION,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn repository_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn zlib_generation() -> PathBuf {
    repository_root().join("datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0")
}

fn small_pages() -> WriterOptions {
    WriterOptions {
        page_size: 4096,
        cold_block_target: 16_384,
        payload_block_target: 16_384,
    }
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

/// `(segment_type, offset, stored_len)` of every directory entry.
fn directory(image: &[u8]) -> Vec<(u16, usize, usize)> {
    let count = u32_at(image, 12) as usize;
    (0..count)
        .map(|index| {
            let entry = 128 + 64 * index;
            (
                u16::from_le_bytes([image[entry], image[entry + 1]]),
                u64_at(image, entry + 8) as usize,
                u64_at(image, entry + 16) as usize,
            )
        })
        .collect()
}

fn meta(image: &[u8]) -> Value {
    let (_, offset, len) = directory(image)
        .into_iter()
        .find(|(segment_type, _, _)| *segment_type == 1)
        .unwrap();
    serde_json::from_slice(&image[offset..offset + len]).unwrap()
}

#[test]
fn writing_the_same_generation_twice_gives_identical_bytes() {
    let first = write_generation(&zlib_generation(), &small_pages()).unwrap();
    let second = write_generation(&zlib_generation(), &small_pages()).unwrap();
    assert_eq!(first.root_sha256, second.root_sha256);
    assert!(
        first.bytes == second.bytes,
        "writer output is not deterministic"
    );
    let header_digest: [u8; 32] = Sha256::digest(&first.bytes[..128]).into();
    assert_eq!(first.root_sha256, header_digest);
}

#[test]
fn page_size_changes_layout_but_not_meta_content() {
    let small = write_generation(&zlib_generation(), &small_pages()).unwrap();
    let large = write_generation(
        &zlib_generation(),
        &WriterOptions {
            page_size: 65_536,
            cold_block_target: 16_384,
            payload_block_target: 16_384,
        },
    )
    .unwrap();
    for image in [&small.bytes, &large.bytes] {
        let page_size = u32_at(image, 16) as usize;
        assert_eq!(image.len() % page_size, 0);
        assert_eq!(u64_at(image, 24) as usize, image.len());
        for (_, offset, _) in directory(image) {
            assert_eq!(offset % page_size, 0, "segments start on page boundaries");
        }
    }
    let mut small_meta = meta(&small.bytes);
    let mut large_meta = meta(&large.bytes);
    assert_eq!(small_meta["writer"]["page_size"], 4096);
    small_meta["writer"]["page_size"] = Value::Null;
    large_meta["writer"]["page_size"] = Value::Null;
    assert_eq!(small_meta, large_meta);
}

#[test]
fn meta_binds_the_source_generation() {
    let image = write_generation(&zlib_generation(), &small_pages()).unwrap();
    let meta = meta(&image.bytes);
    let manifest_bytes = std::fs::read(zlib_generation().join("generation.json")).unwrap();
    let manifest: Value = serde_json::from_slice(&manifest_bytes).unwrap();
    let source = &meta["source"];
    assert_eq!(
        source["generation_manifest_sha256"],
        fission_kb::canonical::sha256_hex(&manifest_bytes)
    );
    assert_eq!(
        source["entity_index_sha256"],
        manifest["entity_index_sha256"]
    );
    assert_eq!(source["alias_index_sha256"], manifest["alias_index_sha256"]);
    assert_eq!(source["shards"].as_array().unwrap().len(), 3);
    assert_eq!(meta["counts"]["entities"], 1764);
    assert_eq!(meta["counts"]["function_impls"], 419);
    assert_eq!(u64_at(&image.bytes, 32), 1764);
    let keys: Vec<&str> = meta
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        [
            "counts",
            "enums",
            "generation_id",
            "indexes",
            "schema",
            "source",
            "writer"
        ]
    );
}

#[test]
fn recorded_compressor_version_matches_the_manifest_pin() {
    let manifest =
        std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"))
            .unwrap();
    let pin = manifest
        .lines()
        .find(|line| line.starts_with("miniz_oxide = "))
        .expect("miniz_oxide is a direct dependency");
    assert!(
        pin.contains(&format!("version = \"={COMPRESSOR_VERSION}\"")),
        "pin miniz_oxide to exactly COMPRESSOR_VERSION in Cargo.toml: {pin}"
    );
}

#[test]
fn invalid_page_sizes_are_rejected_before_any_work() {
    for page_size in [0, 1000, 2048, 2 * 1_048_576] {
        let options = WriterOptions {
            page_size,
            cold_block_target: 4096,
            payload_block_target: 4096,
        };
        assert!(write_generation(&zlib_generation(), &options).is_err());
    }
}

/// The writer and the `Deep` validator are independent implementations of
/// the spec; each must accept what the other produces and checks.
#[test]
fn deep_validation_and_equivalence_accept_writer_output() {
    for options in [
        small_pages(),
        WriterOptions {
            page_size: 65_536,
            cold_block_target: 65_536,
            payload_block_target: 65_536,
        },
    ] {
        let image = write_generation(&zlib_generation(), &options).unwrap();
        let deep = validate_deep(&image.bytes, &Limits::default()).unwrap();
        assert_eq!(deep.root_sha256, image.root_sha256);
        assert_eq!(deep.entity_count, 1764);
        let report = check_equivalence(&image.bytes, &zlib_generation()).unwrap();
        assert_eq!(report.entities_checked, 1764);
        assert_eq!(report.aliases_checked, 984);
        assert_eq!(report.shards_verified, 3);
    }
}

/// The committed generation without its verification: what a caller of
/// [`ImageBuilder`] supplies.
fn source() -> (ImageSource, Vec<String>, Vec<[String; 3]>) {
    let read = |name: &str| std::fs::read_to_string(zlib_generation().join(name)).unwrap();
    let manifest_text = read("generation.json");
    let manifest: Value = serde_json::from_str(&manifest_text).unwrap();
    let text = |value: &Value| value.as_str().unwrap().to_owned();
    let source = ImageSource {
        generation_id: text(&manifest["generation_id"]),
        generation_manifest_sha256: fission_kb::canonical::sha256_hex(manifest_text.as_bytes()),
        entity_index_sha256: text(&manifest["entity_index_sha256"]),
        alias_index_sha256: text(&manifest["alias_index_sha256"]),
        shards: manifest["shards"]
            .as_array()
            .unwrap()
            .iter()
            .map(|shard| ShardSource {
                dataset_id: text(&shard["dataset_id"]),
                manifest_sha256: text(&shard["manifest_sha256"]),
                locator: shard["locator"].clone(),
            })
            .collect(),
    };
    let lines = |name: &str| -> Vec<String> { read(name).lines().map(str::to_owned).collect() };
    let aliases = lines("generation-aliases.jsonl")
        .iter()
        .map(|line| {
            let alias: Value = serde_json::from_str(line).unwrap();
            ["dataset_id", "legacy_id", "target_ref"].map(|key| text(&alias[key]))
        })
        .collect();
    (source, lines("generation-entities.jsonl"), aliases)
}

fn prepared(line: &str) -> PreparedRecord {
    PreparedRecord::new(&serde_json::from_str(line).unwrap(), line).unwrap()
}

#[test]
fn input_order_and_scratch_space_do_not_change_the_image() {
    let expected = write_generation(&zlib_generation(), &small_pages()).unwrap();
    let (mut source, mut lines, mut aliases) = source();
    source.shards.reverse();
    lines.reverse();
    aliases.reverse();

    let directory = std::env::temp_dir().join(format!("fpk3-writer-test-{}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    let mut file = std::fs::File::create(directory.join("image.fpk3")).unwrap();
    let mut builder =
        ImageBuilder::new(&small_pages(), &ScratchSpace::Directory(directory.clone())).unwrap();
    for [dataset_id, legacy_id, target] in &aliases {
        builder.alias(dataset_id, legacy_id, target).unwrap();
    }
    for line in &lines {
        builder.add(prepared(line)).unwrap();
    }
    let root = builder.finish(&source, &mut file).unwrap();

    let written = std::fs::read(directory.join("image.fpk3")).unwrap();
    let left_over = std::fs::read_dir(&directory).unwrap().count();
    std::fs::remove_dir_all(&directory).unwrap();
    assert_eq!(root, expected.root_sha256);
    assert!(written == expected.bytes, "the images differ");
    assert_eq!(left_over, 1, "scratch files are removed");
}

#[test]
fn a_builder_rejects_records_that_do_not_fit_together() {
    let (source, lines, _) = source();
    let build = |lines: &[&str], alias: Option<[&str; 3]>| {
        let mut builder = ImageBuilder::new(&small_pages(), &ScratchSpace::Memory).unwrap();
        for line in lines {
            builder.add(prepared(line)).unwrap();
        }
        if let Some([dataset_id, legacy_id, target]) = alias {
            builder.alias(dataset_id, legacy_id, target).unwrap();
        }
        builder.finish(&source, &mut std::io::Cursor::new(Vec::new()))
    };
    let message = |result: Result<[u8; 32], WriteError>| result.unwrap_err().to_string();
    let find = |kind: &str| {
        lines
            .iter()
            .find(|line| line.contains(&format!("\"record_kind\":\"{kind}\"")))
            .unwrap()
            .as_str()
    };
    let evidence_free = find("package");
    let dataset = source.shards[0].dataset_id.as_str();

    assert!(message(build(&[evidence_free, evidence_free], None)).contains("not unique"));
    // An implementation applies to a build, which is missing here.
    assert!(message(build(&[find("implementation")], None)).contains("build_ref build:"));
    assert!(
        message(build(&[evidence_free], Some([dataset, "old", "gone"])))
            .contains("alias target gone")
    );
    assert!(
        message(build(&[evidence_free], Some(["elsewhere", "old", "gone"])))
            .contains("is not in DATASETS")
    );
}

/// Two functions with the same masked code have the same bytes outside the
/// mask, so samples that differ mean that a record is wrong.
#[test]
fn equal_code_with_different_samples_is_rejected() {
    let (source, mut lines, aliases) = source();
    let mut seen = std::collections::HashSet::new();
    let line = lines
        .iter_mut()
        .find(|line| {
            let record: Value = serde_json::from_str(line).unwrap();
            let digest = &record["payload"]["normalized_code_sha256"];
            digest.is_string() && !seen.insert(digest.to_string())
        })
        .expect("two builds share a function");
    let mut record: Value = serde_json::from_str(line).unwrap();
    record["payload"]["normalized_code_sample"] = "0123456789abcdef".into();
    *line = fission_kb::canonical::canonical_json(&record).unwrap();

    let mut builder = ImageBuilder::new(&small_pages(), &ScratchSpace::Memory).unwrap();
    for line in &lines {
        builder.add(prepared(line)).unwrap();
    }
    for [dataset_id, legacy_id, target] in &aliases {
        builder.alias(dataset_id, legacy_id, target).unwrap();
    }
    let result = builder.finish(&source, &mut std::io::Cursor::new(Vec::new()));
    let message = result.unwrap_err().to_string();
    assert!(message.contains("normalized_code_sample"), "{message}");
}

#[test]
fn a_prepared_record_needs_its_canonical_line() {
    let (_, lines, _) = source();
    let record: Value = serde_json::from_str(&lines[0]).unwrap();
    let pretty = serde_json::to_string_pretty(&record).unwrap();
    assert!(PreparedRecord::new(&record, &pretty).is_err());
}
