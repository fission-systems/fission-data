use std::collections::BTreeSet;
use std::path::PathBuf;

use fission_kb::canonical::parse_canonical_json;
use fission_kb::fpk2::{Fpk2Reader, IndexKey};
use fission_kb::generation::GenerationReader;
use fission_kb::target::{ConsumerContext, TargetContext};
use fission_kb::trust::resolve_trust;
use serde_json::Value;

fn repository_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn version_root() -> PathBuf {
    repository_root().join("datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0")
}

fn tables() -> Vec<(&'static str, u16)> {
    vec![
        ("functions", 20),
        ("types", 21),
        ("semantics", 22),
        ("symbols", 23),
        ("libraries", 24),
        ("compilers", 25),
        ("provenance", 26),
        ("runtime", 27),
        ("patterns", 28),
        ("compatibility", 29),
    ]
}

#[test]
fn all_thirty_python_fpk2_tables_decode_and_match_jsonl() {
    let mut table_count = 0;
    for opt in ["O0", "O2", "Os"] {
        let directory = version_root().join(opt);
        for (name, kind) in tables() {
            let fpk_bytes = std::fs::read(directory.join(format!("{name}.fpk"))).unwrap();
            let mut reader = Fpk2Reader::open(&fpk_bytes)
                .unwrap_or_else(|error| panic!("{opt}/{name}: {error}"));
            assert_eq!(reader.info().kind, kind, "{opt}/{name}");
            assert_eq!(reader.info().file_bytes, fpk_bytes.len());
            reader
                .validate_deep()
                .unwrap_or_else(|error| panic!("{opt}/{name} deep: {error}"));
            let rows = reader.collect_rows().unwrap();
            let jsonl = std::fs::read_to_string(directory.join(format!("{name}.jsonl"))).unwrap();
            let lines: Vec<String> = jsonl.lines().map(str::to_owned).collect();
            assert_eq!(rows, lines, "{opt}/{name}");
            assert_eq!(rows.len() as u64, reader.info().record_count);
            table_count += 1;
        }
    }
    assert_eq!(table_count, 30);
}

#[test]
fn named_index_lookup_and_bounded_cache_on_real_tables() {
    let functions_path = version_root().join("O2/functions.fpk");
    let data = std::fs::read(&functions_path).unwrap();
    let jsonl = std::fs::read_to_string(version_root().join("O2/functions.jsonl")).unwrap();
    let rows: Vec<&str> = jsonl.lines().collect();

    let mut reader = Fpk2Reader::open(&data).unwrap();
    assert_eq!(reader.loaded_indexes(), 0);
    assert_eq!(reader.loaded_row_blocks(), 0);
    let first: Value = parse_canonical_json(rows[0].as_bytes()).unwrap();
    let first_id = first["entity_id"].as_str().unwrap();
    let found = reader.lookup("primary", IndexKey::Utf8(first_id)).unwrap();
    assert_eq!(found, vec![rows[0].to_owned()]);
    assert_eq!(reader.loaded_indexes(), 1);
    assert!(reader.loaded_row_blocks() >= 1);
    // Repeated lookup uses the cache.
    let row_blocks_after_first = reader.loaded_row_blocks();
    assert_eq!(
        reader.lookup("primary", IndexKey::Utf8(first_id)).unwrap(),
        vec![rows[0].to_owned()]
    );
    assert_eq!(reader.loaded_row_blocks(), row_blocks_after_first);
    assert_eq!(
        reader.index_entry_count("primary").unwrap(),
        rows.len() as u64
    );
    assert!(reader.index_is_unique("primary").unwrap());
    assert!(reader
        .lookup("primary", IndexKey::Sha256Hex(&"0".repeat(64)))
        .is_err());
    assert!(reader.lookup("missing", IndexKey::Utf8("x")).is_err());

    // Byte-sized cache budget evicts every block/index after lookup.
    let mut tiny = Fpk2Reader::open_with_cache(&data, 1).unwrap();
    let found = tiny.lookup("primary", IndexKey::Utf8(first_id)).unwrap();
    assert_eq!(found, vec![rows[0].to_owned()]);
    assert_eq!(tiny.cache_bytes(), 0);
    let second: Value = parse_canonical_json(rows[1].as_bytes()).unwrap();
    let second_id = second["entity_id"].as_str().unwrap();
    assert_eq!(
        tiny.lookup("primary", IndexKey::Utf8(second_id)).unwrap(),
        vec![rows[1].to_owned()]
    );
    assert_eq!(tiny.loaded_indexes(), 2);
    assert_eq!(tiny.cache_bytes(), 0);
}

#[test]
fn semantic_fact_and_trust_scope_indexes_use_real_data() {
    let directory = version_root().join("O2");
    let data = std::fs::read(directory.join("semantics.fpk")).unwrap();
    let jsonl = std::fs::read_to_string(directory.join("semantics.jsonl")).unwrap();
    let row_text = jsonl
        .lines()
        .find(|line| line.contains("\"facts\":[{"))
        .unwrap();
    let row: Value = parse_canonical_json(row_text.as_bytes()).unwrap();
    let entity_id = row["entity_id"].as_str().unwrap();
    let fact_id = row["payload"]["facts"][0]["id"].as_str().unwrap();
    let scope_id = row["trust"]["scopes"][0]["scope_id"].as_str().unwrap();
    let mut reader = Fpk2Reader::open(&data).unwrap();
    assert_eq!(
        reader.lookup("entity", IndexKey::Utf8(entity_id)).unwrap(),
        vec![row_text.to_owned()]
    );
    assert_eq!(
        reader.lookup("fact", IndexKey::Utf8(fact_id)).unwrap(),
        vec![row_text.to_owned()]
    );
    assert!(!reader
        .lookup("trust_scope", IndexKey::Utf8(scope_id))
        .unwrap()
        .is_empty());
}

#[test]
fn corrupt_and_truncated_fpk2_files_are_rejected() {
    let data = std::fs::read(version_root().join("O2/libraries.fpk")).unwrap();
    assert!(Fpk2Reader::open(&data[..data.len() - 1]).is_err());
    let mut bad_magic = data.clone();
    bad_magic[0] = b'X';
    assert!(Fpk2Reader::open(&bad_magic).is_err());
    let mut bad_reserved = data.clone();
    bad_reserved[48] = 1;
    assert!(Fpk2Reader::open(&bad_reserved).is_err());
    let mut bad_flags = data.clone();
    bad_flags[10] = 1;
    assert!(Fpk2Reader::open(&bad_flags).is_err());
    // Flip a byte inside the first section; stored digest must reject it.
    let section_count = u32::from_le_bytes(bad_magic[24..28].try_into().unwrap()) as usize;
    assert!(section_count > 0);
    let first_offset = u64::from_le_bytes(data[64 + 40..64 + 48].try_into().unwrap()) as usize;
    let mut tampered = data.clone();
    tampered[first_offset + 2] ^= 0xff;
    assert!(Fpk2Reader::open(&tampered).is_err());
    // A stored-length mismatch with valid header is also rejected.
    let mut bad_size = data.clone();
    bad_size.truncate(data.len() / 2);
    assert!(Fpk2Reader::open(&bad_size).is_err());
}

#[test]
fn generation_manifest_entities_aliases_and_trust_projections() {
    let root = version_root();
    let generation = GenerationReader::load(&root).unwrap();
    let manifest = generation.manifest();
    assert_eq!(manifest.schema, "fission-kb/generation/1");
    assert_eq!(
        manifest.generation_id,
        "phase1/zlib/1.3.1/linux-x86_64-gcc-13.3.0"
    );
    assert_eq!(
        manifest.projection_schema,
        "fission-kb/shared-entity-projection/1"
    );
    assert_eq!(manifest.shards.len(), 3);
    let datasets: Vec<&str> = manifest
        .shards
        .iter()
        .map(|shard| shard.dataset_id.as_str())
        .collect();
    assert!(datasets
        .iter()
        .all(|id| id.ends_with("/O0") || id.ends_with("/O2") || id.ends_with("/Os")));
    assert_eq!(manifest.files.entities.record_count, 1763);
    assert_eq!(manifest.files.aliases.record_count, 984);
    assert_eq!(generation.entities().count(), 1763);
    let locator = generation.shard_locator(datasets[0]).unwrap();
    assert_eq!(locator.kind, "sibling_directory");

    let library = generation.entity("library:native:zlib:1.3.1").unwrap();
    assert_eq!(library["sharing"], "shared");
    assert_eq!(library["projection"]["is_new_claim"], false);
    assert_eq!(library["projection"]["claims"].as_array().unwrap().len(), 3);
    assert!(library.get("claim_sha256").is_none());

    // Composite alias resolution requires dataset_id and differs per build.
    let legacy = "function:zlib:1.3.1:linux-x86_64:adler32.o:adler32";
    let mapping = generation.alias_index().get(legacy).unwrap();
    assert_eq!(mapping.len(), 3);
    let targets: BTreeSet<&str> = mapping.values().map(String::as_str).collect();
    assert_eq!(targets.len(), 3);
    for dataset_id in datasets.iter().copied() {
        let target = generation.resolve_legacy_alias(legacy, dataset_id).unwrap();
        assert_eq!(target, mapping[dataset_id]);
        let entity = generation.entity(target).unwrap();
        assert_eq!(entity["sharing"], "build_scoped");
        assert!(entity["projection"].is_null());
        assert_eq!(entity["dataset_ids"], serde_json::json!([dataset_id]));
    }
    assert!(generation.resolve_legacy_alias(legacy, "").is_err());
    assert!(generation.resolve_legacy_alias(legacy, "unknown").is_err());
    assert!(generation
        .resolve_legacy_alias("function:missing", datasets[0])
        .is_err());
    assert!(generation.shared_legacy_ids().contains(legacy));

    // Target context resolver and trust policy on the reconciled library entity.
    let target_value = &library["applicability_scopes"][0]["targets"][0];
    let target = TargetContext::from_value(target_value).unwrap();
    let context = ConsumerContext::new("c", target.clone());
    let decision = resolve_trust(library, &context).unwrap();
    assert_eq!(decision.verification, "unverified");
    assert_eq!(decision.consumer_policy, "blocked");
    assert!(decision.scope_id.is_some());
    let invalid_target = serde_json::json!({
        "architecture": "x86_64",
        "os": "linux",
        "binary_format": "elf",
        "endianness": "little",
        "pointer_width": 64,
        "data_model": "ILP32",
        "abi_ref": "abi:sysv-amd64"
    });
    assert!(TargetContext::from_value(&invalid_target).is_err());
    let mut other_target = target;
    other_target.architecture = "aarch64".into();
    let unmatched = resolve_trust(library, &ConsumerContext::new("c", other_target)).unwrap();
    assert_eq!(unmatched.consumer_policy, "blocked");
    assert_eq!(unmatched.reason.as_deref(), Some("unmatched"));
}

#[test]
fn generation_reader_rejects_corrupt_generation_files() {
    let temporary = std::env::temp_dir().join(format!(
        "fission-kb-rust-generation-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temporary);
    std::fs::create_dir_all(&temporary).unwrap();
    let root = version_root();
    for name in [
        "generation.json",
        "generation-entities.jsonl",
        "generation-aliases.jsonl",
    ] {
        std::fs::copy(root.join(name), temporary.join(name)).unwrap();
    }
    let entities_path = temporary.join("generation-entities.jsonl");
    let mut bytes = std::fs::read(&entities_path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    std::fs::write(&entities_path, bytes).unwrap();
    assert!(GenerationReader::load(&temporary).is_err());
    let _ = std::fs::remove_dir_all(&temporary);
}
