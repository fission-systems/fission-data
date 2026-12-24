//! Synthetic generations for the read-path benchmarks.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use fission_data::kb::scale::{build_scale_generation, Options};
use fission_data::kb::zlib::VARIANTS;
use fission_data::value::Value;
use fission_kb::synthetic;

use crate::support::{member, repository_root, rows, text, value, version_root};

/// Four replicas of the 419 committed implementations.
const IMPLEMENTATIONS: i64 = 4 * 419;
const SEED: i64 = 7;

fn build(out: &Path, validate: bool) -> Vec<String> {
    let mut options = Options::new(&repository_root(), IMPLEMENTATIONS);
    options.seed = SEED;
    options.out = Some(out.to_path_buf());
    options.jobs = 2;
    options.replicas_per_chunk = Some(1);
    options.validate = validate;
    let mut report = Vec::new();
    build_scale_generation(&repository_root(), &options, &mut |line| {
        report.push(line.to_owned());
    })
    .unwrap();
    report
}

/// Every file below `directory`, by relative path.
fn files(directory: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut found = BTreeMap::new();
    let mut pending = vec![directory.to_path_buf()];
    while let Some(next) = pending.pop() {
        for entry in fs::read_dir(next).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                let relative = path.strip_prefix(directory).unwrap().to_path_buf();
                found.insert(relative, fs::read(path).unwrap());
            }
        }
    }
    found
}

fn hex_bytes(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

#[test]
fn a_scaled_generation_is_valid_deterministic_and_probed() {
    let directory = tempfile::tempdir().unwrap();
    let out = directory.path().join("first");
    // Validation loads every shard with all its checks and compares the
    // index of a second assembly, which rejects conflicts.
    let report = build(&out, true);
    assert_eq!(
        report.last().unwrap(),
        "  one-pass assemble_generation digests match the streamed generation"
    );
    assert!(report[0].starts_with("replicas=4 impls/replica=419 target_impls=1676 "));
    let again = directory.path().join("second");
    build(&again, false);
    assert!(
        files(&out) == files(&again),
        "the output is not deterministic"
    );
    let mut entries: Vec<String> = fs::read_dir(directory.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    entries.sort();
    assert_eq!(entries, ["first", "second"], "temporary files remain");

    let manifest = value(&fs::read_to_string(out.join("generation.json")).unwrap());
    assert!(*member(&manifest, &["counts", "conflicts"]) == Value::Int(0));
    assert!(*member(&manifest, &["counts", "entities_shared_across_shards"]) != Value::Int(0));

    let mut implementations = BTreeMap::new();
    let mut names = BTreeSet::new();
    for variant in VARIANTS {
        // Replica 0 is the committed records.
        let lines = |directory: &Path, table: &str| -> BTreeSet<String> {
            fs::read_to_string(directory.join(variant).join(table))
                .unwrap()
                .lines()
                .map(str::to_owned)
                .collect()
        };
        for table in [
            "functions.jsonl",
            "types.jsonl",
            "semantics.jsonl",
            "symbols.jsonl",
        ] {
            let committed = lines(&version_root(), table);
            let scaled = lines(&out, table);
            assert!(committed.is_subset(&scaled), "{variant}/{table}");
            assert!(scaled.len() > committed.len(), "{variant}/{table}");
        }
        for record in rows(&out.join(variant).join("functions.jsonl")) {
            if text(&record, &["record_kind"]) == "implementation" {
                let id = text(&record, &["entity_id"]).to_owned();
                implementations.insert(id, record);
            }
        }
        for record in rows(&out.join(variant).join("types.jsonl")) {
            if let Some(name) = record
                .get("payload")
                .unwrap()
                .entry("qualified_name")
                .unwrap()
            {
                names.insert(name.as_str().unwrap_or_default().to_owned());
            }
        }
    }
    assert_eq!(implementations.len(), 4 * 419);
    assert!(names.contains("z_stream_s_r3"));

    let probes = value(&fs::read_to_string(out.join("bench-probes.json")).unwrap());
    assert!(*member(&probes, &["replicas"]) == Value::Int(4));
    assert!(*member(&probes, &["seed"]) == Value::Int(i128::from(SEED)));
    let probes = probes.items_of("function_bytes").unwrap();
    assert!(!probes.is_empty());
    for probe in &probes {
        let payload = member(&implementations[text(probe, &["entity_id"])], &["payload"]);
        let size = match member(payload, &["size"]) {
            Value::Int(size) => u64::try_from(*size).unwrap(),
            other => panic!("size {}", other.repr()),
        };
        let relocations =
            synthetic::relocation_ranges(&serde_json::from_str(&payload_json(payload)).unwrap());
        let raw = hex_bytes(text(probe, &["raw_hex"]));
        assert_eq!(raw.len() as u64, size);
        assert_eq!(
            synthetic::hex(&sha256(&raw)),
            text(payload, &["code_sha256"])
        );
        let linked = hex_bytes(text(probe, &["linked_hex"]));
        assert_eq!(
            synthetic::hex(&sha256(&synthetic::zeroed(&linked, &relocations))),
            text(payload, &["normalized_code_sha256"])
        );
        assert_eq!(
            synthetic::sample_hex(&raw, &relocations),
            text(payload, &["normalized_code_sample"])
        );
        // Too little code does not identify a function, so a lookup of such a
        // probe could not hit.
        assert!(synthetic::identifiable(size, &relocations));
    }
}

fn payload_json(payload: &Value) -> String {
    fission_data::json::canonical(payload).unwrap()
}

fn sha256(bytes: &[u8]) -> Vec<u8> {
    use sha2::Digest as _;
    sha2::Sha256::digest(bytes).to_vec()
}

#[test]
fn an_existing_output_is_replaced_only_on_request() {
    let directory = tempfile::tempdir().unwrap();
    let out = directory.path().join("out");
    fs::create_dir(&out).unwrap();
    let mut options = Options::new(&repository_root(), 1);
    options.out = Some(out);
    let failed = build_scale_generation(&repository_root(), &options, &mut |_| {});
    assert!(failed
        .unwrap_err()
        .message
        .ends_with("exists; pass --force to replace it"));
    options.impls = 0;
    let failed = build_scale_generation(&repository_root(), &options, &mut |_| {});
    assert_eq!(failed.unwrap_err().message, "--impls must be positive");
}
