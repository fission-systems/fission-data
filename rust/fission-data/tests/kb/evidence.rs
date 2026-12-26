//! The files that the committed records name, and what the builder takes from
//! a capture.

use std::fs;

use fission_data::error::Result;
use fission_data::kb::common::sha256_hex;
use fission_data::kb::zlib::{build_zlib, VARIANTS};
use fission_data::value::Value;

use crate::common::Repo;
use crate::support::{committed, member, rejects, repository_root, rows, text, value};

/// The keys that name a file of the repository, with the key of its digest.
const REFERENCES: [(&str, &str); 4] = [
    ("path", "sha256"),
    ("text_file", "sha256"),
    ("fixture", "fixture_sha256"),
    ("raw_observation_path", "raw_observation_sha256"),
];

fn observation_path(variant: &str) -> String {
    format!("fixtures/phase1/observations/zlib_compress_roundtrip.{variant}.raw.json")
}

#[test]
fn every_file_the_committed_records_name_exists_with_that_digest() {
    let root = repository_root();
    let mut checked = 0;
    for shard in &committed().shards {
        let shard = shard.shard();
        for row in shard.records.iter().chain(&shard.evidence) {
            let Some(payload) = row.entry("payload").unwrap() else {
                continue;
            };
            for (path_key, digest_key) in REFERENCES {
                let Some(path) = payload.entry(path_key).unwrap() else {
                    continue;
                };
                let path = path.as_str().unwrap();
                let data = fs::read(root.join(path)).unwrap_or_else(|error| {
                    panic!("{}: {path}: {error}", row.repr());
                });
                assert_eq!(sha256_hex(&data), text(payload, &[digest_key]), "{path}");
                checked += 1;
            }
        }
    }
    assert!(checked > 0);
}

#[test]
fn the_runtime_evidence_shows_what_the_capture_recorded() {
    let root = repository_root();
    for (variant, shard) in VARIANTS.into_iter().zip(&committed().shards) {
        let shard = shard.shard();
        let raw = value(&fs::read_to_string(root.join(observation_path(variant))).unwrap());
        let evidence = shard
            .evidence
            .iter()
            .find(|row| text(row, &["id"]).starts_with("evidence:runtime-raw-observation:"))
            .unwrap();
        assert_eq!(
            text(evidence, &["payload", "path"]),
            observation_path(variant)
        );
        for key in [
            "environment",
            "exit_code",
            "image",
            "platform",
            "stderr",
            "stdout",
            "toolchain",
        ] {
            assert_eq!(
                member(evidence, &["payload", key]),
                member(&raw, &[key]),
                "{variant}: {key}"
            );
        }
        let observation = shard.rows_by_domain["runtime"]
            .iter()
            .find(|row| text(row, &["record_kind"]) == "observation")
            .unwrap();
        for key in ["exit_code", "stderr", "stdout"] {
            assert_eq!(
                member(observation, &["payload", key]),
                member(&raw, &[key]),
                "{variant}: {key}"
            );
        }
    }
}

/// The evidence rows of the O2 dataset built from a copy of the inputs that
/// `change` edited.
fn build_after(change: impl FnOnce(&Repo)) -> Result<Vec<Value>> {
    let repo = Repo::copy();
    change(&repo);
    let out = tempfile::tempdir().unwrap();
    let directory = out.path().join("O2");
    build_zlib(repo.root(), &directory, "O2")?;
    Ok(rows(&directory.join("provenance.jsonl")))
}

#[test]
fn a_capture_of_another_source_file_is_refused() {
    for file in [
        "fixtures/phase1/zlib_fixture.c",
        "fixtures/phase1/pattern_fixture.c",
        "fixtures/phase1/pattern_main.c",
    ] {
        let result = build_after(|repo| repo.append(file, "\n"));
        rejects(result, &format!("{file} has digest"));
    }
}

#[test]
fn a_capture_of_another_build_is_refused() {
    let raw = observation_path("O2");
    // The first `old` after `anchor` becomes `new`.
    for (anchor, old, new) in [
        ("\"image\"", "sha256:1d71f0f3", "sha256:0d71f0f3"),
        ("\"platform\"", "linux/amd64", "linux/arm64"),
        ("\"zlib\": {", "\"-g\"", "\"-g3\""),
        ("\"zlib\": {", "\"O2\"", "\"O0\""),
        ("\"zlib\": {", "\"1.3.1\"", "\"1.3.0\""),
    ] {
        let result = build_after(|repo| repo.replace_after(&raw, anchor, old, new));
        rejects(result, "is not a capture of");
    }
}

#[test]
fn the_standard_error_of_the_run_is_part_of_the_evidence() {
    let rows = build_after(|repo| {
        // Both runs wrote the warning, and the replay names the observation.
        let observation = observation_path("O2");
        let replay = observation.replace(".raw.json", ".replay.json");
        let recorded = sha256_hex(repo.read(&observation).as_bytes());
        for file in [&observation, &replay] {
            repo.replace(
                file,
                "\"stderr\": \"\"",
                "\"stderr\": \"warning: something\\n\"",
            );
        }
        let changed = sha256_hex(repo.read(&observation).as_bytes());
        repo.replace(&replay, &recorded, &changed);
    })
    .unwrap();
    let evidence = rows
        .iter()
        .find(|row| text(row, &["id"]).starts_with("evidence:runtime-raw-observation:"))
        .unwrap();
    assert_eq!(
        text(evidence, &["payload", "stderr"]),
        "warning: something\n"
    );
}
