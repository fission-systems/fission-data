//! The CompilerDB dataset and the observations it is built from.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use common::{assert_rejected, repository_root, set, Repo};
use fission_data::compilerdb::{self, dataset, OBSERVATIONS, PROBES, PROBE_FILES};
use fission_data::json::parse;
use fission_data::kb::generation::Validators;
use fission_data::toolchains::Pins;
use fission_data::value::Value;
use fission_data::{validate, Options};

const OBSERVATION: &str = "fixtures/compilerdb/observations/gcc-13.3.0.linux-amd64.json";

fn file_names(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(directory)
        .unwrap_or_else(|error| panic!("{}: {error}", directory.display()))
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value.at(key).unwrap().as_str().unwrap()
}

fn records(files: &BTreeMap<String, Vec<u8>>, name: &str) -> Vec<Value> {
    std::str::from_utf8(&files[name])
        .unwrap()
        .lines()
        .map(|line| parse(line).unwrap())
        .collect()
}

fn built() -> BTreeMap<String, Vec<u8>> {
    dataset::build(&repository_root()).unwrap()
}

#[test]
fn every_probe_source_is_listed() {
    let names = file_names(&repository_root().join(PROBES));
    assert_eq!(names, PROBE_FILES);
}

#[test]
fn every_gcc_pin_and_a_clang_pin_are_observed_on_x86_64() {
    let pins = Pins::load(&repository_root()).unwrap();
    let observed = file_names(&repository_root().join(OBSERVATIONS));
    for toolchain in &pins.toolchains {
        if toolchain.family == "gcc" && toolchain.compiler.is_none() {
            let name = compilerdb::observation_name(&toolchain.id, "linux/amd64");
            assert!(observed.contains(&name), "{name} is missing");
        }
    }
    assert!(
        observed
            .iter()
            .any(|name| name.starts_with("clang-") && name.ends_with(".linux-amd64.json")),
        "no Clang pin is observed"
    );
}

#[test]
fn the_committed_dataset_is_the_rebuild_of_the_committed_observations() {
    let root = repository_root();
    let files = built();
    let directory = root.join(dataset::DATASET_ROOT);
    let expected: Vec<&String> = files.keys().collect();
    assert_eq!(file_names(&directory).iter().collect::<Vec<_>>(), expected);
    for (name, bytes) in &files {
        assert!(
            fs::read(directory.join(name)).unwrap() == *bytes,
            "{name} differs from its rebuild"
        );
    }
    assert!(dataset::check(&root).unwrap().is_empty());
    // A second rebuild gives the same bytes.
    assert!(built() == files);
}

#[test]
fn the_committed_dataset_passes_the_shard_checks() {
    let root = repository_root();
    let shard = Validators::load(&root)
        .unwrap()
        .load_shard(&root.join(dataset::DATASET_ROOT))
        .unwrap();
    assert!(shard.validation().unwrap().records > 0);
}

/// ADR 0003: trust materialized under its cap records trust policy 1.1.0.
#[test]
fn the_dataset_records_the_trust_policy_it_was_materialized_under() {
    let files = built();
    let manifest = parse(std::str::from_utf8(&files["dataset.json"]).unwrap()).unwrap();
    let rulesets = manifest.at("rulesets").unwrap();
    assert_eq!(text(rulesets, "trust_policy_version"), "1.1.0");
    let attestations: Vec<Value> = records(&files, "provenance.jsonl")
        .into_iter()
        .filter(|row| text(row, "id").starts_with("attestation:"))
        .collect();
    assert!(!attestations.is_empty());
    for attestation in attestations {
        assert_eq!(attestation.at("ruleset_hashes").unwrap(), rulesets);
    }
}

#[test]
fn compilers_have_distinct_identities_and_builds_resolve_them() {
    let files = built();
    let all = records(&files, "compilers.jsonl");
    let mut compilers = BTreeMap::new();
    let mut identities = BTreeSet::new();
    let mut families = BTreeSet::new();
    for record in all.iter().filter(|r| text(r, "record_kind") == "compiler") {
        let payload = record.at("payload").unwrap();
        assert!(identities.insert(text(record, "entity_id").to_owned()));
        families.insert(text(payload, "family").to_owned());
        compilers.insert(text(record, "entity_id").to_owned(), record.clone());
    }
    assert!(
        families.contains("gcc") && families.contains("clang"),
        "{families:?}"
    );

    let builds: Vec<&Value> = all
        .iter()
        .filter(|r| text(r, "record_kind") == "build")
        .collect();
    assert_eq!(builds.len(), 2 * compilers.len());
    for build in builds {
        let payload = build.at("payload").unwrap();
        let compiler = &compilers[text(payload, "compiler_ref")];
        // The abi_ref of the target is described by the compiler it names.
        let abi = compiler.at("payload").unwrap().at("abi").unwrap();
        assert_eq!(
            text(payload.at("target").unwrap(), "abi_ref"),
            text(abi, "abi_ref")
        );
    }
}

#[test]
fn an_observation_that_disagrees_with_the_pin_fails_the_build() {
    let repo = Repo::copy();
    repo.replace_after(OBSERVATION, "\"identity\"", "13.3.0", "13.2.0");
    let error = dataset::build(repo.root()).unwrap_err();
    assert!(
        error.message.contains("disagrees with the pin"),
        "{}",
        error.message
    );
}

#[test]
fn an_observation_of_other_probe_sources_is_stale() {
    let repo = Repo::copy();
    repo.append(&format!("{PROBES}/layout.c"), "/* changed */\n");
    let error = dataset::build(repo.root()).unwrap_err();
    assert!(
        error.message.contains("other probe sources"),
        "{}",
        error.message
    );
}

#[test]
fn an_observation_of_another_image_fails_the_build() {
    let repo = Repo::copy();
    repo.edit_json(OBSERVATION, |observation| {
        let other = format!("docker.io/library/gcc@sha256:{}", "0".repeat(64));
        set(observation, "image", Value::Str(other));
    });
    let error = dataset::build(repo.root()).unwrap_err();
    assert!(error.message.contains("image"), "{}", error.message);
}

#[test]
fn an_observation_of_an_unpinned_toolchain_fails_the_build() {
    let repo = Repo::copy();
    let observation = repo
        .read(OBSERVATION)
        .replace("\"gcc-13.3.0\"", "\"gcc-99.0.0\"");
    repo.write(
        &format!("{OBSERVATIONS}/gcc-99.0.0.linux-amd64.json"),
        observation,
    );
    let error = dataset::build(repo.root()).unwrap_err();
    assert!(
        error.message.contains("not a pinned toolchain"),
        "{}",
        error.message
    );
}

#[test]
fn a_calling_convention_that_contradicts_the_abi_fails_the_build() {
    let repo = Repo::copy();
    let observation = repo.read(OBSERVATION);
    assert!(observation.contains("\"rdi\""));
    repo.write(OBSERVATION, observation.replace("\"rdi\"", "\"rcx\""));
    let error = dataset::build(repo.root()).unwrap_err();
    assert!(
        error.message.contains("abi:sysv-amd64"),
        "{}",
        error.message
    );
}

#[test]
fn validate_rejects_a_dataset_that_differs_from_its_observations() {
    let repo = Repo::copy();
    let manifest = format!("{}/dataset.json", dataset::DATASET_ROOT);
    repo.replace(&manifest, "fkb-abi-probe", "fkb-other-probe");
    let report = validate(repo.root(), &Options::default());
    assert_rejected(&report, &["differs from the rebuild"]);
}
