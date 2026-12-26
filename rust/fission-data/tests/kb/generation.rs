//! Assembly of the committed datasets into one generation.

use std::collections::BTreeSet;
use std::fs;

use fission_data::json::indented;
use fission_data::kb::common::{canonical_json, jcs_sha256, sha256_hex};
use fission_data::kb::extractors::extractors_for_kind;
use fission_data::kb::fpk2::{pack_fpk2, MIN_BLOCK_TARGET};
use fission_data::kb::generation::{
    build_generation, resolve_legacy_alias, shared_content_sha256, write_generation, Generation,
    Shard, ShardInputs, ValidatedShard, Validators,
};
use fission_data::kb::registry::{index_row, validate_fpk2_semantics};
use fission_data::kb::zlib::{alias_row, dataset_id, COMPATIBILITY_KIND};
use fission_data::value::Value;
use fission_kb::fpk2::ResourceLimits;

use crate::common::copy_tree;
use crate::support::{
    committed, member, member_mut, rejects, repository_root, rows, set, text, value, version_root,
    GENERATION_ID,
};

fn manifest() -> Value {
    value(&fs::read_to_string(version_root().join("generation.json")).unwrap())
}

fn strings(value: &Value) -> Vec<String> {
    value
        .items()
        .unwrap()
        .iter()
        .map(|item| item.as_str().unwrap().to_owned())
        .collect()
}

fn count(manifest: &Value, name: &str) -> usize {
    match member(manifest, &["counts", name]) {
        Value::Int(count) => usize::try_from(*count).unwrap(),
        other => panic!("{name}: {}", other.repr()),
    }
}

fn entities(generation: &Generation) -> impl Iterator<Item = &Value> {
    generation.entities.values()
}

fn domain<'a>(generation: &'a Generation, name: &str) -> Vec<&'a Value> {
    entities(generation)
        .filter(|entity| text(entity, &["domain"]) == name)
        .collect()
}

fn build_scoped(generation: &Generation) -> Vec<&Value> {
    entities(generation)
        .filter(|entity| text(entity, &["sharing"]) == "build_scoped")
        .collect()
}

/// The record of the library in a shard.
fn library(shard: &Shard) -> usize {
    shard
        .records
        .iter()
        .position(|record| text(record, &["domain"]) == "library")
        .unwrap()
}

/// The conflicts of the committed shards with the library record of one of them
/// changed.
fn conflicts_after(index: usize, change: impl FnOnce(&mut Value)) -> BTreeSet<String> {
    let committed = committed();
    let mut shards = committed.shards.clone();
    let mut shard = shards[index].shard().clone();
    let at = library(&shard);
    change(&mut shard.records[at]);
    shards[index] = ValidatedShard::assume_validated(shard);
    assert!(committed
        .validators
        .assemble_generation(&shards, GENERATION_ID, true)
        .is_err());
    committed
        .validators
        .assemble_generation(&shards, GENERATION_ID, false)
        .unwrap()
        .conflicts
        .iter()
        .map(|conflict| text(conflict, &["kind"]).to_owned())
        .collect()
}

#[test]
fn a_loaded_shard_is_checked_record_by_record() {
    let committed = committed();
    let validation = committed.shards[0].validation().unwrap();
    assert!(validation.records > 0);
    assert!(validation.evidence > 0);
    assert!(validation.fpk2_tables > 9);
    assert_eq!(
        text(&validation.rulesets, &["identity_ruleset_version"]),
        "1.1.0"
    );
    // Changed content is found although the files were read correctly.
    let mut raw = committed.shards[0].shard().clone();
    set(
        member_mut(&mut raw.records[0], &["payload"]),
        "tampered",
        Value::Bool(true),
    );
    assert!(committed
        .validators
        .validate_shard(raw, ShardInputs::default())
        .is_err());
}

#[test]
fn a_shared_entity_is_a_projection_of_the_claims_of_its_shards() {
    let generation = &committed().generation;
    let library = domain(generation, "library")[0];
    assert!(library.entry("claim_sha256").unwrap().is_none());
    assert!(library.entry("record_sha256").unwrap().is_none());
    let projection = member(library, &["projection"]);
    assert_eq!(
        text(projection, &["schema"]),
        "fission-kb/shared-entity-projection/1"
    );
    assert!(*member(projection, &["is_new_claim"]) == Value::Bool(false));
    let claims = member(projection, &["claims"]).items().unwrap();
    let members = member(library, &["members"]).items().unwrap();
    assert_eq!(claims.len(), 3);
    let hashes = |list: &[Value]| -> BTreeSet<String> {
        list.iter()
            .map(|item| text(item, &["claim_sha256"]).to_owned())
            .collect()
    };
    assert_eq!(hashes(&claims), hashes(&members));
    assert!(projection.entry("attestation_binding").unwrap().is_some());
    assert!(projection.entry("scope_resolution").unwrap().is_some());
    let scope_refs: BTreeSet<String> = member(library, &["trust", "scopes"])
        .items()
        .unwrap()
        .iter()
        .flat_map(|scope| strings(member(scope, &["attestation_refs"])))
        .collect();
    assert_eq!(
        strings(member(library, &["attestation_refs"])),
        scope_refs.into_iter().collect::<Vec<_>>()
    );
    assert_eq!(
        member(library, &["applicability_scopes"]).length().unwrap(),
        1
    );
    for entry in &members {
        assert!(entry.entry("attestation_refs").unwrap().is_some());
        assert!(entry.entry("fact_attestation_refs").unwrap().is_some());
    }

    let semantic = domain(generation, "semantic")
        .into_iter()
        .find(|entity| member(entity, &["payload", "facts"]).truthy())
        .unwrap();
    let fact = member(semantic, &["payload", "facts", "0"]);
    let id = match fact.entry("id").unwrap() {
        Some(id) => id.as_str().unwrap(),
        None => text(fact, &["fact_id"]),
    };
    for claim in member(semantic, &["projection", "claims"]).items().unwrap() {
        assert!(*member(&claim, &["fact_attestation_refs", id]) == value("[]"));
    }

    // A build-scoped entity stays the claim of its shard.
    let build = build_scoped(generation)[0];
    assert!(member(build, &["projection"]).is_none());
    assert!(build.entry("claim_sha256").unwrap().is_some());
    assert!(build.entry("record_sha256").unwrap().is_some());
}

#[test]
fn overlapping_merged_trust_scopes_are_a_conflict() {
    let kinds = conflicts_after(0, |record| {
        let mut scope = value(r#"{"languages": ["c"]}"#);
        let id = jcs_sha256(&scope).unwrap();
        set(&mut scope, "scope_id", Value::Str(id));
        set(&mut scope, "verification", Value::str("unverified"));
        set(&mut scope, "consumer_policy", Value::str("blocked"));
        set(&mut scope, "attestation_refs", value("[]"));
        set(&mut scope, "conflict_refs", value("[]"));
        set(
            member_mut(record, &["trust"]),
            "scopes",
            Value::List(vec![scope]),
        );
    });
    assert!(kinds.contains("trust_projection_conflict"), "{kinds:?}");
}

#[test]
fn different_content_of_a_shared_entity_is_a_conflict() {
    let kinds = conflicts_after(1, |record| {
        set(
            member_mut(record, &["payload"]),
            "name",
            Value::str("zlib-conflict"),
        );
    });
    assert!(
        kinds.contains("shared_entity_content_conflict"),
        "{kinds:?}"
    );
}

#[test]
fn different_trust_of_one_scope_is_a_conflict() {
    let kinds = conflicts_after(2, |record| {
        set(
            member_mut(record, &["trust", "scopes", "0"]),
            "consumer_policy",
            Value::str("hint"),
        );
    });
    assert!(kinds.contains("trust_scope_conflict"), "{kinds:?}");
}

#[test]
fn the_content_digest_ignores_applicability_and_the_order_of_the_shards() {
    let committed = committed();
    let shard = committed.shards[0].shard();
    let record = &shard.records[library(shard)];
    let digest = shared_content_sha256(record).unwrap();
    let mut changed = record.clone();
    set(
        member_mut(&mut changed, &["applicability", "targets", "0"]),
        "architecture",
        Value::str("aarch64"),
    );
    assert_eq!(shared_content_sha256(&changed).unwrap(), digest);
    set(
        member_mut(&mut changed, &["payload"]),
        "name",
        Value::str("other"),
    );
    assert_ne!(shared_content_sha256(&changed).unwrap(), digest);

    let mut reversed = committed.shards.clone();
    reversed.reverse();
    let reversed = committed
        .validators
        .assemble_generation(&reversed, GENERATION_ID, true)
        .unwrap();
    assert!(reversed.manifest == committed.generation.manifest);
    assert!(reversed.entities == committed.generation.entities);
    assert!(reversed.aliases == committed.generation.aliases);
    for shard in manifest().items_of("shards").unwrap() {
        assert_eq!(text(&shard, &["locator", "kind"]), "sibling_directory");
        assert!(["O0", "O2", "Os"].contains(&text(&shard, &["locator", "path"])));
    }
}

#[test]
fn the_committed_manifest_matches_its_files_and_is_rebuilt_byte_for_byte() {
    let committed = committed();
    let manifest = manifest();
    assert_eq!(text(&manifest, &["schema"]), "fission-kb/generation/1");
    assert_eq!(text(&manifest, &["generation_id"]), GENERATION_ID);
    assert!(*member(&manifest, &["conflicts"]) == value("[]"));
    assert_eq!(count(&manifest, "shards"), 3);
    let mut datasets: Vec<&str> = committed
        .shards
        .iter()
        .map(|shard| shard.shard().dataset_id.as_str())
        .collect();
    datasets.sort_unstable();
    let listed = manifest.items_of("shards").unwrap();
    let listed: Vec<&str> = listed
        .iter()
        .map(|shard| text(shard, &["dataset_id"]))
        .collect();
    assert_eq!(listed, datasets);
    for (name, file, total) in [
        ("entities", "generation-entities.jsonl", "entities_total"),
        ("aliases", "generation-aliases.jsonl", "aliases_total"),
    ] {
        let path = version_root().join(file);
        let records = rows(&path).len();
        assert_eq!(count(&manifest, total), records);
        assert!(
            *member(&manifest, &["files", name, "record_count"]) == Value::Int(records as i128)
        );
        assert_eq!(
            text(&manifest, &["files", name, "sha256"]),
            sha256_hex(&fs::read(path).unwrap())
        );
    }
    let out = tempfile::tempdir().unwrap();
    write_generation(&committed.generation, out.path()).unwrap();
    for file in [
        "generation.json",
        "generation-entities.jsonl",
        "generation-aliases.jsonl",
    ] {
        assert!(
            fs::read(out.path().join(file)).unwrap()
                == fs::read(version_root().join(file)).unwrap(),
            "{file} differs"
        );
    }
}

#[test]
fn shared_entities_are_reconciled_and_build_scoped_ones_are_unique() {
    let generation = &committed().generation;
    let manifest = manifest();
    let library = domain(generation, "library")[0];
    assert_eq!(text(library, &["sharing"]), "shared");
    let datasets: BTreeSet<String> = committed()
        .shards
        .iter()
        .map(|shard| shard.shard().dataset_id.clone())
        .collect();
    let found: BTreeSet<String> = strings(member(library, &["dataset_ids"]))
        .into_iter()
        .collect();
    assert_eq!(found, datasets);
    let members = member(library, &["members"]).items().unwrap();
    assert_eq!(members.len(), 3);
    for field in ["claim_sha256", "record_sha256"] {
        let distinct: BTreeSet<&str> = members.iter().map(|m| text(m, &[field])).collect();
        assert_eq!(distinct.len(), 3, "{field}");
    }
    let scope = member(library, &["trust", "scopes", "0"]);
    assert_eq!(text(scope, &["verification"]), "unverified");
    assert_eq!(text(scope, &["consumer_policy"]), "blocked");
    assert!(library.entry("dataset_id").unwrap().is_none());
    assert!(library.entry("claim_sha256").unwrap().is_none());

    let scoped = build_scoped(generation);
    assert_eq!(scoped.len(), count(&manifest, "entities_build_scoped"));
    let in_domain = |name: &str| {
        scoped
            .iter()
            .filter(|entity| text(entity, &["domain"]) == name)
            .count()
    };
    for entity in &scoped {
        assert_eq!(member(entity, &["dataset_ids"]).length().unwrap(), 1);
        assert!(["compiler", "function", "type", "runtime"].contains(&text(entity, &["domain"])));
    }
    // Two builds per variant; 152 + 130 + 137 implementations; 202 + 178 +
    // 185 layouts.
    assert_eq!(in_domain("compiler"), 6);
    assert_eq!(in_domain("function"), 419);
    assert_eq!(in_domain("type"), 565);
    let compilers: Vec<&Value> = domain(generation, "compiler")
        .into_iter()
        .filter(|entity| text(entity, &["record_kind"]) == "compiler")
        .collect();
    assert_eq!(compilers.len(), 1);
    assert_eq!(member(compilers[0], &["dataset_ids"]).length().unwrap(), 3);

    let semantic = domain(generation, "semantic");
    assert_eq!(semantic.len(), 94);
    for entity in &semantic {
        assert_eq!(text(entity, &["sharing"]), "shared");
        assert_eq!(member(entity, &["dataset_ids"]).length().unwrap(), 3);
    }
    let fact = member(
        semantic[0],
        &["payload", "facts", "0", "trust", "scopes", "0"],
    );
    assert_eq!(text(fact, &["verification"]), "unverified");
    assert_eq!(text(fact, &["consumer_policy"]), "blocked");

    let across = count(&manifest, "entities_shared_across_shards");
    assert!(across > 0);
    assert_eq!(
        across + count(&manifest, "entities_shared_single_shard"),
        count(&manifest, "entities_shared")
    );
}

#[test]
fn a_legacy_id_resolves_only_with_its_dataset() {
    let committed = committed();
    let generation = &committed.generation;
    let mut shared = generation
        .alias_index
        .iter()
        .filter(|(legacy_id, mapping)| legacy_id.starts_with("function:") && mapping.len() == 3);
    let (legacy_id, mapping) = shared.next().unwrap();
    assert!(shared.count() > 99);
    assert_eq!(mapping.values().collect::<BTreeSet<_>>().len(), 3);
    for (dataset_id, target) in mapping {
        let resolved = resolve_legacy_alias(generation, legacy_id, dataset_id).unwrap();
        assert_eq!(resolved, target);
        let entity = &generation.entities[resolved];
        assert_eq!(text(entity, &["sharing"]), "build_scoped");
        assert_eq!(
            strings(member(entity, &["dataset_ids"])),
            [dataset_id.as_str()]
        );
        assert!(strings(member(entity, &["legacy_ids"])).contains(legacy_id));
    }
    assert!(resolve_legacy_alias(generation, legacy_id, "").is_err());
    assert!(resolve_legacy_alias(generation, legacy_id, "unknown").is_err());

    for row in rows(&version_root().join("generation-aliases.jsonl")) {
        let fields: Vec<&str> = row.as_map().unwrap().keys().map(String::as_str).collect();
        assert_eq!(fields, ["dataset_id", "legacy_id", "target_ref"]);
        let mapping = &generation.alias_index[text(&row, &["legacy_id"])];
        assert!(mapping.contains_key(text(&row, &["dataset_id"])));
    }
    let common = committed
        .shards
        .iter()
        .map(|shard| -> BTreeSet<&str> {
            shard
                .shard()
                .compatibility_rows
                .iter()
                .map(|row| text(row, &["legacy_id"]))
                .collect()
        })
        .reduce(|left, right| left.intersection(&right).copied().collect())
        .unwrap();
    let manifest = manifest();
    assert!(count(&manifest, "legacy_ids_shared_across_datasets") > common.len());
    assert_eq!(
        count(&manifest, "legacy_ids_common_all_shards"),
        common.len()
    );
}

/// A compatibility table that is right in every way but one: with a row block
/// for each row, the row directory and the index, it has one section more than
/// the reader accepts by default.
fn table_over_the_section_limit(validators: &Validators) -> Vec<u8> {
    let limit = ResourceLimits::default().max_section_count;
    let extractors = extractors_for_kind(i128::from(COMPATIBILITY_KIND)).unwrap();
    let records: Vec<_> = (0..limit - 1)
        .map(|i| {
            // Two rows of this length do not fit in one of the smallest blocks.
            let row = alias_row(
                &format!("function:zlib:{i:064}"),
                &format!("fnimpl:zlib:1.3.1:sha256:{i:064}"),
                &dataset_id("O0"),
            );
            index_row(&extractors, canonical_json(&row).unwrap()).unwrap()
        })
        .collect();
    let specs = validators.registry[&COMPATIBILITY_KIND].index_specs();
    let table = pack_fpk2(COMPATIBILITY_KIND, &records, &specs, MIN_BLOCK_TARGET).unwrap();
    assert_eq!(table[24..28], (limit + 1).to_le_bytes());
    table
}

#[test]
fn a_table_over_the_reader_limits_is_refused_by_the_builders_check() {
    let validators = &committed().validators;
    let table = table_over_the_section_limit(validators);
    let extractors = extractors_for_kind(i128::from(COMPATIBILITY_KIND)).unwrap();
    rejects(
        validate_fpk2_semantics(
            &table,
            COMPATIBILITY_KIND,
            &extractors,
            &validators.registry,
        ),
        "FPK2 section_count exceeds resource limit max_section_count",
    );
}

#[test]
fn a_shard_with_a_table_over_the_reader_limits_fails_the_build() {
    let table = table_over_the_section_limit(&committed().validators);
    // A domain table and the compatibility table are read by different checks.
    for (manifest_entry, file) in [
        (&["domains", "library"][..], "libraries.fpk"),
        (&["compatibility"][..], "compatibility.fpk"),
    ] {
        let out = tempfile::tempdir().unwrap();
        let shard = out.path().join("O0");
        copy_tree(&version_root().join("O0"), &shard);
        fs::write(shard.join(file), &table).unwrap();
        let path = shard.join("dataset.json");
        let mut manifest = value(&fs::read_to_string(&path).unwrap());
        set(
            member_mut(&mut manifest, manifest_entry),
            "fpk_sha256",
            Value::Str(sha256_hex(&table)),
        );
        fs::write(&path, indented(&manifest).unwrap()).unwrap();

        let error = build_generation(&repository_root(), out.path(), GENERATION_ID)
            .unwrap_err()
            .message;
        assert!(
            error.contains(file) && error.contains("max_section_count"),
            "{file}: {error:?}"
        );
    }
}
