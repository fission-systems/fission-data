//! `validate` must reject every broken or hand-written copy of the FKB
//! datasets and generations below `datasets/fkb`.
//!
//! Every expected message belongs to one rule, so removing that rule makes its
//! case fail. The forged cases recompute every hash and digest, so only the
//! rule about the change itself can reject them.

mod common;

use std::fs;
use std::path::Path;

use common::forge::{
    add_provenance, at_mut, list_mut, put, reclaim, rehash, reseal, reseal_jsonl_only, rows, text,
};
use common::{assert_clean, assert_rejected, repository_root, Repo};
use fission_data::fpk::sha256_hex;
use fission_data::json::{canonical, parse};
use fission_data::kb::authority::{AuthorityRegistry, DEFAULT_AUTHORITIES};
use fission_data::kb::common::jcs_sha256;
use fission_data::kb::generation::build_generation;
use fission_data::kb::provenance::{make_attestation, verify_attestations, Approval, Verification};
use fission_data::kb::trust::materialize_trust;
use fission_data::kb::zlib::{GENERATION_ID, VARIANTS};
use fission_data::value::Value;
use fission_data::{validate, Options, Report};

const ZLIB: &str = "datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0";
const O2: &str = "datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2";
const COMPILERDB: &str = "datasets/fkb/compilerdb/abi-probe/1.0.0";

fn check(repo: &Repo) -> Report {
    validate(repo.root(), &Options::default())
}

#[track_caller]
fn rejected_after(break_it: impl FnOnce(&Repo), expected: &[&str]) {
    let repo = Repo::copy();
    break_it(&repo);
    assert_rejected(&check(&repo), expected);
}

/// The files below `directory`, relative to `root`.
fn files_below(root: &Path, directory: &str) -> Vec<String> {
    let mut found = Vec::new();
    for entry in fs::read_dir(root.join(directory)).unwrap() {
        let entry = entry.unwrap();
        let relative = format!("{directory}/{}", entry.file_name().to_string_lossy());
        if entry.file_type().unwrap().is_dir() {
            found.extend(files_below(root, &relative));
        } else {
            found.push(relative);
        }
    }
    found.sort();
    found
}

fn append_byte(repo: &Repo, path: &str) {
    let mut data = fs::read(repo.path(path)).unwrap();
    data.push(b'\n');
    repo.write(path, data);
}

/// The first row that `matches`.
fn position(rows: &[Value], matches: impl Fn(&Value) -> bool) -> usize {
    rows.iter().position(matches).unwrap()
}

fn is_attested(record: &Value) -> bool {
    !record
        .at("attestation_refs")
        .unwrap()
        .items()
        .unwrap()
        .is_empty()
}

/// Claims the highest trust for every scope of a trust object.
fn claim_authority(trust: &mut Value) {
    for scope in list_mut(at_mut(trust, "scopes")) {
        put(scope, "verification", Value::str("proven"));
        put(scope, "consumer_policy", Value::str("authoritative"));
    }
}

#[test]
fn the_committed_knowledge_base_is_accepted() {
    let report = validate(&repository_root(), &Options::default());
    assert_clean(&report);
    assert!(
        report
            .summary
            .iter()
            .any(|line| line.contains("FKB: 8 datasets and 1 generation")),
        "{:#?}",
        report.summary
    );
}

#[test]
fn every_file_of_every_dataset_is_compared() {
    let repo = Repo::copy();
    let files: Vec<String> = files_below(repo.root(), "datasets/fkb")
        .into_iter()
        .filter(|file| !file.contains("/generation"))
        .collect();
    assert_eq!(files.len(), 3 * 21 + 7 + 9 + 3 * 15);
    for file in &files {
        append_byte(&repo, file);
    }
    let report = check(&repo);
    for file in &files {
        assert_rejected(&report, &[&format!("{file} differs from the rebuild")]);
    }
}

#[test]
fn every_file_of_the_generation_is_compared() {
    for name in [
        "generation.json",
        "generation-entities.jsonl",
        "generation-aliases.jsonl",
    ] {
        let file = format!("{ZLIB}/{name}");
        rejected_after(
            |repo| append_byte(repo, &file),
            &[&format!("{file} differs from the assembly of its shards")],
        );
    }
}

#[test]
fn a_file_that_no_longer_matches_its_digest_is_rejected() {
    for (file, expected) in [
        ("functions.jsonl", "functions.jsonl: JSONL digest mismatch"),
        ("functions.fpk", "functions.fpk: FPK digest mismatch"),
        ("compatibility.jsonl", "compatibility JSONL digest mismatch"),
        ("compatibility.fpk", "compatibility FPK digest mismatch"),
    ] {
        rejected_after(
            |repo| append_byte(repo, &format!("{O2}/{file}")),
            &[expected],
        );
    }
    rejected_after(
        |repo| append_byte(repo, &format!("{COMPILERDB}/provenance.jsonl")),
        &["provenance.jsonl: JSONL digest mismatch"],
    );
}

#[test]
fn a_manifest_that_miscounts_is_rejected() {
    rejected_after(
        |repo| {
            repo.edit_json(&format!("{O2}/dataset.json"), |manifest| {
                let info = at_mut(manifest.get_mut("domains").unwrap(), "function");
                put(info, "record_count", Value::Int(1));
            });
        },
        &["functions.jsonl: record count mismatch"],
    );
}

#[test]
fn a_table_that_differs_from_its_jsonl_is_rejected() {
    rejected_after(
        |repo| {
            reseal_jsonl_only(repo, O2, "semantic", |records| {
                records.pop();
            });
        },
        &["FPK2 rows do not exactly match semantics.jsonl"],
    );
}

#[test]
fn a_dangling_reference_is_rejected() {
    rejected_after(
        |repo| {
            reseal(repo, O2, "compiler", |records| {
                records.retain(|record| text(record, "record_kind") != "compiler");
            });
        },
        &["payload.compiler_ref -> dangling compiler:gcc:"],
    );
}

#[test]
fn hand_written_record_trust_is_rejected() {
    rejected_after(
        |repo| {
            reseal(repo, O2, "function", |records| {
                let index = position(records, is_attested);
                claim_authority(at_mut(&mut records[index], "trust"));
                rehash(&mut records[index]);
            });
        },
        &["record trust: trust does not match independent recomputation"],
    );
}

#[test]
fn hand_written_fact_trust_is_rejected() {
    rejected_after(
        |repo| {
            reseal(repo, O2, "semantic", |records| {
                let facts = list_mut(at_mut(at_mut(&mut records[0], "payload"), "facts"));
                claim_authority(at_mut(&mut facts[0], "trust"));
                rehash(&mut records[0]);
            });
        },
        &["trust: trust does not match independent recomputation"],
    );
}

#[test]
fn a_field_outside_the_envelope_schema_is_rejected() {
    rejected_after(
        |repo| {
            reseal(repo, O2, "semantic", |records| {
                put(&mut records[0], "analysis_use", Value::str("authoritative"));
                rehash(&mut records[0]);
            });
        },
        &["unexpected field 'analysis_use'"],
    );
}

#[test]
fn a_record_in_the_table_of_another_domain_is_rejected() {
    rejected_after(
        |repo| {
            repo.edit_json(&format!("{O2}/dataset.json"), |manifest| {
                let domains = manifest.get_mut("domains").unwrap();
                let runtime = domains.at("runtime").unwrap().clone();
                let pattern = domains.at("pattern").unwrap().clone();
                put(domains, "runtime", pattern);
                put(domains, "pattern", runtime);
            });
        },
        &[
            "pattern record in the runtime table",
            "table kind 28 is registered for pattern",
        ],
    );
}

#[test]
fn a_record_of_another_dataset_is_rejected() {
    rejected_after(
        |repo| {
            reseal(repo, O2, "semantic", |records| {
                put(&mut records[0], "dataset_id", Value::str("phase1/other"));
                reclaim(&mut records[0]);
            });
        },
        &["dataset_id phase1/other is not that of its dataset"],
    );
}

/// What a forger takes from a semantic fact to approve it.
struct Fact {
    claim: Value,
    applicability: Value,
    evidence_refs: Vec<String>,
}

fn first_fact(records: &[Value]) -> Fact {
    let record = &records[0];
    let fact = &record.at("payload").unwrap().items_of("facts").unwrap()[0];
    Fact {
        claim: fact.at("claim_sha256").unwrap().clone(),
        applicability: record.at("applicability").unwrap().clone(),
        evidence_refs: record
            .items_of("evidence_refs")
            .unwrap()
            .iter()
            .map(|reference| reference.as_str().unwrap().to_owned())
            .collect(),
    }
}

fn author(name: &str, kind: &str, authority: &str) -> Value {
    Value::table([
        ("name", Value::str(name)),
        ("kind", Value::str(kind)),
        ("independent", Value::Bool(true)),
        ("authority_id", Value::str(authority)),
    ])
}

/// Adds an approval of the first semantic fact of a dataset and gives the fact
/// the trust that the library derives from it. The approval cites what the
/// record cites and one evidence record that the record does not.
fn approve_first_fact(repo: &Repo, dataset: &str, kind: &str, by: &Value) {
    let manifest = parse(&repo.read(&format!("{dataset}/dataset.json"))).unwrap();
    let rulesets = manifest.at("rulesets").unwrap().clone();
    let fact = first_fact(&rows(repo, &format!("{dataset}/semantics.jsonl")));
    let evidence: Vec<Value> = rows(repo, &format!("{dataset}/provenance.jsonl"))
        .into_iter()
        .filter(|row| text(row, "id").starts_with("evidence:"))
        .collect();
    let mut cited = fact.evidence_refs.clone();
    let other = evidence
        .iter()
        .map(|row| text(row, "id").to_owned())
        .find(|id| !cited.contains(id))
        .unwrap();
    cited.push(other);
    cited.sort();
    let attestation = make_attestation(
        kind,
        fact.claim.as_str().unwrap(),
        &rulesets,
        &fact.applicability,
        &Approval::new(by, &cited),
    )
    .unwrap();
    add_provenance(repo, dataset, attestation.clone());

    let registry = AuthorityRegistry::load(&repo.path(DEFAULT_AUTHORITIES)).unwrap();
    let Ok(verified) = verify_attestations(
        std::slice::from_ref(&attestation),
        &Verification {
            evidence_records: &evidence,
            claim_sha256s: std::slice::from_ref(&fact.claim),
            rulesets: &rulesets,
            claim_authors: None,
            authority_registry: &registry,
        },
    ) else {
        return;
    };
    reseal(repo, dataset, "semantic", |records| {
        let facts = list_mut(at_mut(at_mut(&mut records[0], "payload"), "facts"));
        let trust = materialize_trust(
            &Value::table([
                ("claim_sha256", fact.claim.clone()),
                (
                    "origin",
                    facts[0].at("trust").unwrap().at("origin").unwrap().clone(),
                ),
                (
                    "derivation",
                    facts[0]
                        .at("trust")
                        .unwrap()
                        .at("derivation")
                        .unwrap()
                        .clone(),
                ),
                ("applicability", fact.applicability.clone()),
            ]),
            &verified,
            &[],
            &rulesets,
        )
        .unwrap();
        put(&mut facts[0], "trust", trust);
        rehash(&mut records[0]);
    });
}

#[test]
fn a_hand_written_approval_by_a_tool_authority_is_rejected() {
    let repo = Repo::copy();
    let by = author("fkb-zlib-builder", "tool", "fkb-zlib-builder");
    for variant in VARIANTS {
        approve_first_fact(&repo, &format!("{ZLIB}/{variant}"), "test", &by);
    }
    build_generation(repo.root(), &repo.path(ZLIB), GENERATION_ID).unwrap();
    let report = check(&repo);
    assert_rejected(&report, &["O2/semantics.jsonl differs from the rebuild"]);
    // Every rule of the library accepts it: only the rebuild and coverage ledger catch it.
    assert!(
        report.errors.iter().all(|error| {
            error.contains("differs from the") || error.contains("catalog/coverage.toml")
        }),
        "{:#?}",
        report.errors
    );
}

#[test]
fn a_self_approval_by_a_registered_author_is_allowed() {
    let repo = Repo::copy();
    repo.append(
        DEFAULT_AUTHORITIES,
        "\n[[authorities]]\nid = \"same-as-author\"\nname = \"Claude (Anthropic)\"\n\
         kind = \"human\"\nroles = [\"review\"]\nscope = { languages = [\"c\"] }\n",
    );
    let by = author("Claude (Anthropic)", "human", "same-as-author");
    approve_first_fact(&repo, O2, "review", &by);
    let report = check(&repo);
    assert!(
        !report
            .errors
            .iter()
            .any(|e| e.contains("self-review or self-attestation")),
        "{:#?}",
        report.errors
    );
}

#[test]
fn an_approval_by_an_unregistered_author_is_rejected() {
    rejected_after(
        |repo| {
            approve_first_fact(repo, O2, "review", &author("nobody", "human", "nobody"));
        },
        &["attestation author is not a registered authority"],
    );
}

fn an_attestation_of_nothing() -> Value {
    make_attestation(
        "test",
        &"0".repeat(64),
        &parse(r#"{"schema_version": "2.0.0"}"#).unwrap(),
        &parse(r#"{"languages": ["c"]}"#).unwrap(),
        &Approval::new(&author("fkb-zlib-builder", "tool", "fkb-zlib-builder"), &[]),
    )
    .unwrap()
}

#[test]
fn an_attestation_of_no_claim_is_rejected() {
    rejected_after(
        |repo| add_provenance(repo, O2, an_attestation_of_nothing()),
        &["attestation targets an unknown claim hash"],
    );
}

#[test]
fn an_attestation_that_is_not_content_addressed_is_rejected() {
    rejected_after(
        |repo| {
            let mut attestation = an_attestation_of_nothing();
            put(
                &mut attestation,
                "id",
                Value::str(format!("attestation:test:sha256:{}", "0".repeat(64)).as_str()),
            );
            add_provenance(repo, O2, attestation);
        },
        &["id does not match its content digest"],
    );
}

#[test]
fn merged_trust_written_by_hand_is_rejected() {
    rejected_after(
        |repo| {
            let path = format!("{ZLIB}/generation-entities.jsonl");
            let mut entities = rows(repo, &path);
            let index = position(&entities, |entity| entity.entry("trust").unwrap().is_some());
            claim_authority(at_mut(&mut entities[index], "trust"));
            let lines: String = entities
                .iter()
                .map(|entity| canonical(entity).unwrap() + "\n")
                .collect();
            repo.write(&path, &lines);
            let index_digest = jcs_sha256(&Value::List(entities)).unwrap();
            repo.edit_json(&format!("{ZLIB}/generation.json"), |manifest| {
                manifest.insert(
                    "entity_index_sha256".to_owned(),
                    Value::str(index_digest.as_str()),
                );
                let entry = at_mut(manifest.get_mut("files").unwrap(), "entities");
                put(
                    entry,
                    "sha256",
                    Value::str(sha256_hex(lines.as_bytes()).as_str()),
                );
            });
        },
        &["generation-entities.jsonl differs from the assembly of its shards"],
    );
}

#[test]
fn a_generation_that_a_consumer_cannot_load_is_rejected() {
    rejected_after(
        |repo| append_byte(repo, &format!("{ZLIB}/generation-aliases.jsonl")),
        &["alias index digest mismatch"],
    );
}

#[test]
fn a_renamed_generation_is_rejected() {
    rejected_after(
        |repo| {
            repo.replace(
                &format!("{ZLIB}/generation.json"),
                "\"generation_id\": \"phase1/",
                "\"generation_id\": \"phase2/",
            );
        },
        &["generation.json differs from the assembly of its shards"],
    );
}

#[test]
fn files_that_no_builder_writes_are_rejected() {
    rejected_after(
        |repo| repo.write(&format!("{O2}/notes.txt"), "by hand\n"),
        &["O2/notes.txt is not written by any builder"],
    );
    rejected_after(
        |repo| repo.write("datasets/fkb/extra.jsonl", "{}\n"),
        &["datasets/fkb/extra.jsonl is not written by any builder"],
    );
    // A whole dataset that keeps every rule but was put there by hand.
    rejected_after(
        |repo| {
            common::copy_tree(
                &repo.path(COMPILERDB),
                &repo.path("datasets/fkb/compilerdb/abi-probe/2.0.0"),
            );
        },
        &["abi-probe/2.0.0/dataset.json is not written by any builder"],
    );
}

#[test]
fn a_missing_dataset_or_generation_is_rejected() {
    rejected_after(
        |repo| repo.remove(&format!("{ZLIB}/O0/dataset.json")),
        &["O0/dataset.json is missing"],
    );
    rejected_after(
        |repo| repo.remove(&format!("{ZLIB}/generation.json")),
        &["generation.json is missing"],
    );
    rejected_after(
        |repo| fs::remove_dir_all(repo.path(COMPILERDB)).unwrap(),
        &["missing datasets/fkb/compilerdb/abi-probe/1.0.0/dataset.json"],
    );
}

#[cfg(unix)]
#[test]
fn a_symbolic_link_is_rejected() {
    rejected_after(
        |repo| {
            std::os::unix::fs::symlink("dataset.json", repo.path(&format!("{O2}/alias.json")))
                .unwrap();
        },
        &["O2/alias.json is a symbolic link"],
    );
}

/// The content behind the link is the committed one, so that only the link can
/// reject the copy.
#[cfg(unix)]
#[test]
fn a_symbolic_link_on_the_way_to_the_datasets_is_rejected() {
    for directory in ["datasets", "datasets/fkb"] {
        rejected_after(
            |repo| {
                let elsewhere = repo.path("elsewhere");
                fs::rename(repo.path(directory), &elsewhere).unwrap();
                std::os::unix::fs::symlink(&elsewhere, repo.path(directory)).unwrap();
            },
            &[&format!("{directory} is a symbolic link")],
        );
    }
}

#[test]
fn a_dataset_that_a_consumer_cannot_load_is_rejected() {
    rejected_after(
        |repo| {
            reseal(repo, O2, "compatibility", |rows| {
                put(&mut rows[0], "dataset_id", Value::str("phase1/other"));
            });
        },
        &["alias row dataset_id does not match shard dataset_id"],
    );
}

#[test]
fn evidence_listed_twice_is_rejected() {
    rejected_after(
        |repo| {
            reseal_jsonl_only(repo, O2, "provenance", |records| {
                let index = position(records, |row| text(row, "id").starts_with("evidence:"));
                let twice = records[index].clone();
                records.insert(index, twice);
            });
        },
        &["duplicate evidence id evidence:"],
    );
}

#[test]
fn a_record_that_cites_missing_evidence_is_rejected() {
    rejected_after(
        |repo| {
            reseal(repo, O2, "semantic", |records| {
                let missing = format!("evidence:source:sha256:{}", "0".repeat(64));
                let refs = list_mut(at_mut(&mut records[0], "evidence_refs"));
                refs.push(Value::str(missing.as_str()));
                refs.sort_by(|a, b| a.as_str().unwrap().cmp(b.as_str().unwrap()));
                reclaim(&mut records[0]);
            });
        },
        &["references unknown evidence 'evidence:source:sha256:000"],
    );
}

/// The catalogs are shared by every library and toolchain. A change that no
/// check of a dataset compares must leave the dataset as it is.
#[test]
fn a_catalog_change_that_no_check_reads_changes_no_dataset() {
    let repo = Repo::copy();
    for catalog in [
        "catalog/licenses.toml",
        "catalog/matrix.toml",
        "toolchains/toolchains.toml",
    ] {
        repo.append(catalog, "\n# A note that no check reads.\n");
    }
    assert_clean(&check(&repo));
}

/// What a check does compare still decides what the dataset holds.
#[test]
fn a_catalog_change_that_a_check_reads_changes_the_dataset() {
    let licenses = format!("{O2}/libraries.jsonl differs from the rebuild");
    rejected_after(
        |repo| {
            repo.replace_after(
                "catalog/licenses.toml",
                "id = \"Zlib\"",
                "\"licenses/zlib.LICENSE\"",
                "\"LICENSE\"",
            );
        },
        &[&licenses],
    );
}
