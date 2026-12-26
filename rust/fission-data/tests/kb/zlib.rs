//! The zlib vertical slice: what the committed datasets hold, and that the
//! builder writes them again byte for byte.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use fission_data::kb::common::sha256_hex;
use fission_data::kb::envelope::{compute_claim_sha256, compute_record_sha256, Provenance};
use fission_data::kb::extractors::extractors_for_kind;
use fission_data::kb::generation::{build_generation, Shard};
use fission_data::kb::provenance::verify_evidence;
use fission_data::kb::references::{
    normalize_references, validate_legacy_aliases, validate_reference_closure, KnownIds,
};
use fission_data::kb::registry::validate_fpk2_semantics;
use fission_data::kb::self_identification;
use fission_data::kb::semantic::fact_claim_sha256;
use fission_data::kb::zlib::{
    build_zlib, rulesets, COMPATIBILITY_FILE, COMPATIBILITY_KIND, DOMAIN_TABLES, VARIANTS,
};
use fission_data::value::Value;

use crate::support::{
    assert_same_files, committed, files, member, member_mut, rejects, repository_root, rows, set,
    text, value, version_root, GENERATION_ID,
};

/// What a variant holds. Functions are (all, implementations, definitions,
/// instances), types are (all, structural, layouts).
struct Counts {
    functions: (usize, usize, usize, usize),
    types: (usize, usize, usize),
    symbols: usize,
    aliases: usize,
    /// Implementations that their own bytes identify.
    identified: usize,
}

const EXPECTED: [Counts; 3] = [
    Counts {
        functions: (456, 152, 152, 152),
        types: (404, 202, 202),
        symbols: 152,
        aliases: 354,
        identified: 139,
    },
    Counts {
        functions: (390, 130, 130, 130),
        types: (356, 178, 178),
        symbols: 130,
        aliases: 308,
        identified: 107,
    },
    Counts {
        functions: (411, 137, 137, 137),
        types: (370, 185, 185),
        symbols: 137,
        aliases: 322,
        identified: 114,
    },
];

fn variants() -> impl Iterator<Item = (&'static str, &'static Shard)> {
    VARIANTS
        .into_iter()
        .zip(committed().shards.iter().map(|shard| shard.shard()))
}

fn o2() -> &'static Shard {
    committed().shards[1].shard()
}

fn domain<'a>(shard: &'a Shard, name: &str) -> &'a [Value] {
    &shard.rows_by_domain[name]
}

fn of_kind<'a>(shard: &'a Shard, name: &str, kind: &'a str) -> impl Iterator<Item = &'a Value> {
    domain(shard, name)
        .iter()
        .filter(move |row| text(row, &["record_kind"]) == kind)
}

fn first<'a>(shard: &'a Shard, name: &str, kind: &'a str) -> &'a Value {
    of_kind(shard, name, kind).next().unwrap()
}

fn by_entity<'a>(shard: &'a Shard, name: &str, kind: &'a str) -> BTreeMap<&'a str, &'a Value> {
    of_kind(shard, name, kind)
        .map(|row| (text(row, &["entity_id"]), row))
        .collect()
}

fn by_legacy_id<'a>(shard: &'a Shard, name: &str, kind: &'a str) -> BTreeMap<&'a str, &'a Value> {
    of_kind(shard, name, kind)
        .map(|row| (text(row, &["legacy_ids", "0"]), row))
        .collect()
}

fn length(row: &Value, path: &[&str]) -> usize {
    member(row, path).length().unwrap()
}

fn provenance(shard: &Shard, prefix: &str) -> Vec<Value> {
    shard
        .evidence
        .iter()
        .filter(|row| text(row, &["id"]).starts_with(prefix))
        .cloned()
        .collect()
}

fn known(shard: &Shard) -> KnownIds {
    let ids = |prefix| {
        provenance(shard, prefix)
            .iter()
            .map(|row| text(row, &["id"]).to_owned())
            .collect::<BTreeSet<_>>()
    };
    KnownIds {
        evidence: ids(""),
        attestations: ids("attestation:"),
        ..KnownIds::default()
    }
}

/// `records` with the one that has the entity id of `changed` replaced.
fn replaced(records: &[Value], changed: &Value) -> Vec<Value> {
    let id = text(changed, &["entity_id"]);
    records
        .iter()
        .map(|record| {
            if text(record, &["entity_id"]) == id {
                changed.clone()
            } else {
                record.clone()
            }
        })
        .collect()
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn table_rows(directory: &Path, kind: u16, file: &str) -> Vec<Value> {
    let data = read(&directory.join(format!("{file}.fpk")));
    let mut reader = validate_fpk2_semantics(
        &data,
        kind,
        &extractors_for_kind(i128::from(kind)).unwrap(),
        &committed().validators.registry,
    )
    .unwrap();
    assert_eq!(reader.info().kind, kind);
    (0..reader.info().record_count)
        .map(|ordinal| value(&reader.get_row(ordinal).unwrap()))
        .collect()
}

#[test]
fn a_manifest_states_the_digests_of_all_nine_domains() {
    for (variant, shard) in variants() {
        let directory = version_root().join(variant);
        assert_eq!(
            text(&shard.manifest, &["dataset_id"]),
            format!("phase1/zlib/1.3.1/linux-x86_64-gcc-13.3.0/{variant}")
        );
        let domains = member(&shard.manifest, &["domains"]).as_map().unwrap();
        assert_eq!(domains.len(), 9);
        let compatibility = member(&shard.manifest, &["compatibility"]);
        assert_eq!(*member(compatibility, &["kind"]), Value::Int(29));
        let tables = domains
            .iter()
            .map(|(name, info)| (info, &shard.rows_by_domain[name]))
            .chain([(compatibility, &shard.compatibility_rows)]);
        for (info, records) in tables {
            let jsonl = read(&directory.join(text(info, &["jsonl"])));
            let table = read(&directory.join(text(info, &["fpk"])));
            assert_eq!(sha256_hex(&jsonl), text(info, &["jsonl_sha256"]));
            assert_eq!(sha256_hex(&table), text(info, &["fpk_sha256"]));
            let count = Value::Int(records.len() as i128);
            assert_eq!(*member(info, &["record_count"]), count);
            assert_eq!(
                jsonl.iter().filter(|byte| **byte == b'\n').count(),
                records.len()
            );
        }
    }
}

#[test]
fn the_tables_hold_the_rows_and_their_trust_recomputes() {
    let validators = &committed().validators;
    for (variant, shard) in variants() {
        let directory = version_root().join(variant);
        for (name, kind, file) in DOMAIN_TABLES {
            assert_eq!(table_rows(&directory, kind, file), domain(shard, name));
        }
        assert_eq!(
            table_rows(&directory, COMPATIBILITY_KIND, COMPATIBILITY_FILE),
            shard.compatibility_rows
        );

        let evidence = provenance(shard, "evidence:");
        let attestations = provenance(shard, "attestation:");
        assert!(!attestations.is_empty());
        assert_eq!(evidence.len() + attestations.len(), shard.evidence.len());
        for row in &evidence {
            assert_eq!(verify_evidence(row).unwrap(), text(row, &["id"]));
        }

        validate_reference_closure(&shard.records, &known(shard)).unwrap();
        let rulesets = rulesets();
        for record in &shard.records {
            validators
                .rules
                .validate_record_against_provenance(
                    record,
                    &Provenance {
                        evidence_records: &evidence,
                        attestations: &attestations,
                        authority_registry: &validators.authority,
                        rulesets: &rulesets,
                        conflicts_by_claim: None,
                        claim_authors: None,
                    },
                )
                .unwrap();
        }
    }
}

#[test]
fn the_datasets_hold_the_zlib_data_and_its_provenance() {
    let root = repository_root();
    for ((variant, shard), expected) in variants().zip(EXPECTED) {
        let count = |name, kind| of_kind(shard, name, kind).count();
        assert_eq!(
            (
                domain(shard, "function").len(),
                count("function", "implementation"),
                count("function", "definition"),
                count("function", "instance"),
            ),
            expected.functions
        );
        assert_eq!(
            (
                domain(shard, "type").len(),
                count("type", "structural"),
                count("type", "layout"),
            ),
            expected.types
        );
        assert_eq!(domain(shard, "symbol").len(), expected.symbols);

        // An implementation is tested exactly if the committed check of it
        // passed.
        let checks = value(&fs::read_to_string(root.join(self_identification::PATH)).unwrap());
        let mut identified = 0;
        for row in of_kind(shard, "function", "implementation") {
            let id = text(row, &["entity_id"]);
            let outcome = match text(&checks, &["implementations", id, "result"]) {
                "pass" => {
                    identified += 1;
                    ("tested", "strong_hint")
                }
                "fail" => ("unverified", "blocked"),
                other => panic!("{id}: {other}"),
            };
            let scope = member(row, &["trust", "scopes", "0"]);
            assert_eq!(
                (
                    text(scope, &["verification"]),
                    text(scope, &["consumer_policy"])
                ),
                outcome,
                "{id}"
            );
        }
        assert_eq!(identified, expected.identified, "{variant}");

        let semantics = domain(shard, "semantic");
        assert_eq!(semantics.len(), 94);
        let mut claims = BTreeSet::new();
        let mut facts = 0;
        for record in semantics {
            let scope = member(record, &["trust", "scopes", "0"]);
            assert_eq!(text(scope, &["verification"]), "unverified");
            assert_eq!(text(scope, &["consumer_policy"]), "blocked");
            let references = member(record, &["payload", "references"]).clone();
            let library = member(record, &["library_ref"]).clone();
            assert!(matches!(&references, Value::List(items) if items.contains(&library)));
            let entity_id = member(record, &["entity_id"]);
            for fact in member(record, &["payload"]).items_of("facts").unwrap() {
                facts += 1;
                let claim = fact_claim_sha256(&fact, entity_id, member(record, &["applicability"]))
                    .unwrap();
                assert_eq!(text(&fact, &["claim_sha256"]), claim);
                claims.insert(claim);
                let scope = member(&fact, &["trust", "scopes", "0"]);
                assert_eq!(text(scope, &["verification"]), "unverified");
                assert_eq!(text(scope, &["consumer_policy"]), "blocked");
                assert!(fact.entry("verification").unwrap().is_none());
                assert!(fact.entry("analysis_use").unwrap().is_none());
            }
        }
        assert_eq!((facts, claims.len()), (1406, 1406));

        let library = &domain(shard, "library")[0];
        assert_eq!(text(library, &["payload", "name"]), "zlib");
        assert_eq!(text(library, &["payload", "version"]), "1.3.1");
        assert_eq!(length(library, &["payload", "public_api_symbols"]), 94);

        assert_eq!(domain(shard, "compiler").len(), 3);
        let compiler = first(shard, "compiler", "compiler");
        let build = |role: &str| {
            of_kind(shard, "compiler", "build")
                .find(|row| text(row, &["payload", "build_role"]) == role)
                .unwrap()
        };
        let (library_build, runtime_build) = (build("library"), build("runtime-fixture"));
        assert_eq!(
            text(library_build, &["payload", "compiler_ref"]),
            text(compiler, &["entity_id"])
        );
        assert_eq!(text(library_build, &["payload", "optimization"]), variant);
        assert_eq!(text(runtime_build, &["payload", "optimization"]), variant);
        assert_ne!(
            text(library_build, &["entity_id"]),
            text(runtime_build, &["entity_id"])
        );

        let raw_path = root.join(format!(
            "fixtures/phase1/observations/zlib_compress_roundtrip.{variant}.raw.json"
        ));
        let raw_bytes = read(&raw_path);
        let raw = value(std::str::from_utf8(&raw_bytes).unwrap());
        let plan = first(shard, "runtime", "plan");
        let observation = first(shard, "runtime", "observation");
        let builds = Value::List(vec![member(runtime_build, &["entity_id"]).clone()]);
        assert_eq!(*member(plan, &["applicability", "build_refs"]), builds);
        assert_eq!(
            *member(observation, &["applicability", "build_refs"]),
            builds
        );
        assert_eq!(text(observation, &["trust", "derivation"]), "measured");
        assert_eq!(
            text(observation, &["payload", "raw_observation_sha256"]),
            sha256_hex(&raw_bytes)
        );
        assert_eq!(
            text(observation, &["payload", "stdout"]),
            text(&raw, &["stdout"])
        );
        assert_eq!(text(&raw, &["zlib", "optimization"]), variant);
        assert_eq!(
            member(&raw, &["zlib", "flags"]),
            member(runtime_build, &["payload", "flags"])
        );
        assert_eq!(
            member(&raw, &["fixture_compile", "flags"]),
            member(runtime_build, &["payload", "fixture_flags"])
        );
        assert_eq!(
            text(runtime_build, &["payload", "fixture_sha256"]),
            text(&raw, &["fixture_sha256"])
        );
        assert!(text(&raw, &["stdout"]).contains("crc32=a4ec469b compressed=35 output=27"));
        assert_eq!(text(observation, &["payload", "contract_result"]), "pass");

        let record = &domain(shard, "pattern")[0];
        let pattern = member(record, &["payload"]);
        let raw = value(
            &fs::read_to_string(root.join("fixtures/phase1/pattern/pattern_fixture.raw.json"))
                .unwrap(),
        );
        let positive = member(&raw, &["functions", "phase1_pattern_target"]);
        let negative = member(&raw, &["functions", "phase1_pattern_negative"]);
        assert_eq!(length(pattern, &["targets"]), 0);
        assert_eq!(length(pattern, &["references"]), 0);
        assert!(record.entry("library_ref").unwrap().is_none());
        assert!(member(record, &["applicability"])
            .entry("build_refs")
            .unwrap()
            .is_none());
        let needle = text(pattern, &["pattern_hex"]);
        assert!(text(positive, &["bytes_hex"]).starts_with(needle));
        assert!(!text(negative, &["bytes_hex"]).contains(needle));
        assert_eq!(
            text(pattern, &["positive_bytes_sha256"]),
            text(positive, &["sha256"])
        );
        assert_eq!(
            text(pattern, &["negative_bytes_sha256"]),
            text(negative, &["sha256"])
        );

        let kinds: BTreeSet<&str> = shard
            .evidence
            .iter()
            .map(|row| text(row, &["kind"]))
            .collect();
        for kind in [
            "source-archive",
            "toolchain",
            "license",
            "runtime-raw-observation",
            "pattern-fixture",
            "source-citation",
        ] {
            assert!(kinds.contains(kind), "{variant}: no {kind} evidence");
        }
    }
}

#[test]
fn every_v1_id_resolves_to_the_record_that_lists_it() {
    for ((variant, shard), expected) in variants().zip(EXPECTED) {
        let functions = by_entity(shard, "function", "implementation");
        let layouts = by_entity(shard, "type", "layout");
        let aliases = validate_legacy_aliases(&shard.compatibility_rows, &shard.records).unwrap();
        assert_eq!(shard.compatibility_rows.len(), expected.aliases);
        assert_eq!(aliases.len(), expected.aliases);

        for (database, file, field, prefix, records) in [
            (
                "functions",
                "functions",
                "function_id",
                "fnimpl:",
                &functions,
            ),
            ("types", "types", "type_id", "typelayout:", &layouts),
        ] {
            let path = repository_root().join(format!(
                "databases/{database}/zlib/1.3.1/linux-x86_64-gcc-13.3.0/{variant}/{file}.jsonl"
            ));
            for row in rows(&path) {
                let legacy_id = text(&row, &[field]);
                let target = &aliases[legacy_id];
                assert!(target.starts_with(prefix), "{legacy_id} -> {target}");
                let legacy_ids = member(records[target.as_str()], &["legacy_ids"]);
                assert!(
                    matches!(legacy_ids, Value::List(ids) if ids.contains(&Value::str(legacy_id)))
                );
            }
        }
    }
}

#[test]
fn functions_keep_their_identity_across_optimization_levels() {
    let shards: Vec<&Shard> = variants().map(|(_, shard)| shard).collect();
    let implementations: Vec<_> = shards
        .iter()
        .map(|shard| by_legacy_id(shard, "function", "implementation"))
        .collect();
    let instances: Vec<_> = shards
        .iter()
        .map(|shard| by_entity(shard, "function", "instance"))
        .collect();
    let definitions: Vec<_> = shards
        .iter()
        .map(|shard| by_entity(shard, "function", "definition"))
        .collect();
    let symbols: Vec<BTreeSet<&str>> = shards
        .iter()
        .map(|shard| {
            domain(shard, "symbol")
                .iter()
                .map(|row| text(row, &["entity_id"]))
                .collect()
        })
        .collect();

    let library_builds: BTreeSet<&str> = shards
        .iter()
        .map(|shard| {
            let build = of_kind(shard, "compiler", "build")
                .find(|row| text(row, &["payload", "build_role"]) == "library")
                .unwrap();
            text(build, &["entity_id"])
        })
        .collect();
    assert_eq!(library_builds.len(), 3);

    let mut in_all = 0;
    let mut in_two_only = false;
    for (left, right) in [(0, 1), (0, 2), (1, 2)] {
        for (function, one) in &implementations[left] {
            let Some(other) = implementations[right].get(function) else {
                continue;
            };
            let instance = text(one, &["payload", "instance_ref"]);
            let symbol = text(one, &["payload", "symbol_ref"]);
            assert_eq!(instance, text(other, &["payload", "instance_ref"]));
            assert_eq!(symbol, text(other, &["payload", "symbol_ref"]));
            let definition = text(instances[left][instance], &["payload", "definition_ref"]);
            assert_eq!(
                definition,
                text(instances[right][instance], &["payload", "definition_ref"])
            );
            for side in [left, right] {
                assert!(definitions[side].contains_key(definition));
                assert!(symbols[side].contains(symbol));
            }
            assert_ne!(text(one, &["entity_id"]), text(other, &["entity_id"]));
            assert_ne!(
                member(one, &["applicability", "build_refs"]),
                member(other, &["applicability", "build_refs"])
            );
            if implementations.iter().all(|map| map.contains_key(function)) {
                in_all += usize::from((left, right) == (0, 1));
            } else {
                in_two_only = true;
            }
        }
    }
    assert!(in_all > 100);
    assert!(in_two_only, "no function is in only two variants");
}

#[test]
fn types_keep_their_structure_across_optimization_levels() {
    let shards: Vec<&Shard> = variants().map(|(_, shard)| shard).collect();
    let layouts: Vec<_> = shards
        .iter()
        .map(|shard| by_legacy_id(shard, "type", "layout"))
        .collect();
    let structures: Vec<_> = shards
        .iter()
        .map(|shard| by_entity(shard, "type", "structural"))
        .collect();

    let mut shared = 0;
    for (type_id, one) in &layouts[0] {
        let (Some(two), Some(three)) = (layouts[1].get(type_id), layouts[2].get(type_id)) else {
            continue;
        };
        shared += 1;
        let all = [*one, *two, *three];
        let distinct = |path: &[&str]| {
            all.iter()
                .map(|row| text(row, path))
                .collect::<BTreeSet<_>>()
                .len()
        };
        assert_eq!(distinct(&["entity_id"]), 3);
        assert_eq!(distinct(&["payload", "type_ref"]), 1);
        assert_eq!(distinct(&["payload", "layout_sha256"]), 1);
        assert_eq!(distinct(&["payload", "structural_sha256"]), 1);
        let structural = text(one, &["payload", "type_ref"]);
        for variant in &structures {
            assert_eq!(
                text(variant[structural], &["payload", "structural_sha256"]),
                text(one, &["payload", "structural_sha256"])
            );
        }
    }
    assert!(shared > 100);
}

#[test]
fn closure_rejects_mistyped_and_inconsistent_references() {
    let shard = o2();
    let known = known(shard);
    validate_reference_closure(&shard.records, &known).unwrap();
    let rejected = |changed: &Value| {
        assert!(validate_reference_closure(&replaced(&shard.records, changed), &known).is_err());
    };

    let mut symbol = domain(shard, "symbol")[0].clone();
    let type_entity = member(&domain(shard, "type")[0], &["entity_id"]).clone();
    set(
        member_mut(&mut symbol, &["payload"]),
        "definition_refs",
        Value::List(vec![type_entity]),
    );
    rejected(&symbol);

    let mut implementation = first(shard, "function", "implementation").clone();
    let compiler = member(first(shard, "compiler", "compiler"), &["entity_id"]).clone();
    set(
        member_mut(&mut implementation, &["applicability"]),
        "build_refs",
        Value::List(vec![compiler]),
    );
    rejected(&implementation);

    let mut symbol = domain(shard, "symbol")[0].clone();
    match member_mut(&mut symbol, &["payload", "references"]) {
        Value::List(references) => {
            references.pop();
        }
        other => panic!("references: {}", other.repr()),
    }
    rejected(&symbol);
}

#[test]
fn a_pattern_may_target_a_compiler_but_not_a_build() {
    let shard = o2();
    let known = known(shard);
    let with_target = |target: &Value| {
        let mut pattern = domain(shard, "pattern")[0].clone();
        set(
            member_mut(&mut pattern, &["payload"]),
            "targets",
            Value::List(vec![target.clone()]),
        );
        normalize_references(&mut pattern).unwrap();
        validate_reference_closure(&replaced(&shard.records, &pattern), &known)
    };
    let entity = |row: &Value| member(row, &["entity_id"]).clone();
    with_target(&entity(first(shard, "compiler", "compiler"))).unwrap();
    assert!(with_target(&entity(first(shard, "compiler", "build"))).is_err());
    assert!(with_target(&entity(&domain(shard, "runtime")[0])).is_err());
}

fn from_hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

#[test]
fn the_toolchain_pattern_targets_the_compiler_descriptor() {
    let raw_bytes =
        read(&repository_root().join("fixtures/phase1/pattern/toolchain_comment.raw.json"));
    let raw = value(std::str::from_utf8(&raw_bytes).unwrap());
    for (_, shard) in variants() {
        let rules: Vec<&Value> = domain(shard, "pattern")
            .iter()
            .filter(|row| text(row, &["payload", "pattern_kind"]) == "toolchain-metadata")
            .collect();
        let [record] = rules[..] else {
            panic!("expected one toolchain-metadata pattern");
        };
        let rule = member(record, &["payload"]);
        let compiler = member(first(shard, "compiler", "compiler"), &["entity_id"]).clone();
        assert_eq!(*member(rule, &["targets"]), Value::List(vec![compiler]));
        assert_eq!(text(rule, &["section"]), ".comment");
        assert_eq!(text(rule, &["match", "kind"]), "substring");
        let needle = text(rule, &["match", "text"]);
        assert_eq!(needle, "GCC: (GNU) 13.3.0");
        for variant in member(&raw, &["positive"]).as_map().unwrap().values() {
            assert!(
                matches!(member(variant, &["comment_strings"]), Value::List(strings)
                    if strings.contains(&Value::str(needle)))
            );
            let comment = from_hex(text(variant, &["comment_hex"]));
            assert_eq!(
                comment.split(|byte| *byte == 0).next(),
                Some(needle.as_bytes())
            );
        }
        // The negative is a program that another toolchain linked: it has a
        // `.comment` of its own, without the string.
        assert_ne!(text(&raw, &["negative", "image"]), text(&raw, &["image"]));
        let foreign = from_hex(text(&raw, &["negative", "comment_hex"]));
        assert!(!foreign.is_empty());
        assert!(!foreign
            .windows(needle.len())
            .any(|window| window == needle.as_bytes()));

        let cited = record.items_of("evidence_refs").unwrap();
        let digest = sha256_hex(&raw_bytes);
        assert!(shard.evidence.iter().any(|row| {
            cited.contains(member(row, &["id"]))
                && text(row, &["kind"]) == "pattern-fixture"
                && text(row, &["payload", "sha256"]) == digest
        }));
    }
}

#[test]
fn alias_rows_that_disagree_with_the_records_are_rejected() {
    let shard = o2();
    let aliases = &shard.compatibility_rows;
    let rejected = |aliases: &[Value]| {
        assert!(validate_legacy_aliases(aliases, &shard.records).is_err());
    };
    rejected(&aliases[..aliases.len() - 1]);

    let layout = member(first(shard, "type", "layout"), &["entity_id"]).clone();
    let mut extra = aliases.clone();
    extra.push(Value::table([
        (
            "legacy_id",
            Value::str("type:zlib:1.3.1:linux-x86_64:prototype:fake"),
        ),
        ("target_ref", layout.clone()),
        (
            "dataset_id",
            member(&shard.manifest, &["dataset_id"]).clone(),
        ),
        ("namespace", Value::str("type")),
    ]));
    rejected(&extra);

    let changed = |at: usize, key: &str, item: Value| {
        let mut rows = aliases.clone();
        set(&mut rows[at], key, item);
        rows
    };
    let namespace = |wanted: &str| {
        aliases
            .iter()
            .position(|row| text(row, &["namespace"]) == wanted)
            .unwrap()
    };
    let other = if text(&aliases[0], &["namespace"]) == "function" {
        "type"
    } else {
        "function"
    };
    let implementation = member(first(shard, "function", "implementation"), &["entity_id"]).clone();
    rejected(&changed(0, "dataset_id", Value::str("other/dataset")));
    rejected(&changed(0, "namespace", Value::str(other)));
    rejected(&changed(namespace("function"), "target_ref", layout));
    rejected(&changed(namespace("type"), "target_ref", implementation));
}

#[test]
fn a_fact_claim_binds_its_subject_and_applicability() {
    let record = domain(o2(), "semantic")
        .iter()
        .find(|row| length(row, &["payload", "facts"]) > 0)
        .unwrap();
    let fact = member(record, &["payload", "facts", "0"]);
    let subject = member(record, &["entity_id"]);
    let applicability = member(record, &["applicability"]);
    let claim = fact_claim_sha256(fact, subject, applicability).unwrap();
    assert_eq!(claim, text(fact, &["claim_sha256"]));

    let other = Value::str("semantic:zlib:1.3.1:other");
    assert_ne!(
        claim,
        fact_claim_sha256(fact, &other, applicability).unwrap()
    );
    let mut elsewhere = applicability.clone();
    set(
        member_mut(&mut elsewhere, &["targets", "0"]),
        "architecture",
        Value::str("aarch64"),
    );
    assert_ne!(claim, fact_claim_sha256(fact, subject, &elsewhere).unwrap());
}

#[test]
fn fact_trust_must_match_its_recomputation() {
    let shard = o2();
    let validators = &committed().validators;
    let evidence = provenance(shard, "evidence:");
    let attestations = provenance(shard, "attestation:");
    let rulesets = rulesets();
    let against = Provenance {
        evidence_records: &evidence,
        attestations: &attestations,
        authority_registry: &validators.authority,
        rulesets: &rulesets,
        conflicts_by_claim: None,
        claim_authors: None,
    };
    let mut record = domain(shard, "semantic")
        .iter()
        .find(|row| length(row, &["payload", "facts"]) > 0)
        .unwrap()
        .clone();
    validators
        .rules
        .validate_record_against_provenance(&record, &against)
        .unwrap();

    set(
        member_mut(
            &mut record,
            &["payload", "facts", "0", "trust", "scopes", "0"],
        ),
        "consumer_policy",
        Value::str("hint"),
    );
    let digest = Value::Str(compute_record_sha256(&record).unwrap());
    set(&mut record, "record_sha256", digest);
    validators.rules.validate_record(&record).unwrap();
    assert!(validators
        .rules
        .validate_record_against_provenance(&record, &against)
        .is_err());
}

#[test]
fn a_license_and_a_toolchain_do_not_carry_a_source_verified_claim() {
    let shard = o2();
    let validators = &committed().validators;
    let evidence = provenance(shard, "evidence:");
    let rulesets = rulesets();
    let against = Provenance {
        evidence_records: &evidence,
        attestations: &[],
        authority_registry: &validators.authority,
        rulesets: &rulesets,
        conflicts_by_claim: None,
        claim_authors: None,
    };
    // A semantic record has no attestation, so only its origin rests on the
    // evidence it refers to.
    let mut record = domain(shard, "semantic")[0].clone();
    let archive = evidence
        .iter()
        .find(|row| text(row, &["kind"]) == "source-archive")
        .map(|row| member(row, &["id"]))
        .unwrap();
    let Value::List(refs) = member_mut(&mut record, &["evidence_refs"]) else {
        panic!("evidence_refs is a list");
    };
    refs.retain(|reference| reference != archive);
    let claim = Value::Str(compute_claim_sha256(&record).unwrap());
    set(&mut record, "claim_sha256", claim);
    let digest = Value::Str(compute_record_sha256(&record).unwrap());
    set(&mut record, "record_sha256", digest);
    validators.rules.validate_record(&record).unwrap();
    assert_eq!(text(&record, &["trust", "origin"]), "source_verified");

    rejects(
        validators
            .rules
            .validate_record_against_provenance(&record, &against),
        "record trust origin 'source_verified' does not match derived origin 'identified'",
    );
}

#[test]
fn a_rebuild_reproduces_the_committed_files_byte_for_byte() {
    let root = repository_root();
    let out = tempfile::tempdir().unwrap();
    for variant in VARIANTS {
        build_zlib(&root, &out.path().join(variant), variant).unwrap();
        assert_same_files(&version_root().join(variant), &out.path().join(variant));
    }
    build_generation(&root, out.path(), GENERATION_ID).unwrap();
    assert_eq!(files(out.path()).len(), 3);
    assert_same_files(&version_root(), out.path());
}
