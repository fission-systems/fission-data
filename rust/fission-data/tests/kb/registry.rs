//! The FPK kind registry and the semantic check of FPK2 tables.

use std::collections::BTreeMap;

use fission_data::error::{Error, Result};
use fission_data::kb::common::sha256_hex;
use fission_data::kb::extractors::{Extractor, Extractors};
use fission_data::kb::fpk2::{pack_fpk2, Cardinality, IndexSpec, IndexValue, KeyType, Record};
use fission_data::kb::registry::{
    load_registry, validate_fpk2_semantics, Registry, DEFAULT_REGISTRY,
};
use fission_data::value::Value;

use crate::support::{rejects, repository_root, value};

fn registry() -> Registry {
    load_registry(&repository_root().join(DEFAULT_REGISTRY)).unwrap()
}

/// An extractor of a member of the row, as text.
fn member(field: &'static str) -> Extractor {
    Box::new(move |_, row| {
        Ok(match value(row).entry(field)? {
            Some(Value::Int(number)) => Value::Str(number.to_string()),
            Some(found) => found.clone(),
            None => return Err(Error::key(field)),
        })
    })
}

/// An extractor of a list member of the row, empty if it is absent.
fn list(field: &'static str) -> Extractor {
    Box::new(move |_, row| {
        let row = value(row);
        Ok(row
            .entry(field)?
            .cloned()
            .unwrap_or_else(|| Value::List(Vec::new())))
    })
}

const FIELDS: [(&str, &str); 7] = [
    ("primary", "function_id"),
    ("code_sha256", "code_sha256"),
    ("normalized_code_sha256", "normalized_code_sha256"),
    ("size", "size"),
    ("symbol", "symbol"),
    ("build_ref", "build_ref"),
    ("instance_ref", "instance_ref"),
];

fn function_extractors() -> Extractors {
    FIELDS
        .iter()
        .map(|(name, field)| ((*name).to_owned(), member(field)))
        .collect()
}

/// A row of kind 20 and its keys.
fn function_row(i: usize) -> Record {
    let row = format!(
        r#"{{"function_id":"fn{i}","symbol":"sym{i}","size":{},"code_sha256":"{}","normalized_code_sha256":"{}","build_ref":"build:zlib:1.3.1:O{}","instance_ref":"fi{i}"}}"#,
        10 + i,
        sha256_hex(format!("raw-{i}").as_bytes()),
        sha256_hex(format!("norm-{i}").as_bytes()),
        i % 2
    );
    let extractors = function_extractors();
    let indexes = extractors
        .iter()
        .map(|(name, extractor)| {
            let key = extractor(0, &row).unwrap();
            (name.clone(), vec![IndexValue::from(&key)])
        })
        .collect();
    Record { row, indexes }
}

fn specs_of(registry: &Registry, kind: u16) -> BTreeMap<String, IndexSpec> {
    let mut specs = registry[&kind].index_specs();
    // The cases break cardinalities that the writer would otherwise refuse.
    for spec in specs.values_mut() {
        spec.cardinality = None;
    }
    specs
}

fn pack(kind: u16, rows: &[Record], specs: &BTreeMap<String, IndexSpec>) -> Vec<u8> {
    pack_fpk2(kind, rows, specs, 256).unwrap()
}

fn check(table: &[u8], kind: u16, extractors: &Extractors) -> Result<u64> {
    validate_fpk2_semantics(table, kind, extractors, &registry())
        .map(|reader| reader.info().record_count)
}

#[test]
fn the_registry_has_every_kind_and_index() {
    let registry = registry();
    assert!(registry.keys().copied().eq(20..30));
    assert!(registry[&20].allowed_formats.contains("fpk2"));
    let cardinality = |kind: u16, name: &str| registry[&kind].indexes[name].cardinality;
    assert_eq!(cardinality(20, "code_sha256"), Cardinality::ZeroOrOne);
    assert_eq!(cardinality(22, "fact"), Cardinality::ZeroOrMany);
    assert_eq!(cardinality(22, "trust_scope"), Cardinality::OneOrMany);
}

#[test]
fn a_table_of_row_keys_is_valid() {
    let rows: Vec<Record> = (0..4).map(function_row).collect();
    let table = pack(20, &rows, &specs_of(&registry(), 20));
    assert_eq!(check(&table, 20, &function_extractors()).unwrap(), 4);
}

/// A row of kind 22 whose keys are its lists.
fn semantic_row(entity: &str, facts: &str, predicates: &str, scopes: &str) -> Record {
    let row = format!(
        r#"{{"entity":"{entity}","facts":{facts},"predicates":{predicates},"trust_scopes":{scopes}}}"#
    );
    let keys = |text: &str| -> Vec<IndexValue> {
        value(text)
            .items()
            .unwrap()
            .iter()
            .map(IndexValue::from)
            .collect()
    };
    let indexes = BTreeMap::from([
        (
            "entity".to_owned(),
            vec![IndexValue::Text(entity.to_owned())],
        ),
        ("fact".to_owned(), keys(facts)),
        ("predicate".to_owned(), keys(predicates)),
        ("trust_scope".to_owned(), keys(scopes)),
    ]);
    Record { row, indexes }
}

#[test]
fn cardinalities_allow_zero_or_several_keys() {
    let extractors: Extractors = BTreeMap::from([
        ("entity".to_owned(), member("entity")),
        ("fact".to_owned(), list("facts")),
        ("predicate".to_owned(), list("predicates")),
        ("trust_scope".to_owned(), list("trust_scopes")),
    ]);
    let specs = specs_of(&registry(), 22);
    let first = semantic_row(
        "semantic:rec0",
        r#"["f1","f2"]"#,
        r#"["p1","p2"]"#,
        r#"["scope1","scope2"]"#,
    );
    let second = semantic_row("semantic:rec1", "[]", "[]", r#"["scope3"]"#);
    let table = pack(22, &[first.clone(), second.clone()], &specs);
    assert_eq!(check(&table, 22, &extractors).unwrap(), 2);

    // No trust scope violates one_or_many; no fact is allowed.
    let bad = semantic_row("semantic:rec1", "[]", "[]", "[]");
    let table = pack(22, &[first.clone(), bad], &specs);
    rejects(check(&table, 22, &extractors), "one_or_many");

    let mut unindexed = first;
    unindexed.indexes.remove("entity");
    let table = pack(22, &[unindexed, second], &specs);
    assert!(check(&table, 22, &extractors).is_err());
}

#[test]
fn a_key_that_its_row_does_not_give_is_rejected() {
    let mut rows: Vec<Record> = (0..2).map(function_row).collect();
    rows[1].indexes.insert(
        "symbol".to_owned(),
        vec![IndexValue::Text("not-the-row-symbol".into())],
    );
    let table = pack(20, &rows, &specs_of(&registry(), 20));
    assert!(check(&table, 20, &function_extractors()).is_err());
}

#[test]
fn the_registered_index_set_is_required() {
    let mut row = function_row(0);
    row.indexes.retain(|name, _| name == "primary");
    let mut specs = specs_of(&registry(), 20);
    specs.retain(|name, _| name == "primary");
    let table = pack(20, &[row], &specs);
    assert!(check(&table, 20, &function_extractors()).is_err());
    let primary = BTreeMap::from([("primary".to_owned(), member("function_id"))]);
    assert!(check(&table, 21, &primary).is_err());
}

#[test]
fn key_types_and_uniqueness_must_match_the_registry() {
    let specs = specs_of(&registry(), 20);
    let refused = |row: Record, specs: &BTreeMap<String, IndexSpec>| {
        let table = pack(20, &[row], specs);
        assert!(check(&table, 20, &function_extractors()).is_err());
    };
    let mut hashed = specs.clone();
    hashed.get_mut("primary").unwrap().key_type = KeyType::Sha256;
    let mut row = function_row(0);
    let digest = IndexValue::Text(sha256_hex(b"fn0"));
    row.indexes.insert("primary".to_owned(), vec![digest]);
    refused(row, &hashed);
    let mut shared = specs;
    shared.get_mut("primary").unwrap().unique = false;
    refused(function_row(0), &shared);
}

#[test]
fn a_failing_extractor_is_reported() {
    let table = pack(20, &[function_row(0)], &specs_of(&registry(), 20));
    let mut extractors = function_extractors();
    extractors.insert("symbol".to_owned(), member("missing-key"));
    rejects(
        check(&table, 20, &extractors),
        "canonical key for row 0 failed",
    );
}

#[test]
fn a_registry_with_other_index_tables_is_rejected() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("bad.toml");
    let text = concat!(
        "schema_version = 1\n[[kind]]\nid = 30\ndomain = \"x\"\n",
        "status = \"x\"\nallowed_formats = [\"fpk2\"]\nindexes = [\"a\"]\n",
        "[[kind.index]]\nname = \"b\"\nkey_type = \"utf8\"\nunique = true\n",
    );
    std::fs::write(&path, text).unwrap();
    rejects(load_registry(&path), "does not match [[kind.index]] names");
}
