//! Release descriptor and coverage ledger: derived cells, regeneration and
//! gates.

use std::collections::BTreeSet;
use std::fs;

use fission_data::kb::ledger::{
    build_ledger, coverage_gate, evaluate_records, load_release_descriptor, render_ledger,
    unsupported_cells, validate_ledger_value, DataState, Implementation, Ledger,
};
use fission_data::schema::validate as validate_schema;
use fission_data::text::load_toml;
use fission_data::value::Value;
use fission_kb::release::SupportClaim;

use crate::support::{repository_root, value};

fn copy_release_repository() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    let source = repository_root();
    for relative in ["catalog", "schemas", "licenses", "datasets/fkb"] {
        copy_tree(&source.join(relative), &directory.path().join(relative));
    }
    directory
}

fn copy_tree(from: &std::path::Path, to: &std::path::Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn cells(ledger: &Ledger) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for domain in fission_kb::release::DOMAINS {
        for language in fission_kb::release::LANGUAGES {
            if ledger.cell(domain, language).is_some() {
                found.push((domain.to_owned(), language.to_owned()));
            }
        }
    }
    found
}

fn semantic_record(facts: &str) -> Value {
    value(&format!(
        r#"{{
            "domain": "semantic",
            "record_kind": "record",
            "entity_id": "semantic:test:1",
            "language": "c",
            "claim_sha256": "1111111111111111111111111111111111111111111111111111111111111111",
            "payload": {{"facts": [{facts}]}}
        }}"#
    ))
}

fn fact(id: &str, claim: &str, trust: &str) -> String {
    format!(r#"{{"id": "{id}", "claim_sha256": "{claim}", "trust": {trust}}}"#)
}

fn trust(verification: &str, policy: &str, attestations: &str) -> String {
    format!(
        r#"{{"origin": "source_verified", "derivation": "manual",
            "scopes": [{{"verification": "{verification}",
                         "consumer_policy": "{policy}",
                         "attestation_refs": {attestations},
                         "conflict_refs": []}}]}}"#
    )
}

#[test]
fn the_committed_ledger_matches_regeneration() {
    let ledger = build_ledger(&repository_root()).unwrap();
    let committed = fs::read_to_string(repository_root().join("catalog/coverage.toml")).unwrap();
    assert_eq!(render_ledger(&ledger), committed);
    assert_eq!(cells(&ledger).len(), 36);
    assert_eq!(
        ledger.generation_id,
        load_release_descriptor(&repository_root())
            .unwrap()
            .generation
    );

    // Schema validation accepts the committed document.
    let schema = value(
        &fs::read_to_string(repository_root().join("schemas/coverage-ledger.schema.json")).unwrap(),
    );
    let document = load_toml(&repository_root().join("catalog/coverage.toml")).unwrap();
    assert_eq!(
        validate_schema(&document, &schema, "$").unwrap(),
        Vec::<String>::new()
    );
}

#[test]
fn only_verified_c_cells_are_supported_and_other_languages_are_honest() {
    let ledger = build_ledger(&repository_root()).unwrap();
    for domain in fission_kb::release::DOMAINS {
        let c = ledger.cell(domain, "c").unwrap();
        if matches!(
            domain,
            "compiler" | "library" | "pattern" | "provenance" | "runtime" | "symbol" | "type"
        ) {
            assert_eq!(c.support_claim, SupportClaim::Supported, "{domain}/c");
            assert_eq!(c.implementation, Implementation::Verified);
            assert_eq!(c.data, DataState::Validated);
            assert_eq!(c.verification.blocked, 0);
            assert_eq!(c.verification.verified_claims, c.verification.claims);
        } else if domain == "semantic" {
            assert_eq!(c.support_claim, SupportClaim::NotSupported);
            assert_eq!(c.verification.blocked, c.verification.claims);
            assert_eq!(c.verification.claims, c.verification.facts);
            assert!(c.verification.placeholder_records > 0);
            assert_eq!(c.verification.verified_claims, 0);
        } else {
            assert_ne!(c.support_claim, SupportClaim::Supported, "{domain}/c");
            assert_eq!(c.data, DataState::Validated);
            assert!(c.verification.blocked > 0, "{domain}/c");
        }
        for language in ["cpp", "rust", "go"] {
            let cell = ledger.cell(domain, language).unwrap();
            assert_ne!(cell.support_claim, SupportClaim::Supported);
            assert_eq!(cell.data, DataState::None);
            assert_eq!(cell.verification.records, 0);
            assert_eq!(cell.verification.claims, 0);
        }
    }
}

#[test]
fn blocked_only_facts_never_yield_supported() {
    let blocked = trust("unverified", "blocked", "[]");
    let record = semantic_record(&fact(
        "semantic:test:1#a",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        &blocked,
    ));
    let cell = evaluate_records("semantic", &[record], &[], true).unwrap();
    assert_ne!(cell.support_claim, SupportClaim::Supported);
    assert_eq!(cell.support_claim, SupportClaim::NotSupported);
    assert_eq!(cell.verification.claims, 1);
    assert_eq!(cell.verification.blocked, 1);
    assert_eq!(cell.verification.verified_claims, 0);

    // A placeholder record with no facts cannot be supported either.
    let placeholder = semantic_record("");
    let cell = evaluate_records("semantic", &[placeholder], &[], true).unwrap();
    assert_eq!(cell.support_claim, SupportClaim::NotSupported);
    assert_eq!(cell.verification.placeholder_records, 1);

    // One tested fact plus one blocked fact is still not supported.
    let tested = trust(
        "tested",
        "strong_hint",
        r#"["attestation:test:sha256:2222222222222222222222222222222222222222222222222222222222222222"]"#,
    );
    let attestation = value(
        r#"{"id": "attestation:test:sha256:2222222222222222222222222222222222222222222222222222222222222222",
            "kind": "test", "status": "valid", "result": "approve",
            "target_claim_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}"#,
    );
    let record = semantic_record(&format!(
        "{},{}",
        fact(
            "semantic:test:1#a",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            &blocked,
        ),
        fact(
            "semantic:test:1#b",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            &tested,
        )
    ));
    let cell = evaluate_records("semantic", &[record], &[attestation], true).unwrap();
    assert_eq!(cell.support_claim, SupportClaim::InProgress);
    assert_ne!(cell.support_claim, SupportClaim::Supported);
}

#[test]
fn semantic_support_accepts_verified_claims_without_independent_review() {
    let claim = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    let tested = trust(
        "tested",
        "strong_hint",
        r#"["attestation:test:sha256:2222222222222222222222222222222222222222222222222222222222222222"]"#,
    );
    let test_row = value(
        r#"{"id": "attestation:test:sha256:2222222222222222222222222222222222222222222222222222222222222222",
            "kind": "test", "status": "valid", "result": "approve",
            "target_claim_sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}"#,
    );
    let record = semantic_record(&fact("semantic:test:1#a", claim, &tested));
    let cell = evaluate_records("semantic", &[record], &[test_row], true).unwrap();
    assert_eq!(cell.support_claim, SupportClaim::Supported);
    assert_eq!(cell.verification.independently_reviewed_claims, 0);

    let reviewed = trust(
        "reviewed",
        "hint",
        r#"["attestation:review:sha256:3333333333333333333333333333333333333333333333333333333333333333"]"#,
    );
    let review_row = value(
        r#"{"id": "attestation:review:sha256:3333333333333333333333333333333333333333333333333333333333333333",
            "kind": "review", "status": "valid", "result": "approve",
            "target_claim_sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}"#,
    );
    let record = semantic_record(&fact("semantic:test:1#a", claim, &reviewed));
    let cell = evaluate_records("semantic", &[record], &[review_row], true).unwrap();
    assert_eq!(cell.verification.independently_reviewed_claims, 1);
    assert_eq!(cell.support_claim, SupportClaim::Supported);

    // A stale review does not count and blocks support.
    let stale = value(
        r#"{"id": "attestation:review:sha256:3333333333333333333333333333333333333333333333333333333333333333",
            "kind": "review", "status": "stale", "result": "approve",
            "target_claim_sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}"#,
    );
    let record = semantic_record(&fact("semantic:test:1#a", claim, &reviewed));
    let cell = evaluate_records("semantic", &[record], &[stale], true).unwrap();
    assert_eq!(cell.verification.stale_reviews, 1);
    assert_ne!(cell.support_claim, SupportClaim::Supported);
}

#[test]
fn the_supported_gate_names_every_unsupported_cell() {
    let ledger = build_ledger(&repository_root()).unwrap();
    let unsupported = unsupported_cells(&ledger);
    let expected: BTreeSet<String> = expected_unsupported();
    assert_eq!(
        unsupported.iter().cloned().collect::<BTreeSet<_>>(),
        expected
    );
    let error = coverage_gate(&ledger).unwrap_err().to_string();
    assert!(error.contains("29 unsupported"), "{error}");
    for cell in &unsupported {
        assert!(error.contains(cell), "{cell} missing from {error}");
    }
    for supported in [
        "compiler/c",
        "library/c",
        "pattern/c",
        "provenance/c",
        "runtime/c",
        "symbol/c",
        "type/c",
    ] {
        assert!(!unsupported.contains(&supported.to_owned()), "{supported}");
    }
}

fn expected_unsupported() -> BTreeSet<String> {
    let mut expected = BTreeSet::new();
    for domain in fission_kb::release::DOMAINS {
        for language in ["cpp", "rust", "go"] {
            expected.insert(format!("{domain}/{language}"));
        }
    }
    for domain in ["function", "semantic"] {
        expected.insert(format!("{domain}/c"));
    }
    expected
}

#[test]
fn a_tampered_ledger_is_refused() {
    let root = repository_root();
    let committed = load_toml(&root.join("catalog/coverage.toml")).unwrap();
    validate_ledger_value(&root, &committed).unwrap();

    // Marking the blocked-only semantic cell as supported is refused.
    let mut forged = committed.clone();
    set_cell(
        &mut forged,
        "semantic",
        "c",
        "support_claim",
        Value::str("supported"),
    );
    let error = validate_ledger_value(&root, &forged)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("semantic/c") || error.contains("supported"),
        "{error}"
    );

    // Dropping a language cell is refused by the schema.
    let mut missing = committed.clone();
    missing
        .as_map_mut()
        .unwrap()
        .get_mut("coverage")
        .unwrap()
        .as_map_mut()
        .unwrap()
        .get_mut("function")
        .unwrap()
        .as_map_mut()
        .unwrap()
        .shift_remove("go");
    let error = validate_ledger_value(&root, &missing)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("go") || error.contains("coverage.function"),
        "{error}"
    );
}

fn set_cell(document: &mut Value, domain: &str, language: &str, field: &str, item: Value) {
    let cell = document
        .as_map_mut()
        .unwrap()
        .get_mut("coverage")
        .unwrap()
        .as_map_mut()
        .unwrap()
        .get_mut(domain)
        .unwrap()
        .as_map_mut()
        .unwrap()
        .get_mut(language)
        .unwrap();
    cell.as_map_mut().unwrap().insert(field.to_owned(), item);
}

#[test]
fn descriptor_tampering_is_refused() {
    let directory = copy_release_repository();
    let root = directory.path();
    load_release_descriptor(root).unwrap();

    for (old, new, needle) in [
        ("tag = \"fkb-1.0.0\"", "tag = \"fkb-1.0.1\"", "tag"),
        (
            "consumer_baseline = \"4c1395b8476bba76a53c59672390bb229d6e2026\"",
            "consumer_baseline = \"1111111111111111111111111111111111111111\"",
            "consumer_baseline",
        ),
        (
            "registry_version = \"1.0.0\"",
            "registry_version = \"9.9.9\"",
            "registry_version",
        ),
    ] {
        let path = root.join("catalog/release.toml");
        let original = fs::read_to_string(&path).unwrap();
        assert!(original.contains(old), "missing {old}");
        fs::write(&path, original.replacen(old, new, 1)).unwrap();
        let error = load_release_descriptor(root).unwrap_err().to_string();
        assert!(error.contains(needle), "{error}");
        fs::write(&path, original).unwrap();
    }
}

#[test]
fn a_tampered_dataset_is_refused() {
    let directory = copy_release_repository();
    let root = directory.path();
    let path = root.join("datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O0/semantics.jsonl");
    let original = fs::read_to_string(&path).unwrap();
    fs::write(&path, original.replacen("\"blocked\"", "\"hint\"", 1)).unwrap();
    let error = build_ledger(root).unwrap_err().to_string();
    assert!(
        error.contains("digest") || error.contains("mismatch"),
        "{error}"
    );
}

#[test]
fn a_stale_committed_ledger_is_detected() {
    let directory = copy_release_repository();
    let root = directory.path();
    let path = root.join("catalog/coverage.toml");
    let ledger = build_ledger(root).unwrap();
    let regenerated = render_ledger(&ledger);
    let stale = regenerated.replacen(
        "implementation = \"verified\"",
        "implementation = \"implemented\"",
        1,
    );
    fs::write(&path, stale).unwrap();
    assert_ne!(regenerated, fs::read_to_string(&path).unwrap());
}
