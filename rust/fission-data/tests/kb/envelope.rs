//! Record envelopes and domain profiles.

use fission_data::kb::common::jcs_sha256;
use fission_data::kb::envelope::{
    compute_claim_sha256, compute_record_sha256, load_profiles, Profile, Rule, Rules,
    DEFAULT_PROFILES,
};
use fission_data::value::Value;

use crate::support::{repository_root, set, text, value, with, without};

fn target() -> Value {
    value(
        r#"{"architecture": "x86_64", "os": "linux", "binary_format": "elf",
            "endianness": "little", "pointer_width": 64, "data_model": "LP64",
            "abi_ref": "abi:sysv-amd64"}"#,
    )
}

fn build_ref() -> String {
    format!("build:zlib:1.3.1:sha256:{}", "b".repeat(64))
}

fn library_ref() -> Value {
    Value::str("library:native:zlib:1.3.1")
}

fn rules() -> Rules {
    Rules::load(&repository_root()).unwrap()
}

fn profiles() -> Vec<(Value, Value, Profile)> {
    load_profiles(&repository_root().join(DEFAULT_PROFILES)).unwrap()
}

fn profile(domain: &str, kind: &str) -> Profile {
    profiles()
        .into_iter()
        .find(|(d, k, _)| *d == Value::str(domain) && *k == Value::str(kind))
        .unwrap()
        .2
}

/// A trust object with one unverified scope over `applicability`.
fn trust_for(applicability: &Value) -> Value {
    let mut scope = Value::table([]);
    for key in ["languages", "targets", "build_refs", "conditions"] {
        if let Some(item) = applicability.entry(key).unwrap() {
            set(&mut scope, key, item.clone());
        }
    }
    let id = jcs_sha256(&scope).unwrap();
    set(&mut scope, "scope_id", Value::Str(id));
    set(&mut scope, "verification", Value::str("unverified"));
    set(&mut scope, "consumer_policy", Value::str("blocked"));
    set(&mut scope, "attestation_refs", value("[]"));
    set(&mut scope, "conflict_refs", value("[]"));
    Value::table([
        ("origin", Value::str("source_verified")),
        ("derivation", Value::str("deterministic_generated")),
        ("scopes", Value::List(vec![scope])),
    ])
}

fn seal(record: &mut Value) {
    let claim = compute_claim_sha256(record).unwrap();
    set(record, "claim_sha256", Value::Str(claim));
    let digest = compute_record_sha256(record).unwrap();
    set(record, "record_sha256", Value::Str(digest));
}

/// Sets the applicability of a record with the trust that goes with it.
fn apply(record: &mut Value, applicability: Value) {
    set(record, "trust", trust_for(&applicability));
    set(record, "applicability", applicability);
    seal(record);
}

fn applicability(record: &Value) -> Value {
    record.get("applicability").unwrap().clone()
}

fn make_record(domain: &str, kind: &str) -> Value {
    let profile = profile(domain, kind);
    let id = format!("{domain}:test:1:c:sha256:{}", "a".repeat(64));
    let evidence = format!("evidence:source:sha256:{}", "e".repeat(64));
    let mut applicability = Value::table([
        ("languages", value(r#"["c"]"#)),
        ("targets", Value::List(vec![target()])),
    ]);
    if profile.build_refs == Rule::Required {
        let builds = Value::List(vec![Value::Str(build_ref())]);
        set(&mut applicability, "build_refs", builds);
    }
    let mut record = Value::table([
        ("schema", Value::Str(format!("fission-kb/{domain}/2"))),
        ("domain", Value::str(domain)),
        ("record_kind", Value::str(kind)),
        ("entity_id", Value::str(id.as_str())),
        ("record_id", Value::str(id.as_str())),
        ("dataset_id", Value::str("test/dataset")),
        ("language", Value::str("c")),
        ("payload", Value::table([])),
        ("evidence_refs", Value::List(vec![Value::Str(evidence)])),
        ("attestation_refs", value("[]")),
    ]);
    if profile.library_ref != Rule::Forbidden {
        set(&mut record, "library_ref", library_ref());
    }
    apply(&mut record, applicability);
    record
}

#[track_caller]
fn accepted(record: &Value) {
    rules().validate_record(record).unwrap();
}

#[track_caller]
fn refused(record: &Value) {
    assert!(rules().validate_record(record).is_err());
}

#[test]
fn every_profile_accepts_a_record_of_its_shape() {
    let profiles = profiles();
    assert_eq!(profiles.len(), 20);
    for (domain, kind, profile) in profiles {
        if !profile.trust_envelope {
            continue;
        }
        let (domain, kind) = (domain.as_str().unwrap(), kind.as_str().unwrap());
        let record = make_record(domain, kind);
        if let Err(error) = rules().validate_record(&record) {
            panic!("{domain} {kind}: {error}");
        }
    }
}

#[test]
fn library_references_are_required_or_forbidden() {
    for (domain, kind) in [
        ("compiler", "build"),
        ("function", "definition"),
        ("function", "instance"),
        ("function", "implementation"),
        ("symbol", "symbol"),
        ("type", "structural"),
        ("type", "layout"),
        ("semantic", "record"),
        ("runtime", "observation"),
    ] {
        let mut record = without(&make_record(domain, kind), "library_ref");
        seal(&mut record);
        refused(&record);
    }
    for (domain, kind) in [("library", "package"), ("compiler", "compiler")] {
        let mut record = with(&make_record(domain, kind), "library_ref", library_ref());
        seal(&mut record);
        refused(&record);
    }
}

#[test]
fn build_references_are_required_or_forbidden() {
    for (domain, kind) in [
        ("function", "implementation"),
        ("type", "layout"),
        ("runtime", "observation"),
    ] {
        let mut record = make_record(domain, kind);
        let narrowed = without(&applicability(&record), "build_refs");
        apply(&mut record, narrowed);
        refused(&record);
    }
    for (domain, kind) in [
        ("compiler", "build"),
        ("library", "variant"),
        ("function", "definition"),
        ("symbol", "instance"),
        ("type", "structural"),
    ] {
        let mut record = make_record(domain, kind);
        let builds = Value::List(vec![Value::Str(build_ref())]);
        let narrowed = with(&applicability(&record), "build_refs", builds);
        apply(&mut record, narrowed);
        refused(&record);
    }
}

#[test]
fn provenance_primitives_carry_no_trust() {
    let primitive = value(
        r#"{"schema": "fission-kb/provenance/2", "domain": "provenance",
            "record_kind": "evidence"}"#,
    );
    accepted(&primitive);
    let digest = Value::Str("a".repeat(64));
    for (field, item) in [
        ("trust", value("{}")),
        ("attestation_refs", value("[]")),
        ("claim_sha256", digest.clone()),
        ("record_sha256", digest),
    ] {
        refused(&with(&primitive, field, item));
    }
}

#[test]
fn hashes_cover_legacy_ids_and_payload() {
    let alias = |name: &str| value(&format!(r#"["function:zlib:1.3.1:linux-x86_64:{name}"]"#));
    let mut record = make_record("function", "implementation");
    set(&mut record, "legacy_ids", alias("a.o:f"));
    seal(&mut record);
    accepted(&record);
    let claim = text(&record, &["claim_sha256"]).to_owned();
    refused(&with(&record, "legacy_ids", alias("b.o:g")));
    set(&mut record, "legacy_ids", alias("b.o:g"));
    seal(&mut record);
    assert_ne!(text(&record, &["claim_sha256"]), claim);
    accepted(&record);
    let payload = value(r#"{"verification": "reviewed"}"#);
    refused(&with(&record, "payload", payload));
}

#[test]
fn scopes_are_disjoint_and_within_the_applicability() {
    let record = make_record("function", "definition");
    let scope = |applicability: Value, verification: &str, policy: &str| {
        let mut scope = applicability;
        let id = jcs_sha256(&scope).unwrap();
        set(&mut scope, "scope_id", Value::Str(id));
        set(&mut scope, "verification", Value::str(verification));
        set(&mut scope, "consumer_policy", Value::str(policy));
        set(&mut scope, "attestation_refs", value("[]"));
        set(&mut scope, "conflict_refs", value("[]"));
        scope
    };
    let over = |languages: &str| {
        Value::table([
            ("languages", value(languages)),
            ("targets", Value::List(vec![target()])),
        ])
    };
    let with_scopes = |scopes: Vec<Value>| {
        let trust = with(record.get("trust").unwrap(), "scopes", Value::List(scopes));
        let mut copy = with(&record, "trust", trust);
        seal(&mut copy);
        copy
    };
    refused(&with_scopes(vec![
        scope(over(r#"["c"]"#), "tested", "strong_hint"),
        scope(value(r#"{"languages": ["c"]}"#), "reviewed", "hint"),
    ]));
    refused(&with_scopes(vec![scope(
        over(r#"["cpp"]"#),
        "unverified",
        "blocked",
    )]));
    let mut duplicate = record.clone();
    let targets = Value::List(vec![target(), target()]);
    let widened = with(&applicability(&record), "targets", targets);
    apply(&mut duplicate, widened);
    refused(&duplicate);
}
