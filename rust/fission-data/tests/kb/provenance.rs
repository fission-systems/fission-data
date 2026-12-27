//! Evidence, attestations and authorities.

use std::collections::BTreeSet;

use fission_data::error::Result;
use fission_data::kb::authority::AuthorityRegistry;
use fission_data::kb::common::jcs_sha256;
use fission_data::kb::provenance::{
    derive_origin, make_attestation, make_evidence, verify_attestations, verify_evidence, Approval,
    Verification, VerifiedAttestationSet,
};
use fission_data::value::Value;

use crate::support::{member, text, value, with};

fn claim() -> String {
    jcs_sha256(&value(r#"{"claim": "demo"}"#)).unwrap()
}

fn rulesets() -> Value {
    value(
        r#"{"schema_version": "2.0.0", "identity_ruleset_version": "1.0.0",
            "layout_ruleset_version": "1.0.0", "trust_policy_version": "1.0.0"}"#,
    )
}

fn scope_of(architecture: &str, abi: &str) -> Value {
    value(&format!(
        r#"{{"languages": ["c"], "targets": [{{"architecture": "{architecture}", "os": "linux",
            "binary_format": "elf", "endianness": "little", "pointer_width": 64,
            "data_model": "LP64", "abi_ref": "{abi}"}}]}}"#
    ))
}

fn scope() -> Value {
    scope_of("x86_64", "abi:sysv-amd64")
}

fn human() -> Value {
    value(
        r#"{"authority_id": "reviewer-one", "name": "Reviewer One", "kind": "human",
            "independent": true}"#,
    )
}

fn tool() -> Value {
    value(
        r#"{"authority_id": "fixture-runner", "name": "fixture-runner", "kind": "tool",
            "independent": true}"#,
    )
}

fn source() -> Value {
    make_evidence("source", &value(r#"{"file": "a.c", "line": 1}"#)).unwrap()
}

fn test_log() -> Value {
    make_evidence("test-log", &value(r#"{"exit": 0}"#)).unwrap()
}

fn id(record: &Value) -> String {
    text(record, &["id"]).to_owned()
}

fn registry_of(authorities: &[Value]) -> AuthorityRegistry {
    let document = Value::table([
        ("schema_version", Value::Int(1)),
        ("registry_version", Value::str("test-1")),
        ("authorities", Value::List(authorities.to_vec())),
    ]);
    AuthorityRegistry::from_document(&document).unwrap()
}

fn authority(name: &Value, roles: &str) -> Value {
    Value::table([
        ("id", member(name, &["authority_id"]).clone()),
        ("name", member(name, &["name"]).clone()),
        ("kind", member(name, &["kind"]).clone()),
        ("roles", value(roles)),
        ("scope", scope()),
    ])
}

fn registry() -> AuthorityRegistry {
    registry_of(&[
        authority(&human(), r#"["review"]"#),
        authority(&tool(), r#"["test", "proof"]"#),
    ])
}

/// What may differ from the approval a case starts with.
struct Says {
    scope: Value,
    author: Option<Value>,
    evidence_refs: Vec<String>,
    rulesets: Value,
    status: &'static str,
}

impl Default for Says {
    fn default() -> Self {
        Self {
            scope: scope(),
            author: None,
            evidence_refs: vec![id(&source())],
            rulesets: rulesets(),
            status: "valid",
        }
    }
}

fn attest(kind: &str, says: Says) -> Value {
    let author = says
        .author
        .unwrap_or_else(|| if kind == "review" { human() } else { tool() });
    let mut approval = Approval::new(&author, &says.evidence_refs);
    approval.status = says.status;
    make_attestation(kind, &claim(), &says.rulesets, &says.scope, &approval).unwrap()
}

fn attestation(kind: &str) -> Value {
    attest(kind, Says::default())
}

fn by(author: Value) -> Value {
    attest(
        "review",
        Says {
            author: Some(author),
            ..Says::default()
        },
    )
}

struct Against {
    evidence: Vec<Value>,
    claim_authors: Option<Value>,
    registry: AuthorityRegistry,
}

impl Default for Against {
    fn default() -> Self {
        Self {
            evidence: vec![source(), test_log()],
            claim_authors: None,
            registry: registry(),
        }
    }
}

fn verify_against(attestations: &[Value], against: Against) -> Result<VerifiedAttestationSet> {
    let claim = Value::Str(claim());
    let rulesets = rulesets();
    verify_attestations(
        attestations,
        &Verification {
            evidence_records: &against.evidence,
            claim_sha256s: std::slice::from_ref(&claim),
            rulesets: &rulesets,
            claim_authors: against.claim_authors.as_ref(),
            authority_registry: &against.registry,
        },
    )
}

fn verify(attestations: &[Value]) -> Result<VerifiedAttestationSet> {
    verify_against(attestations, Against::default())
}

#[track_caller]
fn refused(attestation: Value) {
    assert!(verify(std::slice::from_ref(&attestation)).is_err());
}

#[test]
fn valid_attestations_are_verified_and_sorted() {
    let review = attestation("review");
    let test = attestation("test");
    let verified = verify(&[test.clone(), review.clone()]).unwrap();
    let found: Vec<String> = verified.attestations().iter().map(id).collect();
    let mut expected = vec![id(&review), id(&test)];
    expected.sort();
    assert_eq!(found, expected);
    let evidence = BTreeSet::from([id(&source()), id(&test_log())]);
    assert_eq!(verified.evidence_ids(), &evidence);
}

#[test]
fn a_proof_may_come_from_an_independent_tool() {
    let verified = verify(&[attestation("proof")]).unwrap();
    assert_eq!(verified.attestations().len(), 1);
}

#[test]
fn a_tampered_attestation_or_evidence_record_is_refused() {
    let review = attestation("review");
    refused(with(&review, "result", Value::str("reject")));
    let zeros = format!("attestation:review:sha256:{}", "0".repeat(64));
    refused(with(&review, "id", Value::Str(zeros)));
    let payload = value(r#"{"file": "a.c", "line": 2}"#);
    assert!(verify_evidence(&with(&source(), "payload", payload)).is_err());
    let without_it = Against {
        evidence: vec![test_log()],
        ..Against::default()
    };
    assert!(verify_against(&[review], without_it).is_err());
}

#[test]
fn author_name_is_required_while_independence_and_human_kind_are_optional() {
    refused(by(value(
        r#"{"name": " ", "kind": "human", "independent": true}"#,
    )));
    let tool_reviewer = value(
        r#"{"authority_id": "reviewer-tool", "name": "Reviewer Tool", "kind": "tool",
            "independent": false}"#,
    );
    let ai_reviewer = value(
        r#"{"authority_id": "reviewer-ai", "name": "Reviewer AI", "kind": "ai-assisted",
            "independent": false}"#,
    );
    let make_against = || Against {
        registry: registry_of(&[
            authority(&tool_reviewer, r#"["review"]"#),
            authority(&ai_reviewer, r#"["review"]"#),
        ]),
        ..Against::default()
    };
    let by_tool = attest(
        "review",
        Says {
            author: Some(tool_reviewer.clone()),
            ..Says::default()
        },
    );
    let by_ai = attest(
        "review",
        Says {
            author: Some(ai_reviewer.clone()),
            ..Says::default()
        },
    );
    assert_eq!(
        verify_against(&[by_tool], make_against())
            .unwrap()
            .attestations()
            .len(),
        1
    );
    assert_eq!(
        verify_against(&[by_ai], make_against())
            .unwrap()
            .attestations()
            .len(),
        1
    );
}

#[test]
fn self_review_is_allowed() {
    let review = attestation("review");
    let authored_by = |name: &str| Against {
        claim_authors: Some(Value::table([(
            claim().as_str(),
            Value::List(vec![Value::str(name)]),
        )])),
        ..Against::default()
    };
    let same = verify_against(
        std::slice::from_ref(&review),
        authored_by("  reviewer   ONE "),
    )
    .unwrap();
    assert_eq!(same.attestations().len(), 1);
    let other = verify_against(&[review], authored_by("Original Author")).unwrap();
    assert_eq!(other.attestations().len(), 1);
}

#[test]
fn stale_and_other_ruleset_attestations_are_not_active() {
    let stale = attest(
        "review",
        Says {
            status: "stale",
            ..Says::default()
        },
    );
    let other = attest(
        "test",
        Says {
            rulesets: with(&rulesets(), "trust_policy_version", Value::str("2.0.0")),
            ..Says::default()
        },
    );
    let verified = verify(&[stale, other]).unwrap();
    assert!(verified.attestations().is_empty());
}

#[test]
fn unknown_and_missing_evidence_are_refused() {
    let unknown = format!("evidence:source:sha256:{}", "0".repeat(64));
    for evidence_refs in [vec![unknown], Vec::new()] {
        refused(attest(
            "review",
            Says {
                evidence_refs,
                ..Says::default()
            },
        ));
    }
}

#[test]
fn the_registry_must_grant_actor_role_name_and_scope() {
    refused(by(with(
        &human(),
        "authority_id",
        Value::str("not-registered"),
    )));
    refused(by(with(&human(), "name", Value::str("Different Person"))));
    let limited = Against {
        registry: registry_of(&[authority(&human(), r#"["test"]"#)]),
        ..Against::default()
    };
    assert!(verify_against(&[attestation("review")], limited).is_err());
    let posing = with(&human(), "kind", Value::str("tool"));
    let posing = with(&posing, "authority_id", Value::str("fixture-runner"));
    refused(attest(
        "test",
        Says {
            author: Some(posing),
            ..Says::default()
        },
    ));
    refused(attest(
        "review",
        Says {
            scope: scope_of("aarch64", "abi:aapcs64"),
            ..Says::default()
        },
    ));
}

#[test]
fn an_empty_registry_grants_nothing() {
    let registry = registry_of(&[]);
    assert!(registry.authorities().is_empty());
    let empty = Against {
        registry,
        ..Against::default()
    };
    assert!(verify_against(&[attestation("review")], empty).is_err());
}

/// The origin of a record whose evidence is of these kinds.
fn origin_of(kinds: &[&str]) -> &'static str {
    let evidence: Vec<Value> = kinds
        .iter()
        .map(|kind| make_evidence(kind, &value("{}")).unwrap())
        .collect();
    let refs = evidence.iter().map(|record| Value::Str(id(record)));
    let record = Value::table([("evidence_refs", Value::List(refs.collect()))]);
    derive_origin(&record, &evidence).unwrap()
}

#[test]
fn a_license_or_a_toolchain_does_not_verify_the_source() {
    for kinds in [
        &["license"][..],
        &["toolchain"],
        &["license", "toolchain"],
        &["binary", "license"],
        &["binary", "toolchain"],
        &["binary", "license", "toolchain"],
    ] {
        assert_eq!(origin_of(kinds), "identified", "{kinds:?}");
    }
}

#[test]
fn source_evidence_verifies_the_source() {
    for kinds in [
        &["source"][..],
        &["source-archive"],
        &["source-archive", "toolchain", "license"],
    ] {
        assert_eq!(origin_of(kinds), "source_verified", "{kinds:?}");
    }
    assert_eq!(origin_of(&[]), "unknown");
}

#[test]
fn a_claim_read_from_a_binary_stays_identified() {
    // Citing the source of the library does not show that the binary was built
    // from it.
    for kinds in [
        &["binary", "source"][..],
        &["binary", "source-archive", "toolchain", "license"],
    ] {
        assert_eq!(origin_of(kinds), "identified", "{kinds:?}");
    }
}
