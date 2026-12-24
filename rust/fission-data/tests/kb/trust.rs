//! Scoped trust and conflicts.

use std::collections::BTreeMap;

use fission_data::kb::authority::AuthorityRegistry;
use fission_data::kb::common::{jcs_sha256, to_json};
use fission_data::kb::provenance::{
    make_attestation, make_evidence, verify_attestations, Approval, Verification,
};
use fission_data::kb::trust::{
    applicability_intersection, canonical_conflict_record, find_conflicts, materialize_trust,
    normalize_scope, project_conflicts_for_claim,
};
use fission_data::value::Value;
use fission_kb::target::{ConsumerContext, TargetContext};
use fission_kb::trust::{resolve_trust, TrustDecision};

use crate::support::{member, text, value, with};

fn x86() -> Value {
    value(
        r#"{"architecture": "x86_64", "os": "linux", "binary_format": "elf",
            "endianness": "little", "pointer_width": 64, "data_model": "LP64",
            "abi_ref": "abi:sysv-amd64"}"#,
    )
}

fn aarch64() -> Value {
    let target = with(&x86(), "architecture", Value::str("aarch64"));
    with(&target, "abi_ref", Value::str("abi:aapcs64"))
}

fn scope(languages: &str, targets: &[Value]) -> Value {
    Value::table([
        ("languages", value(languages)),
        ("targets", Value::List(targets.to_vec())),
    ])
}

fn c(targets: &[Value]) -> Value {
    scope(r#"["c"]"#, targets)
}

fn rulesets() -> Value {
    value(
        r#"{"schema_version": "2.0.0", "identity_ruleset_version": "1.0.0",
            "layout_ruleset_version": "1.0.0", "trust_policy_version": "1.0.0"}"#,
    )
}

fn claim_hash(name: &str) -> String {
    jcs_sha256(&Value::table([("claim", Value::str(name))])).unwrap()
}

fn evidence() -> Value {
    let payload = value(&format!(
        r#"{{"file": "zlib.c", "sha256": "{}"}}"#,
        "0".repeat(64)
    ));
    make_evidence("source", &payload).unwrap()
}

fn author() -> Value {
    value(
        r#"{"authority_id": "reviewer-one", "name": "Independent Reviewer", "kind": "human",
            "independent": true}"#,
    )
}

fn authorities() -> AuthorityRegistry {
    AuthorityRegistry::from_document(&value(
        r#"{"schema_version": 1, "registry_version": "test-1", "authorities": [
            {"id": "reviewer-one", "name": "Independent Reviewer", "kind": "human",
             "roles": ["review", "test", "proof"]}]}"#,
    ))
    .unwrap()
}

/// What a test attestation says, apart from its kind and scope.
struct Says {
    claim: String,
    rulesets: Value,
    result: &'static str,
    status: &'static str,
}

impl Default for Says {
    fn default() -> Self {
        Self {
            claim: claim_hash("demo"),
            rulesets: rulesets(),
            result: "approve",
            status: "valid",
        }
    }
}

fn attest(kind: &str, applicability: &Value, says: Says) -> Value {
    let evidence_refs = vec![text(&evidence(), &["id"]).to_owned()];
    let author = author();
    let mut approval = Approval::new(&author, &evidence_refs);
    approval.result = says.result;
    approval.status = says.status;
    make_attestation(kind, &says.claim, &says.rulesets, applicability, &approval).unwrap()
}

fn attestation(kind: &str, applicability: &Value) -> Value {
    attest(kind, applicability, Says::default())
}

fn materialize(
    claim: &str,
    origin: &str,
    applicability: &Value,
    attestations: &[Value],
    conflicts: &[Value],
) -> Value {
    let claim = Value::str(claim);
    let evidence = [evidence()];
    let rulesets = rulesets();
    let authorities = authorities();
    let verified = verify_attestations(
        attestations,
        &Verification {
            evidence_records: &evidence,
            claim_sha256s: std::slice::from_ref(&claim),
            rulesets: &rulesets,
            claim_authors: None,
            authority_registry: &authorities,
        },
    )
    .unwrap();
    let claim = Value::table([
        ("claim_sha256", claim.clone()),
        ("origin", Value::str(origin)),
        ("derivation", Value::str("manual")),
        ("applicability", applicability.clone()),
    ]);
    materialize_trust(&claim, &verified, conflicts, &rulesets).unwrap()
}

fn demo(applicability: &Value, attestations: &[Value], conflicts: &[Value]) -> Value {
    materialize(
        &claim_hash("demo"),
        "source_verified",
        applicability,
        attestations,
        conflicts,
    )
}

fn conflict(applicability: Value) -> Value {
    Value::table([
        ("id", Value::str("conflict:1")),
        ("target_claim_sha256", Value::Str(claim_hash("demo"))),
        ("scope", applicability),
        ("status", Value::str("active")),
    ])
}

fn scopes(trust: &Value) -> Vec<Value> {
    trust.items_of("scopes").unwrap()
}

fn by_architecture(trust: &Value) -> BTreeMap<String, Value> {
    scopes(trust)
        .into_iter()
        .map(|scope| {
            let architecture = text(&scope, &["targets", "0", "architecture"]).to_owned();
            (architecture, scope)
        })
        .collect()
}

/// What the reader decides for one target.
fn decide(trust: &Value, target: &Value) -> TrustDecision {
    let entity = Value::table([("entity_id", Value::str("claim")), ("trust", trust.clone())]);
    let target = TargetContext::from_value(&to_json(target).unwrap()).unwrap();
    resolve_trust(
        &to_json(&entity).unwrap(),
        &ConsumerContext::new("c", target),
    )
    .unwrap()
}

fn outcome(scope: &Value) -> (&str, &str) {
    (
        text(scope, &["verification"]),
        text(scope, &["consumer_policy"]),
    )
}

fn decided(decision: &TrustDecision) -> (&str, &str) {
    (&decision.verification, &decision.consumer_policy)
}

#[test]
fn a_partial_conflict_splits_trust_into_disjoint_scopes() {
    let test = attestation("test", &c(&[x86()]));
    let trust = demo(
        &c(&[x86(), aarch64()]),
        std::slice::from_ref(&test),
        &[conflict(c(&[aarch64()]))],
    );
    assert_eq!(text(&trust, &["origin"]), "source_verified");
    assert_eq!(scopes(&trust).len(), 2);
    let by_architecture = by_architecture(&trust);
    let (x, a) = (&by_architecture["x86_64"], &by_architecture["aarch64"]);
    assert_eq!(outcome(x), ("tested", "strong_hint"));
    assert!(*member(x, &["conflict_refs"]) == value("[]"));
    assert_eq!(outcome(a), ("conflicting", "blocked"));
    assert!(*member(a, &["conflict_refs"]) == value(r#"["conflict:1"]"#));
    assert!(applicability_intersection(&c(&[x86()]), &c(&[aarch64()]))
        .unwrap()
        .is_none());
    let expected = Value::List(vec![member(&test, &["id"]).clone()]);
    assert!(*member(x, &["attestation_refs"]) == expected);

    let decision = decide(&trust, &x86());
    assert_eq!(decided(&decision), ("tested", "strong_hint"));
    assert!(decision.scope_id.is_some());
    assert_eq!(
        decided(&decide(&trust, &aarch64())),
        ("conflicting", "blocked")
    );
}

#[test]
fn a_conflict_splits_only_the_intersection() {
    let both = c(&[x86(), aarch64()]);
    let trust = demo(
        &both,
        &[attestation("test", &both)],
        &[conflict(c(&[x86()]))],
    );
    let by_architecture = by_architecture(&trust);
    assert_eq!(outcome(&by_architecture["x86_64"]).1, "blocked");
    assert_eq!(outcome(&by_architecture["aarch64"]).1, "strong_hint");
}

#[test]
fn regions_with_one_outcome_merge() {
    let both = c(&[x86(), aarch64()]);
    let trust = demo(&both, &[attestation("test", &both)], &[]);
    let scopes = scopes(&trust);
    assert_eq!(scopes.len(), 1);
    assert_eq!(scopes[0].items_of("targets").unwrap().len(), 2);
    assert_eq!(text(&scopes[0], &["consumer_policy"]), "strong_hint");
}

#[test]
fn the_origin_caps_the_policy_of_a_verification_level() {
    for (kind, verification, policy, origin) in [
        ("review", "reviewed", "hint", "source_verified"),
        ("test", "tested", "strong_hint", "source_verified"),
        ("proof", "proven", "authoritative", "source_verified"),
        ("review", "reviewed", "hint", "identified"),
        ("test", "tested", "hint", "identified"),
        ("proof", "proven", "hint", "identified"),
        ("proof", "proven", "blocked", "unknown"),
    ] {
        let trust = materialize(
            &claim_hash("demo"),
            origin,
            &c(&[x86()]),
            &[attestation(kind, &c(&[x86()]))],
            &[],
        );
        assert_eq!(
            outcome(&scopes(&trust)[0]),
            (verification, policy),
            "{kind} {origin}"
        );
    }
}

#[test]
fn stale_rejecting_and_other_ruleset_attestations_do_not_count() {
    let scope = c(&[x86()]);
    let other_rules = with(&rulesets(), "trust_policy_version", Value::str("2.0.0"));
    let ignored = [
        attest(
            "review",
            &scope,
            Says {
                status: "stale",
                ..Says::default()
            },
        ),
        attest(
            "review",
            &scope,
            Says {
                rulesets: other_rules,
                ..Says::default()
            },
        ),
        attest(
            "review",
            &scope,
            Says {
                result: "reject",
                ..Says::default()
            },
        ),
    ];
    let trust = demo(&scope, &ignored, &[]);
    let first = &scopes(&trust)[0];
    assert_eq!(outcome(first), ("unverified", "blocked"));
    assert!(*member(first, &["attestation_refs"]) == value("[]"));
}

#[test]
fn an_unmatched_context_is_blocked() {
    let trust = demo(&c(&[x86()]), &[attestation("test", &c(&[x86()]))], &[]);
    let unmatched = decide(&trust, &aarch64());
    assert_eq!(decided(&unmatched), ("unverified", "blocked"));
    assert_eq!(unmatched.reason.as_deref(), Some("unmatched"));
}

#[test]
fn scopes_cover_and_intersect() {
    let outer = normalize_scope(&scope(r#"["c", "cpp"]"#, &[x86(), aarch64()])).unwrap();
    let inner = normalize_scope(&c(&[x86()])).unwrap();
    assert!(outer.covers(&inner));
    assert!(!inner.covers(&outer));
    let shared =
        applicability_intersection(&scope(r#"["c", "cpp"]"#, &[x86()]), &c(&[x86(), aarch64()]))
            .unwrap()
            .unwrap();
    assert!(shared == c(&[x86()]));
}

fn layout_claim(id: &str, size: i128, targets: &[Value]) -> Value {
    Value::table([
        ("id", Value::str(format!("claim:{id}"))),
        ("claim_sha256", Value::Str(claim_hash(id))),
        ("target", Value::str("type:lib:1:c:struct:S")),
        ("aspect", Value::str("layout.size")),
        ("value", Value::Int(size)),
        ("applicability", c(targets)),
    ])
}

fn pair(conflict: &Value) -> Vec<String> {
    conflict
        .items_of("claims")
        .unwrap()
        .iter()
        .map(|claim| claim.as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn claims_conflict_where_they_overlap_and_differ() {
    let claims = [
        layout_claim("a", 16, &[x86(), aarch64()]),
        layout_claim("b", 24, &[x86()]),
        layout_claim("c", 32, &[aarch64()]),
        layout_claim("d", 16, &[aarch64()]),
    ];
    let conflicts = find_conflicts(&claims).unwrap();
    let pairs: Vec<Vec<String>> = conflicts.iter().map(pair).collect();
    for expected in [["a", "b"], ["a", "c"], ["c", "d"]] {
        let expected: Vec<String> = expected.map(|id| format!("claim:{id}")).to_vec();
        assert!(pairs.contains(&expected), "{expected:?}");
    }
    assert_eq!(pairs.len(), 3);
    let first = conflicts
        .iter()
        .find(|conflict| pair(conflict) == ["claim:a", "claim:b"])
        .unwrap();
    assert!(*member(first, &["scope", "targets"]) == Value::List(vec![x86()]));
}

#[test]
fn a_found_conflict_blocks_the_scope_it_covers() {
    let claims = [
        layout_claim("a", 16, &[x86(), aarch64()]),
        layout_claim("b", 24, &[x86()]),
    ];
    let found = find_conflicts(&claims).unwrap();
    assert_eq!(found.len(), 1);
    let hashes = Value::table([
        ("claim:a", Value::Str(claim_hash("a"))),
        ("claim:b", Value::Str(claim_hash("b"))),
    ]);
    let record = canonical_conflict_record(&found[0], &hashes).unwrap();
    assert_eq!(text(&record, &["schema"]), "fission-kb/conflict/1");
    assert_eq!(pair(&record), ["claim:a", "claim:b"]);
    assert!(*member(&record, &["scope", "targets"]) == Value::List(vec![x86()]));

    let projected =
        project_conflicts_for_claim(std::slice::from_ref(&record), "claim:a", &claim_hash("a"))
            .unwrap();
    assert_eq!(projected.len(), 1);
    assert_eq!(
        text(&projected[0], &["target_claim_sha256"]),
        claim_hash("a")
    );
    let both = c(&[x86(), aarch64()]);
    let attested = attest(
        "test",
        &both,
        Says {
            claim: claim_hash("a"),
            ..Says::default()
        },
    );
    let trust = materialize(
        &claim_hash("a"),
        "source_verified",
        &both,
        &[attested],
        &projected,
    );
    assert_eq!(decided(&decide(&trust, &x86())), ("conflicting", "blocked"));
    assert_eq!(
        decided(&decide(&trust, &aarch64())),
        ("tested", "strong_hint")
    );
    assert!(
        project_conflicts_for_claim(&[record], "claim:a", &"0".repeat(64)).is_err(),
        "a projection keeps the claim hash binding"
    );
}
