//! The common schemas, the registry and the documents agree with the code.

use std::fs;

use fission_data::kb::common::{VersionAxes, CANONICAL_PROFILE};
use fission_data::kb::fpk2::KeyType;
use fission_data::schema::validate;
use fission_data::text::load_toml;
use fission_data::value::Value;

use crate::support::{member, member_mut, repository_root, set, text, value, with, without};

fn document(relative: &str) -> String {
    fs::read_to_string(repository_root().join(relative)).unwrap()
}

/// What a common schema objects to.
fn errors(instance: &Value, schema: &str) -> Vec<String> {
    let schema = value(&document(&format!("schemas/common/{schema}")));
    validate(instance, &schema, "$").unwrap()
}

fn target() -> Value {
    value(
        r#"{"architecture": "x86_64", "os": "linux", "binary_format": "elf",
            "endianness": "little", "pointer_width": 64, "data_model": "LP64",
            "abi_ref": "abi:sysv-amd64"}"#,
    )
}

#[test]
fn the_target_context_schema() {
    let schema = "target-context.schema.json";
    assert!(errors(&target(), schema).is_empty());
    assert!(!errors(&without(&target(), "abi_ref"), schema).is_empty());
    let other = with(&target(), "architecture", Value::str("mips"));
    assert!(!errors(&other, schema).is_empty());
}

#[test]
fn the_version_axes_schema_agrees_with_the_code() {
    let axes = VersionAxes {
        pack_version: "1.0.0".into(),
        identity_ruleset_version: "1.0.0".into(),
        schema_version: "2.0.0".into(),
        layout_ruleset_version: "1.0.0".into(),
        trust_policy_version: "1.0.0".into(),
    };
    axes.validate().unwrap();
    let written = Value::table([
        ("pack_version", Value::Str(axes.pack_version)),
        (
            "identity_ruleset_version",
            Value::Str(axes.identity_ruleset_version),
        ),
        ("schema_version", Value::Str(axes.schema_version)),
        (
            "layout_ruleset_version",
            Value::Str(axes.layout_ruleset_version),
        ),
        (
            "trust_policy_version",
            Value::Str(axes.trust_policy_version),
        ),
    ]);
    let schema = "version-axes.schema.json";
    assert!(errors(&written, schema).is_empty());
    let empty = with(&written, "pack_version", Value::str(""));
    assert!(!errors(&empty, schema).is_empty());
}

#[test]
fn the_trust_and_envelope_schemas() {
    let hex = |digit: &str| digit.repeat(64);
    let build = format!("build:zlib:1.3.1:sha256:{}", hex("b"));
    let attestation = format!("attestation:test:sha256:{}", hex("c"));
    let entity = format!("fnimpl:zlib:1.3.1:c:sha256:{}", hex("d"));
    let mut trust = value(&format!(
        r#"{{"origin": "source_verified", "derivation": "manual", "scopes": [
            {{"scope_id": "{}", "languages": ["c"], "build_refs": ["{build}"],
              "verification": "tested", "consumer_policy": "strong_hint",
              "attestation_refs": ["{attestation}"], "conflict_refs": []}}]}}"#,
        hex("a")
    ));
    set(
        member_mut(&mut trust, &["scopes", "0"]),
        "targets",
        Value::List(vec![target()]),
    );
    let schema = "trust.schema.json";
    assert!(errors(&trust, schema).is_empty());
    let mut bad = trust.clone();
    set(
        member_mut(&mut bad, &["scopes", "0"]),
        "verification",
        Value::str("verified-by-vibes"),
    );
    assert!(!errors(&bad, schema).is_empty());
    // A stored trust object has scopes; blocked and unverified defaults are
    // the answer of a lookup.
    let empty = value(r#"{"origin": "unknown", "derivation": "manual", "scopes": []}"#);
    assert!(!errors(&empty, schema).is_empty());

    let mut envelope = value(&format!(
        r#"{{"schema": "fission-kb/functions/2", "domain": "function",
            "record_kind": "implementation", "entity_id": "{entity}",
            "record_id": "{entity}",
            "legacy_ids": ["function:zlib:1.3.1:linux-x86_64:deflate.o:deflate"],
            "dataset_id": "functions/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2",
            "language": "c", "library_ref": "library:native:zlib:1.3.1",
            "applicability": {{"languages": ["c"], "build_refs": ["{build}"]}},
            "payload": {{}}, "evidence_refs": ["evidence:source:sha256:{}"],
            "attestation_refs": ["{attestation}"],
            "claim_sha256": "{}", "record_sha256": "{}"}}"#,
        hex("e"),
        hex("f"),
        hex("1")
    ));
    set(
        member_mut(&mut envelope, &["applicability"]),
        "targets",
        Value::List(vec![target()]),
    );
    set(&mut envelope, "trust", trust);
    let schema = "envelope-v2.schema.json";
    assert!(errors(&envelope, schema).is_empty());
    // Separate lists of platforms are not part of a v2 applicability.
    let platforms = value(r#"{"languages": ["c"], "platforms": ["linux-x86_64"]}"#);
    assert!(!errors(&with(&envelope, "applicability", platforms), schema).is_empty());
}

#[test]
fn the_registry_matches_the_design() {
    let registry = load_toml(&repository_root().join("schemas/fpk-kinds.toml")).unwrap();
    assert!(*member(&registry, &["schema_version"]) == Value::Int(1));
    let kinds = registry.items_of("kind").unwrap();
    let ids: Vec<Value> = kinds.iter().map(|k| member(k, &["id"]).clone()).collect();
    assert!(ids == (20..30).map(Value::Int).collect::<Vec<_>>());
    let domains: Vec<&str> = kinds.iter().map(|k| text(k, &["domain"])).collect();
    assert_eq!(
        domains,
        [
            "function",
            "type",
            "semantic",
            "symbol",
            "library",
            "compiler",
            "provenance",
            "runtime",
            "pattern",
            "compatibility",
        ]
    );
    for kind in &kinds {
        let formats = member(kind, &["allowed_formats"]);
        assert!(formats.contains(&Value::str("fpk2")).unwrap());
        let tables = kind.items_of("index").unwrap();
        let names: Vec<Value> = tables
            .iter()
            .map(|index| member(index, &["name"]).clone())
            .collect();
        assert!(*member(kind, &["indexes"]) == Value::List(names));
        for index in &tables {
            assert!(KeyType::parse(text(index, &["key_type"])).is_some());
            assert!(matches!(member(index, &["unique"]), Value::Bool(_)));
        }
    }
    assert!(*member(&kinds[0], &["allowed_formats"]) == value(r#"["fpk1", "fpk2"]"#));
    // 20–22 are the kinds of the v1 databases; the audit in docs/FPK_KINDS.md
    // found the others free and gave them to FKB.
    let statuses: Vec<&str> = kinds.iter().map(|k| text(k, &["status"])).collect();
    assert_eq!(statuses[..3], ["existing"; 3]);
    assert_eq!(statuses[3..], ["allocated"; 7]);
    let indexes = member(&kinds[9], &["indexes"]);
    assert!(indexes.contains(&Value::str("legacy_id")).unwrap());
}

#[test]
fn the_documents_describe_the_formats() {
    let spec = document("docs/FPK2_SPEC.md");
    for heading in [
        "## 2. File layout",
        "## 3. Row storage",
        "## 4. Named index sections",
        "## 7. Versioning and compatibility",
    ] {
        assert!(spec.contains(heading), "{heading}");
    }
    let design = document("docs/KNOWLEDGE_BASE_DESIGN.md");
    for name in [
        "FPK2_SPEC.md",
        "trust.scopes",
        "identity_ruleset_version",
        "observation:<library>:<version>:sha256:",
    ] {
        assert!(design.contains(name), "{name}");
    }
    let canonicalization = document("docs/CANONICALIZATION.md");
    assert!(canonicalization.contains(CANONICAL_PROFILE));
    assert!(canonicalization.contains("tests/golden/fkb_canonical_vectors.json"));
}

/// The published schemas accept the golden release and distribution manifests
/// that `fission-kb` parses, and refuse what it refuses by shape.
#[test]
fn the_release_manifest_schemas() {
    for (golden, schema) in [
        ("release_manifest.json", "release-manifest.schema.json"),
        (
            "distribution_manifest.json",
            "distribution-manifest.schema.json",
        ),
    ] {
        let schema = value(&document(&format!("schemas/{schema}")));
        let manifest = value(&document(&format!("tests/golden/{golden}")));
        let errors = |instance: &Value| validate(instance, &schema, "$").unwrap();
        assert_eq!(errors(&manifest), Vec::<String>::new(), "{golden}");
        for field in ["schema", "version", "tag", "knowledge_breaking_changes"] {
            assert!(
                !errors(&without(&manifest, field)).is_empty(),
                "{golden} without {field}"
            );
        }
        let own_digest = with(&manifest, "manifest_sha256", Value::str("0".repeat(64)));
        assert!(!errors(&own_digest).is_empty(), "{golden} with its digest");
    }
}
