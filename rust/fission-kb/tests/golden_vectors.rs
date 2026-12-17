use std::path::PathBuf;

use fission_kb::canonical::{
    canonical_json, jcs_sha256, parse_canonical_json, parse_strict_json, sha256_hex,
    CANONICAL_PROFILE,
};
use fission_kb::trust::{max_consumer_policy, validate_consumer_policy};
use serde_json::Value;

fn repository_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

#[test]
fn python_golden_vectors_match_rust_canonical_implementation() {
    let fixture_path = repository_root().join("tests/golden/fkb_canonical_vectors.json");
    let fixture: Value = serde_json::from_slice(&std::fs::read(fixture_path).unwrap()).unwrap();
    assert_eq!(fixture["profile"], CANONICAL_PROFILE);

    let vectors = fixture["vectors"].as_array().unwrap();
    assert!(vectors.len() >= 5);
    for vector in vectors {
        let name = vector["name"].as_str().unwrap();
        let value = &vector["value"];
        let canonical = canonical_json(value).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(canonical, vector["canonical"].as_str().unwrap(), "{name}");
        assert_eq!(
            hex_encode(canonical.as_bytes()),
            vector["canonical_utf8_hex"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(
            sha256_hex(canonical.as_bytes()),
            vector["sha256"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(
            jcs_sha256(value).unwrap(),
            vector["sha256"].as_str().unwrap(),
            "{name}"
        );
        let reparsed = parse_canonical_json(canonical.as_bytes()).unwrap();
        assert_eq!(&reparsed, value, "{name}");
    }

    let rejected = fixture["rejected"].as_array().unwrap();
    assert!(!rejected.is_empty());
    for vector in rejected {
        let name = vector["name"].as_str().unwrap();
        assert!(
            canonical_json(&vector["value"]).is_err(),
            "{name} should be rejected"
        );
    }
}

#[test]
fn strict_parser_rejects_duplicates_noncanonical_and_bad_numbers() {
    for input in [
        br#"{"a":1,"a":2}"#.as_slice(),
        br#"{"a":1.0}"#.as_slice(),
        br#"{"a":1e0}"#.as_slice(),
        br#"{"a":NaN}"#.as_slice(),
        br#"{"a":9007199254740992}"#.as_slice(),
        br#"{"a":"\ud800"}"#.as_slice(),
        b"[1,2,]",
        b"{\"a\":\"\xff\"}",
    ] {
        assert!(parse_canonical_json(input).is_err());
        assert!(parse_strict_json(input).is_err());
    }
    for input in [br#"{"b":2,"a":1}"#.as_slice(), br#"{"a": 1}"#.as_slice()] {
        assert!(parse_strict_json(input).is_ok());
        assert!(parse_canonical_json(input).is_err());
    }
    assert_eq!(
        parse_canonical_json(br#"{"a":1,"b":2}"#).unwrap(),
        serde_json::json!({"a": 1, "b": 2})
    );
}

#[test]
fn utf16_key_order_differs_from_code_point_order() {
    let value = serde_json::json!({"\u{fb00}": 1, "\u{1f600}": 2, "a": 3});
    assert_eq!(
        canonical_json(&value).unwrap(),
        "{\"a\":3,\"\u{1f600}\":2,\"\u{fb00}\":1}"
    );
}

#[test]
fn python_trust_policy_golden_vectors_match_rust_implementation() {
    let fixture_path = repository_root().join("tests/golden/fkb_trust_vectors.json");
    let fixture: Value = serde_json::from_slice(&std::fs::read(fixture_path).unwrap()).unwrap();
    assert_eq!(fixture["schema"], "fission-kb/trust-golden/1");
    let cases = fixture["cases"].as_array().unwrap();
    assert!(cases.len() >= 10);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let origin = case["origin"].as_str().unwrap();
        let verification = case["verification"].as_str().unwrap();
        let stored = case["stored_policy"].as_str().unwrap();
        assert_eq!(
            max_consumer_policy(origin, verification).unwrap(),
            case["max_policy"].as_str().unwrap(),
            "{name}"
        );
        let result = validate_consumer_policy(origin, verification, stored);
        if case["accepted"].as_bool().unwrap() {
            assert!(result.is_ok(), "{name} should be accepted: {result:?}");
        } else {
            assert!(result.is_err(), "{name} should be rejected");
        }
    }
}
