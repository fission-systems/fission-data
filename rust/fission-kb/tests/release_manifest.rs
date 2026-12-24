//! The release manifests: `fission-kb.json` inside a runtime archive and the
//! distribution manifest outside it.
//!
//! The expected digests of the golden files were computed with `shasum` and
//! `jq -cS`, not with this crate.

use std::path::PathBuf;

use fission_kb::release::{
    validate_member_path, DistributionManifest, ImageEntry, ManifestError, ReleaseManifest, DOMAINS,
};
use serde_json::{json, Value};

const MANIFEST_SHA256: &str = "2771a01387a91fca1fc29c682d6070d2545fdac4966ad6de023fd7ad9483954e";

fn repository() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn golden(name: &str) -> Vec<u8> {
    std::fs::read(repository().join("tests/golden").join(name)).unwrap()
}

fn manifest_value() -> Value {
    serde_json::from_slice(&golden("release_manifest.json")).unwrap()
}

fn distribution_value() -> Value {
    serde_json::from_slice(&golden("distribution_manifest.json")).unwrap()
}

fn parse_manifest(value: &Value) -> Result<ReleaseManifest, ManifestError> {
    ReleaseManifest::parse(&serde_json::to_vec(value).unwrap())
}

fn parse_distribution(value: &Value) -> Result<DistributionManifest, ManifestError> {
    DistributionManifest::parse(&serde_json::to_vec(value).unwrap())
}

/// The golden manifest with one change.
fn manifest_with(change: impl FnOnce(&mut Value)) -> Result<ReleaseManifest, ManifestError> {
    let mut value = manifest_value();
    change(&mut value);
    parse_manifest(&value)
}

fn distribution_with(
    change: impl FnOnce(&mut Value),
) -> Result<DistributionManifest, ManifestError> {
    let mut value = distribution_value();
    change(&mut value);
    parse_distribution(&value)
}

fn remove(value: &mut Value, pointer: &str, key: &str) {
    value
        .pointer_mut(pointer)
        .unwrap()
        .as_object_mut()
        .unwrap()
        .remove(key)
        .unwrap();
}

#[test]
fn the_golden_release_manifest_parses_and_has_the_expected_digest() {
    let manifest = ReleaseManifest::parse(&golden("release_manifest.json")).unwrap();
    assert_eq!(manifest.version, "1.0.0");
    assert_eq!(manifest.tag, "fkb-1.0.0");
    assert_eq!(manifest.target, "linux-x86_64");
    assert_eq!(manifest.image.path, "signatures/generation.fpk3");
    assert_eq!(manifest.image.format_version, 1);
    assert_eq!(manifest.domains.len(), 9);
    assert_eq!(manifest.domains["function"].record_count, 731);
    assert_eq!(manifest.sha256().unwrap(), MANIFEST_SHA256);
}

#[test]
fn the_manifest_digest_does_not_depend_on_formatting_or_key_order() {
    let compact = serde_json::to_vec(&manifest_value()).unwrap();
    let parsed = ReleaseManifest::parse(&compact).unwrap();
    assert_eq!(parsed.sha256().unwrap(), MANIFEST_SHA256);

    let canonical = parsed.to_canonical_json().unwrap();
    let again = ReleaseManifest::parse(canonical.as_bytes()).unwrap();
    assert_eq!(again, parsed);
    assert_eq!(again.sha256().unwrap(), MANIFEST_SHA256);
}

#[test]
fn the_golden_distribution_manifest_binds_the_golden_release_manifest() {
    let distribution = DistributionManifest::parse(&golden("distribution_manifest.json")).unwrap();
    let manifest = ReleaseManifest::parse(&golden("release_manifest.json")).unwrap();
    let target = distribution.verify_release(&manifest).unwrap();
    assert_eq!(
        target.runtime.name,
        "fission-kb-1.0.0-linux-x86_64-runtime.tar.zst"
    );
}

#[test]
fn a_release_that_the_distribution_does_not_describe_is_refused() {
    let distribution = DistributionManifest::parse(&golden("distribution_manifest.json")).unwrap();
    for (change, expected) in [
        (
            json!({"source_commit": "ffffffffffffffffffffffffffffffffffffffff"}),
            "manifest_sha256",
        ),
        (json!({"version": "1.0.1", "tag": "fkb-1.0.1"}), "version"),
        (json!({"target": "windows-x86_64"}), "target"),
    ] {
        let manifest = manifest_with(|value| {
            for (key, item) in change.as_object().unwrap() {
                value[key] = item.clone();
            }
        })
        .unwrap();
        let error = distribution.verify_release(&manifest).unwrap_err();
        assert!(
            matches!(&error, ManifestError::Invalid { field, .. } if field.ends_with(expected)),
            "{expected}: {error}"
        );
    }

    // The distribution copies the root digest of the image, too.
    let distribution = distribution_with(|value| {
        value["targets"]["linux-x86_64"]["root_sha256"] = json!("7".repeat(64))
    })
    .unwrap();
    let manifest = ReleaseManifest::parse(&golden("release_manifest.json")).unwrap();
    let error = distribution.verify_release(&manifest).unwrap_err();
    assert!(
        matches!(&error, ManifestError::Invalid { field, .. } if field.ends_with("root_sha256")),
        "{error}"
    );
}

#[test]
fn an_unknown_schema_version_is_refused_before_anything_else_is_read() {
    let error = manifest_with(|value| {
        value["schema"] = json!("fission-kb/release-manifest/2");
        value["a_field_of_version_2"] = json!(true);
    })
    .unwrap_err();
    assert!(
        matches!(&error, ManifestError::UnsupportedSchema { found } if found.ends_with("/2")),
        "{error}"
    );

    let error =
        distribution_with(|value| value["schema"] = json!("fission-kb/distribution-manifest/2"))
            .unwrap_err();
    assert!(
        matches!(error, ManifestError::UnsupportedSchema { .. }),
        "{error}"
    );

    let error = manifest_with(|value| remove(value, "", "schema")).unwrap_err();
    assert!(
        matches!(error, ManifestError::UnsupportedSchema { .. }),
        "{error}"
    );
}

#[test]
fn an_unknown_image_format_version_is_refused() {
    let error = manifest_with(|value| value["image"]["format_version"] = json!(2)).unwrap_err();
    assert!(
        matches!(&error, ManifestError::Invalid { field, .. } if field == "image.format_version"),
        "{error}"
    );
}

#[test]
fn every_domain_has_to_be_listed() {
    for domain in DOMAINS {
        for pointer in ["/domains", "/coverage"] {
            let error = manifest_with(|value| remove(value, pointer, domain)).unwrap_err();
            assert!(
                matches!(&error, ManifestError::MissingDomain(found) if found == domain),
                "{pointer}/{domain}: {error}"
            );
        }
    }
    let error = manifest_with(|value| value["domains"]["weather"] = json!({"record_count": 1}))
        .unwrap_err();
    assert!(
        matches!(&error, ManifestError::UnknownDomain(found) if found == "weather"),
        "{error}"
    );
}

#[test]
fn every_language_has_a_coverage_cell() {
    let error = manifest_with(|value| remove(value, "/coverage/function", "go")).unwrap_err();
    assert!(
        matches!(&error, ManifestError::Invalid { field, .. } if field == "coverage.function"),
        "{error}"
    );
    let error =
        manifest_with(|value| value["coverage"]["function"]["go"] = json!("yes")).unwrap_err();
    assert!(matches!(error, ManifestError::Shape(_)), "{error}");
}

/// A manifest cannot hold its own digest, the digest of the archive around
/// it, or anything computed later (design section 12).
#[test]
fn a_manifest_holds_no_digest_of_itself_or_of_anything_downstream() {
    for field in [
        "manifest_sha256",
        "archive_sha256",
        "distribution_sha256",
        "sha256sums_sha256",
        "attestation",
    ] {
        let error = manifest_with(|value| value[field] = json!(MANIFEST_SHA256)).unwrap_err();
        assert!(
            matches!(&error, ManifestError::Shape(message) if message.contains(field)),
            "{field}: {error}"
        );
    }
    // Listing itself as a member is a self-hash, too.
    let error = manifest_with(|value| {
        value["artifacts"].as_array_mut().unwrap().push(json!({
            "path": "fission-kb.json",
            "media_type": "application/json",
            "bytes": 1,
            "sha256": MANIFEST_SHA256,
        }));
    })
    .unwrap_err();
    assert!(
        matches!(&error, ManifestError::SelfReference(path) if path == "fission-kb.json"),
        "{error}"
    );
}

#[test]
fn a_distribution_manifest_lists_only_its_archives() {
    for field in [
        "distribution_sha256",
        "sha256sums_sha256",
        "attestation_sha256",
    ] {
        let error = distribution_with(|value| value[field] = json!(MANIFEST_SHA256)).unwrap_err();
        assert!(
            matches!(&error, ManifestError::Shape(message) if message.contains(field)),
            "{field}: {error}"
        );
    }
    for name in [
        "fission-kb-1.0.0-distribution.json",
        "SHA256SUMS",
        "fission-kb-1.0.0.intoto.jsonl",
        "fission-kb-1.0.1-linux-x86_64-runtime.tar.zst",
        "fission-kb-1.0.0-linux-x86_64-metadata.tar.zst",
        "../fission-kb-1.0.0-linux-x86_64-runtime.tar.zst",
    ] {
        let error = distribution_with(|value| {
            value["targets"]["linux-x86_64"]["runtime"]["name"] = json!(name);
        })
        .unwrap_err();
        assert!(
            matches!(&error, ManifestError::Invalid { field, .. }
                if field == "targets.linux-x86_64.runtime.name"),
            "{name}: {error}"
        );
    }
}

#[test]
fn duplicate_keys_are_refused() {
    let text = String::from_utf8(golden("release_manifest.json")).unwrap();
    let text = text.replacen(
        "\"version\": \"1.0.0\",",
        "\"version\": \"1.0.0\",\n  \"version\": \"1.0.1\",",
        1,
    );
    let error = ReleaseManifest::parse(text.as_bytes()).unwrap_err();
    assert!(
        matches!(&error, ManifestError::Json(json) if json.to_string().contains("duplicate")),
        "{error}"
    );

    let text = String::from_utf8(golden("distribution_manifest.json")).unwrap();
    let text = text.replacen("\"bytes\": 4096,", "\"bytes\": 4096, \"bytes\": 1,", 1);
    let error = DistributionManifest::parse(text.as_bytes()).unwrap_err();
    assert!(matches!(error, ManifestError::Json(_)), "{error}");
}

#[test]
fn unknown_and_missing_fields_are_refused() {
    for pointer in ["", "/image", "/artifacts/0", "/domains/type", "/generation"] {
        let error = manifest_with(|value| {
            value.pointer_mut(pointer).unwrap()["extra"] = json!(1);
        })
        .unwrap_err();
        assert!(
            matches!(&error, ManifestError::Shape(message) if message.contains("extra")),
            "{pointer}: {error}"
        );
    }
    for (pointer, key) in [
        ("", "source_commit"),
        ("", "consumer_baseline"),
        ("", "image"),
        ("/image", "root_sha256"),
        ("/artifacts/1", "sha256"),
    ] {
        let error = manifest_with(|value| remove(value, pointer, key)).unwrap_err();
        assert!(
            matches!(&error, ManifestError::Shape(message) if message.contains(key)),
            "{pointer}/{key}: {error}"
        );
    }
}

/// The values of `keys` of the object at `pointer`, in that order.
fn as_list(document: &Value, pointer: &str, keys: &[&str]) -> Value {
    let object = document.pointer(pointer).unwrap();
    keys.iter().map(|key| object[*key].clone()).collect()
}

/// serde also reads a struct from a list of its fields and a unit variant from
/// an object. The schemas define neither, and a document written that way would
/// have the `manifest_sha256` of the proper one.
#[test]
fn a_value_written_in_another_shape_is_refused() {
    let golden = manifest_value();
    let list = |pointer, keys| (pointer, as_list(&golden, pointer, keys));
    for (pointer, other) in [
        list(
            "/image",
            &[
                "path",
                "bytes",
                "file_sha256",
                "root_sha256",
                "format_version",
            ],
        ),
        list("/generation", &["id", "manifest_sha256"]),
        list("/artifacts/0", &["path", "media_type", "bytes", "sha256"]),
        list("/domains/function", &["record_count"]),
        list("/build_inputs/0", &["kind", "name", "sha256"]),
        list("/compatibility_aliases", &["record_count", "sha256"]),
        ("/build_inputs/0/kind", json!({"source": null})),
        ("/coverage/function/c", json!({"supported": null})),
    ] {
        let error =
            manifest_with(|value| *value.pointer_mut(pointer).unwrap() = other).unwrap_err();
        assert!(
            matches!(error, ManifestError::Shape(_)),
            "{pointer}: {error}"
        );
    }

    let golden = distribution_value();
    for (pointer, keys) in [
        (
            "/targets/linux-x86_64",
            &["runtime", "metadata", "manifest_sha256", "root_sha256"][..],
        ),
        (
            "/targets/linux-x86_64/runtime",
            &["name", "bytes", "sha256"][..],
        ),
    ] {
        let error = distribution_with(|value| {
            *value.pointer_mut(pointer).unwrap() = as_list(&golden, pointer, keys);
        })
        .unwrap_err();
        assert!(
            matches!(error, ManifestError::Shape(_)),
            "{pointer}: {error}"
        );
    }
}

#[test]
fn malformed_values_are_refused_with_the_field_that_holds_them() {
    for (pointer, bad, field) in [
        ("/version", json!("1.0"), "version"),
        ("/version", json!("01.0.0"), "version"),
        ("/version", json!("1.0.0-rc.1"), "version"),
        ("/tag", json!("fkb-1.0.1"), "tag"),
        ("/target", json!("linux"), "target"),
        ("/target", json!("linux-x86_64/.."), "target"),
        ("/target", json!("Linux-x86_64"), "target"),
        ("/source_commit", json!("abc"), "source_commit"),
        ("/consumer_baseline", json!("main"), "consumer_baseline"),
        (
            "/image/root_sha256",
            json!("AB".repeat(32)),
            "image.root_sha256",
        ),
        ("/image/file_sha256", json!("ab"), "image.file_sha256"),
        ("/image/bytes", json!(0), "image.bytes"),
        (
            "/artifacts/0/sha256",
            json!("x".repeat(64)),
            "artifacts.NOTICE.sha256",
        ),
        (
            "/generation/manifest_sha256",
            json!(""),
            "generation.manifest_sha256",
        ),
        (
            "/compatibility_aliases/sha256",
            json!(""),
            "compatibility_aliases.sha256",
        ),
        ("/build_inputs/0/sha256", json!(""), "build_inputs.sha256"),
        ("/licenses", json!([]), "licenses"),
        ("/packs", json!({"cobol": "1.0.0"}), "packs"),
    ] {
        let error =
            manifest_with(|value| *value.pointer_mut(pointer).unwrap() = bad.clone()).unwrap_err();
        assert!(
            matches!(&error, ManifestError::Invalid { field: found, .. } if found == field),
            "{pointer} = {bad}: {error}"
        );
    }
    let error = distribution_with(|value| value["targets"] = json!({})).unwrap_err();
    assert!(
        matches!(&error, ManifestError::Invalid { field, .. } if field == "targets"),
        "{error}"
    );
    // Floating-point numbers are outside the canonical profile.
    let error = manifest_with(|value| value["image"]["bytes"] = json!(1.5)).unwrap_err();
    assert!(matches!(error, ManifestError::Json(_)), "{error}");
}

#[test]
fn the_runtime_archive_members_are_fixed() {
    let error = manifest_with(|value| {
        value["artifacts"].as_array_mut().unwrap().remove(0);
    })
    .unwrap_err();
    assert!(
        matches!(&error, ManifestError::Invalid { field, .. } if field == "artifacts"),
        "{error}"
    );
    for path in ["README", "signatures/generation.fpk3", "SHA256SUMS"] {
        let error = manifest_with(|value| value["artifacts"][0]["path"] = json!(path)).unwrap_err();
        assert!(
            matches!(&error, ManifestError::Invalid { field, .. } if field == "artifacts"),
            "{path}: {error}"
        );
    }
    let error =
        manifest_with(|value| value["image"]["path"] = json!("signatures/other.fpk3")).unwrap_err();
    assert!(
        matches!(&error, ManifestError::Invalid { field, .. } if field == "image.path"),
        "{error}"
    );
}

#[test]
fn escaping_paths_are_refused() {
    for path in [
        "../NOTICE",
        "signatures/../../NOTICE",
        "/etc/passwd",
        "C:/NOTICE",
        "C:NOTICE",
        "signatures\\generation.fpk3",
        "..\\NOTICE",
        "signatures//generation.fpk3",
        "./NOTICE",
        "NOTICE/",
        "NOTICE.",
        "NOTICE ",
        "con",
        "signatures/NUL.fpk3",
        "a\u{0}b",
        "",
    ] {
        assert!(
            matches!(
                validate_member_path(path),
                Err(ManifestError::UnsafePath(_))
            ),
            "{path:?} was accepted"
        );
        for pointer in ["/image/path", "/artifacts/0/path"] {
            let error = manifest_with(|value| *value.pointer_mut(pointer).unwrap() = json!(path))
                .unwrap_err();
            assert!(
                matches!(&error, ManifestError::UnsafePath(found) if found == path),
                "{pointer} = {path:?}: {error}"
            );
        }
    }
    for path in [
        "fission-kb.json",
        "signatures/generation.fpk3",
        "NOTICE",
        "SHA256SUMS",
    ] {
        validate_member_path(path).unwrap();
    }
}

/// The root digest of an image is the SHA-256 of its 128-byte header (FPK3
/// spec, section 2.1).
#[test]
fn the_image_entry_of_the_golden_image_matches_independent_digests() {
    let image =
        std::fs::read(repository().join("rust/fission-kb/fuzz/seeds/fpk3_deep/golden.fpk3"))
            .unwrap();
    let entry = ImageEntry::describe(image.as_slice()).unwrap();
    let manifest = ReleaseManifest::parse(&golden("release_manifest.json")).unwrap();
    assert_eq!(entry, manifest.image);
}

#[test]
fn a_damaged_image_has_no_entry() {
    let image =
        std::fs::read(repository().join("rust/fission-kb/fuzz/seeds/fpk3_deep/golden.fpk3"))
            .unwrap();
    let mut magic = image.clone();
    magic[0] = b'X';
    for damaged in [&magic[..], &image[..100], &image[..image.len() - 1]] {
        let error = ImageEntry::describe(damaged).unwrap_err();
        assert!(matches!(error, ManifestError::Image(_)), "{error}");
    }
}
