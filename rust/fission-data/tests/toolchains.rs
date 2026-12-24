//! The pinned compiler toolchains, and the datasets that may be built with
//! them.

mod common;

use common::{assert_clean, assert_rejected, repository_root, Repo};
use fission_data::toolchains::{matches_line, Pins};
use fission_data::{validate, Options};

const PINS: &str = "toolchains/toolchains.toml";
const SOURCES: &str = "catalog/sources.toml";
const DATASET: &str = "datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2/dataset.json";
const COMPILERS: &str = "datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2/compilers.jsonl";
const PINNED_IMAGE: &str =
    "gcc:13.3.0@sha256:1d71f0f3450214bef38fe09e6f610fb6cca90cf97b43f4ce845bfc32a4168818";
const OTHER_IMAGE: &str =
    "gcc:13.3.0@sha256:0000000000000000000000000000000000000000000000000000000000000000";

#[track_caller]
fn rejected(repo: &Repo, expected: &[&str]) {
    assert_rejected(&validate(repo.root(), &Options::default()), expected);
}

fn pins() -> Pins {
    Pins::load(&repository_root()).unwrap()
}

#[test]
fn the_committed_pins_are_valid() {
    let report = validate(&repository_root(), &Options::default());
    assert_clean(&report);
    assert!(
        report
            .summary
            .iter()
            .any(|line| line.contains("toolchain pins")),
        "{:#?}",
        report.summary
    );
}

#[test]
fn every_pinned_family_has_more_than_one_line() {
    let pins = pins();
    for family in ["gcc", "clang", "rustc", "go"] {
        let versions = pins
            .toolchains
            .iter()
            .filter(|toolchain| toolchain.family == family)
            .count();
        assert!(versions > 1, "{family}: {versions} pin(s)");
    }
    assert!(pins
        .toolchains
        .iter()
        .any(|toolchain| toolchain.family == "mingw-w64"));
    assert!(pins
        .toolchains
        .iter()
        .any(|toolchain| toolchain.family == "gcc" && toolchain.version == "13.3.0"));
}

/// The held-out versions were chosen before knowledge base development; taking
/// one away would let data be built from a version that evaluations count as
/// unseen.
#[test]
fn declared_holdouts_stay_declared() {
    let pins = pins();
    for (family, line) in [
        ("gcc", "12"),
        ("clang", "21"),
        ("rustc", "1.99"),
        ("go", "1.24"),
    ] {
        assert!(
            pins.held_out
                .iter()
                .any(|held| held.family == family && held.version == line),
            "{family} {line} is no longer held out"
        );
    }
}

#[test]
fn msvc_is_recorded_as_unpinnable() {
    let pins = pins();
    assert!(pins.unpinnable.iter().any(|entry| entry.family == "msvc"));
    assert!(pins
        .toolchains
        .iter()
        .all(|toolchain| toolchain.family != "msvc"));
}

#[test]
fn a_version_line_covers_its_releases_only() {
    for version in ["12", "12.5.0", "12.2.0-14"] {
        assert!(matches_line(version, "12"), "{version}");
    }
    for version in ["1.2", "120.1", "13.3.0"] {
        assert!(!matches_line(version, "12"), "{version}");
    }
    assert!(matches_line("1.99.0", "1.99"));
    assert!(!matches_line("1.9.9", "1.99"));
}

#[test]
fn a_repository_without_pins_is_rejected() {
    let repo = Repo::copy();
    repo.remove(PINS);
    rejected(&repo, &["missing toolchains/toolchains.toml"]);
}

#[test]
fn an_image_without_a_digest_is_rejected() {
    let repo = Repo::copy();
    repo.replace(
        PINS,
        "docker.io/library/gcc:14.4.0@sha256:",
        "docker.io/library/gcc:14.4.0-sha256-",
    );
    rejected(&repo, &["gcc-14.4.0: image is not digest-pinned"]);
}

#[test]
fn an_archive_without_a_checksum_is_rejected() {
    let repo = Repo::copy();
    repo.replace_after(PINS, "id = \"go-1.27.5\"", "sha256 = \"", "sha256 = \"x");
    rejected(&repo, &["does not match pattern"]);
}

#[test]
fn a_held_out_version_cannot_be_pinned() {
    let repo = Repo::copy();
    repo.replace(PINS, "version = \"15.3.0\"", "version = \"12.5.0\"");
    rejected(&repo, &["gcc 12.5.0 is pinned but held out (gcc 12)"]);
}

#[test]
fn a_held_out_compiler_inside_a_toolchain_cannot_be_pinned() {
    let repo = Repo::copy();
    repo.replace(
        PINS,
        "compiler_version = \"14.2.0\"",
        "compiler_version = \"12.2.0\"",
    );
    rejected(&repo, &["gcc 12.2.0 is pinned but held out (gcc 12)"]);
}

#[test]
fn an_unpinnable_family_cannot_be_pinned() {
    let repo = Repo::copy();
    repo.replace_after(
        PINS,
        "[[toolchain]]",
        "family = \"gcc\"",
        "family = \"msvc\"",
    );
    rejected(&repo, &["msvc is recorded as unpinnable"]);
}

#[test]
fn every_compiler_family_declares_a_held_out_version() {
    let repo = Repo::copy();
    repo.replace(
        PINS,
        "[[held_out]]\nfamily = \"go\"",
        "[[held_out]]\nfamily = \"gcc\"",
    );
    rejected(&repo, &["no held-out version is declared for go"]);
}

#[test]
fn a_native_dataset_built_with_a_held_out_version_is_rejected() {
    let repo = Repo::copy();
    repo.replace_after(
        SOURCES,
        "[[function_build]]",
        "compiler_version = \"13.3.0\"",
        "compiler_version = \"12.2.0\"",
    );
    rejected(
        &repo,
        &["built with gcc 12.2.0, which is held out (gcc 12)"],
    );
}

#[test]
fn a_knowledge_dataset_built_with_a_held_out_version_is_rejected() {
    let repo = Repo::copy();
    repo.replace(
        DATASET,
        "\"version\": \"13.3.0\"",
        "\"version\": \"12.2.0\"",
    );
    rejected(
        &repo,
        &["O2/dataset.json: built with gcc 12.2.0, which is held out"],
    );

    let repo = Repo::copy();
    repo.replace(
        COMPILERS,
        "\"version\":\"13.3.0\"",
        "\"version\":\"12.2.0\"",
    );
    rejected(&repo, &["O2/compilers.jsonl", "held out (gcc 12)"]);
}

#[test]
fn a_dataset_built_with_an_unpinned_version_is_rejected() {
    let repo = Repo::copy();
    repo.replace(
        DATASET,
        "\"version\": \"13.3.0\"",
        "\"version\": \"13.2.0\"",
    );
    rejected(&repo, &["gcc 13.2.0 is not a pinned toolchain"]);
}

#[test]
fn a_dataset_built_in_an_unpinned_image_is_rejected() {
    let repo = Repo::copy();
    repo.replace_after(SOURCES, "[[function_build]]", PINNED_IMAGE, OTHER_IMAGE);
    rejected(&repo, &["is not the pinned image of gcc 13.3.0"]);

    let repo = Repo::copy();
    let compilers = repo.read(COMPILERS).replace(PINNED_IMAGE, OTHER_IMAGE);
    repo.write(COMPILERS, compilers);
    rejected(&repo, &["is not the pinned image of gcc 13.3.0"]);
}
