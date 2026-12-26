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
    repo.append(
        SOURCES,
        &format!(
            "\n[[function_build]]\nid = \"functions/other/1.0/linux-x86_64-gcc-12.2.0/O2\"\n\
             compiler = \"gcc\"\ncompiler_version = \"12.2.0\"\n\
             toolchain_image = \"{PINNED_IMAGE}\"\n"
        ),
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

/// A dataset of its own, beside the committed ones. It is a fragment that only
/// the toolchain check reads, so it stays out of `datasets/fkb`, which holds
/// nothing but what the builders write.
const EXTRA: &str = "datasets/extra/1.0.0";

/// A compiler record that claims a compiler for a target.
fn compiler_record(id: &str, version: &str, target: &str, package: &str) -> String {
    format!(
        "{{\"entity_id\":\"{id}\",\"payload\":{{\"descriptor\":{{{package}\
         \"target\":\"{target}\",\"version\":\"{version}\"}},\"family\":\"gcc\"}},\
         \"record_kind\":\"compiler\"}}\n"
    )
}

fn package(image: &str, archives: &str) -> String {
    format!("\"package\":{{\"archives\":[{archives}],\"image\":\"{image}\"}},")
}

/// mingw-w64 pins GCC 14.2.0 as a cross compiler for Windows; that does not
/// pin a native GCC 14.2.0.
#[test]
fn a_compiler_inside_a_toolchain_is_pinned_for_its_targets_only() {
    let repo = Repo::copy();
    repo.write(
        &format!("{EXTRA}/dataset.json"),
        "{\"compiler\":{\"family\":\"gcc\",\"version\":\"14.2.0\"}}\n",
    );
    rejected(&repo, &["gcc 14.2.0 is not a pinned toolchain"]);

    let repo = Repo::copy();
    repo.write(
        &format!("{EXTRA}/compilers.jsonl"),
        compiler_record("compiler:gcc:a", "14.2.0", "x86_64-linux-gnu", ""),
    );
    rejected(
        &repo,
        &["gcc 14.2.0 is not a pinned toolchain for x86_64-linux-gnu"],
    );

    let repo = Repo::copy();
    repo.write(
        &format!("{EXTRA}/compilers.jsonl"),
        compiler_record("compiler:gcc:a", "14.2.0", "x86_64-w64-mingw32", ""),
    );
    repo.write(
        &format!("{EXTRA}/dataset.json"),
        "{\"compiler\":{\"family\":\"gcc\",\"target\":\"x86_64-w64-mingw32\",\
         \"version\":\"14.2.0\"}}\n",
    );
    assert_clean(&validate(repo.root(), &Options::default()));
}

/// A GCC is built for one target, so the pin of a native one does not cover a
/// cross compiler of the same version.
#[test]
fn a_gcc_for_another_target_is_not_the_pinned_one() {
    let repo = Repo::copy();
    repo.write(
        &format!("{EXTRA}/compilers.jsonl"),
        compiler_record("compiler:gcc:a", "13.3.0", "x86_64-w64-mingw32", ""),
    );
    rejected(
        &repo,
        &["gcc 13.3.0 is not a pinned toolchain for x86_64-w64-mingw32"],
    );
}

#[test]
fn a_build_that_names_no_compiler_record_is_rejected() {
    let repo = Repo::copy();
    repo.write(
        &format!("{EXTRA}/compilers.jsonl"),
        "{\"entity_id\":\"build:x\",\"payload\":{\"compiler_ref\":\"compiler:gcc:none\"},\
         \"record_kind\":\"build\"}\n",
    );
    rejected(
        &repo,
        &["build:x: names compiler compiler:gcc:none, which no compiler record describes"],
    );
}

fn family_record(id: &str, family: &str, more: &str) -> String {
    format!(
        "{{\"entity_id\":\"{id}\",\"payload\":{{\"descriptor\":{{\"scope\":\"family\"{more}}},\
         \"family\":\"{family}\"}},\"record_kind\":\"compiler\"}}\n"
    )
}

/// A detection rule names a compiler family, which says nothing about what
/// data was built with.
#[test]
fn a_family_record_names_no_release_to_pin() {
    let repo = Repo::copy();
    repo.write(
        &format!("{EXTRA}/compilers.jsonl"),
        family_record("compiler:msvc:a", "msvc", ""),
    );
    assert_clean(&validate(repo.root(), &Options::default()));
}

#[test]
fn a_build_that_names_a_family_record_is_rejected() {
    let repo = Repo::copy();
    repo.write(
        &format!("{EXTRA}/compilers.jsonl"),
        family_record("compiler:gcc:a", "gcc", "")
            + "{\"entity_id\":\"build:x\",\"payload\":{\"compiler_ref\":\"compiler:gcc:a\"},\
               \"record_kind\":\"build\"}\n",
    );
    rejected(
        &repo,
        &["build:x: names compiler compiler:gcc:a, which no compiler record describes"],
    );
}

/// The scope alone exempts nothing that states a release.
#[test]
fn a_family_record_that_states_a_release_is_checked() {
    let repo = Repo::copy();
    repo.write(
        &format!("{EXTRA}/compilers.jsonl"),
        family_record("compiler:gcc:a", "gcc", ",\"version\":\"12.1.0\""),
    );
    rejected(&repo, &["gcc 12.1.0, which is held out"]);
}

/// The manifest names the file of each domain, so the compiler records need
/// not be in a file of the usual name.
#[test]
fn compiler_records_are_checked_whatever_their_file_is_called() {
    let repo = Repo::copy();
    repo.write(
        &format!("{EXTRA}/dataset.json"),
        "{\"domains\":{\"compiler\":{\"jsonl\":\"toolchain-records.jsonl\"}}}\n",
    );
    repo.write(
        &format!("{EXTRA}/toolchain-records.jsonl"),
        compiler_record("compiler:gcc:a", "12.2.0", "x86_64-linux-gnu", ""),
    );
    rejected(
        &repo,
        &["toolchain-records.jsonl: compiler:gcc:a: built with gcc 12.2.0, which is held out"],
    );
}

/// Two records may claim one id; each is checked for what it says itself.
#[test]
fn every_compiler_record_is_checked_even_when_ids_repeat() {
    let repo = Repo::copy();
    let target = "x86_64-linux-gnu";
    repo.write(
        &format!("{EXTRA}/compilers.jsonl"),
        compiler_record("compiler:gcc:a", "12.2.0", target, "")
            + &compiler_record("compiler:gcc:a", "13.3.0", target, ""),
    );
    rejected(
        &repo,
        &["built with gcc 12.2.0, which is held out (gcc 12)"],
    );
}

#[test]
fn a_compiler_package_that_is_not_pinned_is_rejected() {
    let other = format!("docker.io/library/debian@sha256:{}", "0".repeat(64));
    let archive = format!("\"{}\"", "0".repeat(64));
    for (image, archives, expected) in [
        (other.as_str(), "", "is not the pinned image of gcc 13.3.0"),
        (
            "docker.io/library/gcc@sha256:\
             50e85821c43ea2fd683bf5ae41f5d6981c41bab0641e7640962759291ceb7f78",
            archive.as_str(),
            "is not a pinned archive of gcc 13.3.0",
        ),
    ] {
        let repo = Repo::copy();
        repo.write(
            &format!("{EXTRA}/compilers.jsonl"),
            compiler_record(
                "compiler:gcc:a",
                "13.3.0",
                "x86_64-linux-gnu",
                &package(image, archives),
            ),
        );
        rejected(&repo, &[expected]);
    }
}

#[test]
fn a_dataset_built_in_an_unpinned_image_is_rejected() {
    let repo = Repo::copy();
    repo.append(
        SOURCES,
        &format!(
            "\n[[function_build]]\nid = \"functions/other/1.0/linux-x86_64-gcc-13.3.0/O2\"\n\
             compiler = \"gcc\"\ncompiler_version = \"13.3.0\"\n\
             toolchain_image = \"{OTHER_IMAGE}\"\n"
        ),
    );
    rejected(&repo, &["is not the pinned image of gcc 13.3.0"]);

    let repo = Repo::copy();
    let compilers = repo.read(COMPILERS).replace(PINNED_IMAGE, OTHER_IMAGE);
    repo.write(COMPILERS, compilers);
    rejected(&repo, &["is not the pinned image of gcc 13.3.0"]);
}
