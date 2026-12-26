//! The detection rules that ship inside the crate, asked about binaries that
//! the pinned toolchains built. The facts are those captured from them
//! (`fixtures/detection/facts`); what each binary is comes from how it was
//! built.

use std::path::PathBuf;

use fission_kb::detection::{
    BinaryFacts, BinaryFormat, DetectionCandidate, DetectionKind, Evidence, Section,
};
use fission_kb::fpk3::reader::ValidationState;
use fission_kb::resolver::KnowledgeResolver;
use serde_json::Value;

/// The facts of one captured binary.
struct Captured {
    format: BinaryFormat,
    architecture: String,
    sections: Vec<(String, Vec<u8>)>,
    required_versions: Vec<String>,
}

fn texts(value: &Value) -> Vec<String> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|text| text.as_str().unwrap().to_owned())
        .collect()
}

impl Captured {
    fn load(name: &str) -> Self {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/detection/facts")
            .join(format!("{name}.json"));
        let fixture: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let facts = &fixture["facts"];
        Self {
            format: match facts["format"].as_str().unwrap() {
                "elf" => BinaryFormat::Elf,
                "pe" => BinaryFormat::Pe,
                other => panic!("format {other}"),
            },
            architecture: facts["architecture"].as_str().unwrap().to_owned(),
            sections: facts["sections"]
                .as_array()
                .unwrap()
                .iter()
                .map(|section| {
                    (
                        section["name"].as_str().unwrap().to_owned(),
                        texts(&section["strings"]).join("\0").into_bytes(),
                    )
                })
                .collect(),
            required_versions: texts(&facts["required_versions"]),
        }
    }

    fn facts(&self) -> BinaryFacts<'_> {
        let mut facts = BinaryFacts::new(self.format, &self.architecture);
        facts.sections = self
            .sections
            .iter()
            .map(|(name, bytes)| Section { name, bytes })
            .collect();
        facts.required_versions = self.required_versions.iter().map(String::as_str).collect();
        facts
    }
}

fn detect(captured: &Captured) -> Vec<DetectionCandidate> {
    KnowledgeResolver::embedded_detection()
        .unwrap()
        .detect_binary(&captured.facts())
        .unwrap()
}

fn answer(name: &str) -> Vec<(DetectionKind, String, Option<String>)> {
    detect(&Captured::load(name))
        .into_iter()
        .map(|candidate| (candidate.kind, candidate.name, candidate.version))
        .collect()
}

fn toolchain(name: &str, version: &str) -> (DetectionKind, String, Option<String>) {
    (
        DetectionKind::Toolchain,
        name.to_owned(),
        Some(version.to_owned()),
    )
}

fn unversioned(name: &str) -> (DetectionKind, String, Option<String>) {
    (DetectionKind::Toolchain, name.to_owned(), None)
}

fn glibc(version: &str) -> (DetectionKind, String, Option<String>) {
    (
        DetectionKind::Library,
        "glibc".to_owned(),
        Some(version.to_owned()),
    )
}

#[test]
fn the_embedded_image_is_opened_under_its_pinned_root() {
    let resolver = KnowledgeResolver::embedded_detection().unwrap();
    assert_eq!(
        resolver.validation_state(),
        Some(ValidationState::ReleaseAuthenticated)
    );
}

#[test]
fn each_family_is_named_with_the_version_the_binary_states() {
    for (fixture, name, version) in [
        ("go-1.27.5.stripped", "go", "1.27.5"),
        ("go-1.23.12.unstripped", "go", "1.23.12"),
        ("go-1.27.5-windows.stripped.exe", "go", "1.27.5"),
    ] {
        assert_eq!(answer(fixture), [toolchain(name, version)], "{fixture}");
    }
}

#[test]
fn a_binary_that_requires_glibc_names_the_newest_version_it_requires() {
    for (fixture, name, version, required) in [
        ("gcc-14.4.0-c.stripped", "gcc", "14.4.0", "2.34"),
        ("gcc-11.5.0-c.unstripped", "gcc", "11.5.0", "2.2.5"),
        ("gcc-14.4.0-shared.stripped", "gcc", "14.4.0", "2.14"),
        ("clang-23.1.8-c.stripped", "clang", "23.1.8", "2.34"),
        ("rustc-1.101.0.stripped", "rustc", "1.101.0", "2.34"),
    ] {
        assert_eq!(
            answer(fixture),
            [toolchain(name, version), glibc(required)],
            "{fixture}"
        );
    }
}

#[test]
fn windows_binaries_are_named() {
    for (fixture, name) in [
        ("mingw-12.0.0-gcc-c.stripped.exe", "mingw-w64"),
        ("mingw-12.0.0-clang-20.1.8-c.stripped.exe", "mingw-w64"),
        ("rustc-1.101.0-windows.stripped.exe", "rustc"),
    ] {
        assert_eq!(answer(fixture), [unversioned(name)], "{fixture}");
    }
}

#[test]
fn a_candidate_carries_evidence_trust_and_provenance() {
    let candidates = detect(&Captured::load("gcc-14.4.0-c.stripped"));
    let [candidate, library] = candidates.as_slice() else {
        panic!("{candidates:#?}");
    };
    assert_eq!(library.kind, DetectionKind::Library);
    assert_eq!(
        library.evidence.first(),
        Some(&Evidence::RequiredVersion {
            name: "GLIBC_2.34".to_owned(),
        })
    );
    assert!(library.is_analysis_usable(), "{:?}", library.trust);
    assert_ne!(library.trust.verification, "verified");
    assert_eq!(candidate.rule_id, "gcc-elf");
    assert_eq!(
        candidate.evidence,
        [Evidence::SectionString {
            section: ".comment".to_owned(),
            text: "GCC: (GNU) 14.4.0".to_owned(),
        }]
    );
    // gcc-elf has known false positives on clang binaries built with
    // -fno-ident, so executed-test attestation leaves it unverified/blocked.
    assert_eq!(candidate.trust.verification, "unverified");
    assert_eq!(candidate.trust.consumer_policy, "blocked");
    assert_eq!(candidate.provenance.dataset_ids, ["detection/1.0.0"]);
    // A zero-false-positive rule (clang-elf) carries a tested attestation.
    let clang = detect(&Captured::load("clang-20.1.8-c.stripped"));
    let clang_candidate = clang
        .iter()
        .find(|c| c.rule_id == "clang-elf")
        .expect("clang-elf matches clang-20.1.8-c.stripped");
    assert!(
        clang_candidate.is_analysis_usable(),
        "{:?}",
        clang_candidate.trust
    );
    assert_ne!(clang_candidate.trust.verification, "verified");
    assert_ne!(clang_candidate.trust.consumer_policy, "authoritative");
    assert!(clang_candidate
        .provenance
        .claims
        .iter()
        .all(|claim| !claim.attestation_refs.is_empty()));
}

#[test]
fn facts_that_state_nothing_give_no_candidate() {
    let resolver = KnowledgeResolver::embedded_detection().unwrap();
    for format in [BinaryFormat::Elf, BinaryFormat::Pe, BinaryFormat::MachO] {
        let facts = BinaryFacts::new(format, "x86_64");
        assert_eq!(resolver.detect_binary(&facts).unwrap(), []);
    }
    assert_eq!(answer("mingw-12.0.0-gcc-freestanding.stripped.exe"), []);

    let mut other = Captured::load("gcc-14.4.0-c.stripped");
    other.architecture = "aarch64".to_owned();
    assert_eq!(detect(&other), []);
}

#[test]
fn the_library_and_the_toolchain_are_named_on_their_own() {
    // Without `.comment` no compiler is named; glibc still is.
    assert_eq!(answer("gcc-14.4.0-nocomment.nocomment"), [glibc("2.34")]);
    // The versions of libstdc++ are not those of glibc.
    assert_eq!(
        answer("gcc-14.4.0-cpp.stripped"),
        [toolchain("gcc", "14.4.0"), glibc("2.34")]
    );
    // No C library, no `glibc`.
    assert_eq!(
        answer("gcc-14.4.0-freestanding.stripped"),
        [toolchain("gcc", "14.4.0")]
    );
    // A static glibc requires no version, and is missed.
    assert_eq!(
        answer("gcc-14.4.0-static.stripped"),
        [toolchain("gcc", "14.4.0")]
    );
    assert_eq!(
        answer("go-1.27.5-cgo.stripped"),
        [toolchain("go", "1.27.5"), glibc("2.34")]
    );
}

#[test]
fn a_rust_binary_that_states_no_version_is_not_reported_as_gcc() {
    // rustc 1.72 and older write nothing into `.comment`; only the string of
    // the startup files of GCC is left there.
    for fixture in ["rustc-1.72.1.unstripped", "rustc-1.72.1.stripped"] {
        assert_eq!(answer(fixture), [glibc("2.34")], "{fixture}");
    }
}
