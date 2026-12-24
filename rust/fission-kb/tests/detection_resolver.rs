//! Detection candidates from PatternDB records.
//!
//! There are no detection records yet, so each test rewrites the payload of a
//! pattern record in a temporary copy of the committed zlib generation. The
//! copy keeps the record's identity, claims and trust; nothing committed
//! changes. The rules are made up for the tests.

use std::path::{Path, PathBuf};

use fission_kb::canonical::{canonical_json, jcs_sha256, sha256_hex};
use fission_kb::detection::{
    BinaryFacts, BinaryFormat, DetectionKind, Evidence, RuleSet, Section, MAX_SECTION_BYTES,
};
use fission_kb::error::Error;
use fission_kb::resolver::KnowledgeResolver;
use fission_kb::target::{ConsumerContext, TargetContext};
use serde_json::{json, Value};

/// The pattern record whose payload the tests replace.
const RECORD: &str = "pattern:c:function-start:phase1-pattern-target";
const ZLIB: &str = "library:native:zlib:1.3.1";

fn zlib_generation() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0")
}

fn copy_tree(source: &Path, destination: &Path) {
    std::fs::create_dir_all(destination).unwrap();
    for entry in std::fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let target = destination.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn entities(directory: &Path) -> Vec<Value> {
    std::fs::read_to_string(directory.join("generation-entities.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn entity_id(directory: &Path, prefix: &str) -> String {
    entities(directory)
        .iter()
        .filter_map(|entity| entity["entity_id"].as_str())
        .find(|id| id.starts_with(prefix))
        .unwrap_or_else(|| panic!("no entity {prefix}"))
        .to_owned()
}

/// A copy of the generation with one edited record, removed on drop.
struct Edited(PathBuf);

impl Edited {
    fn new(name: &str, edit: impl FnOnce(&mut Value)) -> Self {
        let directory = std::env::temp_dir().join(format!(
            "fission-kb-detection-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        copy_tree(&zlib_generation(), &directory);

        let mut records = entities(&directory);
        edit(
            records
                .iter_mut()
                .find(|entity| entity["entity_id"] == RECORD)
                .expect("the pattern record"),
        );
        let lines: String = records
            .iter()
            .map(|record| canonical_json(record).unwrap() + "\n")
            .collect();
        std::fs::write(directory.join("generation-entities.jsonl"), &lines).unwrap();
        let manifest_path = directory.join("generation.json");
        let mut manifest: Value =
            serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
        manifest["files"]["entities"]["sha256"] = json!(sha256_hex(lines.as_bytes()));
        manifest["entity_index_sha256"] = json!(jcs_sha256(&Value::Array(records)).unwrap());
        std::fs::write(
            &manifest_path,
            serde_json::to_string_pretty(&manifest).unwrap(),
        )
        .unwrap();
        Self(directory)
    }

    fn resolver(&self) -> KnowledgeResolver {
        KnowledgeResolver::open(&self.0).unwrap()
    }
}

impl Drop for Edited {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The record payload of the one rule in `rule`, pointing at `target_ref`.
fn payload(rule: Value, target_ref: &str) -> Value {
    let file = json!({"schema": "fission-kb/detection-rules/1", "rules": [rule]});
    RuleSet::from_json(&serde_json::to_vec(&file).unwrap())
        .unwrap()
        .rules()[0]
        .record_payload(target_ref)
}

fn gcc_payload() -> Value {
    let compiler = entity_id(&zlib_generation(), "compiler:gcc:");
    payload(
        json!({
            "id": "gcc-elf",
            "target": {"compiler": "gcc"},
            "binary_format": "elf",
            "requires": [{"section_string": {"section": ".comment", "contains": "GCC: ("}}],
            "version": {"in_string_after": ") "}
        }),
        &compiler,
    )
}

fn gcc_generation(name: &str) -> Edited {
    let payload = gcc_payload();
    Edited::new(name, |record| record["payload"] = payload)
}

fn zlib_payload() -> Value {
    payload(
        json!({
            "id": "zlib-elf",
            "target": {"library": "zlib"},
            "binary_format": "elf",
            "requires": [{"required_version": {"starts_with": "ZLIB_"}}],
            "version": {"newest_required_after": "ZLIB_"}
        }),
        ZLIB,
    )
}

fn linux_target() -> TargetContext {
    TargetContext {
        architecture: "x86_64".to_owned(),
        os: "linux".to_owned(),
        binary_format: "elf".to_owned(),
        endianness: "little".to_owned(),
        pointer_width: 64,
        data_model: "LP64".to_owned(),
        abi_ref: "abi:sysv-amd64".to_owned(),
    }
}

const COMMENT: &[u8] = b"GCC: (GNU) 13.3.0\0";

fn elf_facts() -> BinaryFacts<'static> {
    let mut facts = BinaryFacts::new(BinaryFormat::Elf, "x86_64");
    facts.sections.push(Section {
        name: ".comment",
        bytes: COMMENT,
    });
    facts.required_versions = vec!["ZLIB_1.2.0", "ZLIB_1.2.9", "ZLIB_1.2.2.3"];
    facts
}

fn pe_facts() -> BinaryFacts<'static> {
    let mut facts = BinaryFacts::new(BinaryFormat::Pe, "x86_64");
    facts.rich_header = Some(true);
    facts
}

#[test]
fn a_rule_record_gives_a_toolchain_candidate_with_trust_and_provenance() {
    let edited = gcc_generation("toolchain");
    let resolver = edited.resolver();
    let candidates = resolver.detect_binary(&elf_facts()).unwrap();
    assert_eq!(candidates.len(), 1, "{candidates:?}");
    let candidate = &candidates[0];
    assert_eq!(candidate.kind, DetectionKind::Toolchain);
    assert_eq!(candidate.name, "gcc");
    assert_eq!(candidate.version.as_deref(), Some("13.3.0"));
    assert_eq!(candidate.rule_id, "gcc-elf");
    assert_eq!(
        candidate.evidence,
        [Evidence::SectionString {
            section: ".comment".to_owned(),
            text: "GCC: (GNU) 13.3.0".to_owned()
        }]
    );
    assert_eq!(candidate.trust.consumer_policy, "strong_hint");
    assert!(candidate.is_analysis_usable());
    assert_eq!(candidate.provenance.entity_id, RECORD);
    assert_eq!(candidate.provenance.domain.as_deref(), Some("pattern"));
    assert_eq!(candidate.provenance.target_context, [linux_target()]);
    assert_eq!(candidate.provenance.trust, candidate.trust);
    assert!(!candidate.provenance.claims.is_empty());
    assert!(!candidate.provenance.evidence_refs.is_empty());

    // The older metadata query never sees a detection rule.
    let context = ConsumerContext::new("c", linux_target());
    let older = resolver
        .detect_toolchain(".comment", COMMENT, &context)
        .unwrap();
    assert_eq!(older.len(), 1);
    assert_ne!(older[0].pattern_entity_id, RECORD);
}

#[test]
fn a_library_rule_reports_the_library_and_the_newest_required_version() {
    let payload = zlib_payload();
    let edited = Edited::new("library", |record| record["payload"] = payload);
    let candidates = edited.resolver().detect_binary(&elf_facts()).unwrap();
    assert_eq!(candidates.len(), 1, "{candidates:?}");
    assert_eq!(candidates[0].kind, DetectionKind::Library);
    assert_eq!(candidates[0].name, "zlib");
    // From the binary, not the version of the library record.
    assert_eq!(candidates[0].version.as_deref(), Some("1.2.9"));
    assert_eq!(candidates[0].rule_id, "zlib-elf");
}

/// Give the record and its trust scope one other target.
fn retarget(record: &mut Value, target: &TargetContext) {
    let targets = json!([target]);
    record["applicability"]["targets"] = targets.clone();
    record["applicability_scopes"][0]["targets"] = targets.clone();
    let applicability = json!({"languages": ["c"], "targets": targets});
    let scope = &mut record["trust"]["scopes"][0];
    scope["targets"] = targets;
    scope["scope_id"] = json!(jcs_sha256(&applicability).unwrap());
}

#[test]
fn records_apply_to_their_own_target_only() {
    let mut aarch64 = linux_target();
    aarch64.architecture = "aarch64".to_owned();
    aarch64.abi_ref = "abi:aapcs64".to_owned();
    let payload_elf = gcc_payload();
    let elsewhere = Edited::new("aarch64", |record| {
        record["payload"] = payload_elf;
        retarget(record, &aarch64);
    });
    assert!(elsewhere
        .resolver()
        .detect_binary(&elf_facts())
        .unwrap()
        .is_empty());

    let compiler = entity_id(&zlib_generation(), "compiler:gcc:");
    let rich = payload(
        json!({
            "id": "msvc-pe",
            "target": {"compiler": "gcc"},
            "binary_format": "pe",
            "requires": ["rich_header"]
        }),
        &compiler,
    );
    let windows = TargetContext {
        os: "windows".to_owned(),
        binary_format: "pe".to_owned(),
        data_model: "LLP64".to_owned(),
        abi_ref: "abi:ms-x64".to_owned(),
        ..linux_target()
    };
    let on_windows = Edited::new("windows", |record| {
        record["payload"] = rich;
        retarget(record, &windows);
    });
    let resolver = on_windows.resolver();
    assert!(resolver.detect_binary(&elf_facts()).unwrap().is_empty());
    let candidates = resolver.detect_binary(&pe_facts()).unwrap();
    assert_eq!(candidates.len(), 1, "{candidates:?}");
    assert_eq!(candidates[0].evidence, [Evidence::RichHeader]);
    assert_eq!(candidates[0].trust.consumer_policy, "strong_hint");
    assert_eq!(candidates[0].provenance.target_context, [windows]);
}

#[test]
fn unsupported_targets_and_data_without_rules_give_nothing() {
    let committed = KnowledgeResolver::open(&zlib_generation()).unwrap();
    assert!(committed.detect_binary(&elf_facts()).unwrap().is_empty());

    let edited = gcc_generation("unsupported");
    let resolver = edited.resolver();
    let mut other = elf_facts();
    other.architecture = "aarch64";
    assert!(resolver.detect_binary(&other).unwrap().is_empty());
    other.architecture = "x86_64";
    other.format = BinaryFormat::MachO;
    assert!(resolver.detect_binary(&other).unwrap().is_empty());
}

#[test]
fn a_record_may_say_more_but_its_target_must_be_a_compiler_or_library() {
    let mut fuller = gcc_payload();
    fuller["positive_artifacts"] = json!(["hello-gcc"]);
    let edited = Edited::new("fuller", |record| record["payload"] = fuller);
    let resolver = edited.resolver();
    assert_eq!(resolver.detect_binary(&elf_facts()).unwrap().len(), 1);

    for (name, target, wanted) in [
        ("dangling", "compiler:gcc:sha256:none", "does not exist"),
        ("not-a-compiler", RECORD, "no compiler or library"),
    ] {
        let mut astray = gcc_payload();
        astray["targets"] = json!([target]);
        let edited = Edited::new(name, |record| record["payload"] = astray);
        let resolver = edited.resolver();
        // A broken record fails for every binary, whether or not its rule
        // holds for it.
        for facts in [elf_facts(), BinaryFacts::new(BinaryFormat::Elf, "x86_64")] {
            match resolver.detect_binary(&facts) {
                Err(Error::Detection(message)) => {
                    assert!(message.contains(wanted), "{message}");
                    assert!(message.contains(RECORD), "{message}");
                }
                other => panic!("{name}: {other:?}"),
            }
        }
    }
}

#[test]
fn a_broken_rule_record_and_oversized_facts_are_errors() {
    let mut broken = gcc_payload();
    broken["requires"] = json!([]);
    let edited = Edited::new("broken", |record| record["payload"] = broken);
    match edited.resolver().detect_binary(&elf_facts()) {
        Err(Error::Detection(message)) => {
            assert!(message.contains(RECORD), "{message}");
            assert!(message.contains("requires nothing"), "{message}");
        }
        other => panic!("{other:?}"),
    }

    let big = vec![0_u8; MAX_SECTION_BYTES + 1];
    let mut facts = BinaryFacts::new(BinaryFormat::Elf, "x86_64");
    facts.sections.push(Section {
        name: ".comment",
        bytes: &big,
    });
    let edited = gcc_generation("oversized");
    assert!(matches!(
        edited.resolver().detect_binary(&facts),
        Err(Error::Detection(_))
    ));
}

#[cfg(feature = "writer")]
#[test]
fn an_image_in_memory_answers_like_its_generation() {
    use fission_kb::fpk3::reader::{Fpk3Reader, OpenOptions};
    use fission_kb::fpk3::writer::{write_generation, WriterOptions};

    for (name, payload) in [("image-gcc", gcc_payload()), ("image-zlib", zlib_payload())] {
        let edited = Edited::new(name, |record| record["payload"] = payload);
        let image = write_generation(&edited.0, &WriterOptions::default()).unwrap();
        let reader = Fpk3Reader::from_bytes(
            image.bytes,
            &OpenOptions::with_expected_root(image.root_sha256),
        )
        .unwrap();
        let from_image = KnowledgeResolver::from_fpk3(reader)
            .detect_binary(&elf_facts())
            .unwrap();
        let from_generation = edited.resolver().detect_binary(&elf_facts()).unwrap();
        assert_eq!(from_image.len(), 1, "{name}");
        assert_eq!(from_image, from_generation, "{name}");
    }
}

#[test]
fn a_rule_record_names_exactly_one_target() {
    let compiler = entity_id(&zlib_generation(), "compiler:gcc:");
    for (name, targets) in [
        ("no-target", json!([])),
        ("repeated-target", json!([compiler, compiler])),
        ("two-targets", json!([compiler, ZLIB])),
    ] {
        let mut payload = gcc_payload();
        payload["targets"] = targets;
        let edited = Edited::new(name, |record| record["payload"] = payload);
        match edited.resolver().detect_binary(&elf_facts()) {
            Err(Error::Detection(message)) => {
                assert!(message.contains(RECORD), "{message}");
                assert!(message.contains("exactly one target"), "{message}");
            }
            other => panic!("{name}: {other:?}"),
        }
    }
}

/// Give the record one applicability scope and one trust scope per language:
/// its committed trust for `c`, and an unresolved conflict for `rust`.
fn conflict_for_rust(record: &mut Value, rust_first: bool) {
    let targets = json!([linux_target()]);
    let mut applicability = [
        json!({"languages": ["c"], "targets": targets}),
        json!({"languages": ["rust"], "targets": targets}),
    ];
    let mut conflicting = record["trust"]["scopes"][0].clone();
    conflicting["scope_id"] = json!(jcs_sha256(&applicability[1]).unwrap());
    conflicting["languages"] = json!(["rust"]);
    conflicting["verification"] = json!("conflicting");
    conflicting["consumer_policy"] = json!("blocked");
    record["trust"]["scopes"]
        .as_array_mut()
        .unwrap()
        .push(conflicting);
    if rust_first {
        applicability.reverse();
    }
    record["applicability"] = json!({"languages": ["c", "rust"], "targets": targets});
    record["applicability_scopes"] = json!(applicability);
}

#[test]
fn a_binary_of_unknown_language_gets_the_weakest_trust_of_the_record() {
    for (name, rust_first) in [("conflict-second", false), ("conflict-first", true)] {
        let payload = gcc_payload();
        let edited = Edited::new(name, |record| {
            record["payload"] = payload;
            conflict_for_rust(record, rust_first);
        });
        let candidates = edited.resolver().detect_binary(&elf_facts()).unwrap();
        assert_eq!(candidates.len(), 1, "{name}: {candidates:?}");
        assert_eq!(candidates[0].trust.consumer_policy, "blocked", "{name}");
        assert_eq!(candidates[0].trust.verification, "conflicting", "{name}");
        assert_eq!(candidates[0].provenance.trust, candidates[0].trust);
        assert!(!candidates[0].is_analysis_usable(), "{name}");
    }
}
