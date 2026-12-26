//! Resolver queries for the semantic, pattern, library, symbol and runtime
//! domains over the committed zlib 1.3.1 generation.

use std::path::PathBuf;

use fission_kb::resolver::KnowledgeResolver;
use fission_kb::target::{ConsumerContext, TargetContext};

fn resolver() -> KnowledgeResolver {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0");
    KnowledgeResolver::open(&root).unwrap()
}

fn context() -> ConsumerContext {
    ConsumerContext::new(
        "c",
        TargetContext {
            architecture: "x86_64".to_owned(),
            os: "linux".to_owned(),
            binary_format: "elf".to_owned(),
            endianness: "little".to_owned(),
            pointer_width: 64,
            data_model: "LP64".to_owned(),
            abi_ref: "abi:sysv-amd64".to_owned(),
        },
    )
}

fn other_target_context() -> ConsumerContext {
    let mut target = context().targets.into_iter().next().unwrap();
    target.architecture = "aarch64".to_owned();
    ConsumerContext::new("c", target)
}

#[test]
fn semantic_facts_resolve_with_their_own_blocked_trust() {
    let resolver = resolver();
    let semantics = resolver
        .resolve_semantics("deflateEnd", &context())
        .unwrap()
        .expect("deflateEnd semantic record");
    assert_eq!(semantics.symbol, "deflateEnd");
    assert_eq!(semantics.resolution.as_deref(), Some("resolved"));
    assert!(!semantics.trust.is_analysis_usable());
    assert!(!semantics.facts.is_empty());
    for fact in &semantics.facts {
        assert!(fact.fact_id.starts_with("semantic:zlib:1.3.1:deflateEnd#"));
        assert!(
            !fact.trust.is_analysis_usable(),
            "{} must stay blocked",
            fact.fact_id
        );
        assert_eq!(fact.trust.verification, "unverified");
    }
    let status = semantics
        .facts
        .iter()
        .find(|fact| fact.predicate == "return.status_values" && fact.condition.is_none())
        .expect("unconditional status values");
    assert_eq!(status.certainty, "must");
    assert!(status
        .value
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "Z_STREAM_ERROR"));
    assert_eq!(semantics.provenance.domain.as_deref(), Some("semantic"));
}

#[test]
fn semantic_facts_keep_their_build_scope() {
    let semantics = resolver()
        .resolve_semantics("get_crc_table", &context())
        .unwrap()
        .expect("get_crc_table semantic record");
    let build_conditions = |fact: &fission_kb::resolver::ResolvedSemanticFact| -> Vec<String> {
        fact.scope["build_conditions"]
            .as_array()
            .expect("scope.build_conditions")
            .iter()
            .map(|value| value.as_str().unwrap().to_owned())
            .collect()
    };
    assert!(semantics
        .facts
        .iter()
        .any(|fact| build_conditions(fact).is_empty()));
    assert!(semantics
        .facts
        .iter()
        .any(|fact| build_conditions(fact) == ["zlib.dynamic_crc_table"]));
}

#[test]
fn semantic_queries_respect_macros_unknown_symbols_and_targets() {
    let resolver = resolver();
    let macro_record = resolver
        .resolve_semantics("deflateInit", &context())
        .unwrap()
        .expect("macro record");
    assert_eq!(macro_record.resolution.as_deref(), Some("unresolved"));
    assert!(macro_record.facts.is_empty());
    assert!(resolver
        .resolve_semantics("memcpy", &context())
        .unwrap()
        .is_none());
    assert!(resolver
        .resolve_semantics("deflateEnd", &other_target_context())
        .unwrap()
        .is_none());
}

#[test]
fn toolchain_detection_matches_the_pinned_gcc_comment_only() {
    let resolver = resolver();
    let detections = resolver
        .detect_toolchain(".comment", b"GCC: (GNU) 13.3.0\0", &context())
        .unwrap();
    assert_eq!(detections.len(), 1);
    let detection = &detections[0];
    assert_eq!(detection.family, "gcc");
    assert_eq!(detection.descriptor["version"], "13.3.0");
    assert!(detection.compiler_entity_id.starts_with("compiler:gcc:"));
    assert_eq!(
        detection.pattern_entity_id,
        "pattern:c:toolchain-metadata:gcc-13.3.0-elf-comment"
    );
    assert!(detection.trust.is_analysis_usable());
    assert_eq!(detection.provenance.domain.as_deref(), Some("pattern"));

    for (section, bytes) in [
        (".comment", &b"GCC: (GNU) 12.2.0\0"[..]),
        (".comment", &b"clang version 18.1.8\0"[..]),
        (".rodata", &b"GCC: (GNU) 13.3.0\0"[..]),
    ] {
        assert!(resolver
            .detect_toolchain(section, bytes, &context())
            .unwrap()
            .is_empty());
    }
}

#[test]
fn library_membership_separates_public_api_from_internal_symbols() {
    let resolver = resolver();
    let public = resolver
        .library_membership("crc32", &context())
        .unwrap()
        .expect("crc32 is a zlib symbol");
    assert_eq!(public.library_name, "zlib");
    assert_eq!(public.library_version, "1.3.1");
    assert!(public.public_api);
    assert_eq!(public.linkage_scope.as_deref(), Some("exported"));
    // Under trust policy requiring executed checks, library/package records
    // stay unverified and blocked until a library-level check exists.
    assert_eq!(public.trust.verification, "unverified");
    assert_eq!(public.trust.consumer_policy, "blocked");

    let internal = resolver
        .library_membership("deflate_stored", &context())
        .unwrap()
        .expect("deflate_stored is a zlib-internal symbol");
    assert!(!internal.public_api);
    assert_ne!(internal.linkage_scope.as_deref(), Some("exported"));

    assert!(resolver
        .library_membership("memcpy", &context())
        .unwrap()
        .is_none());
}

#[test]
fn runtime_observations_report_the_roundtrip_contract_per_build() {
    let resolver = resolver();
    let observations = resolver
        .runtime_observations("library:native:zlib:1.3.1", &context())
        .unwrap();
    assert_eq!(observations.len(), 3);
    for observation in &observations {
        assert_eq!(observation.scenario_id, "zlib-compress-roundtrip");
        assert_eq!(observation.contract_result, "pass");
        assert_eq!(observation.build_refs.len(), 1);
    }
}
