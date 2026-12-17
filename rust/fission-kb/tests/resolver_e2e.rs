use std::path::PathBuf;

use fission_kb::resolver::{FunctionFingerprint, KnowledgeResolver};
use fission_kb::target::{ConsumerContext, TargetContext};
use serde_json::Value;

fn repository_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn version_root() -> PathBuf {
    repository_root().join("datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0")
}

fn read_jsonl(path: &PathBuf) -> Vec<Value> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn target_from_v1(row: &Value) -> TargetContext {
    let target = &row["target"];
    TargetContext {
        architecture: target["architecture"].as_str().unwrap().to_owned(),
        os: target["os"].as_str().unwrap().to_owned(),
        binary_format: "elf".to_owned(),
        endianness: target["endianness"].as_str().unwrap().to_owned(),
        pointer_width: target["pointer_bits"].as_u64().unwrap(),
        data_model: "LP64".to_owned(),
        abi_ref: "abi:sysv-amd64".to_owned(),
    }
}

#[test]
fn function_identification_recovers_all_real_zlib_o2_functions() {
    let resolver = KnowledgeResolver::open(&version_root()).unwrap();
    let root = repository_root();
    let v1_functions = read_jsonl(
        &root.join("databases/functions/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2/functions.jsonl"),
    );
    assert_eq!(v1_functions.len(), 130);
    let mut recovered = 0;
    for row in &v1_functions {
        let context = ConsumerContext::new("c", target_from_v1(row));
        let fingerprint = FunctionFingerprint {
            code_sha256: row["code_sha256"].as_str().map(str::to_owned),
            normalized_code_sha256: row["normalized_code_sha256"].as_str().map(str::to_owned),
            size: row["size"].as_u64(),
            symbol: None,
        };
        let matches = resolver.identify_function(&fingerprint, &context).unwrap();
        assert!(!matches.is_empty(), "unidentified {}", row["function_id"]);
        let expected_symbol = row["symbol"].as_str().unwrap();
        let o2_match = matches
            .iter()
            .find(|candidate| {
                candidate.dataset_id.ends_with("/O2")
                    && candidate.symbol_name.as_deref() == Some(expected_symbol)
            })
            .unwrap_or_else(|| {
                panic!(
                    "{} did not resolve to O2 symbol {expected_symbol}: {matches:?}",
                    row["function_id"]
                )
            });
        assert!(o2_match.entity_id.starts_with("fnimpl:"));
        assert!(o2_match.symbol_ref.is_some());
        assert!(o2_match.instance_ref.is_some());
        assert!(o2_match.definition_ref.is_some());
        assert!(!o2_match.build_refs.is_empty());
        // Deterministic FunctionDB knowledge is tested but still only a strong hint.
        assert_eq!(o2_match.trust.verification, "tested");
        assert_eq!(o2_match.trust.consumer_policy, "strong_hint");
        assert!(o2_match.is_analysis_usable());
        // A mismatched size must not match.
        let wrong_size = FunctionFingerprint {
            code_sha256: fingerprint.code_sha256.clone(),
            normalized_code_sha256: fingerprint.normalized_code_sha256.clone(),
            size: Some(fingerprint.size.unwrap() + 1),
            symbol: None,
        };
        assert!(resolver
            .identify_function(&wrong_size, &context)
            .unwrap()
            .is_empty());
        recovered += 1;
    }
    assert_eq!(recovered, 130);
}

#[test]
fn type_and_prototype_recovery_matches_real_zlib_o2_dwarf_data() {
    let resolver = KnowledgeResolver::open(&version_root()).unwrap();
    let root = repository_root();
    let v1_types =
        read_jsonl(&root.join("databases/types/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2/types.jsonl"));

    let struct_row = v1_types
        .iter()
        .find(|row| row["kind"] == "struct" && row["qualified_name"] == "z_stream_s")
        .expect("z_stream_s struct fixture");
    let context = ConsumerContext::new("c", target_from_v1(struct_row));
    let resolution = resolver
        .resolve_type("z_stream_s", &context)
        .unwrap()
        .expect("z_stream_s resolves");
    assert_eq!(resolution.kind, "struct");
    assert_eq!(resolution.qualified_name, "z_stream_s");
    let layout = resolution
        .layouts
        .iter()
        .find(|layout| layout.dataset_id.ends_with("/O2"))
        .expect("O2 z_stream_s layout");
    assert_eq!(layout.size, struct_row["layout"]["size"].as_u64());
    assert_eq!(layout.alignment, struct_row["layout"]["alignment"].as_u64());
    assert_eq!(
        layout.layout_sha256.as_deref(),
        struct_row["layout_sha256"].as_str()
    );
    assert_eq!(
        layout.fields.len(),
        struct_row["fields"].as_array().unwrap().len()
    );
    for (resolved, expected) in layout
        .fields
        .iter()
        .zip(struct_row["fields"].as_array().unwrap())
    {
        assert_eq!(resolved["name"], expected["name"]);
        assert_eq!(resolved["offset"], expected["offset"]);
        assert_eq!(resolved["size"], expected["size"]);
    }
    assert!(resolution.layouts.iter().all(|layout| {
        layout.trust.verification == "tested"
            && layout.trust.consumer_policy == "strong_hint"
            && layout.is_analysis_usable()
    }));

    // Resolve a real prototype signature by its symbol name.
    let prototype_row = v1_types
        .iter()
        .find(|row| row["kind"] == "prototype" && row["qualified_name"] == "adler32")
        .or_else(|| v1_types.iter().find(|row| row["kind"] == "prototype"))
        .expect("prototype fixture");
    let symbol = prototype_row["qualified_name"].as_str().unwrap();
    let proto_context = ConsumerContext::new("c", target_from_v1(prototype_row));
    let prototype = resolver
        .resolve_prototype(symbol, &proto_context)
        .unwrap()
        .expect("prototype resolves");
    assert_eq!(prototype.kind, "prototype");
    assert_eq!(prototype.qualified_name, symbol);
    let proto_layout = prototype
        .layouts
        .iter()
        .find(|layout| layout.dataset_id.ends_with("/O2"))
        .expect("O2 prototype layout");
    assert_eq!(
        proto_layout.parameters.len(),
        prototype_row["parameters"].as_array().unwrap().len()
    );
    assert_eq!(
        proto_layout.return_type_canonical.as_deref(),
        prototype_row["return_type_canonical"].as_str()
    );
    assert_eq!(proto_layout.trust.verification, "tested");
    assert_eq!(proto_layout.trust.consumer_policy, "strong_hint");

    // Unknown type names and unknown symbols return None.
    assert!(resolver
        .resolve_type("definitely_not_a_zlib_type", &context)
        .unwrap()
        .is_none());
    assert!(resolver
        .resolve_prototype("definitely_not_a_zlib_symbol", &context)
        .unwrap()
        .is_none());
}

#[test]
fn raw_and_normalized_hash_contracts_are_independent() {
    let resolver = KnowledgeResolver::open(&version_root()).unwrap();
    let root = repository_root();
    let v1_functions = read_jsonl(
        &root.join("databases/functions/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2/functions.jsonl"),
    );
    let Some(row) = v1_functions
        .iter()
        .find(|row| row["code_sha256"].as_str() != row["normalized_code_sha256"].as_str())
    else {
        return;
    };
    let context = ConsumerContext::new("c", target_from_v1(row));
    let normalized_only = FunctionFingerprint {
        code_sha256: None,
        normalized_code_sha256: row["normalized_code_sha256"].as_str().map(str::to_owned),
        size: row["size"].as_u64(),
        symbol: None,
    };
    assert!(!resolver
        .identify_function(&normalized_only, &context)
        .unwrap()
        .is_empty());
    // A raw-only query must not compare its hash against the normalized field.
    let raw_wrong_contract = FunctionFingerprint {
        code_sha256: row["normalized_code_sha256"].as_str().map(str::to_owned),
        normalized_code_sha256: None,
        size: row["size"].as_u64(),
        symbol: None,
    };
    assert!(resolver
        .identify_function(&raw_wrong_contract, &context)
        .unwrap()
        .is_empty());
}

#[test]
fn aggregate_resolution_lists_structs_without_prototypes() {
    let resolver = KnowledgeResolver::open(&version_root()).unwrap();
    let root = repository_root();
    let v1_types =
        read_jsonl(&root.join("databases/types/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2/types.jsonl"));
    let row = v1_types
        .iter()
        .find(|row| row["kind"] == "struct" && row["qualified_name"] == "z_stream_s")
        .expect("z_stream_s struct fixture");
    let context = ConsumerContext::new("c", target_from_v1(row));
    let aggregates = resolver.resolve_aggregates(&context).unwrap();
    assert!(!aggregates.is_empty());
    assert!(aggregates
        .iter()
        .all(|item| matches!(item.kind.as_str(), "struct" | "union")));
    assert!(aggregates.iter().all(|item| !item.layouts.is_empty()));
    let stream = aggregates
        .iter()
        .find(|item| item.qualified_name == "z_stream_s")
        .expect("z_stream_s aggregate");
    let layout = stream
        .layouts
        .iter()
        .find(|layout| layout.dataset_id.ends_with("/O2"))
        .expect("O2 z_stream_s layout");
    assert_eq!(layout.size, Some(112));
    assert!(layout.is_analysis_usable());
    assert!(layout.fields.iter().any(|field| field["name"] == "next_in"));
}
