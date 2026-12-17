use std::path::PathBuf;

use fission_kb::canonical::sha256_hex;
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

#[test]
fn resolved_function_and_types_preserve_claim_and_evidence_provenance() {
    let resolver = KnowledgeResolver::open(&version_root()).unwrap();
    let root = repository_root();
    let generation_root = version_root();
    let manifest_text = std::fs::read_to_string(generation_root.join("generation.json")).unwrap();
    let manifest: Value = serde_json::from_str(&manifest_text).unwrap();
    let entities = read_jsonl(&generation_root.join("generation-entities.jsonl"));
    let entity_by_id = |id: &str| {
        entities
            .iter()
            .find(|entity| entity["entity_id"] == id)
            .unwrap_or_else(|| panic!("entity {id} present"))
    };

    let functions = read_jsonl(
        &root.join("databases/functions/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2/functions.jsonl"),
    );
    let row = functions
        .iter()
        .find(|row| row["symbol"] == "_tr_align")
        .unwrap();
    let context = ConsumerContext::new("c", target_from_v1(row));
    let fingerprint = FunctionFingerprint {
        code_sha256: row["code_sha256"].as_str().map(str::to_owned),
        normalized_code_sha256: row["normalized_code_sha256"].as_str().map(str::to_owned),
        size: row["size"].as_u64(),
        symbol: None,
    };
    let matches = resolver.identify_function(&fingerprint, &context).unwrap();
    let o2 = matches
        .iter()
        .find(|candidate| candidate.dataset_id.ends_with("/O2"))
        .expect("O2 _tr_align");
    let provenance = &o2.provenance;
    assert_eq!(provenance.generation_id, manifest["generation_id"]);
    assert_eq!(
        provenance.generation_manifest_sha256,
        sha256_hex(manifest_text.as_bytes())
    );
    assert_eq!(provenance.entity_id, o2.entity_id);
    assert_eq!(provenance.sharing.as_deref(), Some("build_scoped"));
    assert_eq!(provenance.target_context, context.targets);
    assert_eq!(provenance.trust, o2.trust);
    assert_eq!(provenance.trust.verification, "tested");
    assert_eq!(provenance.trust.consumer_policy, "strong_hint");
    assert!(!provenance.evidence_refs.is_empty());
    assert!(!provenance.attestation_refs.is_empty());
    assert_eq!(provenance.claims.len(), 1);
    let source = entity_by_id(&o2.entity_id);
    let claim = &provenance.claims[0];
    assert_eq!(claim.dataset_id, source["dataset_id"]);
    assert_eq!(claim.record_id, source["record_id"]);
    assert_eq!(
        claim.claim_sha256,
        source["claim_sha256"].as_str().map(str::to_owned)
    );
    assert_eq!(
        claim.record_sha256,
        source["record_sha256"].as_str().map(str::to_owned)
    );
    assert_eq!(
        claim.shard_manifest_sha256.as_deref(),
        manifest["shards"]
            .as_array()
            .unwrap()
            .iter()
            .find(|shard| shard["dataset_id"] == source["dataset_id"])
            .and_then(|shard| shard["manifest_sha256"].as_str())
    );

    let types =
        read_jsonl(&root.join("databases/types/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2/types.jsonl"));
    let struct_row = types
        .iter()
        .find(|row| row["kind"] == "struct" && row["qualified_name"] == "z_stream_s")
        .unwrap();
    let context = ConsumerContext::new("c", target_from_v1(struct_row));
    let resolution = resolver
        .resolve_type("z_stream_s", &context)
        .unwrap()
        .expect("z_stream_s resolves");
    let structural = &resolution.provenance;
    assert_eq!(structural.entity_id, resolution.structural_entity_id);
    assert_eq!(structural.sharing.as_deref(), Some("shared"));
    assert_eq!(structural.target_context, context.targets);
    assert!(!structural.evidence_refs.is_empty());
    assert!(!structural.attestation_refs.is_empty());
    let source = entity_by_id(&resolution.structural_entity_id);
    let projected_claims = source["projection"]["claims"].as_array().unwrap();
    assert_eq!(structural.claims.len(), projected_claims.len());
    assert_eq!(structural.claims.len(), 3);
    for projected in projected_claims {
        let matched = structural
            .claims
            .iter()
            .find(|claim| claim.dataset_id == projected["dataset_id"])
            .expect("projected claim has provenance");
        assert_eq!(matched.record_id, projected["record_id"]);
        assert_eq!(
            matched.claim_sha256.as_deref(),
            projected["claim_sha256"].as_str()
        );
        assert_eq!(
            matched.record_sha256.as_deref(),
            projected["record_sha256"].as_str()
        );
        assert!(matched.shard_manifest_sha256.is_some());
    }

    let o2_layout = resolution
        .layouts
        .iter()
        .find(|layout| layout.dataset_id.ends_with("/O2"))
        .expect("O2 z_stream_s layout");
    let layout_provenance = &o2_layout.provenance;
    assert_eq!(layout_provenance.entity_id, o2_layout.entity_id);
    assert_eq!(layout_provenance.sharing.as_deref(), Some("build_scoped"));
    assert_eq!(layout_provenance.trust, o2_layout.trust);
    assert_eq!(layout_provenance.claims.len(), 1);
    let layout_source = entity_by_id(&o2_layout.entity_id);
    assert_eq!(
        layout_provenance.claims[0].claim_sha256.as_deref(),
        layout_source["claim_sha256"].as_str()
    );
    assert_eq!(
        layout_provenance.claims[0].record_sha256.as_deref(),
        layout_source["record_sha256"].as_str()
    );
}

fn copy_tree(source: &std::path::Path, destination: &std::path::Path) {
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

#[test]
fn empty_shared_claim_attestation_is_not_backfilled_from_entity() {
    let root = repository_root();
    let source = version_root();
    let temporary = std::env::temp_dir().join(format!(
        "fission-kb-shared-claim-attestation-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temporary);
    copy_tree(&source, &temporary);

    let entities_path = temporary.join("generation-entities.jsonl");
    let mut entities = read_jsonl(&entities_path);
    let structural = entities
        .iter_mut()
        .find(|entity| {
            entity["domain"] == "type"
                && entity["record_kind"] == "structural"
                && entity["payload"]["qualified_name"] == "z_stream_s"
        })
        .expect("z_stream_s structural entity");
    let claims = structural["projection"]["claims"]
        .as_array_mut()
        .expect("projection claims");
    let cleared_dataset = claims[0]["dataset_id"].as_str().unwrap().to_owned();
    claims[0]["attestation_refs"] = Value::Array(Vec::new());
    assert!(structural["attestation_refs"].as_array().unwrap().len() > 1);

    let canonical_lines = entities
        .iter()
        .map(|entity| fission_kb::canonical::canonical_json(entity).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    let entity_bytes = format!("{canonical_lines}\n");
    std::fs::write(&entities_path, &entity_bytes).unwrap();
    let manifest_path = temporary.join("generation.json");
    let mut manifest: Value =
        serde_json::from_str(&std::fs::read_to_string(&manifest_path).unwrap()).unwrap();
    manifest["files"]["entities"]["sha256"] = Value::String(sha256_hex(entity_bytes.as_bytes()));
    manifest["entity_index_sha256"] =
        Value::String(fission_kb::canonical::jcs_sha256(&Value::Array(entities.clone())).unwrap());
    std::fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();

    let resolver = KnowledgeResolver::open(&temporary).unwrap();
    let types =
        read_jsonl(&root.join("databases/types/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2/types.jsonl"));
    let struct_row = types
        .iter()
        .find(|row| row["kind"] == "struct" && row["qualified_name"] == "z_stream_s")
        .unwrap();
    let context = ConsumerContext::new("c", target_from_v1(struct_row));
    let resolution = resolver
        .resolve_type("z_stream_s", &context)
        .unwrap()
        .expect("z_stream_s resolves");
    let cleared = resolution
        .provenance
        .claims
        .iter()
        .find(|claim| claim.dataset_id == cleared_dataset)
        .expect("cleared claim present");
    assert!(cleared.attestation_refs.is_empty());
    assert!(resolution
        .provenance
        .claims
        .iter()
        .filter(|claim| claim.dataset_id != cleared_dataset)
        .all(|claim| !claim.attestation_refs.is_empty()));
    let _ = std::fs::remove_dir_all(&temporary);
}
