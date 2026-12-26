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
    // The self-identification check that the dataset was built with.
    let checks: Value = serde_json::from_str(
        &std::fs::read_to_string(
            root.join("fixtures/phase1/checks/function_self_identification.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let (mut recovered, mut usable) = (0, 0);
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
        // Deterministic FunctionDB knowledge is tested, and still only a strong
        // hint, exactly if its own bytes identify it. The rest is blocked.
        let passed = match checks["implementations"][&o2_match.entity_id]["result"].as_str() {
            Some("pass") => true,
            Some("fail") => false,
            other => panic!("{}: {other:?}", o2_match.entity_id),
        };
        let outcome = if passed {
            ("tested", "strong_hint")
        } else {
            ("unverified", "blocked")
        };
        assert_eq!(
            (
                o2_match.trust.verification.as_str(),
                o2_match.trust.consumer_policy.as_str()
            ),
            outcome,
            "{expected_symbol}"
        );
        assert_eq!(o2_match.is_analysis_usable(), passed, "{expected_symbol}");
        usable += usize::from(passed);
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
    assert_eq!((recovered, usable), (130, 107));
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
    // Structural type records have no executed check kind under the strict
    // trust policy; only type layouts carry probe attestations.
    assert!(structural.attestation_refs.is_empty());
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
    let synthetic_a = Value::String(format!("attestation:test:sha256:{}", "a".repeat(64)));
    let synthetic_b = Value::String(format!("attestation:test:sha256:{}", "b".repeat(64)));
    let synthetic_c = Value::String(format!("attestation:test:sha256:{}", "c".repeat(64)));
    let all_synthetic = Value::Array(vec![
        synthetic_a.clone(),
        synthetic_b.clone(),
        synthetic_c.clone(),
    ]);
    structural["attestation_refs"] = all_synthetic.clone();
    structural["trust"]["scopes"][0]["attestation_refs"] = all_synthetic;
    let claims = structural["projection"]["claims"]
        .as_array_mut()
        .expect("projection claims");
    let cleared_dataset = claims[0]["dataset_id"].as_str().unwrap().to_owned();
    claims[0]["attestation_refs"] = Value::Array(Vec::new());
    claims[1]["attestation_refs"] = Value::Array(vec![synthetic_b]);
    claims[2]["attestation_refs"] = Value::Array(vec![synthetic_c]);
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

/// Canonical mask of a relocation list: sorted `[start, end)` intervals with
/// overlapping or touching ones merged.
fn relocation_mask(payload: &Value) -> Vec<(usize, usize)> {
    let mut intervals: Vec<(usize, usize)> = payload["relocations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|relocation| {
            let offset = relocation["offset"].as_u64().unwrap() as usize;
            (
                offset,
                offset + relocation["width"].as_u64().unwrap() as usize,
            )
        })
        .collect();
    intervals.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (start, end) in intervals {
        match merged.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    merged
}

#[test]
fn byte_identification_recovers_every_implementation_of_a_shared_size() {
    let source = version_root();
    let temporary = std::env::temp_dir().join(format!(
        "fission-kb-byte-identification-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temporary);
    copy_tree(&source, &temporary);

    let entities_path = temporary.join("generation-entities.jsonl");
    let mut entities = read_jsonl(&entities_path);
    let is_impl = |entity: &Value| {
        entity["domain"] == "function" && entity["record_kind"] == "implementation"
    };
    // Among sizes where two implementations share a relocation mask, the one
    // with the most distinct masks: several mask groups and a group with
    // several members are exercised together.
    let mut masks_by_size: std::collections::BTreeMap<u64, Vec<_>> = Default::default();
    for entity in entities.iter().filter(|entity| is_impl(entity)) {
        let payload = &entity["payload"];
        masks_by_size
            .entry(payload["size"].as_u64().unwrap())
            .or_default()
            .push(relocation_mask(payload));
    }
    let distinct = |masks: &Vec<Vec<(usize, usize)>>| {
        masks
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
    };
    let (&size, masks) = masks_by_size
        .iter()
        .filter(|(_, masks)| distinct(masks) < masks.len())
        .max_by_key(|(size, masks)| (distinct(masks), std::cmp::Reverse(**size)))
        .unwrap();
    assert!(distinct(masks) >= 2, "need a bucket with several masks");

    // Give each implementation of that size its own code bytes: `linked` has
    // non-zero bytes in every relocation field, `object` has them zeroed.
    let mut samples = Vec::new();
    for entity in entities
        .iter_mut()
        .filter(|entity| is_impl(entity) && entity["payload"]["size"] == size)
    {
        let entity_id = entity["entity_id"].as_str().unwrap().to_owned();
        let seed = sha256_hex(entity_id.as_bytes()).into_bytes();
        let linked: Vec<u8> = (0..size as usize)
            .map(|index| seed[index % seed.len()] | 1)
            .collect();
        let mut object = linked.clone();
        for (start, end) in relocation_mask(&entity["payload"]) {
            object[start..end].fill(0);
        }
        let object_sha = sha256_hex(&object);
        entity["payload"]["code_sha256"] = Value::String(object_sha.clone());
        entity["payload"]["normalized_code_sha256"] = Value::String(object_sha);
        samples.push((entity_id, object, linked));
    }
    assert_eq!(samples.len(), masks.len());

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
    let v1_functions = read_jsonl(
        &repository_root()
            .join("databases/functions/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2/functions.jsonl"),
    );
    let context = ConsumerContext::new("c", target_from_v1(&v1_functions[0]));
    let ids = |bytes: &[u8]| {
        resolver
            .identify_function_bytes(bytes, &context)
            .unwrap()
            .into_iter()
            .map(|candidate| candidate.entity_id)
            .collect::<Vec<_>>()
    };
    for (entity_id, object, linked) in &samples {
        // Raw hit on object-file bytes, normalized hit on linked bytes.
        assert_eq!(
            ids(object),
            std::slice::from_ref(entity_id),
            "object bytes of {entity_id}"
        );
        assert_eq!(
            ids(linked),
            std::slice::from_ref(entity_id),
            "linked bytes of {entity_id}"
        );
        // A change outside every relocation field is a miss.
        let mask = relocation_mask(
            &entities
                .iter()
                .find(|entity| entity["entity_id"] == entity_id.as_str())
                .unwrap()["payload"],
        );
        let outside = (0..linked.len())
            .find(|index| {
                mask.iter()
                    .all(|(start, end)| index < start || index >= end)
            })
            .unwrap();
        let mut changed = linked.clone();
        changed[outside] ^= 0xff;
        assert!(ids(&changed).is_empty(), "changed bytes of {entity_id}");
    }
    let _ = std::fs::remove_dir_all(&temporary);
}
