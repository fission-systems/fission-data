//! Differential test of the FPK3 resolver backend (FPK3 spec, section 17).
//!
//! Every query runs against the JSONL backend and against FPK3 images of the
//! same generation, and the complete results must be equal: matches,
//! provenance, claims, trust decisions and per-fact trust. Errors must agree
//! too.
//!
//! The images cover both byte sources:
//! - `Bytes` at 64 KiB pages, opened `Lazy` with the pinned root;
//! - `PagedFile` at 4 KiB pages with a 64-page cache, so items cross page
//!   boundaries and pages are evicted and verified again.
#![cfg(feature = "writer")]

use std::fmt::Debug;
use std::path::{Path, PathBuf};

use serde_json::Value;

use fission_kb::canonical::{canonical_json, jcs_sha256, sha256_hex};
use fission_kb::fpk3::deep::validate_deep;
use fission_kb::fpk3::reader::{Fpk3Reader, OpenOptions, ValidationState};
use fission_kb::fpk3::writer::{write_generation, WriterOptions};
use fission_kb::resolver::{FunctionFingerprint, KnowledgeResolver};
use fission_kb::target::{ConsumerContext, TargetContext};
use fission_kb::Result;

fn zlib_generation() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0")
}

fn scratch_dir(name: &str) -> PathBuf {
    let directory = std::env::temp_dir().join(format!(
        "fission-kb-fpk3-differential-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

fn image(generation: &Path, page_size: u32) -> Vec<u8> {
    let options = WriterOptions {
        page_size,
        payload_block_target: page_size,
    };
    write_generation(generation, &options).unwrap().bytes
}

/// The resolvers under test: the JSONL backend first.
struct Backends {
    jsonl: KnowledgeResolver,
    fpk3: Vec<(&'static str, KnowledgeResolver)>,
}

impl Backends {
    fn open(generation: &Path, name: &str) -> Self {
        let jsonl = KnowledgeResolver::open(generation).unwrap();

        let bytes = image(generation, 65_536);
        let root = validate_deep(&bytes, &Default::default())
            .unwrap()
            .root_sha256;
        let in_memory =
            Fpk3Reader::from_bytes(bytes, &OpenOptions::with_expected_root(root)).unwrap();

        let paged_bytes = image(generation, 4096);
        let paged_root = validate_deep(&paged_bytes, &Default::default())
            .unwrap()
            .root_sha256;
        let path = scratch_dir(name).join("paged.fpk3");
        std::fs::write(&path, &paged_bytes).unwrap();
        let options = OpenOptions {
            page_cache_bytes: 64 * 4096,
            payload_cache_bytes: 0,
            ..OpenOptions::with_expected_root(paged_root)
        };
        let paged = Fpk3Reader::open_file(&path, &options).unwrap();

        Self {
            jsonl,
            fpk3: vec![
                ("bytes-64k", KnowledgeResolver::from_fpk3(in_memory)),
                ("paged-4k", KnowledgeResolver::from_fpk3(paged)),
            ],
        }
    }

    /// Run `query` on every backend and require identical outcomes.
    fn check<T: PartialEq + Debug>(
        &self,
        what: &dyn Fn() -> String,
        mut query: impl FnMut(&KnowledgeResolver) -> Result<T>,
    ) -> usize {
        let expected = query(&self.jsonl);
        for (name, resolver) in &self.fpk3 {
            let actual = query(resolver);
            match (&expected, &actual) {
                (Ok(expected), Ok(actual)) => {
                    assert_eq!(expected, actual, "{name}: {}", what());
                }
                (Err(expected), Err(actual)) => {
                    assert_eq!(
                        expected.to_string(),
                        actual.to_string(),
                        "{name}: {}",
                        what()
                    );
                }
                _ => panic!(
                    "{name}: {}: JSONL gave {expected:?}, FPK3 gave {actual:?}",
                    what()
                ),
            }
        }
        usize::from(expected.is_ok())
    }
}

fn target(architecture: &str) -> TargetContext {
    TargetContext {
        architecture: architecture.to_owned(),
        os: "linux".to_owned(),
        binary_format: "elf".to_owned(),
        endianness: "little".to_owned(),
        pointer_width: 64,
        data_model: "LP64".to_owned(),
        abi_ref: "abi:sysv-amd64".to_owned(),
    }
}

fn entities(resolver: &KnowledgeResolver) -> Vec<Value> {
    resolver
        .generation()
        .unwrap()
        .generation()
        .entities()
        .map(|(_, entity)| entity.clone())
        .collect()
}

fn of_kind<'a>(entities: &'a [Value], domain: &str, kind: &str) -> Vec<&'a Value> {
    entities
        .iter()
        .filter(|entity| entity["domain"] == domain && entity["record_kind"] == kind)
        .collect()
}

fn text(value: &Value) -> Option<String> {
    value.as_str().map(str::to_owned)
}

fn contexts(entities: &[Value]) -> Vec<(&'static str, ConsumerContext)> {
    let build = of_kind(entities, "compiler", "build")[0]["entity_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut with_condition = ConsumerContext::new("c", target("x86_64"));
    with_condition.conditions.insert("NDEBUG".to_owned());
    vec![
        ("target", ConsumerContext::new("c", target("x86_64"))),
        (
            "target+build",
            ConsumerContext::new("c", target("x86_64")).with_build_ref(&build),
        ),
        ("other-target", ConsumerContext::new("c", target("aarch64"))),
        ("target+condition", with_condition),
        ("empty", ConsumerContext::default()),
    ]
}

#[test]
fn every_query_matches_the_jsonl_backend() {
    let backends = Backends::open(&zlib_generation(), "queries");
    let entities = entities(&backends.jsonl);
    let contexts = contexts(&entities);
    let implementations = of_kind(&entities, "function", "implementation");
    let symbols = of_kind(&entities, "symbol", "symbol");
    let mut answered = 0;
    let mut queries = 0;
    let mut run = |found: usize| {
        queries += 1;
        answered += found;
    };

    for (context_name, context) in &contexts {
        for implementation in &implementations {
            let payload = &implementation["payload"];
            let size = payload["size"].as_u64();
            let code = text(&payload["code_sha256"]);
            let normalized = text(&payload["normalized_code_sha256"]);
            let fingerprints = [
                FunctionFingerprint {
                    code_sha256: code.clone(),
                    ..Default::default()
                },
                FunctionFingerprint {
                    normalized_code_sha256: normalized.clone(),
                    size,
                    ..Default::default()
                },
                FunctionFingerprint {
                    code_sha256: code.clone(),
                    normalized_code_sha256: normalized.clone(),
                    size: size.map(|size| size + 1),
                    ..Default::default()
                },
                FunctionFingerprint {
                    code_sha256: code.map(|code| code.to_uppercase()),
                    ..Default::default()
                },
                FunctionFingerprint {
                    symbol: text(&payload["symbol_ref"]),
                    size,
                    ..Default::default()
                },
            ];
            for fingerprint in fingerprints {
                let what = || format!("identify_function({fingerprint:?}) in {context_name}");
                run(backends.check(&what, |resolver| {
                    resolver.identify_function(&fingerprint, context)
                }));
            }
        }
        for name in [
            "resolve_aggregates",
            "runtime_observations(unknown)",
            "identify_function(empty)",
        ] {
            let what = || format!("{name} in {context_name}");
            match name {
                "resolve_aggregates" => {
                    run(backends.check(&what, |resolver| resolver.resolve_aggregates(context)));
                }
                "runtime_observations(unknown)" => run(backends.check(&what, |resolver| {
                    resolver.runtime_observations("library:unknown", context)
                })),
                _ => run(backends.check(&what, |resolver| {
                    resolver.identify_function(&FunctionFingerprint::default(), context)
                })),
            }
        }
        for library in of_kind(&entities, "library", "package") {
            let library_ref = library["entity_id"].as_str().unwrap();
            let what = || format!("runtime_observations({library_ref}) in {context_name}");
            run(backends.check(&what, |resolver| {
                resolver.runtime_observations(library_ref, context)
            }));
        }
        for structural in of_kind(&entities, "type", "structural") {
            let payload = &structural["payload"];
            let mut names: Vec<String> = payload["names"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(text)
                .collect();
            names.extend(text(&payload["qualified_name"]));
            names.push(format!(
                "{}-unknown",
                names.first().cloned().unwrap_or_default()
            ));
            for name in &names {
                let what = || format!("resolve_type({name}) in {context_name}");
                run(backends.check(&what, |resolver| resolver.resolve_type(name, context)));
                let what = || format!("resolve_prototype({name}) in {context_name}");
                run(backends.check(&what, |resolver| resolver.resolve_prototype(name, context)));
            }
        }
        let semantic_symbols = of_kind(&entities, "semantic", "record")
            .into_iter()
            .filter_map(|record| text(&record["payload"]["symbol"]))
            .chain(["no_such_symbol".to_owned()]);
        for symbol in semantic_symbols {
            let what = || format!("resolve_semantics({symbol}) in {context_name}");
            run(backends.check(&what, |resolver| {
                resolver.resolve_semantics(&symbol, context)
            }));
        }
        let symbol_names = symbols
            .iter()
            .filter_map(|symbol| text(&symbol["payload"]["canonical_name"]))
            .chain(["no_such_symbol".to_owned()]);
        for symbol in symbol_names {
            let what = || format!("library_membership({symbol}) in {context_name}");
            run(backends.check(&what, |resolver| {
                resolver.library_membership(&symbol, context)
            }));
        }
        let sections: [(&str, &[u8]); 4] = [
            (".comment", b"GCC: (GNU) 13.3.0\0Linker: LLD\0"),
            (".comment", b"GCC: (GNU) 12.2.0\0"),
            (".note", b"GCC: (GNU) 13.3.0\0"),
            (".comment", b""),
        ];
        for (section, bytes) in sections {
            let what = || format!("detect_toolchain({section}, {bytes:?}) in {context_name}");
            run(backends.check(&what, |resolver| {
                resolver.detect_toolchain(section, bytes, context)
            }));
        }
    }

    // Symbol-only queries scan every implementation in the FPK3 backend, so
    // they run in two contexts over a sample of symbols.
    for (context_name, context) in contexts
        .iter()
        .filter(|(name, _)| ["target", "empty"].contains(name))
    {
        for symbol in symbols.iter().step_by(8) {
            let names = [
                text(&symbol["payload"]["canonical_name"]),
                text(&symbol["entity_id"]),
            ];
            for name in names.into_iter().flatten() {
                let fingerprint = FunctionFingerprint {
                    symbol: Some(name),
                    ..Default::default()
                };
                let what = || format!("identify_function({fingerprint:?}) in {context_name}");
                run(backends.check(&what, |resolver| {
                    resolver.identify_function(&fingerprint, context)
                }));
            }
        }
    }

    // Guard against a vacuous comparison: most queries must succeed and the
    // function queries must find implementations.
    assert!(queries > 10_000, "only {queries} queries ran");
    assert!(
        answered * 10 > queries * 9,
        "{answered} of {queries} queries succeeded"
    );
    let found = backends
        .jsonl
        .identify_function(
            &FunctionFingerprint {
                code_sha256: text(&implementations[0]["payload"]["code_sha256"]),
                ..Default::default()
            },
            &contexts[0].1,
        )
        .unwrap();
    assert!(!found.is_empty());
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

/// `normalized_code_sample` of `code`, with its relocated bytes marked.
fn code_sample(code: &[u8], relocated: &[bool]) -> String {
    let kept: Vec<u8> = code
        .iter()
        .zip(relocated)
        .filter_map(|(byte, relocated)| (!relocated).then_some(*byte))
        .collect();
    (0..8)
        .map(|index| {
            let position = match kept.len() {
                0..=8 => index,
                count => (2 * index + 1) * count / 16,
            };
            format!("{:02x}", kept.get(position).unwrap_or(&0))
        })
        .collect()
}

/// Give every implementation its own code bytes, as `resolver_e2e` does for
/// one size: `linked` has non-zero bytes in every relocation field and
/// `object` has them zeroed, so `object` is a raw hit and `linked` a
/// normalized hit. Every seventh implementation has no code sample.
fn generation_with_code_bytes(directory: &Path) -> Vec<(String, Vec<u8>, Vec<u8>)> {
    copy_tree(&zlib_generation(), directory);
    let entities_path = directory.join("generation-entities.jsonl");
    let mut entities: Vec<Value> = std::fs::read_to_string(&entities_path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let mut samples = Vec::new();
    for entity in entities.iter_mut().filter(|entity| {
        entity["domain"] == "function" && entity["record_kind"] == "implementation"
    }) {
        let entity_id = entity["entity_id"].as_str().unwrap().to_owned();
        let size = usize::try_from(entity["payload"]["size"].as_u64().unwrap()).unwrap();
        let seed = sha256_hex(entity_id.as_bytes()).into_bytes();
        let linked: Vec<u8> = (0..size)
            .map(|index| seed[index % seed.len()] | 1)
            .collect();
        let mut object = linked.clone();
        let mut relocated = vec![false; size];
        for relocation in entity["payload"]["relocations"]
            .as_array()
            .into_iter()
            .flatten()
        {
            let offset = usize::try_from(relocation["offset"].as_u64().unwrap()).unwrap();
            let width = usize::try_from(relocation["width"].as_u64().unwrap()).unwrap();
            object[offset..offset + width].fill(0);
            relocated[offset..offset + width].fill(true);
        }
        let object_sha = sha256_hex(&object);
        entity["payload"]["code_sha256"] = Value::String(object_sha.clone());
        entity["payload"]["normalized_code_sha256"] = Value::String(object_sha);
        if samples.len() % 7 == 0 {
            let payload = entity["payload"].as_object_mut().unwrap();
            payload.remove("normalized_code_sample").unwrap();
        } else {
            entity["payload"]["normalized_code_sample"] =
                Value::String(code_sample(&linked, &relocated));
        }
        samples.push((entity_id, object, linked));
    }
    let lines: Vec<String> = entities
        .iter()
        .map(|entity| canonical_json(entity).unwrap())
        .collect();
    let entity_bytes = format!("{}\n", lines.join("\n"));
    std::fs::write(&entities_path, &entity_bytes).unwrap();
    let manifest_path = directory.join("generation.json");
    let mut manifest: Value =
        serde_json::from_str(&std::fs::read_to_string(&manifest_path).unwrap()).unwrap();
    manifest["files"]["entities"]["sha256"] = Value::String(sha256_hex(entity_bytes.as_bytes()));
    manifest["entity_index_sha256"] = Value::String(jcs_sha256(&Value::Array(entities)).unwrap());
    std::fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
    samples
}

#[test]
fn byte_identification_matches_the_jsonl_backend() {
    let directory = scratch_dir("bytes-generation");
    let samples = generation_with_code_bytes(&directory);
    let backends = Backends::open(&directory, "bytes");
    let entities = entities(&backends.jsonl);
    let contexts = contexts(&entities);
    // Too little code does not identify a function (spec section 10.2): 8
    // bytes are needed, and 32 outside the relocation fields when there are
    // any. No byte of `linked` is zero, so `object` is zero exactly there.
    let identifiable = |object: &[u8]| {
        let fixed = object.iter().filter(|&&byte| byte != 0).count();
        fixed >= if fixed == object.len() { 8 } else { 32 }
    };
    // The samples have both kinds, on both sides of their limit.
    for (relocated, identified) in [(false, false), (false, true), (true, false), (true, true)] {
        assert!(samples.iter().any(|(_, object, _)| {
            object.contains(&0) == relocated && identifiable(object) == identified
        }));
    }
    let expected = samples
        .iter()
        .filter(|(_, object, _)| identifiable(object))
        .count();
    let mut hits = 0;
    for (context_name, context) in contexts
        .iter()
        .filter(|(name, _)| ["target", "empty"].contains(name))
    {
        for (entity_id, object, linked) in &samples {
            let mut unknown = linked.clone();
            unknown[0] ^= 0xff;
            for (form, bytes) in [
                ("object", object),
                ("linked", linked),
                ("unknown", &unknown),
            ] {
                let what =
                    || format!("identify_function_bytes({entity_id} {form}) in {context_name}");
                backends.check(&what, |resolver| {
                    let matches = resolver.identify_function_bytes(bytes, context)?;
                    if *context_name == "target" && form != "unknown" {
                        let found = matches
                            .iter()
                            .any(|candidate| &candidate.entity_id == entity_id);
                        assert_eq!(
                            found,
                            identifiable(object),
                            "{form} bytes of {entity_id}: identified"
                        );
                        hits += usize::from(found);
                    }
                    Ok(matches)
                });
            }
        }
    }
    // Every backend found each identifiable sample by its object and its
    // linked bytes.
    assert_eq!(hits, expected * 2 * (1 + backends.fpk3.len()));
}

#[test]
fn validation_state_follows_the_pinned_root() {
    let bytes = image(&zlib_generation(), 65_536);
    let root = validate_deep(&bytes, &Default::default())
        .unwrap()
        .root_sha256;

    let pinned =
        Fpk3Reader::from_bytes(bytes.clone(), &OpenOptions::with_expected_root(root)).unwrap();
    assert_eq!(
        pinned.validation_state(),
        ValidationState::ReleaseAuthenticated
    );
    let resolver = KnowledgeResolver::from_fpk3(pinned);
    assert_eq!(
        resolver.validation_state(),
        Some(ValidationState::ReleaseAuthenticated)
    );

    let unpinned = Fpk3Reader::from_bytes(bytes, &OpenOptions::default()).unwrap();
    assert_eq!(
        unpinned.validation_state(),
        ValidationState::StructurallyValid
    );
    assert_eq!(
        KnowledgeResolver::open(&zlib_generation())
            .unwrap()
            .validation_state(),
        None
    );
}
