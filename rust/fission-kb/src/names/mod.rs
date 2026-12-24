//! Names-only FPK3 images built from a user's own libraries.
//!
//! The image holds, for every function of the input libraries that has enough
//! code to tell functions apart, its name and the digests of its bytes. It
//! holds no types and no semantics. Knowledge read from a binary is
//! `identified`, so it can reach `hint` at most (ADR 0003), and it gets there
//! only by passing a self-identification test: the image is built, every
//! function's own bytes are looked up in it, and a function is trusted only if
//! no lookup can give it, or give its bytes, another name.

pub mod coff;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Cursor;

use serde_json::{json, Value};

use crate::byte_identification::identifies_by_bytes;
use crate::canonical::{jcs_sha256, sha256_hex};
use crate::error::{Error, Result};
use crate::fpk3::deep::{validate_deep, Limits};
use crate::fpk3::reader::{Fpk3Reader, OpenOptions};
use crate::fpk3::writer::{
    ImageBuilder, ImageSource, PreparedRecord, ScratchSpace, ShardSource, WriteError, WriterOptions,
};
use crate::resolver::{code_sample, FunctionMatch, KnowledgeResolver};
use crate::target::{ConsumerContext, TargetContext};
use crate::trust::max_consumer_policy;
use coff::{read_library, CoffFunction, Relocation};

const KEY_GRAMMAR: &str = "fission-kb/identity-key/1";
const IDENTITY_RULESET: &str = "1.1.0";
/// Registered in `schemas/common/provenance-authorities.toml`.
const AUTHORITY: &str = "fkb-names-builder";
/// A C function is as good in a C++ program.
const LANGUAGES: [&str; 2] = ["c", "cpp"];
const ORIGIN: &str = "identified";

/// One library file.
pub struct Input {
    /// Library name, as it appears in identifiers.
    pub library: String,
    pub version: String,
    /// File name, recorded as evidence.
    pub file: String,
    pub data: Vec<u8>,
}

#[derive(Debug, Default)]
pub struct Report {
    /// Functions read from the libraries.
    pub functions: u64,
    /// Of those, the ones with enough code to identify.
    pub identifiable: u64,
    /// Of those, the ones that passed the self-identification test.
    pub usable: u64,
    /// Identifiable functions whose code does not tell their name.
    pub confusable: u64,
    /// Members and functions that were not read, by reason.
    pub skipped: BTreeMap<String, u64>,
}

pub struct Built {
    pub image: Vec<u8>,
    pub root_sha256: [u8; 32],
    /// The records the image was projected from.
    pub records: Vec<Value>,
    /// Evidence and attestations that the records refer to.
    pub provenance: Vec<Value>,
    pub report: Report,
}

/// The target of x86-64 Windows programs.
#[must_use]
pub fn windows_x64_target() -> TargetContext {
    TargetContext {
        architecture: "x86_64".into(),
        os: "windows".into(),
        binary_format: "pe".into(),
        endianness: "little".into(),
        pointer_width: 64,
        data_model: "LLP64".into(),
        abi_ref: "abi:ms-x64".into(),
    }
}

/// What the records of one input file share.
struct Source {
    library: String,
    version: String,
    file: String,
    sha256: String,
    dataset_id: String,
    build_id: String,
    evidence: Value,
}

struct Function {
    source: usize,
    function: CoffFunction,
    normalized_sha256: String,
    code_sha256: String,
    sample: [u8; 8],
    symbol_id: String,
    definition_id: String,
    instance_id: String,
    implementation_id: String,
}

impl Function {
    /// `file:member`, which tells apart symbols that are local to an object.
    fn object(&self, sources: &[Source]) -> String {
        format!("{}:{}", sources[self.source].file, self.function.member)
    }
}

/// Disjoint, ascending `(start, len)` intervals of the relocated fields.
fn mask(relocations: &[Relocation]) -> Vec<(u32, u32)> {
    let mut merged: Vec<(u32, u32)> = Vec::new();
    for relocation in relocations {
        let (start, len) = (relocation.offset, u32::from(relocation.width));
        match merged.last_mut() {
            Some(last) if start <= last.0 + last.1 => {
                last.1 = last.1.max(start + len - last.0);
            }
            _ => merged.push((start, len)),
        }
    }
    merged
}

/// An identity key of `tools/kb_identity.py`.
fn key(purpose: &str, mut body: Value) -> Result<String> {
    body["grammar"] = json!(KEY_GRAMMAR);
    body["purpose"] = json!(purpose);
    Ok(jcs_sha256(&body)?)
}

fn language(name: &str) -> &'static str {
    // MSVC decorates C++ names with a leading question mark.
    if name.starts_with('?') {
        "cpp"
    } else {
        "c"
    }
}

fn scheme(name: &str) -> &'static str {
    if name.starts_with('?') {
        "msvc"
    } else {
        "c-plain"
    }
}

fn linkage_scope(function: &CoffFunction) -> &'static str {
    if function.global {
        "exported"
    } else {
        "local"
    }
}

/// A name or version that can be a segment of an identifier.
fn check_segment(value: &str, what: &str) -> Result<()> {
    let unsafe_char = |c: char| matches!(c, ':' | '/' | '%') || c.is_control();
    if value.is_empty() || value.chars().any(unsafe_char) {
        return Err(Error::Generation(format!(
            "{what} {value:?} cannot be part of an identifier"
        )));
    }
    Ok(())
}

fn declaration_scope(source: &Source, function: &CoffFunction, object: &str) -> Value {
    if function.global {
        json!({"library": source.library, "module": "external"})
    } else {
        json!({"library": source.library, "module": "object", "object": object})
    }
}

/// Read the libraries and keep the functions that can be identified.
fn catalog(inputs: &[Input], report: &mut Report) -> Result<(Vec<Source>, Vec<Function>)> {
    let mut sources = Vec::new();
    let mut functions = Vec::new();
    let mut seen_files = BTreeSet::new();
    let mut occurrences: HashMap<(String, String, String), u64> = HashMap::new();
    for input in inputs {
        check_segment(&input.library, "library name")?;
        check_segment(&input.version, "library version")?;
        let (library, version) = (&input.library, &input.version);
        let sha256 = sha256_hex(&input.data);
        if !seen_files.insert((library.clone(), version.clone(), sha256.clone())) {
            return Err(Error::Generation(format!(
                "{} is listed twice for {library} {version}",
                input.file
            )));
        }
        let spec = json!({
            "abi": "ms-x64",
            "archive": input.file,
            "archive_sha256": sha256,
            "build_role": "library",
            "target": windows_x64_target(),
        });
        let digest = key(
            "build",
            json!({"library": library, "version": version, "spec": spec}),
        )?;
        let payload = json!({
            "file": input.file,
            "sha256": sha256,
            "library": library,
            "version": version,
        });
        // `binary` evidence makes the origin `identified`.
        let evidence = json!({
            "id": format!(
                "evidence:binary:sha256:{}",
                jcs_sha256(&json!({"kind": "binary", "payload": payload}))?
            ),
            "kind": "binary",
            "payload": payload,
        });
        let source = Source {
            library: library.clone(),
            version: version.clone(),
            file: input.file.clone(),
            dataset_id: format!("local/names/{library}/{version}/{}", &sha256[..16]),
            build_id: format!("build:{library}:{version}:sha256:{digest}"),
            sha256,
            evidence,
        };

        let read = read_library(&input.data)
            .map_err(|error| Error::Generation(format!("{}: {error}", input.file)))?;
        for (reason, count) in read.skipped {
            *report.skipped.entry(reason).or_default() += count;
        }
        for function in read.functions {
            report.functions += 1;
            let intervals = mask(&function.relocations);
            let masked: u64 = intervals.iter().map(|(_, len)| u64::from(*len)).sum();
            if !identifies_by_bytes(function.code.len() as u64, masked) {
                continue;
            }
            let mut normalized = function.code.clone();
            for (start, len) in &intervals {
                normalized[*start as usize..(*start + *len) as usize].fill(0);
            }
            let code_sha256 = sha256_hex(&function.code);
            let normalized_sha256 = sha256_hex(&normalized);
            let language = language(&function.name);
            let object = format!("{}:{}", source.file, function.member);

            let symbol = key(
                "symbol",
                json!({
                    "scheme": scheme(&function.name),
                    "canonical_name": function.name,
                    "linkage_scope": linkage_scope(&function),
                    "tu_scope": (!function.global).then_some(&object),
                    "enclosing_scope": null,
                }),
            )?;
            let declaration = json!({
                "kind": "function",
                "scope": declaration_scope(&source, &function, &object),
                "name": function.name,
                "params": [],
                "return_type": "unknown",
                "variadic": false,
                "generic_params": [],
                "qualifiers": [],
                "attributes": [],
            });
            let definition = key(
                "declaration",
                json!({
                    "language": language,
                    "identity_ruleset_version": IDENTITY_RULESET,
                    "declaration": declaration,
                }),
            )?;
            let definition_id = format!("fndef:{library}:{version}:{language}:sha256:{definition}");
            let instance = key(
                "instance",
                json!({
                    "language": language,
                    "definition_id": definition_id,
                    "generic_arguments": [],
                }),
            )?;
            let instance_id = format!("fninst:{library}:{version}:{language}:sha256:{instance}");
            let occurrence = occurrences
                .entry((object.clone(), function.name.clone(), code_sha256.clone()))
                .or_default();
            let implementation = key(
                "implementation",
                json!({
                    "language": language,
                    "instance_id": instance_id,
                    "build_id": source.build_id,
                    "discriminator": {
                        "object": object,
                        "section": ".text",
                        "symbol": function.name,
                        "binding": if function.global { "global" } else { "local" },
                        "occurrence": *occurrence,
                        "code_sha256": code_sha256,
                        "normalized_code_sha256": normalized_sha256,
                    },
                }),
            )?;
            *occurrence += 1;
            functions.push(Function {
                source: sources.len(),
                sample: code_sample(&function.code, &intervals),
                symbol_id: format!(
                    "symbol:{library}:{version}:{}:sha256:{symbol}",
                    scheme(&function.name)
                ),
                definition_id,
                instance_id,
                implementation_id: format!(
                    "fnimpl:{library}:{version}:{language}:sha256:{implementation}"
                ),
                normalized_sha256,
                code_sha256,
                function,
            });
        }
        sources.push(source);
    }
    report.identifiable = functions.len() as u64;
    Ok((sources, functions))
}

/// A record before it is sealed with its trust and digests.
struct Draft {
    domain: &'static str,
    kind: &'static str,
    language: &'static str,
    library_ref: Option<String>,
    build_ref: Option<String>,
    payload: Value,
    /// Input files that hold the entity.
    sources: BTreeSet<usize>,
}

/// The entities of the catalog, by id.
fn drafts(sources: &[Source], functions: &[Function]) -> BTreeMap<String, Draft> {
    let mut drafts = BTreeMap::new();
    let mut add = |id: String, source: usize, draft: &dyn Fn() -> Draft| {
        drafts
            .entry(id)
            .or_insert_with(draft)
            .sources
            .insert(source);
    };
    for item in functions {
        let source = &sources[item.source];
        let function = &item.function;
        let library_id = format!("library:native:{}:{}", source.library, source.version);
        let draft = |domain, kind, language, payload| Draft {
            domain,
            kind,
            language,
            library_ref: Some(library_id.clone()),
            build_ref: None,
            payload,
            sources: BTreeSet::new(),
        };
        add(library_id.clone(), item.source, &|| Draft {
            library_ref: None,
            ..draft(
                "library",
                "package",
                "multi",
                json!({"name": source.library, "version": source.version}),
            )
        });
        add(source.build_id.clone(), item.source, &|| {
            draft(
                "compiler",
                "build",
                "multi",
                json!({
                    "abi": "ms-x64",
                    "archive": source.file,
                    "archive_sha256": source.sha256,
                    "build_role": "library",
                }),
            )
        });
        let language = language(&function.name);
        add(item.symbol_id.clone(), item.source, &|| {
            draft(
                "symbol",
                "symbol",
                language,
                json!({
                    "scheme": scheme(&function.name),
                    "canonical_name": function.name,
                    "linkage_scope": linkage_scope(function),
                }),
            )
        });
        add(item.definition_id.clone(), item.source, &|| {
            draft(
                "function",
                "definition",
                language,
                json!({"qualified_name": function.name}),
            )
        });
        add(item.instance_id.clone(), item.source, &|| {
            draft(
                "function",
                "instance",
                language,
                json!({"definition_ref": item.definition_id}),
            )
        });
        add(item.implementation_id.clone(), item.source, &|| {
            let relocations: Vec<Value> = function
                .relocations
                .iter()
                .map(|r| json!({"offset": r.offset, "type": r.kind, "width": r.width}))
                .collect();
            Draft {
                build_ref: Some(source.build_id.clone()),
                ..draft(
                    "function",
                    "implementation",
                    language,
                    json!({
                        "instance_ref": item.instance_id,
                        "symbol_ref": item.symbol_id,
                        "object": item.object(sources),
                        "address": function.address,
                        "size": function.code.len(),
                        "binding": if function.global { "global" } else { "local" },
                        "code_sha256": item.code_sha256,
                        "normalized_code_sha256": item.normalized_sha256,
                        "normalized_code_sample": item
                            .sample
                            .iter()
                            .map(|byte| format!("{byte:02x}"))
                            .collect::<String>(),
                        "relocation_count": relocations.len(),
                        "relocations": relocations,
                    }),
                )
            }
        });
    }
    drafts
}

struct Assembled {
    image: Vec<u8>,
    root_sha256: [u8; 32],
    records: Vec<Value>,
    provenance: Vec<Value>,
}

fn written(error: WriteError) -> Error {
    Error::Generation(error.to_string())
}

/// Build an image in which the implementations in `trusted` are `tested`.
fn assemble(
    sources: &[Source],
    drafts: &BTreeMap<String, Draft>,
    trusted: &BTreeSet<&str>,
) -> Result<Assembled> {
    let target = windows_x64_target();
    let mut builder =
        ImageBuilder::new(&WriterOptions::default(), &ScratchSpace::Memory).map_err(written)?;
    let mut records = Vec::with_capacity(drafts.len());
    let mut provenance: BTreeMap<String, Value> = BTreeMap::new();
    for source in sources {
        let id = source.evidence["id"].as_str().unwrap_or_default();
        provenance.insert(id.to_owned(), source.evidence.clone());
    }

    for (id, draft) in drafts {
        let first = draft.sources.iter().next().copied().unwrap_or_default();
        let dataset_id = &sources[first].dataset_id;
        let mut evidence_refs: Vec<&str> = draft
            .sources
            .iter()
            .filter_map(|source| sources[*source].evidence["id"].as_str())
            .collect();
        evidence_refs.sort_unstable();
        evidence_refs.dedup();
        let mut applicability = json!({"languages": LANGUAGES, "targets": [target]});
        if let Some(build_ref) = &draft.build_ref {
            applicability["build_refs"] = json!([build_ref]);
        }

        let mut record = json!({
            "schema": format!("fission-kb/{}/2", draft.domain),
            "domain": draft.domain,
            "record_kind": draft.kind,
            "entity_id": id,
            "record_id": id,
            "dataset_id": dataset_id,
            "language": draft.language,
            "applicability": applicability,
            "payload": draft.payload,
            "evidence_refs": evidence_refs,
        });
        if let Some(library_ref) = &draft.library_ref {
            record["library_ref"] = json!(library_ref);
        }
        // The claim is everything the record says, before anyone vouches for it.
        let claim = record.clone();
        let claim_sha256 = jcs_sha256(&claim)?;

        let mut attestation_refs = Vec::new();
        if trusted.contains(id.as_str()) {
            let mut attestation = json!({
                "kind": "test",
                "target_claim_sha256": claim_sha256,
                "ruleset_hashes": {
                    "schema_version": "2.0.0",
                    "identity_ruleset_version": IDENTITY_RULESET,
                    "layout_ruleset_version": "1.0.0",
                    "trust_policy_version": "1.1.0",
                },
                "scope": applicability,
                "author": {
                    "authority_id": AUTHORITY,
                    "name": AUTHORITY,
                    "kind": "tool",
                    "independent": true,
                },
                "evidence_refs": evidence_refs,
                "result": "approve",
                "status": "valid",
            });
            let attestation_id = format!("attestation:test:sha256:{}", jcs_sha256(&attestation)?);
            attestation["id"] = json!(attestation_id);
            provenance.insert(attestation_id.clone(), attestation);
            attestation_refs.push(attestation_id);
        }
        let verification = if attestation_refs.is_empty() {
            "unverified"
        } else {
            "tested"
        };
        let mut scope = applicability.clone();
        scope["scope_id"] = json!(jcs_sha256(&applicability)?);
        scope["verification"] = json!(verification);
        scope["consumer_policy"] = json!(max_consumer_policy(ORIGIN, verification)?);
        scope["attestation_refs"] = json!(attestation_refs);
        scope["conflict_refs"] = json!([]);
        record["trust"] = json!({
            "origin": ORIGIN,
            "derivation": "deterministic_generated",
            "scopes": [scope],
        });
        record["attestation_refs"] = json!(attestation_refs);
        record["claim_sha256"] = json!(claim_sha256);
        record["record_sha256"] = json!(jcs_sha256(&record)?);

        let mut content = claim;
        for field in ["dataset_id", "evidence_refs", "applicability"] {
            content.as_object_mut().map(|fields| fields.remove(field));
        }
        let mut entity = record.clone();
        let dataset_ids: BTreeSet<&str> = draft
            .sources
            .iter()
            .map(|source| sources[*source].dataset_id.as_str())
            .collect();
        entity["dataset_ids"] = json!(dataset_ids);
        entity["content_sha256"] = json!(jcs_sha256(&content)?);
        entity["members"] = json!([{
            "dataset_id": dataset_id,
            "record_id": id,
            "claim_sha256": record["claim_sha256"],
            "record_sha256": record["record_sha256"],
            "attestation_refs": attestation_refs,
            "fact_attestation_refs": {},
        }]);
        if draft.build_ref.is_some() {
            entity["sharing"] = json!("build_scoped");
            entity["projection"] = Value::Null;
        } else {
            entity["sharing"] = json!("shared");
            entity["applicability_scopes"] = json!([applicability]);
            entity
                .as_object_mut()
                .map(|fields| fields.remove("dataset_id"));
        }
        builder
            .add(PreparedRecord::new(&entity).map_err(written)?)
            .map_err(written)?;
        records.push(record);
    }

    let shards: Vec<ShardSource> = sources
        .iter()
        .map(|source| ShardSource {
            dataset_id: source.dataset_id.clone(),
            manifest_sha256: source.sha256.clone(),
            locator: json!({"file": source.file}),
        })
        .collect();
    let entity_index_sha256 = jcs_sha256(&json!(drafts.keys().collect::<Vec<_>>()))?;
    let generation_id = format!("local/names/{}", &entity_index_sha256[..16]);
    let generation_manifest_sha256 = jcs_sha256(&json!({
        "generation_id": generation_id,
        "shards": sources.iter().map(|source| &source.sha256).collect::<Vec<_>>(),
    }))?;
    let mut image = Cursor::new(Vec::new());
    let root_sha256 = builder
        .finish(
            &ImageSource {
                generation_id,
                generation_manifest_sha256,
                entity_index_sha256,
                alias_index_sha256: jcs_sha256(&json!([]))?,
                shards,
            },
            &mut image,
        )
        .map_err(written)?;
    Ok(Assembled {
        image: image.into_inner(),
        root_sha256,
        records,
        provenance: provenance.into_values().collect(),
    })
}

fn open(image: &Assembled) -> Result<KnowledgeResolver> {
    let reader = Fpk3Reader::from_bytes(
        image.image.clone(),
        &OpenOptions::with_expected_root(image.root_sha256),
    )?;
    Ok(KnowledgeResolver::from_fpk3(reader))
}

fn names_of<'a>(matches: impl IntoIterator<Item = &'a FunctionMatch>) -> BTreeSet<&'a str> {
    matches
        .into_iter()
        .map(|found| found.symbol_name.as_deref().unwrap_or_default())
        .collect()
}

/// The implementations that no lookup can confuse with another name.
fn self_identify<'a>(
    resolver: &KnowledgeResolver,
    functions: &'a [Function],
) -> Result<BTreeSet<&'a str>> {
    let context = ConsumerContext::new("c", windows_x64_target());
    let mut trusted: BTreeSet<&str> = functions
        .iter()
        .map(|item| item.implementation_id.as_str())
        .collect();
    for item in functions {
        let found = resolver.identify_function_bytes(&item.function.code, &context)?;
        let found_itself = found
            .iter()
            .any(|one| one.entity_id == item.implementation_id);
        if !found_itself || names_of(&found) != BTreeSet::from([item.function.name.as_str()]) {
            // Every candidate is blocked: whichever stayed would give its name
            // to the other one's bytes.
            trusted.remove(item.implementation_id.as_str());
            for one in &found {
                trusted.remove(one.entity_id.as_str());
            }
        }
    }
    Ok(trusted)
}

/// Fail unless the finished image passes the test that its records claim.
fn check(
    resolver: &KnowledgeResolver,
    functions: &[Function],
    trusted: &BTreeSet<&str>,
) -> Result<()> {
    let context = ConsumerContext::new("c", windows_x64_target());
    for item in functions {
        let found = resolver.identify_function_bytes(&item.function.code, &context)?;
        let names = names_of(found.iter().filter(|one| one.is_analysis_usable()));
        let name = item.function.name.as_str();
        let wrong_name = names.iter().any(|other| *other != name);
        let lost = trusted.contains(item.implementation_id.as_str()) && !names.contains(name);
        if wrong_name || lost {
            return Err(Error::Generation(format!(
                "the image fails its self-identification test on {name}"
            )));
        }
    }
    Ok(())
}

/// Build a names-only image from COFF libraries.
pub fn build(inputs: &[Input]) -> Result<Built> {
    let mut report = Report::default();
    let (sources, functions) = catalog(inputs, &mut report)?;
    if functions.is_empty() {
        return Err(Error::Generation(
            "the libraries have no x86-64 function that can be identified".into(),
        ));
    }
    let drafts = drafts(&sources, &functions);
    let candidates = functions
        .iter()
        .map(|item| item.implementation_id.as_str())
        .collect();
    let trial = assemble(&sources, &drafts, &candidates)?;
    let trusted = self_identify(&open(&trial)?, &functions)?;
    drop(trial);

    let image = assemble(&sources, &drafts, &trusted)?;
    check(&open(&image)?, &functions, &trusted)?;
    validate_deep(&image.image, &Limits::default())?;
    report.usable = trusted.len() as u64;
    report.confusable = report.identifiable - report.usable;
    Ok(Built {
        image: image.image,
        root_sha256: image.root_sha256,
        records: image.records,
        provenance: image.provenance,
        report,
    })
}
