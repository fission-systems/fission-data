//! Names-only FPK3 images built from a user's own libraries: x86-64 COFF
//! libraries for Windows programs, and x86-64 or AArch64 ELF objects and
//! static archives for Linux programs (`docs/FKB_NAMES_ELF.md`). One image has
//! one target.
//!
//! The image holds, for every function of the input libraries that has enough
//! code to tell functions apart, its name and the digests of its bytes. It
//! holds no types and no semantics. Knowledge read from a binary is
//! `identified`, so it can reach `hint` at most (ADR 0003), and it gets there
//! only by passing a self-identification test: the image is built, every
//! function's own bytes are looked up in it, and a function is trusted only if
//! no lookup can give it, or give its bytes, another name, and its name is not
//! one that the compiler counted out for code of its own.

pub mod coff;
pub mod elf;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Cursor;

use object::read::archive::ArchiveFile;
use object::FileKind;
use serde_json::{json, Map, Value};

use crate::byte_identification::identifies_by_bytes;
use crate::canonical::{jcs_sha256, sha256_hex};
use crate::error::{Error, Result};
use crate::fpk3::deep::{validate_deep, Limits};
use crate::fpk3::reader::{Fpk3Reader, OpenOptions};
use crate::fpk3::writer::{
    ImageBuilder, ImageSource, PreparedRecord, ScratchSpace, ShardSource, WriteError, WriterOptions,
};
use crate::identity::{
    self, attestation_id, build_id, evidence_record, function_definition_id,
    function_implementation_id, function_instance_id, is_id_segment, record_sha256,
    relocation_mask, shared_content, trust_scope, Symbol,
};
use crate::resolver::{code_sample, FunctionMatch, KnowledgeResolver};
use crate::target::{ConsumerContext, TargetContext};
use crate::trust::max_consumer_policy;

const IDENTITY_RULESET: &str = "1.1.0";
/// Registered in `schemas/common/provenance-authorities.toml`.
const AUTHORITY: &str = "fkb-names-builder";
const ORIGIN: &str = "identified";
/// The languages of the programs that may hold the code, whatever language it
/// was written in: a C function is as good in a C++ program.
const LANGUAGES: [&str; 3] = ["c", "cpp", "rust"];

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
    /// The same counts for each input, in their order.
    pub inputs: Vec<InputReport>,
}

/// The counts of one input.
#[derive(Debug, Default, Clone)]
pub struct InputReport {
    /// Functions read from the library.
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
    /// The target of the functions in the image.
    pub target: TargetContext,
}

/// One field that the linker may rewrite.
#[derive(Debug, Clone, Copy)]
pub struct Relocation {
    /// From the start of the function.
    pub offset: u32,
    /// `IMAGE_REL_AMD64_*` for COFF, `R_X86_64_*` or `R_AARCH64_*` for ELF.
    pub kind: u16,
    pub width: u8,
}

/// The programs that the code of an image is linked into.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Platform {
    WindowsX64,
    LinuxX64,
    LinuxAarch64,
}

impl Platform {
    fn name(self) -> &'static str {
        match self {
            Self::WindowsX64 => "x86_64 Windows",
            Self::LinuxX64 => "x86_64 Linux",
            Self::LinuxAarch64 => "aarch64 Linux",
        }
    }

    fn target(self) -> TargetContext {
        let (architecture, os, binary_format, data_model) = match self {
            Self::WindowsX64 => ("x86_64", "windows", "pe", "LLP64"),
            Self::LinuxX64 => ("x86_64", "linux", "elf", "LP64"),
            Self::LinuxAarch64 => ("aarch64", "linux", "elf", "LP64"),
        };
        TargetContext {
            architecture: architecture.into(),
            os: os.into(),
            binary_format: binary_format.into(),
            endianness: "little".into(),
            pointer_width: 64,
            data_model: data_model.into(),
            abi_ref: format!("abi:{}", self.abi()),
        }
    }

    fn abi(self) -> &'static str {
        match self {
            Self::WindowsX64 => "ms-x64",
            Self::LinuxX64 => "sysv-amd64",
            Self::LinuxAarch64 => "aapcs64",
        }
    }

    /// Whether a function has enough code for its name to be told from
    /// others.
    fn identifiable(self, code: &[u8], masked: u64) -> bool {
        match self {
            Self::WindowsX64 => identifies_by_bytes(code.len() as u64, masked),
            Self::LinuxX64 => elf::Machine::X86_64.identifiable(code, masked),
            Self::LinuxAarch64 => elf::Machine::Aarch64.identifiable(code, masked),
        }
    }

    /// Language and mangling scheme of a symbol of this platform's libraries.
    fn mangling(self, name: &str) -> (&'static str, &'static str) {
        // MSVC decorates C++ names with a leading question mark. MinGW and Rust
        // libraries for Windows mangle as those for Linux do.
        if self == Self::WindowsX64 && name.starts_with('?') {
            ("cpp", "msvc")
        } else if is_rust_v0(name) {
            ("rust", "rust-v0")
        } else if is_rust_legacy(name) {
            ("rust", "rust-legacy")
        } else if name.starts_with("_Z") {
            ("cpp", "itanium")
        } else {
            ("c", "c-plain")
        }
    }
}

/// `_R`, an optional version number and the tag of a path.
fn is_rust_v0(name: &str) -> bool {
    name.strip_prefix("_R")
        .map(|rest| rest.trim_start_matches(|c: char| c.is_ascii_digit()))
        .is_some_and(|path| path.starts_with(['C', 'M', 'X', 'Y', 'N', 'I', 'B']))
}

/// An Itanium-like name whose last component is `h` and 16 hex digits, with an
/// optional LLVM suffix. The path can hold `.` itself (`..` is `::` there), so
/// the end of the name is found by its hash.
fn is_rust_legacy(name: &str) -> bool {
    name.starts_with("_ZN")
        && name.match_indices("17h").any(|(at, tag)| {
            let rest = &name[at + tag.len()..];
            let (Some(hash), Some(end)) = (rest.get(..16), rest.get(16..)) else {
                return false;
            };
            hash.bytes().all(|byte| byte.is_ascii_hexdigit())
                && end
                    .strip_prefix('E')
                    .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with('.'))
        })
}

/// Whether `name` is one that LLVM's machine outliner gives to code that it
/// moved out of functions: `OUTLINED_FUNCTION_<n>` or
/// `OUTLINED_FUNCTION_<round>_<n>`, with whatever follows a `.`. It counts the
/// numbers anew in each object, so such a name names nothing.
fn is_outlined(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("OUTLINED_FUNCTION_") else {
        return false;
    };
    let numbers = rest.split_once('.').map_or(rest, |(numbers, _)| numbers);
    let (round, number) = numbers.split_once('_').unwrap_or(("0", numbers));
    [round, number]
        .iter()
        .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

/// The target of x86-64 Windows programs.
#[must_use]
pub fn windows_x64_target() -> TargetContext {
    Platform::WindowsX64.target()
}

/// The target of x86-64 Linux programs.
#[must_use]
pub fn linux_x64_target() -> TargetContext {
    Platform::LinuxX64.target()
}

/// The target of AArch64 Linux programs.
#[must_use]
pub fn linux_aarch64_target() -> TargetContext {
    Platform::LinuxAarch64.target()
}

/// A function of one input, whatever format it was read from.
struct LibraryFunction {
    name: String,
    aliases: Vec<String>,
    /// `global`, `weak` or `local`.
    binding: &'static str,
    /// Archive member, as `name#index`.
    member: String,
    section: String,
    /// Offset in the section.
    address: u64,
    code: Vec<u8>,
    relocations: Vec<Relocation>,
}

/// What was read from one input.
struct Library {
    functions: Vec<LibraryFunction>,
    platforms: BTreeSet<Platform>,
    skipped: BTreeMap<String, u64>,
}

fn mixed(platforms: impl IntoIterator<Item = String>) -> Error {
    Error::Generation(format!(
        "the libraries are of mixed targets ({}): build one image for each",
        platforms.into_iter().collect::<Vec<_>>().join(", ")
    ))
}

fn from_coff(data: &[u8]) -> Result<Library> {
    let read = coff::read_library(data)?;
    let platforms = read
        .functions
        .iter()
        .map(|_| Platform::WindowsX64)
        .collect();
    let functions = read
        .functions
        .into_iter()
        .map(|function| LibraryFunction {
            name: function.name,
            aliases: Vec::new(),
            binding: if function.global { "global" } else { "local" },
            member: function.member,
            section: ".text".to_owned(),
            address: function.address,
            code: function.code,
            relocations: function.relocations,
        })
        .collect();
    Ok(Library {
        functions,
        platforms,
        skipped: read.skipped,
    })
}

fn from_elf(data: &[u8]) -> Result<Library> {
    let read = elf::read_library(data)?;
    let platforms = read
        .machines
        .iter()
        .map(|machine| match machine {
            elf::Machine::X86_64 => Platform::LinuxX64,
            elf::Machine::Aarch64 => Platform::LinuxAarch64,
        })
        .collect();
    let functions = read
        .functions
        .into_iter()
        .map(|function| LibraryFunction {
            name: function.name,
            aliases: function.aliases,
            binding: match function.binding {
                elf::Binding::Global => "global",
                elf::Binding::Weak => "weak",
                elf::Binding::Local => "local",
            },
            member: function.member,
            section: function.section,
            address: function.address,
            code: function.code,
            relocations: function.relocations,
        })
        .collect();
    Ok(Library {
        functions,
        platforms,
        skipped: read.skipped,
    })
}

/// Read an input with the reader of its object format: ELF if it is an ELF
/// object or an archive with ELF members, else COFF. An archive with neither
/// goes to the ELF reader if it holds what that one counts by name, thin
/// members or LLVM bitcode.
fn read_input(data: &[u8]) -> Result<Library> {
    if elf::is_object(data) {
        return from_elf(data);
    }
    let invalid = |error| Error::Generation(format!("not a readable library: {error}"));
    let (mut coff, mut elf, mut counted_by_elf) = (false, false, false);
    let archive = ArchiveFile::parse(data).map_err(invalid)?;
    for member in archive.members() {
        let member = member.map_err(invalid)?;
        // A thin member has no bytes to tell its format by.
        if member.is_thin() {
            counted_by_elf = true;
            continue;
        }
        let content = member.data(data).map_err(invalid)?;
        match FileKind::parse(content) {
            Ok(FileKind::Coff | FileKind::CoffBig | FileKind::CoffImport) => coff = true,
            Ok(FileKind::Elf32 | FileKind::Elf64) => elf = true,
            _ => counted_by_elf |= elf::is_bitcode(content),
        }
    }
    match (coff, elf) {
        (true, true) => Err(mixed(["COFF".to_owned(), "ELF".to_owned()])),
        (false, true) => from_elf(data),
        (false, false) if counted_by_elf => from_elf(data),
        _ => from_coff(data),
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
    function: LibraryFunction,
    language: &'static str,
    scheme: &'static str,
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

fn linkage_scope(function: &LibraryFunction) -> &'static str {
    if function.binding == "local" {
        "local"
    } else {
        "exported"
    }
}

/// A name or version that can be a segment of an identifier.
fn check_segment(value: &str, what: &str) -> Result<()> {
    if !is_id_segment(value) || value.chars().any(char::is_control) {
        return Err(Error::Generation(format!(
            "{what} {value:?} cannot be part of an identifier"
        )));
    }
    Ok(())
}

fn declaration_scope(source: &Source, function: &LibraryFunction, object: &str) -> Value {
    if function.binding == "local" {
        json!({"library": source.library, "module": "object", "object": object})
    } else {
        json!({"library": source.library, "module": "external"})
    }
}

/// Read every input and find the one target they are for.
fn read_inputs(inputs: &[Input], report: &mut Report) -> Result<(Platform, Vec<Library>)> {
    let mut libraries = Vec::with_capacity(inputs.len());
    let mut platforms = BTreeSet::new();
    for input in inputs {
        let mut library = read_input(&input.data)
            .map_err(|error| Error::Generation(format!("{}: {error}", input.file)))?;
        let skipped = std::mem::take(&mut library.skipped);
        for (reason, count) in &skipped {
            *report.skipped.entry(reason.clone()).or_default() += count;
        }
        report.inputs.push(InputReport {
            functions: library.functions.len() as u64,
            skipped,
            ..InputReport::default()
        });
        platforms.append(&mut library.platforms);
        libraries.push(library);
    }
    if platforms.len() > 1 {
        return Err(mixed(platforms.iter().map(|p| p.name().to_owned())));
    }
    match platforms.first() {
        Some(platform) => Ok((*platform, libraries)),
        None => Err(nothing_to_identify(report)),
    }
}

fn nothing_to_identify(report: &Report) -> Error {
    let skipped: Vec<String> = report
        .skipped
        .iter()
        .map(|(reason, count)| format!("{reason}: {count}"))
        .collect();
    Error::Generation(format!(
        "the libraries have no function that can be identified (skipped: {})",
        if skipped.is_empty() {
            "nothing".to_owned()
        } else {
            skipped.join(", ")
        }
    ))
}

/// Keep the functions of the inputs that can be identified.
fn catalog(
    inputs: &[Input],
    platform: Platform,
    libraries: Vec<Library>,
    report: &mut Report,
) -> Result<(Vec<Source>, Vec<Function>)> {
    let mut sources = Vec::new();
    let mut functions = Vec::new();
    let mut seen_files = BTreeSet::new();
    let mut occurrences: HashMap<(String, String, String), u64> = HashMap::new();
    for (input, read) in inputs.iter().zip(libraries) {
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
            "abi": platform.abi(),
            "archive": input.file,
            "archive_sha256": sha256,
            "build_role": "library",
            "target": platform.target(),
        });
        let payload = json!({
            "file": input.file,
            "sha256": sha256,
            "library": library,
            "version": version,
        });
        // `binary` evidence makes the origin `identified`.
        let evidence = evidence_record("binary", &payload)?;
        let source = Source {
            library: library.clone(),
            version: version.clone(),
            file: input.file.clone(),
            dataset_id: format!("local/names/{library}/{version}/{}", &sha256[..16]),
            build_id: build_id(library, version, &spec)?,
            sha256,
            evidence,
        };

        for function in read.functions {
            report.functions += 1;
            let intervals = relocation_mask(
                function
                    .relocations
                    .iter()
                    .map(|r| (r.offset, u32::from(r.width))),
            );
            let masked: u64 = intervals.iter().map(|(_, len)| u64::from(*len)).sum();
            if !platform.identifiable(&function.code, masked) {
                continue;
            }
            let mut normalized = function.code.clone();
            for (start, len) in &intervals {
                normalized[*start as usize..(*start + *len) as usize].fill(0);
            }
            let code_sha256 = sha256_hex(&function.code);
            let normalized_sha256 = sha256_hex(&normalized);
            let (language, scheme) = platform.mangling(&function.name);
            let object = format!("{}:{}", source.file, function.member);

            let symbol_id = Symbol {
                scheme,
                canonical_name: &function.name,
                linkage_scope: linkage_scope(&function),
                tu_scope: (function.binding == "local").then_some(&object),
                enclosing_scope: None,
            }
            .id(library, version)?;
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
            let definition_id =
                function_definition_id(library, version, language, IDENTITY_RULESET, &declaration)?;
            let instance_id =
                function_instance_id(library, version, language, &definition_id, &json!([]))?;
            let occurrence = occurrences
                .entry((object.clone(), function.name.clone(), code_sha256.clone()))
                .or_default();
            let implementation_id = function_implementation_id(
                library,
                version,
                language,
                &instance_id,
                &source.build_id,
                &json!({
                    "object": object,
                    "section": function.section,
                    "symbol": function.name,
                    "binding": function.binding,
                    "occurrence": *occurrence,
                    "code_sha256": code_sha256,
                    "normalized_code_sha256": normalized_sha256,
                }),
            )?;
            *occurrence += 1;
            report.inputs[sources.len()].identifiable += 1;
            functions.push(Function {
                source: sources.len(),
                language,
                scheme,
                sample: code_sample(&function.code, &intervals),
                symbol_id,
                definition_id,
                instance_id,
                implementation_id,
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
fn drafts(
    platform: Platform,
    sources: &[Source],
    functions: &[Function],
) -> BTreeMap<String, Draft> {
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
                    "abi": platform.abi(),
                    "archive": source.file,
                    "archive_sha256": source.sha256,
                    "build_role": "library",
                }),
            )
        });
        let language = item.language;
        add(item.symbol_id.clone(), item.source, &|| {
            draft(
                "symbol",
                "symbol",
                language,
                json!({
                    "scheme": item.scheme,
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
            let mut payload = json!({
                "instance_ref": item.instance_id,
                "symbol_ref": item.symbol_id,
                "object": item.object(sources),
                "address": function.address,
                "size": function.code.len(),
                "binding": function.binding,
                "code_sha256": item.code_sha256,
                "normalized_code_sha256": item.normalized_sha256,
                "normalized_code_sample": item
                    .sample
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>(),
                "relocation_count": relocations.len(),
                "relocations": relocations,
            });
            // The other names of the same code. A lookup gives `symbol_ref`.
            if !function.aliases.is_empty() {
                payload["aliases"] = json!(function.aliases);
            }
            Draft {
                build_ref: Some(source.build_id.clone()),
                ..draft("function", "implementation", language, payload)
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

fn as_object(value: &Value) -> Result<&Map<String, Value>> {
    value
        .as_object()
        .ok_or_else(|| Error::Generation("a record is not an object".into()))
}

fn written(error: WriteError) -> Error {
    Error::Generation(error.to_string())
}

/// Build an image in which the implementations in `trusted` are `tested`.
fn assemble(
    platform: Platform,
    sources: &[Source],
    drafts: &BTreeMap<String, Draft>,
    trusted: &BTreeSet<&str>,
) -> Result<Assembled> {
    let target = platform.target();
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
        let claim = as_object(&record)?.clone();
        let claim_sha256 = identity::claim_sha256(&claim)?;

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
            let attestation_id = attestation_id("test", as_object(&attestation)?)?;
            attestation["id"] = json!(attestation_id);
            provenance.insert(attestation_id.clone(), attestation);
            attestation_refs.push(attestation_id);
        }
        let verification = if attestation_refs.is_empty() {
            "unverified"
        } else {
            "tested"
        };
        let scope = trust_scope(
            &applicability,
            verification,
            max_consumer_policy(ORIGIN, verification)?,
            &attestation_refs,
            &[],
        )?;
        record["trust"] = json!({
            "origin": ORIGIN,
            "derivation": "deterministic_generated",
            "scopes": [scope],
        });
        record["attestation_refs"] = json!(attestation_refs);
        record["claim_sha256"] = json!(claim_sha256);
        record["record_sha256"] = json!(record_sha256(as_object(&record)?)?);

        let content = Value::Object(shared_content(&claim));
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
    target: TargetContext,
) -> Result<BTreeSet<&'a str>> {
    let context = ConsumerContext::new("c", target);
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
        // It stays in the image, where it blocks others that have its bytes.
        if is_outlined(&item.function.name) {
            trusted.remove(item.implementation_id.as_str());
        }
    }
    Ok(trusted)
}

/// Fail unless the finished image passes the test that its records claim.
fn check(
    resolver: &KnowledgeResolver,
    functions: &[Function],
    trusted: &BTreeSet<&str>,
    target: TargetContext,
) -> Result<()> {
    let context = ConsumerContext::new("c", target);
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

/// The targets that the code of a library is for; none if it holds no code
/// that the readers know.
pub fn targets(data: &[u8]) -> Result<Vec<TargetContext>> {
    Ok(read_input(data)?
        .platforms
        .into_iter()
        .map(Platform::target)
        .collect())
}

/// Build a names-only image from the libraries of one target.
pub fn build(inputs: &[Input]) -> Result<Built> {
    let mut report = Report::default();
    let (platform, libraries) = read_inputs(inputs, &mut report)?;
    let (sources, functions) = catalog(inputs, platform, libraries, &mut report)?;
    if functions.is_empty() {
        return Err(nothing_to_identify(&report));
    }
    let drafts = drafts(platform, &sources, &functions);
    let candidates = functions
        .iter()
        .map(|item| item.implementation_id.as_str())
        .collect();
    let trial = assemble(platform, &sources, &drafts, &candidates)?;
    let trusted = self_identify(&open(&trial)?, &functions, platform.target())?;
    drop(trial);

    let image = assemble(platform, &sources, &drafts, &trusted)?;
    check(&open(&image)?, &functions, &trusted, platform.target())?;
    validate_deep(&image.image, &Limits::default())?;
    report.usable = trusted.len() as u64;
    report.confusable = report.identifiable - report.usable;
    for item in &functions {
        if trusted.contains(item.implementation_id.as_str()) {
            report.inputs[item.source].usable += 1;
        }
    }
    for input in &mut report.inputs {
        input.confusable = input.identifiable - input.usable;
    }
    Ok(Built {
        image: image.image,
        root_sha256: image.root_sha256,
        records: image.records,
        provenance: image.provenance,
        report,
        target: platform.target(),
    })
}
