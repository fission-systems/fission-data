//! The C++, Rust and Go vertical-slice knowledge packs under
//! `datasets/fkb/packs/<language>/1.0.0`.
//!
//! A pack is built from the committed capture of one fixture program, which
//! `cargo xtask capture-packs` takes in the pinned toolchain. A record is
//! attested only when two things that were obtained separately agree on what it
//! claims: the ELF reader of this crate and `nm` for a symbol, the symbol table
//! and the debug information for a function, the demangler and the debug
//! information for type arguments, the binary's type metadata and the running
//! program for a layout, and two runs for an observation.
//!
//! The packs hold no semantic facts and no pattern rules: facts are authored
//! and reviewed separately, and toolchain identification belongs to the
//! detection dataset.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::compilerdb::image_reference;
use crate::error::{Error, Result};
use crate::kb::checks::Executed;
use crate::kb::common::{invalid, jcs_sha256, sha256_hex, strings, subscript, text_at};
use crate::kb::generation::Validators;
use crate::kb::identity::{self, Plan, SymbolName};
use crate::kb::pack_capture::{self, PLATFORM};
use crate::kb::pack_facts::{parse_layouts, split_generics, ObservedLayout};
use crate::kb::references::{validate_legacy_aliases, validate_reference_closure, KnownIds};
use crate::kb::zlib::{
    self, by_entity, fpk2_table, target, write_manifest, write_table, Sealer, DOMAIN_TABLES,
};
use crate::text::{decode, read_bytes};
use crate::toolchains::Pins;
use crate::value::{Map, Value};

pub const PACK_VERSION: &str = "1.0.0";
pub const PACKS_ROOT: &str = "datasets/fkb/packs";
pub const AUTHORITY: &str = "fkb-packs-builder";
const LICENSE_SPDX: &str = "Apache-2.0";
const LICENSE_FILE: &str = "LICENSE";
const LAYOUT_RULESET: &str = "1.0.0";
const IDENTITY_RULESET: &str = "1.1.0";

/// What one pack is captured from and how.
#[derive(Debug, Clone, Copy)]
pub struct PackSpec {
    pub language: &'static str,
    pub library_name: &'static str,
    /// The pinned toolchain, as `toolchains/toolchains.toml` calls it.
    pub toolchain: &'static str,
    pub fixture: &'static str,
    /// Prints the compiler's name and version.
    pub version_command: &'static [&'static str],
    /// Builds `fixture` from the source file in the current directory.
    pub build: &'static [&'static str],
    /// The DWARF namespace the fixture's types are declared in.
    pub namespace: Option<&'static str>,
    pub abi: &'static str,
    pub vendor: &'static str,
    pub frontend: &'static str,
    pub optimization: &'static str,
}

pub const PACKS: [PackSpec; 3] = [
    PackSpec {
        language: "cpp",
        library_name: "fkb-cpp-fixture",
        toolchain: "gcc-13.3.0",
        fixture: "fixtures/packs/cpp/fixture.cpp",
        version_command: &["g++", "--version"],
        build: &[
            "g++",
            "-std=c++20",
            "-O2",
            "-g",
            "-Wall",
            "-Wextra",
            "-ffile-prefix-map=/work=.",
            "-o",
            "fixture",
            "fixture.cpp",
        ],
        namespace: None,
        abi: "itanium-cxx-abi",
        vendor: "gnu",
        frontend: "cc1plus",
        optimization: "O2",
    },
    PackSpec {
        language: "rust",
        library_name: "fkb-rust-fixture",
        toolchain: "rustc-1.100.1",
        fixture: "fixtures/packs/rust/fixture.rs",
        version_command: &["rustc", "--version"],
        build: &[
            "rustc",
            "--edition",
            "2021",
            "-C",
            "opt-level=2",
            "-C",
            "debuginfo=2",
            "-C",
            "symbol-mangling-version=v0",
            "--remap-path-prefix",
            "/work=.",
            "-o",
            "fixture",
            "fixture.rs",
        ],
        namespace: Some("fixture"),
        abi: "rust-linux-x86_64",
        vendor: "rust-lang",
        frontend: "rustc",
        optimization: "O2",
    },
    PackSpec {
        language: "go",
        library_name: "fkb-go-fixture",
        toolchain: "go-1.25.14",
        fixture: "fixtures/packs/go/fixture.go",
        version_command: &["go", "version"],
        build: &[
            "env",
            "GOCACHE=/tmp/gocache",
            "GOTOOLCHAIN=local",
            "CGO_ENABLED=0",
            "go",
            "build",
            "-trimpath",
            "-o",
            "fixture",
            "fixture.go",
        ],
        namespace: None,
        abi: "go-internal-abi",
        vendor: "go",
        frontend: "gc",
        optimization: "default",
    },
];

impl PackSpec {
    #[must_use]
    pub fn dataset_id(self) -> String {
        format!("packs/{}/{PACK_VERSION}", self.language)
    }

    #[must_use]
    pub fn relative_dir(self) -> String {
        format!("{PACKS_ROOT}/{}/{PACK_VERSION}", self.language)
    }

    /// The committed capture the pack is built from.
    #[must_use]
    pub fn capture_path(self) -> String {
        format!("fixtures/packs/{}/capture.json", self.language)
    }
}

/// The part of a capture that names one function symbol.
struct Listed<'a> {
    name: &'a str,
    demangled: &'a str,
    address: i128,
    /// `nm` prints local symbols in lower case.
    local: bool,
    /// The ELF reader and `nm` agree on it.
    agreed: bool,
}

/// The ELF symbol type of a function.
const STT_FUNC: i128 = 2;

fn int_at(value: &Value, key: &str) -> Result<i128> {
    match subscript(value, key)? {
        Value::Int(number) => Ok(*number),
        _ => Err(invalid(format!("{key} is not an integer"))),
    }
}

fn listed(symbol: &Value) -> Result<Listed<'_>> {
    let nm = subscript(symbol, "nm")?;
    let elf = subscript(symbol, "elf")?;
    let kind = text_at(nm, "type")?;
    let binding = match kind {
        "t" => 0,
        "T" => 1,
        "W" | "w" => 2,
        _ => return Err(invalid(format!("{kind:?} is not a kind of code symbol"))),
    };
    let address = int_at(nm, "address")?;
    let agreed = int_at(elf, "address")? == address
        && int_at(elf, "binding")? == binding
        && int_at(elf, "kind")? == STT_FUNC
        && text_at(elf, "section")? == ".text";
    Ok(Listed {
        name: text_at(symbol, "name")?,
        demangled: text_at(symbol, "demangled")?,
        address,
        local: binding == 0,
        agreed,
    })
}

/// Whether the debug information at the symbol's address names that symbol,
/// with the name the demangler also gives.
fn function_agrees(symbol: &Listed<'_>, function: Option<&Value>) -> Result<bool> {
    let Some(function) = function else {
        return Ok(false);
    };
    let (name, _) = split_generics(text_at(function, "name")?);
    Ok(text_at(function, "linkage_name")? == symbol.name && symbol.demangled.contains(&name))
}

/// Whether the debug information states the layout the program observed.
fn layout_agrees(observed: &ObservedLayout, stated: &Value) -> Result<bool> {
    if int_at(stated, "size")? != i128::from(observed.size) {
        return Ok(false);
    }
    if let Some(Value::Int(align)) = stated.entry("align")? {
        if *align != i128::from(observed.align) {
            return Ok(false);
        }
    }
    let mut offsets = BTreeMap::new();
    for field in stated.items_of("fields")? {
        offsets.insert(
            text_at(&field, "name")?.to_owned(),
            int_at(&field, "offset")?,
        );
    }
    Ok(observed
        .fields
        .iter()
        .all(|(name, offset)| offsets.get(name) == Some(&i128::from(*offset))))
}

fn scheme_of(language: &str, mangled: &str) -> &'static str {
    match mangled {
        _ if language == "go" => "go",
        _ if mangled.starts_with("_Z") => "itanium",
        _ if mangled.starts_with("_R") => "rust-v0",
        _ => "c-plain",
    }
}

/// Whether `text` is the licence that this repository declares and a pack
/// binds.
fn is_repository_license(text: &str) -> bool {
    env!("CARGO_PKG_LICENSE") == LICENSE_SPDX
        && text.contains("Apache License")
        && text.contains("Version 2.0, January 2004")
}

fn source_input(root: &Path, relative: &str) -> Result<(String, String)> {
    let bytes = read_bytes(&root.join(relative))?;
    Ok((relative.to_owned(), sha256_hex(&bytes)))
}

/// The records of one pack while they are sealed.
struct Pack<'a> {
    spec: PackSpec,
    validators: &'a Validators,
    sealer: Sealer,
    records: BTreeMap<&'static str, Vec<Value>>,
    library_id: String,
    /// The capture and the fixture, which every check reads.
    inputs: Vec<(String, String)>,
}

/// One record before it is sealed.
struct Draft {
    domain: &'static str,
    kind: &'static str,
    id: String,
    build_ref: Option<String>,
    payload: Value,
    /// What the check of the record compared, and whether it agreed.
    passed: bool,
}

impl Pack<'_> {
    fn seal(
        &mut self,
        draft: Draft,
        extra_evidence: &[String],
        extra_inputs: &[(String, String)],
    ) -> Result<()> {
        let Draft {
            domain,
            kind,
            id,
            build_ref,
            payload,
            passed,
        } = draft;
        let mut applicability = Map::new();
        applicability.insert("languages".to_owned(), strings([self.spec.language]));
        applicability.insert("targets".to_owned(), Value::List(vec![target()]));
        if let Some(build) = &build_ref {
            applicability.insert("build_refs".to_owned(), strings([build.as_str()]));
        }
        let mut record = Value::table([
            ("schema", Value::Str(format!("fission-kb/{domain}/2"))),
            ("domain", Value::str(domain)),
            ("record_kind", Value::str(kind)),
            ("entity_id", Value::str(id.as_str())),
            ("record_id", Value::str(id.as_str())),
            ("dataset_id", Value::Str(self.spec.dataset_id())),
            ("language", Value::str(self.spec.language)),
            ("applicability", Value::Dict(applicability)),
            ("payload", payload),
        ]);
        // Library and compiler descriptors belong to no library.
        if !matches!((domain, kind), ("library", _) | ("compiler", "compiler")) {
            record.as_map_mut()?.insert(
                "library_ref".to_owned(),
                Value::str(self.library_id.as_str()),
            );
        }
        let derivation = (domain == "runtime" && kind == "observation").then_some("measured");
        let mut inputs = self.inputs.clone();
        inputs.extend_from_slice(extra_inputs);
        let executed = Executed {
            passed,
            inputs,
            detail: Value::table([("subject", Value::str(id.as_str()))]),
        };
        let sealed = self.sealer.seal_checked(
            self.validators,
            record,
            extra_evidence,
            derivation,
            |_| Ok(Some(executed)),
        )?;
        self.records.entry(domain).or_default().push(sealed);
        Ok(())
    }
}

/// One source-level function: what all of its instances share.
struct Definition {
    qualified_name: String,
    generic_params: Value,
    attributes: Vec<String>,
    /// Absent for a generic function, whose symbols belong to its instances.
    symbol_ref: Option<String>,
    instance_refs: BTreeSet<String>,
    passed: bool,
}

struct Instance {
    definition_ref: String,
    symbol_ref: String,
    generic_arguments: Value,
    passed: bool,
}

/// Seals the symbol, function definition and function instance records.
fn add_functions(pack: &mut Pack<'_>, capture: &Value) -> Result<BTreeSet<String>> {
    let spec = pack.spec;
    let symbols = capture.items_of("symbols")?;
    let functions = capture.items_of("functions")?;
    let mut by_address: BTreeMap<i128, &Value> = BTreeMap::new();
    for function in &functions {
        by_address.insert(int_at(function, "address")?, function);
    }
    let mut at_address: BTreeMap<i128, Vec<Listed<'_>>> = BTreeMap::new();
    for symbol in &symbols {
        let symbol = listed(symbol)?;
        at_address.entry(symbol.address).or_default().push(symbol);
    }

    let mut public = BTreeSet::new();
    let mut definitions: BTreeMap<String, Definition> = BTreeMap::new();
    let mut instances: BTreeMap<String, Instance> = BTreeMap::new();
    let mut drafts = Vec::new();
    for (address, mut aliases) in at_address {
        let function = by_address.get(&address).copied();
        // The symbol the debug information names carries the function; the
        // others at the same address are aliases of it.
        let named = function
            .map(|function| text_at(function, "linkage_name"))
            .transpose()?;
        let primary = aliases
            .iter()
            .position(|symbol| Some(symbol.name) == named)
            .unwrap_or(0);
        let primary = aliases.remove(primary);
        let symbol_id = |symbol: &Listed<'_>| {
            identity::symbol_id(
                spec.library_name,
                PACK_VERSION,
                scheme_of(spec.language, symbol.name),
                SymbolName {
                    canonical_name: symbol.name,
                    linkage_scope: if symbol.local { "local" } else { "exported" },
                    tu_scope: symbol.local.then_some(spec.fixture),
                    enclosing_scope: None,
                },
            )
        };
        let symbol_payload = |symbol: &Listed<'_>| {
            Value::table([
                ("scheme", Value::str(scheme_of(spec.language, symbol.name))),
                ("canonical_name", Value::str(symbol.demangled)),
                ("mangled", Value::str(symbol.name)),
                (
                    "linkage_scope",
                    Value::str(if symbol.local { "local" } else { "exported" }),
                ),
            ])
        };

        let (qualified_name, arguments) = split_generics(primary.demangled);
        // The Itanium ABI names the deleting destructor, which demangles like
        // the complete object destructor, with `D0`.
        let attributes: Vec<String> = primary
            .name
            .ends_with("D0Ev")
            .then(|| "deleting-destructor".to_owned())
            .into_iter()
            .collect();
        // The parameters are known by their position: neither the symbol
        // table nor every debug format names them.
        let generic_params = Value::List(
            (0_i128..)
                .take(arguments.len())
                .map(|index| {
                    Value::table([("kind", Value::str("type")), ("index", Value::Int(index))])
                })
                .collect(),
        );
        let scope = Value::table([
            ("library", Value::str(spec.library_name)),
            ("module", Value::str(spec.fixture)),
        ]);
        let declaration = Value::table([
            ("kind", Value::str("function")),
            ("scope", scope),
            ("name", Value::str(qualified_name.as_str())),
            ("generic_params", generic_params.clone()),
            ("attributes", strings(&attributes)),
        ]);
        let fndef = identity::fndef_id(
            spec.library_name,
            PACK_VERSION,
            spec.language,
            IDENTITY_RULESET,
            &declaration,
        )?;
        let generic_arguments = Value::List(
            arguments
                .iter()
                .map(|argument| {
                    Value::table([
                        ("kind", Value::str("type")),
                        ("type", Value::str(argument.as_str())),
                    ])
                })
                .collect(),
        );
        let fninst = identity::fninst_id(
            spec.library_name,
            PACK_VERSION,
            spec.language,
            &fndef,
            &generic_arguments,
        )?;
        let primary_id = symbol_id(&primary)?;
        let generic = !arguments.is_empty();

        let agreed = function_agrees(&primary, function)?;
        let arguments_agreed = match function {
            Some(function) => {
                let stated = subscript(function, "generic_arguments")?.items()?;
                stated.len() == arguments.len()
                    && stated
                        .iter()
                        .zip(&arguments)
                        .all(|(stated, argument)| stated.as_str().ok() == Some(argument))
            }
            None => false,
        };
        let definition = definitions
            .entry(fndef.clone())
            .or_insert_with(|| Definition {
                qualified_name,
                generic_params,
                attributes,
                symbol_ref: (!generic).then(|| primary_id.clone()),
                instance_refs: BTreeSet::new(),
                passed: true,
            });
        definition.passed &= agreed;
        definition.instance_refs.insert(fninst.clone());
        instances.insert(
            fninst.clone(),
            Instance {
                definition_ref: fndef.clone(),
                symbol_ref: primary_id.clone(),
                generic_arguments,
                passed: agreed && arguments_agreed,
            },
        );

        let mut payload = symbol_payload(&primary);
        let fields = payload.as_map_mut()?;
        fields.insert("definition_refs".to_owned(), strings([fndef.as_str()]));
        fields.insert("instance_refs".to_owned(), strings([fninst.as_str()]));
        drafts.push(Draft {
            domain: "symbol",
            kind: "symbol",
            id: primary_id,
            build_ref: None,
            payload,
            passed: primary.agreed,
        });
        for alias in &aliases {
            let mut payload = symbol_payload(alias);
            let fields = payload.as_map_mut()?;
            fields.insert("definition_refs".to_owned(), Value::List(Vec::new()));
            fields.insert("instance_refs".to_owned(), Value::List(Vec::new()));
            fields.insert("alias_of".to_owned(), Value::str(primary.name));
            drafts.push(Draft {
                domain: "symbol",
                kind: "symbol",
                id: symbol_id(alias)?,
                build_ref: None,
                payload,
                passed: alias.agreed,
            });
        }
        public.extend(
            std::iter::once(&primary)
                .chain(&aliases)
                .filter(|symbol| !symbol.local)
                .map(|symbol| symbol.demangled.to_owned()),
        );
    }

    for (fndef, definition) in definitions {
        let mut payload = Value::table([
            (
                "qualified_name",
                Value::Str(definition.qualified_name.clone()),
            ),
            ("generic_params", definition.generic_params),
            ("attributes", strings(&definition.attributes)),
            ("instance_refs", strings(&definition.instance_refs)),
        ]);
        if let Some(symbol) = definition.symbol_ref {
            payload
                .as_map_mut()?
                .insert("symbol_ref".to_owned(), Value::Str(symbol));
        }
        drafts.push(Draft {
            domain: "function",
            kind: "definition",
            id: fndef,
            build_ref: None,
            payload,
            passed: definition.passed,
        });
    }
    for (fninst, instance) in instances {
        drafts.push(Draft {
            domain: "function",
            kind: "instance",
            id: fninst.clone(),
            build_ref: None,
            payload: Value::table([
                ("definition_ref", Value::Str(instance.definition_ref)),
                ("symbol_ref", Value::Str(instance.symbol_ref)),
                ("instance_ref", Value::Str(fninst)),
                ("generic_arguments", instance.generic_arguments),
            ]),
            passed: instance.passed,
        });
    }
    for draft in drafts {
        pack.seal(draft, &[], &[])?;
    }
    Ok(public)
}

/// Seals the structural and layout record of each type the program printed.
fn add_types(pack: &mut Pack<'_>, capture: &Value, build_id: &str) -> Result<()> {
    let spec = pack.spec;
    let observation = subscript(capture, "observation")?;
    let observed = parse_layouts(text_at(observation, "stdout")?)?;
    let stated = capture.items_of("layouts")?;
    if stated.len() != observed.len() {
        return Err(invalid(
            "the capture does not state one layout per observed type",
        ));
    }
    for (observed, stated) in observed.iter().zip(&stated) {
        let name = observed.name.as_str();
        if text_at(stated, "name")? != name {
            return Err(invalid(format!("the capture states no layout of {name}")));
        }
        let agreed = layout_agrees(observed, stated)?;
        let field_names = strings(observed.fields.iter().map(|(field, _)| field.as_str()));
        let shape = Value::table([
            ("kind", Value::str("aggregate")),
            ("qualified_name", Value::str(name)),
            ("fields", field_names.clone()),
        ]);
        let structural_sha256 = jcs_sha256(&shape)?;
        let declaration = Value::table([
            ("kind", Value::str("type")),
            ("language_kind", Value::str("aggregate")),
            ("qualified_name", Value::str(name)),
            ("structural_sha256", Value::str(structural_sha256.as_str())),
        ]);
        let type_id = identity::typedef_id(
            spec.library_name,
            PACK_VERSION,
            spec.language,
            IDENTITY_RULESET,
            &declaration,
        )?;
        let layout_id = identity::typelayout_id(
            spec.library_name,
            PACK_VERSION,
            spec.language,
            &type_id,
            build_id,
            &target(),
            LAYOUT_RULESET,
        )?;
        let layout = Value::table([
            ("size", Value::Int(observed.size.into())),
            ("align", Value::Int(observed.align.into())),
            (
                "fields",
                Value::List(
                    observed
                        .fields
                        .iter()
                        .map(|(field, offset)| {
                            Value::table([
                                ("name", Value::str(field.as_str())),
                                ("offset", Value::Int((*offset).into())),
                            ])
                        })
                        .collect(),
                ),
            ),
        ]);
        let layout_sha256 = jcs_sha256(&layout)?;
        pack.seal(
            Draft {
                domain: "type",
                kind: "layout",
                id: layout_id.clone(),
                build_ref: Some(build_id.to_owned()),
                payload: Value::table([
                    ("type_ref", Value::str(type_id.as_str())),
                    ("names", strings([name])),
                    ("symbol_refs", Value::List(Vec::new())),
                    ("typelayout_refs", strings([layout_id.as_str()])),
                    ("layout", layout),
                    ("layout_sha256", Value::Str(layout_sha256)),
                    ("structural_sha256", Value::str(structural_sha256.as_str())),
                    ("compared_with", subscript(stated, "source")?.clone()),
                ]),
                passed: agreed,
            },
            &[],
            &[],
        )?;
        pack.seal(
            Draft {
                domain: "type",
                kind: "structural",
                id: type_id,
                build_ref: None,
                payload: Value::table([
                    ("kind", Value::str("aggregate")),
                    ("qualified_name", Value::str(name)),
                    ("names", strings([name])),
                    ("field_names", field_names),
                    ("symbol_refs", Value::List(Vec::new())),
                    ("typelayout_refs", Value::List(Vec::new())),
                    ("structural_sha256", Value::Str(structural_sha256)),
                    ("associated_instance_refs", Value::List(Vec::new())),
                ]),
                passed: agreed,
            },
            &[],
            &[],
        )?;
    }
    Ok(())
}

/// Seals the runtime plan and observation; they pass if the second run did what
/// the first one did.
fn add_runtime(
    pack: &mut Pack<'_>,
    capture: &Value,
    build_id: &str,
    capture_sha: &str,
) -> Result<()> {
    let spec = pack.spec;
    let observation = subscript(capture, "observation")?;
    let replayed =
        int_at(observation, "exit_code")? == 0 && subscript(capture, "replay")? == observation;
    let contract = format!("{}-v1", spec.library_name);
    let fixture_sha = text_at(capture, "fixture_sha256")?;
    let environment = jcs_sha256(&Value::table([
        ("platform", Value::str(PLATFORM)),
        ("image", subscript(capture, "image")?.clone()),
    ]))?;
    let plan_id = identity::runtime_id(
        spec.library_name,
        PACK_VERSION,
        &contract,
        Plan {
            contract_id: &contract,
            build_ref: build_id,
            fixture_digest: fixture_sha,
            environment_digest: &environment,
            planned_attempt_index: 0,
        },
    )?;
    let observation_id = identity::observation_id(spec.library_name, PACK_VERSION, capture_sha)?;
    let mut raw = observation.as_map()?.clone();
    raw.insert("path".to_owned(), Value::Str(spec.capture_path()));
    raw.insert("sha256".to_owned(), Value::str(capture_sha));
    raw.insert("image".to_owned(), subscript(capture, "image")?.clone());
    raw.insert("platform".to_owned(), Value::str(PLATFORM));
    let evidence = vec![pack
        .sealer
        .add_evidence("runtime-raw-observation", &Value::Dict(raw))?];
    pack.seal(
        Draft {
            domain: "runtime",
            kind: "plan",
            id: plan_id.clone(),
            build_ref: Some(build_id.to_owned()),
            payload: Value::table([
                ("scenario_id", Value::str(contract.as_str())),
                ("contract_id", Value::str(contract.as_str())),
                ("fixture_sha256", Value::str(fixture_sha)),
                ("environment_sha256", Value::Str(environment)),
            ]),
            passed: replayed,
        },
        &evidence,
        &[],
    )?;
    pack.seal(
        Draft {
            domain: "runtime",
            kind: "observation",
            id: observation_id,
            build_ref: Some(build_id.to_owned()),
            payload: Value::table([
                ("scenario_id", Value::str(contract.as_str())),
                ("contract_id", Value::str(contract.as_str())),
                ("observation_ordinal", Value::Int(1)),
                ("raw_observation_sha256", Value::str(capture_sha)),
                ("raw_observation_path", Value::Str(spec.capture_path())),
                ("plan_ref", Value::Str(plan_id)),
                ("exit_code", subscript(observation, "exit_code")?.clone()),
                ("stdout", subscript(observation, "stdout")?.clone()),
                ("stderr", subscript(observation, "stderr")?.clone()),
                (
                    "contract_result",
                    Value::str(if replayed { "pass" } else { "fail" }),
                ),
            ]),
            passed: replayed,
        },
        &evidence,
        &[],
    )
}

/// Builds the pack of `spec` from the bytes of a capture into `out_root`.
pub fn build_from_capture(
    root: &Path,
    validators: &Validators,
    spec: PackSpec,
    capture: &[u8],
    out_root: &Path,
) -> Result<Value> {
    let capture_sha = sha256_hex(capture);
    let capture = crate::json::parse(decode(capture)?)?;
    let stale = |what: &str| {
        invalid(format!(
            "{}: {what}; run `cargo xtask capture-packs`",
            spec.capture_path()
        ))
    };
    if text_at(&capture, "schema")? != pack_capture::SCHEMA
        || text_at(&capture, "language")? != spec.language
        || text_at(&capture, "platform")? != PLATFORM
    {
        return Err(stale("not a capture of this pack"));
    }
    let fixture = source_input(root, spec.fixture)?;
    if text_at(&capture, "fixture")? != spec.fixture
        || text_at(&capture, "fixture_sha256")? != fixture.1
    {
        return Err(stale("the fixture has changed"));
    }
    if subscript(&capture, "command")? != &strings(spec.build) {
        return Err(stale("the build command has changed"));
    }

    // The compiler that ran has to be the pinned one, in its pinned image.
    let pins = Pins::load(root)?;
    let pinned = pins.toolchain(spec.toolchain)?;
    let platform = pinned
        .platform(PLATFORM)
        .ok_or_else(|| invalid(format!("{}: not pinned for {PLATFORM}", spec.toolchain)))?;
    let toolchain = subscript(&capture, "toolchain")?;
    let image = text_at(&capture, "image")?;
    let version_line = text_at(toolchain, "version_line")?;
    let archives: Vec<&str> = platform
        .archives
        .iter()
        .map(|archive| archive.sha256.as_str())
        .collect();
    // Datasets name the image by its index digest; the capture ran the
    // manifest of one platform in it.
    let dataset_image = pins
        .image_of(pinned)
        .ok_or_else(|| invalid(format!("{}: no pinned image", spec.toolchain)))?;
    let compiler_agreed = text_at(toolchain, "id")? == spec.toolchain
        && text_at(toolchain, "family")? == pinned.family
        && text_at(toolchain, "version")? == pinned.version
        && version_line.contains(&pinned.version)
        && image == image_reference(&pins, pinned, PLATFORM)?
        && subscript(toolchain, "archives")? == &strings(&archives);

    // The fixtures are source of this repository, so a pack binds its licence.
    // Whether the catalog has cleared that licence is for the release gate,
    // which judges the library of every dataset.
    let license_text = source_input(root, LICENSE_FILE)?;
    let licensed = is_repository_license(decode(&read_bytes(&root.join(LICENSE_FILE))?)?);

    let mut sealer = Sealer::default().attesting_as(AUTHORITY);
    let base = vec![
        sealer.add_evidence(
            "source",
            &Value::table([
                ("repository", Value::str(env!("CARGO_PKG_REPOSITORY"))),
                (
                    "files",
                    Value::table([(spec.fixture, Value::str(fixture.1.as_str()))]),
                ),
            ]),
        )?,
        sealer.add_evidence(
            "toolchain",
            &Value::table([
                ("toolchain_id", Value::str(spec.toolchain)),
                ("image", Value::str(image)),
                ("platform", Value::str(PLATFORM)),
                ("version_line", Value::str(version_line)),
                (
                    "archives",
                    Value::List(
                        archives
                            .iter()
                            .map(|sha256| Value::table([("sha256", Value::str(*sha256))]))
                            .collect(),
                    ),
                ),
            ]),
        )?,
        sealer.add_evidence(
            "license",
            &Value::table([
                ("spdx", Value::str(LICENSE_SPDX)),
                ("text_file", Value::str(LICENSE_FILE)),
                ("sha256", Value::str(license_text.1.as_str())),
            ]),
        )?,
        sealer.add_evidence(
            "measurement",
            &Value::table([
                ("observation", Value::Str(spec.capture_path())),
                ("sha256", Value::str(capture_sha.as_str())),
            ]),
        )?,
    ];
    sealer.set_base_evidence_refs(base);

    let mut pack = Pack {
        spec,
        validators,
        sealer,
        records: BTreeMap::new(),
        library_id: format!("library:native:{}:{PACK_VERSION}", spec.library_name),
        inputs: vec![(spec.capture_path(), capture_sha.clone()), fixture],
    };

    let compiler_id = identity::compiler_id(
        &pinned.family,
        &Value::table([
            ("version", Value::str(pinned.version.as_str())),
            ("vendor", Value::str(spec.vendor)),
            ("target", Value::str(platform.target.as_str())),
            ("frontend", Value::str(spec.frontend)),
        ]),
    )?;
    let build_payload = Value::table([
        ("compiler_ref", Value::str(compiler_id.as_str())),
        ("flags", subscript(&capture, "command")?.clone()),
        ("optimization", Value::str(spec.optimization)),
        ("target", target()),
        ("abi", Value::str(spec.abi)),
        ("fixture", Value::str(spec.fixture)),
        (
            "fixture_sha256",
            subscript(&capture, "fixture_sha256")?.clone(),
        ),
        ("toolchain_image", Value::str(dataset_image)),
        ("platform_image", Value::str(image)),
        (
            "binary_sha256",
            subscript(&capture, "binary_sha256")?.clone(),
        ),
        ("build_role", Value::str("fixture-pack")),
    ]);
    let build_id = identity::build_id(spec.library_name, PACK_VERSION, &build_payload)?;

    let public = add_functions(&mut pack, &capture)?;
    add_types(&mut pack, &capture, &build_id)?;
    add_runtime(&mut pack, &capture, &build_id, &capture_sha)?;

    // The catalogs are compared, not named as inputs: what is compared is in
    // the records, and a digest of a whole catalog would change the pack with
    // every entry of another library or toolchain.
    let library_id = pack.library_id.clone();
    pack.seal(
        Draft {
            domain: "library",
            kind: "package",
            id: library_id,
            build_ref: None,
            payload: Value::table([
                ("name", Value::str(spec.library_name)),
                ("version", Value::str(PACK_VERSION)),
                ("license", Value::str(LICENSE_SPDX)),
                ("upstream", Value::str(env!("CARGO_PKG_REPOSITORY"))),
                ("components", strings([spec.fixture])),
                ("public_api_symbols", strings(&public)),
            ]),
            passed: licensed,
        },
        &[],
        &[license_text],
    )?;
    pack.seal(
        Draft {
            domain: "compiler",
            kind: "compiler",
            id: compiler_id,
            build_ref: None,
            payload: Value::table([
                ("family", Value::str(pinned.family.as_str())),
                (
                    "descriptor",
                    Value::table([
                        ("version", Value::str(pinned.version.as_str())),
                        ("vendor", Value::str(spec.vendor)),
                        ("target", Value::str(platform.target.as_str())),
                        ("frontend", Value::str(spec.frontend)),
                    ]),
                ),
            ]),
            passed: compiler_agreed,
        },
        &[],
        &[],
    )?;
    pack.seal(
        Draft {
            domain: "compiler",
            kind: "build",
            id: build_id,
            build_ref: None,
            payload: build_payload,
            passed: compiler_agreed,
        },
        &[],
        &[],
    )?;

    let Pack {
        sealer, records, ..
    } = pack;
    let all = by_entity(records.values().flatten())?;
    let known = KnownIds {
        evidence: sealer.evidence_ids(),
        attestations: sealer.attestation_ids(),
        ..KnownIds::default()
    };
    validate_reference_closure(&all, &known)?;
    validate_legacy_aliases(&[], &all)?;

    std::fs::create_dir_all(out_root).map_err(|error| Error::os(&error, out_root))?;
    let mut domains = Map::new();
    for (domain, kind, file) in DOMAIN_TABLES {
        let rows = if domain == "provenance" {
            sealer.provenance_rows()?
        } else {
            by_entity(records.get(domain).map_or(&[][..], Vec::as_slice).iter())?
        };
        // A table holds at least one record; a pack without facts or rules has
        // no table for them.
        if rows.is_empty() {
            continue;
        }
        let table = fpk2_table(validators, kind, &rows)?;
        let entry = write_table(out_root, kind, file, &rows, &table)?;
        domains.insert(domain.to_owned(), entry);
    }

    let manifest = Value::table([
        ("schema", Value::str("fission-kb/language-pack/1")),
        ("dataset_id", Value::Str(spec.dataset_id())),
        (
            "library",
            Value::table([
                ("name", Value::str(spec.library_name)),
                ("version", Value::str(PACK_VERSION)),
                ("license", Value::str(LICENSE_SPDX)),
            ]),
        ),
        ("target", target()),
        (
            "compiler",
            Value::table([
                ("family", Value::str(pinned.family.as_str())),
                ("version", Value::str(pinned.version.as_str())),
            ]),
        ),
        ("optimization", Value::str(spec.optimization)),
        ("rulesets", zlib::rulesets()),
        ("domains", Value::Dict(domains)),
    ]);
    write_manifest(&out_root.join("dataset.json"), &manifest)?;
    Ok(manifest)
}

fn build_pack(
    root: &Path,
    validators: &Validators,
    spec: PackSpec,
    out_root: &Path,
) -> Result<Value> {
    let capture = read_bytes(&root.join(spec.capture_path()))?;
    build_from_capture(root, validators, spec, &capture, out_root)
}

/// Builds all language packs under `datasets/fkb/packs/`.
pub fn build_all(root: &Path) -> Result<Vec<Value>> {
    let validators = Validators::load(root)?;
    PACKS
        .iter()
        .map(|spec| build_pack(root, &validators, *spec, &root.join(spec.relative_dir())))
        .collect()
}

/// The file names directly in `directory`; none if it does not exist.
fn file_names(directory: &Path) -> Result<BTreeSet<String>> {
    if !directory.is_dir() {
        return Ok(BTreeSet::new());
    }
    std::fs::read_dir(directory)
        .map_err(|error| Error::os(&error, directory))?
        .map(|entry| {
            let entry = entry.map_err(|error| Error::os(&error, directory))?;
            Ok(entry.file_name().to_string_lossy().into_owned())
        })
        .collect()
}

/// Rebuilds the committed packs and returns how they differ.
pub fn check(root: &Path) -> Result<Vec<String>> {
    let validators = Validators::load(root)?;
    let temporary =
        tempfile::tempdir().map_err(|error| Error::os(&error, &std::env::temp_dir()))?;
    let mut differences = Vec::new();
    for spec in PACKS {
        let built = temporary.path().join(spec.language);
        build_pack(root, &validators, spec, &built)?;
        let committed = root.join(spec.relative_dir());
        let (expected, present) = (file_names(&built)?, file_names(&committed)?);
        for name in expected.union(&present) {
            let relative = format!("{}/{name}", spec.relative_dir());
            if !present.contains(name) {
                differences.push(format!("{relative} is missing"));
            } else if !expected.contains(name) {
                differences.push(format!("{relative} is not built from the capture"));
            } else if read_bytes(&committed.join(name))? != read_bytes(&built.join(name))? {
                differences.push(format!("{relative} differs from the rebuild of its inputs"));
            }
        }
    }
    Ok(differences)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::json::indented;

    fn root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    fn spec(language: &str) -> PackSpec {
        PACKS
            .into_iter()
            .find(|spec| spec.language == language)
            .unwrap()
    }

    fn capture_of(spec: PackSpec) -> Value {
        let bytes = read_bytes(&root().join(spec.capture_path())).unwrap();
        crate::json::parse(decode(&bytes).unwrap()).unwrap()
    }

    /// The records of the pack built from `capture`.
    fn records(spec: PackSpec, capture: &Value) -> Vec<Value> {
        let validators = Validators::load(&root()).unwrap();
        let out = tempfile::tempdir().unwrap();
        let bytes = indented(capture).unwrap();
        build_from_capture(&root(), &validators, spec, bytes.as_bytes(), out.path()).unwrap();
        let mut records = Vec::new();
        for entry in std::fs::read_dir(out.path()).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap().to_owned();
            if name.ends_with(".jsonl") && name != "provenance.jsonl" {
                for line in std::fs::read_to_string(&path).unwrap().lines() {
                    records.push(crate::json::parse(line).unwrap());
                }
            }
        }
        records
    }

    fn attested(record: &Value) -> bool {
        !subscript(record, "attestation_refs")
            .unwrap()
            .items()
            .unwrap()
            .is_empty()
    }

    /// The kinds of the records whose payload `field` is `value`, with whether
    /// each is attested.
    fn matching(records: &[Value], field: &str, value: &str) -> Vec<(String, bool)> {
        let mut found: Vec<(String, bool)> = records
            .iter()
            .filter(|record| {
                let payload = subscript(record, "payload").unwrap();
                text_at(payload, field).is_ok_and(|text| text == value)
            })
            .map(|record| {
                let kind = format!(
                    "{}/{}",
                    text_at(record, "domain").unwrap(),
                    text_at(record, "record_kind").unwrap()
                );
                (kind, attested(record))
            })
            .collect();
        found.sort();
        found
    }

    /// The entry of the list `list` whose `name` or `linkage_name` is `name`.
    fn entry<'a>(capture: &'a mut Value, list: &str, key: &str, name: &str) -> &'a mut Value {
        let Some(Value::List(items)) = capture.as_map_mut().unwrap().get_mut(list) else {
            panic!("no list {list}");
        };
        items
            .iter_mut()
            .find(|item| text_at(item, key).is_ok_and(|text| text == name))
            .ok_or_else(|| invalid(format!("no {name} in {list}")))
            .unwrap()
    }

    fn set(value: &mut Value, key: &str, to: Value) {
        value.as_map_mut().unwrap().insert(key.to_owned(), to);
    }

    #[test]
    fn every_record_of_the_committed_captures_is_attested() {
        for spec in PACKS {
            let records = records(spec, &capture_of(spec));
            assert!(!records.is_empty());
            let unattested: Vec<&str> = records
                .iter()
                .filter(|record| !attested(record))
                .map(|record| text_at(record, "entity_id").unwrap())
                .collect();
            assert!(unattested.is_empty(), "{}: {unattested:?}", spec.language);
        }
    }

    #[test]
    fn a_symbol_the_two_readers_disagree_on_is_not_attested() {
        let spec = spec("cpp");
        let mut capture = capture_of(spec);
        let symbol = entry(&mut capture, "symbols", "name", "_Z11fkb_cpp_sumii");
        let mut elf = subscript(symbol, "elf").unwrap().clone();
        set(&mut elf, "address", Value::Int(1));
        set(symbol, "elf", elf);
        let records = records(spec, &capture);
        assert_eq!(
            matching(&records, "mangled", "_Z11fkb_cpp_sumii"),
            [("symbol/symbol".to_owned(), false)]
        );
    }

    #[test]
    fn a_function_the_debug_information_names_differently_is_not_attested() {
        let spec = spec("cpp");
        let mut capture = capture_of(spec);
        let function = entry(
            &mut capture,
            "functions",
            "linkage_name",
            "_Z11fkb_cpp_sumii",
        );
        set(function, "linkage_name", Value::str("_Z5otherv"));
        let records = records(spec, &capture);
        assert_eq!(
            matching(&records, "qualified_name", "fkb_cpp_sum(int, int)"),
            [("function/definition".to_owned(), false)]
        );
    }

    #[test]
    fn a_layout_that_differs_from_what_ran_is_not_attested() {
        let spec = spec("rust");
        let mut capture = capture_of(spec);
        let layout = entry(&mut capture, "layouts", "name", "Point");
        set(layout, "size", Value::Int(32));
        let records = records(spec, &capture);
        assert_eq!(
            matching(&records, "qualified_name", "Point"),
            [("type/structural".to_owned(), false)]
        );
        let layouts: Vec<bool> = records
            .iter()
            .filter(|record| text_at(record, "record_kind").unwrap() == "layout")
            .map(attested)
            .collect();
        assert_eq!(layouts.iter().filter(|passed| !**passed).count(), 1);
    }

    #[test]
    fn a_replay_that_differs_leaves_the_runtime_records_unattested() {
        let spec = spec("go");
        let mut capture = capture_of(spec);
        let mut replay = subscript(&capture, "replay").unwrap().clone();
        set(&mut replay, "stdout", Value::str("something else\n"));
        set(&mut capture, "replay", replay);
        let runtime: Vec<bool> = records(spec, &capture)
            .iter()
            .filter(|record| text_at(record, "domain").unwrap() == "runtime")
            .map(attested)
            .collect();
        assert_eq!(runtime, [false, false]);
    }

    #[test]
    fn only_the_text_of_the_repository_licence_counts_as_it() {
        let own = std::fs::read_to_string(root().join(LICENSE_FILE)).unwrap();
        assert!(is_repository_license(&own));
        assert!(!is_repository_license(
            "MIT License\n\nCopyright (c) someone\n"
        ));
    }

    #[test]
    fn a_generic_function_has_one_definition_and_an_instance_per_argument() {
        let records = records(spec("rust"), &capture_of(spec("rust")));
        let definitions: Vec<&Value> = records
            .iter()
            .filter(|record| {
                let payload = subscript(record, "payload").unwrap();
                text_at(record, "record_kind").unwrap() == "definition"
                    && text_at(payload, "qualified_name")
                        .is_ok_and(|name| name == "fixture::fkb_rust_largest")
            })
            .collect();
        assert_eq!(definitions.len(), 1);
        let instances = subscript(
            subscript(definitions[0], "payload").unwrap(),
            "instance_refs",
        )
        .unwrap()
        .items()
        .unwrap();
        assert_eq!(instances.len(), 2);
    }
}
