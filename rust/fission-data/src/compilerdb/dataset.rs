//! The CompilerDB dataset, built from the committed observations alone.
//!
//! One library record describes the probe programs. Each observation gives a
//! compiler record, with the identity of the compiler and the ABI measured
//! with it, and a build record for every optimization level, with what the
//! compiler does there by default. An observation that was taken from other
//! probe sources or that disagrees with the pins is refused.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::compilerdb::{
    image_reference, observation_name, probe_digests, OBSERVATIONS, OBSERVATION_SCHEMA,
};
use crate::error::{Error, Result};
use crate::json::indented;
use crate::kb::common::{canonical_json, invalid, sha256_hex, strings, text_at};
use crate::kb::generation::Validators;
use crate::kb::identity::{build_id, compiler_id};
use crate::kb::provenance::make_evidence;
use crate::kb::references::{validate_reference_closure, KnownIds};
use crate::kb::zlib::{by_entity, fpk2_table, jsonl_bytes, rulesets, table_entry, Sealer};
use crate::text::{load_json, read_bytes};
use crate::toolchains::{Pins, Toolchain};
use crate::value::{Map, Value};

pub const DATASET_ROOT: &str = "datasets/fkb/compilerdb/abi-probe/1.0.0";
pub const DATASET_ID: &str = "compilerdb/abi-probe/1.0.0";
/// The probe programs as a library.
const LIBRARY: &str = "fkb-abi-probe";
const VERSION: &str = "1.0.0";
const LICENSE: &str = "Apache-2.0";
/// The registered tool authority that attests the measurements.
const AUTHORITY: &str = "fkb-compilerdb-probe";
/// The tables of the dataset: domain, FPK2 kind and file name.
const TABLES: [(&str, u16, &str); 3] = [
    ("library", 24, "libraries"),
    ("compiler", 25, "compilers"),
    ("provenance", 26, "provenance"),
];

/// The rulesets of the dataset: those of the zlib datasets, with the trust
/// policy that records the cap of ADR 0003.
fn dataset_rulesets() -> Result<Value> {
    let mut versions = rulesets();
    versions
        .as_map_mut()?
        .insert("trust_policy_version".to_owned(), Value::str("1.1.0"));
    Ok(versions)
}

/// What one architecture of the probes means.
struct Abi {
    architecture: &'static str,
    abi_ref: &'static str,
    /// The name build records give the ABI.
    name: &'static str,
    first_argument: &'static str,
    integer_return: &'static str,
}

fn abi_of(platform: &str) -> Result<Abi> {
    match platform {
        "linux/amd64" => Ok(Abi {
            architecture: "x86_64",
            abi_ref: "abi:sysv-amd64",
            name: "sysv",
            first_argument: "rdi",
            integer_return: "rax",
        }),
        "linux/arm64" => Ok(Abi {
            architecture: "aarch64",
            abi_ref: "abi:aapcs64",
            name: "aapcs64",
            first_argument: "x0",
            integer_return: "x0",
        }),
        _ => Err(invalid(format!("no probe runs on {platform}"))),
    }
}

/// An observation that agrees with the pins and the probe sources.
struct Observation<'a> {
    name: String,
    file_sha256: String,
    value: Value,
    toolchain: &'a Toolchain,
    platform: String,
    abi: Abi,
    target: Value,
}

fn child<'a>(value: &'a Value, path: &[&str]) -> Result<&'a Value> {
    path.iter().try_fold(value, |value, key| value.at(key))
}

fn first_of(value: &Value) -> Result<&str> {
    match value {
        Value::List(items) => items
            .first()
            .ok_or_else(|| invalid("an empty list of locations"))?
            .as_str(),
        _ => Err(invalid("a location list is not a list")),
    }
}

/// The data model that the measured sizes of `int`, `long` and a pointer make.
fn data_model(types: &Value) -> Result<(&'static str, i128)> {
    let size = |name: &str| -> Result<i128> {
        match child(types, &[name, "size"])? {
            Value::Int(size) => Ok(*size),
            _ => Err(invalid(format!("the size of {name} is not an integer"))),
        }
    };
    let pointer = size("pointer")?;
    let model = match (size("int")?, size("long")?, pointer) {
        (4, 8, 8) => "LP64",
        (4, 4, 4) => "ILP32",
        (4, 4, 8) => "LLP64",
        sizes => {
            return Err(invalid(format!(
                "no data model has the measured sizes {sizes:?}"
            )))
        }
    };
    Ok((model, pointer * 8))
}

fn target_context(observed: &Value, abi: &Abi) -> Result<Value> {
    let (model, pointer_width) = data_model(child(observed, &["abi", "types"])?)?;
    let little = child(observed, &["abi", "properties", "little_endian"])?;
    Ok(Value::table([
        ("architecture", Value::str(abi.architecture)),
        ("os", Value::str("linux")),
        ("binary_format", Value::str("elf")),
        (
            "endianness",
            Value::str(if *little == Value::Int(1) {
                "little"
            } else {
                "big"
            }),
        ),
        ("pointer_width", Value::Int(pointer_width)),
        ("data_model", Value::str(model)),
        ("abi_ref", Value::str(abi.abi_ref)),
    ]))
}

/// Reads an observation and checks it against the pins and the probe sources.
fn observation<'a>(
    root: &Path,
    pins: &'a Pins,
    name: &str,
    sources: &Value,
) -> Result<Observation<'a>> {
    let path = root.join(OBSERVATIONS).join(name);
    let file_sha256 = sha256_hex(&read_bytes(&path)?);
    let value = load_json(&path)?;
    let refuse = |reason: String| invalid(format!("{OBSERVATIONS}/{name}: {reason}"));
    if text_at(&value, "schema")? != OBSERVATION_SCHEMA {
        return Err(refuse("unknown observation schema".to_owned()));
    }
    let id = text_at(&value, "toolchain_id")?;
    let platform = text_at(&value, "platform")?.to_owned();
    let toolchain = pins.toolchain(id).map_err(|error| refuse(error.message))?;
    let entry = toolchain
        .platform(&platform)
        .ok_or_else(|| refuse(format!("{id} is not pinned for {platform}")))?;
    if name != observation_name(id, &platform) {
        return Err(refuse(format!("should be named for {id} on {platform}")));
    }
    let image = image_reference(pins, toolchain, &platform)?;
    if text_at(&value, "image")? != image {
        return Err(refuse(format!("measured in another image than {image}")));
    }
    let archives: Vec<&str> = entry
        .archives
        .iter()
        .map(|archive| archive.sha256.as_str())
        .collect();
    if *value.at("archives")? != strings(&archives) {
        return Err(refuse("measured from other archives".to_owned()));
    }
    if value.at("probe_sources")? != sources {
        return Err(refuse(
            "measured with other probe sources; probe the toolchain again".to_owned(),
        ));
    }
    for (key, pinned) in [
        ("version", toolchain.version.as_str()),
        ("machine", entry.target.as_str()),
    ] {
        let found = child(&value, &["identity", key])?.as_str()?;
        if found != pinned {
            return Err(refuse(format!(
                "the probe disagrees with the pin of {id}: {key} {found}, pinned {pinned}"
            )));
        }
    }
    let abi = abi_of(&platform)?;
    let convention = child(&value, &["abi", "calling_convention"])?;
    let argument = first_of(child(convention, &["arguments", "integers"])?)?;
    let returned = first_of(child(convention, &["returns", "long"])?)?;
    if argument != abi.first_argument || returned != abi.integer_return {
        return Err(refuse(format!(
            "the measured calling convention is not that of {}",
            abi.abi_ref
        )));
    }
    let target = target_context(&value, &abi)?;
    Ok(Observation {
        name: name.to_owned(),
        file_sha256,
        value,
        toolchain,
        platform,
        abi,
        target,
    })
}

fn observations<'a>(root: &Path, pins: &'a Pins, sources: &Value) -> Result<Vec<Observation<'a>>> {
    let directory = root.join(OBSERVATIONS);
    let mut names = Vec::new();
    let entries = std::fs::read_dir(&directory).map_err(|error| Error::os(&error, &directory))?;
    for entry in entries {
        let entry = entry.map_err(|error| Error::os(&error, &directory))?;
        if let Some(name) = entry.file_name().to_str() {
            if name.ends_with(".json") {
                names.push(name.to_owned());
            }
        }
    }
    names.sort();
    if names.is_empty() {
        return Err(invalid(format!("{OBSERVATIONS}: no observations")));
    }
    names
        .iter()
        .map(|name| observation(root, pins, name, sources))
        .collect()
}

/// A record without evidence, trust and hashes.
fn envelope(
    domain: &str,
    record_kind: &str,
    entity_id: &str,
    targets: Vec<Value>,
    library_ref: Option<&str>,
    payload: Value,
) -> Result<Value> {
    let applicability = Value::table([
        ("languages", strings(["c"])),
        ("targets", Value::List(targets)),
    ]);
    let mut record = Value::table([
        ("schema", Value::Str(format!("fission-kb/{domain}/2"))),
        ("domain", Value::str(domain)),
        ("record_kind", Value::str(record_kind)),
        ("entity_id", Value::str(entity_id)),
        ("record_id", Value::str(entity_id)),
        ("dataset_id", Value::str(DATASET_ID)),
        ("language", Value::str("c")),
        ("applicability", applicability),
        ("payload", payload),
    ]);
    if let Some(library) = library_ref {
        record
            .as_map_mut()?
            .insert("library_ref".to_owned(), Value::str(library));
    }
    Ok(record)
}

/// The evidence of the dataset and the records sealed with it.
struct Records<'a> {
    validators: &'a Validators,
    evidence: BTreeMap<String, Value>,
    pending: Vec<(Value, Vec<String>)>,
}

impl Records<'_> {
    fn evidence(&mut self, kind: &str, payload: &Value) -> Result<String> {
        let record = make_evidence(kind, payload)?;
        let id = text_at(&record, "id")?.to_owned();
        self.evidence.insert(id.clone(), record);
        Ok(id)
    }

    /// Seals every record, sorted by domain and entity.
    fn seal(self) -> Result<(Sealer, Vec<Value>)> {
        let mut sealer = Sealer::with_evidence(self.evidence.into_values())?
            .attesting_as(AUTHORITY)
            .sealing_under(dataset_rulesets()?);
        let records = self
            .pending
            .into_iter()
            .map(|(record, evidence)| sealer.seal(self.validators, record, &evidence, None))
            .collect::<Result<Vec<_>>>()?;
        Ok((sealer, records))
    }
}

/// The compiler record and the build records of an observation.
fn add_observation(
    records: &mut Records<'_>,
    pins: &Pins,
    observed: &Observation<'_>,
    shared: &[String],
    sources: &Value,
) -> Result<()> {
    let value = &observed.value;
    let toolchain = observed.toolchain;
    let entry = toolchain
        .platform(&observed.platform)
        .ok_or_else(|| invalid(format!("{}: no pinned platform", observed.name)))?;
    let identity = value.at("identity")?;
    let family = toolchain.family.as_str();

    let archives = entry
        .archives
        .iter()
        .map(|archive| {
            Value::table([
                ("url", Value::str(archive.url.as_str())),
                ("sha256", Value::str(archive.sha256.as_str())),
                ("bytes", Value::Int(i128::from(archive.bytes))),
            ])
        })
        .collect();
    let pin = Value::table([
        ("toolchain_id", Value::str(toolchain.id.as_str())),
        ("platform", Value::str(observed.platform.as_str())),
        ("compiler", Value::str(family)),
        ("compiler_version", Value::str(toolchain.version.as_str())),
        ("image", value.at("image")?.clone()),
        ("archives", Value::List(archives)),
        ("license", Value::str(toolchain.license.as_str())),
    ]);
    let measurement = Value::table([
        (
            "observation",
            Value::Str(format!("{OBSERVATIONS}/{}", observed.name)),
        ),
        ("sha256", Value::str(observed.file_sha256.as_str())),
    ]);
    let mut evidence = shared.to_vec();
    evidence.push(records.evidence("toolchain", &pin)?);
    evidence.push(records.evidence("measurement", &measurement)?);

    let (vendor, frontend, backend) = match family {
        "gcc" => ("gnu", "cc1", "gcc"),
        "clang" => ("llvm", "clang", "llvm"),
        _ => return Err(invalid(format!("no probe reads a {family} toolchain"))),
    };
    let archive_digests: Vec<&str> = entry
        .archives
        .iter()
        .map(|archive| archive.sha256.as_str())
        .collect();
    let descriptor = Value::table([
        ("version", identity.at("version")?.clone()),
        ("vendor", Value::str(vendor)),
        ("target", identity.at("machine")?.clone()),
        ("frontend", Value::str(frontend)),
        (
            "backend",
            Value::table([
                ("name", Value::str(backend)),
                ("assembler", identity.at("assembler")?.clone()),
                ("linker", identity.at("linker")?.clone()),
            ]),
        ),
        ("host_platform", Value::str(observed.platform.as_str())),
        ("executables", identity.at("executables")?.clone()),
        (
            "package",
            Value::table([
                ("image", value.at("image")?.clone()),
                ("archives", strings(&archive_digests)),
            ]),
        ),
    ]);
    let compiler_ref = compiler_id(family, &descriptor)?;

    let mut abi = value.at("abi")?.as_map()?.clone();
    abi.insert("abi_ref".to_owned(), Value::str(observed.abi.abi_ref));
    let mut compiler = Map::new();
    compiler.insert("family".to_owned(), Value::str(family));
    compiler.insert("descriptor".to_owned(), descriptor);
    compiler.insert("toolchain_id".to_owned(), Value::str(toolchain.id.as_str()));
    for key in [
        "version_line",
        "configured_with",
        "thread_model",
        "gcc_installation",
        "libc",
    ] {
        if let Some(found) = identity.entry(key)? {
            compiler.insert(key.to_owned(), found.clone());
        }
    }
    compiler.insert(
        "target_options".to_owned(),
        value.at("target_options")?.clone(),
    );
    compiler.insert("abi".to_owned(), Value::Dict(abi));
    let record = envelope(
        "compiler",
        "compiler",
        &compiler_ref,
        vec![observed.target.clone()],
        None,
        Value::Dict(compiler),
    )?;
    records.pending.push((record, evidence.clone()));

    let image = pins
        .image_of(toolchain)
        .ok_or_else(|| invalid(format!("{}: no image", toolchain.id)))?;
    let fingerprint = sha256_hex(canonical_json(value)?.as_bytes());
    let library = format!("library:native:{LIBRARY}:{VERSION}");
    for (optimization, build) in value.at("builds")?.as_map()?.iter() {
        let spec = Value::table([
            ("compiler_ref", Value::str(compiler_ref.as_str())),
            ("flags", build.at("flags")?.clone()),
            ("optimization", Value::str(optimization.as_str())),
            ("target", observed.target.clone()),
            ("source_sha256", sources.clone()),
            ("toolchain_image", Value::str(image)),
        ]);
        let id = build_id(LIBRARY, VERSION, &spec)?;
        let mut payload = spec.as_map()?.clone();
        payload.insert("abi".to_owned(), Value::str(observed.abi.name));
        payload.insert("build_role".to_owned(), Value::str("abi-probe"));
        payload.insert(
            "reproducibility_fingerprint".to_owned(),
            Value::str(fingerprint.as_str()),
        );
        for key in ["codegen", "link", "comments", "macros"] {
            payload.insert(key.to_owned(), build.at(key)?.clone());
        }
        let record = envelope(
            "compiler",
            "build",
            &id,
            vec![observed.target.clone()],
            Some(&library),
            Value::Dict(payload),
        )?;
        records.pending.push((record, evidence.clone()));
    }
    Ok(())
}

/// The files of the dataset by name.
pub fn build(root: &Path) -> Result<BTreeMap<String, Vec<u8>>> {
    let validators = Validators::load(root)?;
    let pins = Pins::load(root)?;
    let sources = Value::Dict(
        probe_digests(root)?
            .into_iter()
            .map(|(name, digest)| (name, Value::Str(digest)))
            .collect::<Map>(),
    );
    let observed = observations(root, &pins, &sources)?;

    let mut records = Records {
        validators: &validators,
        evidence: BTreeMap::new(),
        pending: Vec::new(),
    };
    let repository = env!("CARGO_PKG_REPOSITORY");
    let source = Value::table([
        ("repository", Value::str(repository)),
        ("files", sources.clone()),
    ]);
    let license = Value::table([
        ("spdx", Value::str(LICENSE)),
        ("text_file", Value::str("LICENSE")),
        (
            "sha256",
            Value::Str(sha256_hex(&read_bytes(&root.join("LICENSE"))?)),
        ),
    ]);
    let shared = vec![
        records.evidence("source", &source)?,
        records.evidence("license", &license)?,
    ];

    let targets: BTreeMap<String, Value> = observed
        .iter()
        .map(|observed| Ok((canonical_json(&observed.target)?, observed.target.clone())))
        .collect::<Result<_>>()?;
    let components: Vec<&String> = sources.as_map()?.iter().map(|(name, _)| name).collect();
    let library = Value::table([
        ("name", Value::str(LIBRARY)),
        ("version", Value::str(VERSION)),
        ("license", Value::str(LICENSE)),
        ("upstream", Value::str(repository)),
        ("components", strings(&components)),
    ]);
    let record = envelope(
        "library",
        "package",
        &format!("library:native:{LIBRARY}:{VERSION}"),
        targets.into_values().collect(),
        None,
        library,
    )?;
    records.pending.push((record, shared.clone()));
    for observed in &observed {
        add_observation(&mut records, &pins, observed, &shared, &sources)?;
    }

    let (sealer, sealed) = records.seal()?;
    let known = KnownIds {
        evidence: sealer
            .provenance_rows()?
            .iter()
            .map(|row| text_at(row, "id").map(str::to_owned))
            .collect::<Result<BTreeSet<_>>>()?,
        attestations: sealer
            .attestations()
            .map(|row| text_at(row, "id").map(str::to_owned))
            .collect::<Result<BTreeSet<_>>>()?,
        ..KnownIds::default()
    };
    validate_reference_closure(&sealed, &known)?;

    let mut files = BTreeMap::new();
    let mut domains = Map::new();
    for (domain, kind, file) in TABLES {
        let rows = if domain == "provenance" {
            sealer.provenance_rows()?
        } else {
            let mut of_domain = Vec::new();
            for record in &sealed {
                if text_at(record, "domain")? == domain {
                    of_domain.push(record);
                }
            }
            by_entity(of_domain.into_iter())?
        };
        let jsonl = jsonl_bytes(&rows)?;
        let table = fpk2_table(&validators, kind, &rows)?;
        domains.insert(
            domain.to_owned(),
            table_entry(
                kind,
                file,
                rows.len(),
                &sha256_hex(&jsonl),
                &sha256_hex(&table),
            ),
        );
        files.insert(format!("{file}.jsonl"), jsonl);
        files.insert(format!("{file}.fpk"), table);
    }
    let toolchains: BTreeSet<&str> = observed
        .iter()
        .map(|observed| observed.toolchain.id.as_str())
        .collect();
    let manifest = Value::table([
        ("schema", Value::str("fission-kb/compilerdb-dataset/1")),
        ("dataset_id", Value::str(DATASET_ID)),
        (
            "library",
            Value::table([
                ("name", Value::str(LIBRARY)),
                ("version", Value::str(VERSION)),
                ("license", Value::str(LICENSE)),
            ]),
        ),
        ("toolchains", strings(&toolchains)),
        ("rulesets", dataset_rulesets()?),
        ("domains", Value::Dict(domains)),
    ]);
    files.insert(
        "dataset.json".to_owned(),
        (indented(&manifest)? + "\n").into_bytes(),
    );
    Ok(files)
}

/// What differs between the committed dataset and its rebuild.
pub fn check(root: &Path) -> Result<Vec<String>> {
    let files = build(root)?;
    let directory = root.join(DATASET_ROOT);
    let mut differences = Vec::new();
    for (name, bytes) in &files {
        match std::fs::read(directory.join(name)) {
            Ok(committed) if committed == *bytes => {}
            Ok(_) => differences.push(format!(
                "{DATASET_ROOT}/{name} differs from the rebuild of the observations"
            )),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                differences.push(format!("{DATASET_ROOT}/{name} is missing"));
            }
            Err(error) => return Err(Error::os(&error, &directory.join(name))),
        }
    }
    let entries = std::fs::read_dir(&directory).map_err(|error| Error::os(&error, &directory))?;
    for entry in entries {
        let entry = entry.map_err(|error| Error::os(&error, &directory))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !files.contains_key(&name) {
            differences.push(format!(
                "{DATASET_ROOT}/{name} is not part of the rebuild of the observations"
            ));
        }
    }
    differences.sort();
    Ok(differences)
}

/// Writes the dataset below `out_root` and says what it wrote.
pub fn write(root: &Path, out_root: &Path) -> Result<String> {
    let files = build(root)?;
    std::fs::create_dir_all(out_root).map_err(|error| Error::os(&error, out_root))?;
    for (name, bytes) in &files {
        let path = out_root.join(name);
        std::fs::write(&path, bytes).map_err(|error| Error::os(&error, &path))?;
    }
    Ok(format!(
        "wrote {} files to {}",
        files.len(),
        out_root.display()
    ))
}
