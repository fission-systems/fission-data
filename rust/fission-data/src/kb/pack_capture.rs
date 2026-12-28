//! Captures what the language packs are built from: each fixture is built in
//! its pinned toolchain without a network, run twice, and read by the tools of
//! the toolchain image and by the parsers of this crate.
//!
//! The capture only records. Comparing what the two sides say, which is what
//! the attestations of a pack rest on, is the builder's work.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::compilerdb::archive::fetch;
use crate::compilerdb::container::{Container, Mount};
use crate::compilerdb::image_reference;
use crate::detection::capture::{install, Installed};
use crate::elf::Object;
use crate::error::{Error, Result};
use crate::go::{GoBinary, GoRuntimeType, GoTypeDetails};
use crate::json::indented;
use crate::kb::common::{invalid, sha256_hex, strings};
use crate::kb::pack_facts::{
    dwarf_functions, dwarf_layout, normalize_demangled, owned_code, parse_layouts, parse_nm,
    NmSymbol, ObservedLayout, Owner,
};
use crate::kb::packs::{PackSpec, PACKS};
use crate::text::{decode, read_bytes};
use crate::toolchains::Pins;
use crate::typedb::dies::parse_dies;
use crate::value::Value;

pub const SCHEMA: &str = "fission-kb/pack-capture/1";
/// The platform the fixtures are built and run on.
pub const PLATFORM: &str = "linux/amd64";
/// Downloaded toolchains, outside version control.
const CACHE: &str = "upstream/toolchains";
/// Where the fixtures are built.
const WORK: &str = "target/pack-capture";
/// The built program.
const PROGRAM: &str = "fixture";
/// Runs the program and keeps what it wrote and how it exited apart.
const RUN: &str = "./fixture >stdout 2>stderr; printf %s \"$?\" >status";

/// Which packs to capture.
#[derive(Debug, Default)]
pub struct Request {
    /// Languages; all of them if empty.
    pub languages: Vec<String>,
    /// Compare with the committed captures without writing anything.
    pub check: bool,
}

fn start(image: &str, cache: &Path, work: &Path) -> Result<Container> {
    Container::start(
        image,
        PLATFORM,
        &[
            Mount {
                host: cache,
                inside: "/cache",
                writable: false,
            },
            Mount {
                host: work,
                inside: "/work",
                writable: true,
            },
        ],
    )
}

fn read_text(work: &Path, name: &str) -> Result<String> {
    Ok(decode(&read_bytes(&work.join(name))?)?.to_owned())
}

/// Runs the built program and returns how it went.
fn observe(container: &Container, work: &Path) -> Result<Value> {
    container.exec("/work", &["sh", "-c", RUN])?;
    let status = read_text(work, "status")?;
    let exit_code: i128 = status
        .parse()
        .map_err(|_| invalid(format!("unreadable exit status {status:?}")))?;
    Ok(Value::table([
        ("exit_code", Value::Int(exit_code)),
        ("stdout", Value::Str(read_text(work, "stdout")?)),
        ("stderr", Value::Str(read_text(work, "stderr")?)),
    ]))
}

/// What the ELF reader of this crate says about the symbol `nm` listed.
fn elf_symbol(object: &Object<'_>, listed: &NmSymbol) -> Result<Value> {
    let symbols = object.symbols()?;
    let mut matching = symbols
        .iter()
        .filter(|symbol| symbol.name == listed.name && symbol.value == listed.address);
    let (Some(symbol), None) = (matching.next(), matching.next()) else {
        return Err(invalid(format!(
            "{}: not exactly one ELF symbol at {:#x}",
            listed.name, listed.address
        )));
    };
    let section = object
        .sections()
        .get(usize::from(symbol.section))
        .map(|section| section.name.clone())
        .ok_or_else(|| invalid(format!("{}: no section", listed.name)))?;
    Ok(Value::table([
        ("address", Value::Int(symbol.value.into())),
        ("binding", Value::Int(symbol.binding.into())),
        ("kind", Value::Int(symbol.kind.into())),
        ("size", Value::Int(symbol.size.into())),
        ("section", Value::Str(section)),
    ]))
}

fn layout_value(
    name: &str,
    source: &str,
    size: u64,
    align: Option<u64>,
    fields: impl IntoIterator<Item = (String, u64)>,
) -> Value {
    let mut value = Value::table([
        ("name", Value::str(name)),
        ("source", Value::str(source)),
        ("size", Value::Int(size.into())),
        (
            "fields",
            Value::List(
                fields
                    .into_iter()
                    .map(|(name, offset)| {
                        Value::table([
                            ("name", Value::Str(name)),
                            ("offset", Value::Int(offset.into())),
                        ])
                    })
                    .collect(),
            ),
        ),
    ]);
    if let (Some(align), Ok(map)) = (align, value.as_map_mut()) {
        map.insert("align".to_owned(), Value::Int(align.into()));
    }
    value
}

/// Every runtime type the linked types lead to. A named type is not listed
/// itself, only reached through the types made from it.
fn reachable_types(binary: &GoBinary<'_>) -> Result<Vec<GoRuntimeType>> {
    let mut queue = binary.type_addresses()?;
    let mut seen: BTreeSet<u64> = queue.iter().copied().collect();
    let mut types = Vec::new();
    while let Some(address) = queue.pop() {
        let found = binary.type_at(address)?;
        let referred = match &found.details {
            GoTypeDetails::Pointer { elem }
            | GoTypeDetails::Slice { elem }
            | GoTypeDetails::Array { elem, .. } => vec![*elem],
            GoTypeDetails::Struct { fields } => {
                fields.iter().map(|field| field.type_address).collect()
            }
            _ => Vec::new(),
        };
        queue.extend(referred.into_iter().filter(|address| seen.insert(*address)));
        types.push(found);
    }
    Ok(types)
}

/// The layouts that the binary's metadata states for the types the program
/// printed: the Go runtime type descriptors, or else the debug information.
fn stated_layouts(
    spec: PackSpec,
    data: &[u8],
    dwarf: &str,
    observed: &[ObservedLayout],
) -> Result<Vec<Value>> {
    let units = parse_dies(dwarf);
    let runtime = if spec.language == "go" {
        reachable_types(&GoBinary::parse(data)?)?
    } else {
        Vec::new()
    };
    observed
        .iter()
        .map(|layout| {
            let missing = || invalid(format!("the binary describes no type {}", layout.name));
            if spec.language == "go" {
                let found = runtime
                    .iter()
                    .find(|ty| ty.type_string == layout.name)
                    .ok_or_else(missing)?;
                let GoTypeDetails::Struct { fields, .. } = &found.details else {
                    return Err(invalid(format!("{} is not a struct", layout.name)));
                };
                Ok(layout_value(
                    &layout.name,
                    "go-runtime-type",
                    found.size,
                    Some(found.align.into()),
                    fields
                        .iter()
                        .map(|field| (field.name.clone(), field.offset)),
                ))
            } else {
                let found =
                    dwarf_layout(&units, spec.namespace, &layout.name)?.ok_or_else(missing)?;
                Ok(layout_value(
                    &layout.name,
                    "dwarf",
                    found.size,
                    found.align,
                    found.fields,
                ))
            }
        })
        .collect()
}

/// The capture of one pack.
fn capture(root: &Path, pins: &Pins, spec: PackSpec) -> Result<Value> {
    let toolchain = pins.toolchain(spec.toolchain)?;
    let image = image_reference(pins, toolchain, PLATFORM)?;
    let cache = root.join(CACHE);
    fs::create_dir_all(&cache).map_err(|error| Error::os(&error, &cache))?;
    let pinned = toolchain
        .platform(PLATFORM)
        .map_or(&[][..], |platform| platform.archives.as_slice());
    let archives: Vec<PathBuf> = pinned
        .iter()
        .map(|archive| fetch(&cache, archive))
        .collect::<Result<_>>()?;

    let work = root.join(WORK).join(spec.language);
    if work.exists() {
        fs::remove_dir_all(&work).map_err(|error| Error::os(&error, &work))?;
    }
    fs::create_dir_all(&work).map_err(|error| Error::os(&error, &work))?;
    let fixture = root.join(spec.fixture);
    let file = fixture
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| invalid(format!("{}: not a file name", spec.fixture)))?;
    let source = read_bytes(&fixture)?;
    fs::write(work.join(file), &source).map_err(|error| Error::os(&error, &work))?;

    let container = start(&image, &cache, &work)?;
    install(
        &container,
        &Installed {
            toolchain,
            archives,
        },
    )?;
    let version = container.exec("/work", spec.version_command)?.stdout;
    let version = version.lines().next().unwrap_or_default().to_owned();
    if !version
        .split_whitespace()
        .any(|word| word.strip_prefix("go").unwrap_or(word) == toolchain.version)
    {
        return Err(invalid(format!(
            "{}: the compiler calls itself {version:?}",
            toolchain.id
        )));
    }
    container.exec("/work", spec.build)?;
    let observation = observe(&container, &work)?;
    container.exec(
        "/work",
        &[
            "sh",
            "-c",
            "nm --defined-only fixture >symbols.txt && \
             nm -l --defined-only fixture >lines.txt && \
             readelf --debug-dump=info fixture >dwarf.txt",
        ],
    )?;
    let data = read_bytes(&work.join(PROGRAM))?;
    let symbols = parse_nm(&read_text(&work, "symbols.txt")?);
    let lines = parse_nm(&read_text(&work, "lines.txt")?);
    let owned: Vec<&NmSymbol> = match spec.language {
        "go" => owned_code(&symbols, Owner::GoPackage("main")),
        _ => owned_code(&lines, Owner::SourceFile(file)),
    };
    if owned.is_empty() {
        return Err(invalid(format!("{}: no code of the fixture", spec.fixture)));
    }
    let demangled: Vec<String> = if spec.language == "go" {
        owned.iter().map(|symbol| symbol.name.clone()).collect()
    } else {
        let mut command = vec!["c++filt"];
        command.extend(owned.iter().map(|symbol| symbol.name.as_str()));
        let output = container.exec("/work", &command)?.stdout;
        output.lines().map(normalize_demangled).collect()
    };
    if demangled.len() != owned.len() {
        return Err(invalid("the demangler did not answer every name"));
    }
    drop(container);
    // The replay is a second run in a container that has not built anything.
    let replay = observe(&start(&image, &cache, &work)?, &work)?;

    let object = Object::parse(&data, spec.fixture)?;
    let mut symbol_values = owned
        .iter()
        .zip(&demangled)
        .map(|(symbol, demangled)| {
            Ok((
                (symbol.name.clone(), symbol.address),
                Value::table([
                    ("name", Value::str(symbol.name.as_str())),
                    ("demangled", Value::str(demangled.as_str())),
                    (
                        "nm",
                        Value::table([
                            ("address", Value::Int(symbol.address.into())),
                            ("type", Value::Str(symbol.kind.to_string())),
                        ]),
                    ),
                    ("elf", elf_symbol(&object, symbol)?),
                ]),
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    symbol_values.sort_by(|left, right| left.0.cmp(&right.0));

    let dwarf = read_text(&work, "dwarf.txt")?;
    let addresses: BTreeSet<u64> = owned.iter().map(|symbol| symbol.address).collect();
    let functions = dwarf_functions(&parse_dies(&dwarf), &addresses)?
        .into_iter()
        .map(|(address, function)| {
            Value::table([
                ("address", Value::Int(address.into())),
                ("linkage_name", Value::Str(function.linkage_name)),
                ("name", Value::Str(function.name)),
                ("generic_arguments", strings(&function.generic_arguments)),
            ])
        })
        .collect();

    let Some(Value::Str(stdout)) = observation.entry("stdout")? else {
        return Err(invalid("the observation has no stdout"));
    };
    let layouts = stated_layouts(spec, &data, &dwarf, &parse_layouts(stdout)?)?;

    let archive_digests: Vec<&str> = pinned.iter().map(|a| a.sha256.as_str()).collect();
    Ok(Value::table([
        ("schema", Value::str(SCHEMA)),
        ("language", Value::str(spec.language)),
        ("platform", Value::str(PLATFORM)),
        ("image", Value::str(image.as_str())),
        (
            "toolchain",
            Value::table([
                ("id", Value::str(toolchain.id.as_str())),
                ("family", Value::str(toolchain.family.as_str())),
                ("version", Value::str(toolchain.version.as_str())),
                ("version_line", Value::Str(version)),
                ("archives", strings(&archive_digests)),
            ]),
        ),
        ("fixture", Value::str(spec.fixture)),
        ("fixture_sha256", Value::Str(sha256_hex(&source))),
        ("command", strings(spec.build)),
        ("binary_sha256", Value::Str(sha256_hex(&data))),
        ("observation", observation),
        ("replay", replay),
        (
            "symbols",
            Value::List(symbol_values.into_iter().map(|(_, value)| value).collect()),
        ),
        ("functions", Value::List(functions)),
        ("layouts", Value::List(layouts)),
    ]))
}

/// Captures the packs of `request` and writes or compares their files.
pub fn run(root: &Path, request: &Request, report: &mut dyn FnMut(&str)) -> Result<()> {
    let pins = Pins::load(root)?;
    for language in &request.languages {
        if !PACKS.iter().any(|spec| spec.language == language) {
            return Err(invalid(format!("no pack is called {language}")));
        }
    }
    let mut different = 0;
    for spec in PACKS {
        if !request.languages.is_empty()
            && !request.languages.iter().any(|name| name == spec.language)
        {
            continue;
        }
        let bytes = indented(&capture(root, &pins, spec)?)? + "\n";
        let relative = spec.capture_path();
        let path = root.join(&relative);
        if !request.check {
            fs::write(&path, bytes).map_err(|error| Error::os(&error, &path))?;
            report(&format!("captured {relative}"));
        } else if read_bytes(&path).is_ok_and(|committed| committed == bytes.as_bytes()) {
            report(&format!("unchanged {relative}"));
        } else {
            report(&format!("DIFFERENT {relative}"));
            different += 1;
        }
    }
    if different == 0 {
        Ok(())
    } else {
        Err(invalid(format!(
            "{different} capture(s) differ from what the pinned toolchains give"
        )))
    }
}
