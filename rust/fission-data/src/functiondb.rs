//! FunctionDB: the functions of the compiled library objects with their code
//! digests, relocations and source lines, written as JSONL, FPK1 and
//! statistics.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use regex::Regex;

use crate::compile::{self, Compiled, Plan};
use crate::container::{Invocation, Mount, Toolchain};
use crate::elf::{Object, Relocation};
use crate::error::{Error, Result};
use crate::fpk::{pack_records, sha256_hex};
use crate::json::{canonical, indented};
use crate::repr::repr_str;
use crate::text::{file_name, join, load_toml, read_bytes, split_lines};
use crate::value::{repr_tuple, Key, Value};

const FPK_KIND: u16 = 20;
/// The symbol type of a function.
const STT_FUNC: u8 = 2;
/// A section that holds bytes, and may hold code.
const SHT_PROGBITS: u32 = 1;
/// The section flag of executable code.
const SHF_EXECINSTR: u64 = 4;
const PLATFORM: &str = "linux-x86_64";
const STATS_NAME: &str = "functions.stats.json";

/// The bytes that an x86-64 relocation of type `kind` patches, or `None` for
/// a type this extractor does not know. `R_X86_64_NONE` patches nothing.
pub(crate) fn relocation_width(kind: u32) -> Option<u64> {
    match kind {
        0 => Some(0), // R_X86_64_NONE
        1 | 5 | 6 | 7 | 8 | 16 | 17 | 18 | 24 | 25 | 27 | 28 | 29 | 30 | 31 | 33 | 36 | 37 => {
            Some(8)
        }
        12 | 13 => Some(2), // R_X86_64_16, R_X86_64_PC16
        14 | 15 => Some(1), // R_X86_64_8, R_X86_64_PC8
        2 | 3 | 4 | 9 | 10 | 11 | 19 | 20 | 21 | 22 | 23 | 26 | 32 | 34 | 35 | 41 | 42 | 43
        | 44 | 45 | 50 => Some(4),
        _ => None,
    }
}

/// A relocation of a function, relative to its start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fixup {
    pub offset: u64,
    pub kind: u32,
    pub width: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Function {
    pub name: String,
    pub binding: String,
    /// The section index that holds the code.
    pub section: usize,
    /// Offset in that section.
    pub address: u64,
    pub size: u64,
    pub code_sha256: String,
    /// The digest with the relocated bytes zeroed.
    pub normalized_code_sha256: String,
    pub normalized_code_sample: String,
    pub relocations: Vec<Fixup>,
}

/// A function symbol that is not emitted, and why.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Omission {
    pub object: String,
    pub symbol: String,
    pub reason: &'static str,
}

/// What was collected from one object.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stats {
    pub object: String,
    pub text_bytes: u64,
    pub function_symbols_total: u64,
    pub named_function_symbols: u64,
    pub unnamed_function_symbols: u64,
    pub functions_emitted: u64,
    pub functions_global: u64,
    pub functions_local: u64,
    pub functions_weak: u64,
    pub skipped_non_text: u64,
    pub skipped_zero_size: u64,
    pub covered_bytes: u64,
    pub relocations_total: u64,
    pub relocations_in_functions: u64,
    pub omissions: Vec<Omission>,
}

/// Eight bytes of `code` outside the `(start, end)` ranges, as hex.
///
/// They are evenly spaced over the bytes that no relocation covers, so a
/// linked copy of the function has the same ones. A lookup compares them
/// before it hashes the whole function (docs/FPK3_SPEC.md, section 10.2).
pub fn normalized_code_sample(code: &[u8], relocated: &[(u64, u64)]) -> String {
    let at = |offset: u64| usize::try_from(offset).map_or(code.len(), |o| o.min(code.len()));
    let mut ranges = relocated.to_vec();
    ranges.sort_unstable();
    let mut kept = Vec::new();
    let mut position = 0;
    for (start, end) in ranges {
        kept.extend_from_slice(&code[at(position)..at(start.max(position))]);
        position = position.max(end);
    }
    kept.extend_from_slice(&code[at(position)..]);
    if kept.len() > 8 {
        kept = (0..8)
            .map(|index| kept[(2 * index + 1) * kept.len() / 16])
            .collect();
    }
    kept.resize(8, 0);
    kept.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The functions of all executable sections in one object, in symbol table
/// order, and the statistics of the object.
pub fn extract(data: &[u8], object_name: &str) -> Result<(Vec<Function>, Stats)> {
    let object = Object::parse(data, object_name)?;
    let mut stats = Stats {
        object: object_name.to_owned(),
        ..Stats::default()
    };
    let executable: Vec<usize> = object
        .sections()
        .iter()
        .enumerate()
        .filter(|(_, section)| section.kind == SHT_PROGBITS && section.flags & SHF_EXECINSTR != 0)
        .map(|(index, _)| index)
        .collect();
    if executable.is_empty() {
        return Ok((Vec::new(), stats));
    }
    let symbols = object.symbols()?;
    struct Code<'a> {
        contents: &'a [u8],
        relocations: Vec<Relocation>,
    }
    let mut code_sections: HashMap<usize, Code<'_>> = HashMap::new();
    for index in executable {
        let section = &object.sections()[index];
        let contents = object.contents(section);
        stats.text_bytes += contents.len() as u64;
        let mut relocations = object.relocations(index)?;
        for relocation in &relocations {
            if relocation_width(relocation.kind).is_none() {
                return Err(Error::value(format!(
                    "{object_name}: unknown relocation type {}",
                    relocation.kind
                )));
            }
        }
        stats.relocations_total += relocations.len() as u64;
        // Stable: relocations of one offset stay in table order.
        relocations.sort_by_key(|relocation| relocation.offset);
        code_sections.insert(
            index,
            Code {
                contents,
                relocations,
            },
        );
    }

    let mut functions = Vec::new();
    for symbol in symbols.into_iter().filter(|symbol| symbol.kind == STT_FUNC) {
        stats.function_symbols_total += 1;
        let omitted = |symbol: &str, reason| Omission {
            object: object_name.to_owned(),
            symbol: symbol.to_owned(),
            reason,
        };
        if symbol.name.is_empty() {
            stats.unnamed_function_symbols += 1;
            stats.omissions.push(omitted("", "unnamed"));
            continue;
        }
        stats.named_function_symbols += 1;
        let section_index = usize::from(symbol.section);
        let Some(section) = code_sections.get(&section_index) else {
            stats.skipped_non_text += 1;
            stats.omissions.push(omitted(&symbol.name, "non_text"));
            continue;
        };
        if symbol.size == 0 {
            stats.skipped_zero_size += 1;
            stats.omissions.push(omitted(&symbol.name, "zero_size"));
            continue;
        }
        let (start, size) = (symbol.value, symbol.size);
        let section_name = &object.sections()[section_index].name;
        let code = usize::try_from(start)
            .ok()
            .zip(usize::try_from(size).ok())
            .and_then(|(start, size)| section.contents.get(start..start.checked_add(size)?))
            .ok_or_else(|| {
                Error::value(format!(
                    "{object_name}:{} extends past {section_name}",
                    symbol.name
                ))
            })?;
        let end = start.checked_add(size).ok_or_else(|| {
            Error::value(format!(
                "{object_name}:{} extends past {section_name}",
                symbol.name
            ))
        })?;
        let first = section
            .relocations
            .partition_point(|relocation| relocation.offset < start);
        let mut normalized = code.to_vec();
        let mut relocated = Vec::new();
        let mut fixups = Vec::new();
        for relocation in section.relocations[first..]
            .iter()
            .take_while(|relocation| relocation.offset < end)
        {
            let width = relocation_width(relocation.kind).expect("validated above");
            if width == 0 {
                continue;
            }
            let offset = relocation.offset - start;
            let mask_end = (offset + width).min(size);
            normalized[offset as usize..mask_end as usize].fill(0);
            relocated.push((offset, mask_end));
            fixups.push(Fixup {
                offset,
                kind: relocation.kind,
                width,
            });
        }
        let binding = match symbol.binding {
            0 => {
                stats.functions_local += 1;
                "local".to_owned()
            }
            1 => {
                stats.functions_global += 1;
                "global".to_owned()
            }
            2 => {
                stats.functions_weak += 1;
                "weak".to_owned()
            }
            other => format!("unknown-{other}"),
        };
        stats.functions_emitted += 1;
        stats.covered_bytes += size;
        stats.relocations_in_functions += fixups.len() as u64;
        functions.push(Function {
            name: symbol.name,
            binding,
            section: section_index,
            address: start,
            size,
            code_sha256: sha256_hex(code),
            normalized_code_sha256: sha256_hex(&normalized),
            normalized_code_sample: normalized_code_sample(code, &relocated),
            relocations: fixups,
        });
    }
    stats.omissions.sort();
    Ok((functions, stats))
}

/// The source file and line of each function, by address, from the output of
/// `addr2line -f` for the functions in order. Paths below the source tree are
/// relative to it; others are reduced to the file name.
pub fn resolve_sources(
    output: &str,
    object_path: &str,
    functions: &[Function],
    source_directory: &str,
) -> Result<HashMap<u64, (String, u64)>> {
    let lines = split_lines(output);
    if lines.len() != 2 * functions.len() {
        return Err(Error::value(format!(
            "addr2line returned {} lines for {} functions",
            lines.len(),
            functions.len()
        )));
    }
    let pattern = Regex::new(r"^(.*):(\d+)(?:\s+\(discriminator\s+\d+\))?$")
        .expect("the location pattern compiles");
    let below = format!("{source_directory}/");
    let mut resolved = HashMap::new();
    for (function, location) in functions.iter().zip(lines.iter().skip(1).step_by(2)) {
        let parsed = pattern
            .captures(location)
            .and_then(|found| Some((found.get(1)?.as_str(), found.get(2)?.as_str().parse().ok()?)));
        let Some((path, line)) = parsed else {
            return Err(Error::value(format!(
                "{object_path}:{}: cannot parse addr2line output {}",
                function.name,
                repr_str(location)
            )));
        };
        let file = path.strip_prefix(&below).unwrap_or_else(|| file_name(path));
        resolved.insert(function.address, (file.to_owned(), line));
    }
    Ok(resolved)
}

/// The source file and line of each function, when `addr2line` gives one;
/// `None` when the object or address has no line information.
fn parse_optional_sources(
    output: &str,
    object_path: &str,
    functions: &[&Function],
    source_directory: &str,
) -> Result<Vec<Option<(String, u64)>>> {
    let lines = split_lines(output);
    if lines.len() != 2 * functions.len() {
        return Err(Error::value(format!(
            "addr2line returned {} lines for {} functions",
            lines.len(),
            functions.len()
        )));
    }
    let pattern = Regex::new(r"^(.*):(\d+)(?:\s+\(discriminator\s+\d+\))?$")
        .expect("the location pattern compiles");
    let below = format!("{source_directory}/");
    let mut resolved = Vec::with_capacity(functions.len());
    for (function, location) in functions.iter().zip(lines.iter().skip(1).step_by(2)) {
        let parsed = pattern
            .captures(location)
            .and_then(|found| Some((found.get(1)?.as_str(), found.get(2)?.as_str().parse().ok()?)));
        let Some((path, line)) = parsed else {
            return Err(Error::value(format!(
                "{object_path}:{}: cannot parse addr2line output {}",
                function.name,
                repr_str(location)
            )));
        };
        if path == "??" || line == 0 {
            resolved.push(None);
            continue;
        }
        let file = path.strip_prefix(&below).unwrap_or_else(|| file_name(path));
        resolved.push(Some((file.to_owned(), line)));
    }
    Ok(resolved)
}

/// Resolves the source of each function of one object, skipping `addr2line`
/// when the object has no DWARF line table. Functions in sections other than
/// `.text` are looked up section-relative.
fn function_sources(
    data: &[u8],
    object_name: &str,
    functions: &[Function],
    compiled: &Compiled,
    tools: &dyn Toolchain,
    mounts: &[Mount<'_>],
) -> Result<Vec<Option<(String, u64)>>> {
    let object = Object::parse(data, object_name)?;
    let has_line_info = object.sections().iter().any(|section| {
        section.name == ".debug_line"
            || section.name == ".zdebug_line"
            || section.name.starts_with(".debug_line.")
            || section.name.starts_with(".zdebug_line.")
    });
    if !has_line_info {
        return Ok(vec![None; functions.len()]);
    }
    let object_path = format!("{}/{object_name}", compiled.source_directory);
    let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (index, function) in functions.iter().enumerate() {
        groups.entry(function.section).or_default().push(index);
    }
    let plain_text = groups.len() == 1
        && groups
            .keys()
            .next()
            .and_then(|index| object.sections().get(*index))
            .is_some_and(|section| section.name == ".text");
    let mut sources = vec![None; functions.len()];
    for (section_index, indices) in groups {
        let section = object.sections().get(section_index).ok_or_else(|| {
            Error::value(format!("{object_name}: missing section {section_index}"))
        })?;
        let group: Vec<&Function> = indices.iter().map(|&index| &functions[index]).collect();
        let addresses: Vec<String> = group
            .iter()
            .map(|function| format!("0x{:x}", function.address))
            .collect();
        let mut command: Vec<&str> = vec!["addr2line"];
        if !plain_text {
            command.extend(["-j", &section.name]);
        }
        command.extend(["-f", "-e", &object_path]);
        command.extend(addresses.iter().map(String::as_str));
        let output = tools.run(&Invocation {
            mounts,
            cwd: &compiled.source_directory,
            env: &[],
            command: &command,
        })?;
        let resolved =
            parse_optional_sources(&output, &object_path, &group, &compiled.source_directory)?;
        for (position, source) in indices.into_iter().zip(resolved) {
            sources[position] = source;
        }
    }
    Ok(sources)
}

fn count(value: u64) -> Value {
    Value::Int(i128::from(value))
}

fn build_record(
    spec: &Value,
    license: &Value,
    object_name: &str,
    function: &Function,
    source: Option<&(String, u64)>,
) -> Result<Value> {
    let platform = spec.at("platform")?;
    if platform.as_str().ok() != Some(PLATFORM) {
        return Err(Error::value(format!(
            "unsupported platform {}",
            platform.repr()
        )));
    }
    let function_id = format!(
        "function:{}:{}:{platform}:{object_name}:{}",
        spec.at("library")?,
        spec.at("library_version")?,
        function.name
    );
    let fixups = function
        .relocations
        .iter()
        .map(|fixup| {
            Value::table([
                ("offset", count(fixup.offset)),
                ("type", count(u64::from(fixup.kind))),
                ("width", count(fixup.width)),
            ])
        })
        .collect();
    let mut record = Value::table([
        ("schema_version", Value::Int(1)),
        ("dataset", spec.at("id")?.clone()),
        ("function_id", Value::Str(function_id)),
        (
            "library",
            Value::table([
                ("name", spec.at("library")?.clone()),
                ("version", spec.at("library_version")?.clone()),
                ("license", license.clone()),
            ]),
        ),
        (
            "target",
            Value::table([
                ("architecture", Value::str("x86_64")),
                ("os", Value::str("linux")),
                ("abi", Value::str("sysv")),
                ("endianness", Value::str("little")),
                ("pointer_bits", Value::Int(64)),
            ]),
        ),
        (
            "build",
            Value::table([
                ("compiler", spec.at("compiler")?.clone()),
                ("compiler_version", spec.at("compiler_version")?.clone()),
                ("optimization", spec.at("optimization")?.clone()),
                ("flags", Value::List(spec.at("flags")?.items()?)),
            ]),
        ),
        ("object", Value::str(object_name)),
        ("symbol", Value::str(&function.name)),
        ("binding", Value::str(&function.binding)),
        ("address", count(function.address)),
        ("size", count(function.size)),
        ("code_sha256", Value::str(&function.code_sha256)),
        (
            "normalized_code_sha256",
            Value::str(&function.normalized_code_sha256),
        ),
        (
            "normalized_code_sample",
            Value::str(&function.normalized_code_sample),
        ),
        ("relocation_count", count(function.relocations.len() as u64)),
        ("relocations", Value::List(fixups)),
    ]);
    if let Some(source) = source {
        if let Value::Dict(fields) = &mut record {
            fields.insert(
                "source".to_owned(),
                Value::table([("file", Value::str(&source.0)), ("line", count(source.1))]),
            );
        }
    }
    Ok(record)
}

/// The statistics file of a dataset.
fn dataset_stats(spec: &Value, objects: &[Stats], emitted: usize) -> Result<Value> {
    let total = |field: fn(&Stats) -> u64| count(objects.iter().map(field).sum());
    let mut omissions: Vec<&Omission> = objects.iter().flat_map(|o| &o.omissions).collect();
    omissions.sort();
    let omissions = omissions
        .into_iter()
        .map(|omission| {
            Value::table([
                ("object", Value::str(&omission.object)),
                ("symbol", Value::str(&omission.symbol)),
                ("reason", Value::str(omission.reason)),
            ])
        })
        .collect();
    let mut by_name: Vec<&Stats> = objects.iter().collect();
    by_name.sort_by(|a, b| a.object.cmp(&b.object));
    let by_object = by_name
        .into_iter()
        .map(|item| {
            Value::table([
                ("object", Value::str(&item.object)),
                ("text_bytes", count(item.text_bytes)),
                ("covered_bytes", count(item.covered_bytes)),
                ("function_symbols_total", count(item.function_symbols_total)),
                ("functions_emitted", count(item.functions_emitted)),
                ("skipped_non_text", count(item.skipped_non_text)),
                ("skipped_zero_size", count(item.skipped_zero_size)),
                ("relocations_total", count(item.relocations_total)),
                (
                    "relocations_in_functions",
                    count(item.relocations_in_functions),
                ),
            ])
        })
        .collect();
    Ok(Value::table([
        ("schema_version", Value::Int(1)),
        ("dataset", spec.at("id")?.clone()),
        ("objects_total", count(objects.len() as u64)),
        (
            "objects_with_functions",
            count(objects.iter().filter(|o| o.functions_emitted > 0).count() as u64),
        ),
        ("text_bytes", total(|o| o.text_bytes)),
        ("covered_bytes", total(|o| o.covered_bytes)),
        (
            "function_symbols_total",
            total(|o| o.function_symbols_total),
        ),
        (
            "named_function_symbols",
            total(|o| o.named_function_symbols),
        ),
        (
            "unnamed_function_symbols",
            total(|o| o.unnamed_function_symbols),
        ),
        ("functions_emitted", count(emitted as u64)),
        ("functions_global", total(|o| o.functions_global)),
        ("functions_local", total(|o| o.functions_local)),
        ("functions_weak", total(|o| o.functions_weak)),
        ("skipped_non_text", total(|o| o.skipped_non_text)),
        ("skipped_zero_size", total(|o| o.skipped_zero_size)),
        ("relocations_total", total(|o| o.relocations_total)),
        (
            "relocations_in_functions",
            total(|o| o.relocations_in_functions),
        ),
        ("omissions", Value::List(omissions)),
        ("by_object", Value::List(by_object)),
    ]))
}

fn write(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| Error::os(&error, parent))?;
    }
    std::fs::write(path, data).map_err(|error| Error::os(&error, path))
}

/// Extracts the dataset of one build from its objects and writes its files
/// below `out_root`; returns the summary line.
fn build_dataset(
    spec: &Value,
    license: &Value,
    compiled: &Compiled,
    out_root: &Path,
    tools: &dyn Toolchain,
) -> Result<String> {
    let mounts = [Mount {
        host: &compiled.host_directory,
        container: &compiled.source_directory,
        read_only: true,
    }];
    let mut records = Vec::new();
    let mut objects = Vec::new();
    for member in &compiled.objects {
        let name = member.name.as_str();
        let data = read_bytes(&compiled.host_directory.join(name))?;
        let (functions, stats) = extract(&data, name)?;
        objects.push(stats);
        if functions.is_empty() {
            continue;
        }
        let sources = function_sources(&data, name, &functions, compiled, tools, &mounts)?;
        for (function, source) in functions.iter().zip(&sources) {
            let record = build_record(spec, license, name, function, source.as_ref())?;
            records.push((
                (function.name.clone(), name.to_owned(), function.address),
                record,
            ));
        }
    }

    records.sort_by(|a, b| a.0.cmp(&b.0));
    let id = spec.at("id")?;
    let mut seen = BTreeSet::new();
    for ((symbol, object, _), _) in &records {
        if !seen.insert((object, symbol)) {
            return Err(Error::value(format!(
                "{id}: duplicate function {}",
                repr_tuple(&[&Value::str(object), &Value::str(symbol)])
            )));
        }
    }

    let lines = records
        .iter()
        .map(|(_, record)| canonical(record))
        .collect::<Result<Vec<_>>>()?;
    let jsonl: String = lines.iter().flat_map(|line| [line, "\n"]).collect();
    let jsonl_path = join(out_root, spec.at("jsonl")?.as_str()?);
    write(&jsonl_path, jsonl.as_bytes())?;

    let rows: Vec<String> = records
        .iter()
        .zip(&lines)
        .map(|(((symbol, _, _), _), line)| format!("{symbol}|{line}"))
        .collect();
    let fpk = pack_records(&rows, FPK_KIND);
    write(&join(out_root, spec.at("fpk")?.as_str()?), &fpk)?;

    let stats = dataset_stats(spec, &objects, records.len())?;
    write(
        &jsonl_path.with_file_name(STATS_NAME),
        (indented(&stats)? + "\n").as_bytes(),
    )?;
    Ok(format!(
        "{id}: {} functions, jsonl={} bytes, fpk={} bytes, skipped_non_text={}, \
         skipped_zero_size={}",
        records.len(),
        jsonl.len(),
        fpk.len(),
        stats.at("skipped_non_text")?,
        stats.at("skipped_zero_size")?,
    ))
}

/// Compiles and extracts every function build of the plan below `out_root`,
/// reporting one line for each.
pub fn build(
    root: &Path,
    plan: &Plan,
    inputs: &Path,
    out_root: &Path,
    tools: &dyn Toolchain,
    report: &mut dyn FnMut(&str),
) -> Result<()> {
    let provenance = load_toml(&root.join("catalog/provenance.toml"))?;
    let mut licenses: HashMap<Key, Value> = HashMap::new();
    for record in provenance.at("provenance")?.items()? {
        licenses.insert(record.at("id")?.key()?, record);
    }
    if plan.builds.is_empty() {
        report("no [[function_build]] entries in catalog/sources.toml");
        return Ok(());
    }
    for (spec, source) in &plan.builds {
        let id = spec.at("source")?;
        let license = licenses
            .get(&id.key()?)
            .ok_or_else(|| Error::missing(id))?
            .at("license")?;
        let work = tempfile::tempdir().map_err(|error| Error::os(&error, &std::env::temp_dir()))?;
        let compiled = compile::compile(spec, source, inputs, work.path(), tools)?;
        report(&build_dataset(spec, license, &compiled, out_root, tools)?);
    }
    Ok(())
}
