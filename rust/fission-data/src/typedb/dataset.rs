//! The records of each object, merged into one dataset and written as JSONL,
//! FPK1 and statistics.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use crate::compile::{self, Compiled, Plan};
use crate::container::{Invocation, Mount, Toolchain};
use crate::error::{Error, Result};
use crate::fpk::pack_records;
use crate::json::{canonical, indented, parse};
use crate::text::{join, load_toml, read_text, split_lines};
use crate::typedb::dies::{parse_dies, parse_file_table, Die};
use crate::typedb::render::{aggregate_kind, Unit};
use crate::typedb::{compute_hashes, TYPE_FPK_KIND};
use crate::value::{repr_list, Key, Value};

const PLATFORM: &str = "linux-x86_64";
const STATS_NAME: &str = "types.stats.json";

/// What was read from one object.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ObjectStats {
    pub object: String,
    pub named_types_total: u64,
    pub named_types_emitted: u64,
    pub skipped_anonymous: u64,
    pub skipped_external_file: u64,
    pub skipped_missing_source: u64,
    pub skipped_forward_declaration: u64,
    pub skipped_non_library_subprogram: u64,
    pub unresolved_type_refs: u64,
}

/// The counters of an [`ObjectStats`] by the name the statistics file uses.
type Counter = (&'static str, fn(&ObjectStats) -> u64);

const SKIPPED: [Counter; 5] = [
    ("skipped_anonymous", |stats| stats.skipped_anonymous),
    ("skipped_external_file", |stats| stats.skipped_external_file),
    ("skipped_missing_source", |stats| {
        stats.skipped_missing_source
    }),
    ("skipped_forward_declaration", |stats| {
        stats.skipped_forward_declaration
    }),
    ("skipped_non_library_subprogram", |stats| {
        stats.skipped_non_library_subprogram
    }),
];

/// What a record states about its type.
#[derive(Default)]
struct Type {
    size: i128,
    alignment: i128,
    alignment_source: &'static str,
    fields: Vec<Value>,
    enumerators: Vec<Value>,
    underlying: Option<(String, String)>,
    result: Option<(String, String)>,
    parameters: Vec<Value>,
    variadic: bool,
    associated_function_ids: Vec<String>,
}

/// The parts of the records that every type of one object shares.
struct Object<'a> {
    name: &'a str,
    spec: &'a Value,
    license: &'a Value,
    files: &'a HashMap<i128, String>,
    library_files: &'a BTreeSet<String>,
}

fn strings<'a>(items: impl IntoIterator<Item = &'a String>) -> Value {
    Value::List(items.into_iter().map(Value::str).collect())
}

fn count(value: u64) -> Value {
    Value::Int(i128::from(value))
}

/// Why a named type or function is left out.
enum Skip {
    MissingSource,
    ExternalFile,
}

impl<'a> Object<'a> {
    /// The library file and line that declare an entry.
    fn source(&self, die: &Die) -> Result<std::result::Result<(&'a str, i128), Skip>> {
        let file = die.integer("DW_AT_decl_file")?;
        let line = die.integer("DW_AT_decl_line")?;
        let found = file
            .zip(line)
            .and_then(|(file, line)| Some((self.files.get(&file)?, line)));
        Ok(match found {
            None => Err(Skip::MissingSource),
            Some((file, _)) if !self.library_files.contains(file) => Err(Skip::ExternalFile),
            Some((file, line)) => Ok((file.as_str(), line)),
        })
    }

    fn record(
        &self,
        kind: &str,
        name: &str,
        source: (&str, i128),
        described: Type,
    ) -> Result<Value> {
        let spec = self.spec;
        let library = spec.at("library")?;
        let version = spec.at("library_version")?;
        let type_id = format!(
            "type:{library}:{version}:{}:{kind}:{name}",
            spec.at("platform")?
        );
        let text = |value: Option<String>| value.map_or(Value::None, Value::Str);
        let (underlying, underlying_canonical) = described.underlying.unzip();
        let (result, result_canonical) = described.result.unzip();
        let mut record = Value::table([
            ("schema_version", Value::Int(1)),
            ("dataset", spec.at("id")?.clone()),
            ("type_id", Value::Str(type_id)),
            (
                "library",
                Value::table([
                    ("name", library.clone()),
                    ("version", version.clone()),
                    ("license", self.license.clone()),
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
            ("kind", Value::str(kind)),
            ("qualified_name", Value::str(name)),
            (
                "layout",
                Value::table([
                    ("size", Value::Int(described.size)),
                    ("alignment", Value::Int(described.alignment)),
                    ("alignment_source", Value::str(described.alignment_source)),
                ]),
            ),
            ("fields", Value::List(described.fields)),
            ("enumerators", Value::List(described.enumerators)),
            ("underlying_type", text(underlying)),
            ("underlying_type_canonical", text(underlying_canonical)),
            ("return_type", text(result)),
            ("return_type_canonical", text(result_canonical)),
            ("parameters", Value::List(described.parameters)),
            ("variadic", Value::Bool(described.variadic)),
            (
                "associated_function_ids",
                strings(&described.associated_function_ids),
            ),
            ("objects", Value::List(vec![Value::str(self.name)])),
            (
                "source",
                Value::table([
                    ("file", Value::str(source.0)),
                    ("line", Value::Int(source.1)),
                ]),
            ),
        ]);
        let (structural, layout) = compute_hashes(&record)?;
        let entries = record.as_map_mut()?;
        entries.insert("structural_sha256".to_owned(), Value::Str(structural));
        entries.insert("layout_sha256".to_owned(), Value::Str(layout));
        Ok(record)
    }
}

/// The enumerators of an enumeration, by value and then name.
fn enumerators(unit: &Unit<'_>, die: &Die) -> Result<Vec<Value>> {
    let mut found = Vec::new();
    for child in unit.children(die) {
        if child.tag != "DW_TAG_enumerator" {
            continue;
        }
        let name = child.string("DW_AT_name");
        if let Some(value) = child.integer("DW_AT_const_value")? {
            if !name.is_empty() {
                found.push((value, name.to_owned()));
            }
        }
    }
    found.sort();
    Ok(found
        .into_iter()
        .map(|(value, name)| {
            Value::table([("name", Value::Str(name)), ("value", Value::Int(value))])
        })
        .collect())
}

fn members(unit: &mut Unit<'_>, die: &Die) -> Result<Vec<Value>> {
    let mut fields = Vec::new();
    for child in unit.children(die) {
        if child.tag != "DW_TAG_member" {
            continue;
        }
        let target = child.reference("DW_AT_type");
        let spelled = unit.spelling(target)?;
        let size = unit.size(target)?.unwrap_or(0);
        let bit_offset = child.integer("DW_AT_data_bit_offset")?;
        let offset = child
            .integer("DW_AT_data_member_location")?
            .or_else(|| bit_offset.map(|bits| bits.div_euclid(8)))
            .unwrap_or(0);
        let mut field = Value::table([
            ("name", Value::str(child.string("DW_AT_name"))),
            ("type", Value::Str(spelled)),
            ("canonical_type", Value::Str(unit.canonical(target)?)),
            ("offset", Value::Int(offset)),
            ("size", Value::Int(size)),
        ]);
        if let Some(bit_size) = child.integer("DW_AT_bit_size")? {
            let entries = field.as_map_mut()?;
            entries.insert("bit_size".to_owned(), Value::Int(bit_size));
            if let Some(bit_offset) = bit_offset {
                entries.insert("bit_offset".to_owned(), Value::Int(bit_offset));
            }
        }
        fields.push(field);
    }
    Ok(fields)
}

/// The record of a named `struct`, `union`, `enum` or `typedef`, or `None`
/// for one that is left out, which the statistics count.
fn named_type(
    object: &Object<'_>,
    unit: &mut Unit<'_>,
    die: &Die,
    stats: &mut ObjectStats,
) -> Result<Option<Value>> {
    let name = die.string("DW_AT_name");
    if name.is_empty() {
        stats.skipped_anonymous += 1;
        return Ok(None);
    }
    stats.named_types_total += 1;
    let source = match object.source(die)? {
        Ok(source) => source,
        Err(Skip::MissingSource) => {
            stats.skipped_missing_source += 1;
            return Ok(None);
        }
        Err(Skip::ExternalFile) => {
            stats.skipped_external_file += 1;
            return Ok(None);
        }
    };
    let record = if let Some(kind) = aggregate_kind(&die.tag) {
        let Some(size) = unit.size(Some(die.offset))? else {
            stats.skipped_forward_declaration += 1;
            return Ok(None);
        };
        let (fields, enumerators) = if kind == "enum" {
            (Vec::new(), enumerators(unit, die)?)
        } else {
            (members(unit, die)?, Vec::new())
        };
        let described = Type {
            size,
            alignment: unit
                .alignment(Some(die.offset))?
                .filter(|&bytes| bytes != 0)
                .unwrap_or(1),
            alignment_source: unit.alignment_source(Some(die.offset)),
            fields,
            enumerators,
            ..Type::default()
        };
        object.record(kind, name, source, described)?
    } else {
        let target = die.reference("DW_AT_type");
        let underlying = Some((unit.spelling(target)?, unit.canonical(target)?));
        let size = unit.size(target)?.unwrap_or(0);
        let alignment = unit
            .alignment(target)?
            .filter(|&bytes| bytes != 0)
            .unwrap_or(1);
        let alignment_source = unit.alignment_source(target);
        // An enumeration without a name is only known by its typedef.
        let enumerators = match unit.entry(target) {
            Some(named)
                if named.tag == "DW_TAG_enumeration_type"
                    && named.string("DW_AT_name").is_empty() =>
            {
                enumerators(unit, named)?
            }
            _ => Vec::new(),
        };
        let described = Type {
            size,
            alignment,
            alignment_source,
            enumerators,
            underlying,
            ..Type::default()
        };
        object.record("typedef", name, source, described)?
    };
    stats.named_types_emitted += 1;
    stats.unresolved_type_refs += unit.unresolved.len() as u64;
    unit.unresolved.clear();
    Ok(Some(record))
}

/// The record of a function definition that FunctionDB has. A declaration is
/// repeated by every object that includes it and lacks the parameter names.
fn prototype(
    object: &Object<'_>,
    unit: &mut Unit<'_>,
    die: &Die,
    function_ids: &HashMap<String, Vec<String>>,
    stats: &mut ObjectStats,
) -> Result<Option<Value>> {
    let name = die.string("DW_AT_name");
    if die.has("DW_AT_declaration") || name.is_empty() {
        return Ok(None);
    }
    let Some(ids) = function_ids.get(name) else {
        stats.skipped_non_library_subprogram += 1;
        return Ok(None);
    };
    let source = match object.source(die)? {
        Ok(source) => source,
        Err(Skip::MissingSource) => {
            stats.skipped_missing_source += 1;
            return Ok(None);
        }
        Err(Skip::ExternalFile) => {
            stats.skipped_external_file += 1;
            return Ok(None);
        }
    };
    let target = die.reference("DW_AT_type");
    let result = Some((unit.spelling(target)?, unit.canonical(target)?));
    let parameters = unit
        .parameters(die)?
        .into_iter()
        .map(|parameter| {
            Value::table([
                ("name", Value::Str(parameter.name)),
                ("type", Value::Str(parameter.spelling)),
                ("canonical_type", Value::Str(parameter.canonical)),
            ])
        })
        .collect();
    let mut associated_function_ids = ids.clone();
    associated_function_ids.sort();
    let described = Type {
        alignment_source: "none",
        result,
        parameters,
        variadic: unit.variadic(die),
        associated_function_ids,
        ..Type::default()
    };
    object
        .record("prototype", name, source, described)
        .map(Some)
}

/// The records and statistics of one object, from its `readelf` output:
/// `info` is the dump of `.debug_info` and `files` its file table. In each
/// compilation unit the types come first, then the prototypes of the functions
/// in `function_ids`.
pub fn extract_object(
    info: &str,
    files: &HashMap<i128, String>,
    object_name: &str,
    spec: &Value,
    license: &Value,
    library_files: &BTreeSet<String>,
    function_ids: &HashMap<String, Vec<String>>,
) -> Result<(Vec<Value>, ObjectStats)> {
    let object = Object {
        name: object_name,
        spec,
        license,
        files,
        library_files,
    };
    let pointer_bytes = if spec.at("platform")?.as_str().ok() == Some(PLATFORM) {
        8
    } else {
        4
    };
    let mut records = Vec::new();
    let mut stats = ObjectStats {
        object: object_name.to_owned(),
        ..ObjectStats::default()
    };
    for dies in parse_dies(info) {
        let mut unit = Unit::new(&dies, pointer_bytes)?;
        for die in &dies {
            if aggregate_kind(&die.tag).is_some() || die.tag == "DW_TAG_typedef" {
                records.extend(named_type(&object, &mut unit, die, &mut stats)?);
            }
        }
        for die in &dies {
            if die.tag == "DW_TAG_subprogram" {
                records.extend(prototype(
                    &object,
                    &mut unit,
                    die,
                    function_ids,
                    &mut stats,
                )?);
            }
        }
    }
    Ok((records, stats))
}

/// The strings of the lists under `key` of both records, sorted and unique.
fn union(first: &Value, second: &Value, key: &str) -> Result<Value> {
    let mut all = BTreeSet::new();
    for record in [first, second] {
        for item in record.at(key)?.items()? {
            all.insert(item.as_str()?.to_owned());
        }
    }
    Ok(strings(&all))
}

/// One record for each type id, sorted by it, and the number of repeats. The
/// records of a type must agree; one without a layout, from a declaration,
/// gives way to one that has it.
pub fn merge_records(records: Vec<Value>) -> Result<(Vec<Value>, u64)> {
    let mut merged: BTreeMap<String, Value> = BTreeMap::new();
    let mut duplicates = 0;
    for record in records {
        let type_id = record.at("type_id")?.as_str()?.to_owned();
        let Some(existing) = merged.get_mut(&type_id) else {
            merged.insert(type_id, record);
            continue;
        };
        let conflict = |what: &str, existing: &Value| -> Result<Error> {
            Ok(Error::value(format!(
                "conflicting {what} for {type_id} in {} vs {}",
                repr_list(&existing.at("objects")?.items()?),
                repr_list(&record.at("objects")?.items()?),
            )))
        };
        if existing.at("structural_sha256")? != record.at("structural_sha256")? {
            return Err(conflict("definitions", existing)?);
        }
        let same_layout = existing.at("layout_sha256")? == record.at("layout_sha256")?;
        let zero = Value::Int(0);
        let existing_size = existing.at("layout")?.at("size")?;
        let new_size = record.at("layout")?.at("size")?;
        if !same_layout && existing_size.gt(&zero)? && new_size.gt(&zero)? {
            return Err(conflict("layout", existing)?);
        }
        duplicates += 1;
        let objects = union(existing, &record, "objects")?;
        let functions = union(existing, &record, "associated_function_ids")?;
        if !same_layout && *existing_size == zero && new_size.gt(&zero)? {
            existing.clone_from(&record);
        }
        let entries = existing.as_map_mut()?;
        entries.insert("objects".to_owned(), objects);
        entries.insert("associated_function_ids".to_owned(), functions);
    }
    Ok((merged.into_values().collect(), duplicates))
}

/// The names of the C sources and headers at the top of the built tree.
fn library_files(directory: &Path) -> Result<BTreeSet<String>> {
    let read = |error: std::io::Error| Error::os(&error, directory);
    let mut names = BTreeSet::new();
    for entry in std::fs::read_dir(directory).map_err(read)? {
        let entry = entry.map_err(read)?;
        let path = entry.path();
        let source = path
            .extension()
            .is_some_and(|extension| extension == "c" || extension == "h");
        if source && path.is_file() {
            names.insert(entry.file_name().to_string_lossy().into_owned());
        }
    }
    Ok(names)
}

/// The FunctionDB ids of each symbol, from the dataset the build names.
fn function_ids(spec: &Value, out_root: &Path) -> Result<HashMap<String, Vec<String>>> {
    let dataset = spec.at("function_dataset")?.as_str()?;
    let dataset = dataset.strip_prefix("functions/").unwrap_or(dataset);
    let path = join(
        &join(&out_root.join("databases/functions"), dataset),
        "functions.jsonl",
    );
    if !path.is_file() {
        return Err(Error::value(format!(
            "missing FunctionDB JSONL {}; build FunctionDB first",
            path.display()
        )));
    }
    let mut ids: HashMap<String, Vec<String>> = HashMap::new();
    for line in split_lines(&read_text(&path)?) {
        let record = parse(line)?;
        ids.entry(record.at("symbol")?.as_str()?.to_owned())
            .or_default()
            .push(record.at("function_id")?.as_str()?.to_owned());
    }
    Ok(ids)
}

/// The statistics file of a dataset.
fn dataset_stats(
    spec: &Value,
    objects: &[ObjectStats],
    records: &[Value],
    duplicates: u64,
) -> Result<Value> {
    let mut by_kind: BTreeMap<&str, u64> = BTreeMap::new();
    for record in records {
        *by_kind.entry(record.at("kind")?.as_str()?).or_default() += 1;
    }
    let mut by_name: Vec<&ObjectStats> = objects.iter().collect();
    by_name.sort_by(|a, b| a.object.cmp(&b.object));
    let by_object = by_name
        .into_iter()
        .map(|stats| {
            let mut entry = Value::table([
                ("object", Value::str(&stats.object)),
                ("named_types_total", count(stats.named_types_total)),
                ("named_types_emitted", count(stats.named_types_emitted)),
                ("unresolved_type_refs", count(stats.unresolved_type_refs)),
            ]);
            let entries = entry.as_map_mut()?;
            for (name, of) in SKIPPED {
                entries.insert(name.to_owned(), count(of(stats)));
            }
            Ok(entry)
        })
        .collect::<Result<_>>()?;
    let mut totals = Value::table([
        ("schema_version", Value::Int(1)),
        ("dataset", spec.at("id")?.clone()),
        ("objects_total", count(objects.len() as u64)),
        ("types_emitted", count(records.len() as u64)),
        ("duplicates_merged", count(duplicates)),
        (
            "by_kind",
            Value::Dict(
                by_kind
                    .into_iter()
                    .map(|(kind, found)| (kind.to_owned(), count(found)))
                    .collect(),
            ),
        ),
        (
            "unresolved_type_refs",
            count(objects.iter().map(|s| s.unresolved_type_refs).sum()),
        ),
        ("by_object", Value::List(by_object)),
    ]);
    let entries = totals.as_map_mut()?;
    for (name, of) in SKIPPED {
        entries.insert(name.to_owned(), count(objects.iter().map(of).sum()));
    }
    Ok(totals)
}

fn write(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| Error::os(&error, parent))?;
    }
    std::fs::write(path, data).map_err(|error| Error::os(&error, path))
}

/// Reads the types of one build from its objects and writes its files below
/// `out_root`; returns the summary line.
fn build_dataset(
    spec: &Value,
    license: &Value,
    compiled: &Compiled,
    out_root: &Path,
    tools: &dyn Toolchain,
) -> Result<String> {
    let library_files = library_files(&compiled.host_directory)?;
    let function_ids = function_ids(spec, out_root)?;
    let mounts = [Mount {
        host: &compiled.host_directory,
        container: &compiled.source_directory,
        read_only: true,
    }];
    let readelf = |kind: &str, object: &str| {
        let dump = format!("--debug-dump={kind}");
        let path = format!("{}/{object}", compiled.source_directory);
        tools.run(&Invocation {
            mounts: &mounts,
            cwd: &compiled.source_directory,
            env: &[],
            command: &["readelf", &dump, &path],
        })
    };

    let mut records = Vec::new();
    let mut objects = Vec::new();
    for member in &compiled.objects {
        let info = readelf("info", &member.name)?;
        let files = parse_file_table(&readelf("rawline", &member.name)?);
        let (found, stats) = extract_object(
            &info,
            &files,
            &member.name,
            spec,
            license,
            &library_files,
            &function_ids,
        )?;
        records.extend(found);
        objects.push(stats);
    }
    let (records, duplicates) = merge_records(records)?;

    let lines = records.iter().map(canonical).collect::<Result<Vec<_>>>()?;
    let jsonl: String = lines.iter().flat_map(|line| [line, "\n"]).collect();
    let jsonl_path = join(out_root, spec.at("jsonl")?.as_str()?);
    write(&jsonl_path, jsonl.as_bytes())?;

    let rows = records
        .iter()
        .zip(&lines)
        .map(|(record, line)| Ok(format!("{}|{line}", record.at("type_id")?.as_str()?)))
        .collect::<Result<Vec<_>>>()?;
    let fpk = pack_records(&rows, TYPE_FPK_KIND);
    write(&join(out_root, spec.at("fpk")?.as_str()?), &fpk)?;

    let stats = dataset_stats(spec, &objects, &records, duplicates)?;
    write(
        &jsonl_path.with_file_name(STATS_NAME),
        (indented(&stats)? + "\n").as_bytes(),
    )?;
    Ok(format!(
        "{}: {} types, jsonl={} bytes, fpk={} bytes, merged_duplicates={duplicates}",
        spec.at("id")?,
        records.len(),
        jsonl.len(),
        fpk.len(),
    ))
}

/// Compiles and extracts every type build of the plan below `out_root`,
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
        report("no [[type_build]] entries in catalog/sources.toml");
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
