//! The build matrix of `catalog/matrix.toml`: which libraries are built with
//! which toolchains, for which targets and at which optimization levels.
//!
//! A cell is one library version for one toolchain, target and optimization
//! level, and a new cell is data: [`expand`] derives its builds, with their
//! ids, output paths, recipe and the pinned image that compiles them, and the
//! stages that compile, catalog and validate datasets read builds from nowhere
//! else. An excluded cell is not built, and says why.
//!
//! A matrix with a key that its schema does not know, with an input that is
//! not pinned or with a source without a verified licence is refused.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::error::{Error, Result};
use crate::pattern;
use crate::repr::repr_str;
use crate::schema::validate_document;
use crate::text::load_toml;
use crate::toolchains::{Pins, Toolchain};
use crate::value::{Map, Value};

/// The matrix file, below the repository root.
pub const MATRIX: &str = "catalog/matrix.toml";
const SOURCES: &str = "catalog/sources.toml";
const PROVENANCE: &str = "catalog/provenance.toml";
const LICENSES: &str = "catalog/licenses.toml";

/// The dataset kinds of a library. Types refer to the functions of the same
/// build.
const FUNCTIONS: &str = "functions";
const TYPES: &str = "types";

/// What a flag may refer to.
const OPTIMIZATION: &str = "{optimization}";
/// What an argument of `configure` or `make` may refer to: the flags of the
/// build, joined with spaces.
const FLAGS: &str = "{flags}";

/// One build of the matrix.
#[derive(Debug, Clone, PartialEq)]
pub struct Cell {
    pub library: String,
    pub version: String,
    pub language: String,
    /// The id of a toolchain of `toolchains/toolchains.toml`.
    pub toolchain: String,
    /// The id of a `[[target]]`.
    pub target: String,
    pub optimization: String,
    /// The datasets built from it.
    pub datasets: Vec<String>,
    name: String,
    /// What its builds share.
    fields: Map,
}

impl Cell {
    /// `library/version/platform-compiler-version/optimization`, which the
    /// ids of its builds and their directories end with.
    #[must_use]
    pub fn build_name(&self) -> String {
        self.name.clone()
    }

    fn has(&self, kind: &str) -> bool {
        self.datasets.iter().any(|dataset| dataset == kind)
    }

    fn build(&self, kind: &str) -> Option<Value> {
        if !self.has(kind) {
            return None;
        }
        let id = format!("{kind}/{}", self.name);
        let mut build = Map::new();
        build.insert("id".to_owned(), Value::str(&id));
        build.extend(self.fields.clone());
        if kind == TYPES {
            build.insert(
                "function_dataset".to_owned(),
                Value::Str(format!("{FUNCTIONS}/{}", self.name)),
            );
        }
        for extension in ["jsonl", "fpk"] {
            build.insert(
                extension.to_owned(),
                Value::Str(format!("databases/{id}/{kind}.{extension}")),
            );
        }
        Some(Value::Dict(build))
    }

    /// The function build, if the cell has one.
    #[must_use]
    pub fn function_build(&self) -> Option<Value> {
        self.build(FUNCTIONS)
    }

    /// The type build, if the cell has one.
    #[must_use]
    pub fn type_build(&self) -> Option<Value> {
        self.build(TYPES)
    }
}

/// A build that an `[[exclude]]` removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Excluded {
    pub build: String,
    pub reason: String,
}

/// The builds of a repository.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Matrix {
    pub cells: Vec<Cell>,
    pub excluded: Vec<Excluded>,
}

impl Matrix {
    /// The function builds of the cells, in the order of the matrix.
    #[must_use]
    pub fn function_builds(&self) -> Vec<Value> {
        self.cells.iter().filter_map(Cell::function_build).collect()
    }

    /// The type builds of the cells, in the order of the matrix.
    #[must_use]
    pub fn type_builds(&self) -> Vec<Value> {
        self.cells.iter().filter_map(Cell::type_build).collect()
    }
}

struct Target {
    platform: String,
    container_platform: String,
    triples: Vec<String>,
    /// What a record says of the target.
    description: Value,
}

struct Library {
    name: String,
    version: String,
    language: String,
    source: String,
    datasets: Vec<String>,
    toolchains: Vec<String>,
    targets: Vec<String>,
    optimizations: Vec<String>,
    flags: Vec<String>,
    configure: Vec<String>,
    make: Vec<String>,
    archive: String,
    unpack_exclude: Vec<String>,
}

struct Exclusion {
    library: String,
    version: Option<String>,
    toolchain: Option<String>,
    target: Option<String>,
    optimization: Option<String>,
    reason: String,
}

impl Exclusion {
    fn covers(&self, cell: &Cell) -> bool {
        let matches = |wanted: &Option<String>, found: &str| {
            wanted.as_deref().is_none_or(|wanted| wanted == found)
        };
        self.library == cell.library
            && matches(&self.version, &cell.version)
            && matches(&self.toolchain, &cell.toolchain)
            && matches(&self.target, &cell.target)
            && matches(&self.optimization, &cell.optimization)
    }
}

fn text(table: &Value, key: &str) -> Result<String> {
    Ok(table.at(key)?.as_str()?.to_owned())
}

fn optional(table: &Value, key: &str) -> Result<Option<String>> {
    table
        .entry(key)?
        .map(|value| value.as_str().map(str::to_owned))
        .transpose()
}

/// The strings of the list under `key`; none when the key is absent.
fn texts(table: &Value, key: &str) -> Result<Vec<String>> {
    table
        .items_of(key)?
        .iter()
        .map(|item| item.as_str().map(str::to_owned))
        .collect()
}

fn target(entry: &Value) -> Result<(String, Target)> {
    let mut description = Map::new();
    for key in ["architecture", "os", "abi", "endianness", "pointer_bits"] {
        description.insert(key.to_owned(), entry.at(key)?.clone());
    }
    let target = Target {
        platform: text(entry, "platform")?,
        container_platform: text(entry, "container_platform")?,
        triples: texts(entry, "triples")?,
        description: Value::Dict(description),
    };
    Ok((text(entry, "id")?, target))
}

fn library(entry: &Value) -> Result<Library> {
    Ok(Library {
        name: text(entry, "name")?,
        version: text(entry, "version")?,
        language: text(entry, "language")?,
        source: text(entry, "source")?,
        datasets: texts(entry, "datasets")?,
        toolchains: texts(entry, "toolchains")?,
        targets: texts(entry, "targets")?,
        optimizations: texts(entry, "optimizations")?,
        flags: texts(entry, "flags")?,
        configure: texts(entry, "configure")?,
        make: texts(entry, "make")?,
        archive: text(entry, "archive")?,
        unpack_exclude: texts(entry, "unpack_exclude")?,
    })
}

fn exclusion(entry: &Value) -> Result<Exclusion> {
    Ok(Exclusion {
        library: text(entry, "library")?,
        version: optional(entry, "version")?,
        toolchain: optional(entry, "toolchain")?,
        target: optional(entry, "target")?,
        optimization: optional(entry, "optimization")?,
        reason: text(entry, "reason")?,
    })
}

/// The entries of the array of tables `key` that `read` understands; the
/// others are reported.
fn entries<T>(
    document: &Value,
    key: &str,
    read: impl Fn(&Value) -> Result<T>,
    errors: &mut Vec<String>,
) -> Vec<T> {
    let found = match document.items_of(key) {
        Ok(found) => found,
        Err(error) => {
            errors.push(format!("{MATRIX}: {key}: {error}"));
            return Vec::new();
        }
    };
    found
        .iter()
        .enumerate()
        .filter_map(|(index, entry)| match read(entry) {
            Ok(read) => Some(read),
            Err(error) => {
                errors.push(format!("{MATRIX}: {key}[{index}]: {error}"));
                None
            }
        })
        .collect()
}

/// The records of one catalog by id. A catalog that cannot be read is
/// reported and has none.
fn records(
    root: &Path,
    path: &str,
    table: &str,
    errors: &mut Vec<String>,
) -> BTreeMap<String, Value> {
    let file = root.join(path);
    if !file.is_file() {
        errors.push(format!("missing {path}"));
        return BTreeMap::new();
    }
    let found = load_toml(&file).and_then(|document| document.items_of(table));
    match found {
        Ok(found) => found
            .into_iter()
            .filter_map(|record| Some((text(&record, "id").ok()?, record)))
            .collect(),
        Err(error) => {
            errors.push(format!("{path}: {error}"));
            BTreeMap::new()
        }
    }
}

struct Records {
    sources: BTreeMap<String, Value>,
    provenance: BTreeMap<String, Value>,
    licenses: BTreeMap<String, Value>,
    pins: Pins,
}

/// Whether `path` names something below the top of a tree: relative, with no
/// `.`, `..` or empty component.
fn inside(path: &str) -> bool {
    !path.contains('\\') && path.split('/').all(|part| !matches!(part, "" | "." | ".."))
}

/// Whether `value` is a string of `length` hexadecimal digits.
fn is_hex(source: &Value, key: &str, length: usize) -> bool {
    text(source, key).is_ok_and(|found| pattern::is_hex(&found, length))
}

/// A source is pinned by the digest and length of its archive and the commit
/// it was made from.
fn check_pinned(id: &str, source: &Value) -> Option<String> {
    let named = ["archive_url", "archive_root"]
        .iter()
        .all(|key| text(source, key).is_ok_and(|found| !found.is_empty()));
    let measured = matches!(source.entry("archive_bytes"), Ok(Some(Value::Int(1..))));
    let pinned =
        named && measured && is_hex(source, "archive_sha256", 64) && is_hex(source, "commit", 40);
    (!pinned).then(|| format!("source {id} is not pinned"))
}

/// What is missing for datasets of source `id` to be redistributed: a
/// verified provenance record that names a verified licence with its text.
fn check_licensed(root: &Path, id: &str, records: &Records) -> Option<String> {
    let Some(provenance) = records.provenance.get(id) else {
        return Some(format!("source {id} has no provenance record"));
    };
    if text(provenance, "status").ok().as_deref() != Some("verified") {
        return Some(format!("the provenance of source {id} is not verified"));
    }
    let license = text(provenance, "license").unwrap_or_default();
    let named = format!("licence {} of source {id}", repr_str(&license));
    let Some(record) = records.licenses.get(&license) else {
        return Some(format!("{named} is not a record of {LICENSES}"));
    };
    let spdx = text(record, "spdx").unwrap_or_default();
    if text(record, "status").ok().as_deref() != Some("verified")
        || matches!(spdx.as_str(), "" | "NOASSERTION")
    {
        return Some(format!("{named} is not verified"));
    }
    let has_text =
        text(record, "text").is_ok_and(|path| inside(&path) && root.join(path).is_file());
    (!has_text).then(|| format!("{named} has no licence text"))
}

/// The family and version of the compiler that a toolchain runs.
fn compiler_of(toolchain: &Toolchain) -> (&str, &str) {
    toolchain.compiler.as_ref().map_or(
        (toolchain.family.as_str(), toolchain.version.as_str()),
        |(family, version)| (family.as_str(), version.as_str()),
    )
}

fn compiles(family: &str, language: &str) -> bool {
    matches!(
        (family, language),
        ("gcc" | "clang", "c" | "c++") | ("rustc", "rust") | ("go", "go")
    )
}

/// What is wrong with the arguments that a recipe passes on.
fn check_recipe(library: &Library) -> Vec<String> {
    let mut errors = Vec::new();
    let leftover =
        |argument: &str, placeholder: &str| argument.replace(placeholder, "").contains(['{', '}']);
    let arguments = library.configure.iter().chain(&library.make);
    for (argument, placeholder) in library
        .flags
        .iter()
        .map(|flag| (flag, OPTIMIZATION))
        .chain(arguments.clone().map(|argument| (argument, FLAGS)))
    {
        if leftover(argument, placeholder) {
            errors.push(format!("unknown placeholder in {}", repr_str(argument)));
        }
    }
    // The records say which flags compiled the code.
    if !arguments
        .into_iter()
        .any(|argument| argument.contains(FLAGS))
    {
        errors.push(format!("neither configure nor make takes {FLAGS}"));
    }
    for path in std::iter::once(&library.archive).chain(&library.unpack_exclude) {
        if !inside(path) {
            errors.push(format!(
                "{} is not a path inside the source tree",
                repr_str(path)
            ));
        }
    }
    if library.datasets.iter().any(|dataset| dataset == TYPES)
        && !library.datasets.iter().any(|dataset| dataset == FUNCTIONS)
    {
        errors.push("types need functions".to_owned());
    }
    errors
}

/// The pinned toolchain `id` as it builds `library` for `target`, and what is
/// wrong with using it for that.
fn check_toolchain<'a>(
    pins: &'a Pins,
    id: &str,
    library: &Library,
    target_id: &str,
    target: &Target,
) -> (Option<&'a Toolchain>, Vec<String>) {
    let toolchain = match pins.toolchain(id) {
        Ok(toolchain) => toolchain,
        Err(error) => return (None, vec![error.message]),
    };
    let mut errors = Vec::new();
    let builds = toolchain
        .platform(&target.container_platform)
        .is_some_and(|platform| target.triples.contains(&platform.target));
    if !builds {
        errors.push(format!(
            "{id} does not build for target {target_id} on {}",
            target.container_platform
        ));
    }
    if !compiles(compiler_of(toolchain).0, &library.language) {
        errors.push(format!("{id} cannot compile {}", library.language));
    }
    (Some(toolchain), errors)
}

fn strings(items: &[String]) -> Value {
    Value::List(items.iter().map(Value::str).collect())
}

fn cell(
    library: &Library,
    pins: &Pins,
    toolchain: &Toolchain,
    target_id: &str,
    target: &Target,
    optimization: &str,
) -> Cell {
    let (compiler, compiler_version) = compiler_of(toolchain);
    let flags: Vec<String> = library
        .flags
        .iter()
        .map(|flag| flag.replace(OPTIMIZATION, optimization))
        .collect();
    let joined = flags.join(" ");
    let arguments = |recipe: &[String]| {
        Value::List(
            recipe
                .iter()
                .map(|argument| Value::Str(argument.replace(FLAGS, &joined)))
                .collect(),
        )
    };
    let fields = [
        ("source", Value::str(&library.source)),
        ("library", Value::str(&library.name)),
        ("library_version", Value::str(&library.version)),
        ("platform", Value::str(&target.platform)),
        ("compiler", Value::str(compiler)),
        ("compiler_version", Value::str(compiler_version)),
        ("optimization", Value::str(optimization)),
        ("flags", strings(&flags)),
        (
            "toolchain_image",
            Value::str(pins.image_of(toolchain).unwrap_or_default()),
        ),
        ("language", Value::str(&library.language)),
        ("toolchain", Value::str(&toolchain.id)),
        ("toolchain_platform", Value::str(&target.container_platform)),
        ("archive_toolchain", Value::Bool(toolchain.image.is_none())),
        ("configure", arguments(&library.configure)),
        ("make", arguments(&library.make)),
        ("archive", Value::str(&library.archive)),
        ("unpack_exclude", strings(&library.unpack_exclude)),
        ("target", target.description.clone()),
    ];
    Cell {
        library: library.name.clone(),
        version: library.version.clone(),
        language: library.language.clone(),
        toolchain: toolchain.id.clone(),
        target: target_id.to_owned(),
        optimization: optimization.to_owned(),
        datasets: library.datasets.clone(),
        name: format!(
            "{}/{}/{}-{compiler}-{compiler_version}/{optimization}",
            library.name, library.version, target.platform
        ),
        fields: fields
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
    }
}

/// Appends `error` once: a fault of one library entry is met in each of its
/// cells.
fn note(errors: &mut Vec<String>, error: String) {
    let error = format!("{MATRIX}: {error}");
    if !errors.contains(&error) {
        errors.push(error);
    }
}

/// The matrix of the repository at `root` and everything that is wrong with it.
///
/// # Errors
///
/// When the matrix or its schema cannot be read at all.
pub fn expand(root: &Path) -> Result<(Matrix, Vec<String>)> {
    let mut matrix = Matrix::default();
    let mut errors = Vec::new();
    if !root.join(MATRIX).is_file() {
        errors.push(format!("missing {MATRIX}"));
        return Ok((matrix, errors));
    }
    for error in validate_document(root, MATRIX)? {
        errors.push(format!("{MATRIX}: schema: {error}"));
    }
    let document = load_toml(&root.join(MATRIX))?;
    let records = Records {
        sources: records(root, SOURCES, "source", &mut errors),
        provenance: records(root, PROVENANCE, "provenance", &mut errors),
        licenses: records(root, LICENSES, "license", &mut errors),
        pins: Pins::load(root).unwrap_or_else(|error| {
            errors.push(format!("toolchains/toolchains.toml: {error}"));
            Pins::default()
        }),
    };
    for error in records.pins.check() {
        note(&mut errors, error);
    }
    if let Ok(document) = load_toml(&root.join(SOURCES)) {
        for table in ["function_build", "type_build"] {
            if document
                .entry(table)
                .ok()
                .flatten()
                .is_some_and(Value::truthy)
            {
                errors.push(format!("{SOURCES}: [[{table}]] entries belong in {MATRIX}"));
            }
        }
    }

    let mut targets = BTreeMap::new();
    for (id, target) in entries(&document, "target", target, &mut errors) {
        if targets.insert(id.clone(), target).is_some() {
            note(
                &mut errors,
                format!("target {} is declared twice", repr_str(&id)),
            );
        }
    }

    let exclusions = entries(&document, "exclude", exclusion, &mut errors);
    let mut used = vec![false; exclusions.len()];
    let mut names = BTreeSet::new();
    for library in entries(&document, "library", library, &mut errors) {
        let named = format!("{} {}", library.name, library.version);
        match records.sources.get(&library.source) {
            None => note(
                &mut errors,
                format!(
                    "{named}: source {} is not a [[source]] of {SOURCES}",
                    repr_str(&library.source)
                ),
            ),
            Some(source) => {
                let faults = check_pinned(&library.source, source)
                    .into_iter()
                    .chain(check_licensed(root, &library.source, &records));
                for fault in faults {
                    note(&mut errors, fault);
                }
            }
        }
        for fault in check_recipe(&library) {
            note(&mut errors, format!("{named}: {fault}"));
        }
        for toolchain_id in &library.toolchains {
            for target_id in &library.targets {
                let Some(target) = targets.get(target_id) else {
                    note(
                        &mut errors,
                        format!(
                            "{named}: target {} is not a [[target]]",
                            repr_str(target_id)
                        ),
                    );
                    continue;
                };
                let (toolchain, faults) =
                    check_toolchain(&records.pins, toolchain_id, &library, target_id, target);
                for fault in faults {
                    note(&mut errors, fault);
                }
                let Some(toolchain) = toolchain else {
                    continue;
                };
                for optimization in &library.optimizations {
                    let cell = cell(
                        &library,
                        &records.pins,
                        toolchain,
                        target_id,
                        target,
                        optimization,
                    );
                    if !names.insert(cell.name.clone()) {
                        note(&mut errors, format!("{} is declared twice", cell.name));
                        continue;
                    }
                    let mut covering = exclusions
                        .iter()
                        .zip(&mut used)
                        .filter(|(exclusion, _)| exclusion.covers(&cell))
                        .map(|(exclusion, used)| {
                            *used = true;
                            exclusion.reason.clone()
                        })
                        .collect::<Vec<_>>()
                        .into_iter();
                    match covering.next() {
                        Some(reason) => matrix.excluded.push(Excluded {
                            build: cell.name,
                            reason,
                        }),
                        None => matrix.cells.push(cell),
                    }
                }
            }
        }
    }
    for (index, (exclusion, used)) in exclusions.iter().zip(used).enumerate() {
        if !used {
            note(
                &mut errors,
                format!(
                    "exclude[{index}] of {} excludes no build",
                    repr_str(&exclusion.library)
                ),
            );
        }
    }
    Ok((matrix, errors))
}

/// The matrix of the repository at `root`, which must have nothing wrong.
///
/// # Errors
///
/// With every fault of the matrix, one per line.
pub fn load(root: &Path) -> Result<Matrix> {
    let (matrix, errors) = expand(root)?;
    if errors.is_empty() {
        Ok(matrix)
    } else {
        Err(Error::value(errors.join("\n")))
    }
}

/// `catalog/sources.toml` with the builds of the matrix as its
/// `function_build` and `type_build` tables, or the source catalog as it is
/// when it already lists its builds (a fixture of a single builder).
///
/// # Errors
///
/// When the matrix has a fault or `catalog/sources.toml` cannot be read.
pub(crate) fn read_catalog(root: &Path) -> Result<Value> {
    let raw = load_toml(&root.join(SOURCES))?;
    let listed = ["function_build", "type_build"]
        .iter()
        .any(|table| raw.entry(table).ok().flatten().is_some_and(Value::truthy));
    if listed {
        Ok(raw)
    } else {
        sources(root)
    }
}

/// `catalog/sources.toml` with the builds of `matrix` as its
/// `function_build` and `type_build` tables, the form in which a stage reads a
/// build beside its source.
///
/// # Errors
///
/// When `catalog/sources.toml` cannot be read or still lists builds.
pub(crate) fn sources_from(root: &Path, matrix: &Matrix) -> Result<Value> {
    let mut sources = load_toml(&root.join(SOURCES))?;
    let table = sources.as_map_mut()?;
    for (name, builds) in [
        ("function_build", matrix.function_builds()),
        ("type_build", matrix.type_builds()),
    ] {
        if table.contains_key(name) {
            return Err(Error::value(format!(
                "{SOURCES}: [[{name}]] entries belong in {MATRIX}"
            )));
        }
        table.insert(name.to_owned(), Value::List(builds));
    }
    Ok(sources)
}

/// `catalog/sources.toml` with the builds of the matrix as its
/// `function_build` and `type_build` tables, the form in which a stage reads a
/// build beside its source.
///
/// # Errors
///
/// When the matrix has a fault or `catalog/sources.toml` still lists builds.
pub fn sources(root: &Path) -> Result<Value> {
    let matrix = load(root)?;
    sources_from(root, &matrix)
}
