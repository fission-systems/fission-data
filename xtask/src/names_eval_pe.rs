//! `cargo xtask names-eval-pe`: what a names-only image of the Microsoft
//! runtime names in x86-64 Windows programs, and whether it names any
//! function wrong (docs/FKB_NAMES_PE.md).
//!
//! The image is one that `fpk3 names` built, with its records beside it. The
//! truth about a program is its linker map: the public and static symbols,
//! their addresses and their `Lib:Object`. Several names at one address, as
//! identical code folding leaves them, are all right. Each function is looked
//! up as a consumer does it, with the resolver and the x86-64 Windows target,
//! twice: with the bounds that the map gives, and with those of the exception
//! directory (`.pdata`), both without the `int3` that follows. Programs are
//! read, never run.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use fission_data::error::{Error, Result};
use fission_kb::canonical::sha256_hex;
use fission_kb::fpk3::reader::OpenOptions;
use fission_kb::names::windows_x64_target;
use fission_kb::resolver::KnowledgeResolver;
use fission_kb::target::ConsumerContext;
use serde_json::{json, Value};

use crate::names_eval::{classify, percent, Outcome};

#[cfg(test)]
mod fixture;
mod map;
mod program;

use map::{Map, Symbol};
use program::Program;

/// The names of Microsoft's C runtime, UCRT and STL libraries.
const RUNTIME_LIBRARIES: [&str; 18] = [
    "libcmt",
    "libcmtd",
    "msvcrt",
    "msvcrtd",
    "libvcruntime",
    "libvcruntimed",
    "vcruntime",
    "vcruntimed",
    "libucrt",
    "libucrtd",
    "ucrt",
    "ucrtd",
    "libcpmt",
    "libcpmtd",
    "msvcprt",
    "msvcprtd",
    "libconcrt",
    "libconcrtd",
];

/// The bounds that functions are looked up with.
const BOUNDS: [&str; 2] = ["map", "pdata"];

/// The kinds of program: the ones whose toolset the image has, and the
/// controls.
const KINDS: [(&str, bool); 2] = [("programs", false), ("controls", true)];

/// The padding between functions.
const INT3: u8 = 0xcc;

pub struct Options {
    /// The names-only image, with `<image>.records.jsonl` beside it.
    pub image: PathBuf,
    /// Directory of `<name>.exe` programs, each with its `<name>.map`.
    pub programs: PathBuf,
    /// Where the report is written.
    pub report: PathBuf,
}

/// Measure, write the report and print what it says. A wrong name is a result,
/// not a failure of the command.
pub fn run(options: &Options) -> Result<()> {
    let report = evaluate(&options.image, &options.programs)?;
    let path = &options.report;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| Error::os(&error, parent))?;
    }
    std::fs::write(path, format!("{report:#}\n")).map_err(|error| Error::os(&error, path))?;
    print(&report);
    println!("report: {}", path.display());
    Ok(())
}

fn print(report: &Value) {
    let empty = serde_json::Map::new();
    let programs = report["programs"].as_object().unwrap_or(&empty);
    for (kind, control) in KINDS {
        println!("{kind}:");
        for (name, program) in programs {
            if program["control"] != json!(control) {
                continue;
            }
            for bounds in BOUNDS {
                let measured = &program[bounds];
                println!("  {name} [{bounds}]: {}", summary(measured));
                for one in measured["wrong"].as_array().into_iter().flatten() {
                    println!("    wrong: {}", wrong_line(one));
                }
            }
        }
        for bounds in BOUNDS {
            let total = &report["totals"][kind][bounds];
            println!("  all {kind} [{bounds}]: {}", summary(total));
        }
    }
}

/// One list of names, or what there is instead of them.
fn joined(names: &Value, none: &str) -> String {
    let names: Vec<&str> = names
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    if names.is_empty() {
        none.to_owned()
    } else {
        names.join(" = ")
    }
}

fn wrong_line(one: &Value) -> String {
    let place = one["inside"].as_str().map_or_else(
        || joined(&one["origin"], "?"),
        |inside| format!("inside {inside}"),
    );
    format!(
        "{} ({place}) at {} was named {}, {} bytes",
        joined(&one["program"], "no symbol"),
        one["address"].as_str().unwrap_or("?"),
        joined(&one["image"], "?"),
        one["size"],
    )
}

fn summary(measured: &Value) -> String {
    let count = |group: &str, key: &str| measured[group][key].as_u64().unwrap_or(0);
    let libraries = |key| count("libraries", key);
    let (right, wrong) = (libraries("right"), libraries("wrong"));
    let (identifiable, found) = (libraries("identifiable"), libraries("identifiable_right"));
    format!(
        "{} library functions, {identifiable} identifiable, {} named: {right} right, {wrong} \
         wrong; recall of identifiable {found}/{identifiable} ({}), precision {right}/{} ({}); \
         {} blocked, {} ambiguous, {} unmatched, {} without bounds; {} other functions, {} named: \
         {} right, {} wrong; {} not in the map, {} named",
        libraries("functions"),
        right + wrong,
        percent(found, identifiable),
        right + wrong,
        percent(right, right + wrong),
        libraries("blocked"),
        libraries("ambiguous"),
        libraries("unmatched"),
        libraries("unbounded"),
        count("others", "functions"),
        count("others", "right") + count("others", "wrong"),
        count("others", "right"),
        count("others", "wrong"),
        count("unlisted", "functions"),
        count("unlisted", "right") + count("unlisted", "wrong"),
    )
}

/// The version of the toolset in the name of a program, as `14.44.35207` in
/// `crt-14.44.35207-O2`.
fn toolset(program: &str) -> Option<&str> {
    let number = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    program
        .split('-')
        .find(|word| word.contains('.') && word.split('.').all(number))
}

/// The functions as the map bounds them: begin and end. A function ends at the
/// next function, at the first symbol of another object, or at the end of its
/// contribution. Labels inside it do not end it.
fn map_bounds(map: &Map) -> BTreeMap<u32, u32> {
    let mut bounds = BTreeMap::new();
    let mut rest = map.symbols.as_slice();
    while let Some(first) = rest.first() {
        let begin = first.rva;
        let (here, after) = rest.split_at(rest.partition_point(|symbol| symbol.rva == begin));
        rest = after;
        if !here.iter().any(|symbol| symbol.function) {
            continue;
        }
        let Some(contribution) = map.code.iter().find(|range| range.contains(&begin)) else {
            continue;
        };
        let own = |symbol: &Symbol| {
            here.iter()
                .any(|one| one.library == symbol.library && one.object == symbol.object)
        };
        let end = after
            .iter()
            .take_while(|symbol| symbol.rva < contribution.end)
            .find(|symbol| symbol.function || !own(symbol))
            .map_or(contribution.end, |symbol| symbol.rva);
        bounds.insert(begin, end);
    }
    bounds
}

/// Without the `int3` that follows. The image's functions are cut the same
/// way, and nothing else is dropped: some assembly functions end in `nop`s
/// that the image keeps. A map says only where functions start, so filler that
/// mixes `int3` with long `nop`s stays in its bounds and the lookup misses.
fn without_int3(code: &[u8]) -> &[u8] {
    let length = code
        .iter()
        .rposition(|byte| *byte != INT3)
        .map_or(0, |last| last + 1);
    &code[..length]
}

/// What the records of the image say about its functions.
#[derive(Default)]
struct Catalog {
    /// Ids of the implementations.
    ids: HashSet<String>,
    /// `(library, object, name)` to the versions and sizes of its
    /// implementations.
    implementations: HashMap<(String, String, String), Vec<(String, u64)>>,
    /// The versions of each library.
    versions: BTreeMap<String, BTreeSet<String>>,
}

/// The file name of an object, in lower case, from `file:path#index`.
fn object_name(object: &str) -> String {
    let object = object.rsplit_once('#').map_or(object, |(path, _)| path);
    let name = object.rsplit(['\\', '/', ':']).next().unwrap_or(object);
    name.to_ascii_lowercase()
}

impl Catalog {
    fn read(records: impl BufRead) -> Result<Self> {
        let invalid = |what: String| Error::value(format!("the records of the image: {what}"));
        // Symbols come after the implementations that refer to them.
        let mut names = HashMap::new();
        let mut implementations = Vec::new();
        for line in records.lines() {
            let line = line.map_err(|error| invalid(error.to_string()))?;
            let implementation = line.contains(r#""record_kind":"implementation""#);
            if !implementation && !line.contains(r#""record_kind":"symbol""#) {
                continue;
            }
            let record: Value =
                serde_json::from_str(&line).map_err(|error| invalid(error.to_string()))?;
            let text = |value: &Value| {
                value
                    .as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| invalid("a field is missing".into()))
            };
            let id = text(&record["record_id"])?;
            let payload = &record["payload"];
            if !implementation {
                names.insert(id, text(&payload["canonical_name"])?);
                continue;
            }
            let library = text(&record["library_ref"])?;
            let size = payload["size"]
                .as_u64()
                .ok_or_else(|| invalid("a function has no size".into()))?;
            implementations.push((
                id,
                library,
                object_name(&text(&payload["object"])?),
                text(&payload["symbol_ref"])?,
                size,
            ));
        }
        if implementations.is_empty() {
            return Err(invalid("they hold no function".into()));
        }
        let mut catalog = Self::default();
        for (id, library, object, symbol, size) in implementations {
            // `library:native:<name>:<version>`.
            let (name, version) = library
                .strip_prefix("library:native:")
                .and_then(|library| library.rsplit_once(':'))
                .ok_or_else(|| invalid(format!("{library} is not a library")))?;
            let name = name.to_ascii_lowercase();
            let symbol = names
                .get(&symbol)
                .ok_or_else(|| invalid(format!("{symbol} is not among them")))?;
            catalog
                .versions
                .entry(name.clone())
                .or_default()
                .insert(version.to_owned());
            catalog
                .implementations
                .entry((name, object, symbol.clone()))
                .or_default()
                .push((version.to_owned(), size));
            catalog.ids.insert(id);
        }
        Ok(catalog)
    }

    /// Whether the image has a library of this toolset.
    fn has_version(&self, version: &str) -> bool {
        self.versions
            .values()
            .any(|versions| versions.contains(version))
    }

    /// The sizes in the image of the function that a program's symbol can be:
    /// of its library, object and name, and of the program's toolset when the
    /// image has that library of it, else of any version.
    fn sizes(&self, symbol: &Symbol, toolset: Option<&str>) -> BTreeSet<u64> {
        let Some(library) = &symbol.library else {
            return BTreeSet::new();
        };
        let key = (library.clone(), symbol.object.clone(), symbol.name.clone());
        let own = toolset.filter(|version| {
            self.versions
                .get(library)
                .is_some_and(|versions| versions.contains(*version))
        });
        self.implementations
            .get(&key)
            .into_iter()
            .flatten()
            .filter(|(version, _)| own.is_none_or(|own| version == own))
            .map(|(_, size)| *size)
            .collect()
    }
}

/// How the functions of one group came out.
#[derive(Debug, Default, Clone, Copy)]
struct Tally {
    functions: u64,
    /// Functions of a library that the image holds.
    identifiable: u64,
    identifiable_right: u64,
    right: u64,
    wrong: u64,
    ambiguous: u64,
    blocked: u64,
    unmatched: u64,
    /// Functions that the bounds do not have.
    unbounded: u64,
}

impl Tally {
    fn add(&mut self, outcome: Option<Outcome>, identifiable: bool) {
        self.functions += 1;
        self.identifiable += u64::from(identifiable);
        self.identifiable_right += u64::from(identifiable && outcome == Some(Outcome::Correct));
        *match outcome {
            Some(Outcome::Correct) => &mut self.right,
            Some(Outcome::Wrong) => &mut self.wrong,
            Some(Outcome::Ambiguous) => &mut self.ambiguous,
            Some(Outcome::Blocked) => &mut self.blocked,
            Some(Outcome::Unmatched) => &mut self.unmatched,
            None => &mut self.unbounded,
        } += 1;
    }

    fn merge(&mut self, other: &Self) {
        self.functions += other.functions;
        self.identifiable += other.identifiable;
        self.identifiable_right += other.identifiable_right;
        self.right += other.right;
        self.wrong += other.wrong;
        self.ambiguous += other.ambiguous;
        self.blocked += other.blocked;
        self.unmatched += other.unmatched;
        self.unbounded += other.unbounded;
    }

    fn json(&self) -> Value {
        json!({
            "functions": self.functions,
            "identifiable": self.identifiable,
            "identifiable_right": self.identifiable_right,
            "right": self.right,
            "wrong": self.wrong,
            "ambiguous": self.ambiguous,
            "blocked": self.blocked,
            "unmatched": self.unmatched,
            "unbounded": self.unbounded,
        })
    }
}

/// The counts of one program, or of several, with one kind of bounds.
#[derive(Debug, Default)]
struct Counts {
    /// Functions of the runtime libraries.
    libraries: Tally,
    by_library: BTreeMap<String, Tally>,
    /// The other functions of the map.
    others: Tally,
    /// Functions of the exception directory that the map does not have.
    unlisted: Tally,
}

impl Counts {
    fn merge(&mut self, other: &Self) {
        self.libraries.merge(&other.libraries);
        for (library, tally) in &other.by_library {
            self.by_library
                .entry(library.clone())
                .or_default()
                .merge(tally);
        }
        self.others.merge(&other.others);
        self.unlisted.merge(&other.unlisted);
    }

    fn json(&self) -> Value {
        let by_library: serde_json::Map<String, Value> = self
            .by_library
            .iter()
            .map(|(library, tally)| (library.clone(), tally.json()))
            .collect();
        json!({
            "libraries": self.libraries.json(),
            "by_library": by_library,
            "others": self.others.json(),
            "unlisted": self.unlisted.json(),
        })
    }
}

/// One program with one kind of bounds.
#[derive(Debug, Default)]
struct Measured {
    counts: Counts,
    wrong: Vec<Value>,
    /// Identifiable library functions that did not get their name.
    missed: Vec<Value>,
}

/// What a lookup of one function gave.
struct Found {
    /// The names that a consumer may apply.
    usable: BTreeSet<String>,
    matched: bool,
    size: usize,
}

impl Found {
    fn outcome(&self, truth: &BTreeSet<String>) -> Outcome {
        let usable = self.usable.iter().map(String::as_str).collect();
        classify(&usable, self.matched, truth)
    }
}

/// The image, as a consumer opens it.
struct Image {
    resolver: KnowledgeResolver,
    context: ConsumerContext,
    catalog: Catalog,
}

impl Image {
    fn open(path: &Path) -> Result<Self> {
        let mut records = path.as_os_str().to_owned();
        records.push(".records.jsonl");
        let records = PathBuf::from(records);
        let file = std::fs::File::open(&records).map_err(|error| Error::os(&error, &records))?;
        let catalog = Catalog::read(BufReader::new(file))?;
        let resolver =
            KnowledgeResolver::open_fpk3(path, &OpenOptions::default()).map_err(knowledge)?;
        Ok(Self {
            resolver,
            context: ConsumerContext::new("c", windows_x64_target()),
            catalog,
        })
    }

    /// Look the function from `begin` to `end` up.
    fn look_up(&self, program: &Program, begin: u32, end: u32) -> Result<Found> {
        let code = program
            .bytes(begin, end)
            .ok_or_else(|| Error::value("a function reaches out of its section"))?;
        let code = without_int3(code);
        let matches = self
            .resolver
            .identify_function_bytes(code, &self.context)
            .map_err(knowledge)?;
        if let Some(other) = matches
            .iter()
            .find(|found| !self.catalog.ids.contains(&found.entity_id))
        {
            return Err(Error::value(format!(
                "the records are not those of the image: {} is not among them",
                other.entity_id
            )));
        }
        Ok(Found {
            usable: matches
                .iter()
                .filter(|found| found.is_analysis_usable())
                .filter_map(|found| found.symbol_name.clone())
                .collect(),
            matched: !matches.is_empty(),
            size: code.len(),
        })
    }
}

/// `lib:object`, or `object`.
fn origin(symbol: &Symbol) -> String {
    symbol.library.as_ref().map_or_else(
        || symbol.object.clone(),
        |library| format!("{library}:{}", symbol.object),
    )
}

fn runtime_library(symbol: &Symbol) -> Option<&str> {
    symbol
        .library
        .as_deref()
        .filter(|library| RUNTIME_LIBRARIES.contains(library))
}

/// The symbols of a map by address.
type Symbols<'a> = BTreeMap<u32, Vec<&'a Symbol>>;

fn is_function(symbols: &[&Symbol]) -> bool {
    symbols.iter().any(|symbol| symbol.function)
}

/// The function of the map that `address` is inside of, as `name+offset`.
fn inside(symbols: &Symbols<'_>, address: u32) -> Option<String> {
    symbols
        .range(..=address)
        .rev()
        .find(|(_, at)| is_function(at))
        .and_then(|(begin, at)| Some(format!("{}+{:#x}", at.first()?.name, address - begin)))
}

/// Look every function of one program up with one kind of bounds.
fn measure(
    image: &Image,
    program: &Program,
    symbols: &Symbols<'_>,
    bounds: &BTreeMap<u32, u32>,
    toolset: Option<&str>,
) -> Result<Measured> {
    let mut measured = Measured::default();
    let address = |rva: u32| format!("{:#x}", program.base + u64::from(rva));
    for (&begin, at) in symbols.iter().filter(|(_, at)| is_function(at)) {
        let names: BTreeSet<String> = at.iter().map(|symbol| symbol.name.clone()).collect();
        let library = at.iter().filter_map(|symbol| runtime_library(symbol)).min();
        let sizes: BTreeSet<u64> = at
            .iter()
            .filter(|symbol| runtime_library(symbol).is_some())
            .flat_map(|symbol| image.catalog.sizes(symbol, toolset))
            .collect();
        let found = bounds
            .get(&begin)
            .map(|&end| image.look_up(program, begin, end))
            .transpose()?;
        let outcome = found.as_ref().map(|found| found.outcome(&names));
        let identifiable = !sizes.is_empty();
        match library {
            Some(library) => {
                measured.counts.libraries.add(outcome, identifiable);
                measured
                    .counts
                    .by_library
                    .entry(library.to_owned())
                    .or_default()
                    .add(outcome, identifiable);
            }
            None => measured.counts.others.add(outcome, false),
        }
        let origins: BTreeSet<String> = at.iter().map(|symbol| origin(symbol)).collect();
        let described = || {
            json!({
                "address": address(begin),
                "size": found.as_ref().map(|found| found.size),
                "program": names,
                "origin": origins,
                "image": found.as_ref().map(|found| &found.usable),
                "outcome": outcome.map_or_else(|| "Unbounded".to_owned(), |one| format!("{one:?}")),
            })
        };
        if outcome == Some(Outcome::Wrong) {
            measured.wrong.push(described());
        }
        if identifiable && outcome != Some(Outcome::Correct) {
            let mut missed = described();
            missed["image_sizes"] = json!(sizes);
            measured.missed.push(missed);
        }
    }
    let unlisted = bounds
        .iter()
        .filter(|(begin, _)| !symbols.get(begin).is_some_and(|at| is_function(at)));
    for (&begin, &end) in unlisted {
        // Labels there are as true a name as any.
        let names: BTreeSet<String> = symbols
            .get(&begin)
            .into_iter()
            .flatten()
            .map(|symbol| symbol.name.clone())
            .collect();
        let found = image.look_up(program, begin, end)?;
        let outcome = found.outcome(&names);
        measured.counts.unlisted.add(Some(outcome), false);
        if outcome == Outcome::Wrong {
            measured.wrong.push(json!({
                "address": address(begin),
                "size": found.size,
                "program": names,
                "origin": [],
                "inside": inside(symbols, begin),
                "image": found.usable,
                "outcome": "Wrong",
            }));
        }
    }
    Ok(measured)
}

fn knowledge(error: fission_kb::Error) -> Error {
    Error::value(error.to_string())
}

fn read(path: &Path) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|error| Error::os(&error, path))
}

/// The names of the programs in `directory`, without `.exe`.
fn program_names(directory: &Path) -> Result<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    for entry in std::fs::read_dir(directory).map_err(|error| Error::os(&error, directory))? {
        let path = entry.map_err(|error| Error::os(&error, directory))?.path();
        if path.extension().is_some_and(|extension| extension == "exe") {
            names.extend(
                path.file_stem()
                    .and_then(|stem| stem.to_str())
                    .map(str::to_owned),
            );
        }
    }
    if names.is_empty() {
        return Err(Error::value("there is no program in the directory"));
    }
    Ok(names)
}

/// The report of every program in `programs`.
fn evaluate(image: &Path, programs: &Path) -> Result<Value> {
    let opened = Image::open(image)?;
    let mut reports = serde_json::Map::new();
    let mut totals: BTreeMap<(&str, &str), Counts> = BTreeMap::new();
    for name in program_names(programs)? {
        let data = read(&programs.join(format!("{name}.exe")))?;
        let program = Program::read(&data)?;
        let path = programs.join(format!("{name}.map"));
        let text = read(&path)?;
        let map = map::parse(&String::from_utf8_lossy(&text))?;
        if (map.timestamp, map.base) != (program.timestamp, program.base) {
            return Err(Error::value(format!("{name}.map is not of {name}.exe")));
        }
        let mut symbols = Symbols::new();
        for symbol in &map.symbols {
            symbols.entry(symbol.rva).or_default().push(symbol);
        }
        let toolset = toolset(&name);
        let control = toolset.is_some_and(|version| !opened.catalog.has_version(version));
        let kind = KINDS[usize::from(control)].0;
        let mut report = json!({
            "toolset": toolset,
            "control": control,
            "sha256": sha256_hex(&data),
            "chained_apart": program.apart,
        });
        let both = [map_bounds(&map), program.functions.clone()];
        for (bounds, ranges) in BOUNDS.into_iter().zip(&both) {
            let measured = measure(&opened, &program, &symbols, ranges, toolset)?;
            totals
                .entry((kind, bounds))
                .or_default()
                .merge(&measured.counts);
            let mut one = measured.counts.json();
            one["wrong"] = json!(measured.wrong);
            one["missed"] = json!(measured.missed);
            report[bounds] = one;
        }
        reports.insert(name, report);
    }
    let mut total_reports = json!({});
    for (kind, _) in KINDS {
        for bounds in BOUNDS {
            let counts = totals.remove(&(kind, bounds)).unwrap_or_default();
            total_reports[kind][bounds] = counts.json();
        }
    }
    Ok(json!({
        "image": {
            "file": image.file_name().and_then(|name| name.to_str()),
            "root_sha256": opened.resolver.fpk3().map(|reader| reader.root_sha256_hex()),
            "libraries": opened.catalog.versions,
        },
        "programs": reports,
        "totals": total_reports,
    }))
}

#[cfg(test)]
mod tests {
    use fission_kb::names::{build, Input};
    use serde_json::json;

    use super::fixture::{self, code, line};
    use super::map::{Map, Symbol};
    use super::*;

    fn symbol(rva: u32, function: bool, library: &str, object: &str) -> Symbol {
        Symbol {
            rva,
            name: format!("at{rva:x}"),
            function,
            library: Some(library.into()),
            object: object.into(),
        }
    }

    #[test]
    fn ends_a_function_at_the_next_one_another_object_or_its_contribution() {
        let map = Map {
            code: vec![0x10..0x70, 0x70..0x90],
            symbols: vec![
                symbol(0x10, true, "a", "x.obj"),
                // A label of the same object does not end it.
                symbol(0x18, false, "a", "x.obj"),
                symbol(0x30, true, "a", "x.obj"),
                // Where the code of another object starts.
                symbol(0x44, false, "a", "y.obj"),
                symbol(0x50, true, "a", "y.obj"),
                symbol(0x50, false, "a", "z.obj"),
                symbol(0x60, false, "a", "z.obj"),
                symbol(0x70, true, "a", "z.obj"),
            ],
            ..Map::default()
        };
        assert_eq!(
            map_bounds(&map),
            BTreeMap::from([(0x10, 0x30), (0x30, 0x44), (0x50, 0x70), (0x70, 0x90)])
        );
    }

    #[test]
    fn reads_the_toolset_from_the_name_of_a_program() {
        assert_eq!(toolset("crt-14.44.35207-O2"), Some("14.44.35207"));
        assert_eq!(toolset("stl-14.16-Od"), Some("14.16"));
        assert_eq!(toolset("app-x64-O2"), None);
        assert_eq!(toolset("app-14.-O2"), None);
    }

    fn records(values: &[Value]) -> String {
        values.iter().map(|value| format!("{value}\n")).collect()
    }

    fn implementation(library: &str, version: &str, object: &str, size: u64) -> Value {
        json!({
            "record_kind": "implementation",
            "record_id": format!("fnimpl:{library}:{version}:{size}"),
            "library_ref": format!("library:native:{library}:{version}"),
            "payload": {"symbol_ref": "symbol:f", "object": object, "size": size},
        })
    }

    #[test]
    fn takes_the_functions_of_a_programs_toolset_else_of_any() {
        let text = records(&[
            implementation("libcmt", "1.0", "libcmt.lib:D:\\a\\obj\\Start.obj#3", 40),
            implementation("libcmt", "2.0", "libcmt.lib:start.obj#4", 48),
            implementation("libucrt", "10.0", "libucrt.lib:d:/obj/start.obj#1", 56),
            json!({
                "record_kind": "symbol",
                "record_id": "symbol:f",
                "payload": {"canonical_name": "f"},
            }),
        ]);
        let catalog = Catalog::read(text.as_bytes()).unwrap();
        let of = |library: &str, object: &str, toolset: Option<&str>| {
            let symbol = Symbol {
                name: "f".into(),
                ..symbol(0, true, library, object)
            };
            catalog.sizes(&symbol, toolset)
        };
        let set = |values: &[u64]| values.iter().copied().collect::<BTreeSet<_>>();
        assert_eq!(of("libcmt", "start.obj", Some("1.0")), set(&[40]));
        assert_eq!(of("libcmt", "start.obj", Some("2.0")), set(&[48]));
        assert_eq!(of("libcmt", "start.obj", Some("3.0")), set(&[40, 48]));
        assert_eq!(of("libcmt", "start.obj", None), set(&[40, 48]));
        assert_eq!(of("libucrt", "start.obj", Some("1.0")), set(&[56]));
        assert_eq!(of("libcmt", "other.obj", Some("1.0")), set(&[]));
        assert_eq!(of("libcpmt", "start.obj", Some("1.0")), set(&[]));
    }

    /// An image of a made library, and programs that link it.
    fn measured_directory() -> tempfile::TempDir {
        let directory = tempfile::tempdir().unwrap();
        let library = fixture::library(&[
            ("alpha", code(1, 48), &[8]),
            ("beta", code(2, 40), &[]),
            ("gamma", code(3, 40), &[]),
            ("tiny", code(4, 4), &[]),
            ("leaf", code(5, 40), &[]),
            ("split", code(6, 64), &[]),
        ]);
        let built = build(&[Input {
            library: "libcmt".into(),
            version: "1.0".into(),
            file: "libcmt.lib".into(),
            data: library,
        }])
        .unwrap();
        std::fs::write(directory.path().join("image.fpk3"), &built.image).unwrap();
        std::fs::write(
            directory.path().join("image.fpk3.records.jsonl"),
            records(&built.records),
        )
        .unwrap();

        let mut text = vec![0xcc; 0x240];
        let mut place = |offset: usize, body: &[u8]| {
            text[offset..offset + body.len()].copy_from_slice(body);
        };
        let mut alpha = code(1, 48);
        // What the linker wrote into the relocated field.
        alpha[8..12].copy_from_slice(&[1, 2, 3, 4]);
        place(0x000, &code(9, 32));
        place(0x040, &alpha);
        place(0x080, &code(2, 40));
        place(0x0c0, &code(4, 4));
        place(0x100, &code(3, 40));
        place(0x140, &code(5, 40));
        place(0x180, &code(6, 64));
        place(0x1c0, &code(3, 40));
        place(0x200, &code(11, 16));
        let pe = fixture::pe(
            7,
            &text,
            &[
                fixture::Unwind::function(0x1000, 0x1020),
                fixture::Unwind::function(0x1040, 0x1070),
                // Begins inside a function.
                fixture::Unwind::function(0x1050, 0x1060),
                // Ends after an `int3`.
                fixture::Unwind::function(0x1080, 0x10a9),
                fixture::Unwind::function(0x10c0, 0x10c4),
                fixture::Unwind::function(0x1100, 0x1128),
                fixture::Unwind::function(0x1180, 0x11a0),
                fixture::Unwind::chained(0x11a0, 0x11c0, 6),
                fixture::Unwind::function(0x11c0, 0x11e8),
                // Apart from the function that it continues.
                fixture::Unwind::chained(0x1230, 0x1238, 6),
            ],
        );
        let member = "LIBCMT:m0.obj";
        let map = fixture::map(
            7,
            0x240,
            &[
                line(0x000, "main", "app.obj"),
                line(0x040, "alpha", member),
                line(0x080, "beta", member),
                line(0x080, "beta_alias", member),
                line(0x0c0, "tiny", member),
                line(0x100, "my_gamma", "app.obj"),
                line(0x140, "leaf", member),
                line(0x180, "split", member),
                line(0x1c0, "delta", member),
                line(0x200, "last", "app.obj"),
            ],
        );
        let programs = directory.path().join("programs");
        std::fs::create_dir(&programs).unwrap();
        for name in ["app-1.0-O2", "app-2.0-O2"] {
            std::fs::write(programs.join(format!("{name}.exe")), &pe).unwrap();
            std::fs::write(programs.join(format!("{name}.map")), &map).unwrap();
        }
        directory
    }

    fn tally(values: [u64; 9]) -> Value {
        let [functions, identifiable, identifiable_right, right, wrong, ambiguous, blocked, unmatched, unbounded] =
            values;
        json!({
            "functions": functions,
            "identifiable": identifiable,
            "identifiable_right": identifiable_right,
            "right": right,
            "wrong": wrong,
            "ambiguous": ambiguous,
            "blocked": blocked,
            "unmatched": unmatched,
            "unbounded": unbounded,
        })
    }

    #[test]
    fn measures_both_bounds_and_separates_controls() {
        let directory = measured_directory();
        let report = evaluate(
            &directory.path().join("image.fpk3"),
            &directory.path().join("programs"),
        )
        .unwrap();

        let program = &report["programs"]["app-1.0-O2"];
        assert_eq!(program["control"], json!(false));
        assert_eq!(program["toolset"], json!("1.0"));
        assert_eq!(program["chained_apart"], json!(1));
        let map = &program["map"];
        assert_eq!(map["libraries"], tally([6, 4, 4, 4, 1, 0, 0, 1, 0]));
        assert_eq!(map["by_library"]["libcmt"], map["libraries"]);
        assert_eq!(map["others"], tally([3, 0, 0, 0, 1, 0, 0, 2, 0]));
        assert_eq!(map["unlisted"], tally([0; 9]));
        let pdata = &program["pdata"];
        assert_eq!(pdata["libraries"], tally([6, 4, 3, 3, 1, 0, 0, 1, 1]));
        assert_eq!(pdata["others"], tally([3, 0, 0, 0, 1, 0, 0, 1, 1]));
        assert_eq!(pdata["unlisted"], tally([1, 0, 0, 0, 0, 0, 0, 1, 0]));

        let wrong: Vec<_> = map["wrong"]
            .as_array()
            .unwrap()
            .iter()
            .map(|one| {
                (
                    one["program"].clone(),
                    one["image"].clone(),
                    one["size"].clone(),
                    one["origin"].clone(),
                )
            })
            .collect();
        assert_eq!(
            wrong,
            [
                (
                    json!(["my_gamma"]),
                    json!(["gamma"]),
                    json!(40),
                    json!(["app.obj"])
                ),
                (
                    json!(["delta"]),
                    json!(["gamma"]),
                    json!(40),
                    json!(["libcmt:m0.obj"])
                ),
            ]
        );

        let control = &report["programs"]["app-2.0-O2"];
        assert_eq!(control["control"], json!(true));
        assert_eq!(control["map"]["libraries"], map["libraries"]);
        // The totals of one kind do not hold the other.
        assert_eq!(
            report["totals"]["programs"]["map"]["libraries"],
            map["libraries"]
        );
        assert_eq!(
            report["totals"]["controls"]["pdata"]["libraries"],
            pdata["libraries"]
        );
    }

    #[test]
    fn refuses_inputs_that_do_not_belong_together() {
        let directory = measured_directory();
        let image = directory.path().join("image.fpk3");
        let programs = directory.path().join("programs");
        let refused = || evaluate(&image, &programs).unwrap_err().to_string();

        let map = programs.join("app-1.0-O2.map");
        let text = std::fs::read_to_string(&map).unwrap();
        std::fs::write(&map, text.replace("is 00000007", "is 00000008")).unwrap();
        assert!(refused().contains("is not of"));
        std::fs::remove_file(&map).unwrap();
        assert!(refused().contains("app-1.0-O2.map"));
        std::fs::write(&map, &text).unwrap();

        let records = directory.path().join("image.fpk3.records.jsonl");
        let text = std::fs::read_to_string(&records).unwrap();
        let other = text.replace(r#""record_id":"fnimpl:"#, r#""record_id":"other:"#);
        std::fs::write(&records, other).unwrap();
        assert!(refused().contains("not those of the image"));
        std::fs::write(&records, "").unwrap();
        assert!(refused().contains("they hold no function"));
    }
}
