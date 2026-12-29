//! `cargo xtask names-eval`: what a names-only image of musl names in stripped
//! static programs, and whether it names any function wrong
//! (docs/FKB_NAMES_ELF.md).
//!
//! `scripts/musl-names-build.sh` builds the libraries and the programs in the
//! pinned GCC container. The image is built here, from the libc of musl's
//! default build. The truth about a program is the symbol table of the
//! unstripped file and the linker map; the bytes that are looked up are those
//! of the stripped file.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use fission_data::error::{Error, Result};
use fission_data::text::load_toml;
use fission_kb::fpk3::reader::{Fpk3Reader, OpenOptions};
use fission_kb::names::elf::{read_library, trim_padding, ElfFunction, Machine};
use fission_kb::names::{build, Input, Relocation};
use fission_kb::resolver::KnowledgeResolver;
use fission_kb::target::ConsumerContext;
use object::{Object, ObjectSection, ObjectSymbol, SectionKind, SymbolKind};
use serde_json::{json, Value};

/// The architectures measured, each with its container platform.
pub(crate) const PLATFORMS: [(&str, &str, Machine); 2] = [
    ("x86_64", "linux/amd64", Machine::X86_64),
    ("aarch64", "linux/arm64", Machine::Aarch64),
];

/// The names of `PLATFORMS`.
pub const ARCHITECTURES: [&str; 2] = [PLATFORMS[0].0, PLATFORMS[1].0];

/// What goes into the image: library, version, file below the work directory.
const LIBRARIES: [(&str, &str, &str); 2] = [
    ("musl", "1.2.5", "default/libc.a"),
    ("relax", "1", "librelax.a"),
];

/// The programs of a build, each with the libraries of musl that it links.
const PROGRAMS: [(&str, &[&str]); 3] = [
    ("default", &["default/libc.a", "librelax.a"]),
    ("o2", &["o2/libc.a", "librelax.a"]),
    ("glibc", &[]),
];

pub struct Options {
    /// Directory of the builds and reports.
    pub work: PathBuf,
    pub architectures: Vec<String>,
    /// Build the libraries and programs first.
    pub build: bool,
}

/// Build, measure and report. Fails when a function of a program that links
/// musl got a wrong name, or when its linker changed a byte that the mask of
/// the function does not cover.
///
/// The program that links glibc is a control. It has none of the code that the
/// image was built from, but the same code can be in both C libraries under
/// two names, so its wrong names are listed and do not fail the run.
pub fn run(root: &Path, options: &Options) -> Result<()> {
    let mut failed = Vec::new();
    for architecture in &options.architectures {
        let (_, platform, machine) = *PLATFORMS
            .iter()
            .find(|(name, ..)| name == architecture)
            .ok_or_else(|| Error::value(format!("unknown architecture {architecture:?}")))?;
        let work = options.work.join(architecture);
        if options.build {
            build_in_container(root, platform, &work)?;
        }
        let report = evaluate(architecture, machine, &work)?;
        let path = work.join("report.json");
        std::fs::write(&path, format!("{report:#}\n")).map_err(|error| Error::os(&error, &path))?;
        for (variant, libraries) in PROGRAMS {
            let program = &report["programs"][variant];
            println!("{architecture} {variant}: {}", summary(program));
            for one in program["wrong"].as_array().into_iter().flatten() {
                println!("  wrong: {} was named {}", one["program"], one["image"]);
            }
            for kind in ["wrong", "mask_differences"] {
                let found = program[kind]
                    .as_array()
                    .is_some_and(|list| !list.is_empty());
                if found && !libraries.is_empty() {
                    failed.push(format!("{architecture} {variant}: {kind} in {path:?}"));
                }
            }
        }
    }
    if !failed.is_empty() {
        return Err(Error::value(failed.join("; ")));
    }
    Ok(())
}

/// `part` of `whole` in percent, or `-` of nothing.
pub fn percent(part: u64, whole: u64) -> String {
    if whole == 0 {
        "-".to_owned()
    } else {
        format!("{:.1}%", part as f64 * 100.0 / whole as f64)
    }
}

fn summary(program: &Value) -> String {
    let count = |group: &str, key: &str| program[group][key].as_u64().unwrap_or(0);
    let groups = ["libc", "relax", "other"];
    let correct: u64 = groups.iter().map(|group| count(group, "correct")).sum();
    let wrong: u64 = groups.iter().map(|group| count(group, "wrong")).sum();
    let recall = ["libc", "relax"].map(|group| {
        let (correct, all) = (count(group, "correct"), count(group, "functions"));
        let identifiable = count(group, "identifiable");
        let found = count(group, "identifiable_correct");
        format!(
            "{group} recall {correct}/{all} ({}), of identifiable {found}/{identifiable} ({})",
            percent(correct, all),
            percent(found, identifiable),
        )
    });
    format!(
        "precision {correct}/{} ({}); {}; {} other functions; mask differences {}",
        correct + wrong,
        percent(correct, correct + wrong),
        recall.join("; "),
        count("other", "functions"),
        program["mask_differences"].as_array().map_or(0, Vec::len),
    )
}

/// Runs `scripts/musl-names-build.sh` in the pinned container.
fn build_in_container(root: &Path, platform: &str, work: &Path) -> Result<()> {
    let catalog = load_toml(&root.join("catalog/sources.toml"))?;
    let image = catalog
        .get("toolchain")?
        .get("function_toolchain_image")?
        .as_str()?;
    run_in_container(root, platform, image, work, "musl-names-build.sh", &[])
}

/// Runs a build script of `scripts/` in `image`. The script is given the
/// directory of `fixtures/names-elf`, the work directory and then `arguments`.
pub(crate) fn run_in_container(
    root: &Path,
    platform: &str,
    image: &str,
    work: &Path,
    script: &str,
    arguments: &[&str],
) -> Result<()> {
    std::fs::create_dir_all(work).map_err(|error| Error::os(&error, work))?;
    let mut command = Command::new("docker");
    command.args(["run", "--rm", "--platform", platform, "-e", "HOME=/tmp"]);
    // What the container writes belongs to the owner of the work directory.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let owner = std::fs::metadata(work).map_err(|error| Error::os(&error, work))?;
        command
            .arg("--user")
            .arg(format!("{}:{}", owner.uid(), owner.gid()));
    }
    for (host, inside) in [
        (root.join("scripts"), "/scripts:ro"),
        (root.join("fixtures/names-elf"), "/fixtures:ro"),
        (work.to_path_buf(), "/out"),
    ] {
        let mut volume = host.into_os_string();
        volume.push(":");
        volume.push(inside);
        command.arg("-v").arg(volume);
    }
    command
        .arg(image)
        .arg(format!("/scripts/{script}"))
        .args(["/fixtures", "/out"])
        .args(arguments);
    let exit = command
        .status()
        .map_err(|error| Error::value(format!("cannot run docker: {error}")))?;
    if !exit.success() {
        return Err(Error::value(format!(
            "the build in {platform} failed: {exit}"
        )));
    }
    Ok(())
}

pub(crate) fn read(path: &Path) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|error| Error::os(&error, path))
}

pub(crate) fn read_text(path: &Path) -> Result<String> {
    std::fs::read_to_string(path).map_err(|error| Error::os(&error, path))
}

pub(crate) fn knowledge(error: fission_kb::Error) -> Error {
    Error::value(error.to_string())
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The library functions by archive, member, section and offset.
type Libraries = BTreeMap<(String, String, String, u64), Vec<ElfFunction>>;

fn archive_name(file: &str) -> &str {
    file.rsplit('/').next().unwrap_or(file)
}

/// The functions that the library reader takes from the libraries of one
/// program.
fn library_functions(work: &Path, files: &[&str]) -> Result<Libraries> {
    let mut libraries = Libraries::new();
    for file in files {
        let data = read(&work.join(file))?;
        for function in read_library(&data).map_err(knowledge)?.functions {
            let member = function
                .member
                .rsplit_once('#')
                .map_or(function.member.as_str(), |(member, _)| member);
            let key = (
                archive_name(file).to_owned(),
                member.to_owned(),
                function.section.clone(),
                function.address,
            );
            libraries.entry(key).or_default().push(function);
        }
    }
    Ok(libraries)
}

fn evaluate(architecture: &str, machine: Machine, work: &Path) -> Result<Value> {
    let mut inputs = Vec::new();
    for (name, version, file) in LIBRARIES {
        inputs.push(Input {
            library: name.to_owned(),
            version: version.to_owned(),
            file: archive_name(file).to_owned(),
            data: read(&work.join(file))?,
        });
    }
    let built = build(&inputs).map_err(knowledge)?;
    let image = work.join("musl.fpk3");
    std::fs::write(&image, &built.image).map_err(|error| Error::os(&error, &image))?;
    let reader = Fpk3Reader::from_bytes(
        built.image.clone(),
        &OpenOptions::with_expected_root(built.root_sha256),
    )
    .map_err(|error| Error::value(error.to_string()))?;
    let resolver = KnowledgeResolver::from_fpk3(reader);
    let context = ConsumerContext::new("c", built.target.clone());
    let mut programs = serde_json::Map::new();
    for (variant, files) in PROGRAMS {
        let measured = measure(
            &resolver,
            &context,
            &library_functions(work, files)?,
            machine,
            &work.join(variant),
        )?;
        programs.insert(variant.to_owned(), measured);
    }
    Ok(json!({
        "architecture": architecture,
        "toolchain": read_text(&work.join("toolchain.txt"))?.lines().collect::<Vec<_>>(),
        "files": read_text(&work.join("SHA256SUMS"))?.lines().collect::<Vec<_>>(),
        "image": {
            "bytes": built.image.len(),
            "root_sha256": hex(&built.root_sha256),
            "functions": built.report.functions,
            "identifiable": built.report.identifiable,
            "usable": built.report.usable,
            "confusable": built.report.confusable,
            "skipped": built.report.skipped,
        },
        "programs": programs,
    }))
}

/// The executable sections of a program: address and bytes.
pub(crate) type Code = Vec<(u64, Vec<u8>)>;

pub(crate) fn read_program(data: &[u8]) -> Result<(Vec<Symbol>, Code)> {
    let invalid = |error: object::Error| Error::value(format!("cannot read the program: {error}"));
    let file = object::File::parse(data).map_err(invalid)?;
    let mut code = Code::new();
    let mut executable = HashSet::new();
    for section in file.sections() {
        if section.kind() == SectionKind::Text {
            executable.insert(section.index());
            code.push((section.address(), section.data().map_err(invalid)?.to_vec()));
        }
    }
    let symbols = file
        .symbols()
        .filter(|symbol| {
            symbol
                .section_index()
                .is_some_and(|index| executable.contains(&index))
        })
        .filter_map(|symbol| {
            let function = symbol.kind() == SymbolKind::Text;
            let untyped = symbol.kind() == SymbolKind::Unknown && !symbol.is_local();
            let name = symbol.name().ok()?;
            let named = !name.is_empty() && !name.starts_with(".L") && !name.starts_with('$');
            ((function || untyped) && named).then(|| Symbol {
                name: name.to_owned(),
                address: symbol.address(),
                size: symbol.size(),
                function,
            })
        })
        .collect();
    Ok((symbols, code))
}

pub(crate) fn bytes_at(code: &Code, address: u64, size: u64) -> Option<&[u8]> {
    code.iter().find_map(|(start, data)| {
        let from = usize::try_from(address.checked_sub(*start)?).ok()?;
        data.get(from..from.checked_add(usize::try_from(size).ok()?)?)
    })
}

/// How the functions of one group came out.
#[derive(Default)]
pub(crate) struct Tally {
    pub(crate) functions: u64,
    pub(crate) correct: u64,
    pub(crate) wrong: u64,
    pub(crate) ambiguous: u64,
    pub(crate) blocked: u64,
    pub(crate) unmatched: u64,
    /// Library functions that the library reader does not take.
    pub(crate) absent: u64,
    /// Library functions with enough code to identify.
    pub(crate) identifiable: u64,
    pub(crate) identifiable_correct: u64,
}

impl Tally {
    pub(crate) fn add(&mut self, outcome: Outcome) {
        self.functions += 1;
        *match outcome {
            Outcome::Correct => &mut self.correct,
            Outcome::Wrong => &mut self.wrong,
            Outcome::Ambiguous => &mut self.ambiguous,
            Outcome::Blocked => &mut self.blocked,
            Outcome::Unmatched => &mut self.unmatched,
        } += 1;
    }

    pub(crate) fn json(&self) -> Value {
        json!({
            "functions": self.functions,
            "correct": self.correct,
            "wrong": self.wrong,
            "ambiguous": self.ambiguous,
            "blocked": self.blocked,
            "unmatched": self.unmatched,
            "absent": self.absent,
            "identifiable": self.identifiable,
            "identifiable_correct": self.identifiable_correct,
        })
    }
}

/// Look every function of one program up in the image.
fn measure(
    resolver: &KnowledgeResolver,
    context: &ConsumerContext,
    libraries: &Libraries,
    machine: Machine,
    build: &Path,
) -> Result<Value> {
    let sections = parse_map(&read_text(&build.join("program.map"))?);
    let (symbols, code) = read_program(&read(&build.join("program"))?)?;
    let (_, stripped) = read_program(&read(&build.join("program.stripped"))?)?;
    if code != stripped {
        return Err(Error::value("stripping changed the code of the program"));
    }
    let found = functions(&symbols, &sections, |address, end| {
        bytes_at(&stripped, address, end - address)
            .map_or(0, |body| trim_padding(machine, body, 0) as u64)
    });
    let mut tallies = [Tally::default(), Tally::default(), Tally::default()];
    let (mut wrong, mut missed, mut changed) = (Vec::new(), Vec::new(), Vec::new());
    for function in &found {
        let source = ["libc.a", "librelax.a"]
            .into_iter()
            .enumerate()
            .filter(|_| !libraries.is_empty())
            .find_map(|(group, archive)| {
                Some((group, archive, member(&function.section.file, archive)?))
            });
        let tally = &mut tallies[source.map_or(2, |(group, ..)| group)];
        let body = bytes_at(&stripped, function.address, function.size)
            .ok_or_else(|| Error::value("a function reaches out of its section"))?;
        let matches = resolver
            .identify_function_bytes(body, context)
            .map_err(knowledge)?;
        let usable: BTreeSet<&str> = matches
            .iter()
            .filter(|one| one.is_analysis_usable())
            .filter_map(|one| one.symbol_name.as_deref())
            .collect();
        let outcome = classify(&usable, !matches.is_empty(), &function.names);
        tally.add(outcome);
        let described = || {
            json!({
                "address": format!("{:#x}", function.address),
                "size": function.size,
                "file": function.section.file.rsplit('/').next(),
                "program": function.names,
                "image": usable,
                "outcome": format!("{outcome:?}"),
            })
        };
        if outcome == Outcome::Wrong {
            wrong.push(described());
        }
        let Some((_, archive, member)) = source else {
            continue;
        };
        if outcome != Outcome::Correct {
            missed.push(described());
        }
        let key = (
            archive.to_owned(),
            member.to_owned(),
            function.section.name.clone(),
            function.address - function.section.address,
        );
        // Members can share a name: take the one that the bytes came from.
        let Some((origin, difference)) = libraries.get(&key).and_then(|candidates| {
            candidates
                .iter()
                .map(|one| (one, differences(body, &one.code, &one.relocations)))
                .min_by_key(|(_, difference)| difference.len())
        }) else {
            tally.absent += 1;
            continue;
        };
        if !difference.is_empty() {
            changed.push(json!({
                "program": function.names,
                "file": function.section.file.rsplit('/').next(),
                "offsets": difference,
            }));
        }
        let size = body.len();
        if machine.identifiable(body, masked(size, &origin.relocations) as u64) {
            tally.identifiable += 1;
            tally.identifiable_correct += u64::from(outcome == Outcome::Correct);
        }
    }
    Ok(json!({
        "functions": found.len(),
        "libc": tallies[0].json(),
        "relax": tallies[1].json(),
        "other": tallies[2].json(),
        "wrong": wrong,
        "mask_differences": changed,
        "missed": missed,
    }))
}

/// An input section, as the linker map places it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InputSection {
    pub(crate) name: String,
    pub(crate) address: u64,
    pub(crate) size: u64,
    /// `path` or `path(member)`.
    pub(crate) file: String,
}

fn hexadecimal(word: &str) -> Option<u64> {
    u64::from_str_radix(word.strip_prefix("0x")?, 16).ok()
}

/// The input sections of a GNU ld map, ascending by address.
fn parse_map(text: &str) -> Vec<InputSection> {
    let mut lines = text
        .lines()
        .skip_while(|line| *line != "Linker script and memory map")
        .peekable();
    let mut sections = Vec::new();
    while let Some(line) = lines.next() {
        // An input section is indented by one space. What is indented further,
        // or starts with `*`, is a symbol, a fill or a pattern of the script.
        let Some(rest) = line
            .strip_prefix(' ')
            .filter(|rest| !rest.starts_with([' ', '*']))
        else {
            continue;
        };
        let mut words: Vec<&str> = rest.split_whitespace().collect();
        // A long name stands alone, with the rest on the next line.
        if words.len() == 1 {
            if let Some(next) = lines.next_if(|next| next.trim_start().starts_with("0x")) {
                words.extend(next.split_whitespace());
            }
        }
        let [name, address, size, file] = words[..] else {
            continue;
        };
        let (Some(address), Some(size)) = (hexadecimal(address), hexadecimal(size)) else {
            continue;
        };
        if size > 0 {
            sections.push(InputSection {
                name: name.to_owned(),
                address,
                size,
                file: file.to_owned(),
            });
        }
    }
    sections.sort_by_key(|section| section.address);
    sections
}

/// The member a section came from, if it came from the archive `archive`.
fn member<'a>(file: &'a str, archive: &str) -> Option<&'a str> {
    let (path, member) = file.strip_suffix(')')?.rsplit_once('(')?;
    (path.rsplit('/').next() == Some(archive)).then_some(member)
}

/// A symbol in an executable section of the unstripped program.
#[derive(Debug, Clone)]
pub(crate) struct Symbol {
    name: String,
    address: u64,
    size: u64,
    /// `STT_FUNC` or `STT_GNU_IFUNC`.
    function: bool,
}

/// What a function of the program really is.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Function {
    pub(crate) address: u64,
    pub(crate) size: u64,
    /// Every name the program has for this address.
    pub(crate) names: BTreeSet<String>,
    section: InputSection,
}

/// The functions of the program. `length(address, end)` gives the size of one
/// that no symbol sizes, where `end` is the furthest it can reach.
pub(crate) fn functions(
    symbols: &[Symbol],
    sections: &[InputSection],
    length: impl Fn(u64, u64) -> u64,
) -> Vec<Function> {
    let mut at: BTreeMap<u64, Vec<&Symbol>> = BTreeMap::new();
    for symbol in symbols {
        at.entry(symbol.address).or_default().push(symbol);
    }
    let starts: BTreeSet<u64> = symbols
        .iter()
        .filter(|symbol| symbol.function)
        .map(|symbol| symbol.address)
        .collect();
    starts
        .iter()
        .filter_map(|&address| {
            let before = sections.partition_point(|section| section.address <= address);
            let section = sections[..before]
                .last()
                .filter(|section| address - section.address < section.size)?;
            let sized = at[&address]
                .iter()
                .filter(|symbol| symbol.function)
                .map(|symbol| symbol.size)
                .max()
                .unwrap_or(0);
            let size = if sized > 0 {
                sized
            } else {
                let next = starts.range(address + 1..).next();
                let end = section.address + section.size;
                length(address, next.map_or(end, |next| end.min(*next)))
            };
            (size > 0).then(|| Function {
                address,
                size,
                names: at[&address]
                    .iter()
                    .map(|symbol| symbol.name.clone())
                    .collect(),
                section: section.clone(),
            })
        })
        .collect()
}

/// What a lookup of one function of a program gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// One name, and the program has it at this address.
    Correct,
    /// A name that the program does not have at this address.
    Wrong,
    /// Only right names, but more than one: a consumer applies none.
    Ambiguous,
    /// Candidates, none of them trusted.
    Blocked,
    Unmatched,
}

/// How the usable names of a lookup compare with those of the function.
pub fn classify(usable: &BTreeSet<&str>, matched: bool, truth: &BTreeSet<String>) -> Outcome {
    if usable.iter().any(|name| !truth.contains(*name)) {
        return Outcome::Wrong;
    }
    match usable.len() {
        1 => Outcome::Correct,
        0 if matched => Outcome::Blocked,
        0 => Outcome::Unmatched,
        _ => Outcome::Ambiguous,
    }
}

/// Which bytes of a function of `size` bytes its relocations mask.
fn mask(size: usize, relocations: &[Relocation]) -> Vec<bool> {
    let mut mask = vec![false; size];
    for relocation in relocations {
        let start = (relocation.offset as usize).min(size);
        let end = (start + usize::from(relocation.width)).min(size);
        mask[start..end].fill(true);
    }
    mask
}

/// How many bytes of the mask's windows lie in a function of `size` bytes.
pub(crate) fn masked(size: usize, relocations: &[Relocation]) -> usize {
    mask(size, relocations).iter().filter(|byte| **byte).count()
}

/// Offsets where the linked bytes differ from the library's outside its mask.
/// Every byte that only one of the two has is a difference.
pub(crate) fn differences(linked: &[u8], code: &[u8], relocations: &[Relocation]) -> Vec<usize> {
    let length = linked.len().max(code.len());
    let mask = mask(length, relocations);
    (0..length)
        .filter(|&at| {
            linked
                .get(at)
                .zip(code.get(at))
                .is_none_or(|(one, other)| one != other && !mask[at])
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAP: &str = "\
Discarded input sections

 .text.gone     0x0000000000000000       0x10 /t/lib/libc.a(gone.o)

Linker script and memory map

LOAD /t/lib/libc.a
.text           0x0000000000401000      0x100
 *(.text .text.*)
 .text.exit     0x0000000000401000       0x1c /t/lib/libc.a(exit.o)
                0x0000000000401000                exit
 *fill*         0x000000000040101c        0x4
 .text.a_rather_long_name
                0x0000000000401020       0x40 /t/out/librelax.a(relax_one.o)
                0x0000000000401020                relax_one_globals
 .text          0x0000000000401060       0x20 /t/main.o
 .iplt          0x0000000000401080        0x0 linker stubs
";

    fn section(name: &str, address: u64, size: u64, file: &str) -> InputSection {
        InputSection {
            name: name.into(),
            address,
            size,
            file: file.into(),
        }
    }

    #[test]
    fn reads_the_input_sections_of_a_linker_map() {
        assert_eq!(
            parse_map(MAP),
            [
                section(".text.exit", 0x401000, 0x1c, "/t/lib/libc.a(exit.o)"),
                section(
                    ".text.a_rather_long_name",
                    0x401020,
                    0x40,
                    "/t/out/librelax.a(relax_one.o)"
                ),
                section(".text", 0x401060, 0x20, "/t/main.o"),
            ]
        );
    }

    #[test]
    fn tells_the_members_of_one_archive_from_other_files() {
        assert_eq!(member("/t/lib/libc.a(exit.o)", "libc.a"), Some("exit.o"));
        assert_eq!(member("/t/lib/libc.a(exit.o)", "librelax.a"), None);
        assert_eq!(member("/t/lib/glibc.a(exit.o)", "libc.a"), None);
        assert_eq!(member("/t/lib/crt1.o", "libc.a"), None);
    }

    fn symbol(name: &str, address: u64, size: u64, function: bool) -> Symbol {
        Symbol {
            name: name.into(),
            address,
            size,
            function,
        }
    }

    fn names(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn takes_a_function_from_its_symbols_and_its_input_section() {
        let text = section(".text", 0x1000, 0x100, "/t/a.o");
        let symbols = [
            symbol("sized", 0x1000, 0x10, true),
            symbol("alias", 0x1000, 0x10, true),
            symbol("untyped_alias", 0x1000, 0, false),
            symbol("assembly", 0x1020, 0, true),
            symbol("label_inside", 0x1028, 0, false),
            symbol("last", 0x1040, 0, true),
            symbol("nowhere", 0x2000, 4, true),
        ];
        // Padding is what the closure takes off.
        let found = functions(&symbols, std::slice::from_ref(&text), |address, end| {
            end - address - 4
        });
        assert_eq!(
            found,
            [
                Function {
                    address: 0x1000,
                    size: 0x10,
                    names: names(&["alias", "sized", "untyped_alias"]),
                    section: text.clone(),
                },
                Function {
                    address: 0x1020,
                    size: 0x1c,
                    names: names(&["assembly"]),
                    section: text.clone(),
                },
                Function {
                    address: 0x1040,
                    size: 0xbc,
                    names: names(&["last"]),
                    section: text,
                },
            ]
        );
    }

    #[test]
    fn counts_every_name_the_program_does_not_have_as_wrong() {
        let truth = names(&["setjmp", "_setjmp"]);
        let found = |values: &[&'static str]| values.iter().copied().collect::<BTreeSet<_>>();
        assert_eq!(
            classify(&found(&["setjmp"]), true, &truth),
            Outcome::Correct
        );
        assert_eq!(classify(&found(&["longjmp"]), true, &truth), Outcome::Wrong);
        assert_eq!(
            classify(&found(&["setjmp", "longjmp"]), true, &truth),
            Outcome::Wrong
        );
        assert_eq!(
            classify(&found(&["setjmp", "_setjmp"]), true, &truth),
            Outcome::Ambiguous
        );
        assert_eq!(classify(&found(&[]), true, &truth), Outcome::Blocked);
        assert_eq!(classify(&found(&[]), false, &truth), Outcome::Unmatched);
    }

    #[test]
    fn compares_linked_bytes_outside_the_mask_only() {
        let relocation = |offset, width| Relocation {
            offset,
            kind: 2,
            width,
        };
        let windows = [relocation(1, 4), relocation(3, 4), relocation(10, 4)];
        // Windows overlap, and one reaches past the end.
        assert_eq!(masked(12, &windows), 8);
        let code = [0; 12];
        let mut linked = code;
        linked[1] = 1;
        linked[6] = 1;
        linked[11] = 1;
        assert!(differences(&linked, &code, &windows).is_empty());
        linked[0] = 1;
        linked[9] = 1;
        assert_eq!(differences(&linked, &code, &windows), [0, 9]);
        assert_eq!(differences(&linked[..10], &code, &windows), [0, 9, 10, 11]);
    }
}
