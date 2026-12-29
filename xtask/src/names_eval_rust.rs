//! `cargo xtask names-eval-rust`: what a names-only image of the Rust standard
//! library names in stripped programs, and whether it names any function wrong
//! (docs/FKB_NAMES_ELF.md).
//!
//! `scripts/rust-std-names-build.sh` installs the pinned rustc in the pinned GCC
//! container, copies the rlibs of its standard library and builds programs that
//! link them. The image is built here from those rlibs. The truth about a
//! program is the symbol table of the unstripped file; the bytes that are looked
//! up are those of the stripped file.
//!
//! Names are compared as a consumer shows them, demangled without hashes and
//! without the crate that instantiated a generic function. A function of a
//! program counts as one of the standard library when a library has a function
//! of one of its paths, so that no linker map is needed and the linker is the
//! one that rustc uses by itself. Without a map, a program that compiles its own
//! copy of a library function cannot be told from a linker that changed it, so
//! differing code is reported and does not fail the run.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use fission_data::error::{Error, Result};
use fission_data::toolchains::{Archive, Pins, Platform, Toolchain};
use fission_kb::fpk3::reader::{Fpk3Reader, OpenOptions};
use fission_kb::names::elf::{read_library, trim_padding, ElfFunction, Machine};
use fission_kb::names::{build, Input};
use fission_kb::resolver::KnowledgeResolver;
use fission_kb::target::ConsumerContext;
use serde_json::{json, Value};

use crate::names_eval::{
    bytes_at, differences, functions, hex, knowledge, masked, percent, read, read_program,
    read_text, run_in_container, InputSection, Outcome, Tally, PLATFORMS,
};

/// The pinned toolchain whose standard library is measured.
const RUSTC: &str = "rustc-1.100.1";

/// The builds of the program: the default release profile, and fat LTO, with
/// which the compiler generates the code of the library again.
const PROGRAMS: [&str; 2] = ["release", "lto"];

/// How many differing offsets of one function the report lists.
const LISTED_OFFSETS: usize = 16;

pub struct Options {
    /// Directory of the builds and reports.
    pub work: PathBuf,
    pub architectures: Vec<String>,
    /// Build the libraries and programs first.
    pub build: bool,
}

/// Build, measure and report. Fails when a function of a program got a wrong
/// name.
pub fn run(root: &Path, options: &Options) -> Result<()> {
    let pins = Pins::load(root)?;
    let toolchain = pins.toolchain(RUSTC)?;
    let mut failed = Vec::new();
    for architecture in &options.architectures {
        let (_, platform, machine) = *PLATFORMS
            .iter()
            .find(|(name, ..)| name == architecture)
            .ok_or_else(|| Error::value(format!("unknown architecture {architecture:?}")))?;
        let work = options.work.join(architecture);
        if options.build {
            build_in_container(root, &pins, toolchain, platform, &work)?;
        }
        let report = evaluate(architecture, machine, &toolchain.version, &work)?;
        let path = work.join("report.json");
        std::fs::write(&path, format!("{report:#}\n")).map_err(|error| Error::os(&error, &path))?;
        println!("{architecture} image: {}", report["image"]);
        for variant in PROGRAMS {
            let program = &report["programs"][variant];
            println!("{architecture} {variant}: {}", summary(program));
            for one in program["wrong"].as_array().into_iter().flatten() {
                println!("  wrong: {} was named {}", one["program"], one["image"]);
            }
            if program["wrong"]
                .as_array()
                .is_some_and(|list| !list.is_empty())
            {
                failed.push(format!("{architecture} {variant}: wrong names in {path:?}"));
            }
        }
    }
    if !failed.is_empty() {
        return Err(Error::value(failed.join("; ")));
    }
    Ok(())
}

fn summary(program: &Value) -> String {
    let count = |group: &str, key: &str| program[group][key].as_u64().unwrap_or(0);
    let correct = count("std", "correct") + count("other", "correct");
    let wrong = count("std", "wrong") + count("other", "wrong");
    let (found, all) = (count("std", "correct"), count("std", "functions"));
    let identifiable = count("std", "identifiable");
    let identified = count("std", "identifiable_correct");
    format!(
        "precision {correct}/{} ({}); std recall {found}/{all} ({}), of identifiable {identified}/{identifiable} ({}); {} other functions; {} with other code than the library's",
        correct + wrong,
        percent(correct, correct + wrong),
        percent(found, all),
        percent(identified, identifiable),
        count("other", "functions"),
        program["different_code"].as_array().map_or(0, Vec::len),
    )
}

fn build_in_container(
    root: &Path,
    pins: &Pins,
    toolchain: &Toolchain,
    platform: &str,
    work: &Path,
) -> Result<()> {
    let image = pins
        .image_of(toolchain)
        .ok_or_else(|| Error::value(format!("{RUSTC} names no environment image")))?;
    let pinned = toolchain
        .platform(platform)
        .ok_or_else(|| Error::value(format!("{RUSTC} is not pinned for {platform}")))?;
    let (compiler, library) = archives(pinned)?;
    run_in_container(
        root,
        platform,
        image,
        work,
        "rust-std-names-build.sh",
        &[
            &compiler.url,
            &compiler.sha256,
            &library.url,
            &library.sha256,
        ],
    )
}

/// The name of the crate that an rlib of the standard library holds.
fn crate_name(file: &str) -> Option<&str> {
    let stem = file.strip_prefix("lib")?.strip_suffix(".rlib")?;
    let (name, hash) = stem.rsplit_once('-')?;
    (!name.is_empty() && !hash.is_empty()).then_some(name)
}

/// The compiler and the standard library among the archives of a platform.
fn archives(platform: &Platform) -> Result<(&Archive, &Archive)> {
    let named = |prefix: &str| {
        platform
            .archives
            .iter()
            .find(|archive| {
                let file = archive.url.rsplit('/').next();
                file.is_some_and(|file| file.starts_with(prefix))
            })
            .ok_or_else(|| Error::value(format!("{} has no {prefix}* archive", platform.platform)))
    };
    Ok((named("rustc-")?, named("rust-std-")?))
}

/// What a consumer shows of a symbol.
fn path(symbol: &str) -> String {
    // Rust code also gets numbered local copies; C names keep what they have.
    let rust = symbol.starts_with("_R") || symbol.starts_with("_ZN");
    let symbol = symbol
        .rsplit_once('.')
        .filter(|(_, number)| rust && number.bytes().all(|byte| byte.is_ascii_digit()))
        .map_or(symbol, |(name, _)| name);
    let symbol = symbol
        .strip_suffix(".llvm")
        .filter(|_| rust)
        .unwrap_or(symbol);
    format!("{:#}", rustc_demangle::demangle(symbol))
}

/// How the usable names of a lookup compare with the paths of the function.
fn outcome(usable: &BTreeSet<&str>, matched: bool, truth: &BTreeSet<String>) -> Outcome {
    let paths: Vec<String> = usable.iter().map(|name| path(name)).collect();
    if paths.iter().any(|path| !truth.contains(path)) {
        return Outcome::Wrong;
    }
    // A consumer applies a name only when it is given one.
    match usable.len() {
        1 => Outcome::Correct,
        0 if matched => Outcome::Blocked,
        0 => Outcome::Unmatched,
        _ => Outcome::Ambiguous,
    }
}

/// The functions of the libraries under the path of every name of each.
type Library = BTreeMap<String, Vec<ElfFunction>>;

fn by_name(functions: Vec<ElfFunction>) -> Library {
    let mut library = Library::new();
    for function in functions {
        let paths: BTreeSet<String> = std::iter::once(&function.name)
            .chain(&function.aliases)
            .map(|name| path(name))
            .collect();
        for path in paths {
            library.entry(path).or_default().push(function.clone());
        }
    }
    library
}

/// How a function of a program stands to the standard library.
#[derive(Debug, PartialEq, Eq)]
struct Standing {
    /// Offsets where the program's bytes differ from the closest function of
    /// the same name in the libraries, outside its relocation mask.
    differences: Vec<usize>,
    /// Whether that function has enough code to identify.
    identifiable: bool,
}

/// `None` when no library function has a path that the program has here.
fn standing(
    library: &Library,
    paths: &BTreeSet<String>,
    body: &[u8],
    machine: Machine,
) -> Option<Standing> {
    let (changed, closest) = paths
        .iter()
        .filter_map(|path| library.get(path))
        .flatten()
        .map(|one| (differences(body, &one.code, &one.relocations), one))
        .min_by_key(|(changed, _)| changed.len())?;
    Some(Standing {
        identifiable: machine.identifiable(body, masked(body.len(), &closest.relocations) as u64),
        differences: changed,
    })
}

/// The rlibs that the build script copied, in the order of their file names.
fn rlibs(directory: &Path, version: &str) -> Result<Vec<Input>> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(directory).map_err(|error| Error::os(&error, directory))? {
        let path = entry.map_err(|error| Error::os(&error, directory))?.path();
        files.push(path);
    }
    files.sort();
    files
        .iter()
        .map(|path| {
            let file = path.file_name().and_then(|file| file.to_str());
            let (file, library) = file
                .and_then(|file| Some((file, crate_name(file)?)))
                .ok_or_else(|| Error::value(format!("{path:?} is not an rlib of a crate")))?;
            Ok(Input {
                library: library.to_owned(),
                version: version.to_owned(),
                file: file.to_owned(),
                data: read(path)?,
            })
        })
        .collect()
}

fn evaluate(architecture: &str, machine: Machine, version: &str, work: &Path) -> Result<Value> {
    let inputs = rlibs(&work.join("lib"), version)?;
    let mut read_functions = Vec::new();
    for input in &inputs {
        read_functions.extend(read_library(&input.data).map_err(knowledge)?.functions);
    }
    let library = by_name(read_functions);
    let built = build(&inputs).map_err(knowledge)?;
    let image = work.join("rust-std.fpk3");
    std::fs::write(&image, &built.image).map_err(|error| Error::os(&error, &image))?;
    let reader = Fpk3Reader::from_bytes(
        built.image.clone(),
        &OpenOptions::with_expected_root(built.root_sha256),
    )
    .map_err(|error| Error::value(error.to_string()))?;
    let resolver = KnowledgeResolver::from_fpk3(reader);
    let context = ConsumerContext::new("rust", built.target.clone());
    let mut programs = serde_json::Map::new();
    for variant in PROGRAMS {
        let measured = measure(&resolver, &context, &library, machine, &work.join(variant))?;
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

/// Look every function of one program up in the image.
fn measure(
    resolver: &KnowledgeResolver,
    context: &ConsumerContext,
    library: &Library,
    machine: Machine,
    build: &Path,
) -> Result<Value> {
    let (symbols, code) = read_program(&read(&build.join("program"))?)?;
    let (_, stripped) = read_program(&read(&build.join("program.stripped"))?)?;
    if code != stripped {
        return Err(Error::value("stripping changed the code of the program"));
    }
    let mut sections: Vec<InputSection> = stripped
        .iter()
        .map(|(address, data)| InputSection {
            name: String::new(),
            address: *address,
            size: data.len() as u64,
            file: String::new(),
        })
        .collect();
    sections.sort_by_key(|section| section.address);
    let found = functions(&symbols, &sections, |address, end| {
        bytes_at(&stripped, address, end - address)
            .map_or(0, |body| trim_padding(machine, body, 0) as u64)
    });
    let (mut standard, mut other) = (Tally::default(), Tally::default());
    let (mut wrong, mut missed, mut changed) = (Vec::new(), Vec::new(), Vec::new());
    for function in &found {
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
        let paths: BTreeSet<String> = function.names.iter().map(|name| path(name)).collect();
        let outcome = outcome(&usable, !matches.is_empty(), &paths);
        let standing = standing(library, &paths, body, machine);
        let tally = if standing.is_some() {
            &mut standard
        } else {
            &mut other
        };
        tally.add(outcome);
        let described = || {
            json!({
                "address": format!("{:#x}", function.address),
                "size": function.size,
                "program": function.names,
                "image": usable,
                "outcome": format!("{outcome:?}"),
            })
        };
        if outcome == Outcome::Wrong {
            wrong.push(described());
        }
        let Some(standing) = standing else {
            continue;
        };
        if outcome != Outcome::Correct {
            missed.push(described());
        }
        if !standing.differences.is_empty() {
            changed.push(json!({
                "program": function.names,
                "differences": standing.differences.len(),
                "offsets": standing.differences.iter().take(LISTED_OFFSETS).collect::<Vec<_>>(),
            }));
        }
        if standing.identifiable {
            tally.identifiable += 1;
            tally.identifiable_correct += u64::from(outcome == Outcome::Correct);
        }
    }
    Ok(json!({
        "functions": found.len(),
        "std": standard.json(),
        "other": other.json(),
        "wrong": wrong,
        "different_code": changed,
        "missed": missed,
    }))
}

#[cfg(test)]
mod tests {
    use fission_kb::names::elf::Binding;
    use fission_kb::names::Relocation;

    use super::*;

    #[test]
    fn takes_the_crate_name_of_an_rlib() {
        assert_eq!(crate_name("libstd-f15d3db3743b9a37.rlib"), Some("std"));
        assert_eq!(
            crate_name("libcompiler_builtins-0a1b2c3d4e5f6071.rlib"),
            Some("compiler_builtins")
        );
        assert_eq!(crate_name("libstd.a"), None);
        assert_eq!(crate_name("libstd.rlib"), None);
        assert_eq!(crate_name("std-f15d3db3743b9a37.rlib"), None);
    }

    fn archive(url: &str) -> Archive {
        Archive {
            url: url.to_owned(),
            sha256: "0".repeat(64),
            bytes: 1,
            checksum_origin: "publisher-manifest".to_owned(),
        }
    }

    fn platform(urls: &[&str]) -> Platform {
        Platform {
            platform: "linux/amd64".to_owned(),
            target: "x86_64-unknown-linux-gnu".to_owned(),
            manifest: None,
            archives: urls.iter().map(|url| archive(url)).collect(),
        }
    }

    #[test]
    fn takes_the_compiler_and_the_standard_library_by_their_file_names() {
        let both = platform(&[
            "https://example.org/dist/rust-std-1.0.0-t.tar.xz",
            "https://example.org/dist/rustc-1.0.0-t.tar.xz",
        ]);
        let (compiler, library) = archives(&both).expect("both are there");
        assert!(compiler.url.ends_with("/rustc-1.0.0-t.tar.xz"));
        assert!(library.url.ends_with("/rust-std-1.0.0-t.tar.xz"));
        let one = platform(&["https://example.org/dist/rustc-1.0.0-t.tar.xz"]);
        assert!(archives(&one).is_err());
    }

    fn function(name: &str, aliases: &[&str], code: &[u8], windows: &[(u64, u8)]) -> ElfFunction {
        ElfFunction {
            name: name.to_owned(),
            aliases: aliases.iter().map(|alias| (*alias).to_owned()).collect(),
            binding: Binding::Global,
            member: "a.o#0".to_owned(),
            section: ".text".to_owned(),
            address: 0,
            code: code.to_vec(),
            relocations: windows
                .iter()
                .map(|&(offset, width)| Relocation {
                    offset: offset as _,
                    kind: 4,
                    width: width as _,
                })
                .collect(),
        }
    }

    fn names(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    const IN_LIBRARY: &str =
        "_RNvXs1g_NtCs25zxrg8kZAJ_4core3fmtRNtNtCsjPaSTdtKURI_3std4path6PrefixNtB6_5Debug3fmtBA_";
    const IN_PROGRAM: &str = "_RNvXs1g_NtCs25zxrg8kZAJ_4core3fmtRNtNtCsjPaSTdtKURI_3std4path6PrefixNtB6_5Debug3fmtCseHrIZZILvQH_7program";
    const PATH: &str = "<&std::path::Prefix as core::fmt::Debug>::fmt";

    #[test]
    fn a_path_names_neither_hashes_nor_the_instantiating_crate() {
        assert_eq!(path(IN_LIBRARY), PATH);
        assert_eq!(path(IN_PROGRAM), PATH);
        assert_eq!(path(&format!("{IN_LIBRARY}.580")), PATH);
        assert_eq!(
            path(&format!("{IN_LIBRARY}.llvm.6821531213803729765")),
            PATH
        );
        assert_eq!(path("memcpy"), "memcpy");
        assert_eq!(path("memcpy.constprop.0"), "memcpy.constprop.0");
    }

    #[test]
    fn judges_a_name_by_its_path_and_ambiguity_by_the_names_given() {
        let truth = names(&[PATH]);
        let found = |values: &[&'static str]| values.iter().copied().collect::<BTreeSet<_>>();
        assert_eq!(
            outcome(&found(&[IN_LIBRARY]), true, &truth),
            Outcome::Correct
        );
        assert_eq!(
            outcome(&found(&[IN_LIBRARY, IN_PROGRAM]), true, &truth),
            Outcome::Ambiguous
        );
        assert_eq!(outcome(&found(&["memcpy"]), true, &truth), Outcome::Wrong);
        assert_eq!(outcome(&found(&[]), true, &truth), Outcome::Blocked);
        assert_eq!(outcome(&found(&[]), false, &truth), Outcome::Unmatched);
    }

    #[test]
    fn finds_a_library_function_under_the_path_of_its_name() {
        let library = by_name(vec![function(IN_LIBRARY, &[], &[1; 16], &[])]);
        assert_eq!(library[PATH].len(), 1);
    }

    #[test]
    fn finds_a_library_function_under_each_of_its_names() {
        let library = by_name(vec![
            function("one", &["uno"], &[1; 16], &[]),
            function("one", &[], &[2; 16], &[]),
        ]);
        assert_eq!(library["one"].len(), 2);
        assert_eq!(library["uno"].len(), 1);
    }

    #[test]
    fn a_function_without_a_library_name_is_not_of_the_standard_library() {
        let library = by_name(vec![function("one", &[], &[1; 16], &[])]);
        let found = standing(&library, &names(&["main"]), &[1; 16], Machine::X86_64);
        assert_eq!(found, None);
    }

    #[test]
    fn compares_with_the_closest_function_of_the_same_name() {
        let library = by_name(vec![
            function("one", &[], &[1; 16], &[]),
            function("one", &[], &[2; 16], &[(4, 4)]),
        ]);
        let mut body = [2; 16];
        body[5] = 9;
        body[12] = 9;
        let found = standing(&library, &names(&["one"]), &body, Machine::X86_64);
        assert_eq!(
            found,
            Some(Standing {
                differences: vec![12],
                identifiable: Machine::X86_64.identifiable(&body, 4),
            })
        );
    }

    #[test]
    fn a_short_function_is_not_identifiable() {
        let library = by_name(vec![function("one", &[], &[0xc3; 4], &[])]);
        let found = standing(&library, &names(&["one"]), &[0xc3; 4], Machine::X86_64);
        assert_eq!(
            found,
            Some(Standing {
                differences: Vec::new(),
                identifiable: false,
            })
        );
    }
}
