//! Builds the binaries of the cases in the pinned containers and keeps what
//! the rules can look at.
//!
//! Every archive is checked against its pin before the container reads it, the
//! container has no network, and the binaries stay below `target/`.

use std::fs;
use std::path::{Path, PathBuf};

use fission_kb::detection::RuleSet;

use crate::compilerdb::archive::{fetch, unpack_clang};
use crate::compilerdb::container::{Container, Mount};
use crate::compilerdb::image_reference;
use crate::detection::cases::{self, Case};
use crate::detection::facts::{Binary, Needles};
use crate::detection::{fixture_name, rules, FIXTURES, FIXTURE_SCHEMA, SOURCES};
use crate::error::{Error, Result};
use crate::json::indented;
use crate::kb::common::{invalid, sha256_hex, strings};
use crate::text::read_bytes;
use crate::toolchains::{Pins, Toolchain};
use crate::value::{Map, Value};

/// The platform the binaries are built on.
const PLATFORM: &str = "linux/amd64";
/// Downloaded and unpacked toolchains, outside version control.
const CACHE: &str = "upstream/toolchains";
/// Where the binaries are built.
const WORK: &str = "target/detection";

/// Which cases to capture.
#[derive(Debug, Default)]
pub struct Request {
    /// Names of cases; all of them if empty.
    pub cases: Vec<String>,
    /// Compare with the committed fixtures without writing anything.
    pub check: bool,
}

/// A pinned toolchain and its verified archives.
pub(crate) struct Installed<'a> {
    pub(crate) toolchain: &'a Toolchain,
    pub(crate) archives: Vec<PathBuf>,
}

fn file_name(path: &Path) -> Result<&str> {
    path.file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| Error::value(format!("{}: not a UTF-8 name", path.display())))
}

/// Makes the programs of a toolchain available in the container.
pub(crate) fn install(container: &Container, installed: &Installed<'_>) -> Result<()> {
    let archive_paths = installed
        .archives
        .iter()
        .map(|archive| Ok(format!("/cache/{}", file_name(archive)?)))
        .collect::<Result<Vec<_>>>()?;
    let run = |command: &[&str]| container.exec("/work", command).map(drop);
    match installed.toolchain.family.as_str() {
        // The image of the toolchain is the toolchain.
        "gcc" => Ok(()),
        "clang" => {
            for name in ["clang", "clang++"] {
                run(&[
                    "ln",
                    "-s",
                    "/opt/clang/bin/clang",
                    &format!("/usr/local/bin/{name}"),
                ])?;
            }
            Ok(())
        }
        "rustc" => {
            run(&["mkdir", "-p", "/opt/rust"])?;
            for archive in &archive_paths {
                run(&[
                    "tar",
                    "-xf",
                    archive,
                    "-C",
                    "/opt/rust",
                    "--strip-components=2",
                ])?;
            }
            run(&["ln", "-s", "/opt/rust/bin/rustc", "/usr/local/bin/rustc"])
        }
        "go" => {
            for archive in &archive_paths {
                run(&["tar", "-xzf", archive, "-C", "/opt"])?;
            }
            // The GCC images carry the `go` command of gccgo there.
            run(&["ln", "-sf", "/opt/go/bin/go", "/usr/local/bin/go"])
        }
        "mingw-w64" => {
            let mut command = vec!["dpkg", "--install"];
            command.extend(archive_paths.iter().map(String::as_str));
            run(&command)
        }
        family => Err(invalid(format!("no way to install a {family} toolchain"))),
    }
}

/// An empty directory for the build of a case.
fn work_directory(root: &Path, case: &Case) -> Result<PathBuf> {
    let work = root.join(WORK).join(&case.name);
    if work.exists() {
        fs::remove_dir_all(&work).map_err(|error| Error::os(&error, &work))?;
    }
    fs::create_dir_all(&work).map_err(|error| Error::os(&error, &work))?;
    for source in &case.sources {
        let from = root.join(SOURCES).join(source);
        fs::copy(&from, work.join(source)).map_err(|error| Error::os(&error, &from))?;
    }
    Ok(work)
}

/// The fixtures of one case by file name.
fn capture(
    root: &Path,
    pins: &Pins,
    rules: &RuleSet,
    case: &Case,
) -> Result<Vec<(String, Vec<u8>)>> {
    let cache = root.join(CACHE);
    let primary = pins.toolchain(&case.toolchain)?;
    let image = image_reference(pins, primary, PLATFORM)?;
    let mut installed = Vec::new();
    let mut clang = None;
    for id in std::iter::once(&case.toolchain).chain(&case.with) {
        let toolchain = pins.toolchain(id)?;
        if image_reference(pins, toolchain, PLATFORM)? != image {
            return Err(invalid(format!(
                "case {}: {id} does not run in the image of {}",
                case.name, case.toolchain
            )));
        }
        let pinned = toolchain
            .platform(PLATFORM)
            .map_or(&[][..], |platform| platform.archives.as_slice());
        let mut archives = Vec::new();
        if toolchain.family == "clang" {
            let [archive] = pinned else {
                return Err(invalid(format!("{id}: not one archive")));
            };
            clang = Some(unpack_clang(&cache, archive, &image, PLATFORM)?);
        } else {
            for archive in pinned {
                archives.push(fetch(&cache, archive)?);
            }
        }
        installed.push(Installed {
            toolchain,
            archives,
        });
    }

    fs::create_dir_all(&cache).map_err(|error| Error::os(&error, &cache))?;
    let work = work_directory(root, case)?;
    let mut mounts = vec![
        Mount {
            host: &cache,
            inside: "/cache",
            writable: false,
        },
        Mount {
            host: &work,
            inside: "/work",
            writable: true,
        },
    ];
    if let Some(clang) = &clang {
        mounts.push(Mount {
            host: clang,
            inside: "/opt/clang",
            writable: false,
        });
    }
    let container = Container::start(&image, PLATFORM, &mounts)?;
    for toolchain in &installed {
        install(&container, toolchain)?;
    }
    for command in &case.build {
        let command: Vec<&str> = command.iter().map(String::as_str).collect();
        container.exec("/work", &command)?;
    }
    drop(container);

    let needles = Needles::of(rules)?;
    case.binaries
        .iter()
        .map(|name| {
            let data = read_bytes(&work.join(name))?;
            let full = Binary::parse(&data)?;
            let pruned = full.pruned(&needles);
            if rules.matches(&full.facts()).map_err(detection)?
                != rules.matches(&pruned.facts()).map_err(detection)?
            {
                return Err(invalid(format!(
                    "case {}: {name}: the kept strings do not give the answer of the whole binary",
                    case.name
                )));
            }
            let value = fixture(
                root, case, name, &installed, &image, &data, &needles, &pruned,
            )?;
            Ok((
                fixture_name(&case.name, name),
                (indented(&value)? + "\n").into_bytes(),
            ))
        })
        .collect()
}

fn detection(error: fission_kb::error::Error) -> Error {
    Error::value(error.to_string())
}

#[allow(clippy::too_many_arguments)]
fn fixture(
    root: &Path,
    case: &Case,
    binary: &str,
    installed: &[Installed<'_>],
    image: &str,
    data: &[u8],
    needles: &Needles,
    facts: &Binary,
) -> Result<Value> {
    let toolchains = installed
        .iter()
        .map(|installed| {
            let toolchain = installed.toolchain;
            let archives: Vec<&str> = toolchain
                .platform(PLATFORM)
                .into_iter()
                .flat_map(|platform| &platform.archives)
                .map(|archive| archive.sha256.as_str())
                .collect();
            Value::table([
                ("id", Value::str(toolchain.id.as_str())),
                ("family", Value::str(toolchain.family.as_str())),
                ("version", Value::str(toolchain.version.as_str())),
                ("archives", strings(&archives)),
            ])
        })
        .collect();
    let sources = case
        .sources
        .iter()
        .map(|source| {
            let bytes = read_bytes(&root.join(SOURCES).join(source))?;
            Ok((source.clone(), Value::Str(sha256_hex(&bytes))))
        })
        .collect::<Result<Map>>()?;
    Ok(Value::table([
        ("schema", Value::str(FIXTURE_SCHEMA)),
        ("case", Value::str(case.name.as_str())),
        ("binary", Value::str(binary)),
        ("platform", Value::str(PLATFORM)),
        ("image", Value::str(image)),
        ("toolchains", Value::List(toolchains)),
        ("sources", Value::Dict(sources)),
        (
            "commands",
            Value::List(case.build.iter().map(strings).collect()),
        ),
        ("sha256", Value::Str(sha256_hex(data))),
        ("bytes", Value::Int(data.len() as i128)),
        ("needles_sha256", Value::Str(needles.sha256(facts.format))),
        ("facts", facts.to_value()?),
    ]))
}

/// Captures the cases of `request` and writes or compares their fixtures.
pub fn run(root: &Path, request: &Request, report: &mut dyn FnMut(&str)) -> Result<()> {
    let pins = Pins::load(root)?;
    let rules = rules(root)?;
    let cases = cases::load(root)?;
    for name in &request.cases {
        if !cases.iter().any(|case| case.name == *name) {
            return Err(invalid(format!("no case is called {name}")));
        }
    }
    let directory = root.join(FIXTURES);
    fs::create_dir_all(&directory).map_err(|error| Error::os(&error, &directory))?;
    let mut different = Vec::new();
    for case in &cases {
        if !request.cases.is_empty() && !request.cases.contains(&case.name) {
            continue;
        }
        for (name, bytes) in capture(root, &pins, &rules, case)? {
            let path = directory.join(&name);
            if !request.check {
                fs::write(&path, bytes).map_err(|error| Error::os(&error, &path))?;
                report(&format!("captured {name}"));
            } else if read_bytes(&path).is_ok_and(|committed| committed == bytes) {
                report(&format!("unchanged {name}"));
            } else {
                report(&format!("DIFFERENT {name}"));
                different.push(name);
            }
        }
    }
    if different.is_empty() {
        Ok(())
    } else {
        Err(invalid(format!(
            "{} fixture(s) differ from what the pinned toolchains give",
            different.len()
        )))
    }
}
