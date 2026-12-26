//! The compile stage of the native datasets. The pinned source archive is
//! checked here and then unpacked, configured and built in the pinned
//! toolchain. Extraction reads the objects this stage leaves behind and never
//! compiles. A port of the first half of `tools/build_functiondb.py`, shared
//! with the type builds.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use regex::Regex;

use crate::container::{Invocation, Mount, Toolchain};
use crate::error::{Error, Result};
use crate::fpk::sha256_hex;
use crate::json::indented;
use crate::repr::repr_str;
use crate::text::{is_space, join, load_toml, read_bytes, split_lines};
use crate::value::{Key, Value};

/// Where the sources are built in the container. Objects record it as their
/// compilation directory.
pub const BUILD_DIRECTORY: &str = "/tmp/functiondb-build";
/// The manifest of a compile, beside the source tree.
pub const MANIFEST: &str = "compile.json";
const ARCHIVE: &str = "/inputs/source.tar.gz";
/// The static library whose members are the objects.
const LIBRARY: &str = "libz.a";

/// The pinned toolchain and the builds of one kind of `catalog/sources.toml`.
#[derive(Debug)]
pub struct Plan {
    pub image: String,
    pub platform: String,
    /// Each build entry with its `[[source]]`, in catalog order.
    pub builds: Vec<(Value, Value)>,
}

/// The plan of the `[[function_build]]` entries.
pub fn plan(root: &Path) -> Result<Plan> {
    plan_of(root, "function_build")
}

/// The plan of the `[[type_build]]` entries.
pub fn type_plan(root: &Path) -> Result<Plan> {
    plan_of(root, "type_build")
}

fn plan_of(root: &Path, kind: &str) -> Result<Plan> {
    let sources = load_toml(&root.join("catalog/sources.toml"))?;
    let toolchain = sources.at("toolchain")?;
    let text = |key: &str| Ok::<_, Error>(toolchain.at(key)?.as_str()?.to_owned());
    let mut by_id: BTreeMap<Key, Value> = BTreeMap::new();
    for source in sources.at("source")?.items()? {
        by_id.insert(source.at("id")?.key()?, source);
    }
    let mut builds = Vec::new();
    for spec in sources.items_of(kind)? {
        let id = spec.at("source")?;
        let source = by_id.get(&id.key()?).ok_or_else(|| Error::missing(id))?;
        builds.push((spec, source.clone()));
    }
    Ok(Plan {
        image: text("function_toolchain_image")?,
        platform: text("function_toolchain_platform")?,
        builds,
    })
}

/// The id of a build, which is also its directory below an output root.
pub fn build_id(spec: &Value) -> Result<&str> {
    let id = spec.at("id")?.as_str()?;
    let plain = id.split('/').all(|part| !matches!(part, "" | "." | ".."))
        && Path::new(id)
            .components()
            .all(|part| matches!(part, Component::Normal(_)));
    if !plain {
        return Err(Error::value(format!("unsafe build id {}", repr_str(id))));
    }
    Ok(id)
}

/// One member of the static library.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectFile {
    pub name: String,
    pub bytes: u64,
    pub sha256: String,
}

/// What the compile stage leaves for extraction.
#[derive(Debug, Clone)]
pub struct Compiled {
    /// The source tree in the container; the objects are at its top.
    pub source_directory: String,
    /// The same tree on the host.
    pub host_directory: PathBuf,
    /// The members of the library, sorted by name.
    pub objects: Vec<ObjectFile>,
}

/// Rejects members that would be written outside `root` or point elsewhere.
fn check_members(data: &[u8], root: &str) -> Result<()> {
    let broken =
        |error: std::io::Error| Error::type_error(format!("broken source archive: {error}"));
    let below = format!("{root}/");
    let mut archive = tar::Archive::new(flate2::read::MultiGzDecoder::new(data));
    for entry in archive.entries().map_err(broken)? {
        let mut entry = entry.map_err(broken)?;
        let kind = entry.header().entry_type();
        if kind.is_pax_global_extensions() {
            continue;
        }
        let pax_path = entry
            .pax_extensions()
            .map_err(broken)?
            .is_some_and(|mut records| {
                records.any(|record| record.is_ok_and(|record| record.key_bytes() == b"path"))
            });
        let mut name = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
        // `tarfile` drops trailing slashes from a PAX path and from the name
        // of a directory, which an old header without a type marks by ending
        // in one.
        let untyped = entry.header().as_old().linkflag[0] == 0;
        if pax_path || kind.is_dir() || (untyped && name.ends_with('/')) {
            name.truncate(name.trim_end_matches('/').len());
        }
        if name.starts_with('/') || name.split('/').any(|part| part == "..") {
            return Err(Error::value(format!(
                "unsafe archive member {}",
                repr_str(&name)
            )));
        }
        if name != root && !name.starts_with(&below) {
            return Err(Error::value(format!(
                "archive member {} is outside {}",
                repr_str(&name),
                repr_str(root)
            )));
        }
        if kind.is_symlink() || kind.is_hard_link() {
            return Err(Error::value(format!(
                "archive link not allowed: {}",
                repr_str(&name)
            )));
        }
    }
    Ok(())
}

/// The pinned archive of `source` below `inputs`, verified.
fn pinned_archive(inputs: &Path, source: &Value) -> Result<(PathBuf, Vec<u8>)> {
    let url = source.at("archive_url")?.as_str()?;
    let path = join(inputs, url.rsplit('/').next().unwrap_or(url));
    if !path.is_file() {
        return Err(Error::value(format!(
            "missing {}; run tools/fetch_sources.py first",
            path.display()
        )));
    }
    let data = read_bytes(&path)?;
    if Value::Int(data.len() as i128) != *source.at("archive_bytes")?
        || Value::Str(sha256_hex(&data)) != *source.at("archive_sha256")?
    {
        return Err(Error::value(format!(
            "{}: does not match pinned archive digest",
            path.display()
        )));
    }
    Ok((path, data))
}

/// An absolute path to an empty directory, created if need be.
fn empty_directory(path: &Path) -> Result<PathBuf> {
    let path = std::path::absolute(path).map_err(|error| Error::os(&error, path))?;
    std::fs::create_dir_all(&path).map_err(|error| Error::os(&error, &path))?;
    let mut entries = std::fs::read_dir(&path).map_err(|error| Error::os(&error, &path))?;
    if entries.next().is_some() {
        return Err(Error::value(format!(
            "{}: is not an empty directory",
            path.display()
        )));
    }
    Ok(path)
}

fn check_compiler_version(version_output: &str, expected: &Value) -> Result<()> {
    let line = split_lines(version_output).first().copied().unwrap_or("");
    let version = Regex::new(r"\b(\d+\.\d+\.\d+)\b").expect("the version pattern compiles");
    let found = version.find(line).map(|found| found.as_str());
    if found.is_none() || found != expected.as_str().ok() {
        return Err(Error::value(format!(
            "compiler version mismatch: expected {expected}, got {line}"
        )));
    }
    Ok(())
}

/// The member `name` of the library in the source tree. Its name becomes a
/// host path, so it must stay in the tree.
fn object_file(source_directory: &Path, name: &str) -> Result<ObjectFile> {
    if matches!(name, "." | "..") || name.contains(['/', '\\']) {
        return Err(Error::value(format!(
            "unsafe object name {}",
            repr_str(name)
        )));
    }
    let path = source_directory.join(name);
    let metadata = std::fs::symlink_metadata(&path).map_err(|error| Error::os(&error, &path))?;
    if !metadata.is_file() {
        return Err(Error::value(format!(
            "{}: is not a regular file",
            path.display()
        )));
    }
    let data = read_bytes(&path)?;
    Ok(ObjectFile {
        name: name.to_owned(),
        bytes: data.len() as u64,
        sha256: sha256_hex(&data),
    })
}

/// Builds the library of one build entry below the empty directory
/// `work` and writes the manifest of its objects there.
pub fn compile(
    spec: &Value,
    source: &Value,
    inputs: &Path,
    work: &Path,
    tools: &dyn Toolchain,
) -> Result<Compiled> {
    let (archive, data) = pinned_archive(inputs, source)?;
    let archive = std::path::absolute(&archive).map_err(|error| Error::os(&error, &archive))?;
    let root = source.at("archive_root")?.as_str()?;
    check_members(&data, root)?;
    let work = empty_directory(work)?;
    let mounts = [
        Mount {
            host: &work,
            container: BUILD_DIRECTORY,
            read_only: false,
        },
        Mount {
            host: &archive,
            container: ARCHIVE,
            read_only: true,
        },
    ];
    let run = |cwd: &str, env: &[(&str, &str)], command: &[&str]| {
        tools.run(&Invocation {
            mounts: &mounts,
            cwd,
            env,
            command,
        })
    };

    run(
        BUILD_DIRECTORY,
        &[],
        &[
            "tar",
            "-xzpf",
            ARCHIVE,
            "--no-same-owner",
            "-C",
            BUILD_DIRECTORY,
        ],
    )?;
    let host_directory = join(&work, root);
    if !host_directory.is_dir() {
        return Err(Error::value(format!(
            "extracted archive has no root {}",
            repr_str(root)
        )));
    }
    let source_directory = format!("{BUILD_DIRECTORY}/{root}");
    let cwd = source_directory.as_str();

    let compiler = spec.at("compiler")?.as_str()?;
    let compiler_version = spec.at("compiler_version")?;
    check_compiler_version(&run(cwd, &[], &[compiler, "--version"])?, compiler_version)?;
    let flags = spec.at("flags")?.items()?;
    let flag_texts: Vec<&str> = flags.iter().map(Value::as_str).collect::<Result<_>>()?;
    let env = [("CC", compiler), ("AR", "ar"), ("RANLIB", "ranlib")];
    run(cwd, &env, &["./configure", "--static"])?;
    let cflags = format!("CFLAGS={}", flag_texts.join(" "));
    run(cwd, &env, &["make", "-j1", LIBRARY, &cflags])?;

    let listing = run(cwd, &[], &["ar", "t", LIBRARY])?;
    let mut names: Vec<&str> = listing.split(is_space).filter(|n| !n.is_empty()).collect();
    names.sort_unstable();
    let objects: Vec<ObjectFile> = names
        .into_iter()
        .map(|name| object_file(&host_directory, name))
        .collect::<Result<_>>()?;

    let listed = objects
        .iter()
        .map(|object| {
            Value::table([
                ("name", Value::str(&object.name)),
                ("bytes", Value::Int(i128::from(object.bytes))),
                ("sha256", Value::str(&object.sha256)),
            ])
        })
        .collect();
    let manifest = Value::table([
        ("schema_version", Value::Int(1)),
        ("build", spec.at("id")?.clone()),
        ("source_archive_sha256", Value::Str(sha256_hex(&data))),
        ("toolchain_image", Value::str(tools.image())),
        ("toolchain_platform", Value::str(tools.platform())),
        ("compiler", Value::str(compiler)),
        ("compiler_version", compiler_version.clone()),
        ("flags", Value::List(flags)),
        ("source_directory", Value::str(&source_directory)),
        ("objects", Value::List(listed)),
    ]);
    let manifest_path = work.join(MANIFEST);
    std::fs::write(&manifest_path, indented(&manifest)? + "\n")
        .map_err(|error| Error::os(&error, &manifest_path))?;

    Ok(Compiled {
        source_directory,
        host_directory,
        objects,
    })
}
