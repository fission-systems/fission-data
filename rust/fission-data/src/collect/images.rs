//! The names images of a collection and the report on them.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use fission_kb::names::{self, Input, InputReport};
use object::read::archive::ArchiveFile;
use object::{FileKind, Object as _, ObjectSection as _};
use serde_json::{json, Value};

use super::manifest::{Manifest, Package, Platform};
use super::package::{self, Member};
use super::{downloaded, in_package, own_metadata, publish};
use crate::archive::Limits;
use crate::error::{Error, Result};
use crate::fpk::sha256_hex;

const REPORT: &str = "report.json";
const REPORT_SCHEMA: &str = "fission-data/collect-report/1";
/// Where Debian keeps the licence of a package.
const DOCUMENTATION: &str = "usr/share/doc/";
/// The longest compiler string that is reported, and how many different ones
/// of one library.
const COMPILER_BYTES: usize = 200;
const COMPILERS: usize = 100;

type Members = BTreeMap<String, Member>;
type Counts = BTreeMap<String, u64>;

/// Where the licence of a package was read.
struct Licence {
    /// `None` if the manifest does not list the package that holds the text:
    /// the package links to it, so where it is is known, but it was not read.
    sha256: Option<String>,
    member: String,
    /// Another package of the manifest, if the text is not in this one.
    package: Option<String>,
}

/// One library that was read from a package.
struct Library {
    member: String,
    sha256: String,
    bytes: usize,
    is_archive: bool,
    objects: u64,
    /// Objects that hold each compiler string.
    compilers: Counts,
    /// Set by the build.
    names: InputReport,
}

#[derive(Default)]
struct Read {
    libraries: Vec<Library>,
    /// Selected members that are not read, by reason.
    skipped: Counts,
}

/// The libraries of one image, and for each the package and the library of it
/// that it is.
#[derive(Default)]
struct ImageInputs {
    inputs: Vec<Input>,
    origins: Vec<(usize, usize)>,
}

/// Whether `text` matches `pattern`, in which `*` stands for any characters.
fn wildcard(pattern: &str, text: &str) -> bool {
    let mut parts = pattern.split('*');
    let prefix = parts.next().unwrap_or_default();
    let Some(mut rest) = text.strip_prefix(prefix) else {
        return false;
    };
    let mut parts: Vec<&str> = parts.collect();
    let Some(suffix) = parts.pop() else {
        return rest.is_empty();
    };
    for part in parts {
        let Some(at) = rest.find(part) else {
            return false;
        };
        rest = &rest[at + part.len()..];
    }
    rest.ends_with(suffix)
}

/// Whether the member at `path` is one that `pattern` lists.
fn matches(pattern: &str, path: &str) -> bool {
    let split = |text| str::rsplit_once(text, '/').unwrap_or(("", text));
    let ((directory, name), (parent, file)) = (split(pattern), split(path));
    directory == parent && wildcard(name, file)
}

/// The pinned bytes of the package, as `fetch` stored them.
fn pinned(data: &Path, package: &Package) -> Result<Vec<u8>> {
    let file = downloaded(data, package);
    let name = package.file_name();
    let Some(metadata) = own_metadata(&file)? else {
        return Err(Error::value(format!(
            "{name} has not been fetched: run `cargo xtask collect fetch`"
        )));
    };
    if !metadata.is_file() {
        return Err(Error::value(format!("{name} is not a file")));
    }
    let length =
        |bytes: u64| Error::value(format!("{name}: {bytes} bytes, expected {}", package.size));
    if metadata.len() != package.size {
        return Err(length(metadata.len()));
    }
    let content = fs::read(&file).map_err(|error| Error::os(&error, &file))?;
    // What is checked here is what is read, not the file again.
    if content.len() as u64 != package.size {
        return Err(length(content.len() as u64));
    }
    let digest = sha256_hex(&content);
    if digest != package.sha256 {
        return Err(Error::value(format!(
            "{name}: sha256 {digest}, expected {}",
            package.sha256
        )));
    }
    Ok(content)
}

/// The path a link of the package leads to; `None` if it leaves the package.
fn resolve(path: &str, target: &str, hard: bool) -> Option<String> {
    let parent = path.rsplit_once('/').map_or("", |(parent, _)| parent);
    // A hard link and an absolute target name a path of the package.
    let base = if hard || target.starts_with('/') {
        ""
    } else {
        parent
    };
    let mut parts = Vec::new();
    for part in base.split('/').chain(target.split('/')) {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            _ => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

/// What follows `directory` in `path`, if `path` is `directory` or below it.
fn below<'a>(path: &'a str, directory: &str) -> Option<&'a str> {
    path.strip_prefix(directory)
        .filter(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Reads the licence of one package. Debian links the documentation of some
/// packages to that of another one. Only such a link lets the text be in
/// another package, and it is read only if the manifest lists that package.
/// The directory has one name in every release and architecture, so the other
/// package has to have the version and the platform of this one.
fn licence(index: usize, packages: &[&Package], contents: &[Members]) -> Result<Licence> {
    let source = packages[index].license_source.as_str();
    let mut own = vec![source.to_owned()];
    let mut borrowed = Vec::new();
    for (path, member) in &contents[index] {
        let Member::Link { target, hard } = member else {
            continue;
        };
        let Some(to) = resolve(path, target, *hard)
            .filter(|to| path.starts_with(DOCUMENTATION) && to.starts_with(DOCUMENTATION))
        else {
            continue;
        };
        if let Some(rest) = below(source, path) {
            let moved = format!("{to}{rest}");
            own.push(moved.clone());
            borrowed.push(moved);
        }
        if below(source, &to).is_some() {
            borrowed.push(source.to_owned());
        }
    }
    let found = |members: &Members, paths: &[String]| {
        paths.iter().find_map(|path| match members.get(path) {
            Some(Member::File(text)) if !text.is_empty() => Some((path.clone(), sha256_hex(text))),
            _ => None,
        })
    };
    if let Some((member, sha256)) = found(&contents[index], &own) {
        return Ok(Licence {
            sha256: Some(sha256),
            member,
            package: None,
        });
    }
    let this = packages[index];
    for (other, members) in contents.iter().enumerate() {
        let lender = packages[other];
        if other == index || lender.version != this.version || lender.platform != this.platform {
            continue;
        }
        if let Some((member, sha256)) = found(members, &borrowed) {
            return Ok(Licence {
                sha256: Some(sha256),
                member,
                package: Some(lender.id.clone()),
            });
        }
    }
    match borrowed.into_iter().next() {
        Some(member) => Ok(Licence {
            sha256: None,
            member,
            package: None,
        }),
        None => Err(Error::value(format!(
            "no licence text: {source} is not a file of the package, \
             and its documentation does not link there"
        ))),
    }
}

/// Why a member is not a library that the names builder reads.
fn unreadable(data: &[u8]) -> Option<&'static str> {
    if data.starts_with(b"\x7fELF") {
        None
    } else if data.starts_with(b"!<arch>\n") {
        // A broken archive is the builder's to report.
        ArchiveFile::parse(data)
            .is_ok_and(|archive| archive.members().next().is_none())
            .then_some("empty_archive")
    } else if data.starts_with(b"!<thin>\n") {
        Some("thin_archive")
    } else if data.starts_with(b"BC\xc0\xde") || data.starts_with(b"\xde\xc0\x17\x0b") {
        Some("llvm_bitcode")
    } else if matches!(
        FileKind::parse(data),
        Ok(FileKind::Coff | FileKind::CoffBig)
    ) {
        Some("coff_object")
    } else {
        Some("not_a_library")
    }
}

/// The strings that compilers leave in an object: `.comment` of ELF, and the
/// section that GCC writes its version to in COFF.
fn compiler_strings(object: &[u8]) -> Option<BTreeSet<String>> {
    let file = object::File::parse(object).ok()?;
    let section = match file.format() {
        object::BinaryFormat::Coff => ".rdata$zzz",
        _ => ".comment",
    };
    let data = file.section_by_name(section)?.data().ok()?;
    Some(
        data.split(|byte| *byte == 0)
            .filter_map(|text| std::str::from_utf8(text).ok())
            .map(str::trim)
            .filter(|text| {
                !text.is_empty()
                    && text.len() <= COMPILER_BYTES
                    && !text.chars().any(char::is_control)
            })
            .map(str::to_owned)
            .collect(),
    )
}

/// The object files of a library, and how many hold each compiler string.
fn objects_of(data: &[u8]) -> (u64, Counts) {
    let mut objects = 0;
    let mut compilers = Counts::new();
    let mut count = |content: &[u8]| {
        if !matches!(
            FileKind::parse(content),
            Ok(FileKind::Elf32 | FileKind::Elf64 | FileKind::Coff | FileKind::CoffBig)
        ) {
            return;
        }
        objects += 1;
        for text in compiler_strings(content).unwrap_or_default() {
            if compilers.len() < COMPILERS || compilers.contains_key(&text) {
                *compilers.entry(text).or_default() += 1;
            }
        }
    };
    match ArchiveFile::parse(data) {
        Ok(archive) => {
            for member in archive.members().filter_map(std::result::Result::ok) {
                if let Ok(content) = member.data(data) {
                    count(content);
                }
            }
        }
        Err(_) => count(data),
    }
    (objects, compilers)
}

/// The libraries that a package lists, and what of its list is no library.
fn select(
    package: &Package,
    mut members: Members,
    seen: &mut BTreeSet<(Platform, String, String, String)>,
) -> Result<(Read, Vec<Input>)> {
    // Path, and whether it is listed by itself rather than matched.
    let mut selected: BTreeMap<String, bool> = BTreeMap::new();
    for pattern in &package.members {
        let mut matched = false;
        for path in members.keys().filter(|path| matches(pattern, path)) {
            *selected.entry(path.clone()).or_default() |= !pattern.contains('*');
            matched = true;
        }
        if !matched {
            return Err(Error::value(format!(
                "no member of the package matches {pattern:?}"
            )));
        }
    }
    let mut read = Read::default();
    let mut inputs = Vec::new();
    let version = package.identifier_version();
    for (path, listed) in selected {
        let mut skip = |reason: &str| *read.skipped.entry(reason.to_owned()).or_default() += 1;
        let data = match members.remove(&path) {
            Some(Member::File(data)) => data,
            Some(Member::Link { .. }) if listed => {
                return Err(Error::value(format!(
                    "{path} is a link: list the file that it leads to"
                )));
            }
            _ => {
                skip("link");
                continue;
            }
        };
        if let Some(reason) = unreadable(&data) {
            skip(reason);
            continue;
        }
        let targets =
            names::targets(&data).map_err(|error| Error::value(format!("{path}: {error}")))?;
        if let Some(other) = targets
            .iter()
            .find(|target| **target != package.platform.target())
        {
            return Err(Error::value(format!(
                "{path} holds {} {} code, not {}",
                other.architecture,
                other.os,
                package.platform.name()
            )));
        }
        let sha256 = sha256_hex(&data);
        // The same file under the same name and version tells nothing new.
        let key = (
            package.platform,
            package.library.clone(),
            version.clone(),
            sha256.clone(),
        );
        if !seen.insert(key) {
            skip("duplicate_of_another_input");
            continue;
        }
        let (objects, compilers) = objects_of(&data);
        read.libraries.push(Library {
            member: path.clone(),
            sha256,
            bytes: data.len(),
            is_archive: data.starts_with(b"!<arch>\n"),
            objects,
            compilers,
            names: InputReport::default(),
        });
        inputs.push(Input {
            library: package.library.clone(),
            version: version.clone(),
            file: path.rsplit('/').next().unwrap_or(&path).to_owned(),
            data,
        });
    }
    Ok((read, inputs))
}

fn add(counts: &mut Counts, more: &Counts) {
    for (key, count) in more {
        *counts.entry(key.clone()).or_default() += count;
    }
}

fn compilers_json(compilers: &Counts) -> Value {
    compilers
        .iter()
        .map(|(text, objects)| json!({"text": text, "objects": objects}))
        .collect()
}

fn package_json(package: &Package, licence: &Licence, read: &Read) -> Value {
    let mut skipped = read.skipped.clone();
    let mut compilers = Counts::new();
    let mut totals = [0_u64; 5];
    let inputs: Vec<Value> = read
        .libraries
        .iter()
        .map(|library| {
            let names = &library.names;
            let counts = [
                library.objects,
                names.functions,
                names.identifiable,
                names.usable,
                names.confusable,
            ];
            for (total, count) in totals.iter_mut().zip(counts) {
                *total += count;
            }
            add(&mut skipped, &names.skipped);
            add(&mut compilers, &library.compilers);
            json!({
                "member": library.member,
                "sha256": library.sha256,
                "bytes": library.bytes,
                "objects": library.objects,
                "functions": names.functions,
                "identifiable": names.identifiable,
                "named": names.usable,
                "confusable": names.confusable,
                "skipped": names.skipped,
                "compilers": compilers_json(&library.compilers),
            })
        })
        .collect();
    let [objects, functions, identifiable, named, confusable] = totals;
    let archives = read
        .libraries
        .iter()
        .filter(|library| library.is_archive)
        .count();
    json!({
        "id": package.id,
        "source": package.source.name(),
        "url": package.url,
        "sha256": package.sha256,
        "size": package.size,
        "library": package.library,
        "version": package.version,
        "platform": package.platform.name(),
        "license": package.license,
        "license_source": package.license_source,
        "license_member": licence.member,
        "license_package": licence.package,
        "license_sha256": licence.sha256,
        "license_read": licence.sha256.is_some(),
        "redistribution": package.redistribution,
        "archives": archives,
        "objects": objects,
        "functions": functions,
        "identifiable": identifiable,
        "named": named,
        "confusable": confusable,
        "skipped": skipped,
        "compilers": compilers_json(&compilers),
        "inputs": inputs,
    })
}

/// Builds one names image per platform of the manifest from the files that
/// [`fetch`](super::fetch) stored under `data`, and writes the images and
/// `report.json` to `out`. The same manifest and files give the same bytes.
/// Nothing is written unless all of it can be.
pub fn build(
    manifest: &Manifest,
    data: &Path,
    out: &Path,
    limits: Limits,
    report: &mut dyn FnMut(String),
) -> Result<()> {
    // Neither the order of the manifest nor where the files are shows.
    let mut packages: Vec<&Package> = manifest.packages.iter().collect();
    packages.sort_by(|left, right| left.id.cmp(&right.id));
    let licence_paths: BTreeSet<&str> = packages
        .iter()
        .map(|package| package.license_source.as_str())
        .collect();

    let mut contents = Vec::with_capacity(packages.len());
    for package in &packages {
        let wanted = |path: &str, link: bool| {
            package.members.iter().any(|pattern| matches(pattern, path))
                || licence_paths.contains(path)
                || (path.starts_with(DOCUMENTATION) && (link || path.ends_with("/copyright")))
        };
        let members = pinned(data, package)
            .and_then(|content| package::read(package.source, &content, limits, &wanted));
        contents.push(in_package(package, members)?);
        report(format!("read {}", package.id));
    }
    let licences = (0..packages.len())
        .map(|index| in_package(packages[index], licence(index, &packages, &contents)))
        .collect::<Result<Vec<_>>>()?;
    for (package, licence) in packages.iter().zip(&licences) {
        if licence.sha256.is_none() {
            report(format!(
                "{}: the manifest does not list the package of this version and platform that holds the licence text: not read",
                package.id
            ));
        }
    }

    let mut seen = BTreeSet::new();
    let mut reads = Vec::with_capacity(packages.len());
    let mut platforms: BTreeMap<Platform, ImageInputs> = BTreeMap::new();
    for (index, (package, members)) in packages.iter().zip(contents).enumerate() {
        let (read, inputs) = in_package(package, select(package, members, &mut seen))?;
        for (library, input) in inputs.into_iter().enumerate() {
            let image = platforms.entry(package.platform).or_default();
            image.inputs.push(input);
            image.origins.push((index, library));
        }
        reads.push(read);
    }

    let mut images = Vec::new();
    for platform in Platform::ALL {
        let Some(ImageInputs { inputs, origins }) = platforms.remove(&platform) else {
            continue;
        };
        report(format!(
            "building {} from {} libraries",
            platform.name(),
            inputs.len()
        ));
        let built = names::build(&inputs)
            .map_err(|error| Error::value(format!("{}: {error}", platform.name())))?;
        drop(inputs);
        let mut contributors = BTreeSet::new();
        for ((index, library), names) in origins.into_iter().zip(built.report.inputs) {
            contributors.insert(index);
            reads[index].libraries[library].names = names;
        }
        let file = format!("{}.fpk3", platform.name());
        let confirmed = contributors
            .iter()
            .all(|index| packages[*index].redistribution == "confirmed");
        let ids: Vec<&str> = contributors
            .iter()
            .map(|index| packages[*index].id.as_str())
            .collect();
        let entry = json!({
            "platform": platform.name(),
            "file": file,
            "bytes": built.image.len(),
            "sha256": sha256_hex(&built.image),
            "root_sha256": built.root_sha256.iter().map(|byte| format!("{byte:02x}")).collect::<String>(),
            "functions": built.report.functions,
            "identifiable": built.report.identifiable,
            "named": built.report.usable,
            "confusable": built.report.confusable,
            "skipped": built.report.skipped,
            "redistribution": if confirmed { "confirmed" } else { "unconfirmed" },
            "packages": ids,
        });
        report(format!(
            "{}: {} functions, {} identifiable, {} named",
            platform.name(),
            built.report.functions,
            built.report.identifiable,
            built.report.usable
        ));
        images.push((file, built.image, entry));
    }

    let packages: Vec<Value> = packages
        .iter()
        .zip(&licences)
        .zip(&reads)
        .map(|((package, licence), read)| package_json(package, licence, read))
        .collect();
    let document = json!({
        "schema": REPORT_SCHEMA,
        "manifest_sha256": manifest.sha256,
        "packages": packages,
        "images": images.iter().map(|(.., entry)| entry).collect::<Vec<_>>(),
    });
    fs::create_dir_all(out).map_err(|error| Error::os(&error, out))?;
    for (file, image, _) in &images {
        publish(out, file, image)?;
    }
    publish(out, REPORT, format!("{document:#}\n").as_bytes())?;
    report(format!(
        "ok: {} image(s) and {REPORT} written",
        images.len()
    ));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_star_stands_for_part_of_a_file_name() {
        for (pattern, path, expected) in [
            ("usr/lib/*.a", "usr/lib/libc.a", true),
            ("usr/lib/*.a", "usr/lib/sub/libc.a", false),
            ("usr/lib/*.a", "usr/lib/libc.so", false),
            ("usr/lib/lib*.a", "usr/lib/lib.a", true),
            ("usr/lib/lib*c*.a", "usr/lib/libc.a", true),
            ("usr/lib/lib*c*.a", "usr/lib/libm.a", false),
            ("usr/lib/a*a", "usr/lib/a", false),
            ("usr/lib/libc.a", "usr/lib/libc.a", true),
            ("usr/lib/libc.a", "usr/lib/libc.a.bak", false),
            ("libc.a", "libc.a", true),
        ] {
            assert_eq!(matches(pattern, path), expected, "{pattern} {path}");
        }
    }

    #[test]
    fn a_link_does_not_lead_out_of_its_package() {
        let link = "usr/share/doc/demo-dev";
        assert_eq!(
            resolve(link, "demo-base", false).as_deref(),
            Some("usr/share/doc/demo-base")
        );
        assert_eq!(
            resolve(link, "/usr/share/doc/demo-base", false).as_deref(),
            Some("usr/share/doc/demo-base")
        );
        assert_eq!(
            resolve(link, "../../lib", false).as_deref(),
            Some("usr/lib")
        );
        assert_eq!(resolve(link, "../../../../etc", false), None);
        assert_eq!(
            resolve(link, "./usr/share/doc/x", true).as_deref(),
            Some("usr/share/doc/x")
        );
    }
}
