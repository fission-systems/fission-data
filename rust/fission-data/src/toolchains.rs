//! The pinned compiler toolchains of `toolchains/toolchains.toml`: what
//! knowledge may be built with, and which versions it never is.
//!
//! [`Pins::check`] holds the rules of the pin file itself; [`dataset_uses`]
//! collects the toolchains that the committed datasets name, and
//! [`Pins::check_use`] judges one of them.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};
use crate::text::{load_json, load_toml, read_text, relative_to, split_lines};
use crate::value::Value;

/// The pin file, below the repository root.
pub const PINS: &str = "toolchains/toolchains.toml";
/// The directory of the knowledge base datasets.
const DATASETS: &str = "datasets";
const SOURCES: &str = "catalog/sources.toml";
/// The compiler families that must declare a held-out version line once they
/// are pinned.
const HOLDOUT_FAMILIES: [&str; 4] = ["gcc", "clang", "rustc", "go"];

/// One archive or package of a toolchain.
#[derive(Debug, Clone)]
pub struct Archive {
    pub url: String,
    pub sha256: String,
    pub bytes: u64,
    pub checksum_origin: String,
}

/// What a toolchain is on one host platform.
#[derive(Debug, Clone)]
pub struct Platform {
    pub platform: String,
    /// The target triple it compiles for by default.
    pub target: String,
    /// The digest of the platform's manifest, for a container image.
    pub manifest: Option<String>,
    pub archives: Vec<Archive>,
}

/// A pinned toolchain: a container image, or archives that run in the image of
/// another toolchain.
#[derive(Debug, Clone)]
pub struct Toolchain {
    pub id: String,
    pub family: String,
    pub version: String,
    /// The compiler inside, where the family is not itself one.
    pub compiler: Option<(String, String)>,
    pub license: String,
    pub image: Option<String>,
    pub environment: Option<String>,
    pub platforms: Vec<Platform>,
}

impl Toolchain {
    /// The families and versions that knowledge built with it was built with.
    pub fn compilers(&self) -> impl Iterator<Item = (&str, &str)> {
        std::iter::once((self.family.as_str(), self.version.as_str())).chain(
            self.compiler
                .iter()
                .map(|(family, version)| (family.as_str(), version.as_str())),
        )
    }

    #[must_use]
    pub fn platform(&self, name: &str) -> Option<&Platform> {
        self.platforms.iter().find(|entry| entry.platform == name)
    }

    /// Whether this is the pin of the compiler `family` `version` for
    /// `target`. A GCC is built for one target, and a compiler that a
    /// toolchain only contains is pinned for the targets of that toolchain,
    /// so both have to be named for one of them.
    fn pins_compiler(&self, family: &str, version: &str, target: Option<&str>) -> bool {
        let builds_for = |target: &str| self.platforms.iter().any(|entry| entry.target == target);
        if self.family == family && self.version == version {
            return family != "gcc" || target.is_none_or(builds_for);
        }
        self.compiler
            .as_ref()
            .is_some_and(|(inner, release)| inner == family && release == version)
            && target.is_some_and(builds_for)
    }
}

/// A version line that no dataset may be built with.
#[derive(Debug, Clone)]
pub struct HeldOut {
    pub family: String,
    pub version: String,
    pub reason: String,
}

/// A toolchain family that cannot be pinned reproducibly.
#[derive(Debug, Clone)]
pub struct Unpinnable {
    pub family: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default)]
pub struct Pins {
    pub toolchains: Vec<Toolchain>,
    pub held_out: Vec<HeldOut>,
    pub unpinnable: Vec<Unpinnable>,
}

/// The package that a compiler record says its compiler came from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Package {
    pub image: Option<String>,
    /// The SHA-256 of each archive.
    pub archives: Vec<String>,
}

/// A toolchain that a dataset names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Use {
    /// Where it is named.
    pub location: String,
    /// The compiler family and version.
    pub compiler: Option<(String, String)>,
    /// The target triple the compiler is said to compile for.
    pub target: Option<String>,
    /// The container image the compiler ran in.
    pub image: Option<String>,
    pub package: Package,
    /// A compiler that a build names and that no record describes.
    pub undescribed: Option<String>,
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

/// The entries of an array of tables that may be absent.
fn tables(table: &Value, key: &str) -> Result<Vec<Value>> {
    match table.entry(key)? {
        Some(entries) => entries.items(),
        None => Ok(Vec::new()),
    }
}

fn archive(entry: &Value) -> Result<Archive> {
    let bytes = match entry.at("bytes")? {
        Value::Int(bytes) => u64::try_from(*bytes).ok(),
        _ => None,
    };
    let url = text(entry, "url")?;
    Ok(Archive {
        bytes: bytes
            .ok_or_else(|| Error::value(format!("{url}: bytes must be a positive integer")))?,
        sha256: text(entry, "sha256")?,
        checksum_origin: text(entry, "checksum_origin")?,
        url,
    })
}

fn platform(entry: &Value) -> Result<Platform> {
    Ok(Platform {
        platform: text(entry, "platform")?,
        target: text(entry, "target")?,
        manifest: optional(entry, "manifest")?,
        archives: tables(entry, "archive")?
            .iter()
            .map(archive)
            .collect::<Result<_>>()?,
    })
}

fn toolchain(entry: &Value) -> Result<Toolchain> {
    let compiler = match (
        optional(entry, "compiler_family")?,
        optional(entry, "compiler_version")?,
    ) {
        (Some(family), Some(version)) => Some((family, version)),
        (None, None) => None,
        _ => {
            return Err(Error::value(
                "compiler_family and compiler_version go together",
            ))
        }
    };
    Ok(Toolchain {
        id: text(entry, "id")?,
        family: text(entry, "family")?,
        version: text(entry, "version")?,
        compiler,
        license: text(entry, "license")?,
        image: optional(entry, "image")?,
        environment: optional(entry, "environment")?,
        platforms: tables(entry, "platform")?
            .iter()
            .map(platform)
            .collect::<Result<_>>()?,
    })
}

/// Whether `version` is a release of the version line `line`: its leading
/// dotted numbers start with those of the line.
#[must_use]
pub fn matches_line(version: &str, line: &str) -> bool {
    let numbers = |text: &str| -> Vec<String> {
        text.split(|c: char| !c.is_ascii_digit() && c != '.')
            .next()
            .unwrap_or_default()
            .split('.')
            .map(str::to_owned)
            .collect()
    };
    numbers(version).starts_with(&numbers(line))
}

fn is_digest_pinned(image: &str) -> bool {
    image.split_once("@sha256:").is_some_and(|(name, digest)| {
        !name.is_empty()
            && digest.len() == 64
            && digest
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

impl Pins {
    /// Reads the pin file of the repository at `root`.
    pub fn load(root: &Path) -> Result<Self> {
        let document = load_toml(&root.join(PINS))?;
        Ok(Self {
            toolchains: tables(&document, "toolchain")?
                .iter()
                .map(toolchain)
                .collect::<Result<_>>()?,
            held_out: tables(&document, "held_out")?
                .iter()
                .map(|entry| {
                    Ok(HeldOut {
                        family: text(entry, "family")?,
                        version: text(entry, "version")?,
                        reason: text(entry, "reason")?,
                    })
                })
                .collect::<Result<_>>()?,
            unpinnable: tables(&document, "unpinnable")?
                .iter()
                .map(|entry| {
                    Ok(Unpinnable {
                        family: text(entry, "family")?,
                        reason: text(entry, "reason")?,
                    })
                })
                .collect::<Result<_>>()?,
        })
    }

    /// The toolchain of an id.
    pub fn toolchain(&self, id: &str) -> Result<&Toolchain> {
        self.toolchains
            .iter()
            .find(|toolchain| toolchain.id == id)
            .ok_or_else(|| Error::value(format!("{id} is not a pinned toolchain")))
    }

    /// The image a toolchain runs in: its own, or that of its environment.
    #[must_use]
    pub fn image_of<'a>(&'a self, toolchain: &'a Toolchain) -> Option<&'a str> {
        toolchain.image.as_deref().or_else(|| {
            let environment = toolchain.environment.as_deref()?;
            self.toolchain(environment).ok()?.image.as_deref()
        })
    }

    /// The image of one platform that a toolchain runs in, named by the digest
    /// of that platform's manifest.
    #[must_use]
    pub fn manifest_image(&self, toolchain: &Toolchain, platform: &str) -> Option<String> {
        let container = match &toolchain.environment {
            Some(environment) => self.toolchain(environment).ok()?,
            None => toolchain,
        };
        let manifest = container.platform(platform)?.manifest.as_deref()?;
        let (name, _) = container.image.as_deref()?.split_once('@')?;
        let repository = name
            .rsplit_once(':')
            .map_or(name, |(repository, _)| repository);
        Some(format!("{repository}@{manifest}"))
    }

    /// The held-out line that `family` `version` belongs to, if it does.
    #[must_use]
    pub fn held_out_line(&self, family: &str, version: &str) -> Option<&HeldOut> {
        self.held_out
            .iter()
            .find(|held| held.family == family && matches_line(version, &held.version))
    }

    /// What is wrong with the pins themselves.
    #[must_use]
    pub fn check(&self) -> Vec<String> {
        let mut errors = Vec::new();
        let mut ids = BTreeSet::new();
        let mut versions = BTreeSet::new();
        for toolchain in &self.toolchains {
            let id = &toolchain.id;
            if !ids.insert(id) {
                errors.push(format!("duplicate toolchain id {id}"));
            }
            if !versions.insert((&toolchain.family, &toolchain.version)) {
                errors.push(format!(
                    "{id}: {} {} is pinned twice",
                    toolchain.family, toolchain.version
                ));
            }
            if self
                .unpinnable
                .iter()
                .any(|entry| entry.family == toolchain.family)
            {
                errors.push(format!(
                    "{id}: {} is recorded as unpinnable, so it cannot be pinned",
                    toolchain.family
                ));
            }
            for (family, version) in toolchain.compilers() {
                if let Some(held) = self.held_out_line(family, version) {
                    errors.push(format!(
                        "{id}: {family} {version} is pinned but held out ({family} {})",
                        held.version
                    ));
                }
            }
            match (&toolchain.image, &toolchain.environment) {
                (Some(image), None) => self.check_image(toolchain, image, &mut errors),
                (None, Some(environment)) => {
                    self.check_archives(toolchain, environment, &mut errors);
                }
                _ => errors.push(format!("{id}: exactly one of image and environment")),
            }
        }
        for family in HOLDOUT_FAMILIES {
            let pinned = self
                .toolchains
                .iter()
                .any(|toolchain| toolchain.family == family);
            if pinned && !self.held_out.iter().any(|held| held.family == family) {
                errors.push(format!("no held-out version is declared for {family}"));
            }
        }
        errors
    }

    fn check_image(&self, toolchain: &Toolchain, image: &str, errors: &mut Vec<String>) {
        let id = &toolchain.id;
        if !is_digest_pinned(image) {
            errors.push(format!("{id}: image is not digest-pinned"));
        } else if !image
            .split_once('@')
            .is_some_and(|(name, _)| name.ends_with(&format!(":{}", toolchain.version)))
        {
            errors.push(format!(
                "{id}: the image tag does not name version {}",
                toolchain.version
            ));
        }
        for platform in &toolchain.platforms {
            if platform.manifest.is_none() || !platform.archives.is_empty() {
                errors.push(format!(
                    "{id}: {}: an image platform has a manifest digest and no archive",
                    platform.platform
                ));
            }
        }
    }

    fn check_archives(&self, toolchain: &Toolchain, environment: &str, errors: &mut Vec<String>) {
        let id = &toolchain.id;
        let environment = self
            .toolchain(environment)
            .ok()
            .filter(|found| found.image.is_some());
        let Some(environment) = environment else {
            errors.push(format!(
                "{id}: environment is not a pinned container image toolchain"
            ));
            return;
        };
        for platform in &toolchain.platforms {
            let name = &platform.platform;
            if environment.platform(name).is_none() {
                errors.push(format!(
                    "{id}: {name}: the environment has no such platform"
                ));
            }
            if platform.manifest.is_some() || platform.archives.is_empty() {
                errors.push(format!(
                    "{id}: {name}: an archive platform has archives and no manifest digest"
                ));
            }
            // Package archives carry package versions of their own.
            if toolchain.compiler.is_none() {
                for archive in &platform.archives {
                    if !archive.url.contains(&toolchain.version) {
                        errors.push(format!(
                            "{id}: {} does not name version {}",
                            archive.url, toolchain.version
                        ));
                    }
                }
            }
        }
    }

    /// Why a dataset may not use what it names, if it may not.
    #[must_use]
    pub fn check_use(&self, used: &Use) -> Option<String> {
        let location = &used.location;
        if let Some(compiler) = &used.undescribed {
            return Some(format!(
                "{location}: names compiler {compiler}, which no compiler record describes"
            ));
        }
        let Some((family, version)) = &used.compiler else {
            let image = used.image.as_ref()?;
            let pinned = self
                .toolchains
                .iter()
                .any(|toolchain| toolchain.image.as_ref() == Some(image));
            return (!pinned).then(|| format!("{location}: toolchain image {image} is not pinned"));
        };
        if let Some(held) = self.held_out_line(family, version) {
            return Some(format!(
                "{location}: built with {family} {version}, which is held out ({family} {})",
                held.version
            ));
        }
        let target = used.target.as_deref();
        let pinned: Vec<&Toolchain> = self
            .toolchains
            .iter()
            .filter(|toolchain| toolchain.pins_compiler(family, version, target))
            .collect();
        if pinned.is_empty() {
            let for_target = target.map_or_else(String::new, |target| format!(" for {target}"));
            return Some(format!(
                "{location}: {family} {version} is not a pinned toolchain{for_target}"
            ));
        }
        let not_the_image = |image: &str| {
            format!("{location}: {image} is not the pinned image of {family} {version}")
        };
        if let Some(image) = used.image.as_deref() {
            if !pinned
                .iter()
                .any(|toolchain| self.image_of(toolchain) == Some(image))
            {
                return Some(not_the_image(image));
            }
        }
        // A package names its image by index or by the manifest of a platform.
        if let Some(image) = used.package.image.as_deref() {
            if !pinned.iter().any(|toolchain| {
                self.image_of(toolchain) == Some(image)
                    || toolchain.platforms.iter().any(|entry| {
                        self.manifest_image(toolchain, &entry.platform).as_deref() == Some(image)
                    })
            }) {
                return Some(not_the_image(image));
            }
        }
        used.package
            .archives
            .iter()
            .find(|sha256| {
                !pinned.iter().any(|toolchain| {
                    toolchain
                        .platforms
                        .iter()
                        .flat_map(|entry| &entry.archives)
                        .any(|archive| archive.sha256 == **sha256)
                })
            })
            .map(|sha256| {
                format!("{location}: {sha256} is not a pinned archive of {family} {version}")
            })
    }
}

fn source_uses(root: &Path, uses: &mut Vec<Use>) -> Result<()> {
    let raw = load_toml(&root.join(SOURCES))?;
    if let Some(image) = optional(raw.at("toolchain")?, "function_toolchain_image")? {
        uses.push(Use {
            location: format!("{SOURCES}: toolchain.function_toolchain_image"),
            image: Some(image),
            ..Use::default()
        });
    }
    // The builds come from the matrix; a fixture may list them in the source
    // catalog itself.
    let sources = crate::matrix::read_catalog(root).unwrap_or_else(|_| raw.clone());
    for table in ["function_build", "type_build"] {
        for build in tables(&sources, table)? {
            uses.push(Use {
                location: format!("{SOURCES}: {}", text(&build, "id")?),
                compiler: Some((text(&build, "compiler")?, text(&build, "compiler_version")?)),
                image: Some(text(&build, "toolchain_image")?),
                ..Use::default()
            });
        }
    }
    Ok(())
}

/// Every file below `directory` with one of the names, in path order.
fn files(directory: &Path, names: &[&str]) -> Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    let entries = match std::fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(found),
        Err(error) => return Err(Error::os(&error, directory)),
    };
    for entry in entries {
        let entry = entry.map_err(|error| Error::os(&error, directory))?;
        let path = entry.path();
        if path.is_dir() {
            found.extend(files(&path, names)?);
        } else if names.iter().any(|name| entry.file_name() == *name) {
            found.push(path);
        }
    }
    found.sort();
    Ok(found)
}

/// The compiler that a manifest names, and the file of its compiler records.
fn manifest_uses(path: &Path, shown: &str, uses: &mut Vec<Use>) -> Result<Option<PathBuf>> {
    let manifest = load_json(path)?;
    if let Some(compiler) = manifest.entry("compiler")? {
        uses.push(Use {
            location: shown.to_owned(),
            compiler: Some((text(compiler, "family")?, text(compiler, "version")?)),
            target: optional(compiler, "target")?,
            ..Use::default()
        });
    }
    let records = match manifest.entry("domains")? {
        Some(domains) => match domains.entry("compiler")? {
            Some(domain) => optional(domain, "jsonl")?,
            None => None,
        },
        None => None,
    };
    Ok(records
        .and_then(|name| Some(path.parent()?.join(name)))
        .filter(|records| records.is_file()))
}

/// What a compiler record says of its compiler.
#[derive(Debug, Clone)]
struct Described {
    compiler: (String, String),
    target: Option<String>,
    package: Package,
}

fn described(record: &Value) -> Result<Described> {
    let payload = record.at("payload")?;
    let descriptor = payload.at("descriptor")?;
    let mut package = Package::default();
    if let Some(found) = descriptor.entry("package")? {
        package.image = optional(found, "image")?;
        for archive in tables(found, "archives")? {
            package.archives.push(archive.as_str()?.to_owned());
        }
    }
    Ok(Described {
        compiler: (text(payload, "family")?, text(descriptor, "version")?),
        target: optional(descriptor, "target")?,
        package,
    })
}

fn records(path: &Path) -> Result<Vec<Value>> {
    let content = read_text(path)?;
    split_lines(&content)
        .into_iter()
        .filter(|line| !line.is_empty())
        .map(crate::json::parse)
        .collect()
}

/// Whether a compiler record names a family and no release of it, as the
/// records that detection rules point at do. No data is built with a family,
/// so there is no pin to check, and a build cannot name such a record.
fn names_no_release(record: &Value) -> Result<bool> {
    let descriptor = record.at("payload")?.at("descriptor")?;
    Ok(*descriptor == Value::table([("scope", Value::str("family"))]))
}

/// The compilers that the records of `paths` name, and the images that builds
/// ran in. A build may name a compiler that another file describes.
fn record_uses(root: &Path, paths: &BTreeSet<PathBuf>, uses: &mut Vec<Use>) -> Result<()> {
    let mut files = Vec::new();
    let mut everywhere = BTreeMap::new();
    for path in paths {
        let records = records(path)?;
        let mut here = BTreeMap::new();
        for record in &records {
            if record.at("record_kind")?.as_str()? == "compiler" && !names_no_release(record)? {
                let id = text(record, "entity_id")?;
                let compiler = described(record)?;
                everywhere.insert(id.clone(), compiler.clone());
                here.insert(id, compiler);
            }
        }
        files.push((relative_to(path, root)?, records, here));
    }
    for (shown, records, here) in &files {
        for record in records {
            let id = text(record, "entity_id")?;
            let location = format!("{shown}: {id}");
            match record.at("record_kind")?.as_str()? {
                // Its own description, not that of another record of its id.
                "compiler" if !names_no_release(record)? => {
                    let own = described(record)?;
                    uses.push(Use {
                        location,
                        compiler: Some(own.compiler),
                        target: own.target,
                        package: own.package,
                        ..Use::default()
                    });
                }
                "build" => {
                    let payload = record.at("payload")?;
                    let reference = text(payload, "compiler_ref")?;
                    let image = optional(payload, "toolchain_image")?;
                    match here.get(&reference).or_else(|| everywhere.get(&reference)) {
                        Some(found) => uses.push(Use {
                            location,
                            compiler: Some(found.compiler.clone()),
                            target: found.target.clone(),
                            image,
                            ..Use::default()
                        }),
                        None => uses.push(Use {
                            location,
                            image,
                            undescribed: Some(reference),
                            ..Use::default()
                        }),
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// The toolchains that the source catalog and the knowledge base datasets
/// name.
pub fn dataset_uses(root: &Path) -> Result<Vec<Use>> {
    let mut uses = Vec::new();
    source_uses(root, &mut uses)?;
    let mut compiler_files = BTreeSet::new();
    for path in files(&root.join(DATASETS), &["compilers.jsonl", "dataset.json"])? {
        if path.file_name().is_some_and(|name| name == "dataset.json") {
            let shown = relative_to(&path, root)?;
            compiler_files.extend(manifest_uses(&path, &shown, &mut uses)?);
        } else {
            compiler_files.insert(path);
        }
    }
    record_uses(root, &compiler_files, &mut uses)?;
    Ok(uses)
}
