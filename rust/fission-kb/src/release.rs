//! The manifests of a knowledge base release (ADR 0005, design section 12).
//!
//! - `fission-kb.json` ([`ReleaseManifest`]) is inside each runtime archive. It
//!   lists every other member with its size and digest, so it holds no digest
//!   of itself or of the archive.
//! - `fission-kb-X.Y.Z-distribution.json` ([`DistributionManifest`]) is outside
//!   the archives. It holds the digests of the archives and of each release
//!   manifest, and nothing that is computed after it.
//!
//! Digests go one way: image, release manifest, archive, distribution
//! manifest, then `SHA256SUMS` and the attestation.
//!
//! Parsing is strict: the canonical JSON profile (no duplicate keys, no
//! floating-point numbers), a known schema, exactly the fields of that schema
//! written in its shapes, and checked values. A new field needs a new schema
//! version.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{ErrorKind, Read};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::canonical::{canonical_json, parse_strict_json, sha256_hex, CanonicalError};
use crate::fpk3::deep::{container, spec, Fpk3Error, Limits};

/// Schema of `fission-kb.json`.
pub const RELEASE_MANIFEST_SCHEMA: &str = "fission-kb/release-manifest/1";
/// Schema of the distribution manifest.
pub const DISTRIBUTION_MANIFEST_SCHEMA: &str = "fission-kb/distribution-manifest/1";

/// The release manifest's own path in the runtime archive.
pub const RELEASE_MANIFEST_PATH: &str = "fission-kb.json";
/// The FPK3 image's path in the runtime archive.
pub const IMAGE_PATH: &str = "signatures/generation.fpk3";
/// The license texts' path in the runtime archive.
pub const NOTICE_PATH: &str = "NOTICE";
/// The checksum file's path in the runtime archive. It covers the image and
/// `NOTICE`.
pub const CHECKSUMS_PATH: &str = "SHA256SUMS";

/// The nine knowledge domains. A release manifest lists all of them.
pub const DOMAINS: [&str; 9] = [
    "compiler",
    "function",
    "library",
    "pattern",
    "provenance",
    "runtime",
    "semantic",
    "symbol",
    "type",
];

/// The languages of the capability matrix (design section 13).
pub const LANGUAGES: [&str; 4] = ["c", "cpp", "rust", "go"];

/// The members of the runtime archive that the release manifest lists as
/// `artifacts`, in path order. The image has its own entry.
const ARTIFACT_PATHS: [&str; 2] = [NOTICE_PATH, CHECKSUMS_PATH];

type Result<T> = std::result::Result<T, ManifestError>;

/// Why a release manifest or a distribution manifest was refused.
#[derive(Debug)]
#[non_exhaustive]
pub enum ManifestError {
    /// Not JSON of the canonical profile, for example with a duplicate key.
    Json(CanonicalError),
    /// The schema is missing or is one this reader does not know.
    UnsupportedSchema { found: String },
    /// A field is unknown, missing or of the wrong type.
    Shape(String),
    /// One of the nine domains is not listed.
    MissingDomain(String),
    /// A domain that is not one of the nine is listed.
    UnknownDomain(String),
    /// A member path could escape the directory it is written to.
    UnsafePath(String),
    /// The manifest lists itself.
    SelfReference(String),
    /// A field holds a value the manifest does not allow.
    Invalid { field: String, detail: String },
    /// The FPK3 image cannot be read.
    Image(Fpk3Error),
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(error) => write!(f, "invalid JSON: {error}"),
            Self::UnsupportedSchema { found } => write!(f, "unsupported manifest schema {found}"),
            Self::Shape(message) => write!(f, "invalid manifest: {message}"),
            Self::MissingDomain(domain) => write!(f, "the domain {domain} is not listed"),
            Self::UnknownDomain(domain) => write!(f, "{domain:?} is not a knowledge domain"),
            Self::UnsafePath(path) => write!(f, "unsafe member path {path:?}"),
            Self::SelfReference(path) => write!(f, "the manifest lists itself as {path}"),
            Self::Invalid { field, detail } => write!(f, "{field}: {detail}"),
            Self::Image(error) => write!(f, "FPK3 image: {error}"),
        }
    }
}

impl std::error::Error for ManifestError {}

impl From<CanonicalError> for ManifestError {
    fn from(error: CanonicalError) -> Self {
        Self::Json(error)
    }
}

fn invalid(field: impl Into<String>, detail: impl Into<String>) -> ManifestError {
    ManifestError::Invalid {
        field: field.into(),
        detail: detail.into(),
    }
}

/// Whether `text` is the lowercase hex of `bytes` bytes.
fn is_hex(text: &str, bytes: usize) -> bool {
    text.len() == bytes * 2
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn check_sha256(field: &str, text: &str) -> Result<()> {
    if is_sha256(text) {
        Ok(())
    } else {
        Err(invalid(field, "expected 64 lowercase hex characters"))
    }
}

fn check_commit(field: &str, text: &str) -> Result<()> {
    if is_hex(text, 20) {
        Ok(())
    } else {
        Err(invalid(field, "expected a full commit SHA"))
    }
}

fn check_text(field: &str, text: &str) -> Result<()> {
    if text.is_empty() {
        Err(invalid(field, "must not be empty"))
    } else {
        Ok(())
    }
}

fn check_size(field: &str, bytes: u64) -> Result<()> {
    if bytes == 0 {
        Err(invalid(field, "must not be zero"))
    } else {
        Ok(())
    }
}

pub(crate) fn is_sha256(text: &str) -> bool {
    is_hex(text, 32)
}

/// Whether `text` is a release version, `MAJOR.MINOR.PATCH` in plain numbers.
#[must_use]
pub fn is_version(text: &str) -> bool {
    let mut parts = 0;
    for part in text.split('.') {
        parts += 1;
        let plain = !part.is_empty()
            && part.bytes().all(|byte| byte.is_ascii_digit())
            && (part == "0" || !part.starts_with('0'));
        if !plain || part.parse::<u64>().is_err() {
            return false;
        }
    }
    parts == 3
}

/// Whether `text` names a target as `<os>-<architecture>`, such as
/// `linux-x86_64`.
#[must_use]
pub fn is_target(text: &str) -> bool {
    let word = |part: &str, underscore: bool| {
        !part.is_empty()
            && part.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || (underscore && byte == b'_')
            })
    };
    text.split_once('-')
        .is_some_and(|(os, architecture)| word(os, false) && word(architecture, true))
}

/// Device names that Windows resolves to a device, with or without an
/// extension.
fn is_device_name(component: &str) -> bool {
    let stem = component
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    matches!(stem.as_str(), "con" | "prn" | "aux" | "nul")
        || (stem.len() == 4
            && (stem.starts_with("com") || stem.starts_with("lpt"))
            && stem.ends_with(|digit: char| digit.is_ascii_digit()))
}

/// Check that `path` is a relative path that names the same file below a
/// directory on every supported system: `/`-separated components of ASCII
/// letters, digits, `.`, `_` and `-`, none of them `.`, `..`, a Windows device
/// name or ending in a dot.
pub fn validate_member_path(path: &str) -> Result<()> {
    let safe = path.split('/').all(|component| {
        !component.is_empty()
            && !component.ends_with('.')
            && component
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
            && !is_device_name(component)
    });
    if safe {
        Ok(())
    } else {
        Err(ManifestError::UnsafePath(path.to_owned()))
    }
}

/// Parse a manifest whose `schema` field must be `schema`.
fn parse_document<T: DeserializeOwned + Serialize>(bytes: &[u8], schema: &str) -> Result<T> {
    let value = parse_strict_json(bytes)?;
    // The schema comes first: a later version may have fields that this one
    // does not know.
    let found = value.get("schema");
    if found.and_then(Value::as_str) != Some(schema) {
        return Err(ManifestError::UnsupportedSchema {
            found: match found {
                Some(Value::String(name)) => name.clone(),
                Some(other) => other.to_string(),
                None => "<none>".to_owned(),
            },
        });
    }
    from_exact_value(&value).map_err(ManifestError::Shape)
}

/// Read a `T` from `value`, which has to be written the way `T` is serialized.
/// serde also reads a struct from a list of its fields and a unit variant from
/// an object; neither is accepted.
pub(crate) fn from_exact_value<T: DeserializeOwned + Serialize>(
    value: &Value,
) -> std::result::Result<T, String> {
    let document = T::deserialize(value).map_err(|error| error.to_string())?;
    let written = serde_json::to_value(&document).map_err(|error| error.to_string())?;
    if written != *value {
        return Err("a value does not have the shape that the schema defines".to_owned());
    }
    Ok(document)
}

fn canonical<T: Serialize>(document: &T) -> Result<String> {
    let value =
        serde_json::to_value(document).map_err(|error| ManifestError::Shape(error.to_string()))?;
    Ok(canonical_json(&value)?)
}

/// The FPK3 image entry of a release manifest (FPK3 spec, section 9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageEntry {
    /// [`IMAGE_PATH`].
    pub path: String,
    pub bytes: u64,
    /// SHA-256 of the whole file, checked once at install time.
    pub file_sha256: String,
    /// SHA-256 of the 128-byte header: the root of the image's digest chain,
    /// which a reader is given as the expected root.
    pub root_sha256: String,
    pub format_version: u16,
}

impl ImageEntry {
    /// The entry of the image that `image` yields. Only its header is checked;
    /// `Deep` validation is the release pipeline's job.
    pub fn describe(mut image: impl Read) -> Result<Self> {
        let failed = |error: std::io::Error| {
            ManifestError::Image(Fpk3Error::Io {
                path: "image".to_owned(),
                detail: error.to_string(),
            })
        };
        let mut header = Vec::new();
        image
            .by_ref()
            .take(spec::HEADER_SIZE)
            .read_to_end(&mut header)
            .map_err(failed)?;
        let mut hasher = Sha256::new();
        hasher.update(&header);
        let mut bytes = header.len() as u64;
        let mut buffer = vec![0; 64 * 1024];
        loop {
            let read = match image.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => read,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => return Err(failed(error)),
            };
            hasher.update(&buffer[..read]);
            bytes += read as u64;
        }
        let parsed = container::parse_header(&header, bytes, &Limits::default())
            .map_err(ManifestError::Image)?;
        Ok(Self {
            path: IMAGE_PATH.to_owned(),
            bytes,
            file_sha256: hex(&hasher.finalize()),
            root_sha256: hex(&parsed.root),
            format_version: spec::FORMAT_VERSION,
        })
    }

    fn validate(&self) -> Result<()> {
        validate_member_path(&self.path)?;
        if self.path != IMAGE_PATH {
            return Err(invalid("image.path", format!("expected {IMAGE_PATH}")));
        }
        check_size("image.bytes", self.bytes)?;
        check_sha256("image.file_sha256", &self.file_sha256)?;
        check_sha256("image.root_sha256", &self.root_sha256)?;
        if self.format_version != spec::FORMAT_VERSION {
            return Err(invalid(
                "image.format_version",
                format!(
                    "version {} is not the supported version {}",
                    self.format_version,
                    spec::FORMAT_VERSION
                ),
            ));
        }
        Ok(())
    }
}

pub(crate) fn hex(digest: &[u8]) -> String {
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A member of the runtime archive other than the image and the manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    pub path: String,
    pub media_type: String,
    pub bytes: u64,
    pub sha256: String,
}

/// What a release holds of one domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomainDescriptor {
    /// For `provenance`, its records in the generation: the image holds only
    /// references to them. For every other domain, its entities in the image.
    pub record_count: u64,
}

/// The canonical generation that the image was compiled from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenerationRef {
    pub id: String,
    /// SHA-256 of its `generation.json`.
    pub manifest_sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BuildInputKind {
    Source,
    Fixture,
    Toolchain,
}

/// A pinned input of the release build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildInput {
    pub kind: BuildInputKind,
    pub name: String,
    pub sha256: String,
}

/// The compatibility table of legacy aliases, by reference. The table itself
/// is in the metadata archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AliasTableRef {
    pub record_count: u64,
    pub sha256: String,
}

/// The support claim of one domain for one language (design section 13).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupportClaim {
    Supported,
    InProgress,
    NotSupported,
}

/// `fission-kb.json`, the content contract of one runtime archive.
///
/// Its `manifest_sha256` is computed with [`ReleaseManifest::sha256`] and
/// recorded outside it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseManifest {
    /// [`RELEASE_MANIFEST_SCHEMA`].
    pub schema: String,
    /// The release version, `X.Y.Z`.
    pub version: String,
    /// `fkb-X.Y.Z`.
    pub tag: String,
    /// `<os>-<architecture>`.
    pub target: String,
    pub source_commit: String,
    /// The Fission commit the release was tested against.
    pub consumer_baseline: String,
    /// Version of the FPK kind and index registry.
    pub registry_version: String,
    pub rulesets: BTreeMap<String, String>,
    pub generation: GenerationRef,
    pub image: ImageEntry,
    pub artifacts: Vec<Artifact>,
    pub domains: BTreeMap<String, DomainDescriptor>,
    /// Language pack versions, by language.
    pub packs: BTreeMap<String, String>,
    pub build_inputs: Vec<BuildInput>,
    /// SPDX license expressions of the data.
    pub licenses: Vec<String>,
    pub provenance_refs: Vec<String>,
    pub compatibility_aliases: AliasTableRef,
    /// Withdrawn or downgraded knowledge, to be shown to the user.
    pub knowledge_breaking_changes: Vec<String>,
    /// The readiness ledger's support claims, by domain and language.
    pub coverage: BTreeMap<String, BTreeMap<String, SupportClaim>>,
}

/// Every one of the nine domains, and nothing else, is a key of `map`.
fn check_domains<T>(map: &BTreeMap<String, T>) -> Result<()> {
    if let Some(missing) = DOMAINS.iter().find(|domain| !map.contains_key(**domain)) {
        return Err(ManifestError::MissingDomain((*missing).to_owned()));
    }
    match map.keys().find(|key| !DOMAINS.contains(&key.as_str())) {
        Some(unknown) => Err(ManifestError::UnknownDomain(unknown.clone())),
        None => Ok(()),
    }
}

impl ReleaseManifest {
    /// Parse and validate the bytes of a `fission-kb.json`.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let manifest: Self = parse_document(bytes, RELEASE_MANIFEST_SCHEMA)?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// The manifest in the canonical profile.
    pub fn to_canonical_json(&self) -> Result<String> {
        self.validate()?;
        canonical(self)
    }

    /// `manifest_sha256`: SHA-256 of the canonical form.
    pub fn sha256(&self) -> Result<String> {
        Ok(sha256_hex(self.to_canonical_json()?.as_bytes()))
    }

    /// Check every value, as [`ReleaseManifest::parse`] does.
    pub fn validate(&self) -> Result<()> {
        if self.schema != RELEASE_MANIFEST_SCHEMA {
            return Err(ManifestError::UnsupportedSchema {
                found: self.schema.clone(),
            });
        }
        check_release_name(&self.version, &self.tag)?;
        if !is_target(&self.target) {
            return Err(invalid("target", "expected <os>-<architecture>"));
        }
        check_commit("source_commit", &self.source_commit)?;
        check_commit("consumer_baseline", &self.consumer_baseline)?;
        check_text("registry_version", &self.registry_version)?;
        if self.rulesets.is_empty() || self.rulesets.values().any(String::is_empty) {
            return Err(invalid("rulesets", "expected ruleset versions"));
        }
        check_text("generation.id", &self.generation.id)?;
        check_sha256(
            "generation.manifest_sha256",
            &self.generation.manifest_sha256,
        )?;
        self.image.validate()?;
        self.validate_artifacts()?;
        check_domains(&self.domains)?;
        if self.packs.iter().any(|(language, version)| {
            !LANGUAGES.contains(&language.as_str()) || version.is_empty()
        }) {
            return Err(invalid("packs", "expected versions of known languages"));
        }
        for input in &self.build_inputs {
            check_text("build_inputs.name", &input.name)?;
            check_sha256("build_inputs.sha256", &input.sha256)?;
        }
        if self.licenses.is_empty() || self.licenses.iter().any(String::is_empty) {
            return Err(invalid("licenses", "expected license expressions"));
        }
        if self.provenance_refs.iter().any(String::is_empty) {
            return Err(invalid("provenance_refs", "must not hold empty references"));
        }
        check_sha256(
            "compatibility_aliases.sha256",
            &self.compatibility_aliases.sha256,
        )?;
        check_breaking_changes(&self.knowledge_breaking_changes)?;
        self.validate_coverage()
    }

    fn validate_artifacts(&self) -> Result<()> {
        for artifact in &self.artifacts {
            validate_member_path(&artifact.path)?;
            if artifact.path == RELEASE_MANIFEST_PATH {
                return Err(ManifestError::SelfReference(artifact.path.clone()));
            }
        }
        let mut paths: Vec<&str> = self.artifacts.iter().map(|a| a.path.as_str()).collect();
        paths.sort_unstable();
        if paths != ARTIFACT_PATHS {
            return Err(invalid(
                "artifacts",
                format!("expected exactly {ARTIFACT_PATHS:?}, found {paths:?}"),
            ));
        }
        for artifact in &self.artifacts {
            let field = |name| format!("artifacts.{}.{name}", artifact.path);
            check_text(&field("media_type"), &artifact.media_type)?;
            check_size(&field("bytes"), artifact.bytes)?;
            check_sha256(&field("sha256"), &artifact.sha256)?;
        }
        Ok(())
    }

    fn validate_coverage(&self) -> Result<()> {
        check_domains(&self.coverage)?;
        for (domain, cells) in &self.coverage {
            if cells.len() != LANGUAGES.len()
                || LANGUAGES
                    .iter()
                    .any(|language| !cells.contains_key(*language))
            {
                return Err(invalid(
                    format!("coverage.{domain}"),
                    format!("expected a claim for each of {LANGUAGES:?}"),
                ));
            }
        }
        Ok(())
    }
}

fn check_release_name(version: &str, tag: &str) -> Result<()> {
    if !is_version(version) {
        return Err(invalid("version", "expected X.Y.Z"));
    }
    if tag != format!("fkb-{version}") {
        return Err(invalid("tag", format!("expected fkb-{version}")));
    }
    Ok(())
}

fn check_breaking_changes(changes: &[String]) -> Result<()> {
    if changes.iter().any(String::is_empty) {
        return Err(invalid(
            "knowledge_breaking_changes",
            "must not hold empty entries",
        ));
    }
    Ok(())
}

/// One archive of a release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Asset {
    pub name: String,
    pub bytes: u64,
    pub sha256: String,
}

/// The archives of one target and what they hold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetAssets {
    pub runtime: Asset,
    pub metadata: Asset,
    /// [`ReleaseManifest::sha256`] of the manifest in the runtime archive.
    pub manifest_sha256: String,
    /// A copy of the image's root digest.
    pub root_sha256: String,
}

/// `fission-kb-X.Y.Z-distribution.json`, the distribution contract of one
/// release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DistributionManifest {
    /// [`DISTRIBUTION_MANIFEST_SCHEMA`].
    pub schema: String,
    pub version: String,
    pub tag: String,
    pub targets: BTreeMap<String, TargetAssets>,
    pub knowledge_breaking_changes: Vec<String>,
}

impl DistributionManifest {
    /// Parse and validate the bytes of a distribution manifest.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let manifest: Self = parse_document(bytes, DISTRIBUTION_MANIFEST_SCHEMA)?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// The manifest in the canonical profile.
    pub fn to_canonical_json(&self) -> Result<String> {
        self.validate()?;
        canonical(self)
    }

    /// Check every value, as [`DistributionManifest::parse`] does.
    pub fn validate(&self) -> Result<()> {
        if self.schema != DISTRIBUTION_MANIFEST_SCHEMA {
            return Err(ManifestError::UnsupportedSchema {
                found: self.schema.clone(),
            });
        }
        check_release_name(&self.version, &self.tag)?;
        if self.targets.is_empty() {
            return Err(invalid("targets", "a release has at least one target"));
        }
        for (target, assets) in &self.targets {
            if !is_target(target) {
                return Err(invalid("targets", format!("{target:?} is not a target")));
            }
            let field = |name: &str| format!("targets.{target}.{name}");
            for (kind, asset) in [("runtime", &assets.runtime), ("metadata", &assets.metadata)] {
                // Only the release's own archives can be listed, so no entry
                // can stand for this file or for one computed after it.
                let expected = format!("fission-kb-{}-{target}-{kind}.tar.zst", self.version);
                if asset.name != expected {
                    return Err(invalid(
                        field(&format!("{kind}.name")),
                        format!("expected {expected}"),
                    ));
                }
                check_size(&field(&format!("{kind}.bytes")), asset.bytes)?;
                check_sha256(&field(&format!("{kind}.sha256")), &asset.sha256)?;
            }
            check_sha256(&field("manifest_sha256"), &assets.manifest_sha256)?;
            check_sha256(&field("root_sha256"), &assets.root_sha256)?;
        }
        check_breaking_changes(&self.knowledge_breaking_changes)
    }

    /// Check that `manifest` is the release manifest this distribution
    /// describes for its target, and give that target's archives.
    pub fn verify_release(&self, manifest: &ReleaseManifest) -> Result<&TargetAssets> {
        if manifest.version != self.version {
            return Err(invalid(
                "version",
                format!("{} is not the release {}", manifest.version, self.version),
            ));
        }
        let assets = self.targets.get(&manifest.target).ok_or_else(|| {
            invalid(
                "target",
                format!("the release has no target {}", manifest.target),
            )
        })?;
        let field = |name: &str| format!("targets.{}.{name}", manifest.target);
        if manifest.sha256()? != assets.manifest_sha256 {
            return Err(invalid(
                field("manifest_sha256"),
                "not the digest of this release manifest",
            ));
        }
        if manifest.image.root_sha256 != assets.root_sha256 {
            return Err(invalid(
                field("root_sha256"),
                "not the root digest of this release's image",
            ));
        }
        Ok(assets)
    }
}
