//! Installing, verifying, activating and rolling back knowledge base releases
//! (ADR 0005, section 4).
//!
//! The caller brings a runtime archive as a local file, with the SHA-256 it
//! pinned. Nothing here uses the network. [`Store`] manages one data root:
//!
//! ```text
//! <data root>/<target>/
//!   current.json          the active release and the one before it
//!   releases/fkb-X.Y.Z/   installed releases, never modified
//!   staging/              the install in progress
//!   lock                  held while the store is changed
//! ```
//!
//! An install checks the archive against the pinned digest, copies it into
//! `staging` and checks the copy, and unpacks the copy there: regular files
//! only, safe relative paths, bounded sizes. It then checks the release
//! manifest and every member it lists, opens the image with the manifest's root
//! digest and queries it, renames `staging` to the release directory and
//! replaces `current.json`. Each of the two last steps is one rename, so a
//! failed or interrupted install leaves the active release as it was.
//!
//! The digests are only as good as their source: an image opened with a root
//! is authenticated against that root, not against a publisher. A consumer
//! that pins releases has to compare [`Release::root_sha256`] with its pinned
//! image root, because verification checks that one against the image.
//! [`Release::archive_sha256`] alone proves nothing: the store keeps no
//! archive, so it only reads back what it recorded.
//!
//! ```no_run
//! # fn main() -> Result<(), fission_kb::install::InstallError> {
//! use std::path::Path;
//! use fission_kb::install::{InstallRequest, Store};
//!
//! let store = Store::new("data/fkb");
//! store.install(&InstallRequest {
//!     archive: Path::new("fission-kb-1.0.0-linux-x86_64-runtime.tar.zst"),
//!     archive_sha256: "64 lowercase hex characters from the lock file",
//!     target: "linux-x86_64",
//!     version: Some("1.0.0"),
//!     image_root_sha256: None,
//! })?;
//! let release = store.verify("linux-x86_64", None)?;
//! println!("{} {}", release.version, release.image.display());
//! # Ok(())
//! # }
//! ```

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::fpk3::deep::Fpk3Error;
use crate::release::{
    is_sha256, is_target, is_version, ManifestError, ReleaseManifest, IMAGE_PATH,
};

mod state;
mod unpack;
mod verify;

use state::{Pointer, Record};

/// Why an install, verification, activation or rollback was refused. The
/// active release is unchanged whenever one of these is returned by a method
/// of [`Store`], except that a failure to flush `current.json`'s directory can
/// follow the switch.
#[derive(Debug)]
#[non_exhaustive]
pub enum InstallError {
    /// The file system refused an operation.
    Io {
        path: PathBuf,
        source: io::Error,
    },
    /// A value given by the caller is malformed.
    InvalidRequest(String),
    /// The archive is not the one that was pinned.
    ArchiveDigest {
        expected: String,
        actual: String,
    },
    /// The archive is not a zstd-compressed tar file of regular files.
    Archive(String),
    /// A member path could escape the directory it is unpacked into.
    UnsafePath(String),
    /// A size or count is above the [`Limits`].
    TooLarge {
        what: &'static str,
        value: u64,
        limit: u64,
    },
    /// The release manifest was refused.
    Manifest(ManifestError),
    /// The release is not the one the caller asked for.
    PinMismatch {
        field: &'static str,
        expected: String,
        found: String,
    },
    /// A member that the release needs is not there.
    MissingMember(String),
    /// A member that the manifest does not list.
    UnlistedMember(String),
    /// A member is not what the manifest, or the record of the install, says.
    MemberMismatch {
        path: String,
        detail: String,
    },
    /// The image cannot be opened with the root the manifest gives.
    Image(Fpk3Error),
    /// The image opens but does not hold what the manifest says.
    SmokeQuery(String),
    /// The version is already installed with other content.
    Conflict {
        version: String,
    },
    /// An installed release does not pass verification any more.
    Corrupt {
        version: String,
        cause: Box<InstallError>,
    },
    NotInstalled(String),
    /// No release is active for the target.
    NoActive(String),
    /// There is no release to roll back to.
    NoPrevious,
    /// `current.json` cannot be understood.
    Pointer(String),
    /// Another install or activation holds the store.
    Locked,
}

impl fmt::Display for InstallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Self::InvalidRequest(message) => write!(f, "invalid request: {message}"),
            Self::ArchiveDigest { expected, actual } => write!(
                f,
                "the archive has SHA-256 {actual}, not the pinned {expected}"
            ),
            Self::Archive(message) => write!(f, "invalid archive: {message}"),
            Self::UnsafePath(path) => write!(f, "unsafe member path {path:?}"),
            Self::TooLarge { what, value, limit } => {
                write!(f, "{what} of {value} exceeds the limit of {limit}")
            }
            Self::Manifest(error) => write!(f, "release manifest: {error}"),
            Self::PinMismatch {
                field,
                expected,
                found,
            } => write!(
                f,
                "the release has {field} {found}, not the pinned {expected}"
            ),
            Self::MissingMember(path) => write!(f, "the release has no member {path}"),
            Self::UnlistedMember(path) => {
                write!(f, "the manifest does not list the member {path}")
            }
            Self::MemberMismatch { path, detail } => write!(f, "member {path}: {detail}"),
            Self::Image(error) => write!(f, "FPK3 image: {error}"),
            Self::SmokeQuery(message) => write!(f, "smoke query failed: {message}"),
            Self::Conflict { version } => {
                write!(
                    f,
                    "release {version} is already installed with other content"
                )
            }
            Self::Corrupt { version, cause } => {
                write!(f, "installed release {version} is damaged: {cause}")
            }
            Self::NotInstalled(version) => write!(f, "release {version} is not installed"),
            Self::NoActive(target) => write!(f, "no release is active for {target}"),
            Self::NoPrevious => f.write_str("there is no previous release to roll back to"),
            Self::Pointer(message) => write!(f, "invalid current.json: {message}"),
            Self::Locked => f.write_str("another install or activation holds the store"),
        }
    }
}

impl std::error::Error for InstallError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Manifest(error) => Some(error),
            Self::Image(error) => Some(error),
            Self::Corrupt { cause, .. } => Some(cause),
            _ => None,
        }
    }
}

impl From<ManifestError> for InstallError {
    fn from(error: ManifestError) -> Self {
        Self::Manifest(error)
    }
}

fn io_error(path: &Path) -> impl FnOnce(io::Error) -> InstallError + '_ {
    move |source| InstallError::Io {
        path: path.to_owned(),
        source,
    }
}

/// Upper bounds of what an install reads and writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Size of the archive file.
    pub max_archive_bytes: u64,
    /// Size of the tar file inside it.
    pub max_unpacked_bytes: u64,
    /// Size of one member.
    pub max_member_bytes: u64,
    /// Size of `fission-kb.json`.
    pub max_manifest_bytes: u64,
    /// Number of members.
    pub max_members: usize,
}

impl Default for Limits {
    fn default() -> Self {
        const MIB: u64 = 1024 * 1024;
        Self {
            max_archive_bytes: 8 * 1024 * MIB,
            max_unpacked_bytes: 32 * 1024 * MIB,
            max_member_bytes: 16 * 1024 * MIB,
            max_manifest_bytes: 16 * MIB,
            max_members: 16,
        }
    }
}

/// What to install, and what the caller pinned about it.
#[derive(Debug, Clone, Copy)]
pub struct InstallRequest<'a> {
    /// A runtime archive on the local file system.
    pub archive: &'a Path,
    /// The pinned SHA-256 of the archive, in lowercase hex.
    pub archive_sha256: &'a str,
    /// The target the release must be for, such as `linux-x86_64`.
    pub target: &'a str,
    /// The version the release must have, when it is pinned.
    pub version: Option<&'a str>,
    /// The root digest the image must have, when it is pinned.
    pub image_root_sha256: Option<&'a str>,
}

/// A point an install has passed, for tests that interrupt it.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    ArchiveVerified,
    MemberExtracted,
    Extracted,
    ManifestChecked,
    MembersVerified,
    ImageVerified,
    /// The release directory exists under `releases`.
    Published,
    /// The new `current.json` is written but not yet in place.
    PointerStaged,
}

/// An installed release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Release {
    pub version: String,
    pub target: String,
    /// The release directory.
    pub directory: PathBuf,
    /// The FPK3 image. Open it with [`Release::root_sha256`] as the expected
    /// root.
    pub image: PathBuf,
    pub root_sha256: String,
    /// SHA-256 of the canonical release manifest.
    pub manifest_sha256: String,
    /// SHA-256 of the archive: the one `current.json` records for the release,
    /// or the one it was installed from when that no longer names it.
    pub archive_sha256: String,
    /// Withdrawn or downgraded knowledge, to be shown to the user.
    pub knowledge_breaking_changes: Vec<String>,
}

/// What an install did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// A new release directory was written and activated.
    Installed,
    /// The release was already installed and is now active.
    Activated,
    /// The pinned archive was already active; nothing was written.
    AlreadyActive,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InstallReport {
    pub outcome: Outcome,
    pub release: Release,
}

/// The active release of a target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", content = "detail", rename_all = "snake_case")]
pub enum ActiveState {
    Missing,
    Installed(Release),
    /// There is a release to use, but it or `current.json` is unusable.
    Invalid(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Status {
    pub target: String,
    pub active: ActiveState,
    /// The version [`Store::rollback`] would activate.
    pub previous: Option<String>,
    /// Installed versions, oldest first.
    pub installed: Vec<String>,
}

/// The releases installed below one data root.
///
/// Changing methods take an advisory lock per target and fail with
/// [`InstallError::Locked`] instead of waiting. Reading methods take none:
/// release directories never change and `current.json` is replaced as a whole.
#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
    limits: Limits,
}

fn check_target(target: &str) -> Result<(), InstallError> {
    if is_target(target) {
        Ok(())
    } else {
        Err(InstallError::InvalidRequest(format!(
            "{target:?} is not a target"
        )))
    }
}

fn check_version(version: &str) -> Result<(), InstallError> {
    if is_version(version) {
        Ok(())
    } else {
        Err(InstallError::InvalidRequest(format!(
            "{version:?} is not a release version"
        )))
    }
}

fn check_digest(name: &str, digest: &str) -> Result<(), InstallError> {
    if is_sha256(digest) {
        Ok(())
    } else {
        Err(InstallError::InvalidRequest(format!(
            "{name} is not 64 lowercase hex characters"
        )))
    }
}

fn check_request(request: &InstallRequest<'_>) -> Result<(), InstallError> {
    check_target(request.target)?;
    check_digest("archive_sha256", request.archive_sha256)?;
    if let Some(version) = request.version {
        check_version(version)?;
    }
    if let Some(root) = request.image_root_sha256 {
        check_digest("image_root_sha256", root)?;
    }
    Ok(())
}

/// The release's version and image root are the ones the caller pinned.
fn check_pins(
    request: &InstallRequest<'_>,
    version: &str,
    root_sha256: &str,
) -> Result<(), InstallError> {
    let pins = [
        ("version", request.version, version),
        ("image_root_sha256", request.image_root_sha256, root_sha256),
    ];
    for (field, expected, found) in pins {
        if let Some(expected) = expected.filter(|expected| *expected != found) {
            return Err(InstallError::PinMismatch {
                field,
                expected: expected.to_owned(),
                found: found.to_owned(),
            });
        }
    }
    Ok(())
}

impl Store {
    /// The store below `root`. Nothing is created until something is
    /// installed.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            limits: Limits::default(),
        }
    }

    #[must_use]
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// Install the archive of `request` and make its release active.
    ///
    /// Installing the archive of the active release again verifies that
    /// release and writes nothing.
    pub fn install(&self, request: &InstallRequest<'_>) -> Result<InstallReport, InstallError> {
        self.install_observed(request, &mut |_| Ok(()))
    }

    /// [`Store::install`], telling `observer` each step it has passed. An
    /// error from the observer stops the install there.
    #[doc(hidden)]
    pub fn install_observed(
        &self,
        request: &InstallRequest<'_>,
        observer: &mut dyn FnMut(Step) -> io::Result<()>,
    ) -> Result<InstallReport, InstallError> {
        check_request(request)?;
        let archive = unpack::open_pinned(request.archive, request.archive_sha256, &self.limits)?;
        let target = self.target_directory(request.target);
        let mut passed = |step| observer(step).map_err(io_error(&target));
        passed(Step::ArchiveVerified)?;

        fs::create_dir_all(&target).map_err(io_error(&target))?;
        let _lock = state::Lock::acquire(&target)?;
        let pointer = state::read_pointer(&target)?;
        if let Some(current) = &pointer {
            let active = &current.active;
            if active.archive_sha256 == request.archive_sha256
                && self
                    .release_directory(request.target, &active.version)
                    .is_dir()
            {
                check_pins(request, &active.version, &active.root_sha256)?;
                return Ok(InstallReport {
                    outcome: Outcome::AlreadyActive,
                    release: self.checked(request.target, active)?,
                });
            }
        }

        let staging = state::Staging::create(&target)?;
        // A name that no member can have.
        let copy = staging.path().join("~archive");
        let pinned = unpack::private_copy(archive, request.archive_sha256, &self.limits, &copy)?;
        let members = unpack::unpack(pinned, staging.path(), &self.limits, &mut || {
            passed(Step::MemberExtracted)
        })?;
        fs::remove_file(&copy).map_err(io_error(&copy))?;
        passed(Step::Extracted)?;

        let manifest = verify::read_manifest(staging.path(), &self.limits)?;
        if manifest.target != request.target {
            return Err(InstallError::PinMismatch {
                field: "target",
                expected: request.target.to_owned(),
                found: manifest.target,
            });
        }
        check_pins(request, &manifest.version, &manifest.image.root_sha256)?;
        passed(Step::ManifestChecked)?;

        verify::check_listed(&members, &manifest)?;
        verify::check_members(staging.path(), &manifest)?;
        passed(Step::MembersVerified)?;

        verify::check_image(staging.path(), &manifest)?;
        passed(Step::ImageVerified)?;

        let record = Record {
            version: manifest.version.clone(),
            manifest_sha256: manifest.sha256()?,
            root_sha256: manifest.image.root_sha256.clone(),
            archive_sha256: request.archive_sha256.to_owned(),
        };
        let directory = self.release_directory(request.target, &record.version);
        let (outcome, release) = if directory.symlink_metadata().is_ok() {
            (
                Outcome::Activated,
                self.same_content(request.target, &record)?,
            )
        } else {
            state::publish(staging.path(), &directory, &record)?;
            let release = release_of(&directory, request.target, &record, manifest);
            (Outcome::Installed, release)
        };
        passed(Step::Published)?;

        let next = Pointer::after(pointer, record);
        state::write_pointer(&target, &next, &mut || passed(Step::PointerStaged))?;
        Ok(InstallReport { outcome, release })
    }

    /// Verify an installed release, the active one when `version` is `None`:
    /// the manifest against the recorded digest, every member, and the image
    /// opened with its root and queried.
    pub fn verify(&self, target: &str, version: Option<&str>) -> Result<Release, InstallError> {
        check_target(target)?;
        if let Some(version) = version {
            check_version(version)?;
        }
        let pointer = state::read_pointer(&self.target_directory(target))?;
        let record = match version {
            Some(version) => self.record_of(target, pointer.as_ref(), version)?,
            None => pointer
                .map(|pointer| pointer.active)
                .ok_or_else(|| InstallError::NoActive(target.to_owned()))?,
        };
        self.checked(target, &record)
    }

    /// Make an installed release active, after verifying it.
    pub fn activate(&self, target: &str, version: &str) -> Result<Release, InstallError> {
        check_target(target)?;
        check_version(version)?;
        let directory = self.target_directory(target);
        if !directory.is_dir() {
            return Err(InstallError::NotInstalled(version.to_owned()));
        }
        let _lock = state::Lock::acquire(&directory)?;
        let pointer = state::read_pointer(&directory)?;
        let record = self.record_of(target, pointer.as_ref(), version)?;
        let release = self.checked(target, &record)?;
        if pointer
            .as_ref()
            .is_none_or(|pointer| pointer.active != record)
        {
            let next = Pointer::after(pointer, record);
            state::write_pointer(&directory, &next, &mut || Ok(()))?;
        }
        Ok(release)
    }

    /// Activate the release that was active before the current one, after
    /// verifying it.
    pub fn rollback(&self, target: &str) -> Result<Release, InstallError> {
        check_target(target)?;
        let directory = self.target_directory(target);
        if !directory.is_dir() {
            return Err(InstallError::NoPrevious);
        }
        let _lock = state::Lock::acquire(&directory)?;
        let pointer = state::read_pointer(&directory)?.ok_or(InstallError::NoPrevious)?;
        let record = pointer.previous.clone().ok_or(InstallError::NoPrevious)?;
        let release = self.checked(target, &record)?;
        let next = Pointer::after(Some(pointer), record);
        state::write_pointer(&directory, &next, &mut || Ok(()))?;
        Ok(release)
    }

    /// What is installed and active. This is cheap: it checks the manifest and
    /// the image's size, not the image's content; [`Store::verify`] does that.
    pub fn status(&self, target: &str) -> Result<Status, InstallError> {
        check_target(target)?;
        // The pointer is read before the releases are listed: a release is
        // published before the pointer names it, and none is removed, so the
        // list holds the active one even when an install runs meanwhile.
        let pointer = state::read_pointer(&self.target_directory(target));
        let installed = state::installed_versions(&self.target_directory(target))?;
        let (active, previous) = match pointer {
            Ok(None) => (ActiveState::Missing, None),
            Ok(Some(pointer)) => {
                let active = match self.glance(target, &pointer.active) {
                    Ok(release) => ActiveState::Installed(release),
                    Err(error) => ActiveState::Invalid(error.to_string()),
                };
                (active, pointer.previous.map(|record| record.version))
            }
            Err(error @ InstallError::Pointer(_)) => {
                (ActiveState::Invalid(error.to_string()), None)
            }
            Err(error) => return Err(error),
        };
        Ok(Status {
            target: target.to_owned(),
            active,
            previous,
            installed,
        })
    }

    fn target_directory(&self, target: &str) -> PathBuf {
        self.root.join(target)
    }

    fn release_directory(&self, target: &str, version: &str) -> PathBuf {
        state::release_directory(&self.target_directory(target), version)
    }

    /// The digests an installed `version` has to have: those `current.json`
    /// holds for it, or else those recorded when it was installed.
    fn record_of(
        &self,
        target: &str,
        pointer: Option<&Pointer>,
        version: &str,
    ) -> Result<Record, InstallError> {
        let directory = self.release_directory(target, version);
        if !directory.is_dir() {
            return Err(InstallError::NotInstalled(version.to_owned()));
        }
        let recorded = pointer.and_then(|pointer| {
            std::iter::once(&pointer.active)
                .chain(&pointer.previous)
                .find(|record| record.version == version)
        });
        match recorded {
            Some(record) => Ok(record.clone()),
            None => state::read_receipt(&directory, version).map_err(corrupt(version)),
        }
    }

    /// The installed release of `record`, verified in full.
    fn checked(&self, target: &str, record: &Record) -> Result<Release, InstallError> {
        let directory = self.release_directory(target, &record.version);
        let manifest = verify::check_release(&directory, target, record, &self.limits)
            .map_err(corrupt(&record.version))?;
        Ok(release_of(&directory, target, record, manifest))
    }

    /// The installed release of the version of `record`, which an archive is
    /// about to install again: it has to hold the same manifest.
    fn same_content(&self, target: &str, record: &Record) -> Result<Release, InstallError> {
        let directory = self.release_directory(target, &record.version);
        let digest = verify::read_manifest(&directory, &self.limits)
            .and_then(|manifest| Ok(manifest.sha256()?))
            .map_err(corrupt(&record.version))?;
        if digest != record.manifest_sha256 {
            return Err(InstallError::Conflict {
                version: record.version.clone(),
            });
        }
        self.checked(target, record)
    }

    /// The release of `record` as far as a look at its files shows.
    fn glance(&self, target: &str, record: &Record) -> Result<Release, InstallError> {
        let directory = self.release_directory(target, &record.version);
        let manifest = verify::check_manifest(&directory, target, record, &self.limits)
            .and_then(|manifest| {
                verify::check_size(&directory, IMAGE_PATH, manifest.image.bytes)?;
                Ok(manifest)
            })
            .map_err(corrupt(&record.version))?;
        Ok(release_of(&directory, target, record, manifest))
    }
}

fn corrupt(version: &str) -> impl FnOnce(InstallError) -> InstallError + '_ {
    move |cause| InstallError::Corrupt {
        version: version.to_owned(),
        cause: Box::new(cause),
    }
}

fn release_of(
    directory: &Path,
    target: &str,
    record: &Record,
    manifest: ReleaseManifest,
) -> Release {
    Release {
        version: record.version.clone(),
        target: target.to_owned(),
        directory: directory.to_owned(),
        image: verify::member_path(directory, IMAGE_PATH),
        root_sha256: record.root_sha256.clone(),
        manifest_sha256: record.manifest_sha256.clone(),
        archive_sha256: record.archive_sha256.clone(),
        knowledge_breaking_changes: manifest.knowledge_breaking_changes,
    }
}
