//! What a store keeps about its releases, and how it changes it: the lock, the
//! staging directory, the publication of a release directory and the switch of
//! `current.json`.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::{io_error, InstallError};
use crate::canonical::parse_strict_json;
use crate::release::{is_sha256, is_version};

const POINTER_FILE: &str = "current.json";
/// Written into a release directory when it is installed.
const RECEIPT_FILE: &str = "installed.json";
const POINTER_SCHEMA: &str = "fission-kb/current/1";
const RECEIPT_SCHEMA: &str = "fission-kb/installed/1";
/// Far above any pointer or receipt.
const MAX_DOCUMENT_BYTES: u64 = 64 * 1024;

type Result<T> = std::result::Result<T, InstallError>;

/// The digests that identify an installed release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    pub version: String,
    pub manifest_sha256: String,
    pub root_sha256: String,
    pub archive_sha256: String,
}

impl Record {
    /// The version goes into a path, so nothing else is trusted before this.
    fn is_well_formed(&self) -> bool {
        is_version(&self.version)
            && [
                &self.manifest_sha256,
                &self.root_sha256,
                &self.archive_sha256,
            ]
            .iter()
            .all(|digest| is_sha256(digest))
    }
}

/// The active release and the one that was active before it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Pointer {
    pub active: Record,
    pub previous: Option<Record>,
}

impl Pointer {
    /// The pointer after `record` becomes active. The previous release is the
    /// latest one of another version.
    pub fn after(current: Option<Self>, record: Record) -> Self {
        let previous = current.and_then(|current| {
            if current.active.version == record.version {
                current.previous
            } else {
                Some(current.active)
            }
        });
        Self {
            active: record,
            previous,
        }
    }
}

/// `current.json`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PointerDocument {
    schema: String,
    version: String,
    manifest_sha256: String,
    root_sha256: String,
    archive_sha256: String,
    previous: Option<Record>,
}

/// `installed.json`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptDocument {
    schema: String,
    version: String,
    manifest_sha256: String,
    root_sha256: String,
    archive_sha256: String,
}

/// Parse a small JSON file, strictly. A file that is not there is `None`; one
/// that cannot be understood is an error message.
fn read_document<T: DeserializeOwned>(
    path: &Path,
) -> Result<Option<std::result::Result<T, String>>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(io_error(path)(error)),
    };
    let mut bytes = Vec::new();
    file.take(MAX_DOCUMENT_BYTES)
        .read_to_end(&mut bytes)
        .map_err(io_error(path))?;
    Ok(Some(
        parse_strict_json(&bytes)
            .map_err(|error| error.to_string())
            .and_then(|value| serde_json::from_value(value).map_err(|error| error.to_string())),
    ))
}

/// The pointer of the target directory, or `None` when nothing is active.
pub(super) fn read_pointer(target: &Path) -> Result<Option<Pointer>> {
    let Some(document) = read_document::<PointerDocument>(&target.join(POINTER_FILE))? else {
        return Ok(None);
    };
    let document = document.map_err(InstallError::Pointer)?;
    if document.schema != POINTER_SCHEMA {
        return Err(InstallError::Pointer(format!(
            "unsupported schema {:?}",
            document.schema
        )));
    }
    let pointer = Pointer {
        active: Record {
            version: document.version,
            manifest_sha256: document.manifest_sha256,
            root_sha256: document.root_sha256,
            archive_sha256: document.archive_sha256,
        },
        previous: document.previous,
    };
    if !std::iter::once(&pointer.active)
        .chain(&pointer.previous)
        .all(Record::is_well_formed)
    {
        return Err(InstallError::Pointer(
            "a version or digest is malformed".to_owned(),
        ));
    }
    Ok(Some(pointer))
}

/// Replace `current.json` in one rename. `staged` runs before the rename and
/// can still call it off.
pub(super) fn write_pointer(
    target: &Path,
    pointer: &Pointer,
    staged: &mut dyn FnMut() -> Result<()>,
) -> Result<()> {
    let active = &pointer.active;
    let document = PointerDocument {
        schema: POINTER_SCHEMA.to_owned(),
        version: active.version.clone(),
        manifest_sha256: active.manifest_sha256.clone(),
        root_sha256: active.root_sha256.clone(),
        archive_sha256: active.archive_sha256.clone(),
        previous: pointer.previous.clone(),
    };
    let next = target.join("current.json.new");
    let current = target.join(POINTER_FILE);
    // Left over from a process that was killed.
    match fs::remove_file(&next) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => {
            return Err(io_error(&next)(error));
        }
        _ => {}
    }
    let switched = write_document(&next, &document)
        .and_then(|()| staged())
        .and_then(|()| fs::rename(&next, &current).map_err(io_error(&current)));
    if switched.is_err() {
        let _ = fs::remove_file(&next);
    }
    switched?;
    sync_directory(target)
}

/// Write a new file and flush it to the device.
fn write_document<T: Serialize>(path: &Path, document: &T) -> Result<()> {
    let write = || -> io::Result<()> {
        let mut bytes = serde_json::to_vec_pretty(document)?;
        bytes.push(b'\n');
        let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
        file.write_all(&bytes)?;
        file.sync_all()
    };
    write().map_err(io_error(path))
}

pub(super) fn release_directory(target: &Path, version: &str) -> PathBuf {
    target.join("releases").join(format!("fkb-{version}"))
}

/// Turn the verified staging directory into the release directory.
pub(super) fn publish(staging: &Path, release: &Path, record: &Record) -> Result<()> {
    let receipt = ReceiptDocument {
        schema: RECEIPT_SCHEMA.to_owned(),
        version: record.version.clone(),
        manifest_sha256: record.manifest_sha256.clone(),
        root_sha256: record.root_sha256.clone(),
        archive_sha256: record.archive_sha256.clone(),
    };
    write_document(&staging.join(RECEIPT_FILE), &receipt)?;
    sync_directory(&staging.join("signatures"))?;
    sync_directory(staging)?;
    let releases = release.parent().unwrap_or(release);
    fs::create_dir_all(releases).map_err(io_error(releases))?;
    fs::rename(staging, release).map_err(io_error(release))?;
    sync_directory(releases)
}

/// The digests recorded when the release in `directory` was installed.
pub(super) fn read_receipt(directory: &Path, version: &str) -> Result<Record> {
    let path = directory.join(RECEIPT_FILE);
    let damaged = |detail: String| InstallError::MemberMismatch {
        path: RECEIPT_FILE.to_owned(),
        detail,
    };
    let document = read_document::<ReceiptDocument>(&path)?
        .ok_or_else(|| InstallError::MissingMember(RECEIPT_FILE.to_owned()))?
        .map_err(damaged)?;
    let record = Record {
        version: document.version,
        manifest_sha256: document.manifest_sha256,
        root_sha256: document.root_sha256,
        archive_sha256: document.archive_sha256,
    };
    if document.schema != RECEIPT_SCHEMA || !record.is_well_formed() || record.version != version {
        return Err(damaged(format!("it does not record release {version}")));
    }
    Ok(record)
}

/// The installed versions, oldest first.
pub(super) fn installed_versions(target: &Path) -> Result<Vec<String>> {
    let releases = target.join("releases");
    let entries = match fs::read_dir(&releases) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(io_error(&releases)(error)),
    };
    let mut versions = Vec::new();
    for entry in entries {
        let entry = entry.map_err(io_error(&releases))?;
        let name = entry.file_name();
        if let Some(version) = name
            .to_str()
            .and_then(|name| name.strip_prefix("fkb-"))
            .filter(|version| is_version(version) && entry.path().is_dir())
        {
            versions.push(version.to_owned());
        }
    }
    versions.sort_by_cached_key(|version| {
        version
            .split('.')
            .map(|part| part.parse::<u64>().unwrap_or_default())
            .collect::<Vec<_>>()
    });
    Ok(versions)
}

/// The exclusive lock of one target directory, released when dropped or when
/// the process ends.
pub(super) struct Lock(File);

impl Lock {
    pub fn acquire(target: &Path) -> Result<Self> {
        let path = target.join("lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(io_error(&path))?;
        match fs4::FileExt::try_lock(&file) {
            Ok(()) => Ok(Self(file)),
            Err(fs4::TryLockError::WouldBlock) => Err(InstallError::Locked),
            Err(fs4::TryLockError::Error(error)) => Err(io_error(&path)(error)),
        }
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        // Closing the file releases it too, but not while a process that is
        // being spawned still shares the descriptor.
        let _ = fs4::FileExt::unlock(&self.0);
    }
}

/// The directory an install unpacks into, removed when dropped. There is one
/// per target, so only the holder of the lock may create it.
pub(super) struct Staging(PathBuf);

impl Staging {
    pub fn create(target: &Path) -> Result<Self> {
        let path = target.join("staging");
        // Left over from a process that was killed.
        match fs::remove_dir_all(&path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                return Err(io_error(&path)(error));
            }
            _ => {}
        }
        fs::create_dir(&path).map_err(io_error(&path))?;
        Ok(Self(path))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        // It is gone when it was published; otherwise the next install removes
        // what cannot be removed now.
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Flush a directory's entries, so that a rename survives a power failure.
/// Windows cannot open a directory for this.
pub(super) fn sync_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(io_error(path))?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
