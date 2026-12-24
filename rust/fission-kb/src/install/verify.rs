//! Checking the files of a release, in the staging directory and after it is
//! installed.

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use super::state::Record;
use super::unpack::Hashing;
use super::{io_error, InstallError, Limits};
use crate::fpk3::deep::{spec, Fpk3Error};
use crate::fpk3::reader::{Fpk3Reader, OpenOptions, VerificationMode};
use crate::release::{
    ReleaseManifest, CHECKSUMS_PATH, IMAGE_PATH, NOTICE_PATH, RELEASE_MANIFEST_PATH,
};

type Result<T> = std::result::Result<T, InstallError>;

/// Where the member `name` is below `directory`.
pub(super) fn member_path(directory: &Path, name: &str) -> PathBuf {
    name.split('/')
        .fold(directory.to_owned(), |path, part| path.join(part))
}

fn mismatch(path: &str, detail: impl Into<String>) -> InstallError {
    InstallError::MemberMismatch {
        path: path.to_owned(),
        detail: detail.into(),
    }
}

/// What is at `path`, on the way to the member `name`. A link is not followed.
fn look(path: &Path, name: &str) -> Result<fs::Metadata> {
    fs::symlink_metadata(path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            InstallError::MissingMember(name.to_owned())
        } else {
            io_error(path)(error)
        }
    })
}

/// The size of the member, which has to be a regular file.
fn member_size(directory: &Path, name: &str) -> Result<u64> {
    let path = member_path(directory, name);
    // The release directory and those on the way to the member have to be
    // directories themselves: a link would lead out of the release.
    let parents = path.ancestors().skip(1).take(name.split('/').count());
    for parent in parents {
        if !look(parent, name)?.is_dir() {
            return Err(mismatch(name, "a directory above it is not a directory"));
        }
    }
    let metadata = look(&path, name)?;
    if !metadata.is_file() {
        return Err(mismatch(name, "it is not a regular file"));
    }
    Ok(metadata.len())
}

pub(super) fn check_size(directory: &Path, name: &str, expected: u64) -> Result<()> {
    let found = member_size(directory, name)?;
    if found != expected {
        return Err(mismatch(
            name,
            format!("it has {found} bytes, not {expected}"),
        ));
    }
    Ok(())
}

fn check_member(directory: &Path, name: &str, bytes: u64, sha256: &str) -> Result<()> {
    check_size(directory, name, bytes)?;
    let path = member_path(directory, name);
    let file = File::open(&path).map_err(io_error(&path))?;
    let mut source = Hashing::new(file.take(bytes));
    io::copy(&mut source, &mut io::sink()).map_err(io_error(&path))?;
    if source.digest() != sha256 {
        return Err(mismatch(name, "its SHA-256 differs"));
    }
    Ok(())
}

pub(super) fn read_manifest(directory: &Path, limits: &Limits) -> Result<ReleaseManifest> {
    let bytes = member_size(directory, RELEASE_MANIFEST_PATH)?;
    if bytes > limits.max_manifest_bytes {
        return Err(InstallError::TooLarge {
            what: "manifest",
            value: bytes,
            limit: limits.max_manifest_bytes,
        });
    }
    let path = member_path(directory, RELEASE_MANIFEST_PATH);
    let mut content = Vec::new();
    File::open(&path)
        .map_err(io_error(&path))?
        .take(limits.max_manifest_bytes)
        .read_to_end(&mut content)
        .map_err(io_error(&path))?;
    Ok(ReleaseManifest::parse(&content)?)
}

/// The manifest of an installed release, which has to be the recorded one.
pub(super) fn check_manifest(
    directory: &Path,
    target: &str,
    record: &Record,
    limits: &Limits,
) -> Result<ReleaseManifest> {
    let manifest = read_manifest(directory, limits)?;
    if manifest.sha256()? != record.manifest_sha256 {
        return Err(mismatch(
            RELEASE_MANIFEST_PATH,
            "its digest differs from the recorded one",
        ));
    }
    if manifest.version != record.version
        || manifest.target != target
        || manifest.image.root_sha256 != record.root_sha256
    {
        return Err(mismatch(
            RELEASE_MANIFEST_PATH,
            "it does not describe the recorded release",
        ));
    }
    Ok(manifest)
}

/// Verify an installed release in full.
pub(super) fn check_release(
    directory: &Path,
    target: &str,
    record: &Record,
    limits: &Limits,
) -> Result<ReleaseManifest> {
    let manifest = check_manifest(directory, target, record, limits)?;
    check_members(directory, &manifest)?;
    check_image(directory, &manifest)?;
    Ok(manifest)
}

/// The archive holds nothing but the manifest and what the manifest lists.
pub(super) fn check_listed(members: &[String], manifest: &ReleaseManifest) -> Result<()> {
    let unlisted = members.iter().find(|member| {
        *member != RELEASE_MANIFEST_PATH
            && **member != manifest.image.path
            && !manifest
                .artifacts
                .iter()
                .any(|artifact| artifact.path == **member)
    });
    match unlisted {
        Some(member) => Err(InstallError::UnlistedMember(member.clone())),
        None => Ok(()),
    }
}

/// Every listed member is there with its size and digest, and `SHA256SUMS`
/// agrees with the manifest.
pub(super) fn check_members(directory: &Path, manifest: &ReleaseManifest) -> Result<()> {
    let image = &manifest.image;
    check_member(directory, &image.path, image.bytes, &image.file_sha256)?;
    for artifact in &manifest.artifacts {
        check_member(directory, &artifact.path, artifact.bytes, &artifact.sha256)?;
    }
    check_checksums(directory, manifest)
}

fn check_checksums(directory: &Path, manifest: &ReleaseManifest) -> Result<()> {
    let notice = manifest
        .artifacts
        .iter()
        .find(|artifact| artifact.path == NOTICE_PATH)
        .ok_or_else(|| InstallError::MissingMember(NOTICE_PATH.to_owned()))?;
    let mut expected = [
        format!("{}  {IMAGE_PATH}", manifest.image.file_sha256),
        format!("{}  {NOTICE_PATH}", notice.sha256),
    ];
    expected.sort_unstable();

    // Two lines; anything much longer is not read.
    let limit = 4 * expected.iter().map(String::len).sum::<usize>() as u64;
    let path = member_path(directory, CHECKSUMS_PATH);
    let mut text = String::new();
    File::open(&path)
        .map_err(io_error(&path))?
        .take(limit)
        .read_to_string(&mut text)
        .map_err(|error| mismatch(CHECKSUMS_PATH, error.to_string()))?;
    let mut found: Vec<&str> = text.lines().collect();
    found.sort_unstable();
    if found != expected {
        return Err(mismatch(
            CHECKSUMS_PATH,
            "it does not list the image and NOTICE with their digests",
        ));
    }
    Ok(())
}

/// Open the image with the manifest's root, verifying every page, and query it:
/// it is the compiled generation, each domain holds as many entities as the
/// manifest says, and an entity of each kind can be read.
pub(super) fn check_image(directory: &Path, manifest: &ReleaseManifest) -> Result<()> {
    let options = OpenOptions {
        mode: VerificationMode::Full,
        ..OpenOptions::with_expected_root_hex(&manifest.image.root_sha256)
            .map_err(InstallError::Image)?
    };
    let reader = Fpk3Reader::open_file(&member_path(directory, IMAGE_PATH), &options)
        .map_err(InstallError::Image)?;

    let generation = &manifest.generation;
    if reader.generation_id() != generation.id
        || reader.generation_manifest_sha256() != generation.manifest_sha256
    {
        return Err(InstallError::SmokeQuery(format!(
            "the image was compiled from generation {}, not the manifest's {}",
            reader.generation_id(),
            generation.id
        )));
    }

    let query = |error: Fpk3Error| InstallError::SmokeQuery(error.to_string());
    for (domain, code, kinds) in spec::DOMAINS {
        // The image holds references to provenance records, not the records.
        if *domain == "provenance" {
            continue;
        }
        let mut count = 0;
        for (_, kind) in *kinds {
            let key = (u32::from(*code) << 8) | u32::from(*kind);
            let entities = reader
                .index_values(spec::INDEX_ENTITY_KIND, key)
                .map_err(query)?;
            if let Some(&first) = entities.first() {
                reader.entity_id(first).map_err(query)?;
                reader.payload_value(first).map_err(query)?;
            }
            count += entities.len() as u64;
        }
        let listed = manifest
            .domains
            .get(*domain)
            .map(|descriptor| descriptor.record_count);
        if listed != Some(count) {
            return Err(InstallError::SmokeQuery(format!(
                "the image holds {count} entities of the domain {domain}, not {}",
                listed.unwrap_or_default()
            )));
        }
    }
    Ok(())
}
