//! Reading a runtime archive: one zstd frame holding a tar file of regular
//! files.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;

use ruzstd::decoding::{FrameDecoder, StreamingDecoder};
use sha2::{Digest, Sha256};

use super::verify::member_path;
use super::{io_error, InstallError, Limits};
use crate::release::{hex, validate_member_path, RELEASE_MANIFEST_PATH};

type Result<T> = std::result::Result<T, InstallError>;

/// Passes `inner` through, computing its digest.
pub(super) struct Hashing<R> {
    inner: R,
    hasher: Sha256,
}

impl<R: Read> Hashing<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
        }
    }

    /// The digest of what was read.
    pub fn digest(self) -> String {
        hex(&self.hasher.finalize())
    }
}

impl<R: Read> Read for Hashing<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(buffer)?;
        self.hasher.update(&buffer[..count]);
        Ok(count)
    }
}

/// Open the archive and check that it is the pinned one, before anything is
/// written.
pub(super) fn open_pinned(path: &Path, expected: &str, limits: &Limits) -> Result<File> {
    let mut file = File::open(path).map_err(io_error(path))?;
    let bytes = file.metadata().map_err(io_error(path))?.len();
    if bytes > limits.max_archive_bytes {
        return Err(InstallError::TooLarge {
            what: "archive",
            value: bytes,
            limit: limits.max_archive_bytes,
        });
    }
    let mut source = Hashing::new((&mut file).take(bytes));
    io::copy(&mut source, &mut io::sink()).map_err(io_error(path))?;
    let actual = source.digest();
    if actual != expected {
        return Err(InstallError::ArchiveDigest {
            expected: expected.to_owned(),
            actual,
        });
    }
    file.seek(SeekFrom::Start(0)).map_err(io_error(path))?;
    Ok(file)
}

/// Copy the archive to the new file `copy` and check the digest of what was
/// written. The decoder reads only the copy, so it gets no byte that misses the
/// pin even if the caller's file changes. That matters because a hostile frame
/// can make the decoder allocate without bound (RUSTSEC-2026-0344).
pub(super) fn private_copy(
    archive: File,
    expected: &str,
    limits: &Limits,
    copy: &Path,
) -> Result<File> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(copy)
        .map_err(io_error(copy))?;
    let mut source = Hashing::new(archive.take(limits.max_archive_bytes));
    io::copy(&mut source, &mut file).map_err(io_error(copy))?;
    let actual = source.digest();
    if actual != expected {
        return Err(InstallError::ArchiveDigest {
            expected: expected.to_owned(),
            actual,
        });
    }
    file.seek(SeekFrom::Start(0)).map_err(io_error(copy))?;
    Ok(file)
}

fn zstd_error(error: impl std::fmt::Display) -> InstallError {
    InstallError::Archive(format!("zstd: {error}"))
}

fn tar_error(error: io::Error) -> InstallError {
    InstallError::Archive(format!("invalid tar: {error}"))
}

/// The decompressed stream, cut off at a limit. It keeps the reason it failed,
/// because the tar library reports its own.
struct Bounded<R> {
    inner: R,
    limit: u64,
    count: u64,
    failure: Option<InstallError>,
}

impl<R: Read> Read for Bounded<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let failed = || io::Error::other("the stream has failed");
        if self.failure.is_some() {
            return Err(failed());
        }
        let count = match self.inner.read(buffer) {
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => return Err(error),
            Err(error) => {
                self.failure = Some(zstd_error(error));
                return Err(failed());
            }
        };
        self.count += count as u64;
        if self.count > self.limit {
            self.failure = Some(InstallError::TooLarge {
                what: "unpacked data",
                value: self.count,
                limit: self.limit,
            });
            return Err(failed());
        }
        Ok(count)
    }
}

/// Unpack the archive `file` into the empty directory `into` and return the
/// member paths. `extracted` runs after each member.
pub(super) fn unpack(
    mut file: File,
    into: &Path,
    limits: &Limits,
    extracted: &mut dyn FnMut() -> Result<()>,
) -> Result<Vec<String>> {
    // The decoder refuses a window above 100 MiB, but only when it is reset
    // after it has read a first header; the first one allocates no window.
    // So it reads the header once before it starts.
    let mut decoder = FrameDecoder::new();
    decoder.init(&mut file).map_err(zstd_error)?;
    file.seek(SeekFrom::Start(0)).map_err(zstd_error)?;

    let mut source = BufReader::new(file);
    let mut stream = Bounded {
        inner: StreamingDecoder::new_with_decoder(&mut source, decoder).map_err(zstd_error)?,
        limit: limits.max_unpacked_bytes,
        count: 0,
        failure: None,
    };
    let members = read_tar(&mut stream, into, limits, extracted);
    if let Some(failure) = stream.failure {
        return Err(failure);
    }
    let members = members?;

    if source.read(&mut [0]).map_err(zstd_error)? != 0 {
        return Err(InstallError::Archive(
            "data after the zstd frame".to_owned(),
        ));
    }
    Ok(members)
}

fn read_tar(
    stream: &mut impl Read,
    into: &Path,
    limits: &Limits,
    extracted: &mut dyn FnMut() -> Result<()>,
) -> Result<Vec<String>> {
    let mut members = Vec::new();
    // Lowercase, because some file systems do not tell names apart by case.
    let mut seen = BTreeSet::new();
    let mut archive = tar::Archive::new(stream);
    // Raw entries: the extension headers that would rename or resize the next
    // member arrive as entries of their own, and are refused.
    for entry in archive.entries().map_err(tar_error)?.raw(true) {
        let mut entry = entry.map_err(tar_error)?;
        if members.len() == limits.max_members {
            return Err(InstallError::TooLarge {
                what: "member count",
                value: members.len() as u64 + 1,
                limit: limits.max_members as u64,
            });
        }
        let name = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
        if entry.header().entry_type() != tar::EntryType::Regular {
            return Err(InstallError::Archive(format!(
                "member {name:?} is not a regular file"
            )));
        }
        if validate_member_path(&name).is_err() {
            return Err(InstallError::UnsafePath(name));
        }
        if !seen.insert(name.to_ascii_lowercase()) {
            return Err(InstallError::Archive(format!(
                "member {name} is listed twice"
            )));
        }
        let size = entry.header().entry_size().map_err(tar_error)?;
        let bounds = [
            (
                "manifest",
                limits.max_manifest_bytes,
                name == RELEASE_MANIFEST_PATH,
            ),
            ("member", limits.max_member_bytes, true),
        ];
        for (what, limit, applies) in bounds {
            if applies && size > limit {
                return Err(InstallError::TooLarge {
                    what,
                    value: size,
                    limit,
                });
            }
        }
        write_member(&mut entry, &member_path(into, &name), &name, size)?;
        members.push(name);
        extracted()?;
    }
    // The tar library stops at the first block of zeros. The rest has to be
    // the padding of the archive.
    expect_zeros(archive.into_inner())?;
    Ok(members)
}

fn write_member(entry: &mut impl Read, path: &Path, name: &str, size: u64) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(io_error(parent))?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(io_error(path))?;
    let mut buffer = vec![0; 64 * 1024];
    let mut written = 0_u64;
    loop {
        let count = match entry.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(tar_error(error)),
        };
        file.write_all(&buffer[..count]).map_err(io_error(path))?;
        written += count as u64;
    }
    if written != size {
        return Err(InstallError::Archive(format!("member {name} is truncated")));
    }
    file.sync_all().map_err(io_error(path))
}

fn expect_zeros(mut reader: impl Read) -> Result<()> {
    let mut buffer = vec![0; 64 * 1024];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(count) if buffer[..count].iter().all(|byte| *byte == 0) => {}
            Ok(_) => {
                return Err(InstallError::Archive(
                    "data after the end of the tar archive".to_owned(),
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(tar_error(error)),
        }
    }
}
