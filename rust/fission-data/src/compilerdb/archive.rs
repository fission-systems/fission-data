//! Fetching a pinned archive and unpacking the parts a probe needs.
//!
//! The archive is checked against its pin before anything reads it, and it is
//! unpacked inside a container without network access.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::compilerdb::container::{run, Container, Mount};
use crate::error::{Error, Result};
use crate::toolchains::Archive;

/// The members of an LLVM release that compiling C needs.
const CLANG_MEMBERS: [&str; 4] = [
    "*/bin/clang",
    "*/bin/clang-[0-9]*",
    "*/bin/*.cfg",
    "*/lib/clang/*",
];

/// Whether `tar` failed only because the release has no configuration file,
/// which it need not have.
fn only_no_configuration(message: &str) -> bool {
    let complaints: Vec<&str> = message
        .lines()
        .filter_map(|line| line.split_once("tar: ").map(|(_, rest)| rest.trim()))
        .collect();
    complaints.contains(&"*/bin/*.cfg: Not found in archive")
        && complaints.iter().all(|complaint| {
            *complaint == "*/bin/*.cfg: Not found in archive"
                || *complaint == "Exiting with failure status due to previous errors"
        })
}

/// The SHA-256 and length of a file.
fn measure(path: &Path) -> Result<(String, u64)> {
    let mut file = fs::File::open(path).map_err(|error| Error::os(&error, path))?;
    let mut digest = Sha256::new();
    let mut buffer = vec![0_u8; 1 << 20];
    let mut length = 0_u64;
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| Error::os(&error, path))?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
        length += read as u64;
    }
    let digest = digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Ok((digest, length))
}

fn check(path: &Path, archive: &Archive) -> Result<()> {
    let (sha256, bytes) = measure(path)?;
    if sha256 != archive.sha256 || bytes != archive.bytes {
        return Err(Error::value(format!(
            "{}: got {bytes} bytes with SHA-256 {sha256}, pinned {} bytes with {}",
            archive.url, archive.bytes, archive.sha256
        )));
    }
    Ok(())
}

fn file_name(archive: &Archive) -> Result<&str> {
    archive
        .url
        .rsplit('/')
        .next()
        .filter(|name| !name.is_empty() && !name.starts_with('.'))
        .ok_or_else(|| Error::value(format!("{}: no file name", archive.url)))
}

/// The archive in `cache`, downloaded if it is not there.
pub fn fetch(cache: &Path, archive: &Archive) -> Result<PathBuf> {
    fs::create_dir_all(cache).map_err(|error| Error::os(&error, cache))?;
    let path = cache.join(file_name(archive)?);
    if !path.exists() {
        let partial = path.with_extension("partial");
        let target = partial
            .to_str()
            .ok_or_else(|| Error::value(format!("{}: not a UTF-8 path", partial.display())))?;
        run(
            "curl",
            &[
                "--fail",
                "--location",
                "--silent",
                "--show-error",
                "--output",
                target,
                &archive.url,
            ],
        )?;
        check(&partial, archive)?;
        fs::rename(&partial, &path).map_err(|error| Error::os(&error, &path))?;
    }
    check(&path, archive)?;
    Ok(path)
}

/// Unpacks the compiler of an LLVM release, in `image`, into a directory of
/// `cache` named by the digest of the archive.
pub fn unpack_clang(
    cache: &Path,
    archive: &Archive,
    image: &str,
    platform: &str,
) -> Result<PathBuf> {
    let extracted = cache.join("extracted").join(&archive.sha256);
    if extracted.exists() {
        return Ok(extracted);
    }
    let path = fetch(cache, archive)?;
    let partial = extracted.with_extension("partial");
    if partial.exists() {
        fs::remove_dir_all(&partial).map_err(|error| Error::os(&error, &partial))?;
    }
    fs::create_dir_all(&partial).map_err(|error| Error::os(&error, &partial))?;
    let name = format!("/in/{}", file_name(archive)?);
    let container = Container::start(
        image,
        platform,
        &[
            Mount {
                host: path.parent().unwrap_or(cache),
                inside: "/in",
                writable: false,
            },
            Mount {
                host: &partial,
                inside: "/out",
                writable: true,
            },
        ],
    )?;
    let mut command = vec![
        "tar",
        "--extract",
        "--file",
        &name,
        "--directory",
        "/out",
        "--strip-components=1",
        "--use-compress-program=xz -T0 -d",
        "--wildcards",
    ];
    command.extend(CLANG_MEMBERS);
    if let Err(error) = container.exec("/out", &command) {
        if !only_no_configuration(&error.message) {
            return Err(error);
        }
    }
    drop(container);
    if !partial.join("bin/clang").exists() {
        return Err(Error::value(format!("{name}: no bin/clang in the archive")));
    }
    fs::rename(&partial, &extracted).map_err(|error| Error::os(&error, &extracted))?;
    Ok(extracted)
}

#[cfg(test)]
mod tests {
    use super::only_no_configuration;

    #[test]
    fn only_a_missing_configuration_file_is_forgiven() {
        let missing = "docker exec tar failed with exit status: 2: \
                       tar: */bin/*.cfg: Not found in archive\n\
                       tar: Exiting with failure status due to previous errors";
        assert!(only_no_configuration(missing));
        for other in [
            "tar: */bin/clang: Not found in archive",
            "tar: */bin/*.cfg: Not found in archive\ntar: out/x: Cannot write: No space left on device",
            "no complaint",
        ] {
            assert!(!only_no_configuration(other), "{other}");
        }
    }
}
