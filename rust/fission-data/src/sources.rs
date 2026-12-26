//! Fetches and verifies the pinned source archives of `catalog/sources.toml`.
//!
//! Each archive is downloaded into a cache, checked against its pinned length
//! and SHA-256, and copied to the destination. A file appears under its name
//! only after it passed that check. The network is a [`Transport`] of the
//! caller.

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::error::{Error, Kind, Result};
use crate::repr::repr_str;
use crate::text::load_toml;
use crate::value::Value;

/// How often a download is tried.
const ATTEMPTS: u32 = 4;
/// Bytes accepted beyond the pinned length before a download is cut off.
const SURPLUS: u64 = 64 << 20;

/// The network access that fetching needs.
pub trait Transport {
    /// Opens the body of `url`.
    fn open(&mut self, url: &str) -> io::Result<Box<dyn Read>>;
    /// Waits between two attempts.
    fn pause(&mut self, duration: Duration);
}

/// What to fetch and where to put it.
pub struct Request<'a> {
    /// The repository whose catalog names the sources.
    pub root: &'a Path,
    /// Directory of the fetched archives; created if needed.
    pub dest: &'a Path,
    /// Directory of the downloads [default: `.cache` in `dest`].
    pub cache: Option<&'a Path>,
    /// Fetch only sources of these kinds; all of them when empty.
    pub kinds: &'a [String],
}

/// The pinned archive of one source.
struct Archive<'a> {
    source: &'a Value,
    name: String,
    url: &'a str,
}

impl<'a> Archive<'a> {
    fn new(source: &'a Value) -> Result<Self> {
        let url = source.at("archive_url")?.as_str()?;
        let name = url.rsplit('/').next().unwrap_or(url);
        // The name becomes a path below the cache and the destination.
        if matches!(name, "" | "." | "..") || name.contains('\\') {
            return Err(Error::value(format!(
                "catalog/sources.toml: {}: archive_url does not end in a file name: {}",
                source.at("id")?,
                repr_str(url)
            )));
        }
        Ok(Self {
            source,
            name: name.to_owned(),
            url,
        })
    }

    fn pinned_length(&self) -> Result<u64> {
        Ok(match self.source.at("archive_bytes")? {
            Value::Int(bytes) => u64::try_from(*bytes).unwrap_or(0),
            _ => 0,
        })
    }

    /// Why `file` is not the pinned archive, if it is not.
    fn mismatch(&self, file: &Path) -> Result<Option<String>> {
        let os = |error| Error::os(&error, file);
        let length = fs::metadata(file).map_err(os)?.len();
        let expected = self.source.at("archive_bytes")?;
        if Value::Int(length.into()) != *expected {
            return Ok(Some(format!(
                "{}: {length} bytes, expected {expected}",
                self.name
            )));
        }
        let digest = sha256_file(file).map_err(os)?;
        let expected = self.source.at("archive_sha256")?;
        Ok((Value::str(&digest) != *expected)
            .then(|| format!("{}: sha256 {digest}, expected {expected}", self.name)))
    }

    fn verify(&self, file: &Path) -> Result<()> {
        match self.mismatch(file)? {
            None => Ok(()),
            Some(reason) => Err(Error::value(reason)),
        }
    }
}

fn sha256_file(path: &Path) -> io::Result<String> {
    let mut digest = Sha256::new();
    let mut file = fs::File::open(path)?;
    let mut buffer = vec![0; 1 << 16];
    loop {
        match file.read(&mut buffer)? {
            0 => break,
            count => digest.update(&buffer[..count]),
        }
    }
    Ok(digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

/// Removes a file that may not be there. A link is removed, not followed.
pub(crate) fn discard(file: &Path) {
    // What cannot be removed makes `create_file` fail.
    let _ = fs::remove_file(file);
}

/// Creates `file`, which must not exist: nothing is written through a link or
/// into a file that has another name.
pub(crate) fn create_file(file: &Path) -> io::Result<fs::File> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(file)
}

/// Writes at most `limit` bytes of `url` to `file` and returns how many came.
fn transfer(transport: &mut dyn Transport, url: &str, file: &Path, limit: u64) -> io::Result<u64> {
    let mut body = transport.open(url)?.take(limit);
    let mut out = create_file(file)?;
    let mut buffer = vec![0; 1 << 16];
    let mut received = 0;
    loop {
        match body.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => {
                out.write_all(&buffer[..count])?;
                received += count as u64;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            // The server closed before the length it announced: what came is
            // judged by its length.
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(error) => return Err(error),
        }
    }
    Ok(received)
}

/// Downloads `archive` into `file`. A connection that fails or ends early is
/// tried again.
fn download(transport: &mut dyn Transport, archive: &Archive, file: &Path) -> Result<()> {
    let length = archive.pinned_length()?;
    let limit = length.saturating_add(SURPLUS);
    let mut attempt = 1;
    loop {
        let outcome = transfer(transport, archive.url, file, limit);
        let complete = matches!(outcome, Ok(received) if received >= length);
        if complete || attempt == ATTEMPTS {
            return outcome.map(drop).map_err(|error| {
                Error::new(
                    Kind::Os,
                    format!("failed to download {}: {error}", archive.url),
                )
            });
        }
        discard(file);
        transport.pause(Duration::from_secs(1 << attempt));
        attempt += 1;
    }
}

/// `directory/name` with the suffix of an unfinished file.
fn part(directory: &Path, name: &str) -> PathBuf {
    directory.join(format!("{name}.part"))
}

/// Publishes what `write` creates as `directory/name` once it passed the check.
/// Whatever already has the unfinished name is removed first.
fn publish(
    archive: &Archive,
    directory: &Path,
    write: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    let unfinished = part(directory, &archive.name);
    let target = directory.join(&archive.name);
    discard(&unfinished);
    let outcome = write(&unfinished)
        .and_then(|()| archive.verify(&unfinished))
        .and_then(|()| {
            fs::rename(&unfinished, &target).map_err(|error| Error::os(&error, &target))
        });
    if outcome.is_err() {
        discard(&unfinished);
    }
    outcome
}

/// Makes `cache` hold the pinned archive under its name, downloading it unless
/// it already is there, and returns where it is.
fn cache_archive(
    archive: &Archive,
    cache: &Path,
    transport: &mut dyn Transport,
    report: &mut dyn FnMut(String),
) -> Result<PathBuf> {
    let name = &archive.name;
    let cached = cache.join(name);
    if cached.is_file() && archive.mismatch(&cached)?.is_some() {
        fs::remove_file(&cached).map_err(|error| Error::os(&error, &cached))?;
    }
    if cached.is_file() {
        report(format!("cached {name}"));
    } else {
        report(format!(
            "downloading {name} ({} bytes)",
            archive.source.at("archive_bytes")?
        ));
        publish(archive, cache, |file| download(transport, archive, file))?;
    }
    Ok(cached)
}

/// A file that is pinned by something else than the catalog.
pub(crate) struct Pinned<'a> {
    pub url: &'a str,
    pub name: &'a str,
    pub bytes: u64,
    pub sha256: &'a str,
}

/// Downloads a pinned file into `directory` under its name, with the checks of
/// the source archives, unless it already is there.
pub(crate) fn fetch_pinned(
    pinned: &Pinned,
    directory: &Path,
    transport: &mut dyn Transport,
    report: &mut dyn FnMut(String),
) -> Result<()> {
    let source = Value::Dict(
        [
            ("archive_bytes", Value::Int(pinned.bytes.into())),
            ("archive_sha256", Value::str(pinned.sha256)),
        ]
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .collect(),
    );
    let archive = Archive {
        source: &source,
        name: pinned.name.to_owned(),
        url: pinned.url,
    };
    cache_archive(&archive, directory, transport, report).map(drop)
}

fn fetch(
    archive: &Archive,
    dest: &Path,
    cache: &Path,
    transport: &mut dyn Transport,
    report: &mut dyn FnMut(String),
) -> Result<()> {
    let name = &archive.name;
    let cached = cache_archive(archive, cache, transport, report)?;
    let target = dest.join(name);
    if matches!((cached.canonicalize(), target.canonicalize()), (Ok(a), Ok(b)) if a == b) {
        return Err(Error::value(format!(
            "{} and {} are the same file",
            cached.display(),
            target.display()
        )));
    }
    publish(archive, dest, |file| {
        let mut from = fs::File::open(&cached).map_err(|error| Error::os(&error, &cached))?;
        create_file(file)
            .and_then(|mut to| io::copy(&mut from, &mut to))
            .map(drop)
            .map_err(|error| Error::os(&error, file))
    })?;
    report(format!("fetched {name}"));
    Ok(())
}

/// Creates `directory` and returns its resolved path.
fn create(directory: &Path) -> Result<PathBuf> {
    fs::create_dir_all(directory)
        .and_then(|()| directory.canonicalize())
        .map_err(|error| Error::os(&error, directory))
}

/// Fetches the selected sources of the catalog and reports each step as a line.
pub fn fetch_sources(
    request: &Request,
    transport: &mut dyn Transport,
    report: &mut dyn FnMut(String),
) -> Result<()> {
    let document = load_toml(&request.root.join("catalog/sources.toml"))?;
    let mut selected = Vec::new();
    for source in document.at("source")?.items()? {
        let wanted = request.kinds.is_empty()
            || source
                .at("kind")?
                .as_str()
                .is_ok_and(|kind| request.kinds.iter().any(|wanted| wanted == kind));
        if wanted {
            selected.push(source);
        }
    }
    let dest = create(request.dest)?;
    let cache = create(
        &request
            .cache
            .map_or_else(|| dest.join(".cache"), Path::to_path_buf),
    )?;
    for source in &selected {
        let kind = source.at("kind")?;
        if kind.as_str().ok() != Some("source-archive") {
            return Err(Error::value(format!("unknown source kind {}", kind.repr())));
        }
        fetch(&Archive::new(source)?, &dest, &cache, transport, report)?;
    }
    report(format!(
        "ok: {} source archive(s) fetched and verified in {}",
        selected.len(),
        dest.display()
    ));
    Ok(())
}

/// The pins of catalog/sources.toml that a workflow reads, as `name=value`
/// lines for `$GITHUB_OUTPUT`.
pub fn pins(root: &Path) -> Result<Vec<String>> {
    let sources = load_toml(&root.join("catalog/sources.toml"))?;
    let toolchain = sources.at("toolchain")?;
    [
        "fission_repository",
        "function_consumer_fission_commit",
        "rust_version",
    ]
    .into_iter()
    .map(|name| {
        let value = toolchain.at(name)?.as_str()?;
        // A line break would add outputs of its own.
        if value.contains(['\n', '\r']) {
            return Err(Error::value(format!(
                "[toolchain] {name} holds a line break"
            )));
        }
        Ok(format!("{name}={value}"))
    })
    .collect()
}
