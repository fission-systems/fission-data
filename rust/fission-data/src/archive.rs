//! The gzip-compressed tar archives of the upstream sources, read or unpacked
//! as untrusted input: a pinned digest says which bytes they are, not that
//! they are harmless.
//!
//! No member may name a place outside the archive (an absolute path or `..`),
//! and no archive may expand beyond [`Limits`]. [`unpack`], which writes to
//! disk, also refuses links, special files and members outside the root.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read, Write as _};
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flate2::read::MultiGzDecoder;

use crate::error::{Error, Result};
use crate::repr::repr_str;

/// The most an archive may hold. The defaults are far above the pinned
/// sources and only stop an archive that expands without end.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Members of the archive.
    pub members: usize,
    /// Bytes after decompression: of the archive itself, and of the files that
    /// are read or written from it.
    pub bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            members: 500_000,
            bytes: 4 << 30,
        }
    }
}

impl Limits {
    fn exceeded(&self) -> Error {
        Error::value(format!("archive expands beyond {} bytes", self.bytes))
    }
}

/// A reader that fails once more than its allowance has been read.
pub(crate) struct Bounded<R> {
    inner: R,
    left: u64,
    exceeded: Rc<Cell<bool>>,
}

impl<R: Read> Read for Bounded<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(buffer)?;
        if let Some(left) = self.left.checked_sub(count as u64) {
            self.left = left;
            return Ok(count);
        }
        self.exceeded.set(true);
        Err(io::Error::other("the archive is too large"))
    }
}

/// A member of an archive that is read through [`walk`].
pub(crate) type Member<'a, R> = tar::Entry<'a, Bounded<R>>;

/// What the messages about the upstream sources call them.
const SOURCE: &str = "source";

fn broken(what: &str, error: &io::Error) -> Error {
    Error::type_error(format!("broken {what} archive: {error}"))
}

/// Calls `visit` for every member of the tar archive in `stream`, after its
/// name was found to stay inside the archive. `what` names the archive in
/// messages.
pub(crate) fn walk<R: Read>(
    stream: R,
    limits: Limits,
    what: &str,
    mut visit: impl FnMut(&str, &mut Member<R>) -> Result<()>,
) -> Result<()> {
    let exceeded = Rc::new(Cell::new(false));
    let stream = Bounded {
        inner: stream,
        left: limits.bytes,
        exceeded: Rc::clone(&exceeded),
    };
    let failed = |error: io::Error| {
        if exceeded.get() {
            limits.exceeded()
        } else {
            broken(what, &error)
        }
    };
    let mut archive = tar::Archive::new(stream);
    for (index, member) in archive.entries().map_err(&failed)?.enumerate() {
        let mut member = member.map_err(&failed)?;
        if index >= limits.members {
            return Err(Error::value(format!(
                "archive has more than {} members",
                limits.members
            )));
        }
        let name = String::from_utf8_lossy(&member.path_bytes()).into_owned();
        if name.starts_with('/') || name.split('/').any(|part| part == "..") {
            return Err(unsafe_member(&name));
        }
        visit(&name, &mut member).map_err(|error| {
            if exceeded.get() {
                limits.exceeded()
            } else {
                error
            }
        })?;
    }
    Ok(())
}

fn unsafe_member(name: &str) -> Error {
    Error::value(format!("unsafe archive member {}", repr_str(name)))
}

pub(crate) fn is_regular<R: Read>(member: &Member<R>) -> bool {
    let kind = member.header().entry_type();
    kind.is_file() || kind.is_contiguous() || kind.is_gnu_sparse()
}

/// The whole content of a regular member, of at most `left` bytes.
pub(crate) fn content<R: Read>(
    member: &mut Member<R>,
    left: u64,
    limits: Limits,
    what: &str,
) -> Result<Vec<u8>> {
    let size = member.size();
    let mut content = Vec::new();
    member
        .take(left.saturating_add(1))
        .read_to_end(&mut content)
        .map_err(|error| broken(what, &error))?;
    if content.len() as u64 > left {
        return Err(limits.exceeded());
    }
    if content.len() as u64 != size {
        return Err(broken(what, &io::Error::from(io::ErrorKind::UnexpectedEof)));
    }
    Ok(content)
}

/// The regular files below `root`, which ends in `/`, by their path below it.
/// Links and special files are passed over, so nothing they point to is read.
pub fn read_files(data: &[u8], root: &str, limits: Limits) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut files = BTreeMap::new();
    let mut left = limits.bytes;
    walk(MultiGzDecoder::new(data), limits, SOURCE, |name, member| {
        let regular = is_regular(member) && !name.ends_with('/');
        let Some(relative) = name.strip_prefix(root).filter(|_| regular) else {
            return Ok(());
        };
        let content = content(member, left, limits, SOURCE)?;
        left -= content.len() as u64;
        files.insert(relative.to_owned(), content);
        Ok(())
    })?;
    Ok(files)
}

/// What [`unpack`] writes for a member.
enum Kind {
    Directory,
    File,
}

/// The name of a member as a path, and what it is; `None` for a header that is
/// not a member. Fails for anything [`unpack`] does not write.
fn classify<R: Read>(name: &str, member: &Member<R>, root: &str) -> Result<Option<(String, Kind)>> {
    let kind = member.header().entry_type();
    if kind.is_pax_global_extensions() {
        return Ok(None);
    }
    if std::str::from_utf8(&member.path_bytes()).is_err() {
        return Err(Error::value(format!(
            "archive member name is not UTF-8: {}",
            repr_str(name)
        )));
    }
    let directory = kind.is_dir() || (is_regular(member) && name.ends_with('/'));
    let trimmed = name.trim_end_matches('/');
    // Also refuses what only this system reads as leaving the destination, and
    // what no file system can name.
    if name.contains('\0')
        || !Path::new(trimmed)
            .components()
            .all(|part| matches!(part, Component::Normal(_) | Component::CurDir))
    {
        return Err(unsafe_member(name));
    }
    let below = trimmed
        .strip_prefix(root)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
    if !below {
        return Err(Error::value(format!(
            "archive member {} is outside {}",
            repr_str(trimmed),
            repr_str(root)
        )));
    }
    if kind.is_symlink() || kind.is_hard_link() {
        return Err(Error::value(format!(
            "archive link not allowed: {}",
            repr_str(trimmed)
        )));
    }
    let kind = if directory {
        Kind::Directory
    } else if is_regular(member) {
        Kind::File
    } else {
        return Err(Error::value(format!(
            "archive member of unsupported type: {}",
            repr_str(trimmed)
        )));
    };
    Ok(Some((trimmed.to_owned(), kind)))
}

/// The names the members of an archive give to files and to directories.
#[derive(Default)]
struct Tree {
    files: BTreeSet<PathBuf>,
    directories: BTreeSet<PathBuf>,
}

impl Tree {
    fn add(&mut self, name: &str, kind: &Kind) -> Result<()> {
        let path: PathBuf = Path::new(name)
            .components()
            .filter(|part| matches!(part, Component::Normal(_)))
            .collect();
        for (depth, prefix) in path.ancestors().enumerate() {
            if prefix.as_os_str().is_empty() {
                break;
            }
            let file = depth == 0 && matches!(kind, Kind::File);
            let (taken, wanted) = if file {
                (&self.directories, &mut self.files)
            } else {
                (&self.files, &mut self.directories)
            };
            if taken.contains(prefix) {
                return Err(Error::value(format!(
                    "archive member {} is both a file and a directory",
                    repr_str(&prefix.to_string_lossy())
                )));
            }
            wanted.insert(prefix.to_path_buf());
        }
        Ok(())
    }
}

/// The modification time of a file member.
fn modified(name: &str, header: &tar::Header) -> Result<SystemTime> {
    let seconds = header.mtime().map_err(|error| broken(SOURCE, &error))?;
    UNIX_EPOCH
        .checked_add(Duration::from_secs(seconds))
        .ok_or_else(|| {
            Error::value(format!(
                "archive member {} has a modification time out of range",
                repr_str(name)
            ))
        })
}

/// Refuses an archive that [`unpack`] would not write completely.
fn check(data: &[u8], root: &str, limits: Limits) -> Result<()> {
    let mut left = limits.bytes;
    let mut has_root = false;
    let mut tree = Tree::default();
    walk(MultiGzDecoder::new(data), limits, SOURCE, |name, member| {
        let Some((name, kind)) = classify(name, member, root)? else {
            return Ok(());
        };
        tree.add(&name, &kind)?;
        let below = name.len() > root.len();
        match kind {
            Kind::Directory => has_root = true,
            Kind::File => {
                modified(&name, member.header())?;
                member
                    .header()
                    .mode()
                    .map_err(|error| broken(SOURCE, &error))?;
                if !below {
                    return Ok(());
                }
                has_root = true;
                left = left
                    .checked_sub(member.size())
                    .ok_or_else(|| limits.exceeded())?;
            }
        }
        Ok(())
    })?;
    if !has_root {
        return Err(no_root(root));
    }
    Ok(())
}

fn no_root(root: &str) -> Error {
    Error::value(format!("extracted archive has no root {}", repr_str(root)))
}

fn write_file(name: &str, path: &Path, content: &[u8], header: &tar::Header) -> Result<()> {
    let time = modified(name, header)?;
    let os = |error| Error::os(&error, path);
    let mut file = fs::File::create(path).map_err(os)?;
    file.write_all(content).map_err(os)?;
    // Build tools compare the times of sources and generated files.
    file.set_modified(time).map_err(os)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = header.mode().map_err(|error| broken(SOURCE, &error))?;
        // The set-ID and sticky bits are dropped; the owner can always read
        // and write.
        file.set_permissions(fs::Permissions::from_mode(mode & 0o777 | 0o600))
            .map_err(os)?;
    }
    Ok(())
}

/// Unpacks the archive into `destination`, which must be empty or absent, and
/// returns the directory `root` in it. Every member is checked before the
/// first one is written.
pub fn unpack(data: &[u8], root: &str, destination: &Path, limits: Limits) -> Result<PathBuf> {
    check(data, root, limits)?;
    let empty = match fs::read_dir(destination) {
        Ok(mut entries) => entries.next().is_none(),
        Err(error) => error.kind() == io::ErrorKind::NotFound,
    };
    if !empty {
        return Err(Error::value(format!(
            "{}: not an empty directory",
            destination.display()
        )));
    }
    let create = |path: &Path| fs::create_dir_all(path).map_err(|error| Error::os(&error, path));
    create(destination)?;
    let mut left = limits.bytes;
    walk(MultiGzDecoder::new(data), limits, SOURCE, |name, member| {
        let Some((name, kind)) = classify(name, member, root)? else {
            return Ok(());
        };
        let path = destination.join(&name);
        match kind {
            Kind::Directory => create(&path)?,
            Kind::File => {
                if let Some(parent) = path.parent() {
                    create(parent)?;
                }
                let content = content(member, left, limits, SOURCE)?;
                left -= content.len() as u64;
                write_file(&name, &path, &content, member.header())?;
            }
        }
        Ok(())
    })?;
    let root_directory = destination.join(root);
    if !root_directory.is_dir() {
        return Err(no_root(root));
    }
    Ok(root_directory)
}
