//! Append-only storage for bytes that an image needs once more later.

use std::fs::{File, OpenOptions};
use std::io::{self, Write as _};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

/// Where [`ImageBuilder`](super::ImageBuilder) keeps the records and the
/// compressed blocks until the image is written.
#[derive(Debug, Clone)]
pub enum ScratchSpace {
    Memory,
    /// Temporary files in this directory. They need about the size of all
    /// records plus that of the image, and are removed when done.
    Directory(PathBuf),
}

/// Bytes buffered before a write to a scratch file.
const BUFFER: usize = 1 << 20;

pub(super) struct Scratch {
    /// Everything in memory, or the bytes not yet in the file.
    buffer: Vec<u8>,
    file: Option<TemporaryFile>,
    written: u64,
}

struct TemporaryFile {
    file: Option<File>,
    path: PathBuf,
}

impl Drop for TemporaryFile {
    fn drop(&mut self) {
        // Windows cannot remove an open file.
        self.file = None;
        let _ = std::fs::remove_file(&self.path);
    }
}

impl Scratch {
    pub fn new(space: &ScratchSpace) -> io::Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let file = match space {
            ScratchSpace::Memory => None,
            ScratchSpace::Directory(directory) => {
                let number = NEXT.fetch_add(1, Ordering::Relaxed);
                let path = directory.join(format!(".fpk3-{}-{number}.tmp", std::process::id()));
                let file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .open(&path)?;
                Some(TemporaryFile {
                    file: Some(file),
                    path,
                })
            }
        };
        Ok(Self {
            buffer: Vec::new(),
            file,
            written: 0,
        })
    }

    pub fn len(&self) -> u64 {
        self.written + self.buffer.len() as u64
    }

    /// Store `bytes` and return their offset.
    pub fn append(&mut self, bytes: &[u8]) -> io::Result<u64> {
        let offset = self.len();
        self.buffer.extend_from_slice(bytes);
        if self.file.is_some() && self.buffer.len() >= BUFFER {
            self.flush()?;
        }
        Ok(offset)
    }

    /// Make every appended byte readable.
    pub fn flush(&mut self) -> io::Result<()> {
        if let Some(mut file) = self.file.as_ref().and_then(|file| file.file.as_ref()) {
            file.write_all(&self.buffer)?;
            self.written += self.buffer.len() as u64;
            self.buffer.clear();
        }
        Ok(())
    }

    /// Append `len` bytes at `offset` to `out`. Call [`Self::flush`] first.
    pub fn read(&self, offset: u64, len: usize, out: &mut Vec<u8>) -> io::Result<()> {
        let start = out.len();
        match self.file.as_ref().and_then(|file| file.file.as_ref()) {
            Some(file) => {
                out.resize(start + len, 0);
                read_exact_at(file, &mut out[start..], offset)
            }
            None => {
                let offset = offset as usize;
                out.extend_from_slice(&self.buffer[offset..offset + len]);
                Ok(())
            }
        }
    }
}

#[cfg(unix)]
fn read_exact_at(file: &File, buffer: &mut [u8], offset: u64) -> io::Result<()> {
    std::os::unix::fs::FileExt::read_exact_at(file, buffer, offset)
}

#[cfg(windows)]
fn read_exact_at(file: &File, mut buffer: &mut [u8], mut offset: u64) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buffer.is_empty() {
        // `seek_read` moves the file position, but nothing is written after
        // the first read.
        let read = file.seek_read(buffer, offset)?;
        if read == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        buffer = &mut buffer[read..];
        offset += read as u64;
    }
    Ok(())
}
