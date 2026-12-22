//! Byte sources and page verification (spec sections 8.3 and 17).
//!
//! A page is verified against `PAGE_DIGESTS` before any of its bytes are
//! returned. What "verified" means depends on who holds the bytes:
//! - `Bytes` owns an immutable buffer, so a per-page bitset records which
//!   pages have been checked and they are never checked again;
//! - `PagedFile` verifies every page it reads from disk before the page
//!   enters a bounded LRU cache. An evicted page is read and verified again;
//!   no bitset outlives the buffer it describes.

use std::collections::HashMap;
use std::fs::File;
use std::ops::Deref;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use crate::fpk3::deep::container::{sha256, Segment};
use crate::fpk3::deep::Fpk3Error;

type Result<T> = std::result::Result<T, Fpk3Error>;

/// Bytes inside one cached, verified page of a `PagedFile` source.
///
/// The span holds a reference-counted handle on the page, so evicting the
/// page from the cache does not invalidate it.
#[derive(Debug, Clone)]
pub struct PageSlice {
    page: Arc<[u8]>,
    start: usize,
    end: usize,
}

impl Deref for PageSlice {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.page.get(self.start..self.end).unwrap_or(&[])
    }
}

/// Verified bytes returned by the reader (spec section 17).
#[derive(Debug, Clone)]
pub enum ReadSpan<'a> {
    /// Contiguous bytes of an immutable `Bytes` source, borrowed.
    Borrowed(&'a [u8]),
    /// Bytes inside one cached page of a `PagedFile` source.
    Pinned(PageSlice),
    /// An item that crosses a page boundary in a `PagedFile` source, copied
    /// from verified pages.
    Owned(Vec<u8>),
}

impl Deref for ReadSpan<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Borrowed(bytes) => bytes,
            Self::Pinned(slice) => slice,
            Self::Owned(bytes) => bytes,
        }
    }
}

/// Bounded LRU of verified pages, keyed by page number.
struct PageCache {
    capacity: usize,
    tick: u64,
    pages: HashMap<u64, (Arc<[u8]>, u64)>,
}

impl PageCache {
    fn get(&mut self, page: u64) -> Option<Arc<[u8]>> {
        self.tick += 1;
        let tick = self.tick;
        self.pages.get_mut(&page).map(|(bytes, used)| {
            *used = tick;
            Arc::clone(bytes)
        })
    }

    fn insert(&mut self, page: u64, bytes: Arc<[u8]>) {
        if self.capacity == 0 {
            return;
        }
        if !self.pages.contains_key(&page) && self.pages.len() >= self.capacity {
            // Capacities are small, so a linear scan for the oldest page is
            // cheaper than maintaining a second ordered structure.
            if let Some(oldest) = self
                .pages
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(number, _)| *number)
            {
                self.pages.remove(&oldest);
            }
        }
        self.tick += 1;
        self.pages.insert(page, (bytes, self.tick));
    }
}

enum Backing {
    Bytes {
        bytes: Vec<u8>,
        verified: Vec<AtomicU64>,
    },
    PagedFile {
        file: File,
        label: String,
        cache: Mutex<PageCache>,
    },
}

/// A byte source plus the page table that verifies it.
pub(crate) struct Pages {
    backing: Backing,
    page_size: u64,
    digests: Vec<[u8; 32]>,
    verifications: AtomicU64,
}

fn io_error(label: &str, error: &std::io::Error) -> Fpk3Error {
    Fpk3Error::Io {
        path: label.to_owned(),
        detail: error.to_string(),
    }
}

#[cfg(unix)]
fn read_exact_at(file: &File, buffer: &mut [u8], offset: u64) -> std::io::Result<()> {
    std::os::unix::fs::FileExt::read_exact_at(file, buffer, offset)
}

#[cfg(windows)]
fn read_exact_at(file: &File, mut buffer: &mut [u8], mut offset: u64) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buffer.is_empty() {
        match file.seek_read(buffer, offset) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "file ended before the requested range",
                ))
            }
            Ok(read) => {
                buffer = &mut buffer[read..];
                offset += read as u64;
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn to_usize(value: u64, what: &'static str) -> Result<usize> {
    usize::try_from(value).map_err(|_| Fpk3Error::Overflow { what })
}

impl Pages {
    pub(crate) fn from_bytes(bytes: Vec<u8>) -> Self {
        Self {
            backing: Backing::Bytes {
                bytes,
                verified: Vec::new(),
            },
            page_size: 0,
            digests: Vec::new(),
            verifications: AtomicU64::new(0),
        }
    }

    pub(crate) fn from_file(file: File, label: String, capacity: usize) -> Self {
        Self {
            backing: Backing::PagedFile {
                file,
                label,
                cache: Mutex::new(PageCache {
                    capacity,
                    tick: 0,
                    pages: HashMap::new(),
                }),
            },
            page_size: 0,
            digests: Vec::new(),
            verifications: AtomicU64::new(0),
        }
    }

    /// Install the page size and the checked page table, and reset the
    /// verification state. No verified read is possible before this.
    pub(crate) fn set_page_table(&mut self, page_size: u64, digests: Vec<[u8; 32]>) {
        self.page_size = page_size;
        if let Backing::Bytes { verified, .. } = &mut self.backing {
            *verified = (0..digests.len().div_ceil(64))
                .map(|_| AtomicU64::new(0))
                .collect();
        }
        self.digests = digests;
    }

    /// Unverified bytes at an absolute offset. Only for the header, the
    /// directory extent and the page table, which the header's digests
    /// verify as a whole.
    pub(crate) fn read_unverified(&self, offset: u64, len: u64) -> Result<Vec<u8>> {
        match &self.backing {
            Backing::Bytes { bytes, .. } => {
                let start = to_usize(offset, "read offset")?;
                let end = start
                    .checked_add(to_usize(len, "read length")?)
                    .ok_or(Fpk3Error::Overflow { what: "read range" })?;
                bytes
                    .get(start..end)
                    .map(<[u8]>::to_vec)
                    .ok_or(Fpk3Error::Truncated {
                        what: "file",
                        needed: offset.saturating_add(len),
                        available: bytes.len() as u64,
                    })
            }
            Backing::PagedFile { file, label, .. } => {
                let mut buffer = vec![0; to_usize(len, "read length")?];
                read_exact_at(file, &mut buffer, offset)
                    .map_err(|error| io_error(label, &error))?;
                Ok(buffer)
            }
        }
    }

    /// The whole file, for `Deep` validation of an image opened without an
    /// expected root.
    pub(crate) fn whole_file(&self, len: u64) -> Result<std::borrow::Cow<'_, [u8]>> {
        match &self.backing {
            Backing::Bytes { bytes, .. } => Ok(std::borrow::Cow::Borrowed(bytes)),
            Backing::PagedFile { .. } => self.read_unverified(0, len).map(std::borrow::Cow::Owned),
        }
    }

    /// Mark every page verified. Only after `Deep` or `Full` checked them
    /// against this source's own bytes.
    pub(crate) fn mark_all_verified(&self) {
        if let Backing::Bytes { verified, .. } = &self.backing {
            for word in verified {
                word.store(u64::MAX, Ordering::Release);
            }
        }
    }

    /// Number of page digests computed so far.
    pub(crate) fn verifications(&self) -> u64 {
        self.verifications.load(Ordering::Relaxed)
    }

    fn check_page(&self, number: u64, bytes: &[u8], segment: &Segment) -> Result<()> {
        let expected = to_usize(number, "page number")
            .ok()
            .and_then(|index| self.digests.get(index))
            .ok_or(Fpk3Error::PageDigestMismatch {
                segment: segment.index,
                page: number,
            })?;
        self.verifications.fetch_add(1, Ordering::Relaxed);
        if sha256(bytes) == *expected {
            Ok(())
        } else {
            Err(Fpk3Error::PageDigestMismatch {
                segment: segment.index,
                page: number,
            })
        }
    }

    /// Read and verify page `local` of `segment` from disk.
    fn load_page(
        &self,
        file: &File,
        label: &str,
        segment: &Segment,
        local: u64,
    ) -> Result<Arc<[u8]>> {
        let offset = local
            .checked_mul(self.page_size)
            .and_then(|delta| segment.offset.checked_add(delta))
            .ok_or(Fpk3Error::Overflow {
                what: "page offset",
            })?;
        let mut buffer = vec![0; to_usize(self.page_size, "page size")?];
        read_exact_at(file, &mut buffer, offset).map_err(|error| io_error(label, &error))?;
        let number = segment
            .first_page
            .checked_add(local)
            .ok_or(Fpk3Error::Overflow {
                what: "page number",
            })?;
        self.check_page(number, &buffer, segment)?;
        Ok(Arc::from(buffer))
    }

    fn cached_page(
        &self,
        file: &File,
        label: &str,
        cache: &Mutex<PageCache>,
        segment: &Segment,
        local: u64,
    ) -> Result<Arc<[u8]>> {
        let number = segment
            .first_page
            .checked_add(local)
            .ok_or(Fpk3Error::Overflow {
                what: "page number",
            })?;
        if let Some(page) = cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(number)
        {
            return Ok(page);
        }
        // Read and verify outside the lock; two threads loading the same
        // page both verify it, which is harmless.
        let page = self.load_page(file, label, segment, local)?;
        cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(number, Arc::clone(&page));
        Ok(page)
    }

    /// Verified bytes `[at, at + len)` of `segment`'s stored data.
    pub(crate) fn read(&self, segment: &Segment, at: u64, len: u64) -> Result<ReadSpan<'_>> {
        let end = at
            .checked_add(len)
            .ok_or(Fpk3Error::Overflow { what: "read range" })?;
        if end > segment.stored_len {
            return Err(Fpk3Error::Truncated {
                what: "segment data",
                needed: end,
                available: segment.stored_len,
            });
        }
        if len == 0 {
            return Ok(ReadSpan::Borrowed(&[]));
        }
        if self.page_size == 0 {
            return Err(Fpk3Error::InvalidLayout {
                segment: "PAGE_DIGESTS",
                detail: "read before the page table was loaded".into(),
            });
        }
        let first = at / self.page_size;
        let last = (end - 1) / self.page_size;
        match &self.backing {
            Backing::Bytes { bytes, verified } => {
                for local in first..=last {
                    let number =
                        segment
                            .first_page
                            .checked_add(local)
                            .ok_or(Fpk3Error::Overflow {
                                what: "page number",
                            })?;
                    let word = to_usize(number / 64, "page number")?;
                    let bit = 1_u64 << (number % 64);
                    let flags = verified.get(word).ok_or(Fpk3Error::PageDigestMismatch {
                        segment: segment.index,
                        page: number,
                    })?;
                    if flags.load(Ordering::Acquire) & bit != 0 {
                        continue;
                    }
                    let start = to_usize(segment.offset + local * self.page_size, "page offset")?;
                    let page = bytes
                        .get(start..start + to_usize(self.page_size, "page size")?)
                        .ok_or(Fpk3Error::Truncated {
                            what: "page",
                            needed: (start as u64).saturating_add(self.page_size),
                            available: bytes.len() as u64,
                        })?;
                    self.check_page(number, page, segment)?;
                    flags.fetch_or(bit, Ordering::AcqRel);
                }
                let start = to_usize(segment.offset + at, "read offset")?;
                let span = bytes
                    .get(start..start + to_usize(len, "read length")?)
                    .ok_or(Fpk3Error::Overflow { what: "read range" })?;
                Ok(ReadSpan::Borrowed(span))
            }
            Backing::PagedFile { file, label, cache } => {
                let inner = |local: u64| -> Result<(usize, usize)> {
                    let page_start = local * self.page_size;
                    let from = at.max(page_start) - page_start;
                    let to = end.min(page_start + self.page_size) - page_start;
                    Ok((to_usize(from, "read offset")?, to_usize(to, "read offset")?))
                };
                if first == last {
                    let page = self.cached_page(file, label, cache, segment, first)?;
                    let (start, end) = inner(first)?;
                    return Ok(ReadSpan::Pinned(PageSlice { page, start, end }));
                }
                let mut owned = Vec::with_capacity(to_usize(len, "read length")?);
                for local in first..=last {
                    let page = self.cached_page(file, label, cache, segment, local)?;
                    let (start, end) = inner(local)?;
                    owned.extend_from_slice(page.get(start..end).unwrap_or(&[]));
                }
                Ok(ReadSpan::Owned(owned))
            }
        }
    }

    /// `Full` mode: verify every page of every segment once, at open.
    pub(crate) fn verify_all(&self, segments: &[Segment]) -> Result<()> {
        for segment in segments {
            for local in 0..segment.page_count {
                let offset = local
                    .checked_mul(self.page_size)
                    .and_then(|delta| segment.offset.checked_add(delta))
                    .ok_or(Fpk3Error::Overflow {
                        what: "page offset",
                    })?;
                let page = self.read_unverified(offset, self.page_size)?;
                self.check_page(segment.first_page + local, &page, segment)?;
            }
        }
        self.mark_all_verified();
        Ok(())
    }
}
