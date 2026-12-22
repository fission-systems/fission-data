//! Byte sources and page verification (spec sections 8.3 and 17).
//!
//! A page is verified against `PAGE_DIGESTS` before any of its bytes are
//! returned. What "verified" means depends on who holds the bytes:
//! - `Bytes` owns an immutable buffer, so a per-page bitset records which
//!   pages have been checked and they are never checked again;
//! - `PagedFile` verifies every page it reads from disk before the page
//!   enters a bounded cache. An evicted page is read and verified again;
//!   no bitset outlives the buffer it describes.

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

struct CachedPage {
    number: usize,
    bytes: Arc<[u8]>,
    /// Read since the hand last passed.
    used: bool,
}

/// Bounded cache of verified pages.
///
/// Eviction is second-chance (CLOCK), an LRU approximation whose lookups
/// and evictions cost the same for any capacity.
struct PageCache {
    capacity: usize,
    slots: Vec<CachedPage>,
    /// Slot of each page of the file, or `NO_SLOT`. Four bytes per page
    /// next to the page table's 32, and no hashing on the hottest path.
    slot_of: Vec<u32>,
    hand: usize,
}

const NO_SLOT: u32 = u32::MAX;

impl PageCache {
    fn new(capacity: usize, pages: usize) -> Self {
        Self {
            capacity: capacity.min(NO_SLOT as usize),
            slots: Vec::new(),
            slot_of: if capacity == 0 {
                Vec::new()
            } else {
                vec![NO_SLOT; pages]
            },
            hand: 0,
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.slots.len()
    }

    fn get(&mut self, number: usize) -> Option<Arc<[u8]>> {
        // `NO_SLOT` is past the end of `slots`.
        let slot = self.slots.get_mut(*self.slot_of.get(number)? as usize)?;
        slot.used = true;
        Some(Arc::clone(&slot.bytes))
    }

    fn insert(&mut self, number: usize, bytes: Arc<[u8]>) {
        // No entry: caching is off. A slot already: another thread loaded
        // the same page first.
        if self.slot_of.get(number) != Some(&NO_SLOT) {
            return;
        }
        let page = CachedPage {
            number,
            bytes,
            used: false,
        };
        if self.slots.len() < self.capacity {
            self.slot_of[number] = self.slots.len() as u32;
            self.slots.push(page);
            return;
        }
        // Terminates: a full turn clears every `used` flag.
        loop {
            let hand = self.hand;
            self.hand = (hand + 1) % self.slots.len();
            let slot = &mut self.slots[hand];
            if std::mem::take(&mut slot.used) {
                continue;
            }
            self.slot_of[slot.number] = NO_SLOT;
            self.slot_of[number] = hand as u32;
            *slot = page;
            return;
        }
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
        cache_bytes: u64,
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

    /// `cache_bytes` bounds the page cache; zero disables it.
    pub(crate) fn from_file(file: File, label: String, cache_bytes: u64) -> Self {
        Self {
            backing: Backing::PagedFile {
                file,
                label,
                cache_bytes,
                cache: Mutex::new(PageCache::new(0, 0)),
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
        match &mut self.backing {
            Backing::Bytes { verified, .. } => {
                *verified = (0..digests.len().div_ceil(64))
                    .map(|_| AtomicU64::new(0))
                    .collect();
            }
            Backing::PagedFile {
                cache_bytes, cache, ..
            } => {
                // Any non-zero budget holds at least one page.
                let pages = cache_bytes.div_ceil(page_size.max(1));
                let capacity = usize::try_from(pages).unwrap_or(usize::MAX);
                *cache = Mutex::new(PageCache::new(capacity, digests.len()));
            }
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
            .ok_or_else(|| Fpk3Error::PageDigestMismatch {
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
            .ok_or_else(|| Fpk3Error::Overflow {
                what: "page offset",
            })?;
        let mut buffer = vec![0; to_usize(self.page_size, "page size")?];
        read_exact_at(file, &mut buffer, offset).map_err(|error| io_error(label, &error))?;
        let number = segment
            .first_page
            .checked_add(local)
            .ok_or_else(|| Fpk3Error::Overflow {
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
            .ok_or_else(|| Fpk3Error::Overflow {
                what: "page number",
            })?;
        let number = to_usize(number, "page number")?;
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
            .ok_or_else(|| Fpk3Error::Overflow { what: "read range" })?;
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
                    let number = segment.first_page.checked_add(local).ok_or_else(|| {
                        Fpk3Error::Overflow {
                            what: "page number",
                        }
                    })?;
                    let word = to_usize(number / 64, "page number")?;
                    let bit = 1_u64 << (number % 64);
                    let flags =
                        verified
                            .get(word)
                            .ok_or_else(|| Fpk3Error::PageDigestMismatch {
                                segment: segment.index,
                                page: number,
                            })?;
                    if flags.load(Ordering::Acquire) & bit != 0 {
                        continue;
                    }
                    let start = to_usize(segment.offset + local * self.page_size, "page offset")?;
                    let page = bytes
                        .get(start..start + to_usize(self.page_size, "page size")?)
                        .ok_or_else(|| Fpk3Error::Truncated {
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
                    .ok_or_else(|| Fpk3Error::Overflow { what: "read range" })?;
                Ok(ReadSpan::Borrowed(span))
            }
            Backing::PagedFile {
                file, label, cache, ..
            } => {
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
                    .ok_or_else(|| Fpk3Error::Overflow {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn page(fill: u8) -> Arc<[u8]> {
        Arc::from(vec![fill; 4])
    }

    fn cache(capacity: usize) -> PageCache {
        PageCache::new(capacity, 100)
    }

    #[test]
    fn a_full_cache_evicts_a_page_that_was_not_used_again() {
        let mut cache = cache(2);
        cache.insert(1, page(1));
        cache.insert(2, page(2));
        assert!(cache.get(1).is_some());
        cache.insert(3, page(3));
        assert!(cache.get(2).is_none(), "2 was the least recently used page");
        assert_eq!(cache.get(1).as_deref(), Some(&[1_u8; 4][..]));
        assert_eq!(cache.get(3).as_deref(), Some(&[3_u8; 4][..]));
    }

    #[test]
    fn a_cache_never_holds_more_pages_than_its_capacity() {
        let mut cache = cache(3);
        for number in 0..100 {
            cache.insert(number, page(number as u8));
            cache.insert(number, page(number as u8));
            assert!(cache.len() <= 3);
        }
        let mut disabled = PageCache::new(0, 100);
        disabled.insert(1, page(1));
        assert!(disabled.get(1).is_none());
    }
}
