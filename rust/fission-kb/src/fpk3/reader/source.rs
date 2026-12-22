//! Byte sources and page verification (spec sections 8.3 and 17).
//!
//! A page is verified against `PAGE_DIGESTS` before any of its bytes are
//! returned. What "verified" means depends on who holds the bytes:
//! - `Bytes` owns an immutable buffer, so a per-page bitset records which
//!   pages have been checked and they are never checked again;
//! - `PagedFile` keeps pages in a bounded cache and verifies each one before
//!   its first use. The verified mark belongs to the cached buffer, so an
//!   evicted page is read and verified again.
//!
//! From a cold disk, the number of reads matters far more than their size: a
//! random 1 MiB read costs about three random 16 KiB reads. `PagedFile`
//! therefore reads the head of the file at once, and reads ahead in a
//! segment that keeps missing for as long as the cache has room.

use std::fs::File;
use std::ops::Deref;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use crate::fpk3::deep::container::{sha256, Segment};
use crate::fpk3::deep::Fpk3Error;

type Result<T> = std::result::Result<T, Fpk3Error>;

/// Bytes inside one cached buffer: a verified page of a `PagedFile` source,
/// or an inflated `PAYLOADS` block.
///
/// The span holds a reference-counted handle on the buffer, so evicting it
/// from its cache does not invalidate the span.
#[derive(Debug, Clone)]
pub struct PageSlice {
    page: Arc<[u8]>,
    start: usize,
    end: usize,
}

impl PageSlice {
    pub(crate) fn new(page: Arc<[u8]>, start: usize, end: usize) -> Self {
        Self { page, start, end }
    }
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
    /// Bytes inside a cached page or inflated block.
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
    /// Read since the hand last passed. Pages read ahead start out unused,
    /// so they are the first to go.
    used: bool,
    /// `bytes` matched its digest.
    verified: bool,
}

/// Bounded cache of pages, each with its own verified mark.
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

    /// The page's bytes, and whether they have been verified.
    fn get(&mut self, number: usize) -> Option<(Arc<[u8]>, bool)> {
        // `NO_SLOT` is past the end of `slots`.
        let slot = self.slots.get_mut(*self.slot_of.get(number)? as usize)?;
        slot.used = true;
        Some((Arc::clone(&slot.bytes), slot.verified))
    }

    /// Record that `bytes`, if still cached, matched its digest.
    fn mark_verified(&mut self, number: usize, bytes: &Arc<[u8]>) {
        let slot = self.slot_of.get(number).copied().unwrap_or(NO_SLOT);
        if let Some(slot) = self.slots.get_mut(slot as usize) {
            // Another thread may have replaced the buffer meanwhile.
            if Arc::ptr_eq(&slot.bytes, bytes) {
                slot.verified = true;
            }
        }
    }

    fn contains(&self, number: usize) -> bool {
        self.slot_of
            .get(number)
            .is_some_and(|slot| *slot != NO_SLOT)
    }

    /// Slots that can be filled without evicting anything.
    fn free(&self) -> usize {
        self.capacity - self.slots.len()
    }

    fn insert(&mut self, number: usize, bytes: Arc<[u8]>, verified: bool) {
        // No entry: caching is off. A slot already: another thread loaded
        // the same page first.
        if self.slot_of.get(number) != Some(&NO_SLOT) {
            return;
        }
        let page = CachedPage {
            number,
            bytes,
            used: false,
            verified,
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

/// Bytes read in one go when a file is opened. They hold the directory, the
/// page table and `META`, and usually the start of the hot segments.
const HEAD_LEN: u64 = 1024 * 1024;
/// Largest read-ahead window.
const MAX_WINDOW: u64 = 1024 * 1024;
/// Misses in a segment before its window starts to grow. A single lookup
/// stays below this and reads only the pages it needs.
const MISSES_BEFORE_READ_AHEAD: u32 = 4;

/// Pages to read for a segment's miss number `misses` (from zero): one page
/// at first, then twice as many every second miss.
fn window_pages(misses: u32, page_size: u64) -> u64 {
    let doublings = misses.saturating_sub(MISSES_BEFORE_READ_AHEAD) / 2;
    let limit = (MAX_WINDOW / page_size.max(1)).max(1);
    1_u64.checked_shl(doublings).unwrap_or(limit).min(limit)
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
        /// The first `HEAD_LEN` bytes, until open has finished.
        head: Vec<u8>,
        /// Cache misses so far, by segment.
        misses: Vec<AtomicU32>,
    },
}

/// A byte source plus the page table that verifies it.
pub(crate) struct Pages {
    backing: Backing,
    page_size: u64,
    digests: Vec<[u8; 32]>,
    verifications: AtomicU64,
    disk_reads: AtomicU64,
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

/// The whole segment pages inside the head of the file, with their numbers.
fn head_pages<'a>(
    head: &'a [u8],
    page_size: u64,
    segments: &'a [Segment],
) -> impl Iterator<Item = (usize, &'a [u8])> {
    segments.iter().flat_map(move |segment| {
        (0..segment.page_count).map_while(move |local| {
            let start = local
                .checked_mul(page_size)
                .and_then(|delta| segment.offset.checked_add(delta))?;
            let start = usize::try_from(start).ok()?;
            let end = start.checked_add(usize::try_from(page_size).ok()?)?;
            let number = usize::try_from(segment.first_page.checked_add(local)?).ok()?;
            Some((number, head.get(start..end)?))
        })
    })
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
            disk_reads: AtomicU64::new(0),
        }
    }

    /// `cache_bytes` bounds the page cache; zero disables it.
    pub(crate) fn from_file(file: File, label: String, len: u64, cache_bytes: u64) -> Result<Self> {
        let mut head = vec![0; to_usize(len.min(HEAD_LEN), "file length")?];
        read_exact_at(&file, &mut head, 0).map_err(|error| io_error(&label, &error))?;
        Ok(Self {
            backing: Backing::PagedFile {
                file,
                label,
                cache_bytes,
                cache: Mutex::new(PageCache::new(0, 0)),
                head,
                misses: Vec::new(),
            },
            page_size: 0,
            digests: Vec::new(),
            verifications: AtomicU64::new(0),
            disk_reads: AtomicU64::new(1),
        })
    }

    /// Install the page size and the checked page table, and reset the
    /// verification state. No verified read is possible before this.
    pub(crate) fn set_page_table(
        &mut self,
        page_size: u64,
        digests: Vec<[u8; 32]>,
        segments: &[Segment],
    ) {
        self.page_size = page_size;
        match &mut self.backing {
            Backing::Bytes { verified, .. } => {
                *verified = (0..digests.len().div_ceil(64))
                    .map(|_| AtomicU64::new(0))
                    .collect();
            }
            Backing::PagedFile {
                cache_bytes,
                cache,
                head,
                misses,
                ..
            } => {
                // Any non-zero budget holds at least one page.
                let pages = cache_bytes.div_ceil(page_size.max(1));
                let capacity = usize::try_from(pages).unwrap_or(usize::MAX);
                let mut filled = PageCache::new(capacity, digests.len());
                let head = std::mem::take(head);
                for (number, page) in head_pages(&head, page_size, segments) {
                    if filled.free() == 0 {
                        break;
                    }
                    filled.insert(number, Arc::from(page), false);
                }
                *cache = Mutex::new(filled);
                *misses = segments.iter().map(|_| AtomicU32::new(0)).collect();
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
            Backing::PagedFile {
                file, label, head, ..
            } => {
                let start = to_usize(offset, "read offset")?;
                let wanted = to_usize(len, "read length")?;
                if let Some(bytes) = head.get(start..start.saturating_add(wanted)) {
                    return Ok(bytes.to_vec());
                }
                self.read_disk(file, label, offset, wanted)
            }
        }
    }

    fn read_disk(&self, file: &File, label: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
        self.disk_reads.fetch_add(1, Ordering::Relaxed);
        let mut buffer = vec![0; len];
        read_exact_at(file, &mut buffer, offset).map_err(|error| io_error(label, &error))?;
        Ok(buffer)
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

    /// Number of positional reads issued so far.
    pub(crate) fn disk_reads(&self) -> u64 {
        self.disk_reads.load(Ordering::Relaxed)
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

    /// Read `count` pages of `segment` at once, without verifying them.
    fn read_pages(
        &self,
        file: &File,
        label: &str,
        segment: &Segment,
        first: u64,
        count: u64,
    ) -> Result<Vec<u8>> {
        let offset = first
            .checked_mul(self.page_size)
            .and_then(|delta| segment.offset.checked_add(delta))
            .ok_or_else(|| Fpk3Error::Overflow {
                what: "page offset",
            })?;
        let len = count
            .checked_mul(self.page_size)
            .ok_or_else(|| Fpk3Error::Overflow {
                what: "read length",
            })?;
        self.read_disk(file, label, offset, to_usize(len, "read length")?)
    }

    /// Page `local` of `segment` in a `PagedFile`, verified.
    ///
    /// Reading and hashing happen outside the lock. Two threads may load or
    /// verify the same page at once, which is harmless.
    fn cached_page(
        &self,
        file: &File,
        label: &str,
        cache: &Mutex<PageCache>,
        misses: &[AtomicU32],
        segment: &Segment,
        local: u64,
    ) -> Result<Arc<[u8]>> {
        let lock = || cache.lock().unwrap_or_else(PoisonError::into_inner);
        let number_of = |local: u64| {
            segment
                .first_page
                .checked_add(local)
                .ok_or_else(|| Fpk3Error::Overflow {
                    what: "page number",
                })
        };
        let number = number_of(local)?;
        let slot = to_usize(number, "page number")?;
        let (cached, free) = {
            let mut cache = lock();
            (cache.get(slot), cache.free())
        };
        if let Some((page, verified)) = cached {
            if !verified {
                self.check_page(number, &page, segment)?;
                lock().mark_verified(slot, &page);
            }
            return Ok(page);
        }

        // Read ahead only into free slots: once the cache is full, extra
        // pages would push out pages that queries have used.
        let missed = misses
            .get(segment.index as usize)
            .map_or(0, |count| count.fetch_add(1, Ordering::Relaxed));
        let mut window = window_pages(missed, self.page_size);
        while window > 1 && window > free as u64 {
            window /= 2;
        }
        // Aligned, so neighbouring windows do not overlap.
        let ahead = local - local % window;
        let count = window.min(segment.page_count.saturating_sub(ahead)).max(1);
        let (first, buffer) = match self.read_pages(file, label, segment, ahead, count) {
            // The failure may lie in a page nobody asked for.
            Err(_) if count > 1 => (local, self.read_pages(file, label, segment, local, 1)?),
            read => (ahead, read?),
        };
        let page_len = to_usize(self.page_size, "page size")?;
        let wanted = to_usize(local - first, "page number")?;
        let page =
            buffer
                .chunks_exact(page_len)
                .nth(wanted)
                .ok_or_else(|| Fpk3Error::Overflow {
                    what: "page offset",
                })?;
        self.check_page(number, page, segment)?;
        let page: Arc<[u8]> = Arc::from(page);

        let first_slot = to_usize(number_of(first)?, "page number")?;
        let mut cache = lock();
        cache.insert(slot, Arc::clone(&page), true);
        for (index, ahead) in buffer.chunks_exact(page_len).enumerate() {
            if index != wanted && cache.free() > 0 && !cache.contains(first_slot + index) {
                cache.insert(first_slot + index, Arc::from(ahead), false);
            }
        }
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
                file,
                label,
                cache,
                misses,
                ..
            } => {
                let inner = |local: u64| -> Result<(usize, usize)> {
                    let page_start = local * self.page_size;
                    let from = at.max(page_start) - page_start;
                    let to = end.min(page_start + self.page_size) - page_start;
                    Ok((to_usize(from, "read offset")?, to_usize(to, "read offset")?))
                };
                if first == last {
                    let page = self.cached_page(file, label, cache, misses, segment, first)?;
                    let (start, end) = inner(first)?;
                    return Ok(ReadSpan::Pinned(PageSlice { page, start, end }));
                }
                let mut owned = Vec::with_capacity(to_usize(len, "read length")?);
                for local in first..=last {
                    let page = self.cached_page(file, label, cache, misses, segment, local)?;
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
        cache.insert(1, page(1), true);
        cache.insert(2, page(2), true);
        assert!(cache.get(1).is_some());
        cache.insert(3, page(3), true);
        assert!(cache.get(2).is_none(), "2 was the least recently used page");
        assert_eq!(cache.get(1).unwrap().0.as_ref(), &[1_u8; 4]);
        assert_eq!(cache.get(3).unwrap().0.as_ref(), &[3_u8; 4]);
    }

    #[test]
    fn a_cache_never_holds_more_pages_than_its_capacity() {
        let mut cache = cache(3);
        for number in 0..100 {
            cache.insert(number, page(number as u8), true);
            cache.insert(number, page(number as u8), true);
            assert!(cache.len() <= 3);
        }
        let mut disabled = PageCache::new(0, 100);
        disabled.insert(1, page(1), true);
        assert!(disabled.get(1).is_none());
    }

    #[test]
    fn a_verified_mark_belongs_to_one_buffer() {
        let mut cache = cache(1);
        let first = page(1);
        cache.insert(1, Arc::clone(&first), false);
        cache.insert(2, page(2), false);
        cache.insert(1, page(1), false);
        cache.mark_verified(1, &first);
        assert!(!cache.get(1).unwrap().1, "the evicted buffer was verified");
        let (current, _) = cache.get(1).unwrap();
        cache.mark_verified(1, &current);
        assert!(cache.get(1).unwrap().1);
    }

    #[test]
    fn the_read_ahead_window_starts_at_one_page_and_is_bounded() {
        assert_eq!(window_pages(0, 16_384), 1);
        assert_eq!(window_pages(MISSES_BEFORE_READ_AHEAD, 16_384), 1);
        assert_eq!(window_pages(MISSES_BEFORE_READ_AHEAD + 2, 16_384), 2);
        for misses in 0..200 {
            let window = window_pages(misses, 16_384);
            assert!(window.is_power_of_two() && window <= 64);
        }
        assert_eq!(window_pages(u32::MAX, 16_384), 64);
        assert_eq!(window_pages(u32::MAX, 2 * MAX_WINDOW), 1);
    }

    #[test]
    fn a_failed_read_ahead_does_not_fail_the_page_that_was_asked_for() {
        const PAGE: u64 = 4096;
        const PAGES: u64 = 400;
        const READABLE: u64 = 300;
        let bytes: Vec<u8> = (0..PAGES)
            .flat_map(|number| vec![number as u8; PAGE as usize])
            .collect();
        let path =
            std::env::temp_dir().join(format!("fission-kb-read-ahead-{}", std::process::id()));
        std::fs::write(&path, &bytes).unwrap();
        let segment = Segment {
            index: 0,
            segment_type: 1,
            offset: 0,
            stored_len: PAGES * PAGE,
            row_count: 0,
            name: 0,
            first_page: 0,
            page_count: PAGES,
        };
        let file = File::open(&path).unwrap();
        let mut pages =
            Pages::from_file(file, "test".to_owned(), PAGES * PAGE, PAGES * PAGE).unwrap();
        let digests = bytes.chunks(PAGE as usize).map(sha256).collect();
        pages.set_page_table(PAGE, digests, std::slice::from_ref(&segment));

        // The end of the file becomes unreadable while the image is open.
        let writer = File::options().write(true).open(&path).unwrap();
        writer.set_len(READABLE * PAGE).unwrap();
        for number in 0..READABLE {
            let span = pages.read(&segment, number * PAGE, PAGE).unwrap();
            assert_eq!(span[0], number as u8);
        }
        assert!(pages.read(&segment, READABLE * PAGE, PAGE).is_err());
        std::fs::remove_file(path).unwrap();
    }
}
