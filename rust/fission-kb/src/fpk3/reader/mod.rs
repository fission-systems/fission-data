//! The FPK3 runtime reader (spec sections 8 and 17).
//!
//! Opening an image reads the header, the directory, the page table and
//! `META`; nothing else is read until a query needs it, and nothing retained
//! after open grows with the number of entities. Every page is verified
//! against `PAGE_DIGESTS` before its bytes are used (see [`source`]).
//!
//! The reader shares the header, directory and `META` checks with the
//! [`deep`](super::deep) validator. It shares nothing with the writer.

mod blocks;
mod fences;
// The accessors in `source` and `tables` run many times per query, and
// `ok_or` would build and drop an `Fpk3Error` on every successful call.
#[allow(clippy::unnecessary_lazy_evaluations)]
mod source;
#[allow(clippy::unnecessary_lazy_evaluations)]
mod tables;
mod view;

use std::fs::File;
use std::path::Path;
use std::sync::Mutex;

use crate::fpk3::deep::container::{self, Segment};
use crate::fpk3::deep::meta::{self, Meta};
use crate::fpk3::deep::spec::{self, seg};
use crate::fpk3::deep::{validate_deep, Fpk3Error, Limits};

use blocks::BlockCache;
use fences::Fences;
use source::Pages;
pub use source::{PageSlice, ReadSpan};
pub(crate) use tables::{parse_digest_hex, present, EntityRow};

type Result<T> = std::result::Result<T, Fpk3Error>;

/// How much of the image is verified at open (spec section 8.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VerificationMode {
    /// Verify each page the first time it is used.
    #[default]
    Lazy,
    /// Verify every page at open.
    Full,
}

/// What an opened image is known to be (spec section 8.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ValidationState {
    /// No expected root was given, so the image passed `Deep` validation.
    /// It is self-consistent, which proves nothing about who produced it.
    StructurallyValid,
    /// The root digest equals the root the caller pinned, for example from
    /// a release manifest that the installer verified.
    ReleaseAuthenticated,
}

impl ValidationState {
    /// The state's name as used in reports.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StructurallyValid => "structurally_valid",
            Self::ReleaseAuthenticated => "release_authenticated",
        }
    }
}

/// Options for opening an image.
#[derive(Debug, Clone)]
pub struct OpenOptions {
    /// The root digest the image must have. With a root the image is opened
    /// in `mode` and is `ReleaseAuthenticated`; without one it must pass
    /// `Deep` validation and is at most `StructurallyValid`.
    pub expected_root: Option<[u8; 32]>,
    /// Verification mode when `expected_root` is set.
    pub mode: VerificationMode,
    pub limits: Limits,
    /// Memory budget of the page cache of a `PagedFile` source, in bytes,
    /// rounded up to whole pages. Pages are read ahead of queries while the
    /// cache has room. Zero disables both: every read goes to the file and
    /// verifies its pages again.
    pub page_cache_bytes: u64,
    /// Memory budget of the cache of inflated `PAYLOADS` blocks, in bytes,
    /// for both sources. Zero disables it.
    pub payload_cache_bytes: u64,
}

impl Default for OpenOptions {
    fn default() -> Self {
        Self {
            expected_root: None,
            mode: VerificationMode::Lazy,
            limits: Limits::default(),
            page_cache_bytes: 32 * 1024 * 1024,
            payload_cache_bytes: 8 * 1024 * 1024,
        }
    }
}

impl OpenOptions {
    /// Options for an image whose root a verified release manifest pins.
    #[must_use]
    pub fn with_expected_root(root: [u8; 32]) -> Self {
        Self {
            expected_root: Some(root),
            ..Self::default()
        }
    }

    /// [`OpenOptions::with_expected_root`] from 64 lowercase hex characters.
    pub fn with_expected_root_hex(root: &str) -> Result<Self> {
        let digest =
            tables::parse_digest_hex(root).ok_or_else(|| Fpk3Error::InvalidExpectedRoot {
                value: root.to_owned(),
            })?;
        Ok(Self::with_expected_root(digest))
    }
}

/// The segments a query reads, by type.
struct Segments {
    strings: Segment,
    digests: Segment,
    digest_index: Segment,
    refs: Segment,
    lists: Segment,
    targets: Segment,
    datasets: Segment,
    entities: Segment,
    applicability: Segment,
    trust: Segment,
    trust_scopes: Segment,
    claims: Segment,
    function_impls: Segment,
    mask_groups: Segment,
    mask_members: Segment,
    mask_intervals: Segment,
    type_layouts: Segment,
    payloads: Segment,
}

/// An opened FPK3 image.
pub struct Fpk3Reader {
    pages: Pages,
    root: [u8; 32],
    entity_count: u64,
    meta: Meta,
    segments: Segments,
    /// `KEY_INDEX` segments by name.
    indexes: Vec<(String, Segment)>,
    /// Number of `STRINGS` items and `PAYLOADS` blocks, read at open.
    string_count: u64,
    payload_block_count: u64,
    payload_blocks: Mutex<BlockCache>,
    string_fences: Fences,
    state: ValidationState,
    limits: Limits,
}

impl std::fmt::Debug for Fpk3Reader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fpk3Reader")
            .field("root_sha256", &self.root_sha256_hex())
            .field("generation_id", &self.meta.generation_id)
            .field("entity_count", &self.entity_count)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

fn single(segments: &[Segment], segment_type: u16) -> Result<Segment> {
    segments
        .iter()
        .find(|segment| segment.segment_type == segment_type)
        .cloned()
        .ok_or_else(|| Fpk3Error::MissingSegment {
            segment: spec::segment_kind(segment_type)
                .map_or("unknown", |kind| kind.name)
                .to_owned(),
        })
}

impl Fpk3Reader {
    /// Open an image held in memory (the `Bytes` source).
    pub fn from_bytes(bytes: Vec<u8>, options: &OpenOptions) -> Result<Self> {
        let len = bytes.len() as u64;
        Self::open(Pages::from_bytes(bytes), len, options)
    }

    /// Open an image file with positional reads and a bounded cache of
    /// verified pages (the `PagedFile` source).
    pub fn open_file(path: &Path, options: &OpenOptions) -> Result<Self> {
        let label = path.display().to_string();
        let io = |error: std::io::Error| Fpk3Error::Io {
            path: label.clone(),
            detail: error.to_string(),
        };
        let file = File::open(path).map_err(io)?;
        let len = file.metadata().map_err(io)?.len();
        Self::open(
            Pages::from_file(file, label, len, options.page_cache_bytes)?,
            len,
            options,
        )
    }

    fn open(mut pages: Pages, len: u64, options: &OpenOptions) -> Result<Self> {
        let limits = &options.limits;
        // Without a pinned root the image must pass `Deep` first.
        let state = if options.expected_root.is_some() {
            ValidationState::ReleaseAuthenticated
        } else {
            validate_deep(&pages.whole_file(len)?, limits)?;
            ValidationState::StructurallyValid
        };

        // Section 8.2, steps 1-2.
        let header_bytes = pages.read_unverified(0, spec::HEADER_SIZE.min(len))?;
        let header = container::parse_header(&header_bytes, len, limits)?;
        if let Some(expected) = options.expected_root {
            if expected != header.root {
                return Err(Fpk3Error::RootMismatch {
                    expected: tables::hex(&expected),
                    actual: tables::hex(&header.root),
                });
            }
        }
        // Step 3.
        let directory_end = header.directory_end()?;
        let extent = pages.read_unverified(spec::HEADER_SIZE, directory_end - spec::HEADER_SIZE)?;
        let segment_list = container::parse_directory_extent(&extent, &header)?;
        // Step 4.
        let total_pages = segment_list
            .iter()
            .try_fold(0_u64, |sum, segment| sum.checked_add(segment.page_count))
            .ok_or(Fpk3Error::Overflow { what: "page count" })?;
        let table = single(&segment_list, seg::PAGE_DIGESTS)?;
        if table.row_count != total_pages {
            return Err(Fpk3Error::InvalidDirectory {
                segment: table.index,
                detail: format!(
                    "PAGE_DIGESTS has {} rows for {total_pages} pages",
                    table.row_count
                ),
            });
        }
        let page = u64::from(header.page_size);
        let extent_len =
            container::round_up(table.stored_len, page).ok_or(Fpk3Error::Overflow {
                what: "PAGE_DIGESTS extent",
            })?;
        let table_bytes = pages.read_unverified(table.offset, extent_len)?;
        if container::sha256(&table_bytes) != header.page_table_sha256 {
            return Err(Fpk3Error::PageTableDigestMismatch);
        }
        let digests = table_bytes
            .chunks_exact(32)
            .take(
                usize::try_from(total_pages)
                    .map_err(|_| Fpk3Error::Overflow { what: "page count" })?,
            )
            .map(|chunk| {
                let mut digest = [0; 32];
                digest.copy_from_slice(chunk);
                digest
            })
            .collect();
        pages.set_page_table(page, digests, &segment_list);
        if state == ValidationState::StructurallyValid {
            // `Deep` just checked every page of these very bytes.
            pages.mark_all_verified();
        } else if options.mode == VerificationMode::Full {
            pages.verify_all(&segment_list)?;
        }

        // Step 5.
        let meta_segment = single(&segment_list, seg::META)?;
        let max_meta = limits.max_meta_len.min(spec::MAX_META_LEN);
        if meta_segment.stored_len == 0 || meta_segment.stored_len > max_meta {
            return Err(Fpk3Error::LimitExceeded {
                what: "META length",
                value: meta_segment.stored_len,
                limit: max_meta,
            });
        }
        let meta_bytes = pages.read(&meta_segment, 0, meta_segment.stored_len)?;
        let meta = meta::parse(&meta_bytes, header.page_size)?;
        drop(meta_bytes);

        let segments = Segments {
            strings: single(&segment_list, seg::STRINGS)?,
            digests: single(&segment_list, seg::DIGESTS)?,
            digest_index: single(&segment_list, seg::DIGEST_INDEX)?,
            refs: single(&segment_list, seg::REFS)?,
            lists: single(&segment_list, seg::LISTS)?,
            targets: single(&segment_list, seg::TARGETS)?,
            datasets: single(&segment_list, seg::DATASETS)?,
            entities: single(&segment_list, seg::ENTITIES)?,
            applicability: single(&segment_list, seg::APPLICABILITY)?,
            trust: single(&segment_list, seg::TRUST)?,
            trust_scopes: single(&segment_list, seg::TRUST_SCOPES)?,
            claims: single(&segment_list, seg::CLAIMS)?,
            function_impls: single(&segment_list, seg::FUNCTION_IMPLS)?,
            mask_groups: single(&segment_list, seg::MASK_GROUPS)?,
            mask_members: single(&segment_list, seg::MASK_MEMBERS)?,
            mask_intervals: single(&segment_list, seg::MASK_INTERVALS)?,
            type_layouts: single(&segment_list, seg::TYPE_LAYOUTS)?,
            payloads: single(&segment_list, seg::PAYLOADS)?,
        };
        if segments.entities.row_count != header.entity_count {
            return Err(Fpk3Error::InvalidDirectory {
                segment: segments.entities.index,
                detail: format!(
                    "ENTITIES has {} rows, the header {}",
                    segments.entities.row_count, header.entity_count
                ),
            });
        }
        let mut reader = Self {
            pages,
            root: header.root,
            entity_count: header.entity_count,
            meta,
            segments,
            indexes: Vec::new(),
            string_count: 0,
            payload_block_count: 0,
            payload_blocks: Mutex::new(BlockCache::new(options.payload_cache_bytes)),
            string_fences: Fences::new(),
            state,
            limits: limits.clone(),
        };
        reader.string_count = reader.pool_count(&reader.segments.strings)?;
        reader.payload_block_count = reader.pool_count(&reader.segments.payloads)?;
        // `META.indexes` must name the `KEY_INDEX` segments, in order.
        let mut indexes = Vec::new();
        for segment in segment_list
            .iter()
            .filter(|segment| segment.segment_type == seg::KEY_INDEX)
        {
            indexes.push((reader.string(segment.name)?, segment.clone()));
        }
        let declared: Vec<&str> = reader
            .meta
            .indexes
            .iter()
            .map(|index| index.name.as_str())
            .collect();
        let present: Vec<&str> = indexes.iter().map(|(name, _)| name.as_str()).collect();
        if declared != present {
            return Err(Fpk3Error::InvalidMeta {
                detail: format!(
                    "META.indexes {declared:?} differ from the KEY_INDEX segments {present:?}"
                ),
            });
        }
        reader.indexes = indexes;
        Ok(reader)
    }

    /// The validation state the image was opened in.
    #[must_use]
    pub fn validation_state(&self) -> ValidationState {
        self.state
    }

    /// SHA-256 of the header: the root of the digest chain.
    #[must_use]
    pub fn root_sha256(&self) -> [u8; 32] {
        self.root
    }

    #[must_use]
    pub fn root_sha256_hex(&self) -> String {
        tables::hex(&self.root)
    }

    #[must_use]
    pub fn generation_id(&self) -> &str {
        &self.meta.generation_id
    }

    /// SHA-256 of the `generation.json` the image was compiled from.
    #[must_use]
    pub fn generation_manifest_sha256(&self) -> &str {
        &self.meta.source.generation_manifest_sha256
    }

    #[must_use]
    pub fn entity_count(&self) -> u64 {
        self.entity_count
    }

    /// Number of page digests computed since open, `Deep` and `Full` passes
    /// excluded. A cache miss on a `PagedFile` source adds one.
    #[must_use]
    pub fn page_verifications(&self) -> u64 {
        self.pages.verifications()
    }

    /// Number of reads a `PagedFile` source issued since open, open
    /// included. From a cold disk this, not the bytes read, sets the time a
    /// query takes.
    #[must_use]
    pub fn disk_reads(&self) -> u64 {
        self.pages.disk_reads()
    }
}
