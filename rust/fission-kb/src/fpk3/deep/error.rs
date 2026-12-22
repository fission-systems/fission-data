//! Typed errors of the FPK3 `Deep` validator and the equivalence check.

use std::fmt;

/// A violation of the FPK3 format (spec section 8.5) or of the build-time
/// equivalence contract (spec section 15).
///
/// Segment names are the names of spec section 3 (`STRINGS`, `ENTITIES`, ...).
/// Row numbers are zero-based row or item positions inside that segment.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Fpk3Error {
    /// The input ends before a structure the format requires.
    Truncated {
        what: &'static str,
        needed: u64,
        available: u64,
    },
    /// The header's `total_file_size` differs from the input length.
    FileSizeMismatch { header: u64, actual: u64 },
    /// The first four bytes are not `FPK3`.
    BadMagic { found: [u8; 4] },
    /// `format_version` is not 1.
    UnsupportedVersion { found: u16 },
    /// A header field holds a value the format does not allow.
    InvalidHeader { field: &'static str, value: u64 },
    /// A configured or normative resource limit was exceeded.
    LimitExceeded {
        what: &'static str,
        value: u64,
        limit: u64,
    },
    /// An offset or length computed from file data overflows.
    Overflow { what: &'static str },
    /// `directory_sha256` does not match the directory extent.
    DirectoryDigestMismatch,
    /// `page_table_sha256` does not match the `PAGE_DIGESTS` extent.
    PageTableDigestMismatch,
    /// A page does not match its `PAGE_DIGESTS` entry.
    PageDigestMismatch { segment: u32, page: u64 },
    /// Padding or reserved bytes are not zero.
    NonZeroPadding { region: &'static str, offset: u64 },
    /// A directory entry breaks a directory rule (spec section 2.2).
    InvalidDirectory { segment: u32, detail: String },
    /// A segment of unknown type has the `required` flag set.
    UnknownRequiredSegment { segment: u32, segment_type: u16 },
    /// A required segment is absent.
    MissingSegment { segment: String },
    /// A segment that must appear once appears again.
    DuplicateSegment { segment: u32, segment_type: u16 },
    /// `META` is not the exact document of spec section 4.
    InvalidMeta { detail: String },
    /// A pool or table does not have the layout its section defines.
    InvalidLayout {
        segment: &'static str,
        detail: String,
    },
    /// Rows or items are not in strictly ascending order.
    NotSorted { segment: &'static str, row: u64 },
    /// A typed reference points past the end of its table.
    ReferenceOutOfRange {
        segment: &'static str,
        row: u64,
        field: &'static str,
        value: u32,
        limit: u64,
    },
    /// A field that may not be `NONE` is `NONE`.
    UnexpectedNone {
        segment: &'static str,
        row: u64,
        field: &'static str,
    },
    /// A string is not valid UTF-8.
    InvalidUtf8 { segment: &'static str, item: u64 },
    /// A list runs past the end of `LISTS`.
    ListOutOfBounds { list: u32, words: u64 },
    /// `LISTS` breaks the layout rules of spec section 5.4.
    InvalidListLayout { list: u32, detail: String },
    /// A pool or interned table holds an entry nothing refers to.
    UnreferencedEntry { segment: &'static str, row: u64 },
    /// A field holds a value its section does not allow.
    InvalidValue {
        segment: &'static str,
        row: u64,
        field: &'static str,
        detail: String,
    },
    /// `ENTITIES.typed_row` and `FUNCTION_IMPLS` disagree.
    TypedRowMismatch { entity: u64, detail: String },
    /// Relocations, mask groups, intervals or members disagree
    /// (spec section 10.2).
    InvalidMask {
        segment: &'static str,
        row: u64,
        detail: String,
    },
    /// A `KEY_INDEX` segment breaks spec section 11.
    InvalidIndex {
        index: String,
        row: u64,
        detail: String,
    },
    /// A `COLD_RECORDS` block does not decompress to exactly `raw_len` bytes.
    Decompression {
        segment: &'static str,
        block: u64,
        detail: String,
    },
    /// A block's `raw_len` exceeds the expansion guard of spec section 14.
    ExpansionLimit {
        segment: &'static str,
        block: u64,
        raw_len: u64,
        stored_len: u64,
    },
    /// The block table or block contents of `PAYLOADS` or `COLD_RECORDS`
    /// break spec sections 5.6, 12 or 14.
    InvalidBlock {
        segment: &'static str,
        block: u64,
        detail: String,
    },
    /// A stored hot field differs from its projection of the canonical
    /// record (spec section 15, step 3), or a reconstructed digest differs
    /// (step 2).
    Equivalence { what: String, detail: String },
    /// The generation directory failed to load or verify (step 4).
    Generation { detail: String },
    /// A generation file could not be read.
    Io { path: String, detail: String },
    /// The root digest differs from the root the caller expected, for
    /// example the one pinned by a release manifest (spec section 8.2).
    RootMismatch { expected: String, actual: String },
    /// The caller's expected root is not 64 lowercase hex characters.
    InvalidExpectedRoot { value: String },
}

impl fmt::Display for Fpk3Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated {
                what,
                needed,
                available,
            } => write!(
                f,
                "truncated {what}: need {needed} bytes, {available} available"
            ),
            Self::FileSizeMismatch { header, actual } => write!(
                f,
                "header total_file_size {header} differs from the file length {actual}"
            ),
            Self::BadMagic { found } => write!(f, "bad magic {found:02x?}, expected FPK3"),
            Self::UnsupportedVersion { found } => {
                write!(f, "unsupported format_version {found}")
            }
            Self::InvalidHeader { field, value } => {
                write!(f, "invalid header field {field}: {value}")
            }
            Self::LimitExceeded { what, value, limit } => {
                write!(f, "{what} is {value}, above the limit {limit}")
            }
            Self::Overflow { what } => write!(f, "integer overflow computing {what}"),
            Self::DirectoryDigestMismatch => f.write_str("directory_sha256 mismatch"),
            Self::PageTableDigestMismatch => f.write_str("page_table_sha256 mismatch"),
            Self::PageDigestMismatch { segment, page } => {
                write!(f, "page {page} of segment {segment} does not match its digest")
            }
            Self::NonZeroPadding { region, offset } => {
                write!(f, "non-zero byte in {region} at offset {offset}")
            }
            Self::InvalidDirectory { segment, detail } => {
                write!(f, "directory entry {segment}: {detail}")
            }
            Self::UnknownRequiredSegment {
                segment,
                segment_type,
            } => write!(
                f,
                "directory entry {segment}: unknown segment type {segment_type} is marked required"
            ),
            Self::MissingSegment { segment } => write!(f, "required segment {segment} is missing"),
            Self::DuplicateSegment {
                segment,
                segment_type,
            } => write!(
                f,
                "directory entry {segment}: segment type {segment_type} appears more than once"
            ),
            Self::InvalidMeta { detail } => write!(f, "invalid META: {detail}"),
            Self::InvalidLayout { segment, detail } => write!(f, "{segment}: {detail}"),
            Self::NotSorted { segment, row } => {
                write!(f, "{segment}: row {row} is not in strictly ascending order")
            }
            Self::ReferenceOutOfRange {
                segment,
                row,
                field,
                value,
                limit,
            } => write!(
                f,
                "{segment}: row {row} field {field} = {value} is out of range (limit {limit})"
            ),
            Self::UnexpectedNone {
                segment,
                row,
                field,
            } => write!(f, "{segment}: row {row} field {field} must not be NONE"),
            Self::InvalidUtf8 { segment, item } => {
                write!(f, "{segment}: item {item} is not valid UTF-8")
            }
            Self::ListOutOfBounds { list, words } => {
                write!(f, "LISTS: list {list} runs past the end of the pool ({words} words)")
            }
            Self::InvalidListLayout { list, detail } => {
                write!(f, "LISTS: list {list}: {detail}")
            }
            Self::UnreferencedEntry { segment, row } => {
                write!(f, "{segment}: row {row} is not referenced by the image")
            }
            Self::InvalidValue {
                segment,
                row,
                field,
                detail,
            } => write!(f, "{segment}: row {row} field {field}: {detail}"),
            Self::TypedRowMismatch { entity, detail } => {
                write!(f, "entity {entity}: typed_row mismatch: {detail}")
            }
            Self::InvalidMask {
                segment,
                row,
                detail,
            } => write!(f, "{segment}: row {row}: {detail}"),
            Self::InvalidIndex { index, row, detail } => {
                write!(f, "KEY_INDEX {index}: row {row}: {detail}")
            }
            Self::Decompression {
                segment,
                block,
                detail,
            }
            | Self::InvalidBlock {
                segment,
                block,
                detail,
            } => write!(f, "{segment} block {block}: {detail}"),
            Self::ExpansionLimit {
                segment,
                block,
                raw_len,
                stored_len,
            } => write!(
                f,
                "{segment} block {block}: raw_len {raw_len} exceeds the expansion guard for stored_len {stored_len}"
            ),
            Self::Equivalence { what, detail } => {
                write!(f, "equivalence check failed for {what}: {detail}")
            }
            Self::Generation { detail } => write!(f, "generation verification failed: {detail}"),
            Self::Io { path, detail } => write!(f, "cannot read {path}: {detail}"),
            Self::RootMismatch { expected, actual } => {
                write!(f, "root digest {actual} differs from the expected {expected}")
            }
            Self::InvalidExpectedRoot { value } => write!(
                f,
                "expected root {value:?} is not 64 lowercase hex characters"
            ),
        }
    }
}

impl std::error::Error for Fpk3Error {}
