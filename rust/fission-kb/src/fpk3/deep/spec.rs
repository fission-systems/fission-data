//! Layout constants of format version 1, transcribed from `docs/FPK3_SPEC.md`.
//!
//! These constants belong to the validator alone. The writer keeps its own
//! copy, so that a transcription mistake in either is caught by the other
//! (spec section 15).

/// `NONE` in any `u32` reference field (section 1).
pub(crate) const NONE: u32 = 0xFFFF_FFFF;

pub(crate) const MAGIC: [u8; 4] = *b"FPK3";
pub(crate) const FORMAT_VERSION: u16 = 1;
pub(crate) const HEADER_SIZE: u64 = 128;
pub(crate) const DIRECTORY_ENTRY_SIZE: u64 = 64;
pub(crate) const MIN_SEGMENTS: u32 = 2;
pub(crate) const MAX_SEGMENTS: u32 = 1024;
pub(crate) const MIN_PAGE_SIZE: u32 = 4096;
pub(crate) const MAX_PAGE_SIZE: u32 = 1_048_576;
pub(crate) const DIGEST_SIZE: u64 = 32;

/// `META` is at most 1 MiB (section 4).
pub(crate) const MAX_META_LEN: u64 = 1 << 20;
/// A string is at most 16 MiB (section 5.1).
pub(crate) const MAX_STRING_LEN: u64 = 16 << 20;
/// A cold block's raw length is at most 16 MiB (section 14).
pub(crate) const MAX_BLOCK_RAW_LEN: u64 = 16 << 20;
/// FPK2 expansion-ratio guard reused by section 14.
pub(crate) const EXPANSION_RATIO: u64 = 1024;
pub(crate) const EXPANSION_SLACK: u64 = 64;

pub(crate) const FLAG_REQUIRED: u32 = 1;
pub(crate) const FLAG_COLD: u32 = 2;

pub(crate) const CODEC_RAW: u16 = 0;
pub(crate) const CODEC_ZLIB: u16 = 1;
pub(crate) const CODEC_ZSTD_RESERVED: u16 = 2;

pub(crate) const META_SCHEMA: &str = "fission-kb/fpk3-meta/1";

/// Segment types of section 3.
pub(crate) mod seg {
    pub(crate) const META: u16 = 1;
    pub(crate) const PAGE_DIGESTS: u16 = 2;
    pub(crate) const STRINGS: u16 = 10;
    pub(crate) const DIGESTS: u16 = 11;
    pub(crate) const REFS: u16 = 12;
    pub(crate) const LISTS: u16 = 13;
    pub(crate) const TARGETS: u16 = 14;
    pub(crate) const DATASETS: u16 = 15;
    pub(crate) const DIGEST_INDEX: u16 = 16;
    pub(crate) const ENTITIES: u16 = 20;
    pub(crate) const APPLICABILITY: u16 = 21;
    pub(crate) const TRUST: u16 = 22;
    pub(crate) const TRUST_SCOPES: u16 = 23;
    pub(crate) const CLAIMS: u16 = 24;
    pub(crate) const FUNCTION_IMPLS: u16 = 30;
    pub(crate) const RELOCATIONS: u16 = 31;
    pub(crate) const MASK_GROUPS: u16 = 32;
    pub(crate) const MASK_MEMBERS: u16 = 33;
    pub(crate) const MASK_INTERVALS: u16 = 34;
    pub(crate) const TYPE_LAYOUTS: u16 = 35;
    pub(crate) const KEY_INDEX: u16 = 40;
    pub(crate) const PAYLOADS: u16 = 50;
    pub(crate) const ALIASES: u16 = 51;
    pub(crate) const COLD_RECORDS: u16 = 60;
}

/// One row of the section 3 table: type, name and row size (0 when the
/// segment is not a row table).
pub(crate) struct SegmentKind {
    pub(crate) segment_type: u16,
    pub(crate) name: &'static str,
    pub(crate) row_size: u32,
}

pub(crate) const SEGMENT_KINDS: &[SegmentKind] = &[
    SegmentKind {
        segment_type: seg::META,
        name: "META",
        row_size: 0,
    },
    SegmentKind {
        segment_type: seg::PAGE_DIGESTS,
        name: "PAGE_DIGESTS",
        row_size: 32,
    },
    SegmentKind {
        segment_type: seg::STRINGS,
        name: "STRINGS",
        row_size: 0,
    },
    SegmentKind {
        segment_type: seg::DIGESTS,
        name: "DIGESTS",
        row_size: 32,
    },
    SegmentKind {
        segment_type: seg::REFS,
        name: "REFS",
        row_size: 16,
    },
    SegmentKind {
        segment_type: seg::LISTS,
        name: "LISTS",
        row_size: 0,
    },
    SegmentKind {
        segment_type: seg::TARGETS,
        name: "TARGETS",
        row_size: 32,
    },
    SegmentKind {
        segment_type: seg::DATASETS,
        name: "DATASETS",
        row_size: 16,
    },
    SegmentKind {
        segment_type: seg::DIGEST_INDEX,
        name: "DIGEST_INDEX",
        row_size: 8,
    },
    SegmentKind {
        segment_type: seg::ENTITIES,
        name: "ENTITIES",
        row_size: 128,
    },
    SegmentKind {
        segment_type: seg::APPLICABILITY,
        name: "APPLICABILITY",
        row_size: 16,
    },
    SegmentKind {
        segment_type: seg::TRUST,
        name: "TRUST",
        row_size: 16,
    },
    SegmentKind {
        segment_type: seg::TRUST_SCOPES,
        name: "TRUST_SCOPES",
        row_size: 64,
    },
    SegmentKind {
        segment_type: seg::CLAIMS,
        name: "CLAIMS",
        row_size: 32,
    },
    SegmentKind {
        segment_type: seg::FUNCTION_IMPLS,
        name: "FUNCTION_IMPLS",
        row_size: 64,
    },
    SegmentKind {
        segment_type: seg::RELOCATIONS,
        name: "RELOCATIONS",
        row_size: 8,
    },
    SegmentKind {
        segment_type: seg::MASK_GROUPS,
        name: "MASK_GROUPS",
        row_size: 32,
    },
    SegmentKind {
        segment_type: seg::MASK_MEMBERS,
        name: "MASK_MEMBERS",
        row_size: 16,
    },
    SegmentKind {
        segment_type: seg::MASK_INTERVALS,
        name: "MASK_INTERVALS",
        row_size: 8,
    },
    SegmentKind {
        segment_type: seg::TYPE_LAYOUTS,
        name: "TYPE_LAYOUTS",
        row_size: 32,
    },
    SegmentKind {
        segment_type: seg::KEY_INDEX,
        name: "KEY_INDEX",
        row_size: 8,
    },
    SegmentKind {
        segment_type: seg::PAYLOADS,
        name: "PAYLOADS",
        row_size: 0,
    },
    SegmentKind {
        segment_type: seg::ALIASES,
        name: "ALIASES",
        row_size: 16,
    },
    SegmentKind {
        segment_type: seg::COLD_RECORDS,
        name: "COLD_RECORDS",
        row_size: 0,
    },
];

pub(crate) fn segment_kind(segment_type: u16) -> Option<&'static SegmentKind> {
    SEGMENT_KINDS
        .iter()
        .find(|kind| kind.segment_type == segment_type)
}

/// Domain enum table of section 4.1: `(domain, value, record kinds)`.
/// `(name, value)` pairs of one enum.
pub(crate) type EnumValues = &'static [(&'static str, u8)];

pub(crate) const DOMAINS: &[(&str, u8, EnumValues)] = &[
    (
        "function",
        1,
        &[("definition", 1), ("instance", 2), ("implementation", 3)],
    ),
    ("type", 2, &[("structural", 1), ("layout", 2)]),
    ("semantic", 3, &[("record", 1), ("fact", 2)]),
    (
        "symbol",
        4,
        &[("symbol", 1), ("definition", 2), ("instance", 3)],
    ),
    ("library", 5, &[("package", 1), ("variant", 2)]),
    ("compiler", 6, &[("compiler", 1), ("build", 2)]),
    ("provenance", 7, &[("evidence", 1), ("attestation", 2)]),
    ("runtime", 8, &[("plan", 1), ("observation", 2)]),
    ("pattern", 9, &[("rule", 1), ("validation", 2)]),
];

/// `sharing` enum of section 4.1.
pub(crate) const SHARING: &[(&str, u8)] = &[("shared", 1), ("build_scoped", 2)];

pub(crate) const SHARING_SHARED: u8 = 1;
pub(crate) const SHARING_BUILD_SCOPED: u8 = 2;

pub(crate) const DOMAIN_FUNCTION: u8 = 1;
pub(crate) const DOMAIN_TYPE: u8 = 2;
pub(crate) const DOMAIN_SEMANTIC: u8 = 3;
pub(crate) const DOMAIN_SYMBOL: u8 = 4;
pub(crate) const KIND_FUNCTION_IMPLEMENTATION: u8 = 3;
pub(crate) const KIND_TYPE_STRUCTURAL: u8 = 1;
pub(crate) const KIND_TYPE_LAYOUT: u8 = 2;
pub(crate) const KIND_SEMANTIC_RECORD: u8 = 1;
pub(crate) const KIND_SYMBOL_SYMBOL: u8 = 1;

/// The payload fields that `TYPE_LAYOUTS.detail` holds (section 10.3).
pub(crate) const LAYOUT_DETAIL_FIELDS: &[&str] = &[
    "enumerators",
    "fields",
    "layout",
    "parameters",
    "return_type",
    "return_type_canonical",
    "underlying_type",
    "variadic",
];

/// Whether `(domain, record_kind)` is in the section 4.1 table.
pub(crate) fn valid_kind(domain: u8, record_kind: u8) -> bool {
    DOMAINS.iter().any(|(_, value, kinds)| {
        *value == domain && kinds.iter().any(|(_, kind)| *kind == record_kind)
    })
}

pub(crate) fn domain_value(name: &str) -> Option<u8> {
    DOMAINS
        .iter()
        .find(|(domain, _, _)| *domain == name)
        .map(|(_, value, _)| *value)
}

pub(crate) fn record_kind_value(domain: &str, kind: &str) -> Option<u8> {
    DOMAINS
        .iter()
        .find(|(name, _, _)| *name == domain)
        .and_then(|(_, _, kinds)| kinds.iter().find(|(name, _)| *name == kind))
        .map(|(_, value)| *value)
}

pub(crate) fn sharing_value(name: &str) -> Option<u8> {
    SHARING
        .iter()
        .find(|(sharing, _)| *sharing == name)
        .map(|(_, value)| *value)
}

/// Key kinds of `META.indexes` (section 11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyKind {
    Str,
    Digest,
    /// Defined by section 11; no version 1 index uses it.
    #[allow(dead_code)]
    Ref,
    Entity,
    Enum,
}

/// Value kinds of `META.indexes` (section 11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ValueKind {
    Entity,
    ImplRow,
}

pub(crate) const INDEX_ENTITY_KIND: &str = "entity.kind";
pub(crate) const INDEX_CODE_SHA256: &str = "function.code_sha256";
pub(crate) const INDEX_NORMALIZED_CODE_SHA256: &str = "function.normalized_code_sha256";
pub(crate) const INDEX_SEMANTIC_SYMBOL: &str = "semantic.symbol";
pub(crate) const INDEX_SYMBOL_NAME: &str = "symbol.name";
pub(crate) const INDEX_TYPE_LAYOUT_BY_TYPE: &str = "type.layout_by_type";
pub(crate) const INDEX_TYPE_NAME: &str = "type.name";

/// The version 1 index registry of section 11, in segment order
/// (`KEY_INDEX` segments are ordered by name, and names compare bytewise).
pub(crate) const INDEX_REGISTRY: &[(&str, KeyKind, ValueKind)] = &[
    (INDEX_ENTITY_KIND, KeyKind::Enum, ValueKind::Entity),
    (INDEX_CODE_SHA256, KeyKind::Digest, ValueKind::ImplRow),
    (
        INDEX_NORMALIZED_CODE_SHA256,
        KeyKind::Digest,
        ValueKind::ImplRow,
    ),
    (INDEX_SEMANTIC_SYMBOL, KeyKind::Str, ValueKind::Entity),
    (INDEX_SYMBOL_NAME, KeyKind::Str, ValueKind::Entity),
    (
        INDEX_TYPE_LAYOUT_BY_TYPE,
        KeyKind::Entity,
        ValueKind::Entity,
    ),
    (INDEX_TYPE_NAME, KeyKind::Str, ValueKind::Entity),
];

pub(crate) fn key_kind_name(kind: KeyKind) -> &'static str {
    match kind {
        KeyKind::Str => "str",
        KeyKind::Digest => "digest",
        KeyKind::Ref => "ref",
        KeyKind::Entity => "entity",
        KeyKind::Enum => "enum",
    }
}

pub(crate) fn value_kind_name(kind: ValueKind) -> &'static str {
    match kind {
        ValueKind::Entity => "entity",
        ValueKind::ImplRow => "impl_row",
    }
}

/// The keys of `META.counts` (section 4) and the segment each one counts.
pub(crate) const COUNT_KEYS: &[(&str, u16)] = &[
    ("entities", seg::ENTITIES),
    ("strings", seg::STRINGS),
    ("digests", seg::DIGESTS),
    ("digest_index", seg::DIGEST_INDEX),
    ("refs", seg::REFS),
    ("targets", seg::TARGETS),
    ("datasets", seg::DATASETS),
    ("applicability", seg::APPLICABILITY),
    ("trust", seg::TRUST),
    ("trust_scopes", seg::TRUST_SCOPES),
    ("claims", seg::CLAIMS),
    ("function_impls", seg::FUNCTION_IMPLS),
    ("relocations", seg::RELOCATIONS),
    ("mask_groups", seg::MASK_GROUPS),
    ("type_layouts", seg::TYPE_LAYOUTS),
    ("aliases", seg::ALIASES),
    ("payload_blocks", seg::PAYLOADS),
    ("cold_blocks", seg::COLD_RECORDS),
];
