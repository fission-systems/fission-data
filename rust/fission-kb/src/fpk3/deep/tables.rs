//! Pools and tables (spec sections 5-7 and 10-13): decoding and every
//! structural invariant that `Deep` checks.

use std::collections::{BTreeMap, HashMap};

use crate::canonical::parse_canonical_json;
use crate::target::TargetContext;

use super::container::{le_u32, le_u64, slice_at, Container, Segment};
use super::error::Fpk3Error;
use super::meta::{IndexDecl, Meta};
use super::spec::{self, seg, KeyKind, ValueKind, NONE};
use super::Limits;

type Result<T> = std::result::Result<T, Fpk3Error>;

#[derive(Debug, Clone, Copy)]
pub(crate) struct RefRow {
    pub(crate) prefix: u32,
    pub(crate) digest: u32,
    pub(crate) entity: u32,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct TargetRow {
    pub(crate) architecture: u32,
    pub(crate) os: u32,
    pub(crate) binary_format: u32,
    pub(crate) abi_ref: u32,
    pub(crate) data_model: u32,
    pub(crate) endianness: u32,
    pub(crate) pointer_width: u32,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct DatasetRow {
    pub(crate) dataset_id: u32,
    pub(crate) manifest_sha256: u32,
    pub(crate) locator: u32,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct EntityRow {
    pub(crate) reference: u32,
    pub(crate) domain: u8,
    pub(crate) record_kind: u8,
    pub(crate) sharing: u8,
    pub(crate) flags: u8,
    pub(crate) language: u32,
    pub(crate) library_ref: u32,
    pub(crate) applicability: u32,
    pub(crate) applicability_scopes: u32,
    pub(crate) trust: u32,
    pub(crate) dataset_ids: u32,
    pub(crate) content_sha256: u32,
    pub(crate) claim_sha256: u32,
    pub(crate) record_sha256: u32,
    pub(crate) evidence_refs: u32,
    pub(crate) attestation_refs: u32,
    pub(crate) legacy_ids: u32,
    pub(crate) typed_row: u32,
    pub(crate) schema: u32,
    pub(crate) record_id: u32,
    pub(crate) dataset_id: u32,
    pub(crate) claims: u32,
    pub(crate) canonical_name: u32,
    pub(crate) mangled: u32,
    pub(crate) definition_ref: u32,
    pub(crate) kind: u32,
    /// Checked by `payloads::check`.
    pub(crate) payload_block: u32,
    pub(crate) qualified_name: u32,
    pub(crate) names: u32,
}

impl EntityRow {
    pub(crate) fn has_applicability_scopes(&self) -> bool {
        self.flags & 1 != 0
    }

    pub(crate) fn is_structural_type(&self) -> bool {
        self.domain == spec::DOMAIN_TYPE && self.record_kind == spec::KIND_TYPE_STRUCTURAL
    }

    pub(crate) fn is_type_layout(&self) -> bool {
        self.domain == spec::DOMAIN_TYPE && self.record_kind == spec::KIND_TYPE_LAYOUT
    }

    pub(crate) fn is_function_implementation(&self) -> bool {
        self.domain == spec::DOMAIN_FUNCTION
            && self.record_kind == spec::KIND_FUNCTION_IMPLEMENTATION
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ApplicabilityRow {
    pub(crate) languages: u32,
    pub(crate) targets: u32,
    pub(crate) build_refs: u32,
    pub(crate) conditions: u32,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct TrustRow {
    pub(crate) origin: u32,
    pub(crate) derivation: u32,
    pub(crate) scopes: u32,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ScopeRow {
    pub(crate) verification: u32,
    pub(crate) consumer_policy: u32,
    pub(crate) languages: u32,
    pub(crate) targets: u32,
    pub(crate) build_refs: u32,
    pub(crate) conditions: u32,
    pub(crate) attestation_refs: u32,
    pub(crate) conflict_refs: u32,
    pub(crate) scope_id: u32,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ClaimRow {
    pub(crate) dataset_id: u32,
    pub(crate) record_id: u32,
    pub(crate) claim_sha256: u32,
    pub(crate) record_sha256: u32,
    pub(crate) attestation_refs: u32,
    pub(crate) flags: u32,
}

impl ClaimRow {
    pub(crate) fn has_attestation_refs(&self) -> bool {
        self.flags & 1 != 0
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ImplRow {
    pub(crate) entity: u32,
    pub(crate) instance: u32,
    pub(crate) symbol: u32,
    pub(crate) build: u32,
    pub(crate) size: u32,
    pub(crate) code_sha256: u32,
    pub(crate) normalized_code_sha256: u32,
    pub(crate) relocs_start: u32,
    pub(crate) relocs_count: u32,
    pub(crate) mask_group: u32,
    pub(crate) object: u32,
    pub(crate) binding: u32,
    pub(crate) address: u64,
    pub(crate) source_file: u32,
    pub(crate) source_line: u32,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct RelocationRow {
    pub(crate) offset: u32,
    pub(crate) width: u8,
    pub(crate) kind: u16,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct GroupRow {
    pub(crate) size: u32,
    pub(crate) intervals_start: u32,
    pub(crate) intervals_count: u32,
    pub(crate) members_start: u32,
    pub(crate) members_count: u32,
    pub(crate) sampled: bool,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct TypeLayoutRow {
    pub(crate) entity: u32,
    pub(crate) type_entity: u32,
    pub(crate) detail: u32,
    pub(crate) layout_sha256: u32,
    pub(crate) structural_sha256: u32,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct AliasRow {
    pub(crate) dataset: u32,
    pub(crate) legacy_id: u32,
    pub(crate) entity: u32,
}

#[derive(Debug, Clone)]
pub(crate) struct KeyIndex {
    pub(crate) decl: IndexDecl,
    pub(crate) rows: Vec<(u32, u32)>,
}

/// Item kinds of `LISTS`, in their layout order (section 5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ListKind {
    Str,
    Ref,
    Target,
    Entity,
    Dataset,
    Applicability,
    Scope,
    Claim,
}

impl ListKind {
    fn name(self) -> &'static str {
        match self {
            Self::Str => "StrId",
            Self::Ref => "RefIx",
            Self::Target => "TargetIx",
            Self::Entity => "EntityIx",
            Self::Dataset => "DatasetIx",
            Self::Applicability => "ApplicabilityIx",
            Self::Scope => "ScopeIx",
            Self::Claim => "ClaimIx",
        }
    }
}

/// Whether a reference field may hold `NONE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Nullable {
    Yes,
    No,
}

/// The decoded, structurally valid image.
pub(crate) struct Image<'a> {
    pub(crate) container: Container<'a>,
    pub(crate) meta: Meta,
    pub(crate) strings: Vec<&'a str>,
    pub(crate) digests: Vec<[u8; 32]>,
    pub(crate) refs: Vec<RefRow>,
    pub(crate) words: Vec<u32>,
    pub(crate) targets: Vec<TargetRow>,
    pub(crate) datasets: Vec<DatasetRow>,
    pub(crate) entities: Vec<EntityRow>,
    pub(crate) applicability: Vec<ApplicabilityRow>,
    pub(crate) trust: Vec<TrustRow>,
    pub(crate) scopes: Vec<ScopeRow>,
    pub(crate) claims: Vec<ClaimRow>,
    pub(crate) impls: Vec<ImplRow>,
    pub(crate) relocations: Vec<RelocationRow>,
    pub(crate) groups: Vec<GroupRow>,
    pub(crate) intervals: Vec<(u32, u32)>,
    pub(crate) members: Vec<MemberRow>,
    pub(crate) type_layouts: Vec<TypeLayoutRow>,
    pub(crate) indexes: Vec<KeyIndex>,
    pub(crate) aliases: Vec<AliasRow>,
}

const HEX: &[u8; 16] = b"0123456789abcdef";

pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(char::from(HEX[usize::from(byte >> 4)]));
        text.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    text
}

fn to_usize(value: u64, what: &'static str) -> Result<usize> {
    usize::try_from(value).map_err(|_| Fpk3Error::Overflow { what })
}

fn index(value: u32) -> usize {
    // u32 always fits in usize on the 32- and 64-bit targets Rust supports
    // for this crate; saturate instead of panicking elsewhere.
    usize::try_from(value).unwrap_or(usize::MAX)
}

fn position(row: usize) -> u64 {
    u64::try_from(row).unwrap_or(u64::MAX)
}

impl<'a> Image<'a> {
    pub(crate) fn string(&self, id: u32) -> &'a str {
        self.strings.get(index(id)).copied().unwrap_or("")
    }

    pub(crate) fn digest_hex(&self, id: u32) -> String {
        self.digests
            .get(index(id))
            .map(|digest| hex(digest))
            .unwrap_or_default()
    }

    /// The text of a reference: `STR(prefix) + lowercase_hex(DIGEST(digest))`.
    pub(crate) fn ref_text(&self, ix: u32) -> String {
        let Some(row) = self.refs.get(index(ix)) else {
            return String::new();
        };
        let mut text = self.string(row.prefix).to_owned();
        if row.digest != NONE {
            text.push_str(&self.digest_hex(row.digest));
        }
        text
    }

    pub(crate) fn entity_id(&self, entity: u32) -> String {
        self.entities
            .get(index(entity))
            .map(|row| self.ref_text(row.reference))
            .unwrap_or_default()
    }

    /// Items of a list already checked by `Deep`. `ListId 0` is empty.
    pub(crate) fn list(&self, id: u32) -> &[u32] {
        list_items(&self.words, id).unwrap_or(&[])
    }

    /// `StrId` of a string, by binary search.
    pub(crate) fn find_string(&self, text: &str) -> Option<u32> {
        self.strings
            .binary_search_by(|probe| probe.as_bytes().cmp(text.as_bytes()))
            .ok()
            .and_then(|position| u32::try_from(position).ok())
    }
}

/// Items of the list at word offset `id`, bounds-checked.
pub(crate) fn list_items(words: &[u32], id: u32) -> Result<&[u32]> {
    let total = position(words.len());
    let start = index(id);
    let count = words
        .get(start)
        .copied()
        .ok_or(Fpk3Error::ListOutOfBounds {
            list: id,
            words: total,
        })?;
    let first = start
        .checked_add(1)
        .ok_or(Fpk3Error::Overflow { what: "list" })?;
    let end = first
        .checked_add(index(count))
        .ok_or(Fpk3Error::Overflow { what: "list" })?;
    words.get(first..end).ok_or(Fpk3Error::ListOutOfBounds {
        list: id,
        words: total,
    })
}

/// Counts of every table and the "is referenced" marks of section 5.3.
struct Tracker {
    strings: Vec<bool>,
    digests: Vec<bool>,
    refs: Vec<bool>,
    targets: Vec<bool>,
    applicability: Vec<bool>,
    trust: Vec<bool>,
    scopes: Vec<bool>,
    claims: Vec<bool>,
    datasets: u64,
    entities: u64,
    impls: u64,
    groups: u64,
    type_layouts: u64,
    lists: BTreeMap<u32, ListKind>,
}

fn mark(marks: &mut [bool], value: u32) {
    if let Some(slot) = marks.get_mut(index(value)) {
        *slot = true;
    }
}

fn check_range(
    segment: &'static str,
    row: u64,
    field: &'static str,
    value: u32,
    limit: u64,
    nullable: Nullable,
) -> Result<bool> {
    if value == NONE {
        return match nullable {
            Nullable::Yes => Ok(false),
            Nullable::No => Err(Fpk3Error::UnexpectedNone {
                segment,
                row,
                field,
            }),
        };
    }
    if u64::from(value) >= limit {
        return Err(Fpk3Error::ReferenceOutOfRange {
            segment,
            row,
            field,
            value,
            limit,
        });
    }
    Ok(true)
}

/// Location of a field, for error reports.
#[derive(Clone, Copy)]
struct At {
    segment: &'static str,
    row: u64,
}

impl At {
    fn new(segment: &'static str, row: usize) -> Self {
        Self {
            segment,
            row: position(row),
        }
    }
}

impl Tracker {
    fn string(
        &mut self,
        at: At,
        field: &'static str,
        value: u32,
        nullable: Nullable,
    ) -> Result<()> {
        let limit = position(self.strings.len());
        if check_range(at.segment, at.row, field, value, limit, nullable)? {
            mark(&mut self.strings, value);
        }
        Ok(())
    }

    fn digest(
        &mut self,
        at: At,
        field: &'static str,
        value: u32,
        nullable: Nullable,
    ) -> Result<()> {
        let limit = position(self.digests.len());
        if check_range(at.segment, at.row, field, value, limit, nullable)? {
            mark(&mut self.digests, value);
        }
        Ok(())
    }

    fn reference(
        &mut self,
        at: At,
        field: &'static str,
        value: u32,
        nullable: Nullable,
    ) -> Result<()> {
        let limit = position(self.refs.len());
        if check_range(at.segment, at.row, field, value, limit, nullable)? {
            mark(&mut self.refs, value);
        }
        Ok(())
    }

    fn entity(&self, at: At, field: &'static str, value: u32, nullable: Nullable) -> Result<()> {
        check_range(at.segment, at.row, field, value, self.entities, nullable).map(|_| ())
    }

    fn dataset(&self, at: At, field: &'static str, value: u32, nullable: Nullable) -> Result<()> {
        check_range(at.segment, at.row, field, value, self.datasets, nullable).map(|_| ())
    }

    fn limit(&self, kind: ListKind) -> u64 {
        match kind {
            ListKind::Str => position(self.strings.len()),
            ListKind::Ref => position(self.refs.len()),
            ListKind::Target => position(self.targets.len()),
            ListKind::Entity => self.entities,
            ListKind::Dataset => self.datasets,
            ListKind::Applicability => position(self.applicability.len()),
            ListKind::Scope => position(self.scopes.len()),
            ListKind::Claim => position(self.claims.len()),
        }
    }

    fn mark_item(&mut self, kind: ListKind, value: u32) {
        match kind {
            ListKind::Str => mark(&mut self.strings, value),
            ListKind::Ref => mark(&mut self.refs, value),
            ListKind::Target => mark(&mut self.targets, value),
            ListKind::Applicability => mark(&mut self.applicability, value),
            ListKind::Scope => mark(&mut self.scopes, value),
            ListKind::Claim => mark(&mut self.claims, value),
            ListKind::Entity | ListKind::Dataset => {}
        }
    }

    /// Check a `ListId` field: bounds, item kind and item ranges.
    fn list(
        &mut self,
        words: &[u32],
        at: At,
        field: &'static str,
        value: u32,
        kind: ListKind,
        nullable: Nullable,
    ) -> Result<()> {
        if value == NONE {
            return match nullable {
                Nullable::Yes => Ok(()),
                Nullable::No => Err(Fpk3Error::UnexpectedNone {
                    segment: at.segment,
                    row: at.row,
                    field,
                }),
            };
        }
        if value == 0 {
            return Ok(());
        }
        if let Some(existing) = self.lists.get(&value) {
            if *existing != kind {
                return Err(Fpk3Error::InvalidListLayout {
                    list: value,
                    detail: format!(
                        "referenced as a list of {} and of {}",
                        existing.name(),
                        kind.name()
                    ),
                });
            }
            return Ok(());
        }
        let items = list_items(words, value)?;
        if items.is_empty() {
            return Err(Fpk3Error::InvalidListLayout {
                list: value,
                detail: "an empty list must be ListId 0".into(),
            });
        }
        let limit = self.limit(kind);
        for (offset, item) in items.iter().enumerate() {
            let row = u64::from(value)
                .saturating_add(1)
                .saturating_add(position(offset));
            check_range("LISTS", row, kind.name(), *item, limit, Nullable::No)?;
            self.mark_item(kind, *item);
        }
        self.lists.insert(value, kind);
        Ok(())
    }
}

fn layout(segment: &'static str, detail: impl Into<String>) -> Fpk3Error {
    Fpk3Error::InvalidLayout {
        segment,
        detail: detail.into(),
    }
}

fn not_sorted(segment: &'static str, row: usize) -> Fpk3Error {
    Fpk3Error::NotSorted {
        segment,
        row: position(row),
    }
}

fn reserved_zero(bytes: &[u8], segment: &'static str) -> Result<()> {
    if bytes.iter().all(|byte| *byte == 0) {
        Ok(())
    } else {
        Err(Fpk3Error::NonZeroPadding {
            region: segment,
            offset: 0,
        })
    }
}

/// Rows of a row table as fixed-size chunks.
fn rows<'a>(container: &Container<'a>, segment_type: u16, size: usize) -> Result<Vec<&'a [u8]>> {
    let segment = container.single(segment_type)?;
    let data = container.data(segment)?;
    Ok(data.chunks_exact(size).collect())
}

/// `u64 count, u64 offsets[count + 1], u8 bytes[offsets[count]]`, the
/// layout shared by `STRINGS` and `PAYLOADS`. Returns the item slices.
fn offset_pool<'a>(
    data: &'a [u8],
    segment: &'static str,
    max_item: u64,
    expected_count: Option<u64>,
) -> Result<Vec<&'a [u8]>> {
    let count = le_u64(
        slice_at(data, 0, 8, segment).map_err(|_| layout(segment, "missing count"))?,
        0,
    );
    if let Some(expected) = expected_count {
        if count != expected {
            return Err(layout(
                segment,
                format!("count {count}, expected {expected}"),
            ));
        }
    }
    if count >= u64::from(NONE) {
        return Err(Fpk3Error::LimitExceeded {
            what: "pool indexes",
            value: count,
            limit: u64::from(NONE) - 1,
        });
    }
    let offsets_len = count
        .checked_add(1)
        .and_then(|entries| entries.checked_mul(8))
        .ok_or(Fpk3Error::Overflow {
            what: "pool offsets",
        })?;
    let header_len = offsets_len.checked_add(8).ok_or(Fpk3Error::Overflow {
        what: "pool offsets",
    })?;
    let data_len = position(data.len());
    if header_len > data_len {
        return Err(layout(segment, "the offset table runs past the segment"));
    }
    let offsets = slice_at(data, 8, offsets_len, segment)?;
    let bytes = slice_at(data, header_len, data_len - header_len, segment)?;
    let mut items = Vec::with_capacity(to_usize(count, "pool count")?);
    let mut previous = le_u64(offsets, 0);
    if previous != 0 {
        return Err(layout(segment, "offsets[0] must be 0"));
    }
    for item in 0..count {
        let next_at = to_usize(
            item.checked_add(1)
                .and_then(|next| next.checked_mul(8))
                .ok_or(Fpk3Error::Overflow {
                    what: "pool offsets",
                })?,
            "pool offsets",
        )?;
        let next = le_u64(offsets, next_at);
        if next < previous {
            return Err(layout(segment, format!("offsets decrease at item {item}")));
        }
        let len = next - previous;
        if len > max_item {
            return Err(Fpk3Error::LimitExceeded {
                what: if segment == "STRINGS" {
                    "string length"
                } else {
                    "payload length"
                },
                value: len,
                limit: max_item,
            });
        }
        let slice = slice_at(bytes, previous, len, segment)
            .map_err(|_| layout(segment, format!("item {item} runs past the pool")))?;
        items.push(slice);
        previous = next;
    }
    if previous != position(bytes.len()) {
        return Err(layout(
            segment,
            format!(
                "offsets[count] = {previous}, but the pool holds {} bytes",
                bytes.len()
            ),
        ));
    }
    Ok(items)
}

/// Decode every pool and table and check every structural invariant of
/// spec section 8.4 except `COLD_RECORDS` (see `cold`).
pub(crate) fn decode<'a>(
    container: Container<'a>,
    meta: Meta,
    limits: &Limits,
) -> Result<Image<'a>> {
    // STRINGS (5.1).
    let strings_segment = container.single(seg::STRINGS)?;
    let max_string = limits.max_string_len.min(spec::MAX_STRING_LEN);
    let string_items = offset_pool(
        container.data(strings_segment)?,
        "STRINGS",
        max_string,
        None,
    )?;
    let mut strings: Vec<&str> = Vec::with_capacity(string_items.len());
    for (item, bytes) in string_items.iter().enumerate() {
        let text = std::str::from_utf8(bytes).map_err(|_| Fpk3Error::InvalidUtf8 {
            segment: "STRINGS",
            item: position(item),
        })?;
        if strings
            .last()
            .is_some_and(|previous| previous.as_bytes() >= text.as_bytes())
        {
            return Err(not_sorted("STRINGS", item));
        }
        strings.push(text);
    }

    // DIGESTS (5.2). `digests::check` checks their order, which depends on
    // every table that refers to them.
    let mut digests: Vec<[u8; 32]> = Vec::new();
    for chunk in rows(&container, seg::DIGESTS, 32)? {
        let mut digest = [0_u8; 32];
        digest.copy_from_slice(chunk);
        digests.push(digest);
    }

    let entity_count = container.rows(seg::ENTITIES)?;
    if entity_count != container.entity_count {
        return Err(layout(
            "ENTITIES",
            format!(
                "{entity_count} rows, but the header entity_count is {}",
                container.entity_count
            ),
        ));
    }
    let mut tracker = Tracker {
        strings: vec![false; strings.len()],
        digests: vec![false; digests.len()],
        refs: vec![false; to_usize(container.rows(seg::REFS)?, "REFS")?],
        targets: vec![false; to_usize(container.rows(seg::TARGETS)?, "TARGETS")?],
        applicability: vec![false; to_usize(container.rows(seg::APPLICABILITY)?, "APPLICABILITY")?],
        trust: vec![false; to_usize(container.rows(seg::TRUST)?, "TRUST")?],
        scopes: vec![false; to_usize(container.rows(seg::TRUST_SCOPES)?, "TRUST_SCOPES")?],
        claims: vec![false; to_usize(container.rows(seg::CLAIMS)?, "CLAIMS")?],
        datasets: container.rows(seg::DATASETS)?,
        entities: entity_count,
        impls: container.rows(seg::FUNCTION_IMPLS)?,
        groups: container.rows(seg::MASK_GROUPS)?,
        type_layouts: container.rows(seg::TYPE_LAYOUTS)?,
        lists: BTreeMap::new(),
    };

    // KEY_INDEX names must match META.indexes, in segment order.
    let index_segments: Vec<&Segment> = container
        .segments
        .iter()
        .filter(|segment| segment.segment_type == seg::KEY_INDEX)
        .collect();
    for (position_in_meta, decl) in meta.indexes.iter().enumerate() {
        let Some(segment) = index_segments.get(position_in_meta) else {
            return Err(Fpk3Error::MissingSegment {
                segment: format!("KEY_INDEX {}", decl.name),
            });
        };
        tracker.string(
            At {
                segment: "directory",
                row: u64::from(segment.index),
            },
            "name",
            segment.name,
            Nullable::No,
        )?;
        let name = strings.get(index(segment.name)).copied().unwrap_or("");
        if name != decl.name {
            return Err(Fpk3Error::InvalidDirectory {
                segment: segment.index,
                detail: format!(
                    "KEY_INDEX segment {name:?} does not match META.indexes entry {:?}",
                    decl.name
                ),
            });
        }
    }
    if index_segments.len() != meta.indexes.len() {
        return Err(Fpk3Error::InvalidMeta {
            detail: format!(
                "{} KEY_INDEX segments, but META.indexes declares {}",
                index_segments.len(),
                meta.indexes.len()
            ),
        });
    }
    // Unknown optional segments may carry a name; it is a referenced string.
    for segment in &container.segments {
        if spec::segment_kind(segment.segment_type).is_none() && segment.name != NONE {
            tracker.string(
                At {
                    segment: "directory",
                    row: u64::from(segment.index),
                },
                "name",
                segment.name,
                Nullable::No,
            )?;
        }
    }

    // REFS (5.3).
    let mut refs: Vec<RefRow> = Vec::new();
    for (row, chunk) in rows(&container, seg::REFS, 16)?.into_iter().enumerate() {
        let at = At::new("REFS", row);
        let entry = RefRow {
            prefix: le_u32(chunk, 0),
            digest: le_u32(chunk, 4),
            entity: le_u32(chunk, 8),
        };
        reserved_zero(chunk.get(12..16).unwrap_or(&[]), "REFS reserved")?;
        tracker.string(at, "prefix", entry.prefix, Nullable::No)?;
        tracker.digest(at, "digest", entry.digest, Nullable::Yes)?;
        tracker.entity(at, "entity", entry.entity, Nullable::Yes)?;
        if let Some(previous) = refs.last() {
            if (previous.prefix, previous.digest) >= (entry.prefix, entry.digest) {
                return Err(not_sorted("REFS", row));
            }
        }
        let prefix = strings.get(index(entry.prefix)).copied().unwrap_or("");
        if entry.digest == NONE {
            let bytes = prefix.as_bytes();
            let splittable = bytes.len() > 64
                && bytes.get(bytes.len() - 64..).is_some_and(|tail| {
                    tail.iter()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
                });
            if splittable {
                return Err(Fpk3Error::InvalidValue {
                    segment: "REFS",
                    row: at.row,
                    field: "prefix",
                    detail: "an identifier ending in 64 lowercase hex characters must be split"
                        .into(),
                });
            }
        } else if prefix.is_empty() {
            return Err(Fpk3Error::InvalidValue {
                segment: "REFS",
                row: at.row,
                field: "prefix",
                detail: "a split identifier is longer than 64 bytes, so its prefix is not empty"
                    .into(),
            });
        }
        refs.push(entry);
    }

    // LISTS (5.4): word pool; the layout is checked once every reference is known.
    let lists_segment = container.single(seg::LISTS)?;
    let lists_data = container.data(lists_segment)?;
    if lists_data.len() % 4 != 0 || lists_data.is_empty() {
        return Err(layout(
            "LISTS",
            "the pool must be a non-empty sequence of u32 words",
        ));
    }
    if position(lists_data.len() / 4) > u64::from(NONE) {
        return Err(Fpk3Error::LimitExceeded {
            what: "LISTS words",
            value: position(lists_data.len() / 4),
            limit: u64::from(NONE),
        });
    }
    let words: Vec<u32> = lists_data
        .chunks_exact(4)
        .map(|word| le_u32(word, 0))
        .collect();
    if words.first() != Some(&0) {
        return Err(layout("LISTS", "word 0 must be 0, the empty list"));
    }

    // TARGETS (6.3).
    let mut targets: Vec<TargetRow> = Vec::new();
    for (row, chunk) in rows(&container, seg::TARGETS, 32)?.into_iter().enumerate() {
        let at = At::new("TARGETS", row);
        let target = TargetRow {
            architecture: le_u32(chunk, 0),
            os: le_u32(chunk, 4),
            binary_format: le_u32(chunk, 8),
            abi_ref: le_u32(chunk, 12),
            data_model: le_u32(chunk, 16),
            endianness: le_u32(chunk, 20),
            pointer_width: le_u32(chunk, 24),
        };
        reserved_zero(chunk.get(28..32).unwrap_or(&[]), "TARGETS reserved")?;
        for (field, value) in [
            ("architecture", target.architecture),
            ("os", target.os),
            ("binary_format", target.binary_format),
            ("abi_ref", target.abi_ref),
            ("data_model", target.data_model),
            ("endianness", target.endianness),
        ] {
            tracker.string(at, field, value, Nullable::No)?;
        }
        let tuple = |t: &TargetRow| {
            (
                t.architecture,
                t.os,
                t.binary_format,
                t.abi_ref,
                t.data_model,
                t.endianness,
                t.pointer_width,
            )
        };
        if targets
            .last()
            .is_some_and(|previous| tuple(previous) >= tuple(&target))
        {
            return Err(not_sorted("TARGETS", row));
        }
        let text = |id: u32| strings.get(index(id)).copied().unwrap_or("").to_owned();
        let context = TargetContext {
            architecture: text(target.architecture),
            os: text(target.os),
            binary_format: text(target.binary_format),
            endianness: text(target.endianness),
            pointer_width: u64::from(target.pointer_width),
            data_model: text(target.data_model),
            abi_ref: text(target.abi_ref),
        };
        context
            .validate()
            .map_err(|error| Fpk3Error::InvalidValue {
                segment: "TARGETS",
                row: at.row,
                field: "target",
                detail: error.to_string(),
            })?;
        targets.push(target);
    }

    // DATASETS (6.4).
    let mut datasets: Vec<DatasetRow> = Vec::new();
    for (row, chunk) in rows(&container, seg::DATASETS, 16)?.into_iter().enumerate() {
        let at = At::new("DATASETS", row);
        let dataset = DatasetRow {
            dataset_id: le_u32(chunk, 0),
            manifest_sha256: le_u32(chunk, 4),
            locator: le_u32(chunk, 8),
        };
        reserved_zero(chunk.get(12..16).unwrap_or(&[]), "DATASETS reserved")?;
        tracker.string(at, "dataset_id", dataset.dataset_id, Nullable::No)?;
        tracker.digest(at, "manifest_sha256", dataset.manifest_sha256, Nullable::No)?;
        tracker.string(at, "locator", dataset.locator, Nullable::No)?;
        if datasets
            .last()
            .is_some_and(|previous| previous.dataset_id >= dataset.dataset_id)
        {
            return Err(not_sorted("DATASETS", row));
        }
        let locator = strings.get(index(dataset.locator)).copied().unwrap_or("");
        let parsed =
            parse_canonical_json(locator.as_bytes()).map_err(|error| Fpk3Error::InvalidValue {
                segment: "DATASETS",
                row: at.row,
                field: "locator",
                detail: format!("not canonical JSON: {error}"),
            })?;
        if !parsed.is_object() {
            return Err(Fpk3Error::InvalidValue {
                segment: "DATASETS",
                row: at.row,
                field: "locator",
                detail: "must be a JSON object".into(),
            });
        }
        datasets.push(dataset);
    }
    // META.source.shards lists the same shards as DATASETS.
    if meta.source.shards.len() != datasets.len() {
        return Err(Fpk3Error::InvalidMeta {
            detail: format!(
                "META.source.shards has {} entries, DATASETS has {} rows",
                meta.source.shards.len(),
                datasets.len()
            ),
        });
    }
    for (shard, dataset) in meta.source.shards.iter().zip(&datasets) {
        let id = strings
            .get(index(dataset.dataset_id))
            .copied()
            .unwrap_or("");
        let manifest = digests
            .get(index(dataset.manifest_sha256))
            .map(|digest| hex(digest))
            .unwrap_or_default();
        if shard.dataset_id != id || shard.manifest_sha256 != manifest {
            return Err(Fpk3Error::InvalidMeta {
                detail: format!(
                    "META.source.shards entry {:?} does not match DATASETS row {id:?}",
                    shard.dataset_id
                ),
            });
        }
    }

    // ENTITIES (6.1).
    let mut entities: Vec<EntityRow> = Vec::new();
    for (row, chunk) in rows(&container, seg::ENTITIES, 128)?
        .into_iter()
        .enumerate()
    {
        let at = At::new("ENTITIES", row);
        let bytes4 = |offset: usize| chunk.get(offset).copied().unwrap_or(0);
        let entity = EntityRow {
            reference: le_u32(chunk, 0),
            domain: bytes4(4),
            record_kind: bytes4(5),
            sharing: bytes4(6),
            flags: bytes4(7),
            language: le_u32(chunk, 8),
            library_ref: le_u32(chunk, 12),
            applicability: le_u32(chunk, 16),
            applicability_scopes: le_u32(chunk, 20),
            trust: le_u32(chunk, 24),
            dataset_ids: le_u32(chunk, 28),
            content_sha256: le_u32(chunk, 32),
            claim_sha256: le_u32(chunk, 36),
            record_sha256: le_u32(chunk, 40),
            evidence_refs: le_u32(chunk, 44),
            attestation_refs: le_u32(chunk, 48),
            legacy_ids: le_u32(chunk, 52),
            typed_row: le_u32(chunk, 56),
            schema: le_u32(chunk, 60),
            record_id: le_u32(chunk, 64),
            dataset_id: le_u32(chunk, 68),
            claims: le_u32(chunk, 72),
            canonical_name: le_u32(chunk, 76),
            mangled: le_u32(chunk, 80),
            definition_ref: le_u32(chunk, 84),
            kind: le_u32(chunk, 88),
            payload_block: le_u32(chunk, 92),
            qualified_name: le_u32(chunk, 96),
            names: le_u32(chunk, 100),
        };
        reserved_zero(chunk.get(104..128).unwrap_or(&[]), "ENTITIES reserved")?;
        tracker.reference(at, "ref", entity.reference, Nullable::No)?;
        if !spec::valid_kind(entity.domain, entity.record_kind) {
            return Err(Fpk3Error::InvalidValue {
                segment: "ENTITIES",
                row: at.row,
                field: "domain/record_kind",
                detail: format!(
                    "({}, {}) is not in the enum table",
                    entity.domain, entity.record_kind
                ),
            });
        }
        if !matches!(
            entity.sharing,
            spec::SHARING_SHARED | spec::SHARING_BUILD_SCOPED
        ) {
            return Err(Fpk3Error::InvalidValue {
                segment: "ENTITIES",
                row: at.row,
                field: "sharing",
                detail: format!("{} is not in the enum table", entity.sharing),
            });
        }
        if entity.flags & !1 != 0 {
            return Err(Fpk3Error::InvalidValue {
                segment: "ENTITIES",
                row: at.row,
                field: "flags",
                detail: "undefined flag bits are set".into(),
            });
        }
        tracker.string(at, "language", entity.language, Nullable::Yes)?;
        tracker.reference(at, "library_ref", entity.library_ref, Nullable::Yes)?;
        if check_range(
            at.segment,
            at.row,
            "applicability",
            entity.applicability,
            position(tracker.applicability.len()),
            Nullable::Yes,
        )? {
            mark(&mut tracker.applicability, entity.applicability);
        }
        if entity.has_applicability_scopes() {
            tracker.list(
                &words,
                at,
                "applicability_scopes",
                entity.applicability_scopes,
                ListKind::Applicability,
                Nullable::No,
            )?;
        } else if entity.applicability_scopes != 0 {
            return Err(Fpk3Error::InvalidValue {
                segment: "ENTITIES",
                row: at.row,
                field: "applicability_scopes",
                detail: "must be ListId 0 when flag bit 0 is clear".into(),
            });
        }
        if check_range(
            at.segment,
            at.row,
            "trust",
            entity.trust,
            position(tracker.trust.len()),
            Nullable::Yes,
        )? {
            mark(&mut tracker.trust, entity.trust);
        }
        tracker.list(
            &words,
            at,
            "dataset_ids",
            entity.dataset_ids,
            ListKind::Dataset,
            Nullable::No,
        )?;
        tracker.digest(at, "content_sha256", entity.content_sha256, Nullable::Yes)?;
        tracker.digest(at, "claim_sha256", entity.claim_sha256, Nullable::Yes)?;
        tracker.digest(at, "record_sha256", entity.record_sha256, Nullable::Yes)?;
        tracker.list(
            &words,
            at,
            "evidence_refs",
            entity.evidence_refs,
            ListKind::Ref,
            Nullable::No,
        )?;
        tracker.list(
            &words,
            at,
            "attestation_refs",
            entity.attestation_refs,
            ListKind::Ref,
            Nullable::No,
        )?;
        tracker.list(
            &words,
            at,
            "legacy_ids",
            entity.legacy_ids,
            ListKind::Str,
            Nullable::No,
        )?;
        tracker.string(at, "schema", entity.schema, Nullable::Yes)?;
        tracker.string(at, "canonical_name", entity.canonical_name, Nullable::Yes)?;
        tracker.string(at, "mangled", entity.mangled, Nullable::Yes)?;
        tracker.reference(at, "definition_ref", entity.definition_ref, Nullable::Yes)?;
        tracker.string(at, "kind", entity.kind, Nullable::Yes)?;
        tracker.reference(at, "record_id", entity.record_id, Nullable::Yes)?;
        tracker.dataset(at, "dataset_id", entity.dataset_id, Nullable::Yes)?;
        tracker.list(
            &words,
            at,
            "claims",
            entity.claims,
            ListKind::Claim,
            Nullable::No,
        )?;
        if entity.is_structural_type() {
            tracker.string(at, "qualified_name", entity.qualified_name, Nullable::Yes)?;
            tracker.list(
                &words,
                at,
                "names",
                entity.names,
                ListKind::Str,
                Nullable::No,
            )?;
        } else {
            for (field, value, empty) in [
                ("qualified_name", entity.qualified_name, NONE),
                ("names", entity.names, 0),
            ] {
                if value != empty {
                    return Err(Fpk3Error::InvalidValue {
                        segment: "ENTITIES",
                        row: at.row,
                        field,
                        detail: "only a structural type may have it".into(),
                    });
                }
            }
        }
        let typed_rows = if entity.is_function_implementation() {
            Some(tracker.impls)
        } else if entity.is_type_layout() {
            Some(tracker.type_layouts)
        } else {
            None
        };
        if let Some(typed_rows) = typed_rows {
            check_range(
                at.segment,
                at.row,
                "typed_row",
                entity.typed_row,
                typed_rows,
                Nullable::No,
            )
            .map_err(|error| Fpk3Error::TypedRowMismatch {
                entity: at.row,
                detail: error.to_string(),
            })?;
        } else if entity.typed_row != NONE {
            return Err(Fpk3Error::TypedRowMismatch {
                entity: at.row,
                detail: "typed_row must be NONE for a record kind without a typed table".into(),
            });
        }
        entities.push(entity);
    }
    // REFS.entity back-references.
    let mut named = vec![false; refs.len()];
    for (row, entity) in entities.iter().enumerate() {
        let reference = refs.get(index(entity.reference)).copied();
        if reference.map(|reference| reference.entity) != u32::try_from(row).ok() {
            return Err(Fpk3Error::InvalidValue {
                segment: "REFS",
                row: u64::from(entity.reference),
                field: "entity",
                detail: format!("must name entity {row}, whose ref this is"),
            });
        }
        if let Some(slot) = named.get_mut(index(entity.reference)) {
            *slot = true;
        }
    }
    for (row, (reference, is_named)) in refs.iter().zip(&named).enumerate() {
        if !is_named && reference.entity != NONE {
            return Err(Fpk3Error::InvalidValue {
                segment: "REFS",
                row: position(row),
                field: "entity",
                detail: "must be NONE: no entity has this ref".into(),
            });
        }
    }

    // APPLICABILITY (6.2).
    let mut applicability: Vec<ApplicabilityRow> = Vec::new();
    for (row, chunk) in rows(&container, seg::APPLICABILITY, 16)?
        .into_iter()
        .enumerate()
    {
        let at = At::new("APPLICABILITY", row);
        let entry = ApplicabilityRow {
            languages: le_u32(chunk, 0),
            targets: le_u32(chunk, 4),
            build_refs: le_u32(chunk, 8),
            conditions: le_u32(chunk, 12),
        };
        tracker.list(
            &words,
            at,
            "languages",
            entry.languages,
            ListKind::Str,
            Nullable::Yes,
        )?;
        tracker.list(
            &words,
            at,
            "targets",
            entry.targets,
            ListKind::Target,
            Nullable::Yes,
        )?;
        tracker.list(
            &words,
            at,
            "build_refs",
            entry.build_refs,
            ListKind::Entity,
            Nullable::Yes,
        )?;
        tracker.list(
            &words,
            at,
            "conditions",
            entry.conditions,
            ListKind::Str,
            Nullable::Yes,
        )?;
        if applicability
            .last()
            .is_some_and(|previous| *previous >= entry)
        {
            return Err(not_sorted("APPLICABILITY", row));
        }
        applicability.push(entry);
    }

    // TRUST_SCOPES and TRUST (7).
    let mut scopes: Vec<ScopeRow> = Vec::new();
    for (row, chunk) in rows(&container, seg::TRUST_SCOPES, 64)?
        .into_iter()
        .enumerate()
    {
        let at = At::new("TRUST_SCOPES", row);
        let scope = ScopeRow {
            verification: le_u32(chunk, 0),
            consumer_policy: le_u32(chunk, 4),
            languages: le_u32(chunk, 8),
            targets: le_u32(chunk, 12),
            build_refs: le_u32(chunk, 16),
            conditions: le_u32(chunk, 20),
            attestation_refs: le_u32(chunk, 24),
            conflict_refs: le_u32(chunk, 28),
            scope_id: le_u32(chunk, 32),
        };
        reserved_zero(chunk.get(36..64).unwrap_or(&[]), "TRUST_SCOPES reserved")?;
        tracker.string(at, "verification", scope.verification, Nullable::Yes)?;
        tracker.string(at, "consumer_policy", scope.consumer_policy, Nullable::Yes)?;
        tracker.list(
            &words,
            at,
            "languages",
            scope.languages,
            ListKind::Str,
            Nullable::Yes,
        )?;
        tracker.list(
            &words,
            at,
            "targets",
            scope.targets,
            ListKind::Target,
            Nullable::Yes,
        )?;
        tracker.list(
            &words,
            at,
            "build_refs",
            scope.build_refs,
            ListKind::Entity,
            Nullable::Yes,
        )?;
        tracker.list(
            &words,
            at,
            "conditions",
            scope.conditions,
            ListKind::Str,
            Nullable::Yes,
        )?;
        tracker.list(
            &words,
            at,
            "attestation_refs",
            scope.attestation_refs,
            ListKind::Ref,
            Nullable::Yes,
        )?;
        tracker.list(
            &words,
            at,
            "conflict_refs",
            scope.conflict_refs,
            ListKind::Ref,
            Nullable::Yes,
        )?;
        tracker.digest(at, "scope_id", scope.scope_id, Nullable::Yes)?;
        let tuple = |s: &ScopeRow| {
            [
                s.verification,
                s.consumer_policy,
                s.languages,
                s.targets,
                s.build_refs,
                s.conditions,
                s.attestation_refs,
                s.conflict_refs,
                s.scope_id,
            ]
        };
        if scopes
            .last()
            .is_some_and(|previous| tuple(previous) >= tuple(&scope))
        {
            return Err(not_sorted("TRUST_SCOPES", row));
        }
        scopes.push(scope);
    }
    let mut trust: Vec<TrustRow> = Vec::new();
    for (row, chunk) in rows(&container, seg::TRUST, 16)?.into_iter().enumerate() {
        let at = At::new("TRUST", row);
        let entry = TrustRow {
            origin: le_u32(chunk, 0),
            derivation: le_u32(chunk, 4),
            scopes: le_u32(chunk, 8),
        };
        reserved_zero(chunk.get(12..16).unwrap_or(&[]), "TRUST reserved")?;
        tracker.string(at, "origin", entry.origin, Nullable::Yes)?;
        tracker.string(at, "derivation", entry.derivation, Nullable::Yes)?;
        tracker.list(
            &words,
            at,
            "scopes",
            entry.scopes,
            ListKind::Scope,
            Nullable::No,
        )?;
        let tuple = |t: &TrustRow| (t.origin, t.derivation, t.scopes);
        if trust
            .last()
            .is_some_and(|previous| tuple(previous) >= tuple(&entry))
        {
            return Err(not_sorted("TRUST", row));
        }
        trust.push(entry);
    }

    // CLAIMS (6.5).
    let mut claims: Vec<ClaimRow> = Vec::new();
    for (row, chunk) in rows(&container, seg::CLAIMS, 32)?.into_iter().enumerate() {
        let at = At::new("CLAIMS", row);
        let claim = ClaimRow {
            dataset_id: le_u32(chunk, 0),
            record_id: le_u32(chunk, 4),
            claim_sha256: le_u32(chunk, 8),
            record_sha256: le_u32(chunk, 12),
            attestation_refs: le_u32(chunk, 16),
            flags: le_u32(chunk, 20),
        };
        reserved_zero(chunk.get(24..32).unwrap_or(&[]), "CLAIMS reserved")?;
        tracker.dataset(at, "dataset_id", claim.dataset_id, Nullable::Yes)?;
        tracker.reference(at, "record_id", claim.record_id, Nullable::Yes)?;
        tracker.digest(at, "claim_sha256", claim.claim_sha256, Nullable::Yes)?;
        tracker.digest(at, "record_sha256", claim.record_sha256, Nullable::Yes)?;
        if claim.flags & !1 != 0 {
            return Err(Fpk3Error::InvalidValue {
                segment: "CLAIMS",
                row: at.row,
                field: "flags",
                detail: "undefined flag bits are set".into(),
            });
        }
        if claim.has_attestation_refs() {
            tracker.list(
                &words,
                at,
                "attestation_refs",
                claim.attestation_refs,
                ListKind::Ref,
                Nullable::No,
            )?;
        } else if claim.attestation_refs != 0 {
            return Err(Fpk3Error::InvalidValue {
                segment: "CLAIMS",
                row: at.row,
                field: "attestation_refs",
                detail: "must be ListId 0 when flag bit 0 is clear".into(),
            });
        }
        let tuple = |c: &ClaimRow| {
            [
                c.dataset_id,
                c.record_id,
                c.claim_sha256,
                c.record_sha256,
                c.attestation_refs,
                c.flags,
            ]
        };
        if claims
            .last()
            .is_some_and(|previous| tuple(previous) >= tuple(&claim))
        {
            return Err(not_sorted("CLAIMS", row));
        }
        claims.push(claim);
    }

    // RELOCATIONS and FUNCTION_IMPLS (10.1).
    let mut relocations: Vec<RelocationRow> = Vec::new();
    for (row, chunk) in rows(&container, seg::RELOCATIONS, 8)?
        .into_iter()
        .enumerate()
    {
        let relocation = RelocationRow {
            offset: le_u32(chunk, 0),
            width: chunk.get(4).copied().unwrap_or(0),
            kind: super::container::le_u16(chunk, 6),
        };
        if chunk.get(5).copied().unwrap_or(0) != 0 {
            return Err(Fpk3Error::NonZeroPadding {
                region: "RELOCATIONS reserved",
                offset: 0,
            });
        }
        if relocation.width == 0 {
            return Err(Fpk3Error::InvalidValue {
                segment: "RELOCATIONS",
                row: position(row),
                field: "width",
                detail: "width must be 1 to 255".into(),
            });
        }
        relocations.push(relocation);
    }
    let mut impls: Vec<ImplRow> = Vec::new();
    let mut next_relocation = 0_u64;
    for (row, chunk) in rows(&container, seg::FUNCTION_IMPLS, 64)?
        .into_iter()
        .enumerate()
    {
        let at = At::new("FUNCTION_IMPLS", row);
        let implementation = ImplRow {
            entity: le_u32(chunk, 0),
            instance: le_u32(chunk, 4),
            symbol: le_u32(chunk, 8),
            build: le_u32(chunk, 12),
            size: le_u32(chunk, 16),
            code_sha256: le_u32(chunk, 20),
            normalized_code_sha256: le_u32(chunk, 24),
            relocs_start: le_u32(chunk, 28),
            relocs_count: le_u32(chunk, 32),
            mask_group: le_u32(chunk, 36),
            object: le_u32(chunk, 40),
            binding: le_u32(chunk, 44),
            address: le_u64(chunk, 48),
            source_file: le_u32(chunk, 56),
            source_line: le_u32(chunk, 60),
        };
        tracker.entity(at, "entity", implementation.entity, Nullable::No)?;
        if impls
            .last()
            .is_some_and(|previous| previous.entity >= implementation.entity)
        {
            return Err(not_sorted("FUNCTION_IMPLS", row));
        }
        let owner = entities
            .get(index(implementation.entity))
            .copied()
            .ok_or_else(|| Fpk3Error::TypedRowMismatch {
                entity: u64::from(implementation.entity),
                detail: "no such entity".into(),
            })?;
        if !owner.is_function_implementation() || u32::try_from(row).ok() != Some(owner.typed_row) {
            return Err(Fpk3Error::TypedRowMismatch {
                entity: u64::from(implementation.entity),
                detail: format!(
                    "FUNCTION_IMPLS row {row} names this entity, whose typed_row is {}",
                    owner.typed_row
                ),
            });
        }
        tracker.entity(at, "instance", implementation.instance, Nullable::Yes)?;
        tracker.entity(at, "symbol", implementation.symbol, Nullable::Yes)?;
        tracker.entity(at, "build", implementation.build, Nullable::Yes)?;
        tracker.digest(at, "code_sha256", implementation.code_sha256, Nullable::Yes)?;
        tracker.digest(
            at,
            "normalized_code_sha256",
            implementation.normalized_code_sha256,
            Nullable::Yes,
        )?;
        check_range(
            at.segment,
            at.row,
            "mask_group",
            implementation.mask_group,
            tracker.groups,
            Nullable::Yes,
        )?;
        tracker.string(at, "object", implementation.object, Nullable::Yes)?;
        tracker.string(at, "binding", implementation.binding, Nullable::Yes)?;
        tracker.string(at, "source_file", implementation.source_file, Nullable::Yes)?;
        if u64::from(implementation.relocs_start) != next_relocation {
            return Err(Fpk3Error::InvalidMask {
                segment: "FUNCTION_IMPLS",
                row: at.row,
                detail: format!(
                    "relocs_start {} must be {next_relocation}, the sum of earlier relocs_count",
                    implementation.relocs_start
                ),
            });
        }
        next_relocation = next_relocation
            .checked_add(u64::from(implementation.relocs_count))
            .ok_or(Fpk3Error::Overflow {
                what: "relocations",
            })?;
        let own = relocations
            .get(index(implementation.relocs_start)..)
            .and_then(|rest| rest.get(..index(implementation.relocs_count)))
            .ok_or_else(|| Fpk3Error::InvalidMask {
                segment: "FUNCTION_IMPLS",
                row: at.row,
                detail: "relocations run past RELOCATIONS".into(),
            })?;
        for relocation in own {
            let end = u64::from(relocation.offset) + u64::from(relocation.width);
            if end > u64::from(implementation.size) {
                return Err(Fpk3Error::InvalidMask {
                    segment: "FUNCTION_IMPLS",
                    row: at.row,
                    detail: format!(
                        "relocation [{}, {end}) extends past size {}",
                        relocation.offset, implementation.size
                    ),
                });
            }
        }
        if implementation.normalized_code_sha256 == NONE && implementation.mask_group != NONE {
            return Err(Fpk3Error::InvalidMask {
                segment: "FUNCTION_IMPLS",
                row: at.row,
                detail: "mask_group must be NONE without normalized_code_sha256".into(),
            });
        }
        if implementation.normalized_code_sha256 != NONE
            && implementation.mask_group == NONE
            && implementation.relocs_count != 0
        {
            return Err(Fpk3Error::InvalidMask {
                segment: "FUNCTION_IMPLS",
                row: at.row,
                detail:
                    "an implementation with relocations and a normalized digest needs a mask group"
                        .into(),
            });
        }
        // `build` is the single entry of applicability.build_refs.
        let build_refs = entities
            .get(index(implementation.entity))
            .and_then(|entity| applicability_build_refs(&applicability, entity.applicability))
            .map(|list| list_items(&words, list))
            .transpose()?
            .unwrap_or(&[]);
        let expected_build = match build_refs {
            [single] => *single,
            _ => NONE,
        };
        if implementation.build != expected_build {
            return Err(Fpk3Error::InvalidValue {
                segment: "FUNCTION_IMPLS",
                row: at.row,
                field: "build",
                detail: format!(
                    "{} differs from the single applicability build_ref {expected_build}",
                    implementation.build
                ),
            });
        }
        impls.push(implementation);
    }
    if next_relocation != position(relocations.len()) {
        return Err(Fpk3Error::InvalidMask {
            segment: "RELOCATIONS",
            row: next_relocation,
            detail: format!(
                "FUNCTION_IMPLS covers {next_relocation} relocations, the table has {}",
                relocations.len()
            ),
        });
    }
    for (row, entity) in entities.iter().enumerate() {
        if entity.is_function_implementation()
            && impls.get(index(entity.typed_row)).map(|r| r.entity) != u32::try_from(row).ok()
        {
            return Err(Fpk3Error::TypedRowMismatch {
                entity: position(row),
                detail: format!(
                    "typed_row {} does not point back at this entity",
                    entity.typed_row
                ),
            });
        }
    }

    // MASK_GROUPS, MASK_INTERVALS, MASK_MEMBERS (10.2).
    let (groups, intervals, members) =
        decode_masks(&container, &mut tracker, &impls, &relocations)?;

    // TYPE_LAYOUTS (10.3).
    let type_layouts = decode_type_layouts(&container, &mut tracker, &strings, &entities)?;

    // KEY_INDEX (11).
    let mut indexes = Vec::with_capacity(meta.indexes.len());
    for (decl, segment) in meta.indexes.iter().zip(&index_segments) {
        let data = container.data(segment)?;
        let mut index_rows: Vec<(u32, u32)> = Vec::new();
        for (row, chunk) in data.chunks_exact(8).enumerate() {
            let key = le_u32(chunk, 0);
            let value = le_u32(chunk, 4);
            let at = At::new("KEY_INDEX", row);
            let wrap = |error: Fpk3Error| Fpk3Error::InvalidIndex {
                index: decl.name.clone(),
                row: position(row),
                detail: error.to_string(),
            };
            match decl.key {
                KeyKind::Str => tracker.string(at, "key", key, Nullable::No).map_err(wrap)?,
                KeyKind::Digest => tracker.digest(at, "key", key, Nullable::No).map_err(wrap)?,
                KeyKind::Ref => tracker
                    .reference(at, "key", key, Nullable::No)
                    .map_err(wrap)?,
                KeyKind::Entity => tracker.entity(at, "key", key, Nullable::No).map_err(wrap)?,
                KeyKind::Enum => {
                    let domain = u8::try_from(key >> 8).unwrap_or(0);
                    let kind = u8::try_from(key & 0xff).unwrap_or(0);
                    if key >> 16 != 0 || !spec::valid_kind(domain, kind) {
                        return Err(wrap(Fpk3Error::InvalidValue {
                            segment: "KEY_INDEX",
                            row: position(row),
                            field: "key",
                            detail: format!("{key:#x} is not a (domain << 8) | record_kind value"),
                        }));
                    }
                }
            }
            let value_limit = match decl.value {
                ValueKind::Entity => tracker.entities,
                ValueKind::ImplRow => tracker.impls,
            };
            check_range(
                "KEY_INDEX",
                position(row),
                "value",
                value,
                value_limit,
                Nullable::No,
            )
            .map_err(wrap)?;
            if index_rows
                .last()
                .is_some_and(|previous| *previous >= (key, value))
            {
                return Err(Fpk3Error::InvalidIndex {
                    index: decl.name.clone(),
                    row: position(row),
                    detail: "rows are not strictly ascending by (key, value)".into(),
                });
            }
            index_rows.push((key, value));
        }
        check_index_semantics(decl, &index_rows, &entities, &impls, &type_layouts)?;
        indexes.push(KeyIndex {
            decl: decl.clone(),
            rows: index_rows,
        });
    }

    // ALIASES (13).
    let mut aliases: Vec<AliasRow> = Vec::new();
    for (row, chunk) in rows(&container, seg::ALIASES, 16)?.into_iter().enumerate() {
        let at = At::new("ALIASES", row);
        let alias = AliasRow {
            dataset: le_u32(chunk, 0),
            legacy_id: le_u32(chunk, 4),
            entity: le_u32(chunk, 8),
        };
        reserved_zero(chunk.get(12..16).unwrap_or(&[]), "ALIASES reserved")?;
        tracker.string(at, "dataset", alias.dataset, Nullable::No)?;
        tracker.string(at, "legacy_id", alias.legacy_id, Nullable::No)?;
        tracker.entity(at, "entity", alias.entity, Nullable::No)?;
        if aliases.last().is_some_and(|previous| {
            (previous.dataset, previous.legacy_id) >= (alias.dataset, alias.legacy_id)
        }) {
            return Err(not_sorted("ALIASES", row));
        }
        if !datasets
            .iter()
            .any(|dataset| dataset.dataset_id == alias.dataset)
        {
            return Err(Fpk3Error::InvalidValue {
                segment: "ALIASES",
                row: at.row,
                field: "dataset",
                detail: "does not name a DATASETS row".into(),
            });
        }
        aliases.push(alias);
    }

    check_list_layout(&words, &tracker.lists)?;
    check_all_referenced(&tracker)?;

    // META.counts equal the segment counts.
    for (key, segment_type) in spec::COUNT_KEYS {
        let actual = match *segment_type {
            seg::STRINGS => position(strings.len()),
            // Checked once their block tables are validated.
            seg::PAYLOADS | seg::COLD_RECORDS => continue,
            other => container.rows(other)?,
        };
        meta.check_count(key, actual)?;
    }

    Ok(Image {
        container,
        meta,
        strings,
        digests,
        refs,
        words,
        targets,
        datasets,
        entities,
        applicability,
        trust,
        scopes,
        claims,
        impls,
        relocations,
        groups,
        intervals,
        members,
        type_layouts,
        indexes,
        aliases,
    })
}

fn applicability_build_refs(applicability: &[ApplicabilityRow], ix: u32) -> Option<u32> {
    if ix == NONE {
        return None;
    }
    applicability
        .get(index(ix))
        .map(|row| row.build_refs)
        .filter(|list| *list != NONE)
}

/// The canonical mask of section 10.2: sorted, merged `(start, len)`
/// intervals. Computed in `u64`, so it cannot overflow.
pub(crate) fn canonical_mask(intervals: impl IntoIterator<Item = (u64, u64)>) -> Vec<(u64, u64)> {
    let mut sorted: Vec<(u64, u64)> = intervals
        .into_iter()
        .map(|(start, width)| (start, start.saturating_add(width)))
        .collect();
    sorted.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(sorted.len());
    for (start, end) in sorted {
        match merged.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    merged
        .into_iter()
        .map(|(start, end)| (start, end - start))
        .collect()
}

/// A `MASK_MEMBERS` row: the sample, the digest and the implementation.
pub(crate) type MemberRow = ([u8; 8], u32, u32);
type Masks = (Vec<GroupRow>, Vec<(u32, u32)>, Vec<MemberRow>);

fn decode_masks(
    container: &Container<'_>,
    tracker: &mut Tracker,
    impls: &[ImplRow],
    relocations: &[RelocationRow],
) -> Result<Masks> {
    let intervals: Vec<(u32, u32)> = rows(container, seg::MASK_INTERVALS, 8)?
        .into_iter()
        .map(|chunk| (le_u32(chunk, 0), le_u32(chunk, 4)))
        .collect();
    let members: Vec<MemberRow> = rows(container, seg::MASK_MEMBERS, 16)?
        .into_iter()
        .map(|chunk| {
            let mut sample = [0; 8];
            sample.copy_from_slice(chunk.get(..8).unwrap_or(&[0; 8]));
            (sample, le_u32(chunk, 8), le_u32(chunk, 12))
        })
        .collect();
    let mut groups: Vec<GroupRow> = Vec::new();
    let mut membership = vec![0_u8; impls.len()];
    let mut next_interval = 0_u64;
    let mut next_member = 0_u64;
    let mut previous_key: Option<(u32, Vec<(u32, u32)>)> = None;
    for (row, chunk) in rows(container, seg::MASK_GROUPS, 32)?
        .into_iter()
        .enumerate()
    {
        let group_ix = u32::try_from(row).map_err(|_| Fpk3Error::Overflow { what: "group" })?;
        let mask_error = |detail: String| Fpk3Error::InvalidMask {
            segment: "MASK_GROUPS",
            row: position(row),
            detail,
        };
        let group = GroupRow {
            size: le_u32(chunk, 0),
            intervals_start: le_u32(chunk, 4),
            intervals_count: le_u32(chunk, 8),
            members_start: le_u32(chunk, 12),
            members_count: le_u32(chunk, 16),
            sampled: match le_u32(chunk, 20) {
                0 => false,
                1 => true,
                other => return Err(mask_error(format!("sampled is {other}, not 0 or 1"))),
            },
        };
        reserved_zero(chunk.get(24..32).unwrap_or(&[]), "MASK_GROUPS reserved")?;
        if u64::from(group.intervals_start) != next_interval {
            return Err(mask_error(format!(
                "intervals_start {} must be {next_interval}",
                group.intervals_start
            )));
        }
        if u64::from(group.members_start) != next_member {
            return Err(mask_error(format!(
                "members_start {} must be {next_member}",
                group.members_start
            )));
        }
        if group.members_count == 0 {
            return Err(mask_error("a group has at least one member".into()));
        }
        next_interval = next_interval
            .checked_add(u64::from(group.intervals_count))
            .ok_or(Fpk3Error::Overflow { what: "intervals" })?;
        next_member = next_member
            .checked_add(u64::from(group.members_count))
            .ok_or(Fpk3Error::Overflow { what: "members" })?;
        let own_intervals = intervals
            .get(index(group.intervals_start)..)
            .and_then(|rest| rest.get(..index(group.intervals_count)))
            .ok_or_else(|| mask_error("intervals run past MASK_INTERVALS".into()))?;
        let mut previous_end: Option<u64> = None;
        for (start, len) in own_intervals {
            let end = u64::from(*start) + u64::from(*len);
            if *len == 0 {
                return Err(mask_error("an interval is empty".into()));
            }
            if end > u64::from(group.size) {
                return Err(mask_error(format!(
                    "interval [{start}, {end}) extends past size {}",
                    group.size
                )));
            }
            // Disjoint, non-adjacent, ascending: the next start is past the
            // previous end.
            if previous_end.is_some_and(|previous| u64::from(*start) <= previous) {
                return Err(mask_error(
                    "intervals are not ascending, disjoint and non-adjacent".into(),
                ));
            }
            previous_end = Some(end);
        }
        let key = (group.size, own_intervals.to_vec());
        if previous_key
            .as_ref()
            .is_some_and(|previous| *previous >= key)
        {
            return Err(not_sorted("MASK_GROUPS", row));
        }
        let own_members = members
            .get(index(group.members_start)..)
            .and_then(|rest| rest.get(..index(group.members_count)))
            .ok_or_else(|| mask_error("members run past MASK_MEMBERS".into()))?;
        // Bytes outside the mask; a sample has no more than these.
        let kept = u64::from(group.size)
            - own_intervals
                .iter()
                .map(|(_, len)| u64::from(*len))
                .sum::<u64>();
        let mut sample_of: HashMap<u32, [u8; 8]> = HashMap::new();
        let mut previous_member: Option<MemberRow> = None;
        for (offset, (sample, digest, implementation)) in own_members.iter().enumerate() {
            let member_row = u64::from(group.members_start).saturating_add(position(offset));
            let at = At {
                segment: "MASK_MEMBERS",
                row: member_row,
            };
            tracker.digest(at, "normalized_code_sha256", *digest, Nullable::No)?;
            check_range(
                "MASK_MEMBERS",
                member_row,
                "impl",
                *implementation,
                position(impls.len()),
                Nullable::No,
            )?;
            if previous_member
                .is_some_and(|previous| previous >= (*sample, *digest, *implementation))
            {
                return Err(Fpk3Error::NotSorted {
                    segment: "MASK_MEMBERS",
                    row: member_row,
                });
            }
            previous_member = Some((*sample, *digest, *implementation));
            let member_error = |detail: String| Fpk3Error::InvalidMask {
                segment: "MASK_MEMBERS",
                row: member_row,
                detail,
            };
            if !group.sampled && *sample != [0; 8] {
                return Err(member_error("a sample in a group without samples".into()));
            }
            if sample
                .iter()
                .zip(0_u64..)
                .any(|(byte, position)| *byte != 0 && position >= kept)
            {
                return Err(member_error(format!(
                    "the sample has more than the {kept} bytes outside the mask"
                )));
            }
            if *sample_of.entry(*digest).or_insert(*sample) != *sample {
                return Err(member_error(
                    "the same normalized code has two different samples".into(),
                ));
            }
            let owner = impls
                .get(index(*implementation))
                .ok_or_else(|| member_error("no such implementation".into()))?;
            if owner.mask_group != group_ix {
                return Err(member_error(format!(
                    "implementation {implementation} has mask_group {}, not {group_ix}",
                    owner.mask_group
                )));
            }
            if owner.normalized_code_sha256 != *digest {
                return Err(member_error(
                    "digest differs from the implementation's normalized_code_sha256".into(),
                ));
            }
            if owner.size != group.size {
                return Err(member_error(
                    "implementation size differs from the group size".into(),
                ));
            }
            let own_relocations = relocations
                .get(index(owner.relocs_start)..)
                .and_then(|rest| rest.get(..index(owner.relocs_count)))
                .unwrap_or(&[]);
            let mask = canonical_mask(
                own_relocations
                    .iter()
                    .map(|r| (u64::from(r.offset), u64::from(r.width))),
            );
            let group_mask: Vec<(u64, u64)> = own_intervals
                .iter()
                .map(|(start, len)| (u64::from(*start), u64::from(*len)))
                .collect();
            if mask != group_mask {
                return Err(member_error(
                    "the group's mask is not the canonical mask of the implementation's relocations"
                        .into(),
                ));
            }
            if let Some(count) = membership.get_mut(index(*implementation)) {
                *count = count.saturating_add(1);
            }
        }
        previous_key = Some(key);
        groups.push(group);
    }
    if next_interval != position(intervals.len()) || next_member != position(members.len()) {
        return Err(Fpk3Error::InvalidMask {
            segment: "MASK_GROUPS",
            row: position(groups.len()),
            detail: "groups do not cover MASK_INTERVALS and MASK_MEMBERS exactly".into(),
        });
    }
    for (row, (implementation, count)) in impls.iter().zip(&membership).enumerate() {
        let expected = u8::from(implementation.mask_group != NONE);
        if *count != expected {
            return Err(Fpk3Error::InvalidMask {
                segment: "FUNCTION_IMPLS",
                row: position(row),
                detail: format!("member of {count} groups, expected {expected}"),
            });
        }
    }
    Ok((groups, intervals, members))
}

/// Value-kind rules of section 11, and the indexes `Deep` can derive from
/// hot tables alone (`entity.kind`, `function.*`).
/// `TYPE_LAYOUTS`: one row per layout, in entity order, whose detail is a
/// canonical object of the fields that a layout query returns.
fn decode_type_layouts(
    container: &Container<'_>,
    tracker: &mut Tracker,
    strings: &[&str],
    entities: &[EntityRow],
) -> Result<Vec<TypeLayoutRow>> {
    let mut type_layouts: Vec<TypeLayoutRow> = Vec::new();
    // Many layouts share a detail, so each is parsed once.
    let mut parsed = vec![false; strings.len()];
    for (row, chunk) in rows(container, seg::TYPE_LAYOUTS, 32)?
        .into_iter()
        .enumerate()
    {
        let at = At::new("TYPE_LAYOUTS", row);
        let entry = TypeLayoutRow {
            entity: le_u32(chunk, 0),
            type_entity: le_u32(chunk, 4),
            detail: le_u32(chunk, 8),
            layout_sha256: le_u32(chunk, 12),
            structural_sha256: le_u32(chunk, 16),
        };
        reserved_zero(chunk.get(20..32).unwrap_or(&[]), "TYPE_LAYOUTS reserved")?;
        tracker.entity(at, "entity", entry.entity, Nullable::No)?;
        if type_layouts
            .last()
            .is_some_and(|previous| previous.entity >= entry.entity)
        {
            return Err(not_sorted("TYPE_LAYOUTS", row));
        }
        let owns_row = entities.get(index(entry.entity)).is_some_and(|entity| {
            entity.is_type_layout() && u32::try_from(row).ok() == Some(entity.typed_row)
        });
        if !owns_row {
            return Err(Fpk3Error::TypedRowMismatch {
                entity: u64::from(entry.entity),
                detail: format!(
                    "TYPE_LAYOUTS row {row} names this entity, which does not point back at it"
                ),
            });
        }
        tracker.entity(at, "type", entry.type_entity, Nullable::Yes)?;
        tracker.string(at, "detail", entry.detail, Nullable::No)?;
        tracker.digest(at, "layout_sha256", entry.layout_sha256, Nullable::Yes)?;
        tracker.digest(
            at,
            "structural_sha256",
            entry.structural_sha256,
            Nullable::Yes,
        )?;
        let first_use = parsed
            .get_mut(index(entry.detail))
            .is_some_and(|parsed| !std::mem::replace(parsed, true));
        if first_use {
            let text = strings.get(index(entry.detail)).copied().unwrap_or("");
            check_layout_detail(text).map_err(|detail| Fpk3Error::InvalidValue {
                segment: "TYPE_LAYOUTS",
                row: at.row,
                field: "detail",
                detail,
            })?;
        }
        type_layouts.push(entry);
    }
    // Every row belongs to the layout that points at it, so a layout without
    // a row of its own can only show in the count.
    let expected = entities
        .iter()
        .filter(|entity| entity.is_type_layout())
        .count();
    if type_layouts.len() != expected {
        return Err(layout(
            "TYPE_LAYOUTS",
            format!("{} rows for {expected} layouts", type_layouts.len()),
        ));
    }
    Ok(type_layouts)
}

fn check_layout_detail(text: &str) -> std::result::Result<(), String> {
    let value = parse_canonical_json(text.as_bytes()).map_err(|error| error.to_string())?;
    let object = value.as_object().ok_or("must be a JSON object")?;
    match object
        .keys()
        .find(|key| !spec::LAYOUT_DETAIL_FIELDS.contains(&key.as_str()))
    {
        Some(key) => Err(format!("has the unknown field {key:?}")),
        None => Ok(()),
    }
}

/// Indexes that the hot tables determine equal their derived entries; the
/// others name entities of the right kind.
fn check_index_semantics(
    decl: &IndexDecl,
    rows: &[(u32, u32)],
    entities: &[EntityRow],
    impls: &[ImplRow],
    type_layouts: &[TypeLayoutRow],
) -> Result<()> {
    let derived: Option<Vec<(u32, u32)>> = match decl.name.as_str() {
        spec::INDEX_ENTITY_KIND => Some(
            entities
                .iter()
                .enumerate()
                .map(|(row, entity)| {
                    (
                        (u32::from(entity.domain) << 8) | u32::from(entity.record_kind),
                        u32::try_from(row).unwrap_or(NONE),
                    )
                })
                .collect(),
        ),
        spec::INDEX_CODE_SHA256 => Some(
            impls
                .iter()
                .enumerate()
                .filter(|(_, implementation)| implementation.code_sha256 != NONE)
                .map(|(row, implementation)| {
                    (
                        implementation.code_sha256,
                        u32::try_from(row).unwrap_or(NONE),
                    )
                })
                .collect(),
        ),
        spec::INDEX_NORMALIZED_CODE_SHA256 => Some(
            impls
                .iter()
                .enumerate()
                .filter(|(_, implementation)| implementation.normalized_code_sha256 != NONE)
                .map(|(row, implementation)| {
                    (
                        implementation.normalized_code_sha256,
                        u32::try_from(row).unwrap_or(NONE),
                    )
                })
                .collect(),
        ),
        spec::INDEX_TYPE_LAYOUT_BY_TYPE => Some(
            type_layouts
                .iter()
                .filter(|row| row.type_entity != NONE)
                .map(|row| (row.type_entity, row.entity))
                .collect(),
        ),
        _ => None,
    };
    if let Some(mut derived) = derived {
        derived.sort_unstable();
        if derived.as_slice() != rows {
            return Err(Fpk3Error::InvalidIndex {
                index: decl.name.clone(),
                row: 0,
                detail: "entries differ from the entries derived from the hot tables".into(),
            });
        }
        return Ok(());
    }
    let required = match decl.name.as_str() {
        spec::INDEX_TYPE_NAME => Some((spec::DOMAIN_TYPE, spec::KIND_TYPE_STRUCTURAL)),
        spec::INDEX_SYMBOL_NAME => Some((spec::DOMAIN_SYMBOL, spec::KIND_SYMBOL_SYMBOL)),
        spec::INDEX_SEMANTIC_SYMBOL => Some((spec::DOMAIN_SEMANTIC, spec::KIND_SEMANTIC_RECORD)),
        _ => None,
    };
    if let Some((domain, kind)) = required {
        for (row, (_, value)) in rows.iter().enumerate() {
            let matches = entities
                .get(index(*value))
                .is_some_and(|entity| entity.domain == domain && entity.record_kind == kind);
            if !matches {
                return Err(Fpk3Error::InvalidIndex {
                    index: decl.name.clone(),
                    row: position(row),
                    detail: format!("value {value} is not a ({domain}, {kind}) entity"),
                });
            }
        }
    }
    Ok(())
}

/// Section 5.4: word 0 is the empty list; the referenced lists tile the pool
/// from word 1, grouped by item kind in layout order, ascending
/// lexicographically within a group, without duplicates.
fn check_list_layout(words: &[u32], lists: &BTreeMap<u32, ListKind>) -> Result<()> {
    let mut expected_start = 1_u64;
    let mut previous: Option<(ListKind, &[u32])> = None;
    for (start, kind) in lists {
        if u64::from(*start) != expected_start {
            return Err(Fpk3Error::InvalidListLayout {
                list: *start,
                detail: format!(
                    "lists must tile the pool: expected a list at word {expected_start}"
                ),
            });
        }
        let items = list_items(words, *start)?;
        if let Some((previous_kind, previous_items)) = previous {
            if previous_kind > *kind {
                return Err(Fpk3Error::InvalidListLayout {
                    list: *start,
                    detail: format!(
                        "a {} list follows a {} list; groups are out of order",
                        kind.name(),
                        previous_kind.name()
                    ),
                });
            }
            if previous_kind == *kind && previous_items >= items {
                return Err(Fpk3Error::InvalidListLayout {
                    list: *start,
                    detail: format!(
                        "{} lists are not in strictly ascending lexicographic order",
                        kind.name()
                    ),
                });
            }
        }
        expected_start = expected_start
            .checked_add(1)
            .and_then(|next| next.checked_add(position(items.len())))
            .ok_or(Fpk3Error::Overflow { what: "list" })?;
        previous = Some((*kind, items));
    }
    if expected_start != position(words.len()) {
        return Err(Fpk3Error::InvalidListLayout {
            list: u32::try_from(expected_start).unwrap_or(NONE),
            detail: format!(
                "words {expected_start}..{} are not referenced by any list field",
                words.len()
            ),
        });
    }
    Ok(())
}

fn check_all_referenced(tracker: &Tracker) -> Result<()> {
    for (segment, marks) in [
        ("STRINGS", &tracker.strings),
        ("DIGESTS", &tracker.digests),
        ("REFS", &tracker.refs),
        ("TARGETS", &tracker.targets),
        ("APPLICABILITY", &tracker.applicability),
        ("TRUST", &tracker.trust),
        ("TRUST_SCOPES", &tracker.scopes),
        ("CLAIMS", &tracker.claims),
    ] {
        if let Some(row) = marks.iter().position(|referenced| !referenced) {
            return Err(Fpk3Error::UnreferencedEntry {
                segment,
                row: position(row),
            });
        }
    }
    Ok(())
}
