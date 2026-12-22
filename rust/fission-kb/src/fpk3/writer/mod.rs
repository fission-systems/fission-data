//! FPK3 image writer (FPK3 spec; FKB-PERF-04).
//!
//! The writer compiles a verified canonical generation into one FPK3 image.
//! It shares no layout code with the `Deep` validator: both follow
//! `docs/FPK3_SPEC.md` independently, so a layout mistake in one is caught by
//! the other (spec section 15).

mod container;
mod project;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ops::Range;
use std::path::Path;

use serde_json::{json, Map, Value};

use crate::canonical::{canonical_json, sha256_hex};
use crate::generation::VerifiedGeneration;
pub use container::root_digest;
use container::{Segment, CODEC_ZLIB_BLOCKS, FLAG_COLD, FLAG_REQUIRED, SEGMENT_META};
use project::{
    parse_digest, ApplicabilitySrc, Digest, EntitySrc, ImplSrc, ScopeSrc, TargetSrc, DOMAINS,
    SHARINGS,
};

/// Writer name recorded in `META.writer`.
pub const WRITER_NAME: &str = "fission-kb/fpk3";
/// `miniz_oxide` version, pinned exactly in `Cargo.toml`; a test keeps them equal.
pub const COMPRESSOR_VERSION: &str = "0.9.1";

const NONE: u32 = u32::MAX;
const MAX_ITEM_BYTES: usize = 16 * 1024 * 1024;
const MAX_META_BYTES: usize = 1024 * 1024;
const ZLIB_LEVEL: u8 = 9;

const SEGMENT_STRINGS: u16 = 10;
const SEGMENT_DIGESTS: u16 = 11;
const SEGMENT_REFS: u16 = 12;
const SEGMENT_LISTS: u16 = 13;
const SEGMENT_TARGETS: u16 = 14;
const SEGMENT_DATASETS: u16 = 15;
const SEGMENT_DIGEST_INDEX: u16 = 16;
const SEGMENT_ENTITIES: u16 = 20;
const SEGMENT_APPLICABILITY: u16 = 21;
const SEGMENT_TRUST: u16 = 22;
const SEGMENT_TRUST_SCOPES: u16 = 23;
const SEGMENT_CLAIMS: u16 = 24;
const SEGMENT_FUNCTION_IMPLS: u16 = 30;
const SEGMENT_RELOCATIONS: u16 = 31;
const SEGMENT_MASK_GROUPS: u16 = 32;
const SEGMENT_MASK_MEMBERS: u16 = 33;
const SEGMENT_MASK_INTERVALS: u16 = 34;
const SEGMENT_TYPE_LAYOUTS: u16 = 35;
const SEGMENT_KEY_INDEX: u16 = 40;
const SEGMENT_PAYLOADS: u16 = 50;
const SEGMENT_ALIASES: u16 = 51;
const SEGMENT_COLD_RECORDS: u16 = 60;

/// Item kinds of `LISTS`, in layout order (spec section 5.4).
#[derive(Clone, Copy)]
enum ListKind {
    Str = 0,
    Ref = 1,
    Target = 2,
    Entity = 3,
    Dataset = 4,
    Applicability = 5,
    Scope = 6,
    Claim = 7,
}

/// Version 1 named indexes: `(name, key kind, value kind)` (section 11).
const INDEXES: &[(&str, &str, &str)] = &[
    ("entity.kind", "enum", "entity"),
    ("function.code_sha256", "digest", "impl_row"),
    ("function.normalized_code_sha256", "digest", "impl_row"),
    ("semantic.symbol", "str", "entity"),
    ("symbol.name", "str", "entity"),
    ("type.layout_by_type", "entity", "entity"),
    ("type.name", "str", "entity"),
];

/// Layout parameters. Output is byte-identical for equal parameters, input
/// and compressor version (spec section 16).
#[derive(Debug, Clone, Copy)]
pub struct WriterOptions {
    pub page_size: u32,
    /// Raw bytes a `PAYLOADS` block is filled up to.
    pub payload_block_target: u32,
    /// Raw bytes a `COLD_RECORDS` block is filled up to.
    pub cold_block_target: u32,
}

impl Default for WriterOptions {
    fn default() -> Self {
        Self {
            page_size: 16_384,
            payload_block_target: 16_384,
            cold_block_target: 65_536,
        }
    }
}

#[derive(Debug)]
pub enum WriteError {
    /// The generation failed to load or verify.
    Generation(crate::Error),
    /// The generation cannot be represented faithfully in FPK3.
    Invalid(String),
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Generation(error) => write!(f, "generation: {error}"),
            Self::Invalid(message) => write!(f, "invalid input for FPK3: {message}"),
        }
    }
}

impl std::error::Error for WriteError {}

impl From<crate::Error> for WriteError {
    fn from(error: crate::Error) -> Self {
        Self::Generation(error)
    }
}

/// A written image and its root digest.
pub struct WrittenImage {
    pub bytes: Vec<u8>,
    pub root_sha256: [u8; 32],
}

fn invalid(message: impl Into<String>) -> WriteError {
    WriteError::Invalid(message.into())
}

fn u32_len(len: usize, what: &str) -> Result<u32, WriteError> {
    u32::try_from(len).map_err(|_| invalid(format!("{what} exceeds the u32 index space")))
}

fn put(buffer: &mut Vec<u8>, words: &[u32]) {
    for word in words {
        buffer.extend_from_slice(&word.to_le_bytes());
    }
}

fn opt(id: Option<u32>) -> u32 {
    id.unwrap_or(NONE)
}

/// Order of ids by their split form, compared by value.
fn id_order(entity_id: &str) -> (&str, bool, Option<Digest>) {
    let (prefix, digest) = split_ref(entity_id);
    (prefix, digest.is_none(), digest)
}

/// Entities in `EntityIx` order (spec section 6.1): grouped by the symbol or
/// type they describe, so that a query finds its rows close together.
fn entity_order(sources: &[EntitySrc]) -> Vec<&EntitySrc> {
    let ids: BTreeSet<&str> = sources
        .iter()
        .map(|source| source.entity_id.as_str())
        .collect();
    let mut ordered: Vec<&EntitySrc> = sources.iter().collect();
    ordered.sort_by_cached_key(|source| {
        let anchor = source
            .anchor_refs
            .iter()
            .flatten()
            .find(|text| ids.contains(text.as_str()))
            .unwrap_or(&source.entity_id);
        (id_order(anchor), id_order(&source.entity_id))
    });
    ordered
}

/// Split an identifier into `(prefix, digest)` (spec section 5.3).
fn split_ref(text: &str) -> (&str, Option<Digest>) {
    if text.len() > 64 {
        let cut = text.len() - 64;
        if text.is_char_boundary(cut) {
            if let Some(digest) = parse_digest(&text[cut..]) {
                return (&text[..cut], Some(digest));
            }
        }
    }
    (text, None)
}

/// Offsets-prefixed pool used by `STRINGS` and `PAYLOADS`.
fn offset_pool<'a>(items: impl ExactSizeIterator<Item = &'a [u8]>) -> Vec<u8> {
    let count = items.len();
    let mut offsets = Vec::with_capacity(count + 1);
    let mut bytes = Vec::new();
    offsets.push(0_u64);
    for item in items {
        bytes.extend_from_slice(item);
        offsets.push(bytes.len() as u64);
    }
    let mut data = Vec::with_capacity(8 * (count + 2) + bytes.len());
    data.extend_from_slice(&(count as u64).to_le_bytes());
    for offset in offsets {
        data.extend_from_slice(&offset.to_le_bytes());
    }
    data.extend_from_slice(&bytes);
    data
}

/// `LISTS` builder. Groups are finalized in layout order, so a list's word
/// offset depends only on lists of earlier stages (spec section 5.4).
struct ListPool {
    words: Vec<u32>,
    pending: [BTreeSet<Vec<u32>>; 8],
    ids: [BTreeMap<Vec<u32>, u32>; 8],
    finalized: usize,
}

impl ListPool {
    fn new() -> Self {
        Self {
            words: vec![0],
            pending: Default::default(),
            ids: Default::default(),
            finalized: 0,
        }
    }

    fn add(&mut self, kind: ListKind, items: &[u32]) {
        debug_assert!(
            kind as usize >= self.finalized,
            "list group already finalized"
        );
        if !items.is_empty() {
            self.pending[kind as usize].insert(items.to_vec());
        }
    }

    fn finalize(&mut self, kind: ListKind) -> Result<(), WriteError> {
        let group = kind as usize;
        debug_assert_eq!(group, self.finalized, "list groups finalize in order");
        for items in std::mem::take(&mut self.pending[group]) {
            let offset = u32_len(self.words.len(), "LISTS")?;
            self.words.push(u32_len(items.len(), "list")?);
            self.words.extend_from_slice(&items);
            self.ids[group].insert(items, offset);
        }
        u32_len(self.words.len(), "LISTS")?;
        self.finalized = group + 1;
        Ok(())
    }

    fn id(&self, kind: ListKind, items: &[u32]) -> u32 {
        if items.is_empty() {
            return 0;
        }
        self.ids[kind as usize]
            .get(items)
            .copied()
            .expect("every list is registered before its group is finalized")
    }

    fn opt_id(&self, kind: ListKind, items: Option<&Vec<u32>>) -> u32 {
        items.map_or(NONE, |items| self.id(kind, items))
    }
}

/// Interned string, digest and reference pools (stage 1).
struct Pools {
    strings: BTreeMap<String, u32>,
    digests: BTreeMap<Digest, u32>,
    /// `DIGEST_INDEX` rows (spec section 5.5).
    digest_index: Vec<[u32; 2]>,
    refs: BTreeMap<String, u32>,
    ref_rows: Vec<[u32; 4]>,
    entities: BTreeMap<String, u32>,
}

impl Pools {
    fn str(&self, text: &str) -> u32 {
        self.strings[text]
    }

    fn opt_str(&self, text: Option<&String>) -> u32 {
        text.map_or(NONE, |text| self.str(text))
    }

    fn digest(&self, digest: &Digest) -> u32 {
        self.digests[digest]
    }

    fn opt_digest(&self, digest: Option<&Digest>) -> u32 {
        digest.map_or(NONE, |digest| self.digest(digest))
    }

    fn reference(&self, text: &str) -> u32 {
        self.refs[text]
    }

    fn opt_ref(&self, text: Option<&String>) -> u32 {
        text.map_or(NONE, |text| self.reference(text))
    }

    fn entity(&self, text: &str) -> Option<u32> {
        self.entities.get(text).copied()
    }

    fn strs(&self, items: &[String]) -> Vec<u32> {
        items.iter().map(|item| self.str(item)).collect()
    }

    fn refs(&self, items: &[String]) -> Vec<u32> {
        items.iter().map(|item| self.reference(item)).collect()
    }

    fn build_refs(&self, items: &[String], owner: &str) -> Result<Vec<u32>, WriteError> {
        items
            .iter()
            .map(|item| {
                self.entity(item).ok_or_else(|| {
                    invalid(format!(
                        "{owner}: build_ref {item} names no entity in the image"
                    ))
                })
            })
            .collect()
    }
}

/// Collects pool contents. Entities must be visited in `EntityIx` order,
/// because a digest belongs to the first entity that refers to it (spec
/// section 5.2).
#[derive(Default)]
struct Collector {
    strings: BTreeSet<String>,
    /// Each digest and its owner: an `EntityIx`, or `NONE`.
    digests: BTreeMap<Digest, u32>,
    /// Digests that a reader looks up by value.
    keys: BTreeSet<Digest>,
    refs: BTreeSet<String>,
    owner: u32,
}

impl Collector {
    fn string(&mut self, text: &str) {
        if !self.strings.contains(text) {
            self.strings.insert(text.to_owned());
        }
    }

    fn opt_string(&mut self, text: Option<&String>) {
        if let Some(text) = text {
            self.string(text);
        }
    }

    fn digest(&mut self, digest: Option<&Digest>) {
        if let Some(digest) = digest {
            self.digests.entry(*digest).or_insert(self.owner);
        }
    }

    fn key_digest(&mut self, digest: Option<&Digest>) {
        self.digest(digest);
        self.keys.extend(digest);
    }

    fn reference(&mut self, text: &str) {
        let (prefix, digest) = split_ref(text);
        self.string(prefix);
        self.key_digest(digest.as_ref());
        if !self.refs.contains(text) {
            self.refs.insert(text.to_owned());
        }
    }

    fn applicability(&mut self, source: &ApplicabilitySrc) {
        for text in source.languages.iter().chain(&source.conditions).flatten() {
            self.string(text);
        }
        for target in source.targets.iter().flatten() {
            for text in [
                &target.architecture,
                &target.os,
                &target.binary_format,
                &target.abi_ref,
                &target.data_model,
                &target.endianness,
            ] {
                self.string(text);
            }
        }
    }

    fn entity(&mut self, index: u32, entity: &EntitySrc) {
        self.owner = index;
        self.reference(&entity.entity_id);
        for text in [&entity.language, &entity.schema].into_iter().flatten() {
            self.string(text);
        }
        for text in [
            &entity.library_ref,
            &entity.record_id,
            &entity.definition_ref,
        ]
        .into_iter()
        .flatten()
        {
            self.reference(text);
        }
        for digest in [
            &entity.content_sha256,
            &entity.claim_sha256,
            &entity.record_sha256,
        ] {
            self.digest(digest.as_ref());
        }
        for text in entity.evidence_refs.iter().chain(&entity.attestation_refs) {
            self.reference(text);
        }
        for text in &entity.legacy_ids {
            self.string(text);
        }
        if let Some(applicability) = &entity.applicability {
            self.applicability(applicability);
        }
        for scope in entity.applicability_scopes.iter().flatten() {
            self.applicability(scope);
        }
        if let Some(trust) = &entity.trust {
            self.opt_string(trust.origin.as_ref());
            self.opt_string(trust.derivation.as_ref());
            for scope in &trust.scopes {
                self.opt_string(scope.verification.as_ref());
                self.opt_string(scope.consumer_policy.as_ref());
                self.applicability(&scope.applicability);
                for text in scope
                    .attestation_refs
                    .iter()
                    .chain(&scope.conflict_refs)
                    .flatten()
                {
                    self.reference(text);
                }
                self.digest(scope.scope_id.as_ref());
            }
        }
        for claim in &entity.claims {
            if let Some(record_id) = &claim.record_id {
                self.reference(record_id);
            }
            for text in claim.attestation_refs.iter().flatten() {
                self.reference(text);
            }
            self.digest(claim.claim_sha256.as_ref());
            self.digest(claim.record_sha256.as_ref());
        }
        if let Some(implementation) = &entity.implementation {
            self.key_digest(implementation.code_sha256.as_ref());
            self.key_digest(implementation.normalized_code_sha256.as_ref());
            for text in [
                &implementation.object,
                &implementation.binding,
                &implementation.source_file,
            ]
            .into_iter()
            .flatten()
            {
                self.string(text);
            }
        }
        if let Some(layout) = &entity.layout {
            self.string(&layout.detail);
            self.digest(layout.layout_sha256.as_ref());
            self.digest(layout.structural_sha256.as_ref());
        }
        for text in entity
            .type_names
            .iter()
            .chain(&entity.symbol_name)
            .chain(&entity.semantic_symbol)
            .chain(&entity.canonical_name)
            .chain(&entity.mangled)
            .chain(&entity.kind)
            .chain(&entity.qualified_name)
            .chain(&entity.names)
        {
            self.string(text);
        }
    }

    fn finish(self) -> Result<Pools, WriteError> {
        u32_len(self.strings.len(), "STRINGS")?;
        u32_len(self.digests.len(), "DIGESTS")?;
        u32_len(self.refs.len(), "REFS")?;
        let strings: BTreeMap<String, u32> = self
            .strings
            .into_iter()
            .enumerate()
            .map(|(index, text)| (text, index as u32))
            .collect();
        let owned: BTreeSet<(u32, Digest)> = self
            .digests
            .into_iter()
            .map(|(digest, owner)| (owner, digest))
            .collect();
        let digests: BTreeMap<Digest, u32> = owned
            .into_iter()
            .enumerate()
            .map(|(index, (_, digest))| (digest, index as u32))
            .collect();
        let digest_index = self
            .keys
            .iter()
            .map(|digest| {
                let head = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
                [head, digests[digest]]
            })
            .collect();
        let mut keyed: Vec<((u32, u32), String)> = self
            .refs
            .into_iter()
            .map(|text| {
                let (prefix, digest) = split_ref(&text);
                let key = (
                    strings[prefix],
                    digest.map_or(NONE, |digest| digests[&digest]),
                );
                (key, text)
            })
            .collect();
        keyed.sort();
        let refs = keyed
            .iter()
            .enumerate()
            .map(|(index, (_, text))| (text.clone(), index as u32))
            .collect();
        Ok(Pools {
            strings,
            digests,
            digest_index,
            refs,
            ref_rows: keyed
                .into_iter()
                .map(|((prefix, digest), _)| [prefix, digest, NONE, 0])
                .collect(),
            entities: BTreeMap::new(),
        })
    }
}

/// Stage-2 lists of an applicability object: languages, targets, build refs
/// and conditions, each `None` when its key is absent.
struct ApplicabilityLists([Option<Vec<u32>>; 4]);

const APPLICABILITY_KINDS: [ListKind; 4] = [
    ListKind::Str,
    ListKind::Target,
    ListKind::Entity,
    ListKind::Str,
];

/// A scope's `attestation_refs` and `conflict_refs` lists.
type ScopeRefLists = [Option<Vec<u32>>; 2];

/// Mask group key `(size, mask)` to its `(normalized DigestId, ImplRow)` members.
type MaskGroups = BTreeMap<(u32, Vec<(u32, u32)>), Vec<(u32, u32)>>;

/// Writer state from stage 2 on.
struct Builder<'a> {
    pools: Pools,
    targets: BTreeMap<TargetSrc, u32>,
    datasets: BTreeMap<String, u32>,
    lists: ListPool,
    entities: Vec<&'a EntitySrc>,
}

impl Builder<'_> {
    fn target_ids(&self, targets: &[TargetSrc]) -> Vec<u32> {
        targets.iter().map(|target| self.targets[target]).collect()
    }

    fn dataset(&self, dataset_id: &str, owner: &str) -> Result<u32, WriteError> {
        self.datasets
            .get(dataset_id)
            .copied()
            .ok_or_else(|| invalid(format!("{owner}: dataset {dataset_id} is not in DATASETS")))
    }

    fn applicability_lists(
        &self,
        source: &ApplicabilitySrc,
        owner: &str,
    ) -> Result<ApplicabilityLists, WriteError> {
        Ok(ApplicabilityLists([
            source
                .languages
                .as_deref()
                .map(|items| self.pools.strs(items)),
            source
                .targets
                .as_deref()
                .map(|items| self.target_ids(items)),
            source
                .build_refs
                .as_deref()
                .map(|items| self.pools.build_refs(items, owner))
                .transpose()?,
            source
                .conditions
                .as_deref()
                .map(|items| self.pools.strs(items)),
        ]))
    }

    fn register_applicability(&mut self, lists: &ApplicabilityLists) {
        for (kind, items) in APPLICABILITY_KINDS.iter().zip(&lists.0) {
            if let Some(items) = items {
                self.lists.add(*kind, items);
            }
        }
    }

    fn applicability_row(&self, lists: &ApplicabilityLists) -> [u32; 4] {
        let mut row = [NONE; 4];
        for ((slot, kind), items) in row.iter_mut().zip(APPLICABILITY_KINDS).zip(&lists.0) {
            *slot = self.lists.opt_id(kind, items.as_ref());
        }
        row
    }

    fn scope_lists(
        &self,
        scope: &ScopeSrc,
        owner: &str,
    ) -> Result<(ApplicabilityLists, ScopeRefLists), WriteError> {
        Ok((
            self.applicability_lists(&scope.applicability, owner)?,
            [
                scope
                    .attestation_refs
                    .as_deref()
                    .map(|items| self.pools.refs(items)),
                scope
                    .conflict_refs
                    .as_deref()
                    .map(|items| self.pools.refs(items)),
            ],
        ))
    }

    fn scope_row(&self, scope: &ScopeSrc, owner: &str) -> Result<[u32; 9], WriteError> {
        let (applicability, refs) = self.scope_lists(scope, owner)?;
        let applicability = self.applicability_row(&applicability);
        Ok([
            self.pools.opt_str(scope.verification.as_ref()),
            self.pools.opt_str(scope.consumer_policy.as_ref()),
            applicability[0],
            applicability[1],
            applicability[2],
            applicability[3],
            self.lists.opt_id(ListKind::Ref, refs[0].as_ref()),
            self.lists.opt_id(ListKind::Ref, refs[1].as_ref()),
            self.pools.opt_digest(scope.scope_id.as_ref()),
        ])
    }

    fn claim_row(&self, entity: &EntitySrc, index: usize) -> Result<[u32; 6], WriteError> {
        let claim = &entity.claims[index];
        let refs = claim
            .attestation_refs
            .as_deref()
            .map(|items| self.pools.refs(items));
        Ok([
            match &claim.dataset_id {
                Some(dataset_id) => self.dataset(dataset_id, &entity.entity_id)?,
                None => NONE,
            },
            self.pools.opt_ref(claim.record_id.as_ref()),
            self.pools.opt_digest(claim.claim_sha256.as_ref()),
            self.pools.opt_digest(claim.record_sha256.as_ref()),
            refs.as_ref()
                .map_or(0, |items| self.lists.id(ListKind::Ref, items)),
            u32::from(refs.is_some()),
        ])
    }
}

/// Intern rows: sorted, deduplicated, and indexed by position.
fn intern<R: Ord + Clone>(rows: impl IntoIterator<Item = R>) -> BTreeMap<R, u32> {
    rows.into_iter()
        .collect::<BTreeSet<R>>()
        .into_iter()
        .enumerate()
        .map(|(index, row)| (row, index as u32))
        .collect()
}

fn row_bytes<const N: usize>(rows: impl IntoIterator<Item = [u32; N]>, row_size: usize) -> Vec<u8> {
    let mut data = Vec::new();
    for row in rows {
        let start = data.len();
        put(&mut data, &row);
        data.resize(start + row_size, 0);
    }
    data
}

/// Calls `miniz_oxide` directly rather than through `flate2`, whose backend a
/// downstream crate can switch by enabling another `flate2` feature.
fn compress(raw: &[u8]) -> Vec<u8> {
    miniz_oxide::deflate::compress_to_vec_zlib(raw, ZLIB_LEVEL)
}

/// Greedy blocks of consecutive items: a block takes the next item while its
/// raw length, `header` included, stays within `target`. An item that does
/// not fit in an empty block gets one of its own.
fn block_ranges(costs: &[usize], header: usize, target: usize) -> Vec<Range<usize>> {
    let mut ranges: Vec<Range<usize>> = Vec::new();
    let mut raw_len = 0;
    for (index, cost) in costs.iter().enumerate() {
        match ranges.last_mut() {
            Some(range) if raw_len + cost <= target => {
                range.end = index + 1;
                raw_len += cost;
            }
            _ => {
                ranges.push(index..index + 1);
                raw_len = header + cost;
            }
        }
    }
    ranges
}

/// A block table followed by the compressed blocks (spec section 5.6).
fn compressed_blocks(
    ranges: &[Range<usize>],
    raw: impl Fn(&Range<usize>) -> Vec<u8>,
) -> Result<Vec<u8>, WriteError> {
    let mut table = Vec::new();
    let mut blocks = Vec::new();
    let base = 8 + 32 * ranges.len();
    table.extend_from_slice(&(ranges.len() as u64).to_le_bytes());
    for range in ranges {
        let raw = raw(range);
        if raw.len() > MAX_ITEM_BYTES {
            return Err(invalid("a compressed block exceeds 16 MiB"));
        }
        let stored = compress(&raw);
        table.extend_from_slice(&((base + blocks.len()) as u64).to_le_bytes());
        put(
            &mut table,
            &[
                u32_len(stored.len(), "compressed block")?,
                u32_len(raw.len(), "compressed block")?,
                u32_len(range.start, "ENTITIES")?,
                u32_len(range.len(), "ENTITIES")?,
            ],
        );
        table.extend_from_slice(&0_u64.to_le_bytes());
        blocks.extend_from_slice(&stored);
    }
    table.extend_from_slice(&blocks);
    Ok(table)
}

/// One raw `PAYLOADS` block: `u32` end offsets with a leading zero, then the
/// payload bytes (spec section 12).
fn payload_block(payloads: &[&[u8]]) -> Vec<u8> {
    let mut raw = Vec::new();
    let mut end = 0_u32;
    put(&mut raw, &[end]);
    for payload in payloads {
        // Checked against 16 MiB by the caller, so the sum of a block fits.
        end += payload.len() as u32;
        put(&mut raw, &[end]);
    }
    for payload in payloads {
        raw.extend_from_slice(payload);
    }
    raw
}

fn enums_value() -> Value {
    let mut domains = Map::new();
    let mut kinds = Map::new();
    for (domain, number, record_kinds) in DOMAINS {
        domains.insert((*domain).into(), json!(number));
        let table: Map<String, Value> = record_kinds
            .iter()
            .map(|(kind, number)| ((*kind).into(), json!(number)))
            .collect();
        kinds.insert((*domain).into(), Value::Object(table));
    }
    let sharing: Map<String, Value> = SHARINGS
        .iter()
        .map(|(name, number)| ((*name).into(), json!(number)))
        .collect();
    json!({"domain": domains, "record_kind": kinds, "sharing": sharing})
}

/// Read `generation-entities.jsonl` and map each entity id to its exact line,
/// newline included.
fn entity_lines(
    directory: &Path,
    generation: &crate::generation::GenerationReader,
) -> Result<BTreeMap<String, Vec<u8>>, WriteError> {
    let info = &generation.manifest().files.entities;
    let bytes = std::fs::read(directory.join(&info.path)).map_err(crate::Error::from)?;
    if sha256_hex(&bytes) != info.sha256 {
        return Err(invalid("entity file changed while the image was written"));
    }
    let mut lines = BTreeMap::new();
    for line in bytes.split_inclusive(|byte| *byte == b'\n') {
        if line == b"\n" {
            continue;
        }
        let body = line.strip_suffix(b"\n").unwrap_or(line);
        let value: Value = serde_json::from_slice(body).map_err(crate::Error::from)?;
        let entity_id = value
            .get("entity_id")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("entity line without entity_id"))?;
        let mut owned = body.to_vec();
        owned.push(b'\n');
        lines.insert(entity_id.to_owned(), owned);
    }
    Ok(lines)
}

/// Compile the generation in `directory` into an FPK3 image.
///
/// The generation is loaded with [`VerifiedGeneration::load`], so the
/// cross-shard checks of spec section 15 step 4 run here, once.
pub fn write_generation(
    directory: &Path,
    options: &WriterOptions,
) -> Result<WrittenImage, WriteError> {
    if !options.page_size.is_power_of_two() || !(4096..=1_048_576).contains(&options.page_size) {
        return Err(invalid(
            "page_size must be a power of two from 4096 to 1048576",
        ));
    }
    for (name, target) in [
        ("payload_block_target", options.payload_block_target),
        ("cold_block_target", options.cold_block_target),
    ] {
        if target == 0 || target as usize > MAX_ITEM_BYTES {
            return Err(invalid(format!("{name} must be 1 byte to 16 MiB")));
        }
    }
    let verified = VerifiedGeneration::load(directory)?;
    let generation = verified.generation();
    let manifest = generation.manifest();
    let lines = entity_lines(directory, generation)?;

    let sources: Vec<EntitySrc> = generation
        .entities()
        .map(|(_, record)| project::entity(record))
        .collect::<Result<_, _>>()?;
    if lines.len() != sources.len() {
        return Err(invalid(
            "entity file and generation disagree on entity count",
        ));
    }

    // Stage 1: strings, digests, references, entities, targets, datasets.
    let ordered = entity_order(&sources);
    u32_len(ordered.len(), "ENTITIES")?;
    let mut collector = Collector::default();
    for (index, source) in ordered.iter().enumerate() {
        collector.entity(index as u32, source);
    }
    // What follows belongs to no entity.
    collector.owner = NONE;
    // Locators come from the manifest JSON itself, so keys the typed manifest
    // does not model are kept.
    let manifest_bytes =
        std::fs::read(directory.join("generation.json")).map_err(crate::Error::from)?;
    if sha256_hex(&manifest_bytes) != generation.manifest_sha256() {
        return Err(invalid(
            "generation.json changed while the image was written",
        ));
    }
    let manifest_value: Value =
        serde_json::from_slice(&manifest_bytes).map_err(crate::Error::from)?;
    let locators: BTreeMap<&str, &Value> = manifest_value["shards"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|shard| Some((shard["dataset_id"].as_str()?, &shard["locator"])))
        .collect();
    let mut shards: Vec<_> = manifest.shards.iter().collect();
    shards.sort_by(|left, right| left.dataset_id.cmp(&right.dataset_id));
    let mut dataset_rows = Vec::with_capacity(shards.len());
    for shard in &shards {
        let locator = locators
            .get(shard.dataset_id.as_str())
            .ok_or_else(|| invalid(format!("shard {} has no locator", shard.dataset_id)))?;
        let locator = canonical_json(locator).map_err(crate::Error::from)?;
        let digest = parse_digest(&shard.manifest_sha256)
            .ok_or_else(|| invalid(format!("shard {} manifest digest", shard.dataset_id)))?;
        collector.string(&shard.dataset_id);
        collector.string(&locator);
        collector.digest(Some(&digest));
        dataset_rows.push((shard.dataset_id.clone(), digest, locator));
    }
    for ((dataset_id, legacy_id), _) in generation.aliases() {
        collector.string(dataset_id);
        collector.string(legacy_id);
    }
    for (name, _, _) in INDEXES {
        collector.string(name);
    }
    let mut pools = collector.finish()?;

    for (index, source) in ordered.iter().enumerate() {
        let row = pools.reference(&source.entity_id);
        pools.ref_rows[row as usize][2] = index as u32;
        pools
            .entities
            .insert(source.entity_id.clone(), index as u32);
    }
    if pools.entities.len() != sources.len() {
        return Err(invalid("entity ids are not unique"));
    }

    let mut all_targets = BTreeSet::new();
    let mut visit_targets = |source: &ApplicabilitySrc| {
        for target in source.targets.iter().flatten() {
            all_targets.insert(target.clone());
        }
    };
    for source in &sources {
        source.applicability.iter().for_each(&mut visit_targets);
        source
            .applicability_scopes
            .iter()
            .flatten()
            .for_each(&mut visit_targets);
        for scope in source.trust.iter().flat_map(|trust| &trust.scopes) {
            visit_targets(&scope.applicability);
        }
    }
    let target_rows = intern(all_targets.iter().map(|target| {
        [
            pools.str(&target.architecture),
            pools.str(&target.os),
            pools.str(&target.binary_format),
            pools.str(&target.abi_ref),
            pools.str(&target.data_model),
            pools.str(&target.endianness),
            target.pointer_width,
            0,
        ]
    }));
    let targets: BTreeMap<TargetSrc, u32> = all_targets
        .into_iter()
        .map(|target| {
            let row = [
                pools.str(&target.architecture),
                pools.str(&target.os),
                pools.str(&target.binary_format),
                pools.str(&target.abi_ref),
                pools.str(&target.data_model),
                pools.str(&target.endianness),
                target.pointer_width,
                0,
            ];
            let ix = target_rows[&row];
            (target, ix)
        })
        .collect();
    let datasets: BTreeMap<String, u32> = dataset_rows
        .iter()
        .enumerate()
        .map(|(index, (dataset_id, _, _))| (dataset_id.clone(), index as u32))
        .collect();

    let mut builder = Builder {
        pools,
        targets,
        datasets,
        lists: ListPool::new(),
        entities: ordered,
    };

    // Stage 2: lists of strings, references, targets, entities, datasets.
    let entities = builder.entities.clone();
    for entity in &entities {
        let owner = entity.entity_id.as_str();
        let mut stage2: Vec<(ListKind, Vec<u32>)> = vec![
            (ListKind::Ref, builder.pools.refs(&entity.evidence_refs)),
            (ListKind::Ref, builder.pools.refs(&entity.attestation_refs)),
            (ListKind::Str, builder.pools.strs(&entity.legacy_ids)),
            (ListKind::Str, builder.pools.strs(&entity.names)),
        ];
        let dataset_ids = entity
            .dataset_ids
            .iter()
            .map(|dataset_id| builder.dataset(dataset_id, owner))
            .collect::<Result<Vec<_>, _>>()?;
        stage2.push((ListKind::Dataset, dataset_ids));
        for claim in &entity.claims {
            if let Some(refs) = &claim.attestation_refs {
                stage2.push((ListKind::Ref, builder.pools.refs(refs)));
            }
        }
        for (kind, items) in &stage2 {
            builder.lists.add(*kind, items);
        }
        let mut applicability = Vec::new();
        for source in entity
            .applicability
            .iter()
            .chain(entity.applicability_scopes.iter().flatten())
        {
            applicability.push(builder.applicability_lists(source, owner)?);
        }
        for scope in entity.trust.iter().flat_map(|trust| &trust.scopes) {
            let (lists, refs) = builder.scope_lists(scope, owner)?;
            applicability.push(lists);
            for items in refs.iter().flatten() {
                builder.lists.add(ListKind::Ref, items);
            }
        }
        for lists in &applicability {
            builder.register_applicability(lists);
        }
    }
    for kind in [
        ListKind::Str,
        ListKind::Ref,
        ListKind::Target,
        ListKind::Entity,
        ListKind::Dataset,
    ] {
        builder.lists.finalize(kind)?;
    }

    // Stage 3: applicability rows, then lists of them.
    let mut applicability_rows = BTreeSet::new();
    for entity in &entities {
        for source in entity
            .applicability
            .iter()
            .chain(entity.applicability_scopes.iter().flatten())
        {
            let lists = builder.applicability_lists(source, &entity.entity_id)?;
            applicability_rows.insert(builder.applicability_row(&lists));
        }
    }
    let applicability_index = intern(applicability_rows);
    let applicability_ix = |builder: &Builder, source: &ApplicabilitySrc, owner: &str| {
        builder
            .applicability_lists(source, owner)
            .map(|lists| applicability_index[&builder.applicability_row(&lists)])
    };
    let mut scope_lists_of = BTreeMap::new();
    for entity in &entities {
        if let Some(scopes) = &entity.applicability_scopes {
            let items = scopes
                .iter()
                .map(|scope| applicability_ix(&builder, scope, &entity.entity_id))
                .collect::<Result<Vec<_>, _>>()?;
            builder.lists.add(ListKind::Applicability, &items);
            scope_lists_of.insert(entity.entity_id.as_str(), items);
        }
    }
    builder.lists.finalize(ListKind::Applicability)?;

    // Stage 4: trust scopes, lists of scopes, trust rows.
    let mut scope_rows = BTreeSet::new();
    for entity in &entities {
        for scope in entity.trust.iter().flat_map(|trust| &trust.scopes) {
            scope_rows.insert(builder.scope_row(scope, &entity.entity_id)?);
        }
    }
    let scope_index = intern(scope_rows);
    let mut trust_scope_lists = BTreeMap::new();
    for entity in &entities {
        if let Some(trust) = &entity.trust {
            let items = trust
                .scopes
                .iter()
                .map(|scope| {
                    builder
                        .scope_row(scope, &entity.entity_id)
                        .map(|row| scope_index[&row])
                })
                .collect::<Result<Vec<_>, _>>()?;
            builder.lists.add(ListKind::Scope, &items);
            trust_scope_lists.insert(entity.entity_id.as_str(), items);
        }
    }
    builder.lists.finalize(ListKind::Scope)?;
    let trust_row = |builder: &Builder, entity: &EntitySrc| {
        entity.trust.as_ref().map(|trust| {
            [
                builder.pools.opt_str(trust.origin.as_ref()),
                builder.pools.opt_str(trust.derivation.as_ref()),
                builder.lists.id(
                    ListKind::Scope,
                    &trust_scope_lists[entity.entity_id.as_str()],
                ),
                0,
            ]
        })
    };
    let trust_index = intern(
        entities
            .iter()
            .filter_map(|entity| trust_row(&builder, entity)),
    );

    // Stage 5: claims, then lists of claims.
    let mut claim_rows = BTreeSet::new();
    for entity in &entities {
        for index in 0..entity.claims.len() {
            claim_rows.insert(builder.claim_row(entity, index)?);
        }
    }
    let claim_index = intern(claim_rows);
    let mut claim_lists = Vec::with_capacity(entities.len());
    for entity in &entities {
        let items = (0..entity.claims.len())
            .map(|index| {
                builder
                    .claim_row(entity, index)
                    .map(|row| claim_index[&row])
            })
            .collect::<Result<Vec<_>, _>>()?;
        builder.lists.add(ListKind::Claim, &items);
        claim_lists.push(items);
    }
    builder.lists.finalize(ListKind::Claim)?;

    // Function implementations, relocations and mask groups.
    let mut impl_rows: Vec<[u32; 16]> = Vec::new();
    let mut relocation_rows: Vec<[u32; 2]> = Vec::new();
    let mut groups = MaskGroups::new();
    let mut typed_row_of = vec![NONE; entities.len()];
    for (entity_ix, entity) in entities.iter().enumerate() {
        let Some(implementation) = &entity.implementation else {
            continue;
        };
        let row = u32_len(impl_rows.len(), "FUNCTION_IMPLS")?;
        typed_row_of[entity_ix] = row;
        let ImplSrc {
            size,
            instance_ref,
            symbol_ref,
            build_ref,
            code_sha256,
            normalized_code_sha256,
            object,
            binding,
            address,
            source_file,
            source_line,
            relocations,
            mask,
        } = implementation;
        if let (Some(mask), Some(normalized)) = (mask, normalized_code_sha256) {
            groups
                .entry((*size, mask.clone()))
                .or_default()
                .push((builder.pools.digest(normalized), row));
        }
        let pools = &builder.pools;
        let entity_ref =
            |text: &Option<String>| text.as_deref().and_then(|text| pools.entity(text));
        impl_rows.push([
            entity_ix as u32,
            opt(entity_ref(instance_ref)),
            opt(entity_ref(symbol_ref)),
            opt(entity_ref(build_ref)),
            *size,
            pools.opt_digest(code_sha256.as_ref()),
            pools.opt_digest(normalized_code_sha256.as_ref()),
            u32_len(relocation_rows.len(), "RELOCATIONS")?,
            u32_len(relocations.len(), "RELOCATIONS")?,
            NONE, // mask group, filled in below
            pools.opt_str(object.as_ref()),
            pools.opt_str(binding.as_ref()),
            *address as u32,
            (*address >> 32) as u32,
            pools.opt_str(source_file.as_ref()),
            *source_line,
        ]);
        for relocation in relocations {
            relocation_rows.push([
                relocation.offset,
                u32::from(relocation.width) | (u32::from(relocation.kind) << 16),
            ]);
        }
    }
    u32_len(relocation_rows.len(), "RELOCATIONS")?;
    let mut group_rows = Vec::new();
    let mut interval_rows = Vec::new();
    let mut member_rows = Vec::new();
    for (group_ix, ((size, mask), mut members)) in groups.into_iter().enumerate() {
        members.sort_unstable();
        group_rows.push([
            size,
            u32_len(interval_rows.len(), "MASK_INTERVALS")?,
            u32_len(mask.len(), "MASK_INTERVALS")?,
            u32_len(member_rows.len(), "MASK_MEMBERS")?,
            u32_len(members.len(), "MASK_MEMBERS")?,
        ]);
        for (start, len) in mask {
            interval_rows.push([start, len]);
        }
        for (digest, row) in members {
            impl_rows[row as usize][9] = group_ix as u32;
            member_rows.push([digest, row]);
        }
    }

    // Type layouts.
    let mut layout_rows: Vec<[u32; 5]> = Vec::new();
    for (entity_ix, entity) in entities.iter().enumerate() {
        let Some(layout) = &entity.layout else {
            continue;
        };
        typed_row_of[entity_ix] = u32_len(layout_rows.len(), "TYPE_LAYOUTS")?;
        let pools = &builder.pools;
        let type_ref = layout.type_ref.as_deref();
        layout_rows.push([
            entity_ix as u32,
            opt(type_ref.and_then(|text| pools.entity(text))),
            pools.str(&layout.detail),
            pools.opt_digest(layout.layout_sha256.as_ref()),
            pools.opt_digest(layout.structural_sha256.as_ref()),
        ]);
    }

    // Payload blocks. Each entity records the block that holds its payload.
    if let Some(entity) = entities
        .iter()
        .find(|entity| entity.payload_jcs.len() > MAX_ITEM_BYTES)
    {
        return Err(invalid(format!(
            "{}: payload exceeds 16 MiB",
            entity.entity_id
        )));
    }
    let payload_costs: Vec<usize> = entities
        .iter()
        .map(|entity| 4 + entity.payload_jcs.len())
        .collect();
    let payload_ranges = block_ranges(&payload_costs, 4, options.payload_block_target as usize);
    let payloads = compressed_blocks(&payload_ranges, |range| {
        let items: Vec<&[u8]> = entities[range.clone()]
            .iter()
            .map(|entity| entity.payload_jcs.as_slice())
            .collect();
        payload_block(&items)
    })?;
    let mut payload_block_of = vec![NONE; entities.len()];
    for (block, range) in payload_ranges.iter().enumerate() {
        for entity in range.clone() {
            if !entities[entity].payload_jcs.is_empty() {
                payload_block_of[entity] = block as u32;
            }
        }
    }

    // Entities.
    let mut entity_rows: Vec<[u32; 26]> = Vec::with_capacity(entities.len());
    for (entity_ix, entity) in entities.iter().enumerate() {
        let pools = &builder.pools;
        let lists = &builder.lists;
        let owner = entity.entity_id.as_str();
        let dataset_ids = entity
            .dataset_ids
            .iter()
            .map(|dataset_id| builder.dataset(dataset_id, owner))
            .collect::<Result<Vec<_>, _>>()?;
        let flags = u32::from(entity.applicability_scopes.is_some());
        entity_rows.push([
            pools.reference(owner),
            u32::from(entity.domain)
                | (u32::from(entity.record_kind) << 8)
                | (u32::from(entity.sharing) << 16)
                | (flags << 24),
            pools.opt_str(entity.language.as_ref()),
            pools.opt_ref(entity.library_ref.as_ref()),
            match &entity.applicability {
                Some(source) => applicability_ix(&builder, source, owner)?,
                None => NONE,
            },
            scope_lists_of
                .get(owner)
                .map_or(0, |items| lists.id(ListKind::Applicability, items)),
            trust_row(&builder, entity).map_or(NONE, |row| trust_index[&row]),
            lists.id(ListKind::Dataset, &dataset_ids),
            pools.opt_digest(entity.content_sha256.as_ref()),
            pools.opt_digest(entity.claim_sha256.as_ref()),
            pools.opt_digest(entity.record_sha256.as_ref()),
            lists.id(ListKind::Ref, &pools.refs(&entity.evidence_refs)),
            lists.id(ListKind::Ref, &pools.refs(&entity.attestation_refs)),
            lists.id(ListKind::Str, &pools.strs(&entity.legacy_ids)),
            typed_row_of[entity_ix],
            pools.opt_str(entity.schema.as_ref()),
            pools.opt_ref(entity.record_id.as_ref()),
            match &entity.dataset_id {
                Some(dataset_id) => builder.dataset(dataset_id, owner)?,
                None => NONE,
            },
            lists.id(ListKind::Claim, &claim_lists[entity_ix]),
            pools.opt_str(entity.canonical_name.as_ref()),
            pools.opt_str(entity.mangled.as_ref()),
            pools.opt_ref(entity.definition_ref.as_ref()),
            pools.opt_str(entity.kind.as_ref()),
            payload_block_of[entity_ix],
            pools.opt_str(entity.qualified_name.as_ref()),
            lists.id(ListKind::Str, &pools.strs(&entity.names)),
        ]);
    }

    // Named indexes.
    let mut indexes: BTreeMap<&str, BTreeSet<(u32, u32)>> = INDEXES
        .iter()
        .map(|(name, _, _)| (*name, BTreeSet::new()))
        .collect();
    for (row, implementation) in impl_rows.iter().enumerate() {
        let row = row as u32;
        if implementation[5] != NONE {
            indexes
                .get_mut("function.code_sha256")
                .expect("declared")
                .insert((implementation[5], row));
        }
        if implementation[6] != NONE {
            indexes
                .get_mut("function.normalized_code_sha256")
                .expect("declared")
                .insert((implementation[6], row));
        }
    }
    for (entity_ix, entity) in entities.iter().enumerate() {
        let entity_ix = entity_ix as u32;
        let pools = &builder.pools;
        let mut add = |name: &str, key: u32| {
            indexes
                .get_mut(name)
                .expect("declared")
                .insert((key, entity_ix));
        };
        add(
            "entity.kind",
            (u32::from(entity.domain) << 8) | u32::from(entity.record_kind),
        );
        for name in &entity.type_names {
            add("type.name", pools.str(name));
        }
        if let Some(name) = &entity.symbol_name {
            add("symbol.name", pools.str(name));
        }
        if let Some(symbol) = &entity.semantic_symbol {
            add("semantic.symbol", pools.str(symbol));
        }
    }

    for [entity, type_ix, ..] in &layout_rows {
        if *type_ix != NONE {
            indexes
                .get_mut("type.layout_by_type")
                .expect("declared")
                .insert((*type_ix, *entity));
        }
    }

    // Aliases and cold records.
    let alias_rows: BTreeSet<[u32; 4]> = generation
        .aliases()
        .map(|((dataset_id, legacy_id), target)| {
            builder.dataset(dataset_id, legacy_id)?;
            builder
                .pools
                .entity(target)
                .map(|entity| {
                    [
                        builder.pools.str(dataset_id),
                        builder.pools.str(legacy_id),
                        entity,
                        0,
                    ]
                })
                .ok_or_else(|| invalid(format!("alias target {target} is not an entity")))
        })
        .collect::<Result<_, _>>()?;
    let cold_lines: Vec<&[u8]> = entities
        .iter()
        .map(|entity| lines[&entity.entity_id].as_slice())
        .collect();
    let cold_costs: Vec<usize> = cold_lines.iter().map(|line| line.len()).collect();
    let cold_ranges = block_ranges(&cold_costs, 0, options.cold_block_target as usize);
    let cold = compressed_blocks(&cold_ranges, |range| cold_lines[range.clone()].concat())?;

    // Pools as bytes.
    let pools = &builder.pools;
    let mut strings: Vec<(&String, u32)> =
        pools.strings.iter().map(|(text, ix)| (text, *ix)).collect();
    strings.sort_by_key(|(_, ix)| *ix);
    if strings.iter().any(|(text, _)| text.len() > MAX_ITEM_BYTES) {
        return Err(invalid("a string exceeds 16 MiB"));
    }
    let strings_data = offset_pool(strings.iter().map(|(text, _)| text.as_bytes()));
    let mut digests: Vec<(&Digest, u32)> = pools
        .digests
        .iter()
        .map(|(digest, ix)| (digest, *ix))
        .collect();
    digests.sort_by_key(|(_, ix)| *ix);
    let digests_data: Vec<u8> = digests
        .iter()
        .flat_map(|(digest, _)| digest.iter().copied())
        .collect();
    let mut lists_data = Vec::with_capacity(builder.lists.words.len() * 4);
    put(&mut lists_data, &builder.lists.words);

    let mut segments = vec![
        Segment::raw(SEGMENT_STRINGS, strings_data),
        Segment::rows(SEGMENT_DIGESTS, 32, digests_data),
        Segment::rows(
            SEGMENT_REFS,
            16,
            row_bytes(pools.ref_rows.iter().copied(), 16),
        ),
        Segment::raw(SEGMENT_LISTS, lists_data),
        Segment::rows(
            SEGMENT_TARGETS,
            32,
            row_bytes(target_rows.keys().copied(), 32),
        ),
        Segment::rows(
            SEGMENT_DATASETS,
            16,
            row_bytes(
                dataset_rows.iter().map(|(dataset_id, digest, locator)| {
                    [
                        pools.str(dataset_id),
                        pools.digest(digest),
                        pools.str(locator),
                        0,
                    ]
                }),
                16,
            ),
        ),
        Segment::rows(
            SEGMENT_DIGEST_INDEX,
            8,
            row_bytes(pools.digest_index.iter().copied(), 8),
        ),
        Segment::rows(SEGMENT_ENTITIES, 128, entity_rows_bytes(&entity_rows)),
        Segment::rows(
            SEGMENT_APPLICABILITY,
            16,
            row_bytes(applicability_index.keys().copied(), 16),
        ),
        Segment::rows(
            SEGMENT_TRUST,
            16,
            row_bytes(trust_index.keys().copied(), 16),
        ),
        Segment::rows(
            SEGMENT_TRUST_SCOPES,
            64,
            row_bytes(scope_index.keys().copied(), 64),
        ),
        Segment::rows(
            SEGMENT_CLAIMS,
            32,
            row_bytes(claim_index.keys().copied(), 32),
        ),
        Segment::rows(
            SEGMENT_FUNCTION_IMPLS,
            64,
            row_bytes(impl_rows.iter().copied(), 64),
        ),
        Segment::rows(
            SEGMENT_RELOCATIONS,
            8,
            row_bytes(relocation_rows.iter().copied(), 8),
        ),
        Segment::rows(
            SEGMENT_MASK_GROUPS,
            32,
            row_bytes(group_rows.iter().copied(), 32),
        ),
        Segment::rows(
            SEGMENT_MASK_MEMBERS,
            8,
            row_bytes(member_rows.iter().copied(), 8),
        ),
        Segment::rows(
            SEGMENT_MASK_INTERVALS,
            8,
            row_bytes(interval_rows.iter().copied(), 8),
        ),
        Segment::rows(
            SEGMENT_TYPE_LAYOUTS,
            32,
            row_bytes(layout_rows.iter().copied(), 32),
        ),
        Segment {
            codec: CODEC_ZLIB_BLOCKS,
            ..Segment::raw(SEGMENT_PAYLOADS, payloads)
        },
        Segment::rows(
            SEGMENT_ALIASES,
            16,
            row_bytes(alias_rows.iter().copied(), 16),
        ),
        Segment {
            codec: CODEC_ZLIB_BLOCKS,
            flags: FLAG_REQUIRED | FLAG_COLD,
            ..Segment::raw(SEGMENT_COLD_RECORDS, cold)
        },
    ];
    for (name, entries) in &indexes {
        let mut segment = Segment::rows(
            SEGMENT_KEY_INDEX,
            8,
            row_bytes(entries.iter().map(|(key, value)| [*key, *value]), 8),
        );
        segment.name = Some(pools.str(name));
        segments.push(segment);
    }

    let mut shard_sources: Vec<Value> = dataset_rows
        .iter()
        .zip(&shards)
        .map(|((dataset_id, _, _), shard)| json!({"dataset_id": dataset_id, "manifest_sha256": shard.manifest_sha256}))
        .collect();
    shard_sources.sort_by(|left, right| {
        left["dataset_id"]
            .as_str()
            .cmp(&right["dataset_id"].as_str())
    });
    let meta = json!({
        "schema": "fission-kb/fpk3-meta/1",
        "generation_id": manifest.generation_id,
        "source": {
            "generation_manifest_sha256": generation.manifest_sha256(),
            "entity_index_sha256": manifest.entity_index_sha256,
            "alias_index_sha256": manifest.alias_index_sha256,
            "shards": shard_sources,
        },
        "enums": enums_value(),
        // Index segments sort by name StrId, which is name order.
        "indexes": INDEXES.iter().map(|(name, key, value)| json!({"name": name, "key": key, "value": value})).collect::<Vec<_>>(),
        "writer": {
            "name": WRITER_NAME,
            "version": env!("CARGO_PKG_VERSION"),
            "compressor": {"name": "miniz_oxide", "version": COMPRESSOR_VERSION, "level": ZLIB_LEVEL, "strategy": "default"},
            "page_size": options.page_size,
            "payload_block_target": options.payload_block_target,
            "cold_block_target": options.cold_block_target,
        },
        "counts": {
            "entities": entities.len(),
            "strings": pools.strings.len(),
            "digests": pools.digests.len(),
            "digest_index": pools.digest_index.len(),
            "refs": pools.ref_rows.len(),
            "targets": target_rows.len(),
            "datasets": dataset_rows.len(),
            "applicability": applicability_index.len(),
            "trust": trust_index.len(),
            "trust_scopes": scope_index.len(),
            "claims": claim_index.len(),
            "function_impls": impl_rows.len(),
            "relocations": relocation_rows.len(),
            "mask_groups": group_rows.len(),
            "type_layouts": layout_rows.len(),
            "aliases": alias_rows.len(),
            "payload_blocks": payload_ranges.len(),
            "cold_blocks": cold_ranges.len(),
        },
    });
    let meta_bytes = canonical_json(&meta)
        .map_err(crate::Error::from)?
        .into_bytes();
    if meta_bytes.len() > MAX_META_BYTES {
        return Err(invalid("META exceeds 1 MiB"));
    }
    segments.push(Segment::raw(SEGMENT_META, meta_bytes));

    let bytes = container::assemble(segments, options.page_size, entities.len() as u64)?;
    let root_sha256 = root_digest(&bytes);
    Ok(WrittenImage { bytes, root_sha256 })
}

/// `ENTITIES` rows: the packed `u32` words, with byte fields at offset 4.
fn entity_rows_bytes(rows: &[[u32; 26]]) -> Vec<u8> {
    let mut data = Vec::with_capacity(rows.len() * 128);
    for row in rows {
        let start = data.len();
        put(&mut data, row);
        data.resize(start + 128, 0);
    }
    data
}
