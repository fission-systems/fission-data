//! The FPK3 backend of [`KnowledgeResolver`](super::KnowledgeResolver).
//!
//! Candidate entities come from `KEY_INDEX`, `FUNCTION_IMPLS` and the mask
//! groups. An entity is a [`RowEntity`], which reads the hot columns a query
//! asks for (spec section 14).
//!
//! Every list returned here is sorted by entity id text, which is the order
//! the JSONL backend iterates in. `EntityIx` order groups entities by the
//! symbol or type they describe, so the ids are sorted after they are read.

use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, PoisonError, RwLock};

use serde::Deserialize;
use serde_json::Value;

use crate::byte_identification::masked_bytes;
use crate::canonical::parse_strict_json;
use crate::error::{Error, Result};
use crate::fpk3::deep::container::sha256;
use crate::fpk3::deep::{spec, Fpk3Error};
use crate::fpk3::reader::{parse_digest_hex, present, EntityRow, Fpk3Reader};
use crate::trust::{
    parse_scope_set, resolve_trust_scopes, ScopeSet, TrustDecision, TrustQuery, TrustScope,
};

use super::entity::{
    Applicability, FunctionPayload, LayoutPayload, RawClaim, StructuralPayload, Text, Texts,
};
use super::{Candidate, FunctionFingerprint};

const INDEX_ENTITY_KIND: &str = "entity.kind";
const INDEX_CODE_SHA256: &str = "function.code_sha256";
const INDEX_NORMALIZED_CODE_SHA256: &str = "function.normalized_code_sha256";
const INDEX_TYPE_NAME: &str = "type.name";
const INDEX_TYPE_LAYOUT_BY_TYPE: &str = "type.layout_by_type";
const INDEX_SYMBOL_NAME: &str = "symbol.name";
const INDEX_SEMANTIC_SYMBOL: &str = "semantic.symbol";

/// Bit 0 of `ENTITIES.flags`: `applicability_scopes` is present.
const FLAG_APPLICABILITY_SCOPES: u8 = 1;
/// Bit 0 of a `CLAIMS` row's flags: `attestation_refs` is present.
const FLAG_ATTESTATION_REFS: u32 = 1;

/// Entries a [`Memo`] holds before it starts over.
const MEMO_CAPACITY: usize = 4096;

/// A bounded cache of values derived from immutable rows.
///
/// Entities share a handful of applicability rows and datasets per build, so
/// these stay small. The bound keeps retained memory independent of the image even when
/// they do not.
struct Memo<K, V>(RwLock<HashMap<K, Arc<V>>>);

impl<K: Eq + Hash, V> Memo<K, V> {
    fn new() -> Self {
        Self(RwLock::new(HashMap::new()))
    }

    fn get_or_try<Q>(&self, key: &Q, build: impl FnOnce() -> Result<V>) -> Result<Arc<V>>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ToOwned<Owned = K> + ?Sized,
    {
        if let Some(value) = self
            .0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)
        {
            return Ok(Arc::clone(value));
        }
        let value = Arc::new(build()?);
        let mut entries = self.0.write().unwrap_or_else(PoisonError::into_inner);
        if entries.len() >= MEMO_CAPACITY {
            entries.clear();
        }
        entries.insert(key.to_owned(), Arc::clone(&value));
        Ok(value)
    }
}

pub(super) struct Fpk3Backend {
    pub(super) reader: Fpk3Reader,
    /// Validated applicability, by `APPLICABILITY` row.
    applicability: Memo<u32, Applicability>,
    /// Trust scope applicability checked against its `scope_id`, by the four
    /// constraint lists and the `scope_id` digest.
    scope_sets: Memo<[u32; 5], ScopeSet>,
    /// Shard manifest digests, by dataset id.
    shard_manifests: Memo<String, Option<String>>,
}

/// An entity read column by column.
pub(super) struct RowEntity<'a> {
    backend: &'a Fpk3Backend,
    index: u32,
    entity_id: String,
    row: EntityRow,
}

impl<'a> RowEntity<'a> {
    pub(super) fn entity_id(&self) -> &str {
        &self.entity_id
    }

    pub(super) fn index(&self) -> u32 {
        self.index
    }

    fn reader(&self) -> &'a Fpk3Reader {
        &self.backend.reader
    }

    pub(super) fn text(&self, field: Text) -> Result<Option<String>> {
        let row = &self.row;
        let reader = self.reader();
        let enum_error = |field: &'static str, value: u8| {
            Error::from(Fpk3Error::InvalidValue {
                segment: "ENTITIES",
                row: u64::from(self.index),
                field,
                detail: format!("{value} is not in the enum table"),
            })
        };
        let string = |id| present(id).map(|id| reader.string(id)).transpose();
        let reference = |id| present(id).map(|id| reader.ref_text(id)).transpose();
        let digest = |id| present(id).map(|id| reader.digest_hex(id)).transpose();
        let text = match field {
            Text::Domain | Text::RecordKind => {
                let (domain, _, kinds) = spec::DOMAINS
                    .iter()
                    .find(|(_, value, _)| *value == row.domain)
                    .ok_or_else(|| enum_error("domain", row.domain))?;
                if matches!(field, Text::Domain) {
                    return Ok(Some((*domain).to_owned()));
                }
                let (kind, _) = kinds
                    .iter()
                    .find(|(_, value)| *value == row.record_kind)
                    .ok_or_else(|| enum_error("record_kind", row.record_kind))?;
                return Ok(Some((*kind).to_owned()));
            }
            Text::Sharing => {
                let (sharing, _) = spec::SHARING
                    .iter()
                    .find(|(_, value)| *value == row.sharing)
                    .ok_or_else(|| enum_error("sharing", row.sharing))?;
                return Ok(Some((*sharing).to_owned()));
            }
            Text::Schema => string(row.schema),
            Text::Language => string(row.language),
            Text::LibraryRef => reference(row.library_ref),
            Text::RecordId => reference(row.record_id),
            Text::DatasetId => present(row.dataset_id)
                .map(|id| reader.dataset_id(id))
                .transpose(),
            Text::ClaimSha256 => digest(row.claim_sha256),
            Text::RecordSha256 => digest(row.record_sha256),
        };
        Ok(text?)
    }

    pub(super) fn texts(&self, field: Texts) -> Result<Vec<String>> {
        let reader = self.reader();
        match field {
            Texts::DatasetIds => reader
                .list(self.row.dataset_ids)?
                .into_iter()
                .map(|id| Ok(reader.dataset_id(id)?))
                .collect(),
            Texts::EvidenceRefs => self.ref_texts(self.row.evidence_refs),
            Texts::AttestationRefs => self.ref_texts(self.row.attestation_refs),
        }
    }

    fn ref_texts(&self, list: u32) -> Result<Vec<String>> {
        let reader = self.reader();
        reader
            .list(list)?
            .into_iter()
            .map(|id| Ok(reader.ref_text(id)?))
            .collect()
    }

    fn applicability_row(&self, index: u32) -> Result<Arc<Applicability>> {
        self.backend.applicability.get_or_try(&index, || {
            let reader = self.reader();
            let lists = reader.applicability(index)?;
            Applicability::from_value(&reader.scope_object(lists)?)
        })
    }

    pub(super) fn applicability(&self) -> Result<Option<Arc<Applicability>>> {
        present(self.row.applicability)
            .map(|index| self.applicability_row(index))
            .transpose()
    }

    /// `None` when the entity has no `applicability_scopes` field.
    pub(super) fn applicability_scopes(&self) -> Result<Option<Vec<Arc<Applicability>>>> {
        if self.row.flags & FLAG_APPLICABILITY_SCOPES == 0 {
            return Ok(None);
        }
        self.reader()
            .list(self.row.applicability_scopes)?
            .into_iter()
            .map(|index| self.applicability_row(index))
            .collect::<Result<_>>()
            .map(Some)
    }

    /// `trust::resolve_trust` over the `TRUST` and `TRUST_SCOPES` rows.
    ///
    /// It repeats every check the decision depends on. It does not repeat
    /// the ordering check on attestation and conflict references, which do
    /// not affect it and which building a verified generation enforces.
    pub(super) fn resolve_trust(&self, query: &TrustQuery<'_>) -> Result<TrustDecision> {
        let label = self.entity_id.as_str();
        let reader = self.reader();
        let missing = |what: &str| Error::Trust(format!("{label}: trust {what}"));
        let trust = present(self.row.trust)
            .ok_or_else(|| Error::Trust(format!("{label}: trust is required")))?;
        let [origin, derivation, scopes] = reader.trust(trust)?;
        let origin =
            reader.string(present(origin).ok_or_else(|| missing("origin is required"))?)?;
        let derivation =
            reader.string(present(derivation).ok_or_else(|| missing("derivation is required"))?)?;
        let scopes = reader
            .list(scopes)?
            .into_iter()
            .map(|index| {
                let [verification, consumer_policy, languages, targets, build_refs, conditions, attestation_refs, conflict_refs, scope_id] =
                    reader.trust_scope(index)?;
                let scope_id = present(scope_id).ok_or_else(|| missing("scope_id is required"))?;
                let verification =
                    present(verification).ok_or_else(|| missing("verification required"))?;
                let consumer_policy =
                    present(consumer_policy).ok_or_else(|| missing("consumer_policy required"))?;
                for (key, list) in [
                    ("attestation_refs", attestation_refs),
                    ("conflict_refs", conflict_refs),
                ] {
                    present(list).ok_or_else(|| missing(&format!("{key} must be an array")))?;
                }
                let lists = [languages, targets, build_refs, conditions];
                let scope_text = reader.digest_hex(scope_id)?;
                let set = self.backend.scope_sets.get_or_try(
                    &[languages, targets, build_refs, conditions, scope_id],
                    || parse_scope_set(&reader.scope_object(lists)?, &scope_text, label),
                )?;
                Ok(TrustScope {
                    verification: reader.string(verification)?,
                    consumer_policy: reader.string(consumer_policy)?,
                    scope_id: scope_text,
                    set,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        resolve_trust_scopes(&origin, &derivation, scopes, query, label)
    }

    pub(super) fn claims(&self) -> Result<Vec<RawClaim>> {
        let reader = self.reader();
        reader
            .list(self.row.claims)?
            .into_iter()
            .map(|index| {
                let [dataset_id, record_id, claim_sha256, record_sha256, attestation_refs, flags] =
                    reader.claim(index)?;
                let digest = |id| present(id).map(|id| reader.digest_hex(id)).transpose();
                Ok(RawClaim {
                    dataset_id: present(dataset_id)
                        .map(|id| reader.dataset_id(id))
                        .transpose()?,
                    record_id: present(record_id)
                        .map(|id| reader.ref_text(id))
                        .transpose()?,
                    claim_sha256: digest(claim_sha256)?,
                    record_sha256: digest(record_sha256)?,
                    attestation_refs: if flags & FLAG_ATTESTATION_REFS == 0 {
                        Vec::new()
                    } else {
                        self.ref_texts(attestation_refs)?
                    },
                })
            })
            .collect()
    }

    pub(super) fn payload(&self) -> Result<Option<Value>> {
        Ok(self.reader().payload_value(self.index)?)
    }

    pub(super) fn payload_as<T>(&self) -> Result<Option<T>>
    where
        T: serde::de::DeserializeOwned + for<'v> From<&'v Value>,
    {
        self.backend.payload_as(self.index)
    }

    /// The function fields from `FUNCTION_IMPLS`, without the payload unless
    /// the row leaves a reference out because nothing in the image has that
    /// id. Only the payload has the text then.
    pub(super) fn function(&self) -> Result<Option<FunctionPayload>> {
        let Some(typed_row) = present(self.row.typed_row) else {
            return self.payload_as();
        };
        let reader = self.reader();
        let function = reader.function_impl(typed_row)?;
        let (Some(symbol), Some(instance)) = (present(function.symbol), present(function.instance))
        else {
            return self.payload_as();
        };
        let digest = |id| present(id).map(|id| reader.digest_hex(id)).transpose();
        Ok(Some(FunctionPayload {
            code_sha256: digest(function.code_sha256)?,
            normalized_code_sha256: digest(function.normalized_code_sha256)?,
            size: Some(u64::from(function.size)),
            symbol_ref: Some(reader.entity_id(symbol)?),
            instance_ref: Some(reader.entity_id(instance)?),
            symbol_row: Some(symbol),
            instance_row: Some(instance),
        }))
    }

    /// The bytes that the implementation's mask group covers.
    pub(super) fn masked_bytes(&self, size: u64) -> Result<u64> {
        let Some(typed_row) = present(self.row.typed_row) else {
            let payload = self.payload()?;
            return Ok(payload.map_or(0, |payload| masked_bytes(&payload, size)));
        };
        let reader = self.reader();
        match present(reader.function_impl(typed_row)?.mask_group) {
            Some(group) => Ok(reader.mask_group_bytes(group)?),
            None => Ok(0),
        }
    }

    /// The fields of a structural type, without its payload.
    pub(super) fn structural(&self) -> Result<Option<StructuralPayload>> {
        if present(self.row.payload_block).is_none() {
            return Ok(None);
        }
        let reader = self.reader();
        let string = |id| present(id).map(|id| reader.string(id)).transpose();
        Ok(Some(StructuralPayload {
            kind: string(self.row.kind)?,
            qualified_name: string(self.row.qualified_name)?,
            names: reader
                .list(self.row.names)?
                .into_iter()
                .map(|id| Ok(reader.string(id)?))
                .collect::<Result<_>>()?,
        }))
    }

    /// The fields of a layout from `TYPE_LAYOUTS`, without its payload.
    pub(super) fn layout(&self) -> Result<LayoutPayload> {
        let reader = self.reader();
        let row = reader.type_layout(self.row.typed_row)?;
        let digest = |id| present(id).map(|id| reader.digest_hex(id)).transpose();
        Ok(LayoutPayload {
            layout_sha256: digest(row.layout_sha256)?,
            structural_sha256: digest(row.structural_sha256)?,
            type_row: present(row.type_entity),
            ..parse_layout(&reader.string_span(row.detail)?)?
        })
    }
}

/// Parse a layout's detail. Like [`Fpk3Backend::payload_as`], fields with
/// unexpected types read as absent.
fn parse_layout(detail: &[u8]) -> Result<LayoutPayload> {
    if let Ok(layout) = serde_json::from_slice(detail) {
        return Ok(layout);
    }
    Ok(LayoutPayload::from(&parse_strict_json(detail)?))
}

/// Only the payload field that classifies a pattern.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Kind {
    pattern_kind: Option<String>,
}

impl From<&Value> for Kind {
    fn from(payload: &Value) -> Self {
        Self {
            pattern_kind: super::string_field(payload, "pattern_kind"),
        }
    }
}

impl Fpk3Backend {
    pub(super) fn new(reader: Fpk3Reader) -> Self {
        Self {
            reader,
            applicability: Memo::new(),
            scope_sets: Memo::new(),
            shard_manifests: Memo::new(),
        }
    }

    pub(super) fn entity(&self, entity_id: &str) -> Result<Option<RowEntity<'_>>> {
        self.reader
            .find_entity(entity_id)?
            .map(|index| self.entity_at(index, entity_id))
            .transpose()
    }

    /// The entity in row `index`, whose id the caller already has.
    pub(super) fn entity_at(&self, index: u32, entity_id: &str) -> Result<RowEntity<'_>> {
        Ok(RowEntity {
            backend: self,
            index,
            entity_id: entity_id.to_owned(),
            row: self.reader.entity(index)?,
        })
    }

    pub(super) fn symbol_name(&self, index: u32) -> Result<Option<String>> {
        let row = self.reader.entity(index)?;
        let name = present(row.canonical_name).or_else(|| present(row.mangled));
        Ok(name.map(|id| self.reader.string(id)).transpose()?)
    }

    pub(super) fn definition_ref(&self, index: u32) -> Result<Option<String>> {
        let definition = present(self.reader.entity(index)?.definition_ref);
        Ok(definition.map(|id| self.reader.ref_text(id)).transpose()?)
    }

    /// The payload fields `T` names. A payload whose fields have other types
    /// than `T` goes through the full parser, which reads them as absent.
    pub(super) fn payload_as<T>(&self, index: u32) -> Result<Option<T>>
    where
        T: serde::de::DeserializeOwned + for<'v> From<&'v Value>,
    {
        let payload = self.reader.payload(index)?;
        if payload.is_empty() {
            return Ok(None);
        }
        if let Ok(fields) = serde_json::from_slice(&payload) {
            return Ok(Some(fields));
        }
        Ok(self.reader.payload_value(index)?.as_ref().map(T::from))
    }

    pub(super) fn shard_manifest_sha256(&self, dataset_id: &str) -> Result<Option<String>> {
        let digest = self.shard_manifests.get_or_try(dataset_id, || {
            Ok(self.reader.dataset_manifest_sha256(dataset_id)?)
        })?;
        Ok(Option::clone(&digest))
    }

    /// Candidates for `EntityIx` values, sorted by entity id, deduplicated.
    fn candidates(&self, entities: impl IntoIterator<Item = u32>) -> Result<Vec<Candidate>> {
        let mut candidates = entities
            .into_iter()
            .map(|index| {
                Ok(Candidate {
                    entity_id: self.reader.entity_id(index)?,
                    row: index,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        candidates.sort_by(|left, right| left.entity_id.cmp(&right.entity_id));
        candidates.dedup_by(|left, right| left.entity_id == right.entity_id);
        Ok(candidates)
    }

    fn entities_of_kind(&self, domain: &str, record_kind: &str) -> Result<Vec<u32>> {
        let (Some(domain), Some(kind)) = (
            spec::domain_value(domain),
            spec::record_kind_value(domain, record_kind),
        ) else {
            return Ok(Vec::new());
        };
        let key = u32::from(domain) << 8 | u32::from(kind);
        Ok(self.reader.index_values(INDEX_ENTITY_KIND, key)?)
    }

    fn by_string_key(&self, index: &str, key: &str) -> Result<Vec<Candidate>> {
        let Some(key) = self.reader.find_string(key)? else {
            return Ok(Vec::new());
        };
        let entities = self.reader.index_values(index, key)?;
        self.candidates(entities)
    }

    /// Implementation rows whose digest under `index` is `hash`.
    fn impl_rows_by_digest(&self, index: &str, hash: &str) -> Result<Vec<u32>> {
        let Some(digest) = parse_digest_hex(hash) else {
            // Stored digests are lowercase hex; no other text can match.
            return Ok(Vec::new());
        };
        let Some(id) = self.reader.find_digest(&digest)? else {
            return Ok(Vec::new());
        };
        Ok(self.reader.index_values(index, id)?)
    }

    /// A superset of the implementations `identify_function` can return for
    /// `fingerprint`; the shared query code applies the exact checks.
    pub(super) fn function_candidates(
        &self,
        fingerprint: &FunctionFingerprint,
    ) -> Result<Vec<Candidate>> {
        let rows: Vec<u32> = if let Some(hash) = fingerprint.code_sha256.as_deref() {
            self.impl_rows_by_digest(INDEX_CODE_SHA256, hash)?
        } else if let Some(hash) = fingerprint.normalized_code_sha256.as_deref() {
            self.impl_rows_by_digest(INDEX_NORMALIZED_CODE_SHA256, hash)?
        } else {
            // Symbol only: no index covers every name a symbol can match by
            // (canonical name, mangled name or entity id), so scan the
            // implementation table.
            let count = u32::try_from(self.reader.function_impl_count()).unwrap_or(u32::MAX);
            (0..count).collect()
        };
        let mut entities = Vec::with_capacity(rows.len());
        for row in rows {
            let function = self.reader.function_impl(row)?;
            if let Some(size) = fingerprint.size {
                if u64::from(function.size) != size {
                    continue;
                }
            }
            entities.push(function.entity);
        }
        self.candidates(entities)
    }

    /// Spec section 10.2: implementations whose raw hash, or normalized hash
    /// under their own mask, matches `bytes`.
    pub(super) fn function_bytes(&self, bytes: &[u8]) -> Result<Vec<Candidate>> {
        let Ok(size) = u32::try_from(bytes.len()) else {
            return Ok(Vec::new());
        };
        let mut rows = Vec::new();
        let raw_id = self.reader.find_digest(&sha256(bytes))?;
        if let Some(raw_id) = raw_id {
            for row in self.reader.index_values(INDEX_CODE_SHA256, raw_id)? {
                if self.reader.function_impl(row)?.size == size {
                    rows.push(row);
                }
            }
        }
        let mut scratch = Vec::with_capacity(bytes.len());
        let masks = self.reader.mask_groups_of_size(size)?;
        for group in &masks.groups {
            let intervals = masks.intervals(group)?;
            if let Some((start, len)) = intervals.iter().find(|(start, len)| {
                start
                    .checked_add(*len)
                    .is_none_or(|end| end > size || *len == 0)
            }) {
                return Err(Fpk3Error::InvalidMask {
                    segment: "MASK_INTERVALS",
                    row: u64::from(group.intervals_start),
                    detail: format!("interval ({start}, {len}) extends past {size} bytes"),
                }
                .into());
            }
            // Hash only if a member has the same bytes outside the mask, as
            // far as its sample can tell.
            let sample = if group.sampled {
                code_sample(bytes, intervals)
            } else {
                [0; 8]
            };
            let members = self.reader.mask_members_like(group, sample)?;
            if members.is_empty() {
                continue;
            }
            let digest = if intervals.is_empty() {
                raw_id
            } else {
                scratch.clear();
                scratch.extend_from_slice(bytes);
                for (start, len) in intervals {
                    let start = *start as usize;
                    scratch[start..start + *len as usize].fill(0);
                }
                self.reader.find_digest(&sha256(&scratch))?
            };
            if let Some(digest) = digest {
                rows.extend(self.reader.mask_members_with(members, digest)?);
            }
        }
        let mut entities = Vec::with_capacity(rows.len());
        for row in rows {
            entities.push(self.reader.function_impl(row)?.entity);
        }
        self.candidates(entities)
    }

    pub(super) fn structural_by_name(&self, name: &str) -> Result<Vec<Candidate>> {
        self.by_string_key(INDEX_TYPE_NAME, name)
    }

    pub(super) fn aggregate_structural_ids(&self) -> Result<Vec<Candidate>> {
        let kinds: Vec<u32> = ["struct", "union"]
            .into_iter()
            .filter_map(|kind| self.reader.find_string(kind).transpose())
            .collect::<std::result::Result<_, _>>()?;
        let mut aggregates = Vec::new();
        for index in self.entities_of_kind("type", "structural")? {
            if present(self.reader.entity(index)?.kind).is_some_and(|kind| kinds.contains(&kind)) {
                aggregates.push(index);
            }
        }
        self.candidates(aggregates)
    }

    /// The layouts of the structural type in row `structural`.
    pub(super) fn layouts_by_type(&self, structural: u32) -> Result<Vec<Candidate>> {
        let layouts = self
            .reader
            .index_values(INDEX_TYPE_LAYOUT_BY_TYPE, structural)?;
        self.candidates(layouts)
    }

    pub(super) fn semantic_by_symbol(&self, symbol: &str) -> Result<Vec<Candidate>> {
        self.by_string_key(INDEX_SEMANTIC_SYMBOL, symbol)
    }

    pub(super) fn symbols_by_name(&self, name: &str) -> Result<Vec<Candidate>> {
        self.by_string_key(INDEX_SYMBOL_NAME, name)
    }

    pub(super) fn toolchain_patterns(&self) -> Result<Vec<Candidate>> {
        self.patterns_of_kind("toolchain-metadata")
    }

    /// The pattern rules with this `pattern_kind`.
    pub(super) fn patterns_of_kind(&self, pattern_kind: &str) -> Result<Vec<Candidate>> {
        let mut patterns = Vec::new();
        for index in self.entities_of_kind("pattern", "rule")? {
            let kind = self
                .payload_as::<Kind>(index)?
                .and_then(|kind| kind.pattern_kind);
            if kind.as_deref() == Some(pattern_kind) {
                patterns.push(index);
            }
        }
        self.candidates(patterns)
    }

    pub(super) fn runtime_observations(&self) -> Result<Vec<Candidate>> {
        let observations = self.entities_of_kind("runtime", "observation")?;
        self.candidates(observations)
    }
}

/// The sample of `code` under a mask of ascending, disjoint `(start, len)`
/// intervals (spec section 10.2): eight evenly spaced bytes among those
/// outside the mask, or all of them and zeros if there are fewer.
pub fn code_sample(code: &[u8], mask: &[(u32, u32)]) -> [u8; 8] {
    let masked: usize = mask.iter().map(|(_, len)| *len as usize).sum();
    let kept = code.len().saturating_sub(masked);
    let mut sample = [0; 8];
    let mut intervals = mask.iter().peekable();
    // Masked bytes before the current position.
    let mut skipped = 0;
    for (index, byte) in sample.iter_mut().enumerate().take(kept) {
        let rank = if kept > 8 {
            (2 * index + 1) * kept / 16
        } else {
            index
        };
        while let Some((_, len)) = intervals.next_if(|(start, _)| *start as usize <= rank + skipped)
        {
            skipped += *len as usize;
        }
        *byte = code.get(rank + skipped).copied().unwrap_or(0);
    }
    sample
}

#[cfg(test)]
mod tests {
    use super::code_sample;

    /// The definition, without shortcuts.
    fn by_definition(code: &[u8], mask: &[(u32, u32)]) -> [u8; 8] {
        let kept: Vec<u8> = (0..code.len() as u32)
            .filter(|at| {
                !mask
                    .iter()
                    .any(|(start, len)| (*start..start + len).contains(at))
            })
            .map(|at| code[at as usize])
            .collect();
        let mut sample = [0; 8];
        for (index, byte) in sample.iter_mut().enumerate() {
            let rank = if kept.len() > 8 {
                (2 * index + 1) * kept.len() / 16
            } else {
                index
            };
            *byte = kept.get(rank).copied().unwrap_or(0);
        }
        sample
    }

    #[test]
    fn a_sample_skips_the_mask() {
        let code: Vec<u8> = (0..16).collect();
        // The same example as in `tests/test_elf_extractor.py`.
        assert_eq!(code_sample(&code, &[(4, 4)]), [0, 2, 3, 9, 10, 12, 13, 15]);
        assert_eq!(
            code_sample(&[0xE9, 1, 2, 3, 4], &[(1, 4)]),
            [0xE9, 0, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn samples_match_the_definition_for_every_size_and_mask() {
        for size in 1..60_u32 {
            let code: Vec<u8> = (1..=size as u8).collect();
            for first in 0..size {
                for len in [1, 4, 8] {
                    let gap = first % 5 + 1;
                    let mask: Vec<(u32, u32)> = (0..)
                        .map(|index| (first + index * (len + gap), len))
                        .take_while(|(start, len)| start + len <= size)
                        .collect();
                    assert_eq!(
                        code_sample(&code, &mask),
                        by_definition(&code, &mask),
                        "{size} {mask:?}"
                    );
                }
            }
        }
    }
}
