//! The FPK3 backend of [`KnowledgeResolver`](super::KnowledgeResolver).
//!
//! Candidate entities come from `KEY_INDEX`, `FUNCTION_IMPLS` and the mask
//! groups; entities come back as hot views (spec section 14). Nothing reads
//! `COLD_RECORDS`.
//!
//! Every list returned here is sorted by entity id text, which is the order
//! the JSONL backend iterates in. `EntityIx` order follows `REFS` order and
//! differs from it, so the ids are sorted after they are read.

use serde_json::Value;

use crate::error::Result;
use crate::fpk3::deep::container::sha256;
use crate::fpk3::deep::{spec, Fpk3Error};
use crate::fpk3::reader::{parse_digest_hex, Fpk3Reader};

use super::FunctionFingerprint;

const INDEX_ENTITY_KIND: &str = "entity.kind";
const INDEX_CODE_SHA256: &str = "function.code_sha256";
const INDEX_NORMALIZED_CODE_SHA256: &str = "function.normalized_code_sha256";
const INDEX_TYPE_NAME: &str = "type.name";
const INDEX_TYPE_LAYOUT_BY_TYPE: &str = "type.layout_by_type";
const INDEX_SYMBOL_NAME: &str = "symbol.name";
const INDEX_SEMANTIC_SYMBOL: &str = "semantic.symbol";

pub(super) struct Fpk3Backend {
    pub(super) reader: Fpk3Reader,
}

fn payload_str<'a>(payload: Option<&'a Value>, field: &str) -> Option<&'a str> {
    payload?.get(field)?.as_str()
}

impl Fpk3Backend {
    pub(super) fn entity(&self, entity_id: &str) -> Result<Option<Value>> {
        match self.reader.find_entity(entity_id)? {
            Some(index) => Ok(Some(self.reader.entity_view(index)?)),
            None => Ok(None),
        }
    }

    pub(super) fn shard_manifest_sha256(&self, dataset_id: &str) -> Result<Option<String>> {
        Ok(self.reader.dataset_manifest_sha256(dataset_id)?)
    }

    /// Entity ids of `EntityIx` values, sorted and deduplicated.
    fn ids(&self, entities: impl IntoIterator<Item = u32>) -> Result<Vec<String>> {
        let mut ids = entities
            .into_iter()
            .map(|index| self.reader.entity_id(index))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        ids.sort();
        ids.dedup();
        Ok(ids)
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

    fn by_string_key(&self, index: &str, key: &str) -> Result<Vec<String>> {
        let Some(key) = self.reader.find_string(key)? else {
            return Ok(Vec::new());
        };
        let entities = self.reader.index_values(index, key)?;
        self.ids(entities)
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
    ) -> Result<Vec<String>> {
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
        self.ids(entities)
    }

    /// Spec section 10.2: implementations whose raw hash, or normalized hash
    /// under their own mask, matches `bytes`.
    pub(super) fn function_bytes(&self, bytes: &[u8]) -> Result<Vec<String>> {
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
        for group in self.reader.mask_groups_of_size(size)? {
            let intervals = self.reader.mask_intervals(&group)?;
            let digest = if intervals.is_empty() {
                raw_id
            } else {
                scratch.clear();
                scratch.extend_from_slice(bytes);
                for (start, len) in intervals {
                    let range = usize::try_from(start)
                        .ok()
                        .zip(usize::try_from(len).ok())
                        .and_then(|(start, len)| Some(start..start.checked_add(len)?))
                        .filter(|range| range.end <= scratch.len())
                        .ok_or_else(|| Fpk3Error::InvalidMask {
                            segment: "MASK_INTERVALS",
                            row: u64::from(group.intervals_start),
                            detail: format!("interval ({start}, {len}) extends past {size} bytes"),
                        })?;
                    scratch[range].fill(0);
                }
                self.reader.find_digest(&sha256(&scratch))?
            };
            if let Some(digest) = digest {
                rows.extend(self.reader.mask_members_with(&group, digest)?);
            }
        }
        let mut entities = Vec::with_capacity(rows.len());
        for row in rows {
            entities.push(self.reader.function_impl(row)?.entity);
        }
        self.ids(entities)
    }

    pub(super) fn structural_by_name(&self, name: &str) -> Result<Vec<String>> {
        self.by_string_key(INDEX_TYPE_NAME, name)
    }

    pub(super) fn aggregate_structural_ids(&self) -> Result<Vec<String>> {
        let mut aggregates = Vec::new();
        for index in self.entities_of_kind("type", "structural")? {
            let payload = self.reader.payload_value(index)?;
            if matches!(
                payload_str(payload.as_ref(), "kind"),
                Some("struct" | "union")
            ) {
                aggregates.push(index);
            }
        }
        self.ids(aggregates)
    }

    pub(super) fn layouts_by_type(&self, structural_id: &str) -> Result<Vec<String>> {
        let Some(structural) = self.reader.find_entity(structural_id)? else {
            return Ok(Vec::new());
        };
        let layouts = self
            .reader
            .index_values(INDEX_TYPE_LAYOUT_BY_TYPE, structural)?;
        self.ids(layouts)
    }

    pub(super) fn semantic_by_symbol(&self, symbol: &str) -> Result<Vec<String>> {
        self.by_string_key(INDEX_SEMANTIC_SYMBOL, symbol)
    }

    pub(super) fn symbols_by_name(&self, name: &str) -> Result<Vec<String>> {
        self.by_string_key(INDEX_SYMBOL_NAME, name)
    }

    pub(super) fn toolchain_patterns(&self) -> Result<Vec<String>> {
        let mut patterns = Vec::new();
        for index in self.entities_of_kind("pattern", "rule")? {
            let payload = self.reader.payload_value(index)?;
            if payload_str(payload.as_ref(), "pattern_kind") == Some("toolchain-metadata") {
                patterns.push(index);
            }
        }
        self.ids(patterns)
    }

    pub(super) fn runtime_observations(&self) -> Result<Vec<String>> {
        let observations = self.entities_of_kind("runtime", "observation")?;
        self.ids(observations)
    }
}
