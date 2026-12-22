//! Build-time equivalence check (spec section 15): the image is a checked
//! projection of the canonical generation.
//!
//! Every hot field is re-derived here from the canonical JSON records,
//! following the projection rules of spec sections 6, 7 and 10-13, and
//! compared with what the decoded image stores.

use std::collections::HashMap;
use std::path::Path;

use serde_json::{Map, Value};

use crate::canonical::{canonical_json, jcs_sha256, parse_canonical_json, sha256_hex};
use crate::generation::VerifiedGeneration;
use crate::target::TargetContext;

use super::error::Fpk3Error;
use super::meta::is_digest_hex;
use super::payloads;
use super::spec::{self, NONE};
use super::tables::{canonical_mask, Image};
use super::{DeepReport, Limits};

type Result<T> = std::result::Result<T, Fpk3Error>;

/// The result of a successful equivalence check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EquivalenceReport {
    /// The `Deep` validation of step 1.
    pub deep: DeepReport,
    /// SHA-256 of the `generation-entities.jsonl` reconstructed from
    /// `COLD_RECORDS` (step 2).
    pub entities_jsonl_sha256: String,
    /// JCS digest of the reconstructed entity index (step 2).
    pub entity_index_sha256: String,
    /// Records whose hot fields were re-derived and compared (step 3).
    pub entities_checked: u64,
    /// `ALIASES` rows compared with `generation-aliases.jsonl` (step 3).
    pub aliases_checked: u64,
    /// `DATASETS` rows compared with the `generation.json` shards (step 3).
    pub datasets_checked: u64,
    /// Shards verified by `VerifiedGeneration::load` (step 4); 0 when step 4
    /// did not run.
    pub shards_verified: usize,
}

fn mismatch(what: impl Into<String>, detail: impl Into<String>) -> Fpk3Error {
    Fpk3Error::Equivalence {
        what: what.into(),
        detail: detail.into(),
    }
}

fn read_file(path: &Path) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|error| Fpk3Error::Io {
        path: path.display().to_string(),
        detail: error.to_string(),
    })
}

fn json_str<'v>(value: &'v Value, pointer: &str, what: &str) -> Result<&'v str> {
    value
        .pointer(pointer)
        .and_then(Value::as_str)
        .ok_or_else(|| mismatch(what, format!("{pointer} must be a string")))
}

fn json_u64(value: &Value, pointer: &str, what: &str) -> Result<u64> {
    value
        .pointer(pointer)
        .and_then(Value::as_u64)
        .ok_or_else(|| mismatch(what, format!("{pointer} must be an integer")))
}

fn ensure(condition: bool, what: &str, detail: impl Into<String>) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(mismatch(what, detail))
    }
}

fn only_keys(object: &Map<String, Value>, allowed: &[&str], what: &str) -> Result<()> {
    match object.keys().find(|key| !allowed.contains(&key.as_str())) {
        None => Ok(()),
        Some(key) => Err(mismatch(
            what,
            format!("key {key:?} is not allowed (allowed: {allowed:?})"),
        )),
    }
}

fn as_object<'v>(value: &'v Value, what: &str) -> Result<&'v Map<String, Value>> {
    value
        .as_object()
        .ok_or_else(|| mismatch(what, "must be an object"))
}

/// Compares decoded rows with projections of canonical JSON.
struct Projector<'i, 'a> {
    image: &'i Image<'a>,
    entity_ix: HashMap<String, u32>,
    dataset_ix: HashMap<&'a str, u32>,
}

impl Projector<'_, '_> {
    /// An optional string column: `NONE` when absent.
    fn string(&self, what: &str, json: Option<&Value>, stored: u32) -> Result<()> {
        match json {
            None => ensure(
                stored == NONE,
                what,
                "absent in the record, so NONE expected",
            ),
            Some(Value::String(text)) => ensure(
                stored != NONE && self.image.string(stored) == text,
                what,
                format!(
                    "stores {:?}, the record has {text:?}",
                    self.stored_string(stored)
                ),
            ),
            Some(_) => Err(mismatch(what, "the record value must be a string")),
        }
    }

    fn stored_string(&self, stored: u32) -> Option<&str> {
        (stored != NONE).then(|| self.image.string(stored))
    }

    /// An optional digest column: `NONE` when absent.
    fn digest(&self, what: &str, json: Option<&Value>, stored: u32) -> Result<()> {
        match json {
            None => ensure(
                stored == NONE,
                what,
                "absent in the record, so NONE expected",
            ),
            Some(Value::String(text)) => {
                ensure(
                    is_digest_hex(text),
                    what,
                    "the record value must be 64 lowercase hex characters",
                )?;
                ensure(
                    stored != NONE && self.image.digest_hex(stored) == *text,
                    what,
                    format!("stores digest {stored}, the record has {text}"),
                )
            }
            Some(_) => Err(mismatch(what, "the record value must be a digest string")),
        }
    }

    /// An optional `RefIx` column: `NONE` when absent.
    fn reference(&self, what: &str, json: Option<&Value>, stored: u32) -> Result<()> {
        match json {
            None => ensure(
                stored == NONE,
                what,
                "absent in the record, so NONE expected",
            ),
            Some(Value::String(text)) => ensure(
                stored != NONE && self.image.ref_text(stored) == *text,
                what,
                format!("stores ref {stored}, the record has {text:?}"),
            ),
            Some(_) => Err(mismatch(what, "the record value must be a string")),
        }
    }

    /// An optional `DatasetIx` column: `NONE` when absent.
    fn dataset(&self, what: &str, json: Option<&Value>, stored: u32) -> Result<()> {
        match json {
            None => ensure(
                stored == NONE,
                what,
                "absent in the record, so NONE expected",
            ),
            Some(Value::String(text)) => {
                let expected = self.dataset_ix.get(text.as_str()).copied().ok_or_else(|| {
                    mismatch(what, format!("dataset {text:?} is not in DATASETS"))
                })?;
                ensure(
                    stored == expected,
                    what,
                    format!("stores dataset {stored}, expected {expected}"),
                )
            }
            Some(_) => Err(mismatch(what, "the record value must be a string")),
        }
    }

    /// A `ListId` column. An absent key is `NONE` when `absent_is_none`
    /// (section 5.4) and `ListId 0` otherwise.
    fn list<F>(
        &self,
        what: &str,
        json: Option<&Value>,
        stored: u32,
        absent_is_none: bool,
        item: F,
    ) -> Result<()>
    where
        F: Fn(&Self, &str, &Value, u32) -> Result<()>,
    {
        match json {
            None => {
                let expected = if absent_is_none { NONE } else { 0 };
                ensure(
                    stored == expected,
                    what,
                    format!("absent in the record, so {expected:#x} expected, found {stored:#x}"),
                )
            }
            Some(Value::Array(values)) => {
                ensure(stored != NONE, what, "present in the record, but NONE")?;
                let items = self.image.list(stored);
                ensure(
                    items.len() == values.len(),
                    what,
                    format!(
                        "the list has {} items, the record has {}",
                        items.len(),
                        values.len()
                    ),
                )?;
                for (position, (value, stored_item)) in values.iter().zip(items).enumerate() {
                    item(self, &format!("{what}[{position}]"), value, *stored_item)?;
                }
                Ok(())
            }
            Some(_) => Err(mismatch(what, "the record value must be an array")),
        }
    }

    fn string_item(&self, what: &str, value: &Value, stored: u32) -> Result<()> {
        self.string(what, Some(value), stored)
    }

    fn ref_item(&self, what: &str, value: &Value, stored: u32) -> Result<()> {
        self.reference(what, Some(value), stored)
    }

    fn dataset_item(&self, what: &str, value: &Value, stored: u32) -> Result<()> {
        self.dataset(what, Some(value), stored)
    }

    fn entity_item(&self, what: &str, value: &Value, stored: u32) -> Result<()> {
        let text = value
            .as_str()
            .ok_or_else(|| mismatch(what, "the record value must be an entity ID string"))?;
        ensure(
            self.image.entity_id(stored) == text,
            what,
            format!("stores entity {stored}, the record names {text:?}"),
        )
    }

    fn target_item(&self, what: &str, value: &Value, stored: u32) -> Result<()> {
        let context =
            TargetContext::from_value(value).map_err(|error| mismatch(what, error.to_string()))?;
        let row = self
            .image
            .targets
            .get(usize::try_from(stored).unwrap_or(usize::MAX))
            .ok_or_else(|| mismatch(what, "no such TARGETS row"))?;
        let s = |id: u32| self.image.string(id);
        let same = s(row.architecture) == context.architecture
            && s(row.os) == context.os
            && s(row.binary_format) == context.binary_format
            && s(row.abi_ref) == context.abi_ref
            && s(row.data_model) == context.data_model
            && s(row.endianness) == context.endianness
            && u64::from(row.pointer_width) == context.pointer_width;
        ensure(same, what, "the TARGETS row differs from the target object")
    }

    fn applicability_item(&self, what: &str, value: &Value, stored: u32) -> Result<()> {
        let object = as_object(value, what)?;
        only_keys(
            object,
            &["languages", "targets", "build_refs", "conditions"],
            what,
        )?;
        let row = self
            .image
            .applicability
            .get(usize::try_from(stored).unwrap_or(usize::MAX))
            .copied()
            .ok_or_else(|| mismatch(what, format!("applicability {stored:#x} does not exist")))?;
        self.list(
            &format!("{what}.languages"),
            object.get("languages"),
            row.languages,
            true,
            Self::string_item,
        )?;
        self.list(
            &format!("{what}.targets"),
            object.get("targets"),
            row.targets,
            true,
            Self::target_item,
        )?;
        self.list(
            &format!("{what}.build_refs"),
            object.get("build_refs"),
            row.build_refs,
            true,
            Self::entity_item,
        )?;
        self.list(
            &format!("{what}.conditions"),
            object.get("conditions"),
            row.conditions,
            true,
            Self::string_item,
        )
    }

    fn scope_item(&self, what: &str, value: &Value, stored: u32) -> Result<()> {
        let object = as_object(value, what)?;
        only_keys(
            object,
            &[
                "verification",
                "consumer_policy",
                "languages",
                "targets",
                "build_refs",
                "conditions",
                "attestation_refs",
                "conflict_refs",
                "scope_id",
            ],
            what,
        )?;
        let row = self
            .image
            .scopes
            .get(usize::try_from(stored).unwrap_or(usize::MAX))
            .copied()
            .ok_or_else(|| mismatch(what, "no such TRUST_SCOPES row"))?;
        let field = |name: &str| format!("{what}.{name}");
        self.string(
            &field("verification"),
            object.get("verification"),
            row.verification,
        )?;
        self.string(
            &field("consumer_policy"),
            object.get("consumer_policy"),
            row.consumer_policy,
        )?;
        self.digest(&field("scope_id"), object.get("scope_id"), row.scope_id)?;
        self.list(
            &field("languages"),
            object.get("languages"),
            row.languages,
            true,
            Self::string_item,
        )?;
        self.list(
            &field("targets"),
            object.get("targets"),
            row.targets,
            true,
            Self::target_item,
        )?;
        self.list(
            &field("build_refs"),
            object.get("build_refs"),
            row.build_refs,
            true,
            Self::entity_item,
        )?;
        self.list(
            &field("conditions"),
            object.get("conditions"),
            row.conditions,
            true,
            Self::string_item,
        )?;
        self.list(
            &field("attestation_refs"),
            object.get("attestation_refs"),
            row.attestation_refs,
            true,
            Self::ref_item,
        )?;
        self.list(
            &field("conflict_refs"),
            object.get("conflict_refs"),
            row.conflict_refs,
            true,
            Self::ref_item,
        )
    }

    fn claim_item(&self, what: &str, value: &Value, stored: u32) -> Result<()> {
        let object = as_object(value, what)?;
        let row = self
            .image
            .claims
            .get(usize::try_from(stored).unwrap_or(usize::MAX))
            .copied()
            .ok_or_else(|| mismatch(what, "no such CLAIMS row"))?;
        let field = |name: &str| format!("{what}.{name}");
        self.dataset(
            &field("dataset_id"),
            object.get("dataset_id"),
            row.dataset_id,
        )?;
        self.reference(&field("record_id"), object.get("record_id"), row.record_id)?;
        self.digest(
            &field("claim_sha256"),
            object.get("claim_sha256"),
            row.claim_sha256,
        )?;
        self.digest(
            &field("record_sha256"),
            object.get("record_sha256"),
            row.record_sha256,
        )?;
        ensure(
            row.has_attestation_refs() == object.contains_key("attestation_refs"),
            &field("attestation_refs"),
            "flag bit 0 differs from the presence of the key",
        )?;
        self.list(
            &field("attestation_refs"),
            object.get("attestation_refs"),
            row.attestation_refs,
            false,
            Self::ref_item,
        )
    }

    fn trust(&self, what: &str, json: Option<&Value>, stored: u32) -> Result<()> {
        let Some(value) = json else {
            return ensure(
                stored == NONE,
                what,
                "absent in the record, so NONE expected",
            );
        };
        let object = as_object(value, what)?;
        only_keys(object, &["origin", "derivation", "scopes"], what)?;
        let row = self
            .image
            .trust
            .get(usize::try_from(stored).unwrap_or(usize::MAX))
            .copied()
            .ok_or_else(|| mismatch(what, "present in the record, but NONE"))?;
        self.string(&format!("{what}.origin"), object.get("origin"), row.origin)?;
        self.string(
            &format!("{what}.derivation"),
            object.get("derivation"),
            row.derivation,
        )?;
        self.list(
            &format!("{what}.scopes"),
            object.get("scopes"),
            row.scopes,
            false,
            Self::scope_item,
        )
    }

    /// An optional `EntityIx` resolved from an entity ID: `NONE` when the
    /// field is absent or names no entity in the image.
    fn named_entity(&self, what: &str, json: Option<&Value>) -> Result<u32> {
        match json {
            None => Ok(NONE),
            Some(Value::String(text)) => Ok(self.entity_ix.get(text).copied().unwrap_or(NONE)),
            Some(_) => Err(mismatch(
                what,
                "the record value must be an entity ID string",
            )),
        }
    }

    fn entity(&self, ix: u32, record: &Value) -> Result<()> {
        let image = self.image;
        let row = image
            .entities
            .get(usize::try_from(ix).unwrap_or(usize::MAX))
            .copied()
            .ok_or_else(|| mismatch(format!("entity {ix}"), "no such ENTITIES row"))?;
        let entity_id = image.entity_id(ix);
        let what = |field: &str| format!("entity {entity_id} {field}");
        let object = as_object(record, &what("record"))?;
        ensure(
            object.get("entity_id").and_then(Value::as_str) == Some(entity_id.as_str()),
            &what("entity_id"),
            "differs from the ENTITIES ref",
        )?;

        let domain = object
            .get("domain")
            .and_then(Value::as_str)
            .ok_or_else(|| mismatch(what("domain"), "required string"))?;
        let record_kind = object
            .get("record_kind")
            .and_then(Value::as_str)
            .ok_or_else(|| mismatch(what("record_kind"), "required string"))?;
        let sharing = object
            .get("sharing")
            .and_then(Value::as_str)
            .ok_or_else(|| mismatch(what("sharing"), "required string"))?;
        ensure(
            spec::domain_value(domain) == Some(row.domain),
            &what("domain"),
            format!("{domain:?} is stored as {}", row.domain),
        )?;
        ensure(
            spec::record_kind_value(domain, record_kind) == Some(row.record_kind),
            &what("record_kind"),
            format!("{record_kind:?} is stored as {}", row.record_kind),
        )?;
        ensure(
            spec::sharing_value(sharing) == Some(row.sharing),
            &what("sharing"),
            format!("{sharing:?} is stored as {}", row.sharing),
        )?;

        self.string(&what("language"), object.get("language"), row.language)?;
        self.string(&what("schema"), object.get("schema"), row.schema)?;
        self.reference(
            &what("library_ref"),
            object.get("library_ref"),
            row.library_ref,
        )?;
        self.reference(&what("record_id"), object.get("record_id"), row.record_id)?;
        self.dataset(
            &what("dataset_id"),
            object.get("dataset_id"),
            row.dataset_id,
        )?;
        self.trust(&what("trust"), object.get("trust"), row.trust)?;
        match object.get("applicability") {
            None => ensure(
                row.applicability == NONE,
                &what("applicability"),
                "absent in the record, so NONE expected",
            )?,
            Some(value) => {
                self.applicability_item(&what("applicability"), value, row.applicability)?;
            }
        }
        ensure(
            row.has_applicability_scopes() == object.contains_key("applicability_scopes"),
            &what("flags"),
            "bit 0 differs from the presence of applicability_scopes",
        )?;
        self.list(
            &what("applicability_scopes"),
            object.get("applicability_scopes"),
            row.applicability_scopes,
            false,
            Self::applicability_item,
        )?;
        self.digest(
            &what("content_sha256"),
            object.get("content_sha256"),
            row.content_sha256,
        )?;
        self.digest(
            &what("claim_sha256"),
            object.get("claim_sha256"),
            row.claim_sha256,
        )?;
        self.digest(
            &what("record_sha256"),
            object.get("record_sha256"),
            row.record_sha256,
        )?;
        self.list(
            &what("dataset_ids"),
            object.get("dataset_ids"),
            row.dataset_ids,
            false,
            Self::dataset_item,
        )?;
        self.list(
            &what("evidence_refs"),
            object.get("evidence_refs"),
            row.evidence_refs,
            false,
            Self::ref_item,
        )?;
        self.list(
            &what("attestation_refs"),
            object.get("attestation_refs"),
            row.attestation_refs,
            false,
            Self::ref_item,
        )?;
        self.list(
            &what("legacy_ids"),
            object.get("legacy_ids"),
            row.legacy_ids,
            false,
            Self::string_item,
        )?;

        // CLAIMS (6.5): the source array depends on sharing.
        let source = match row.sharing {
            spec::SHARING_SHARED => match object.get("projection") {
                None | Some(Value::Null) => None,
                Some(Value::Object(projection)) => match projection.get("claims") {
                    None => None,
                    Some(Value::Array(claims)) => Some(claims),
                    Some(_) => {
                        return Err(mismatch(what("projection.claims"), "must be an array"));
                    }
                },
                Some(_) => return Err(mismatch(what("projection"), "must be an object or null")),
            },
            _ => match object.get("members") {
                None => None,
                Some(Value::Array(members)) => Some(members),
                Some(_) => return Err(mismatch(what("members"), "must be an array")),
            },
        };
        let stored_claims = image.list(row.claims);
        let expected_len = source.map_or(0, Vec::len);
        ensure(
            stored_claims.len() == expected_len,
            &what("claims"),
            format!(
                "{} claims stored, {expected_len} in the source array",
                stored_claims.len()
            ),
        )?;
        if let Some(source) = source {
            for (position, (claim, stored)) in source.iter().zip(stored_claims).enumerate() {
                self.claim_item(&what(&format!("claims[{position}]")), claim, *stored)?;
            }
        }

        // Columns copied from the payload: NONE unless it is a string there.
        let payload_text = |field: &str| {
            object
                .get("payload")
                .and_then(|payload| payload.get(field))
                .filter(|value| value.is_string())
        };
        for (field, stored) in [
            ("canonical_name", row.canonical_name),
            ("mangled", row.mangled),
            ("kind", row.kind),
        ] {
            self.string(&what(field), payload_text(field), stored)?;
        }
        self.reference(
            &what("definition_ref"),
            payload_text("definition_ref"),
            row.definition_ref,
        )?;

        if row.is_structural_type() {
            self.string(
                &what("qualified_name"),
                payload_text("qualified_name"),
                row.qualified_name,
            )?;
            // Items that are not strings are left out.
            let names: Option<Value> = object
                .get("payload")
                .and_then(|payload| payload.get("names"))
                .and_then(Value::as_array)
                .map(|names| {
                    names
                        .iter()
                        .filter(|name| name.is_string())
                        .cloned()
                        .collect()
                });
            self.list(
                &what("names"),
                names.as_ref(),
                row.names,
                false,
                Self::string_item,
            )?;
        }
        if row.is_function_implementation() {
            self.implementation(&entity_id, object, row.typed_row)?;
        }
        if row.is_type_layout() {
            self.type_layout(&entity_id, object, row.typed_row)?;
        }
        Ok(())
    }

    fn type_layout(
        &self,
        entity_id: &str,
        record: &Map<String, Value>,
        typed_row: u32,
    ) -> Result<()> {
        let what = |field: &str| format!("entity {entity_id} TYPE_LAYOUTS.{field}");
        let row = self
            .image
            .type_layouts
            .get(usize::try_from(typed_row).unwrap_or(usize::MAX))
            .ok_or_else(|| mismatch(what("row"), "no such TYPE_LAYOUTS row"))?;
        let payload = record.get("payload");
        let field = |name: &str| payload.and_then(|payload| payload.get(name));
        let type_entity = field("type_ref")
            .and_then(Value::as_str)
            .and_then(|text| self.entity_ix.get(text))
            .copied()
            .unwrap_or(NONE);
        ensure(
            row.type_entity == type_entity,
            &what("type"),
            format!("stores {:#x}, expected {type_entity:#x}", row.type_entity),
        )?;
        let detail: Map<String, Value> = spec::LAYOUT_DETAIL_FIELDS
            .iter()
            .filter_map(|name| Some(((*name).to_owned(), field(name)?.clone())))
            .collect();
        let detail = canonical_json(&Value::Object(detail))
            .map_err(|error| mismatch(what("detail"), error.to_string()))?;
        self.string(&what("detail"), Some(&Value::String(detail)), row.detail)?;
        self.digest(
            &what("layout_sha256"),
            field("layout_sha256"),
            row.layout_sha256,
        )?;
        self.digest(
            &what("structural_sha256"),
            field("structural_sha256"),
            row.structural_sha256,
        )
    }

    fn implementation(
        &self,
        entity_id: &str,
        record: &Map<String, Value>,
        typed_row: u32,
    ) -> Result<()> {
        let image = self.image;
        let what = |field: &str| format!("entity {entity_id} FUNCTION_IMPLS.{field}");
        let row = image
            .impls
            .get(usize::try_from(typed_row).unwrap_or(usize::MAX))
            .copied()
            .ok_or_else(|| mismatch(what("row"), "no such FUNCTION_IMPLS row"))?;
        let payload = record
            .get("payload")
            .and_then(Value::as_object)
            .ok_or_else(|| mismatch(what("payload"), "an implementation needs a payload object"))?;

        let size = payload
            .get("size")
            .and_then(Value::as_u64)
            .filter(|size| *size <= u64::from(u32::MAX))
            .ok_or_else(|| mismatch(what("size"), "size is required and must fit in u32"))?;
        ensure(
            u64::from(row.size) == size,
            &what("size"),
            format!("stores {}, the payload has {size}", row.size),
        )?;
        let instance = self.named_entity(&what("instance"), payload.get("instance_ref"))?;
        ensure(
            row.instance == instance,
            &what("instance"),
            format!("stores {:#x}, expected {instance:#x}", row.instance),
        )?;
        let symbol = self.named_entity(&what("symbol"), payload.get("symbol_ref"))?;
        ensure(
            row.symbol == symbol,
            &what("symbol"),
            format!("stores {:#x}, expected {symbol:#x}", row.symbol),
        )?;
        let build = match record
            .get("applicability")
            .and_then(|applicability| applicability.get("build_refs"))
            .and_then(Value::as_array)
            .map(Vec::as_slice)
        {
            Some([single]) => self.named_entity(&what("build"), Some(single))?,
            _ => NONE,
        };
        ensure(
            row.build == build,
            &what("build"),
            format!("stores {:#x}, expected {build:#x}", row.build),
        )?;
        self.digest(
            &what("code_sha256"),
            payload.get("code_sha256"),
            row.code_sha256,
        )?;
        self.digest(
            &what("normalized_code_sha256"),
            payload.get("normalized_code_sha256"),
            row.normalized_code_sha256,
        )?;
        self.string(&what("object"), payload.get("object"), row.object)?;
        self.string(&what("binding"), payload.get("binding"), row.binding)?;
        let address = match payload.get("address") {
            None => 0,
            Some(value) => value
                .as_u64()
                .ok_or_else(|| mismatch(what("address"), "must be a non-negative integer"))?,
        };
        ensure(
            row.address == address,
            &what("address"),
            format!("stores {}, the payload has {address}", row.address),
        )?;
        match payload.get("source") {
            None => {
                ensure(
                    row.source_file == NONE,
                    &what("source_file"),
                    "NONE expected",
                )?;
                ensure(row.source_line == 0, &what("source_line"), "0 expected")?;
            }
            Some(Value::Object(source)) => {
                self.string(&what("source_file"), source.get("file"), row.source_file)?;
                let line = match source.get("line") {
                    None => 0,
                    Some(value) => value
                        .as_u64()
                        .and_then(|line| u32::try_from(line).ok())
                        .ok_or_else(|| mismatch(what("source_line"), "must fit in u32"))?,
                };
                ensure(
                    row.source_line == line,
                    &what("source_line"),
                    format!("stores {}, the payload has {line}", row.source_line),
                )?;
            }
            Some(_) => return Err(mismatch(what("source"), "must be an object")),
        }

        // Relocations and the mask group (10.1, 10.2).
        let relocations = match payload.get("relocations") {
            None => None,
            Some(Value::Array(relocations)) => Some(relocations),
            Some(_) => return Err(mismatch(what("relocations"), "must be an array")),
        };
        let mut intervals = Vec::new();
        let count = relocations.map_or(0, Vec::len);
        ensure(
            usize::try_from(row.relocs_count).ok() == Some(count),
            &what("relocs_count"),
            format!("stores {}, the payload has {count}", row.relocs_count),
        )?;
        for (position, relocation) in relocations.into_iter().flatten().enumerate() {
            let field = what(&format!("relocations[{position}]"));
            let object = as_object(relocation, &field)?;
            ensure(
                object.len() == 3
                    && ["offset", "width", "type"]
                        .iter()
                        .all(|key| object.contains_key(*key)),
                &field,
                "must have exactly offset, width and type",
            )?;
            let offset = object
                .get("offset")
                .and_then(Value::as_u64)
                .and_then(|offset| u32::try_from(offset).ok())
                .ok_or_else(|| mismatch(&field, "offset must fit in u32"))?;
            let width = object
                .get("width")
                .and_then(Value::as_u64)
                .and_then(|width| u8::try_from(width).ok())
                .filter(|width| *width != 0)
                .ok_or_else(|| mismatch(&field, "width must be 1 to 255"))?;
            let kind = object
                .get("type")
                .and_then(Value::as_u64)
                .and_then(|kind| u16::try_from(kind).ok())
                .ok_or_else(|| mismatch(&field, "type must fit in u16"))?;
            let stored = usize::try_from(row.relocs_start)
                .ok()
                .and_then(|start| start.checked_add(position))
                .and_then(|row| image.relocations.get(row))
                .ok_or_else(|| mismatch(&field, "no such RELOCATIONS row"))?;
            ensure(
                stored.offset == offset && stored.width == width && stored.kind == kind,
                &field,
                "the RELOCATIONS row differs",
            )?;
            intervals.push((u64::from(offset), u64::from(width)));
        }
        let normalized = payload.get("normalized_code_sha256");
        if relocations.is_none() || normalized.is_none() {
            return ensure(
                row.mask_group == NONE,
                &what("mask_group"),
                "NONE expected without relocations or normalized_code_sha256",
            );
        }
        let group = image
            .groups
            .get(usize::try_from(row.mask_group).unwrap_or(usize::MAX))
            .copied()
            .ok_or_else(|| mismatch(what("mask_group"), "a mask group is required"))?;
        ensure(
            u64::from(group.size) == size,
            &what("mask_group"),
            "the group size differs from size",
        )?;
        let mask = canonical_mask(intervals);
        ensure(
            mask.iter().all(|(start, len)| start + len <= size),
            &what("relocations"),
            "the mask extends past size",
        )?;
        let group_mask: Vec<(u64, u64)> = usize::try_from(group.intervals_start)
            .ok()
            .and_then(|start| {
                image
                    .intervals
                    .get(start..)?
                    .get(..usize::try_from(group.intervals_count).ok()?)
            })
            .unwrap_or(&[])
            .iter()
            .map(|(start, len)| (u64::from(*start), u64::from(*len)))
            .collect();
        ensure(
            mask == group_mask,
            &what("mask_group"),
            "the group's mask differs from the canonical mask of the relocations",
        )
    }
}

/// The generation files step 2 and 3 compare with.
struct GenerationFiles {
    manifest: Value,
    manifest_sha256: String,
}

fn load_generation(directory: &Path) -> Result<GenerationFiles> {
    let bytes = read_file(&directory.join("generation.json"))?;
    let manifest: Value = serde_json::from_slice(&bytes)
        .map_err(|error| mismatch("generation.json", error.to_string()))?;
    Ok(GenerationFiles {
        manifest,
        manifest_sha256: sha256_hex(&bytes),
    })
}

/// Steps 2 and 3 of spec section 15. `lines` are the `COLD_RECORDS` lines
/// in `EntityIx` order.
pub(crate) fn project(
    image: &Image<'_>,
    lines: &[String],
    directory: &Path,
    deep: DeepReport,
) -> Result<EquivalenceReport> {
    let generation = load_generation(directory)?;
    let manifest = &generation.manifest;
    let source = &image.meta.source;

    // META.source and generation_id are copied from generation.json.
    ensure(
        source.generation_manifest_sha256 == generation.manifest_sha256,
        "META.source.generation_manifest_sha256",
        "differs from the SHA-256 of generation.json",
    )?;
    let entity_index_sha256 = json_str(manifest, "/entity_index_sha256", "generation.json")?;
    let alias_index_sha256 = json_str(manifest, "/alias_index_sha256", "generation.json")?;
    ensure(
        source.entity_index_sha256 == entity_index_sha256,
        "META.source.entity_index_sha256",
        "differs from generation.json",
    )?;
    ensure(
        source.alias_index_sha256 == alias_index_sha256,
        "META.source.alias_index_sha256",
        "differs from generation.json",
    )?;
    ensure(
        image.meta.generation_id == json_str(manifest, "/generation_id", "generation.json")?,
        "META.generation_id",
        "differs from generation.json",
    )?;
    let shards = manifest
        .get("shards")
        .and_then(Value::as_array)
        .ok_or_else(|| mismatch("generation.json", "shards must be an array"))?;
    let mut expected_shards: Vec<(&str, &str, &Value)> = Vec::with_capacity(shards.len());
    for shard in shards {
        expected_shards.push((
            json_str(shard, "/dataset_id", "generation.json shards")?,
            json_str(shard, "/manifest_sha256", "generation.json shards")?,
            shard
                .get("locator")
                .ok_or_else(|| mismatch("generation.json shards", "locator is required"))?,
        ));
    }
    expected_shards.sort_by(|left, right| left.0.as_bytes().cmp(right.0.as_bytes()));
    ensure(
        source.shards.len() == expected_shards.len(),
        "META.source.shards",
        "differs from the generation.json shards",
    )?;
    for (meta_shard, (dataset_id, manifest_sha256, _)) in source.shards.iter().zip(&expected_shards)
    {
        ensure(
            meta_shard.dataset_id == *dataset_id && meta_shard.manifest_sha256 == *manifest_sha256,
            "META.source.shards",
            format!(
                "entry {:?} differs from generation.json",
                meta_shard.dataset_id
            ),
        )?;
    }

    // Step 2: reconstruct generation-entities.jsonl in canonical order
    // (ascending entity_id, as the Python pipeline writes it).
    let mut records: Vec<(String, Value)> = Vec::with_capacity(lines.len());
    for line in lines {
        let value = parse_canonical_json(line.as_bytes())
            .map_err(|error| mismatch("COLD_RECORDS", error.to_string()))?;
        let entity_id = value
            .get("entity_id")
            .and_then(Value::as_str)
            .ok_or_else(|| mismatch("COLD_RECORDS", "a record has no entity_id"))?
            .to_owned();
        records.push((entity_id, value));
    }
    ensure(
        records.len() == image.entities.len(),
        "COLD_RECORDS",
        "the record count differs from ENTITIES",
    )?;
    let mut order: Vec<usize> = (0..records.len()).collect();
    order.sort_by(|left, right| {
        let left_id = records.get(*left).map_or("", |record| record.0.as_str());
        let right_id = records.get(*right).map_or("", |record| record.0.as_str());
        left_id.as_bytes().cmp(right_id.as_bytes())
    });
    let mut jsonl = String::new();
    let mut canonical_values = Vec::with_capacity(records.len());
    for position in &order {
        let line = lines.get(*position).map_or("", String::as_str);
        jsonl.push_str(line);
        jsonl.push('\n');
        if let Some((_, value)) = records.get(*position) {
            canonical_values.push(value.clone());
        }
    }
    let entities_jsonl_sha256 = sha256_hex(jsonl.as_bytes());
    ensure(
        entities_jsonl_sha256 == json_str(manifest, "/files/entities/sha256", "generation.json")?,
        "generation-entities.jsonl",
        "the SHA-256 of the reconstruction differs from files.entities.sha256",
    )?;
    ensure(
        u64::try_from(records.len()).ok()
            == Some(json_u64(
                manifest,
                "/files/entities/record_count",
                "generation.json",
            )?),
        "generation-entities.jsonl",
        "the record count differs from files.entities.record_count",
    )?;
    let reconstructed_index = jcs_sha256(&Value::Array(canonical_values))
        .map_err(|error| mismatch("generation-entities.jsonl", error.to_string()))?;
    ensure(
        reconstructed_index == entity_index_sha256,
        "generation-entities.jsonl",
        "the JCS digest of the reconstruction differs from entity_index_sha256",
    )?;

    // Step 3: re-derive every hot field.
    let mut entity_ix = HashMap::with_capacity(records.len());
    for (ix, (entity_id, _)) in records.iter().enumerate() {
        let ix = u32::try_from(ix).map_err(|_| Fpk3Error::Overflow { what: "entities" })?;
        if entity_ix.insert(entity_id.clone(), ix).is_some() {
            return Err(mismatch(
                format!("entity {entity_id}"),
                "duplicate entity_id",
            ));
        }
    }
    check_entity_order(&records, &entity_ix)?;
    let mut dataset_ix = HashMap::with_capacity(image.datasets.len());
    for (ix, dataset) in image.datasets.iter().enumerate() {
        let ix = u32::try_from(ix).map_err(|_| Fpk3Error::Overflow { what: "datasets" })?;
        dataset_ix.insert(image.string(dataset.dataset_id), ix);
    }
    let projector = Projector {
        image,
        entity_ix,
        dataset_ix,
    };
    for (ix, (_, record)) in records.iter().enumerate() {
        let ix = u32::try_from(ix).map_err(|_| Fpk3Error::Overflow { what: "entities" })?;
        projector.entity(ix, record)?;
    }
    check_payloads(image, &records)?;
    check_payload_indexes(&projector, &records)?;
    check_samples(image, &records)?;

    // DATASETS: one row per generation.json shard.
    ensure(
        image.datasets.len() == expected_shards.len(),
        "DATASETS",
        "the row count differs from the generation.json shards",
    )?;
    for (row, (dataset_id, manifest_sha256, locator)) in image.datasets.iter().zip(&expected_shards)
    {
        let locator = canonical_json(locator)
            .map_err(|error| mismatch("generation.json shards", error.to_string()))?;
        ensure(
            image.string(row.dataset_id) == *dataset_id
                && image.digest_hex(row.manifest_sha256) == *manifest_sha256
                && image.string(row.locator) == locator,
            &format!("DATASETS {dataset_id}"),
            "differs from the generation.json shard",
        )?;
    }

    let aliases_checked = check_aliases(image, manifest, directory, alias_index_sha256)?;

    Ok(EquivalenceReport {
        deep,
        entities_jsonl_sha256,
        entity_index_sha256: reconstructed_index,
        entities_checked: u64::try_from(records.len()).unwrap_or(u64::MAX),
        aliases_checked,
        datasets_checked: u64::try_from(image.datasets.len()).unwrap_or(u64::MAX),
        shards_verified: 0,
    })
}

/// An id in its split form (section 5.3), which orders ids by value: hex
/// digits sort like the bytes they encode, and an unsplit id comes last.
fn id_key(id: &str) -> (&str, bool, &str) {
    let digest = id
        .len()
        .checked_sub(64)
        .filter(|cut| *cut > 0)
        .and_then(|cut| Some((id.get(..cut)?, id.get(cut..)?)))
        .filter(|(_, tail)| is_digest_hex(tail));
    match digest {
        Some((prefix, tail)) => (prefix, false, tail),
        None => (id, true, ""),
    }
}

/// `ENTITIES` order (section 6.1): entities ascend by the id of the entity
/// they are placed with, then by their own.
fn check_entity_order(records: &[(String, Value)], ids: &HashMap<String, u32>) -> Result<()> {
    let mut previous = None;
    for (id, record) in records {
        let anchor = ["symbol_ref", "type_ref"]
            .iter()
            .filter_map(|field| record.get("payload")?.get(field)?.as_str())
            .find(|anchor| ids.contains_key(*anchor))
            .unwrap_or(id);
        let key = (id_key(anchor), id_key(id));
        ensure(
            previous.is_none_or(|previous| previous < key),
            &format!("entity {id}"),
            "is out of order in ENTITIES",
        )?;
        previous = Some(key);
    }
    Ok(())
}

/// Every payload is the JCS of its record's `payload` field.
fn check_payloads(image: &Image<'_>, records: &[(String, Value)]) -> Result<()> {
    payloads::visit(image, &Limits::default(), |entity, stored| {
        let record = usize::try_from(entity).ok().and_then(|ix| records.get(ix));
        let what = || format!("entity {} payload", image.entity_id(entity));
        let expected = match record.and_then(|(_, record)| record.get("payload")) {
            None => String::new(),
            Some(payload) => {
                canonical_json(payload).map_err(|error| mismatch(what(), error.to_string()))?
            }
        };
        ensure(
            stored == expected.as_bytes(),
            &what(),
            "PAYLOADS bytes differ from the JCS of the payload",
        )
    })?;
    Ok(())
}

/// Re-derive the `KEY_INDEX` segments that depend on payloads (section 11).
/// `MASK_MEMBERS.sample` and `MASK_GROUPS.sampled` (section 10.2): a group is
/// sampled when every member's payload has a sample.
fn check_samples(image: &Image<'_>, records: &[(String, Value)]) -> Result<()> {
    for (row, group) in image.groups.iter().enumerate() {
        let start = usize::try_from(group.members_start).unwrap_or(usize::MAX);
        let count = usize::try_from(group.members_count).unwrap_or(usize::MAX);
        let members = image.members.iter().skip(start).take(count);
        let mut every_member_has_one = true;
        for (stored, _, implementation) in members {
            let entity = usize::try_from(*implementation)
                .ok()
                .and_then(|row| image.impls.get(row))
                .and_then(|row| usize::try_from(row.entity).ok());
            let (entity_id, record) = entity
                .and_then(|entity| records.get(entity))
                .ok_or_else(|| mismatch("MASK_MEMBERS.impl", "no such implementation"))?;
            let what = || format!("entity {entity_id} MASK_MEMBERS.sample");
            let Some(sample) = record.pointer("/payload/normalized_code_sample") else {
                every_member_has_one = false;
                continue;
            };
            let expected: String = stored.iter().map(|byte| format!("{byte:02x}")).collect();
            ensure(
                !group.sampled || sample.as_str() == Some(expected.as_str()),
                &what(),
                format!("stores {expected}, the payload has {sample}"),
            )?;
        }
        ensure(
            group.sampled == every_member_has_one,
            &format!("MASK_GROUPS row {row} sampled"),
            format!("stores {}, expected {every_member_has_one}", group.sampled),
        )?;
    }
    Ok(())
}

fn check_payload_indexes(projector: &Projector<'_, '_>, records: &[(String, Value)]) -> Result<()> {
    let image = projector.image;
    let mut derived: HashMap<&str, Vec<(u32, u32)>> = HashMap::new();
    for name in [
        spec::INDEX_TYPE_NAME,
        spec::INDEX_TYPE_LAYOUT_BY_TYPE,
        spec::INDEX_SYMBOL_NAME,
        spec::INDEX_SEMANTIC_SYMBOL,
    ] {
        derived.insert(name, Vec::new());
    }
    let string_key = |name: &str, index: &str| -> Result<u32> {
        image.find_string(name).ok_or_else(|| {
            mismatch(
                format!("KEY_INDEX {index}"),
                format!("{name:?} is not in STRINGS"),
            )
        })
    };
    for (ix, (_, record)) in records.iter().enumerate() {
        let ix = u32::try_from(ix).map_err(|_| Fpk3Error::Overflow { what: "entities" })?;
        let domain = record.get("domain").and_then(Value::as_str);
        let kind = record.get("record_kind").and_then(Value::as_str);
        let Some(payload) = record.get("payload") else {
            continue;
        };
        let entry: Option<(&str, Vec<u32>)> = match (domain, kind) {
            (Some("type"), Some("structural")) => {
                let mut names: Vec<&str> = payload
                    .get("names")
                    .and_then(Value::as_array)
                    .map(|names| names.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                if let Some(qualified) = payload
                    .get("qualified_name")
                    .and_then(Value::as_str)
                    .filter(|name| !name.is_empty())
                {
                    names.push(qualified);
                }
                names.sort_unstable();
                names.dedup();
                let keys = names
                    .into_iter()
                    .map(|name| string_key(name, spec::INDEX_TYPE_NAME))
                    .collect::<Result<Vec<u32>>>()?;
                Some((spec::INDEX_TYPE_NAME, keys))
            }
            (Some("type"), Some("layout")) => payload
                .get("type_ref")
                .and_then(Value::as_str)
                .and_then(|type_ref| projector.entity_ix.get(type_ref))
                .map(|target| (spec::INDEX_TYPE_LAYOUT_BY_TYPE, vec![*target])),
            (Some("symbol"), Some("symbol")) => payload
                .get("canonical_name")
                .and_then(Value::as_str)
                .map(|name| string_key(name, spec::INDEX_SYMBOL_NAME))
                .transpose()?
                .map(|key| (spec::INDEX_SYMBOL_NAME, vec![key])),
            (Some("semantic"), Some("record")) => payload
                .get("symbol")
                .and_then(Value::as_str)
                .map(|name| string_key(name, spec::INDEX_SEMANTIC_SYMBOL))
                .transpose()?
                .map(|key| (spec::INDEX_SEMANTIC_SYMBOL, vec![key])),
            _ => None,
        };
        if let Some((name, keys)) = entry {
            if let Some(rows) = derived.get_mut(name) {
                rows.extend(keys.into_iter().map(|key| (key, ix)));
            }
        }
    }
    for (name, mut rows) in derived {
        rows.sort_unstable();
        rows.dedup();
        let stored = image
            .indexes
            .iter()
            .find(|index| index.decl.name == name)
            .map(|index| index.rows.as_slice())
            .ok_or_else(|| Fpk3Error::MissingSegment {
                segment: format!("KEY_INDEX {name}"),
            })?;
        ensure(
            stored == rows.as_slice(),
            &format!("KEY_INDEX {name}"),
            format!(
                "{} stored entries differ from {} entries derived from the payloads",
                stored.len(),
                rows.len()
            ),
        )?;
    }
    Ok(())
}

/// `ALIASES` against `generation-aliases.jsonl` (section 13).
fn check_aliases(
    image: &Image<'_>,
    manifest: &Value,
    directory: &Path,
    alias_index_sha256: &str,
) -> Result<u64> {
    let path = json_str(manifest, "/files/aliases/path", "generation.json")?;
    let bytes = read_file(&directory.join(path))?;
    ensure(
        sha256_hex(&bytes) == json_str(manifest, "/files/aliases/sha256", "generation.json")?,
        "generation-aliases.jsonl",
        "the SHA-256 differs from files.aliases.sha256",
    )?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| mismatch("generation-aliases.jsonl", "not valid UTF-8"))?;
    let mut values = Vec::new();
    let mut expected: Vec<(String, String, String)> = Vec::new();
    for line in text.split('\n').filter(|line| !line.is_empty()) {
        let value = parse_canonical_json(line.as_bytes())
            .map_err(|error| mismatch("generation-aliases.jsonl", error.to_string()))?;
        let object = as_object(&value, "generation-aliases.jsonl row")?;
        ensure(
            object.len() == 3,
            "generation-aliases.jsonl row",
            "must have exactly dataset_id, legacy_id and target_ref",
        )?;
        expected.push((
            json_str(&value, "/dataset_id", "generation-aliases.jsonl row")?.to_owned(),
            json_str(&value, "/legacy_id", "generation-aliases.jsonl row")?.to_owned(),
            json_str(&value, "/target_ref", "generation-aliases.jsonl row")?.to_owned(),
        ));
        values.push(value);
    }
    ensure(
        u64::try_from(values.len()).ok()
            == Some(json_u64(
                manifest,
                "/files/aliases/record_count",
                "generation.json",
            )?),
        "generation-aliases.jsonl",
        "the record count differs from files.aliases.record_count",
    )?;
    let digest = jcs_sha256(&Value::Array(values))
        .map_err(|error| mismatch("generation-aliases.jsonl", error.to_string()))?;
    ensure(
        digest == alias_index_sha256,
        "generation-aliases.jsonl",
        "the JCS digest differs from alias_index_sha256",
    )?;
    expected.sort_by(|left, right| {
        (left.0.as_bytes(), left.1.as_bytes()).cmp(&(right.0.as_bytes(), right.1.as_bytes()))
    });
    ensure(
        image.aliases.len() == expected.len(),
        "ALIASES",
        format!(
            "{} rows, the alias index has {}",
            image.aliases.len(),
            expected.len()
        ),
    )?;
    for (row, (dataset_id, legacy_id, target_ref)) in image.aliases.iter().zip(&expected) {
        ensure(
            image.string(row.dataset) == dataset_id
                && image.string(row.legacy_id) == legacy_id
                && image.entity_id(row.entity) == *target_ref,
            &format!("ALIASES ({dataset_id}, {legacy_id})"),
            "differs from generation-aliases.jsonl",
        )?;
    }
    Ok(u64::try_from(expected.len()).unwrap_or(u64::MAX))
}

/// Step 4 of spec section 15: the cross-shard checks of
/// `VerifiedGeneration::load`, and the shard manifest digests in
/// `META.source`.
pub(crate) fn verify_shards(image: &Image<'_>, directory: &Path) -> Result<usize> {
    let verified = VerifiedGeneration::load(directory).map_err(|error| Fpk3Error::Generation {
        detail: error.to_string(),
    })?;
    let generation = verified.generation();
    let source = &image.meta.source;
    ensure(
        generation.manifest_sha256() == source.generation_manifest_sha256,
        "META.source.generation_manifest_sha256",
        "differs from the verified generation manifest",
    )?;
    ensure(
        generation.manifest().shards.len() == source.shards.len(),
        "META.source.shards",
        "the shard count differs from the verified generation",
    )?;
    for shard in &source.shards {
        let verified_shard = verified.shard(&shard.dataset_id).ok_or_else(|| {
            mismatch(
                "META.source.shards",
                format!("shard {:?} was not verified", shard.dataset_id),
            )
        })?;
        ensure(
            verified_shard.manifest_sha256() == shard.manifest_sha256,
            "META.source.shards",
            format!(
                "shard {:?} manifest digest differs from the verified shard",
                shard.dataset_id
            ),
        )?;
    }
    Ok(source.shards.len())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn check(records: &[(&str, Value)]) -> Result<()> {
        let records: Vec<(String, Value)> = records
            .iter()
            .map(|(id, payload)| ((*id).to_owned(), json!({ "payload": payload })))
            .collect();
        let ids = records
            .iter()
            .zip(0..)
            .map(|((id, _), ix)| (id.clone(), ix))
            .collect();
        check_entity_order(&records, &ids)
    }

    #[test]
    fn entities_follow_the_symbol_or_type_they_belong_to() {
        let symbol = ("sym:b", json!({}));
        let instance = (
            "fninst:1",
            json!({"symbol_ref": "sym:b", "type_ref": "type:a"}),
        );
        let layout = ("layout:1", json!({"type_ref": "type:a"}));
        let stray = ("fninst:2", json!({"symbol_ref": "sym:absent"}));
        let other = ("sym:a", json!({}));
        let ty = ("type:a", json!({}));
        let ordered = [stray, other, instance, symbol, layout, ty];
        check(&ordered).unwrap();
        for first in 0..ordered.len() - 1 {
            let mut swapped = ordered.clone();
            swapped.swap(first, first + 1);
            assert!(
                check(&swapped).is_err(),
                "rows {first} and {} swapped",
                first + 1
            );
        }
    }

    #[test]
    fn an_unsplit_id_follows_the_digests_of_its_prefix() {
        let digest = format!("sym:{}", "f".repeat(64));
        let ordered = [(digest.as_str(), json!({})), ("sym:", json!({}))];
        check(&ordered).unwrap();
    }
}
