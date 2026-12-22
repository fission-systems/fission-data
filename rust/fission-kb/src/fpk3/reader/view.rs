//! Entity views rebuilt from hot segments only (spec section 14, "Hot
//! coverage rule").
//!
//! A view is a JSON object with the top-level fields of the canonical record
//! that resolver results use: identity, enums, applicability, trust, claims,
//! datasets, digests, references and the payload. The resolver runs the same
//! query code over a view as over a record from `generation-entities.jsonl`,
//! so both backends return identical results by construction, and the
//! differential test checks that the views are faithful.
//!
//! Absent and empty stay distinct exactly where the format keeps them
//! distinct: `NONE` fields are left out of the view. List fields that the
//! format stores as `ListId 0` for both absent and empty are left out when
//! empty; every resolver query treats an absent list and an empty one alike.

use serde_json::{Map, Value};

use crate::canonical::parse_canonical_json;
use crate::fpk3::deep::spec::{self, SHARING_SHARED};
use crate::fpk3::deep::Fpk3Error;

use super::tables::present;
use super::Fpk3Reader;

type Result<T> = std::result::Result<T, Fpk3Error>;

/// Bit 0 of `ENTITIES.flags`: `applicability_scopes` is present.
const FLAG_APPLICABILITY_SCOPES: u8 = 1;
/// Bit 0 of a `CLAIMS` row's flags: `attestation_refs` is present.
const FLAG_ATTESTATION_REFS: u32 = 1;

fn invalid_enum(row: u32, field: &'static str, value: u8) -> Fpk3Error {
    Fpk3Error::InvalidValue {
        segment: "ENTITIES",
        row: u64::from(row),
        field,
        detail: format!("{value} is not in the enum table"),
    }
}

impl Fpk3Reader {
    fn strings(&self, list: u32) -> Result<Value> {
        self.list(list)?
            .into_iter()
            .map(|id| self.string(id).map(Value::String))
            .collect()
    }

    fn refs(&self, list: u32) -> Result<Value> {
        self.list(list)?
            .into_iter()
            .map(|id| self.ref_text(id).map(Value::String))
            .collect()
    }

    fn entity_ids(&self, list: u32) -> Result<Value> {
        self.list(list)?
            .into_iter()
            .map(|id| self.entity_id(id).map(Value::String))
            .collect()
    }

    fn datasets(&self, list: u32) -> Result<Value> {
        self.list(list)?
            .into_iter()
            .map(|id| self.dataset_id(id).map(Value::String))
            .collect()
    }

    fn target_object(&self, index: u32) -> Result<Value> {
        let (strings, pointer_width) = self.target(index)?;
        let names = [
            "architecture",
            "os",
            "binary_format",
            "abi_ref",
            "data_model",
            "endianness",
        ];
        let mut object = Map::new();
        for (name, id) in names.into_iter().zip(strings) {
            object.insert(name.to_owned(), Value::String(self.string(id)?));
        }
        object.insert("pointer_width".to_owned(), Value::from(pointer_width));
        Ok(Value::Object(object))
    }

    fn targets(&self, list: u32) -> Result<Value> {
        self.list(list)?
            .into_iter()
            .map(|id| self.target_object(id))
            .collect()
    }

    /// Insert a list field of an `APPLICABILITY` or `TRUST_SCOPES` row,
    /// where `NONE` means the key is absent.
    fn insert_constraint(
        &self,
        object: &mut Map<String, Value>,
        key: &str,
        list: u32,
        build: impl Fn(&Self, u32) -> Result<Value>,
    ) -> Result<()> {
        if let Some(list) = present(list) {
            object.insert(key.to_owned(), build(self, list)?);
        }
        Ok(())
    }

    fn applicability_object(&self, index: u32) -> Result<Value> {
        let [languages, targets, build_refs, conditions] = self.applicability(index)?;
        let mut object = Map::new();
        self.insert_constraint(&mut object, "languages", languages, Self::strings)?;
        self.insert_constraint(&mut object, "targets", targets, Self::targets)?;
        self.insert_constraint(&mut object, "build_refs", build_refs, Self::entity_ids)?;
        self.insert_constraint(&mut object, "conditions", conditions, Self::strings)?;
        Ok(Value::Object(object))
    }

    fn scope_object(&self, index: u32) -> Result<Value> {
        let [verification, consumer_policy, languages, targets, build_refs, conditions, attestation_refs, conflict_refs, scope_id] =
            self.trust_scope(index)?;
        let mut object = Map::new();
        if let Some(id) = present(verification) {
            object.insert("verification".to_owned(), Value::String(self.string(id)?));
        }
        if let Some(id) = present(consumer_policy) {
            object.insert(
                "consumer_policy".to_owned(),
                Value::String(self.string(id)?),
            );
        }
        self.insert_constraint(&mut object, "languages", languages, Self::strings)?;
        self.insert_constraint(&mut object, "targets", targets, Self::targets)?;
        self.insert_constraint(&mut object, "build_refs", build_refs, Self::entity_ids)?;
        self.insert_constraint(&mut object, "conditions", conditions, Self::strings)?;
        self.insert_constraint(
            &mut object,
            "attestation_refs",
            attestation_refs,
            Self::refs,
        )?;
        self.insert_constraint(&mut object, "conflict_refs", conflict_refs, Self::refs)?;
        if let Some(id) = present(scope_id) {
            object.insert("scope_id".to_owned(), Value::String(self.digest_hex(id)?));
        }
        Ok(Value::Object(object))
    }

    fn trust_object(&self, index: u32) -> Result<Value> {
        let [origin, derivation, scopes] = self.trust(index)?;
        let mut object = Map::new();
        if let Some(id) = present(origin) {
            object.insert("origin".to_owned(), Value::String(self.string(id)?));
        }
        if let Some(id) = present(derivation) {
            object.insert("derivation".to_owned(), Value::String(self.string(id)?));
        }
        let scopes = self
            .list(scopes)?
            .into_iter()
            .map(|id| self.scope_object(id))
            .collect::<Result<Vec<_>>>()?;
        object.insert("scopes".to_owned(), Value::Array(scopes));
        Ok(Value::Object(object))
    }

    fn claim_object(&self, index: u32) -> Result<Value> {
        let [dataset_id, record_id, claim_sha256, record_sha256, attestation_refs, flags] =
            self.claim(index)?;
        let mut object = Map::new();
        if let Some(id) = present(dataset_id) {
            object.insert("dataset_id".to_owned(), Value::String(self.dataset_id(id)?));
        }
        if let Some(id) = present(record_id) {
            object.insert("record_id".to_owned(), Value::String(self.ref_text(id)?));
        }
        if let Some(id) = present(claim_sha256) {
            object.insert(
                "claim_sha256".to_owned(),
                Value::String(self.digest_hex(id)?),
            );
        }
        if let Some(id) = present(record_sha256) {
            object.insert(
                "record_sha256".to_owned(),
                Value::String(self.digest_hex(id)?),
            );
        }
        if flags & FLAG_ATTESTATION_REFS != 0 {
            object.insert("attestation_refs".to_owned(), self.refs(attestation_refs)?);
        }
        Ok(Value::Object(object))
    }

    /// The hot view of entity `index`.
    pub(crate) fn entity_view(&self, index: u32) -> Result<Value> {
        let row = self.entity(index)?;
        let (domain, kinds) = spec::DOMAINS
            .iter()
            .find(|(_, value, _)| *value == row.domain)
            .map(|(name, _, kinds)| (*name, *kinds))
            .ok_or_else(|| invalid_enum(index, "domain", row.domain))?;
        let record_kind = kinds
            .iter()
            .find(|(_, value)| *value == row.record_kind)
            .map(|(name, _)| *name)
            .ok_or_else(|| invalid_enum(index, "record_kind", row.record_kind))?;
        let sharing = spec::SHARING
            .iter()
            .find(|(_, value)| *value == row.sharing)
            .map(|(name, _)| *name)
            .ok_or_else(|| invalid_enum(index, "sharing", row.sharing))?;

        let mut object = Map::new();
        let mut put = |key: &str, value: Value| {
            object.insert(key.to_owned(), value);
        };
        put("entity_id", Value::String(self.ref_text(row.reference)?));
        put("domain", Value::String(domain.to_owned()));
        put("record_kind", Value::String(record_kind.to_owned()));
        put("sharing", Value::String(sharing.to_owned()));
        let strings = [("language", row.language), ("schema", row.schema)];
        for (key, id) in strings {
            if let Some(id) = present(id) {
                put(key, Value::String(self.string(id)?));
            }
        }
        let references = [
            ("library_ref", row.library_ref),
            ("record_id", row.record_id),
        ];
        for (key, id) in references {
            if let Some(id) = present(id) {
                put(key, Value::String(self.ref_text(id)?));
            }
        }
        let digests = [
            ("content_sha256", row.content_sha256),
            ("claim_sha256", row.claim_sha256),
            ("record_sha256", row.record_sha256),
        ];
        for (key, id) in digests {
            if let Some(id) = present(id) {
                put(key, Value::String(self.digest_hex(id)?));
            }
        }
        if let Some(id) = present(row.dataset_id) {
            put("dataset_id", Value::String(self.dataset_id(id)?));
        }
        let lists = [
            ("dataset_ids", self.datasets(row.dataset_ids)?),
            ("evidence_refs", self.refs(row.evidence_refs)?),
            ("attestation_refs", self.refs(row.attestation_refs)?),
            ("legacy_ids", self.strings(row.legacy_ids)?),
        ];
        for (key, value) in lists {
            if value.as_array().is_some_and(|items| !items.is_empty()) {
                put(key, value);
            }
        }
        if let Some(id) = present(row.applicability) {
            put("applicability", self.applicability_object(id)?);
        }
        if row.flags & FLAG_APPLICABILITY_SCOPES != 0 {
            let scopes = self
                .list(row.applicability_scopes)?
                .into_iter()
                .map(|id| self.applicability_object(id))
                .collect::<Result<Vec<_>>>()?;
            put("applicability_scopes", Value::Array(scopes));
        }
        if let Some(id) = present(row.trust) {
            put("trust", self.trust_object(id)?);
        }
        let claims = self
            .list(row.claims)?
            .into_iter()
            .map(|id| self.claim_object(id))
            .collect::<Result<Vec<_>>>()?;
        if !claims.is_empty() {
            if row.sharing == SHARING_SHARED {
                let mut projection = Map::new();
                projection.insert("claims".to_owned(), Value::Array(claims));
                put("projection", Value::Object(projection));
            } else {
                put("members", Value::Array(claims));
            }
        }
        if let Some(payload) = self.payload_value(index)? {
            put("payload", payload);
        }
        Ok(Value::Object(object))
    }

    /// The payload of entity `index`, parsed; `None` when it has none.
    pub(crate) fn payload_value(&self, index: u32) -> Result<Option<Value>> {
        let payload = self.payload(index)?;
        if payload.is_empty() {
            return Ok(None);
        }
        // The same parser as the JSONL backend, so numbers and strings come
        // back as identical `Value`s.
        parse_canonical_json(&payload)
            .map(Some)
            .map_err(|error| Fpk3Error::InvalidValue {
                segment: "PAYLOADS",
                row: u64::from(index),
                field: "payload",
                detail: error.to_string(),
            })
    }
}
