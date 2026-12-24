//! What resolver queries read from an entity, whatever holds it.
//!
//! The query rules (candidate checks, provenance fallbacks, trust) live once
//! in `resolver.rs`. They read entities through [`Entity`], which is either
//! a record of a loaded generation or a row of an FPK3 image. A row reads
//! only the fields a query asks for.

use std::borrow::Cow;
use std::collections::BTreeSet;

use serde::{Deserialize, Deserializer};
use serde_json::Value;

use crate::byte_identification::masked_bytes;
use crate::canonical::StrictValue;
use crate::error::{Error, Result};
use crate::target::{parse_targets, ConsumerContext};
use crate::trust::{resolve_trust_object, TrustDecision, TrustQuery};

use super::fpk3::RowEntity;
use super::{string_array, string_field, value_array};

/// A consumer context prepared once per resolver call.
pub(super) struct Query<'a> {
    pub(super) context: &'a ConsumerContext,
    pub(super) target_keys: BTreeSet<String>,
}

impl<'a> Query<'a> {
    pub(super) fn new(context: &'a ConsumerContext) -> Result<Self> {
        Ok(Self {
            context,
            target_keys: context.target_keys()?,
        })
    }

    pub(super) fn trust<'q>(&'q self, build_refs: &'q BTreeSet<String>) -> TrustQuery<'q> {
        TrustQuery {
            languages: &self.context.languages,
            targets: &self.target_keys,
            build_refs,
            conditions: &self.context.conditions,
        }
    }

    /// The build refs trust is evaluated for: the consumer's, or the
    /// candidate's own when the consumer names none.
    fn build_refs_or(&self, candidate: impl FnOnce() -> Vec<String>) -> Cow<'_, BTreeSet<String>> {
        if self.context.build_refs.is_empty() {
            Cow::Owned(candidate().into_iter().collect())
        } else {
            Cow::Borrowed(&self.context.build_refs)
        }
    }
}

/// An applicability object, validated and ready to be matched.
pub(super) struct Applicability {
    languages: Option<BTreeSet<String>>,
    target_keys: Option<BTreeSet<String>>,
    pub(super) build_refs: Vec<String>,
}

impl Applicability {
    pub(super) fn from_value(applicability: &Value) -> Result<Self> {
        let object = applicability
            .as_object()
            .ok_or_else(|| Error::Target("applicability must be an object".into()))?;
        let languages = object
            .get("languages")
            .map(|languages| {
                languages
                    .as_array()
                    .ok_or_else(|| {
                        Error::Target("applicability languages must be an array".into())
                    })?
                    .iter()
                    .map(|item| {
                        item.as_str()
                            .map(str::to_owned)
                            .ok_or_else(|| Error::Target("language must be a string".into()))
                    })
                    .collect::<Result<_>>()
            })
            .transpose()?;
        let target_keys = object
            .get("targets")
            .map(|targets| {
                parse_targets(targets)?
                    .iter()
                    .map(|target| target.canonical_key())
                    .collect::<Result<_>>()
            })
            .transpose()?;
        Ok(Self {
            languages,
            target_keys,
            build_refs: string_array(applicability, "build_refs"),
        })
    }

    pub(super) fn matches(&self, query: &Query<'_>) -> bool {
        let covers = |scope: &Option<BTreeSet<String>>, wanted: &BTreeSet<String>| match scope {
            None => true,
            Some(values) => !wanted.is_empty() && wanted.is_subset(values),
        };
        covers(&self.languages, &query.context.languages)
            && covers(&self.target_keys, &query.target_keys)
    }

    /// The languages, if the targets cover the query's, whatever the query's
    /// languages are.
    fn languages_if_targets(&self, query: &Query<'_>) -> Option<BTreeSet<String>> {
        let covered = self.target_keys.as_ref().is_none_or(|targets| {
            !query.target_keys.is_empty() && query.target_keys.is_subset(targets)
        });
        covered.then(|| self.languages.clone().unwrap_or_default())
    }
}

/// A text field of an entity.
#[derive(Debug, Clone, Copy)]
pub(super) enum Text {
    Domain,
    RecordKind,
    Sharing,
    Schema,
    Language,
    LibraryRef,
    RecordId,
    DatasetId,
    ClaimSha256,
    RecordSha256,
}

impl Text {
    fn key(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::RecordKind => "record_kind",
            Self::Sharing => "sharing",
            Self::Schema => "schema",
            Self::Language => "language",
            Self::LibraryRef => "library_ref",
            Self::RecordId => "record_id",
            Self::DatasetId => "dataset_id",
            Self::ClaimSha256 => "claim_sha256",
            Self::RecordSha256 => "record_sha256",
        }
    }
}

/// A list field of an entity.
#[derive(Debug, Clone, Copy)]
pub(super) enum Texts {
    DatasetIds,
    EvidenceRefs,
    AttestationRefs,
}

impl Texts {
    fn key(self) -> &'static str {
        match self {
            Self::DatasetIds => "dataset_ids",
            Self::EvidenceRefs => "evidence_refs",
            Self::AttestationRefs => "attestation_refs",
        }
    }
}

/// One shard claim as stored, before the provenance fallbacks.
pub(super) struct RawClaim {
    pub(super) dataset_id: Option<String>,
    pub(super) record_id: Option<String>,
    pub(super) claim_sha256: Option<String>,
    pub(super) record_sha256: Option<String>,
    pub(super) attestation_refs: Vec<String>,
}

/// The payload fields function queries use.
#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct FunctionPayload {
    pub(super) code_sha256: Option<String>,
    pub(super) normalized_code_sha256: Option<String>,
    pub(super) size: Option<u64>,
    pub(super) symbol_ref: Option<String>,
    pub(super) instance_ref: Option<String>,
    /// The FPK3 rows of `symbol_ref` and `instance_ref`, when known.
    #[serde(skip)]
    pub(super) symbol_row: Option<u32>,
    #[serde(skip)]
    pub(super) instance_row: Option<u32>,
}

impl From<&Value> for FunctionPayload {
    fn from(payload: &Value) -> Self {
        Self {
            code_sha256: string_field(payload, "code_sha256"),
            normalized_code_sha256: string_field(payload, "normalized_code_sha256"),
            size: payload.get("size").and_then(Value::as_u64),
            symbol_ref: string_field(payload, "symbol_ref"),
            instance_ref: string_field(payload, "instance_ref"),
            symbol_row: None,
            instance_row: None,
        }
    }
}

/// The names of a symbol payload.
#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct SymbolPayload {
    canonical_name: Option<String>,
    mangled: Option<String>,
}

impl SymbolPayload {
    pub(super) fn name(self) -> Option<String> {
        self.canonical_name.or(self.mangled)
    }
}

impl From<&Value> for SymbolPayload {
    fn from(payload: &Value) -> Self {
        Self {
            canonical_name: string_field(payload, "canonical_name"),
            mangled: string_field(payload, "mangled"),
        }
    }
}

/// The definition a function instance belongs to.
#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct InstancePayload {
    pub(super) definition_ref: Option<String>,
}

impl From<&Value> for InstancePayload {
    fn from(payload: &Value) -> Self {
        Self {
            definition_ref: string_field(payload, "definition_ref"),
        }
    }
}

/// The payload fields of a structural type.
pub(super) struct StructuralPayload {
    pub(super) kind: Option<String>,
    pub(super) qualified_name: Option<String>,
    pub(super) names: Vec<String>,
}

impl From<&Value> for StructuralPayload {
    fn from(payload: &Value) -> Self {
        Self {
            kind: string_field(payload, "kind"),
            qualified_name: string_field(payload, "qualified_name"),
            names: string_array(payload, "names"),
        }
    }
}

fn strict<'de, D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Value, D::Error> {
    StrictValue::deserialize(deserializer).map(StrictValue::into_value)
}

fn strict_option<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<Value>, D::Error> {
    strict(deserializer).map(Some)
}

fn strict_array<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Vec<Value>, D::Error> {
    match strict(deserializer)? {
        Value::Array(items) => Ok(items),
        // Like `value_array`: anything but an array reads as empty.
        _ => Ok(Vec::new()),
    }
}

/// The payload fields of a type layout.
#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct LayoutPayload {
    pub(super) type_ref: Option<String>,
    #[serde(deserialize_with = "strict_option")]
    pub(super) layout: Option<Value>,
    #[serde(deserialize_with = "strict_array")]
    pub(super) fields: Vec<Value>,
    #[serde(deserialize_with = "strict_array")]
    pub(super) enumerators: Vec<Value>,
    #[serde(deserialize_with = "strict_array")]
    pub(super) parameters: Vec<Value>,
    pub(super) return_type: Option<String>,
    pub(super) return_type_canonical: Option<String>,
    pub(super) variadic: Option<bool>,
    pub(super) underlying_type: Option<String>,
    pub(super) layout_sha256: Option<String>,
    pub(super) structural_sha256: Option<String>,
    /// The FPK3 row of `type_ref`, which then stands in for its text.
    #[serde(skip)]
    pub(super) type_row: Option<u32>,
}

impl LayoutPayload {
    /// Whether this is a layout of `structural`.
    pub(super) fn describes(&self, structural: &Entity<'_>) -> bool {
        match structural {
            Entity::Record(entity) => {
                self.type_ref.is_some()
                    && self.type_ref.as_deref() == entity.get("entity_id").and_then(Value::as_str)
            }
            Entity::Row(row) => self.type_row == Some(row.index()),
        }
    }
}

impl From<&Value> for LayoutPayload {
    fn from(payload: &Value) -> Self {
        Self {
            type_ref: string_field(payload, "type_ref"),
            layout: payload.get("layout").cloned(),
            fields: value_array(payload, "fields"),
            enumerators: value_array(payload, "enumerators"),
            parameters: value_array(payload, "parameters"),
            return_type: string_field(payload, "return_type"),
            return_type_canonical: string_field(payload, "return_type_canonical"),
            variadic: payload.get("variadic").and_then(Value::as_bool),
            underlying_type: string_field(payload, "underlying_type"),
            layout_sha256: string_field(payload, "layout_sha256"),
            structural_sha256: string_field(payload, "structural_sha256"),
            type_row: None,
        }
    }
}

/// An entity of either backend.
pub(super) enum Entity<'a> {
    Record(&'a Value),
    Row(RowEntity<'a>),
}

impl<'a> Entity<'a> {
    pub(super) fn entity_id(&self) -> Result<String> {
        match self {
            Self::Record(entity) => string_field(entity, "entity_id")
                .ok_or_else(|| Error::Generation("entity missing entity_id".into())),
            Self::Row(row) => Ok(row.entity_id().to_owned()),
        }
    }

    pub(super) fn text(&self, field: Text) -> Result<Option<String>> {
        match self {
            Self::Record(entity) => Ok(string_field(entity, field.key())),
            Self::Row(row) => row.text(field),
        }
    }

    pub(super) fn texts(&self, field: Texts) -> Result<Vec<String>> {
        match self {
            Self::Record(entity) => Ok(string_array(entity, field.key())),
            Self::Row(row) => row.texts(field),
        }
    }

    /// `applicability.build_refs`.
    pub(super) fn build_refs(&self) -> Result<Vec<String>> {
        match self {
            Self::Record(entity) => Ok(entity
                .get("applicability")
                .map(|applicability| string_array(applicability, "build_refs"))
                .unwrap_or_default()),
            Self::Row(row) => Ok(row
                .applicability()?
                .map(|applicability| applicability.build_refs.clone())
                .unwrap_or_default()),
        }
    }

    /// The `build_refs` of every entry of `applicability_scopes`.
    pub(super) fn scoped_build_refs(&self) -> Result<Vec<String>> {
        match self {
            Self::Record(entity) => Ok(entity
                .get("applicability_scopes")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .flat_map(|scope| string_array(scope, "build_refs"))
                .collect()),
            Self::Row(row) => Ok(row
                .applicability_scopes()?
                .into_iter()
                .flatten()
                .flat_map(|scope| scope.build_refs.clone())
                .collect()),
        }
    }

    pub(super) fn matches_targets(&self, query: &Query<'_>) -> Result<bool> {
        match self {
            Self::Record(entity) => {
                if let Some(scopes) = entity.get("applicability_scopes").and_then(Value::as_array) {
                    for scope in scopes {
                        if Applicability::from_value(scope)?.matches(query) {
                            return Ok(true);
                        }
                    }
                    return Ok(false);
                }
                match entity.get("applicability") {
                    Some(applicability) => {
                        Ok(Applicability::from_value(applicability)?.matches(query))
                    }
                    None => Ok(false),
                }
            }
            Self::Row(row) => {
                if let Some(scopes) = row.applicability_scopes()? {
                    return Ok(scopes.iter().any(|scope| scope.matches(query)));
                }
                Ok(row
                    .applicability()?
                    .is_some_and(|applicability| applicability.matches(query)))
            }
        }
    }

    /// For a query that does not know the language: the languages of the first
    /// applicability that covers its targets, or `None` if none does.
    pub(super) fn languages_for_targets(
        &self,
        query: &Query<'_>,
    ) -> Result<Option<BTreeSet<String>>> {
        match self {
            Self::Record(entity) => {
                if let Some(scopes) = entity.get("applicability_scopes").and_then(Value::as_array) {
                    for scope in scopes {
                        let scope = Applicability::from_value(scope)?;
                        if let Some(languages) = scope.languages_if_targets(query) {
                            return Ok(Some(languages));
                        }
                    }
                    return Ok(None);
                }
                match entity.get("applicability") {
                    Some(applicability) => {
                        Ok(Applicability::from_value(applicability)?.languages_if_targets(query))
                    }
                    None => Ok(None),
                }
            }
            Self::Row(row) => {
                if let Some(scopes) = row.applicability_scopes()? {
                    return Ok(scopes
                        .iter()
                        .find_map(|scope| scope.languages_if_targets(query)));
                }
                Ok(row
                    .applicability()?
                    .and_then(|applicability| applicability.languages_if_targets(query)))
            }
        }
    }

    /// The trust decision for the consumer context as given.
    pub(super) fn trust_as_given(&self, query: &Query<'_>) -> Result<TrustDecision> {
        self.resolve_trust(&query.trust(&query.context.build_refs))
    }

    /// The trust decision with the candidate's own builds standing in when
    /// the consumer names none.
    pub(super) fn trust(&self, query: &Query<'_>) -> Result<TrustDecision> {
        let build_refs = self.trust_build_refs(query)?;
        self.resolve_trust(&query.trust(&build_refs))
    }

    pub(super) fn trust_build_refs<'q>(
        &self,
        query: &'q Query<'_>,
    ) -> Result<Cow<'q, BTreeSet<String>>> {
        let candidate = if query.context.build_refs.is_empty() {
            self.build_refs()?
        } else {
            Vec::new()
        };
        Ok(query.build_refs_or(|| candidate))
    }

    fn resolve_trust(&self, query: &TrustQuery<'_>) -> Result<TrustDecision> {
        match self {
            Self::Record(entity) => {
                let label = entity
                    .get("entity_id")
                    .and_then(Value::as_str)
                    .unwrap_or("<missing>");
                resolve_trust_object(entity.get("trust"), query, label)
            }
            Self::Row(row) => row.resolve_trust(query),
        }
    }

    pub(super) fn claims(&self) -> Result<Vec<RawClaim>> {
        match self {
            Self::Record(entity) => {
                let shared = entity.get("sharing").and_then(Value::as_str) == Some("shared");
                let claims = if shared {
                    entity
                        .get("projection")
                        .and_then(|projection| projection.get("claims"))
                } else {
                    entity.get("members")
                };
                Ok(claims
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .map(|claim| RawClaim {
                        dataset_id: string_field(claim, "dataset_id"),
                        record_id: string_field(claim, "record_id"),
                        claim_sha256: string_field(claim, "claim_sha256"),
                        record_sha256: string_field(claim, "record_sha256"),
                        attestation_refs: string_array(claim, "attestation_refs"),
                    })
                    .collect())
            }
            Self::Row(row) => row.claims(),
        }
    }

    /// The whole payload.
    pub(super) fn payload(&self) -> Result<Option<Cow<'a, Value>>> {
        match self {
            Self::Record(entity) => Ok(entity.get("payload").map(Cow::Borrowed)),
            Self::Row(row) => Ok(row.payload()?.map(Cow::Owned)),
        }
    }

    /// The payload fields `T` names; the rest is not materialized.
    pub(super) fn payload_as<T>(&self) -> Result<Option<T>>
    where
        T: serde::de::DeserializeOwned + for<'v> From<&'v Value>,
    {
        match self {
            Self::Record(entity) => Ok(entity.get("payload").map(T::from)),
            Self::Row(row) => row.payload_as(),
        }
    }

    pub(super) fn function(&self) -> Result<Option<FunctionPayload>> {
        match self {
            Self::Record(_) => self.payload_as(),
            Self::Row(row) => row.function(),
        }
    }

    /// Bytes of a function implementation that relocation normalization zeroes.
    pub(super) fn masked_bytes(&self, size: u64) -> Result<u64> {
        match self {
            Self::Record(entity) => Ok(entity
                .get("payload")
                .map_or(0, |payload| masked_bytes(payload, size))),
            Self::Row(row) => row.masked_bytes(size),
        }
    }

    pub(super) fn structural(&self) -> Result<Option<StructuralPayload>> {
        match self {
            Self::Record(entity) => Ok(entity.get("payload").map(StructuralPayload::from)),
            Self::Row(row) => row.structural(),
        }
    }

    pub(super) fn layout(&self) -> Result<Option<LayoutPayload>> {
        match self {
            Self::Record(entity) => Ok(entity.get("payload").map(LayoutPayload::from)),
            Self::Row(row) => row.layout().map(Some),
        }
    }
}
