//! Trust projection contract validation and consumer policy resolution.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::canonical::jcs_sha256;
use crate::error::{Error, Result};
use crate::target::{parse_targets, ConsumerContext};

pub const ORIGINS: &[&str] = &["unknown", "identified", "source_verified"];
pub const DERIVATIONS: &[&str] = &[
    "manual",
    "deterministic_generated",
    "ai_assisted",
    "measured",
];
const VERIFICATIONS: &[&str] = &["unverified", "reviewed", "tested", "proven", "conflicting"];
const POLICIES: &[&str] = &[
    "blocked",
    "display_only",
    "hint",
    "strong_hint",
    "authoritative",
];
pub const PROJECTION_SCHEMA: &str = "fission-kb/shared-entity-projection/1";

pub(crate) fn policy_rank(policy: &str) -> u8 {
    match policy {
        "blocked" => 0,
        "display_only" => 1,
        "hint" => 2,
        "strong_hint" => 3,
        "authoritative" => 4,
        _ => u8::MAX,
    }
}

/// Maximum consumer policy permitted by verification and origin cap.
pub fn max_consumer_policy(origin: &str, verification: &str) -> Result<&'static str> {
    let base: &'static str = match verification {
        "conflicting" | "unverified" => "blocked",
        "reviewed" => "hint",
        "tested" => "strong_hint",
        "proven" => "authoritative",
        _ => {
            return Err(Error::Trust(format!(
                "unsupported verification {verification:?}"
            )))
        }
    };
    let cap: &'static str = match origin {
        "unknown" => "blocked",
        "identified" => "hint",
        "source_verified" => "authoritative",
        _ => return Err(Error::Trust(format!("unsupported origin {origin:?}"))),
    };
    Ok(if policy_rank(base) <= policy_rank(cap) {
        base
    } else {
        cap
    })
}

/// Fail closed when a stored policy exceeds its verification/origin ceiling.
pub fn validate_consumer_policy(origin: &str, verification: &str, policy: &str) -> Result<()> {
    if !POLICIES.contains(&policy) {
        return Err(Error::Trust(format!(
            "unsupported consumer_policy {policy:?}"
        )));
    }
    let ceiling = max_consumer_policy(origin, verification)?;
    if policy_rank(policy) > policy_rank(ceiling) {
        return Err(Error::Trust(format!(
            "consumer_policy {policy:?} exceeds ceiling {ceiling:?} for origin={origin:?} verification={verification:?}"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustDecision {
    pub verification: String,
    pub consumer_policy: String,
    pub scope_id: Option<String>,
    pub reason: Option<String>,
}

impl TrustDecision {
    /// Whether the consumer policy permits applying this knowledge in analysis.
    /// `blocked` and `display_only` are not analysis-usable.
    #[must_use]
    pub fn is_analysis_usable(&self) -> bool {
        matches!(
            self.consumer_policy.as_str(),
            "hint" | "strong_hint" | "authoritative"
        )
    }

    fn blocked(reason: &str) -> Self {
        Self {
            verification: "unverified".into(),
            consumer_policy: "blocked".into(),
            scope_id: None,
            reason: Some(reason.into()),
        }
    }
}

/// The applicability of one trust scope: a product over four dimensions, in
/// which `None` leaves a dimension unconstrained. Targets are canonical JSON.
#[doc(hidden)]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScopeSet {
    pub languages: Option<BTreeSet<String>>,
    pub targets: Option<BTreeSet<String>>,
    pub build_refs: Option<BTreeSet<String>>,
    pub conditions: Option<BTreeSet<String>>,
}

impl ScopeSet {
    fn from_value(value: &Value) -> Result<Self> {
        let object = value
            .as_object()
            .ok_or_else(|| Error::Trust("applicability scope must be an object".into()))?;
        let strings = |key: &str| -> Result<Option<BTreeSet<String>>> {
            let Some(item) = object.get(key) else {
                return Ok(None);
            };
            let array = item
                .as_array()
                .ok_or_else(|| Error::Trust(format!("scope {key} must be an array")))?;
            if array.is_empty() {
                return Err(Error::Trust(format!("scope {key} must not be empty")));
            }
            let mut values = BTreeSet::new();
            for entry in array {
                let text = entry
                    .as_str()
                    .ok_or_else(|| Error::Trust(format!("scope {key} entries must be strings")))?;
                if text.is_empty() {
                    return Err(Error::Trust(format!(
                        "scope {key} entries must be non-empty"
                    )));
                }
                values.insert(text.to_owned());
            }
            Ok(Some(values))
        };
        let languages = strings("languages")?;
        let build_refs = strings("build_refs")?;
        let conditions = strings("conditions")?;
        let targets = if let Some(targets_value) = object.get("targets") {
            let parsed = parse_targets(targets_value)?;
            let mut values = BTreeSet::new();
            for target in parsed {
                values.insert(target.canonical_key()?);
            }
            Some(values)
        } else {
            None
        };
        if languages.is_none() && targets.is_none() && build_refs.is_none() && conditions.is_none()
        {
            return Err(Error::Trust(
                "trust scope must constrain at least one dimension".into(),
            ));
        }
        Ok(Self {
            languages,
            targets,
            build_refs,
            conditions,
        })
    }

    /// The dimensions, in the order of [`ScopeSet::from_dimensions`].
    #[must_use]
    pub fn dimensions(&self) -> [&Option<BTreeSet<String>>; 4] {
        [
            &self.languages,
            &self.targets,
            &self.build_refs,
            &self.conditions,
        ]
    }

    #[must_use]
    pub fn from_dimensions(dimensions: [Option<BTreeSet<String>>; 4]) -> Self {
        let [languages, targets, build_refs, conditions] = dimensions;
        Self {
            languages,
            targets,
            build_refs,
            conditions,
        }
    }

    /// The contexts in both scopes, if there are any.
    #[must_use]
    pub fn intersect(&self, other: &Self) -> Option<Self> {
        let mut result: [Option<BTreeSet<String>>; 4] = Default::default();
        for (slot, (left, right)) in result
            .iter_mut()
            .zip(self.dimensions().into_iter().zip(other.dimensions()))
        {
            *slot = match (left, right) {
                (None, other) | (other, None) => other.clone(),
                (Some(a), Some(b)) => {
                    let common: BTreeSet<String> = a.intersection(b).cloned().collect();
                    if common.is_empty() {
                        return None;
                    }
                    Some(common)
                }
            };
        }
        Some(Self::from_dimensions(result))
    }

    /// Whether every context in `inner` is also in this scope.
    #[must_use]
    pub fn covers(&self, inner: &Self) -> bool {
        self.dimensions()
            .into_iter()
            .zip(inner.dimensions())
            .all(|(outer, inner)| match (outer, inner) {
                (None, _) => true,
                (Some(_), None) => false,
                (Some(outer), Some(inner)) => inner.is_subset(outer),
            })
    }

    /// Mirror Python `scope_covers(scope, query)` for explicit consumer context.
    fn covers_matches(
        &self,
        context_languages: &BTreeSet<String>,
        context_targets: &BTreeSet<String>,
        context_build_refs: &BTreeSet<String>,
        context_conditions: &BTreeSet<String>,
    ) -> bool {
        fn covered(scope: &Option<BTreeSet<String>>, query: &BTreeSet<String>) -> bool {
            match scope {
                None => true,
                Some(values) => !query.is_empty() && query.is_subset(values),
            }
        }
        covered(&self.languages, context_languages)
            && covered(&self.targets, context_targets)
            && covered(&self.build_refs, context_build_refs)
            && covered(&self.conditions, context_conditions)
    }
}

fn applicability_value(scope: &Value) -> Result<Value> {
    let object = scope
        .as_object()
        .ok_or_else(|| Error::Trust("trust scope must be an object".into()))?;
    let mut applicability = serde_json::Map::new();
    for key in ["languages", "targets", "build_refs", "conditions"] {
        if let Some(value) = object.get(key) {
            applicability.insert(key.to_owned(), value.clone());
        }
    }
    Ok(Value::Object(applicability))
}

fn check_origin_and_derivation(origin: &str, derivation: &str, label: &str) -> Result<()> {
    if !ORIGINS.contains(&origin) {
        return Err(Error::Trust(format!("{label}: invalid trust origin")));
    }
    if !DERIVATIONS.contains(&derivation) {
        return Err(Error::Trust(format!("{label}: invalid trust derivation")));
    }
    Ok(())
}

fn check_scope_policy(
    origin: &str,
    verification: &str,
    consumer_policy: &str,
    label: &str,
) -> Result<()> {
    if !VERIFICATIONS.contains(&verification) {
        return Err(Error::Trust(format!("{label}: invalid trust verification")));
    }
    if !POLICIES.contains(&consumer_policy) {
        return Err(Error::Trust(format!(
            "{label}: invalid trust consumer_policy"
        )));
    }
    validate_consumer_policy(origin, verification, consumer_policy)
        .map_err(|error| Error::Trust(format!("{label}: {error}")))
}

/// The applicability of a trust scope object, checked against its
/// `scope_id`.
pub(crate) fn parse_scope_set(scope: &Value, scope_id: &str, label: &str) -> Result<ScopeSet> {
    let applicability = applicability_value(scope)?;
    if jcs_sha256(&applicability)? != scope_id {
        return Err(Error::Trust(format!(
            "{label}: trust scope_id does not match applicability hash"
        )));
    }
    ScopeSet::from_value(scope)
}

/// One trust scope, ready to be matched against a consumer context.
pub(crate) struct TrustScope {
    pub(crate) verification: String,
    pub(crate) consumer_policy: String,
    pub(crate) scope_id: String,
    pub(crate) set: Arc<ScopeSet>,
}

/// The consumer context a decision is made for, with targets as canonical
/// keys.
pub(crate) struct TrustQuery<'a> {
    pub(crate) languages: &'a BTreeSet<String>,
    pub(crate) targets: &'a BTreeSet<String>,
    pub(crate) build_refs: &'a BTreeSet<String>,
    pub(crate) conditions: &'a BTreeSet<String>,
}

/// Validate a trust object and return its scopes.
fn parse_trust_object(trust: &Value, label: &str) -> Result<Vec<TrustScope>> {
    let object = trust
        .as_object()
        .ok_or_else(|| Error::Trust(format!("{label}: trust must be an object")))?;
    let origin = object
        .get("origin")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Trust(format!("{label}: trust origin is required")))?;
    let derivation = object
        .get("derivation")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Trust(format!("{label}: trust derivation is required")))?;
    check_origin_and_derivation(origin, derivation, label)?;
    let scopes = object
        .get("scopes")
        .and_then(Value::as_array)
        .filter(|array| !array.is_empty())
        .ok_or_else(|| Error::Trust(format!("{label}: trust scopes must be non-empty")))?;
    let mut parsed_scopes = Vec::with_capacity(scopes.len());
    for scope in scopes {
        let scope_object = scope
            .as_object()
            .ok_or_else(|| Error::Trust(format!("{label}: trust scope must be an object")))?;
        let scope_id = scope_object
            .get("scope_id")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::Trust(format!("{label}: trust scope_id is required")))?;
        if scope_id.len() != 64
            || !scope_id
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(Error::Trust(format!("{label}: invalid trust scope_id")));
        }
        let verification = scope_object
            .get("verification")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::Trust(format!("{label}: trust verification required")))?;
        let consumer_policy = scope_object
            .get("consumer_policy")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::Trust(format!("{label}: trust consumer_policy required")))?;
        check_scope_policy(origin, verification, consumer_policy, label)?;
        for key in ["attestation_refs", "conflict_refs"] {
            let refs = scope_object
                .get(key)
                .and_then(Value::as_array)
                .ok_or_else(|| Error::Trust(format!("{label}: trust {key} must be an array")))?;
            let mut strings = Vec::new();
            for item in refs {
                strings.push(item.as_str().ok_or_else(|| {
                    Error::Trust(format!("{label}: trust {key} entries must be strings"))
                })?);
            }
            if !strings.windows(2).all(|pair| pair[0] < pair[1]) {
                return Err(Error::Trust(format!(
                    "{label}: trust {key} must be sorted and unique"
                )));
            }
        }
        parsed_scopes.push(TrustScope {
            verification: verification.to_owned(),
            consumer_policy: consumer_policy.to_owned(),
            scope_id: scope_id.to_owned(),
            set: Arc::new(parse_scope_set(scope, scope_id, label)?),
        });
    }
    check_disjoint(&parsed_scopes, label)?;
    Ok(parsed_scopes)
}

fn check_disjoint(scopes: &[TrustScope], label: &str) -> Result<()> {
    for (index, left) in scopes.iter().enumerate() {
        for right in &scopes[index + 1..] {
            if left.set.intersect(&right.set).is_some() {
                return Err(Error::Trust(format!("{label}: trust scopes overlap")));
            }
        }
    }
    Ok(())
}

fn validate_trust_object(trust: &Value, label: &str) -> Result<()> {
    parse_trust_object(trust, label).map(drop)
}

/// Exactly one scope must cover the query; anything else is blocked.
fn decide(scopes: Vec<TrustScope>, query: &TrustQuery<'_>) -> TrustDecision {
    let mut matches = scopes.into_iter().filter(|scope| {
        scope.set.covers_matches(
            query.languages,
            query.targets,
            query.build_refs,
            query.conditions,
        )
    });
    let Some(scope) = matches.next() else {
        return TrustDecision::blocked("unmatched");
    };
    if matches.next().is_some() {
        return TrustDecision::blocked("ambiguous");
    }
    TrustDecision {
        verification: scope.verification,
        consumer_policy: scope.consumer_policy,
        scope_id: Some(scope.scope_id),
        reason: None,
    }
}

/// [`resolve_trust`] over scopes read from FPK3 rows. Runs the same checks
/// on the origin, derivation, policy ceilings and scope overlap; the caller
/// builds each `set` with [`parse_scope_set`].
pub(crate) fn resolve_trust_scopes(
    origin: &str,
    derivation: &str,
    scopes: Vec<TrustScope>,
    query: &TrustQuery<'_>,
    label: &str,
) -> Result<TrustDecision> {
    check_origin_and_derivation(origin, derivation, label)?;
    if scopes.is_empty() {
        return Err(Error::Trust(format!(
            "{label}: trust scopes must be non-empty"
        )));
    }
    for scope in &scopes {
        check_scope_policy(origin, &scope.verification, &scope.consumer_policy, label)?;
    }
    check_disjoint(&scopes, label)?;
    Ok(decide(scopes, query))
}

/// [`resolve_trust`] for a trust object and a prepared query.
pub(crate) fn resolve_trust_object(
    trust: Option<&Value>,
    query: &TrustQuery<'_>,
    label: &str,
) -> Result<TrustDecision> {
    let trust = trust.ok_or_else(|| Error::Trust(format!("{label}: trust is required")))?;
    Ok(decide(parse_trust_object(trust, label)?, query))
}

fn attestation_refs(trust: &Value) -> Result<Vec<String>> {
    let scopes = trust
        .get("scopes")
        .and_then(Value::as_array)
        .ok_or_else(|| Error::Trust("trust scopes missing".into()))?;
    let mut refs = BTreeSet::new();
    for scope in scopes {
        let scope_refs = scope
            .get("attestation_refs")
            .and_then(Value::as_array)
            .ok_or_else(|| Error::Trust("scope attestation_refs missing".into()))?;
        for item in scope_refs {
            let text = item
                .as_str()
                .ok_or_else(|| Error::Trust("attestation ref must be a string".into()))?;
            refs.insert(text.to_owned());
        }
    }
    Ok(refs.into_iter().collect())
}

fn sorted_unique_strings(value: &Value, label: &str) -> Result<Vec<String>> {
    let array = value
        .as_array()
        .ok_or_else(|| Error::Trust(format!("{label} must be an array")))?;
    let mut strings = Vec::new();
    for item in array {
        strings.push(
            item.as_str()
                .ok_or_else(|| Error::Trust(format!("{label} entries must be strings")))?
                .to_owned(),
        );
    }
    let unique: BTreeSet<&str> = strings.iter().map(String::as_str).collect();
    let sorted: Vec<String> = unique.into_iter().map(str::to_owned).collect();
    if sorted != strings {
        return Err(Error::Trust(format!("{label} must be sorted and unique")));
    }
    Ok(strings)
}

/// Validate the shared-entity projection / build-scoped claim contract.
pub fn validate_trust_projection(entity: &Value) -> Result<()> {
    let object = entity
        .as_object()
        .ok_or_else(|| Error::Trust("generation entity must be an object".into()))?;
    let entity_id = object
        .get("entity_id")
        .and_then(Value::as_str)
        .unwrap_or("<missing>");
    let sharing = object
        .get("sharing")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Trust(format!("{entity_id}: sharing is required")))?;
    let trust = object
        .get("trust")
        .ok_or_else(|| Error::Trust(format!("{entity_id}: trust is required")))?;
    validate_trust_object(trust, entity_id)?;
    let expected_refs = attestation_refs(trust)?;
    let top_refs = sorted_unique_strings(
        object
            .get("attestation_refs")
            .ok_or_else(|| Error::Trust(format!("{entity_id}: attestation_refs required")))?,
        &format!("{entity_id} attestation_refs"),
    )?;
    if top_refs != expected_refs {
        return Err(Error::Trust(format!(
            "{entity_id}: top-level attestation_refs do not match trust scope refs"
        )));
    }
    match sharing {
        "shared" => {
            if object.contains_key("claim_sha256")
                || object.contains_key("record_sha256")
                || object.contains_key("dataset_id")
            {
                return Err(Error::Trust(format!(
                    "{entity_id}: shared projection must not carry shard claim/record/dataset fields"
                )));
            }
            let projection = object
                .get("projection")
                .and_then(Value::as_object)
                .ok_or_else(|| {
                    Error::Trust(format!("{entity_id}: shared projection metadata required"))
                })?;
            if projection.get("schema").and_then(Value::as_str) != Some(PROJECTION_SCHEMA) {
                return Err(Error::Trust(format!(
                    "{entity_id}: invalid projection schema"
                )));
            }
            if projection.get("is_new_claim").and_then(Value::as_bool) != Some(false) {
                return Err(Error::Trust(format!(
                    "{entity_id}: shared projection must declare is_new_claim=false"
                )));
            }
            let claims = projection
                .get("claims")
                .and_then(Value::as_array)
                .ok_or_else(|| Error::Trust(format!("{entity_id}: projection claims required")))?;
            let members = object
                .get("members")
                .and_then(Value::as_array)
                .ok_or_else(|| Error::Trust(format!("{entity_id}: members required")))?;
            if claims.len() != members.len() || claims.is_empty() {
                return Err(Error::Trust(format!(
                    "{entity_id}: projection claims must match members"
                )));
            }
            let mut member_by_dataset = BTreeMap::new();
            for member in members {
                let dataset_id = member
                    .get("dataset_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        Error::Trust(format!("{entity_id}: member dataset_id required"))
                    })?;
                if member_by_dataset
                    .insert(dataset_id.to_owned(), member)
                    .is_some()
                {
                    return Err(Error::Trust(format!(
                        "{entity_id}: duplicate member dataset_id"
                    )));
                }
                sorted_unique_strings(
                    member.get("attestation_refs").ok_or_else(|| {
                        Error::Trust(format!("{entity_id}: member attestation_refs required"))
                    })?,
                    &format!("{entity_id} member attestation_refs"),
                )?;
                if let Some(fact_refs) = member.get("fact_attestation_refs") {
                    let fact_object = fact_refs.as_object().ok_or_else(|| {
                        Error::Trust(format!(
                            "{entity_id}: member fact_attestation_refs must be an object"
                        ))
                    })?;
                    for (fact_id, refs) in fact_object {
                        sorted_unique_strings(
                            refs,
                            &format!("{entity_id} member fact {fact_id} attestation_refs"),
                        )?;
                    }
                }
            }
            let dataset_ids = sorted_unique_strings(
                object
                    .get("dataset_ids")
                    .ok_or_else(|| Error::Trust(format!("{entity_id}: dataset_ids required")))?,
                &format!("{entity_id} dataset_ids"),
            )?;
            let mut member_datasets: Vec<String> = member_by_dataset.keys().cloned().collect();
            member_datasets.sort();
            if dataset_ids != member_datasets {
                return Err(Error::Trust(format!(
                    "{entity_id}: dataset_ids do not match members"
                )));
            }
            for claim in claims {
                let dataset_id =
                    claim
                        .get("dataset_id")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            Error::Trust(format!("{entity_id}: claim dataset_id required"))
                        })?;
                let member = member_by_dataset.get(dataset_id).ok_or_else(|| {
                    Error::Trust(format!(
                        "{entity_id}: projection claim references unknown member"
                    ))
                })?;
                for field in ["record_id", "claim_sha256", "record_sha256"] {
                    if claim.get(field) != member.get(field) {
                        return Err(Error::Trust(format!(
                            "{entity_id}: projection claim {field} does not match member"
                        )));
                    }
                }
            }
            let applicability_scopes = object
                .get("applicability_scopes")
                .and_then(Value::as_array)
                .filter(|array| !array.is_empty())
                .ok_or_else(|| {
                    Error::Trust(format!("{entity_id}: applicability_scopes required"))
                })?;
            for scope in applicability_scopes {
                let applicability = scope.as_object().ok_or_else(|| {
                    Error::Trust(format!(
                        "{entity_id}: applicability_scope must be an object"
                    ))
                })?;
                for key in ["languages", "targets", "build_refs", "conditions"] {
                    if let Some(value) = applicability.get(key) {
                        if key == "targets" {
                            parse_targets(value)?;
                        } else {
                            sorted_unique_strings(
                                value,
                                &format!("{entity_id} applicability {key}"),
                            )?;
                        }
                    }
                }
            }
            if object.get("payload").and_then(Value::as_object).is_some() {
                let payload = object
                    .get("payload")
                    .and_then(Value::as_object)
                    .expect("checked");
                if let Some(facts) = payload.get("facts").and_then(Value::as_array) {
                    for fact in facts {
                        let fact_id = fact
                            .get("id")
                            .or_else(|| fact.get("fact_id"))
                            .and_then(Value::as_str)
                            .ok_or_else(|| {
                                Error::Trust(format!("{entity_id}: semantic fact id required"))
                            })?;
                        let fact_trust = fact.get("trust").ok_or_else(|| {
                            Error::Trust(format!(
                                "{entity_id}: semantic fact {fact_id} trust required"
                            ))
                        })?;
                        validate_trust_object(fact_trust, &format!("{entity_id}#{fact_id}"))?;
                        let claim = fact
                            .get("claim_sha256")
                            .and_then(Value::as_str)
                            .ok_or_else(|| {
                                Error::Trust(format!(
                                    "{entity_id}: semantic fact {fact_id} claim_sha256 required"
                                ))
                            })?;
                        if claim.len() != 64 {
                            return Err(Error::Trust(format!(
                                "{entity_id}: invalid fact claim hash"
                            )));
                        }
                    }
                }
            }
        }
        "build_scoped" => {
            if !object.get("projection").is_some_and(Value::is_null) {
                return Err(Error::Trust(format!(
                    "{entity_id}: build_scoped projection must be null"
                )));
            }
            for field in ["claim_sha256", "record_sha256"] {
                let value = object.get(field).and_then(Value::as_str).ok_or_else(|| {
                    Error::Trust(format!("{entity_id}: build_scoped {field} required"))
                })?;
                if value.len() != 64 {
                    return Err(Error::Trust(format!(
                        "{entity_id}: invalid build_scoped {field}"
                    )));
                }
            }
        }
        other => {
            return Err(Error::Trust(format!(
                "{entity_id}: unsupported sharing {other:?}"
            )))
        }
    }
    Ok(())
}

/// Resolve consumer policy from the entity's merged trust scopes for a context.
pub fn resolve_trust(entity: &Value, context: &ConsumerContext) -> Result<TrustDecision> {
    let entity_id = entity
        .get("entity_id")
        .and_then(Value::as_str)
        .unwrap_or("<missing>");
    let query = TrustQuery {
        languages: &context.languages,
        targets: &context.target_keys()?,
        build_refs: &context.build_refs,
        conditions: &context.conditions,
    };
    resolve_trust_object(entity.get("trust"), &query, entity_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A scope over one build, as the FPK3 backend builds it from rows.
    fn scope(build: &str, verification: &str, policy: &str) -> TrustScope {
        let applicability = json!({ "build_refs": [build] });
        let scope_id = jcs_sha256(&applicability).unwrap();
        TrustScope {
            verification: verification.into(),
            consumer_policy: policy.into(),
            set: Arc::new(parse_scope_set(&applicability, &scope_id, "e").unwrap()),
            scope_id,
        }
    }

    fn resolve(origin: &str, derivation: &str, scopes: Vec<TrustScope>) -> Result<TrustDecision> {
        let none = BTreeSet::new();
        let builds = BTreeSet::from(["build:a".to_owned()]);
        let query = TrustQuery {
            languages: &none,
            targets: &none,
            build_refs: &builds,
            conditions: &none,
        };
        resolve_trust_scopes(origin, derivation, scopes, &query, "e")
    }

    #[test]
    fn scopes_from_rows_decide_like_a_trust_object() {
        let usable = || scope("build:a", "reviewed", "hint");
        let decision = resolve("source_verified", "manual", vec![usable()]).unwrap();
        assert_eq!(decision.consumer_policy, "hint");
        assert_eq!(decision.scope_id, Some(usable().scope_id));

        let other = scope("build:b", "reviewed", "hint");
        let decision = resolve("source_verified", "manual", vec![other]).unwrap();
        assert_eq!(decision, TrustDecision::blocked("unmatched"));
    }

    #[test]
    fn scopes_from_rows_fail_closed() {
        let rejected = |origin: &str, derivation: &str, scopes| {
            resolve(origin, derivation, scopes).unwrap_err().to_string()
        };
        let good = || scope("build:a", "reviewed", "hint");
        let over = vec![scope("build:a", "reviewed", "authoritative")];
        assert!(rejected("source_verified", "manual", over).contains("exceeds ceiling"));
        let strong = vec![scope("build:a", "tested", "strong_hint")];
        assert!(rejected("identified", "manual", strong).contains("exceeds ceiling"));
        let decision = resolve("identified", "manual", vec![good()]).unwrap();
        assert_eq!(decision.consumer_policy, "hint");
        assert!(rejected("trusted", "manual", vec![good()]).contains("origin"));
        assert!(rejected("source_verified", "guess", vec![good()]).contains("derivation"));
        let unknown = vec![scope("build:a", "checked", "hint")];
        assert!(rejected("source_verified", "manual", unknown).contains("verification"));
        assert!(rejected("source_verified", "manual", vec![]).contains("non-empty"));
        let twice = vec![good(), good()];
        assert!(rejected("source_verified", "manual", twice).contains("overlap"));
        let error = parse_scope_set(&json!({"languages": ["c"]}), &"0".repeat(64), "e");
        assert!(error.is_err(), "scope_id must hash the applicability");
    }
}
