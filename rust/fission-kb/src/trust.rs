//! Trust projection contract validation and consumer policy resolution.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::canonical::jcs_sha256;
use crate::error::{Error, Result};
use crate::target::{parse_targets, ConsumerContext};

const ORIGINS: &[&str] = &["unknown", "identified", "source_verified"];
const DERIVATIONS: &[&str] = &[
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

fn policy_rank(policy: &str) -> u8 {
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
        "identified" => "display_only",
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

#[derive(Debug, Clone, Default)]
struct ScopeSet {
    languages: Option<BTreeSet<String>>,
    targets: Option<BTreeSet<String>>,
    build_refs: Option<BTreeSet<String>>,
    conditions: Option<BTreeSet<String>>,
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

    fn intersects(&self, other: &Self) -> bool {
        fn overlaps(left: &Option<BTreeSet<String>>, right: &Option<BTreeSet<String>>) -> bool {
            match (left, right) {
                (None, _) | (_, None) => true,
                (Some(a), Some(b)) => !a.is_disjoint(b),
            }
        }
        overlaps(&self.languages, &other.languages)
            && overlaps(&self.targets, &other.targets)
            && overlaps(&self.build_refs, &other.build_refs)
            && overlaps(&self.conditions, &other.conditions)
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

fn validate_trust_object(trust: &Value, label: &str) -> Result<()> {
    let object = trust
        .as_object()
        .ok_or_else(|| Error::Trust(format!("{label}: trust must be an object")))?;
    let origin = object
        .get("origin")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Trust(format!("{label}: trust origin is required")))?;
    if !ORIGINS.contains(&origin) {
        return Err(Error::Trust(format!("{label}: invalid trust origin")));
    }
    let derivation = object
        .get("derivation")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Trust(format!("{label}: trust derivation is required")))?;
    if !DERIVATIONS.contains(&derivation) {
        return Err(Error::Trust(format!("{label}: invalid trust derivation")));
    }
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
        if !VERIFICATIONS.contains(&verification) {
            return Err(Error::Trust(format!("{label}: invalid trust verification")));
        }
        let consumer_policy = scope_object
            .get("consumer_policy")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::Trust(format!("{label}: trust consumer_policy required")))?;
        if !POLICIES.contains(&consumer_policy) {
            return Err(Error::Trust(format!(
                "{label}: invalid trust consumer_policy"
            )));
        }
        validate_consumer_policy(origin, verification, consumer_policy)
            .map_err(|error| Error::Trust(format!("{label}: {error}")))?;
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
            let sorted: Vec<&str> = {
                let unique: BTreeSet<&str> = strings.iter().copied().collect();
                unique.into_iter().collect()
            };
            if sorted != strings {
                return Err(Error::Trust(format!(
                    "{label}: trust {key} must be sorted and unique"
                )));
            }
        }
        let applicability = applicability_value(scope)?;
        if jcs_sha256(&applicability)? != scope_id {
            return Err(Error::Trust(format!(
                "{label}: trust scope_id does not match applicability hash"
            )));
        }
        parsed_scopes.push(ScopeSet::from_value(scope)?);
    }
    for left in 0..parsed_scopes.len() {
        for right in (left + 1)..parsed_scopes.len() {
            if parsed_scopes[left].intersects(&parsed_scopes[right]) {
                return Err(Error::Trust(format!("{label}: trust scopes overlap")));
            }
        }
    }
    Ok(())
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
    let trust = entity
        .get("trust")
        .ok_or_else(|| Error::Trust(format!("{entity_id}: trust is required")))?;
    validate_trust_object(trust, entity_id)?;
    let scopes = trust
        .get("scopes")
        .and_then(Value::as_array)
        .ok_or_else(|| Error::Trust(format!("{entity_id}: trust scopes required")))?;
    let mut context_targets = BTreeSet::new();
    for target in &context.targets {
        context_targets.insert(target.canonical_key()?);
    }
    let mut matches = Vec::new();
    for scope in scopes {
        let scope_set = ScopeSet::from_value(scope)?;
        if scope_set.covers_matches(
            &context.languages,
            &context_targets,
            &context.build_refs,
            &context.conditions,
        ) {
            matches.push(scope);
        }
    }
    if matches.len() != 1 {
        let reason = if matches.is_empty() {
            "unmatched"
        } else {
            "ambiguous"
        };
        return Ok(TrustDecision::blocked(reason));
    }
    let scope = matches[0];
    Ok(TrustDecision {
        verification: scope
            .get("verification")
            .and_then(Value::as_str)
            .unwrap_or("unverified")
            .to_owned(),
        consumer_policy: scope
            .get("consumer_policy")
            .and_then(Value::as_str)
            .unwrap_or("blocked")
            .to_owned(),
        scope_id: scope
            .get("scope_id")
            .and_then(Value::as_str)
            .map(str::to_owned),
        reason: None,
    })
}
