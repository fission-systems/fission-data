//! The boundary between immutable evidence and trust.
//!
//! Trust is never materialized from arbitrary caller-supplied objects: this
//! module verifies content-addressed evidence and attestations (digest id,
//! target claim, rule sets, evidence references, an independent authorized
//! author who is not the claim's author) and only it can make a
//! [`VerifiedAttestationSet`]. Origin and derivation are separate inputs that
//! are derived here from evidence and content, never from stored trust.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use fission_kb::identity;

use crate::error::{Error, Result};
use crate::kb::authority::AuthorityRegistry;
use crate::kb::checks;
use crate::kb::common::{from_json, invalid, is_hex64, member, to_json};
use crate::kb::trust::normalize_scope;
use crate::policy::normalize_name;
use crate::text::is_space;
use crate::value::{is_sorted_unique, repr_list, Map, Value};

const ATTESTATION_KINDS: [&str; 3] = ["review", "test", "proof"];
/// Evidence of the upstream source itself. A license or a toolchain says
/// nothing about which source a claim came from.
const SOURCE_EVIDENCE_KINDS: [&str; 2] = ["source", "source-archive"];
/// Evidence that a claim was read from a binary. A source cited beside it does
/// not show that the binary was built from that source.
const BINARY_EVIDENCE_KIND: &str = "binary";
const AI_AUTHORS: [&str; 3] = ["ai-assisted", "ai_assisted", "ai"];

/// The verified, active attestations for a set of claims.
#[derive(Debug, Clone)]
pub struct VerifiedAttestationSet {
    attestations: Vec<Value>,
    rulesets: Value,
    claim_sha256s: BTreeSet<String>,
    evidence_ids: BTreeSet<String>,
    authority_registry_sha256: String,
}

impl VerifiedAttestationSet {
    /// Sorted by id.
    #[must_use]
    pub fn attestations(&self) -> &[Value] {
        &self.attestations
    }

    #[must_use]
    pub fn rulesets(&self) -> &Value {
        &self.rulesets
    }

    #[must_use]
    pub fn claim_sha256s(&self) -> &BTreeSet<String> {
        &self.claim_sha256s
    }

    #[must_use]
    pub fn evidence_ids(&self) -> &BTreeSet<String> {
        &self.evidence_ids
    }

    #[must_use]
    pub fn authority_registry_sha256(&self) -> &str {
        &self.authority_registry_sha256
    }
}

fn evidence_kind(kind: &Value) -> Option<&str> {
    match kind {
        Value::Str(kind) if !kind.is_empty() && !kind.contains(':') => Some(kind),
        _ => None,
    }
}

/// A content-addressed evidence record.
pub fn make_evidence(kind: &str, payload: &Value) -> Result<Value> {
    if kind.is_empty() || kind.contains(':') {
        return Err(invalid("evidence kind must be a non-empty identifier"));
    }
    identity::evidence_record(kind, &to_json(payload)?)
        .map(from_json)
        .map_err(|error| invalid(error.to_string()))
}

/// Checks the content address of an evidence record and returns it.
pub fn verify_evidence(record: &Value) -> Result<String> {
    if !matches!(record, Value::Dict(_)) {
        return Err(invalid("evidence record must be an object"));
    }
    let Some(kind) = evidence_kind(record.get("kind")?) else {
        return Err(invalid("evidence kind is invalid"));
    };
    let Some(payload) = record.entry("payload")? else {
        return Err(invalid("evidence payload is required"));
    };
    let expected = make_evidence(kind, payload)?;
    let expected = expected.at("id")?;
    if record.get("id")? != expected {
        return Err(invalid("evidence id does not match content digest"));
    }
    Ok(expected.as_str()?.to_owned())
}

/// The id that an attestation's content gives it.
pub fn attestation_id(attestation: &Value) -> Result<String> {
    let Value::Dict(map) = attestation else {
        return Err(invalid("attestation must be an object"));
    };
    let kind = attestation.get("kind")?;
    let Some(kind) = kind.as_str().ok().filter(|k| ATTESTATION_KINDS.contains(k)) else {
        return Err(invalid(format!(
            "unsupported attestation kind {}",
            kind.repr()
        )));
    };
    let body: Map = map
        .iter()
        .filter(|(key, _)| *key != "id")
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    let body = to_json(&Value::Dict(body))?;
    let body = body.as_object().cloned().unwrap_or_default();
    identity::attestation_id(kind, &body).map_err(|error| invalid(error.to_string()))
}

/// The parts of an attestation besides its kind, claim, rules and scope.
pub struct Approval<'a> {
    pub author: &'a Value,
    pub evidence_refs: &'a [String],
    pub result: &'a str,
    pub status: &'a str,
}

impl<'a> Approval<'a> {
    /// A valid approval.
    #[must_use]
    pub fn new(author: &'a Value, evidence_refs: &'a [String]) -> Self {
        Self {
            author,
            evidence_refs,
            result: "approve",
            status: "valid",
        }
    }
}

/// Builds a digest-addressed attestation with the canonical body layout.
pub fn make_attestation(
    kind: &str,
    target_claim_sha256: &str,
    ruleset_hashes: &Value,
    scope: &Value,
    approval: &Approval<'_>,
) -> Result<Value> {
    let refs = approval.evidence_refs.iter().map(Value::str).collect();
    let mut attestation = Value::table([
        ("kind", Value::str(kind)),
        ("target_claim_sha256", Value::str(target_claim_sha256)),
        ("ruleset_hashes", ruleset_hashes.clone()),
        ("scope", scope.clone()),
        ("author", approval.author.clone()),
        ("evidence_refs", Value::List(refs)),
        ("result", Value::str(approval.result)),
        ("status", Value::str(approval.status)),
    ]);
    let id = attestation_id(&attestation)?;
    attestation
        .as_map_mut()?
        .insert("id".to_owned(), Value::Str(id));
    Ok(attestation)
}

/// The origin that the referenced evidence supports.
pub fn derive_origin(record: &Value, evidence_records: &[Value]) -> Result<&'static str> {
    let mut by_id: HashMap<&str, &Value> = HashMap::new();
    for evidence in evidence_records {
        let Value::Str(id) = evidence.get("id")? else {
            return Err(invalid("evidence record missing id while deriving origin"));
        };
        by_id.insert(id, evidence);
    }
    let Value::List(refs) = record.get("evidence_refs")? else {
        return Err(invalid("record evidence_refs must be a list"));
    };
    let mut kinds = BTreeSet::new();
    for reference in refs {
        let Some(evidence) = reference.as_str().ok().and_then(|r| by_id.get(r)) else {
            return Err(invalid(format!(
                "record references unknown evidence {} while deriving origin",
                reference.repr()
            )));
        };
        match evidence.get("kind")? {
            Value::Str(kind) if !kind.is_empty() => kinds.insert(kind.as_str()),
            _ => {
                return Err(invalid(
                    "evidence record missing kind while deriving origin",
                ))
            }
        };
    }
    let from_source = !kinds.contains(BINARY_EVIDENCE_KIND)
        && SOURCE_EVIDENCE_KINDS
            .iter()
            .any(|kind| kinds.contains(kind));
    Ok(if from_source {
        "source_verified"
    } else if kinds.is_empty() {
        "unknown"
    } else {
        "identified"
    })
}

/// The derivation that the record's domain, kind and authors imply.
pub fn derive_derivation(record: &Value) -> Result<&'static str> {
    let domain = record.get("domain")?;
    if *domain == Value::str("runtime") && *record.get("record_kind")? == Value::str("observation")
    {
        return Ok("measured");
    }
    if *domain != Value::str("semantic") {
        return Ok("deterministic_generated");
    }
    let empty = Value::Dict(Map::new());
    let payload = record.entry("payload")?.unwrap_or(&empty);
    if let Some(Value::List(facts)) = payload.entry("facts")? {
        for fact in facts {
            if !matches!(fact, Value::Dict(_)) {
                continue;
            }
            let author = fact.entry("author")?.unwrap_or(&empty);
            if matches!(author, Value::Dict(_)) && member(author.get("kind")?, &AI_AUTHORS)? {
                return Ok("ai_assisted");
            }
        }
    }
    Ok("manual")
}

/// `(origin, derivation)` of a record.
pub fn verify_record_provenance(
    record: &Value,
    evidence_records: &[Value],
) -> Result<(&'static str, &'static str)> {
    Ok((
        derive_origin(record, evidence_records)?,
        derive_derivation(record)?,
    ))
}

/// What [`verify_attestations`] checks the attestations against.
pub struct Verification<'a> {
    pub evidence_records: &'a [Value],
    pub claim_sha256s: &'a [Value],
    pub rulesets: &'a Value,
    /// Names of the authors of each claim hash, to exclude self-review.
    pub claim_authors: Option<&'a Value>,
    pub authority_registry: &'a AuthorityRegistry,
}

fn string_mapping(value: &Value, keys_too: bool) -> bool {
    matches!(value, Value::Dict(map) if map.iter().all(|(key, value)| {
        (!keys_too || !key.is_empty()) && matches!(value, Value::Str(v) if !v.is_empty())
    }))
}

/// Verifies every attestation and returns the active valid ones.
///
/// All of them are checked structurally and cryptographically, for an
/// independent authorized author, against self-review and for evidence
/// closure. A stale attestation, or one made under other rule sets, is left
/// out; a malformed or unauthorized one is an error.
pub fn verify_attestations(
    attestations: &[Value],
    against: &Verification<'_>,
) -> Result<VerifiedAttestationSet> {
    let rulesets = against.rulesets;
    if !rulesets.truthy() || !string_mapping(rulesets, true) {
        return Err(invalid("rulesets must be a non-empty string mapping"));
    }
    let mut known_claims = BTreeSet::new();
    for claim in against.claim_sha256s {
        match claim {
            Value::Str(text) if is_hex64(text) => known_claims.insert(text.clone()),
            _ => return Err(invalid("claim_sha256s entries must be 64-hex digests")),
        };
    }
    if known_claims.is_empty() {
        return Err(invalid("at least one target claim hash is required"));
    }
    let mut authors_by_claim: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    if let Some(claim_authors) = against.claim_authors.filter(|a| a.truthy()) {
        for (claim, names) in claim_authors.as_map()? {
            if !known_claims.contains(claim) {
                return Err(invalid("claim_authors references unknown claim hash"));
            }
            let names = names
                .items()?
                .iter()
                .filter_map(|name| name.as_str().ok().map(str::to_owned))
                .filter(|name| !name.chars().all(is_space))
                .map(|name| normalize_name(&name))
                .collect();
            authors_by_claim.insert(claim, names);
        }
    }
    let mut evidence_ids = BTreeSet::new();
    let mut check_results = BTreeMap::new();
    for record in against.evidence_records {
        let id = verify_evidence(record)?;
        if !evidence_ids.insert(id.clone()) {
            return Err(invalid(format!("duplicate evidence id {id}")));
        }
        if record.get("kind")?.as_str().ok() == Some(checks::EVIDENCE_KIND) {
            check_results.insert(id, record.get("payload")?);
        }
    }

    let mut active: BTreeMap<String, Value> = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for attestation in attestations {
        if !matches!(attestation, Value::Dict(_)) {
            return Err(invalid("attestation must be an object"));
        }
        let expected_id = attestation_id(attestation)?;
        let id = attestation.get("id")?;
        if id.as_str().ok() != Some(expected_id.as_str()) {
            return Err(invalid(format!(
                "attestation {} id does not match its content digest",
                id.repr()
            )));
        }
        if !seen.insert(expected_id.clone()) {
            return Err(invalid(format!("duplicate attestation id {expected_id}")));
        }
        let Some(target) = attestation
            .get("target_claim_sha256")?
            .as_str()
            .ok()
            .filter(|target| known_claims.contains(*target))
        else {
            return Err(invalid("attestation targets an unknown claim hash"));
        };
        let attestation_rulesets = attestation.get("ruleset_hashes")?;
        if !string_mapping(attestation_rulesets, false) {
            return Err(invalid(
                "attestation ruleset_hashes must be a string mapping",
            ));
        }
        let choice = |key: &str, allowed: [&str; 2]| -> Result<String> {
            let Some(value) = attestation.entry(key)? else {
                return Ok(allowed[0].to_owned());
            };
            value
                .as_str()
                .ok()
                .filter(|text| allowed.contains(text))
                .map(str::to_owned)
                .ok_or_else(|| invalid(format!("unsupported attestation {key} {}", value.repr())))
        };
        let status = choice("status", ["valid", "stale"])?;
        let result = choice("result", ["approve", "reject"])?;
        // The shape of the scope is checked before it can reach trust.
        let empty = Value::Dict(Map::new());
        let scope = attestation.entry("scope")?.unwrap_or(&empty);
        normalize_scope(scope).map_err(|error: Error| {
            if error.is_value() {
                invalid(format!("attestation scope is invalid: {}", error.message))
            } else {
                error
            }
        })?;
        let refs = match attestation.get("evidence_refs")? {
            Value::List(refs) if !refs.is_empty() => refs,
            _ => return Err(invalid("attestation requires at least one evidence_ref")),
        };
        if refs
            .iter()
            .any(|r| !matches!(r, Value::Str(text) if !text.is_empty()))
        {
            return Err(invalid("attestation evidence_refs must be strings"));
        }
        if !is_sorted_unique(attestation.get("evidence_refs")?)? {
            return Err(invalid(
                "attestation evidence_refs must be sorted and unique",
            ));
        }
        let missing: Vec<Value> = refs
            .iter()
            .filter(|r| !r.as_str().is_ok_and(|r| evidence_ids.contains(r)))
            .cloned()
            .collect();
        if !missing.is_empty() {
            return Err(invalid(format!(
                "attestation references unknown evidence: {}",
                repr_list(&missing)
            )));
        }
        // A test attestation says that the checks it cites passed on its claim.
        if attestation.get("kind")?.as_str().ok() == Some("test") && result == "approve" {
            for reference in refs.iter().filter_map(|r| r.as_str().ok()) {
                let Some(cited) = check_results.get(reference) else {
                    continue;
                };
                if cited.get("result")?.as_str().ok() != Some("pass") {
                    return Err(invalid(format!(
                        "attestation {expected_id} cites a test result that did not pass: \
                         {reference}"
                    )));
                }
                if cited.get("claim_sha256")?.as_str().ok() != Some(target) {
                    return Err(invalid(format!(
                        "attestation {expected_id} cites the test result of another claim: \
                         {reference}"
                    )));
                }
            }
        }
        let author = attestation.get("author")?;
        if !matches!(author, Value::Dict(_)) {
            return Err(invalid("attestation author is required"));
        }
        let name = author.get("name")?;
        let author_kind = author.get("kind")?;
        let independent = author.get("independent")?;
        let Some(name_text) = name
            .as_str()
            .ok()
            .filter(|name| !name.chars().all(is_space))
        else {
            return Err(invalid("attestation author name is required"));
        };
        let actor = author_kind.as_str().unwrap_or_default();
        if actor != "human" && actor != "tool" {
            return Err(invalid(
                "attestation author must be an independent human or tool; \
                 AI-assisted authors are not accepted as verification authority",
            ));
        }
        let kind = attestation.get("kind")?.as_str()?;
        if kind == "review" && actor != "human" {
            return Err(invalid(
                "independent human review attestation requires a human author",
            ));
        }
        if !matches!(independent, Value::Bool(true)) {
            return Err(invalid("attestation author must declare independence"));
        }
        against.authority_registry.authorize(
            author.get("authority_id")?,
            name,
            author_kind,
            kind,
            scope,
        )?;
        if authors_by_claim
            .get(target)
            .is_some_and(|authors| authors.contains(&normalize_name(name_text)))
        {
            return Err(invalid("self-review or self-attestation is not allowed"));
        }
        if status != "valid" || attestation_rulesets != rulesets {
            continue;
        }
        active.insert(expected_id, attestation.clone());
    }
    Ok(VerifiedAttestationSet {
        attestations: active.into_values().collect(),
        rulesets: rulesets.clone(),
        claim_sha256s: known_claims,
        evidence_ids,
        authority_registry_sha256: against.authority_registry.registry_sha256.clone(),
    })
}
