//! The cross-field contract of envelope v2 records that JSON Schema cannot
//! express: the references a profile requires or forbids, target contexts,
//! disjoint trust scopes, hash preimages, and no authored derived fields in
//! payloads.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use fission_kb::identity;

use crate::error::Result;
use crate::kb::authority::AuthorityRegistry;
use crate::kb::checks::{self, Check};
use crate::kb::common::{
    canonical_json, hashable, invalid, is_hex64, jcs_sha256, member, repr_strings, subscript,
    text_at, to_json, unknown_keys, validate_languages, validate_target_context, LANGUAGES,
    MULTI_LANGUAGE,
};
use crate::kb::provenance::{
    verify_attestations, verify_record_provenance, Verification, VerifiedAttestationSet,
};
use crate::kb::semantic::fact_claim_sha256;
use crate::kb::trust::{materialize_trust, normalize_scope, Scope, DIMENSIONS};
use crate::schema;
use crate::text::{load_json, load_toml};
use crate::value::{is_sorted_unique, repr_tuple, Map, Value};

pub const DEFAULT_PROFILES: &str = "schemas/common/domain-profiles.toml";
pub const TRUST_SCHEMA: &str = "schemas/common/trust.schema.json";

const AUTHORED_FORBIDDEN_KEYS: [&str; 6] = [
    "trust",
    "claim_sha256",
    "record_sha256",
    "verification",
    "consumer_policy",
    "analysis_use",
];

const REQUIRED_FIELDS: [&str; 14] = [
    "schema",
    "domain",
    "record_kind",
    "entity_id",
    "record_id",
    "dataset_id",
    "language",
    "applicability",
    "payload",
    "evidence_refs",
    "attestation_refs",
    "trust",
    "claim_sha256",
    "record_sha256",
];

/// Whether records of a profile carry a reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    Required,
    Forbidden,
    Optional,
}

#[derive(Debug, Clone)]
pub struct Profile {
    pub id: String,
    pub library_ref: Rule,
    pub build_refs: Rule,
    pub trust_envelope: bool,
}

/// The domain profiles and the trust schema that records are checked against.
#[derive(Debug)]
pub struct Rules {
    profiles: Vec<(Value, Value, Profile)>,
    trust_schema: Value,
}

fn rule(value: Option<&Value>) -> Option<Rule> {
    match value?.as_str().ok()? {
        "required" => Some(Rule::Required),
        "forbidden" => Some(Rule::Forbidden),
        "optional" => Some(Rule::Optional),
        _ => None,
    }
}

/// The profiles of a profile document, one per domain and record kind.
pub fn load_profiles(path: &Path) -> Result<Vec<(Value, Value, Profile)>> {
    let document = load_toml(path)?;
    if *document.get("schema_version")? != Value::Int(1) {
        return Err(invalid("unsupported domain profile schema_version"));
    }
    let mut profiles: Vec<(Value, Value, Profile)> = Vec::new();
    for entry in document.items_of("profile")? {
        let (profile_id, domain) = (entry.get("id")?, entry.get("domain")?);
        let (Value::Str(id), Value::Str(_)) = (profile_id, domain) else {
            return Err(invalid("profile id/domain must be strings"));
        };
        let fail = |reason: &str| invalid(format!("profile {id}: {reason}"));
        let library_ref =
            rule(entry.entry("library_ref")?).ok_or_else(|| fail("invalid library_ref rule"))?;
        let build_refs =
            rule(entry.entry("build_refs")?).ok_or_else(|| fail("invalid build_refs rule"))?;
        let Value::Bool(trust_envelope) = *entry.get("trust_envelope")? else {
            return Err(fail("trust_envelope must be boolean"));
        };
        let kinds = match entry.get("record_kinds")? {
            Value::List(kinds) if !kinds.is_empty() => kinds,
            _ => return Err(fail("record_kinds must be non-empty")),
        };
        for kind in kinds {
            hashable(kind)?;
            if profiles.iter().any(|(d, k, _)| d == domain && k == kind) {
                return Err(invalid(format!(
                    "duplicate domain/record_kind profile {}",
                    repr_tuple(&[domain, kind])
                )));
            }
            profiles.push((
                domain.clone(),
                kind.clone(),
                Profile {
                    id: id.clone(),
                    library_ref,
                    build_refs,
                    trust_envelope,
                },
            ));
        }
    }
    if profiles.is_empty() {
        return Err(invalid("no domain profiles defined"));
    }
    Ok(profiles)
}

fn require_string<'a>(value: &'a Value, field: &str) -> Result<&'a str> {
    match value {
        Value::Str(text) if !text.is_empty() => Ok(text),
        _ => Err(invalid(format!("{field} must be a non-empty string"))),
    }
}

fn require_string_list<'a>(value: &'a Value, field: &str, non_empty: bool) -> Result<Vec<&'a str>> {
    let items = match value {
        Value::List(items) if !(non_empty && items.is_empty()) => items,
        _ => {
            let kind = if non_empty { "non-empty " } else { "" };
            return Err(invalid(format!("{field} must be a {kind}list")));
        }
    };
    let strings = items
        .iter()
        .map(|item| match item {
            Value::Str(text) if !text.is_empty() => Ok(text.as_str()),
            _ => Err(invalid(format!(
                "{field} entries must be non-empty strings"
            ))),
        })
        .collect::<Result<Vec<_>>>()?;
    if strings.iter().collect::<BTreeSet<_>>().len() != strings.len() {
        return Err(invalid(format!("{field} contains duplicate entries")));
    }
    Ok(strings)
}

fn sorted_string_list<'a>(value: &'a Value, field: &str, non_empty: bool) -> Result<Vec<&'a str>> {
    let strings = require_string_list(value, field, non_empty)?;
    if !strings.is_sorted() {
        return Err(invalid(format!("{field} must be sorted and unique")));
    }
    Ok(strings)
}

/// The applicability of a record with its values in canonical form.
fn validate_applicability(raw: &Value, field: &str) -> Result<Map> {
    let Value::Dict(map) = raw else {
        return Err(invalid(format!("{field} must be an object")));
    };
    let unknown = unknown_keys(map, &DIMENSIONS);
    if !unknown.is_empty() {
        return Err(invalid(format!(
            "{field} has unknown fields: {}",
            repr_strings(unknown)
        )));
    }
    let mut result = Map::new();
    let Some(languages) = map.get("languages") else {
        return Err(invalid(format!("{field}.languages is required")));
    };
    let languages = validate_languages(languages)?;
    result.insert(
        "languages".to_owned(),
        Value::List(languages.into_iter().map(Value::Str).collect()),
    );
    if let Some(targets) = map.get("targets") {
        let targets = match targets {
            Value::List(items) if !items.is_empty() => items,
            _ => return Err(invalid(format!("{field}.targets must be a non-empty list"))),
        };
        let mut seen = BTreeSet::new();
        let mut canonical = Vec::new();
        for target in targets {
            let target = validate_target_context(target)?;
            if !seen.insert(canonical_json(&target)?) {
                return Err(invalid(format!(
                    "{field}.targets contains a duplicate target tuple"
                )));
            }
            canonical.push(target);
        }
        result.insert("targets".to_owned(), Value::List(canonical));
    }
    for name in ["build_refs", "conditions"] {
        if let Some(value) = map.get(name) {
            require_string_list(value, &format!("{field}.{name}"), true)?;
            result.insert(name.to_owned(), value.clone());
        }
    }
    Ok(result)
}

fn scan_forbidden_payload(value: &Value, path: &str) -> Result<()> {
    match value {
        Value::Dict(map) => {
            for (key, child) in map {
                if AUTHORED_FORBIDDEN_KEYS.contains(&key.as_str()) {
                    return Err(invalid(format!(
                        "payload contains authored derived field {path}.{key}"
                    )));
                }
                scan_forbidden_payload(child, &format!("{path}.{key}"))?;
            }
        }
        Value::List(items) => {
            for (index, child) in items.iter().enumerate() {
                scan_forbidden_payload(child, &format!("{path}[{index}]"))?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn without(map: &Map, keys: &[&str]) -> Map {
    map.iter()
        .filter(|(key, _)| !keys.contains(&key.as_str()))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect()
}

fn json_object(map: Map) -> Result<serde_json::Map<String, serde_json::Value>> {
    match to_json(&Value::Dict(map))? {
        serde_json::Value::Object(object) => Ok(object),
        _ => Err(invalid("record must be an object")),
    }
}

/// The canonical claim object hashed into `claim_sha256`. For SemanticDB
/// records the materialized trust of each fact is not part of it.
pub fn claim_preimage(record: &Value) -> Result<serde_json::Map<String, serde_json::Value>> {
    let map = record.as_map()?;
    let fields = identity::CLAIM_FIELDS
        .iter()
        .filter_map(|field| {
            map.get(*field)
                .map(|value| ((*field).to_owned(), value.clone()))
        })
        .collect();
    Ok(identity::claim_preimage(&json_object(fields)?))
}

pub fn compute_claim_sha256(record: &Value) -> Result<String> {
    let preimage = claim_preimage(record)?;
    fission_kb::canonical::canonical_json(&serde_json::Value::Object(preimage))
        .map(|text| crate::kb::common::sha256_hex(text.as_bytes()))
        .map_err(|error| invalid(error.to_string()))
}

pub fn compute_record_sha256(record: &Value) -> Result<String> {
    let body = json_object(without(record.as_map()?, &["record_sha256"]))?;
    identity::record_sha256(&body).map_err(|error| invalid(error.to_string()))
}

impl Rules {
    /// Loads the rules of the repository at `root`.
    pub fn load(root: &Path) -> Result<Self> {
        Ok(Self {
            profiles: load_profiles(&root.join(DEFAULT_PROFILES))?,
            trust_schema: load_json(&root.join(TRUST_SCHEMA))?,
        })
    }

    /// The profile of a domain and record kind.
    pub fn profile(&self, domain: &Value, kind: &Value) -> Result<Option<&Profile>> {
        hashable(domain)?;
        hashable(kind)?;
        Ok(self
            .profiles
            .iter()
            .find(|(d, k, _)| d == domain && k == kind)
            .map(|(_, _, profile)| profile))
    }

    /// Checks a materialized trust object: its schema, its scope ids, that the
    /// scopes are disjoint and that they stay within `record_scope`.
    pub fn validate_trust(&self, trust: &Value, record_scope: Option<&Scope>) -> Result<()> {
        let errors = schema::validate(trust, &self.trust_schema, "$")?;
        if !errors.is_empty() {
            return Err(invalid(format!("trust schema: {}", errors.join("; "))));
        }
        let mut normalized = Vec::new();
        for scope in trust.at("scopes")?.items()? {
            let applicability: Map = DIMENSIONS
                .into_iter()
                .filter_map(|key| {
                    scope
                        .entry(key)
                        .map(|value| value.map(|value| (key.to_owned(), value.clone())))
                        .transpose()
                })
                .collect::<Result<_>>()?;
            if applicability.is_empty() {
                return Err(invalid("trust scope must constrain at least one dimension"));
            }
            let applicability = Value::Dict(applicability);
            let demanded = normalize_scope(&applicability)?;
            let scope_id = scope.at("scope_id")?;
            if *scope_id != Value::Str(jcs_sha256(&applicability)?) {
                return Err(invalid(format!(
                    "trust scope {scope_id} does not match scope_id hash"
                )));
            }
            for refs in ["attestation_refs", "conflict_refs"] {
                if !is_sorted_unique(scope.at(refs)?)? {
                    return Err(invalid(format!(
                        "trust scope {refs} must be sorted and unique"
                    )));
                }
            }
            if record_scope.is_some_and(|record| !record.covers(&demanded)) {
                return Err(invalid(format!(
                    "trust scope {scope_id} exceeds record applicability"
                )));
            }
            normalized.push(demanded);
        }
        for (index, scope) in normalized.iter().enumerate() {
            if normalized[index + 1..]
                .iter()
                .any(|other| scope.intersect(other).is_some())
            {
                return Err(invalid(
                    "trust scopes overlap; scopes must be disjoint partitions",
                ));
            }
        }
        Ok(())
    }

    /// Validates one envelope v2 record against its profile and its derived
    /// contract.
    pub fn validate_record(&self, record: &Value) -> Result<()> {
        if !matches!(record, Value::Dict(_)) {
            return Err(invalid("record must be an object"));
        }
        let (domain, kind) = (record.get("domain")?, record.get("record_kind")?);
        let Some(profile) = self.profile(domain, kind)? else {
            return Err(invalid(format!(
                "no domain profile for domain={} record_kind={}",
                domain.repr(),
                kind.repr()
            )));
        };
        if !profile.trust_envelope {
            for forbidden in ["trust", "attestation_refs", "claim_sha256", "record_sha256"] {
                if record.has(forbidden)? {
                    return Err(invalid(format!(
                        "provenance primitive must not carry trust-envelope field {forbidden}"
                    )));
                }
            }
            return Ok(());
        }
        for field in REQUIRED_FIELDS {
            if !record.has(field)? {
                return Err(invalid(format!("missing required envelope field {field}")));
            }
        }
        if !matches!(record.at("schema")?, Value::Str(schema)
            if schema.starts_with("fission-kb/") && schema.ends_with("/2"))
        {
            return Err(invalid("schema must be fission-kb/<domain>/2"));
        }
        for field in ["entity_id", "record_id", "dataset_id"] {
            require_string(record.at(field)?, field)?;
        }
        let language = record.at("language")?;
        if !member(language, &LANGUAGES)? && *language != Value::str(MULTI_LANGUAGE) {
            return Err(invalid(format!("unsupported language {}", language.repr())));
        }
        let Value::Dict(payload) = record.at("payload")? else {
            return Err(invalid("payload must be an object"));
        };
        let semantic = *domain == Value::str("semantic");
        if semantic {
            let without_facts = Value::Dict(without(payload, &["facts"]));
            scan_forbidden_payload(&without_facts, "payload")?;
        } else {
            scan_forbidden_payload(record.at("payload")?, "payload")?;
        }
        if let Some(legacy_ids) = record.entry("legacy_ids")? {
            sorted_string_list(legacy_ids, "legacy_ids", true)?;
        }
        sorted_string_list(record.at("evidence_refs")?, "evidence_refs", true)?;
        let attestations =
            sorted_string_list(record.at("attestation_refs")?, "attestation_refs", false)?;

        let applicability = validate_applicability(record.at("applicability")?, "applicability")?;
        match profile.library_ref {
            Rule::Required => {
                let Some(library_ref) = record.entry("library_ref")? else {
                    return Err(invalid(format!(
                        "profile {} requires library_ref",
                        profile.id
                    )));
                };
                require_string(library_ref, "library_ref")?;
            }
            Rule::Forbidden => {
                if record.has("library_ref")? {
                    return Err(invalid(format!(
                        "profile {} forbids library_ref",
                        profile.id
                    )));
                }
            }
            Rule::Optional => {
                if let Some(library_ref) = record.entry("library_ref")? {
                    require_string(library_ref, "library_ref")?;
                }
            }
        }
        if record.has("build_refs")? {
            return Err(invalid(
                "build_refs belongs in applicability, not top level",
            ));
        }
        let has_build_refs = applicability.contains_key("build_refs");
        if profile.build_refs == Rule::Required && !has_build_refs {
            return Err(invalid(format!(
                "profile {} requires applicability.build_refs",
                profile.id
            )));
        }
        if profile.build_refs == Rule::Forbidden && has_build_refs {
            return Err(invalid(format!(
                "profile {} forbids applicability.build_refs",
                profile.id
            )));
        }

        let record_scope = normalize_scope(&Value::Dict(applicability))?;
        let trust = record.at("trust")?;
        self.validate_trust(trust, Some(&record_scope))?;
        if semantic {
            if let Some(facts) = payload.get("facts") {
                self.validate_facts(record, facts, &record_scope)?;
            }
        }
        // Every attestation must be accounted for by a trust scope.
        let mut scope_refs = BTreeSet::new();
        for scope in trust.at("scopes")?.items()? {
            for reference in scope.at("attestation_refs")?.items()? {
                scope_refs.insert(reference.as_str()?.to_owned());
            }
        }
        if !scope_refs.iter().map(String::as_str).eq(attestations) {
            return Err(invalid(
                "attestation_refs must match the union of trust scope attestation_refs",
            ));
        }
        for field in ["claim_sha256", "record_sha256"] {
            if !matches!(record.at(field)?, Value::Str(digest) if is_hex64(digest)) {
                return Err(invalid(format!(
                    "{field} must be 64 lowercase hex characters"
                )));
            }
        }
        if *record.at("claim_sha256")? != Value::Str(compute_claim_sha256(record)?) {
            return Err(invalid(
                "claim_sha256 does not match canonical claim preimage",
            ));
        }
        if *record.at("record_sha256")? != Value::Str(compute_record_sha256(record)?) {
            return Err(invalid("record_sha256 does not match final record"));
        }
        Ok(())
    }

    fn validate_facts(&self, record: &Value, facts: &Value, record_scope: &Scope) -> Result<()> {
        let Value::List(facts) = facts else {
            return Err(invalid("semantic payload facts must be a list"));
        };
        let mut seen = BTreeSet::new();
        for (index, fact) in facts.iter().enumerate() {
            let Value::Dict(fields) = fact else {
                return Err(invalid(format!("semantic fact {index} must be an object")));
            };
            let fact_id = match fields.get("id").or_else(|| fields.get("fact_id")) {
                Some(Value::Str(id)) if !id.is_empty() => id,
                _ => {
                    return Err(invalid(format!(
                        "semantic fact {index} requires id/fact_id"
                    )))
                }
            };
            if !seen.insert(fact_id) {
                return Err(invalid(format!("duplicate semantic fact id {fact_id}")));
            }
            let cleaned = Value::Dict(without(fields, &["trust", "claim_sha256"]));
            scan_forbidden_payload(&cleaned, &format!("payload.facts[{index}]"))?;
            let fail = |reason: &str| invalid(format!("semantic fact {fact_id}: {reason}"));
            let requires =
                |field: &str| invalid(format!("semantic fact {fact_id} requires {field}"));
            let claim = match fields.get("claim_sha256") {
                Some(Value::Str(claim)) if is_hex64(claim) => claim,
                _ => return Err(requires("claim_sha256")),
            };
            let expected =
                fact_claim_sha256(fact, record.at("entity_id")?, record.at("applicability")?)
                    .map_err(|error| {
                        if error.is_value() {
                            fail(&error.message)
                        } else {
                            error
                        }
                    })?;
            if *claim != expected {
                return Err(fail("claim_sha256 mismatch"));
            }
            let Some(trust) = fields.get("trust") else {
                return Err(requires("trust"));
            };
            self.validate_trust(trust, Some(record_scope))?;
        }
        Ok(())
    }
}

/// What [`Rules::validate_record_against_provenance`] checks a record with.
pub struct Provenance<'a> {
    pub evidence_records: &'a [Value],
    pub attestations: &'a [Value],
    pub authority_registry: &'a AuthorityRegistry,
    pub rulesets: &'a Value,
    /// Canonical conflict inputs by claim hash.
    pub conflicts_by_claim: Option<&'a BTreeMap<String, Vec<Value>>>,
    pub claim_authors: Option<&'a Value>,
}

/// Refuses a test attestation of a record that needs a check, unless it cites
/// a result of that check that names the files it comes from.
/// [`verify_attestations`] has made sure that every cited result passed and is
/// of the claim of the attestation.
fn require_check_results(
    record: &Value,
    verified: &VerifiedAttestationSet,
    evidence_records: &[Value],
) -> Result<()> {
    let domain = text_at(record, "domain")?;
    let record_kind = text_at(record, "record_kind")?;
    let Some(check) = Check::of(domain, record_kind) else {
        return Ok(());
    };
    let mut results = BTreeSet::new();
    for evidence in evidence_records {
        if text_at(evidence, "kind")? != checks::EVIDENCE_KIND {
            continue;
        }
        let result = subscript(evidence, "payload")?;
        if text_at(result, "check")? == check.name() && checks::names_inputs(result) {
            results.insert(text_at(evidence, "id")?);
        }
    }
    let claim = subscript(record, "claim_sha256")?;
    for attestation in verified.attestations() {
        let approves = attestation
            .entry("result")?
            .is_none_or(|result| *result == Value::str("approve"));
        if attestation.get("target_claim_sha256")? != claim
            || text_at(attestation, "kind")? != "test"
            || !approves
        {
            continue;
        }
        let cites = attestation
            .items_of("evidence_refs")?
            .iter()
            .any(|reference| {
                reference
                    .as_str()
                    .is_ok_and(|reference| results.contains(reference))
            });
        if !cites {
            return Err(invalid(format!(
                "{}: a test attestation of a {domain} {record_kind} has to cite a passing {} \
                 result",
                text_at(record, "entity_id")?,
                check.name()
            )));
        }
    }
    Ok(())
}

fn facts_of(record: &Value) -> Result<Vec<Value>> {
    if *record.get("domain")? != Value::str("semantic") {
        return Ok(Vec::new());
    }
    record.at("payload")?.items_of("facts")
}

impl Rules {
    /// Validates a record and recomputes its record and fact trust: each
    /// stored `trust` must equal what the verified attestations and conflicts
    /// of its claim hash materialize to.
    pub fn validate_record_against_provenance(
        &self,
        record: &Value,
        against: &Provenance<'_>,
    ) -> Result<()> {
        self.validate_record(record)?;
        let facts = facts_of(record)?;
        let mut claim_hashes = vec![subscript(record, "claim_sha256")?.clone()];
        for fact in &facts {
            claim_hashes.push(subscript(fact, "claim_sha256")?.clone());
        }
        let wanted = claim_hashes
            .iter()
            .map(hashable)
            .collect::<Result<std::collections::HashSet<_>>>()?;
        if wanted.len() != claim_hashes.len() {
            return Err(invalid(
                "record and semantic facts must have unique claim hashes",
            ));
        }
        let wrap = |context: &'static str| {
            move |error: crate::error::Error| {
                if error.is_value() {
                    invalid(format!("{context} failed: {}", error.message))
                } else {
                    error
                }
            }
        };
        let mut relevant = Vec::new();
        for attestation in against.attestations {
            if matches!(attestation, Value::Dict(_))
                && wanted.contains(&hashable(attestation.get("target_claim_sha256")?)?)
            {
                relevant.push(attestation.clone());
            }
        }
        let verified = verify_attestations(
            &relevant,
            &Verification {
                evidence_records: against.evidence_records,
                claim_sha256s: &claim_hashes,
                rulesets: against.rulesets,
                claim_authors: against.claim_authors,
                authority_registry: against.authority_registry,
            },
        )
        .map_err(wrap("provenance verification"))?;
        require_check_results(record, &verified, against.evidence_records)?;

        let (origin, derivation) = verify_record_provenance(record, against.evidence_records)
            .map_err(wrap("provenance derivation"))?;
        let applicability = subscript(record, "applicability")?;
        let check_trust = |claim: &Value, stored: &Value, label: &str| -> Result<()> {
            let conflicts = against
                .conflicts_by_claim
                .zip(claim.as_str().ok())
                .and_then(|(by_claim, claim)| by_claim.get(claim))
                .map_or(&[][..], Vec::as_slice);
            let expected = materialize_trust(
                &Value::table([
                    ("claim_sha256", claim.clone()),
                    ("origin", Value::str(origin)),
                    ("derivation", Value::str(derivation)),
                    ("applicability", applicability.clone()),
                ]),
                &verified,
                conflicts,
                against.rulesets,
            )?;
            if expected != *stored {
                return Err(invalid(format!(
                    "{label}: trust does not match independent recomputation from verified \
                     attestations"
                )));
            }
            Ok(())
        };
        let trust = subscript(record, "trust")?;
        for (field, derived) in [("origin", origin), ("derivation", derivation)] {
            let stored = subscript(trust, field)?;
            if *stored != Value::str(derived) {
                return Err(invalid(format!(
                    "record trust {field} {} does not match derived {field} {}",
                    stored.repr(),
                    Value::str(derived).repr()
                )));
            }
        }
        check_trust(subscript(record, "claim_sha256")?, trust, "record trust")?;
        for fact in &facts {
            let fact_trust = subscript(fact, "trust")?;
            let name = fact.entry("id")?.map_or_else(|| fact.get("fact_id"), Ok)?;
            for (field, derived) in [("origin", origin), ("derivation", derivation)] {
                if *subscript(fact_trust, field)? != Value::str(derived) {
                    return Err(invalid(format!("semantic fact {name}: {field} mismatch")));
                }
            }
            check_trust(
                subscript(fact, "claim_sha256")?,
                fact_trust,
                &format!("semantic fact {name} trust"),
            )?;
        }
        Ok(())
    }
}
