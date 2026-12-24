//! Identity keys and record digests: the rules that whoever writes knowledge
//! records shares. The names-only builder and the data tooling both use them.
//!
//! Callers validate the parts they pass in; nothing here does.

use serde_json::{json, Map, Value};

use crate::canonical::{jcs_sha256, CanonicalError};

/// Grammar of the preimage that every identity key hashes.
pub const KEY_GRAMMAR: &str = "fission-kb/identity-key/1";

/// A purpose-separated digest of `body`, which must be an object.
pub fn identity_key(purpose: &str, mut body: Value) -> Result<String, CanonicalError> {
    body["grammar"] = json!(KEY_GRAMMAR);
    body["purpose"] = json!(purpose);
    jcs_sha256(&body)
}

/// Whether `value` can be one segment of an identifier.
#[must_use]
pub fn is_id_segment(value: &str) -> bool {
    !value.is_empty()
        && !value
            .chars()
            .any(|c| matches!(c, ':' | '/' | '%') || c < ' ')
}

/// The key of one normalized declaration, behind `fndef` and `typedef` ids.
pub fn declaration_key(
    language: &str,
    identity_ruleset_version: &str,
    declaration: &Value,
) -> Result<String, CanonicalError> {
    identity_key(
        "declaration",
        json!({
            "language": language,
            "identity_ruleset_version": identity_ruleset_version,
            "declaration": declaration,
        }),
    )
}

/// `fndef:<library>:<version>:<language>:sha256:<digest>`.
pub fn function_definition_id(
    library: &str,
    version: &str,
    language: &str,
    identity_ruleset_version: &str,
    declaration: &Value,
) -> Result<String, CanonicalError> {
    let digest = declaration_key(language, identity_ruleset_version, declaration)?;
    Ok(format!(
        "fndef:{library}:{version}:{language}:sha256:{digest}"
    ))
}

/// The id of a definition with its generic arguments, in canonical form.
pub fn function_instance_id(
    library: &str,
    version: &str,
    language: &str,
    definition_id: &str,
    generic_arguments: &Value,
) -> Result<String, CanonicalError> {
    let digest = identity_key(
        "instance",
        json!({
            "language": language,
            "definition_id": definition_id,
            "generic_arguments": generic_arguments,
        }),
    )?;
    Ok(format!(
        "fninst:{library}:{version}:{language}:sha256:{digest}"
    ))
}

/// The id of one instance as one build compiled it.
pub fn function_implementation_id(
    library: &str,
    version: &str,
    language: &str,
    instance_id: &str,
    build_id: &str,
    discriminator: &Value,
) -> Result<String, CanonicalError> {
    let digest = identity_key(
        "implementation",
        json!({
            "language": language,
            "instance_id": instance_id,
            "build_id": build_id,
            "discriminator": discriminator,
        }),
    )?;
    Ok(format!(
        "fnimpl:{library}:{version}:{language}:sha256:{digest}"
    ))
}

/// The parts of a symbol's identity. `tu_scope` is set for local symbols only.
pub struct Symbol<'a> {
    pub scheme: &'a str,
    pub canonical_name: &'a str,
    pub linkage_scope: &'a str,
    pub tu_scope: Option<&'a str>,
    pub enclosing_scope: Option<&'a str>,
}

impl Symbol<'_> {
    /// The digest of the symbol, without its library.
    pub fn key(&self) -> Result<String, CanonicalError> {
        identity_key(
            "symbol",
            json!({
                "scheme": self.scheme,
                "canonical_name": self.canonical_name,
                "linkage_scope": self.linkage_scope,
                "tu_scope": self.tu_scope,
                "enclosing_scope": self.enclosing_scope,
            }),
        )
    }

    /// `symbol:<library>:<version>:<scheme>:sha256:<digest>`.
    pub fn id(&self, library: &str, version: &str) -> Result<String, CanonicalError> {
        let (scheme, digest) = (self.scheme, self.key()?);
        Ok(format!(
            "symbol:{library}:{version}:{scheme}:sha256:{digest}"
        ))
    }
}

/// `build:<library>:<version>:sha256:<digest>`.
pub fn build_id(library: &str, version: &str, spec: &Value) -> Result<String, CanonicalError> {
    let digest = identity_key(
        "build",
        json!({"library": library, "version": version, "spec": spec}),
    )?;
    Ok(format!("build:{library}:{version}:sha256:{digest}"))
}

/// A content-addressed evidence record.
pub fn evidence_record(kind: &str, payload: &Value) -> Result<Value, CanonicalError> {
    let digest = jcs_sha256(&json!({"kind": kind, "payload": payload}))?;
    Ok(json!({
        "id": format!("evidence:{kind}:sha256:{digest}"),
        "kind": kind,
        "payload": payload,
    }))
}

/// The id of an attestation: a digest of everything but the id itself.
pub fn attestation_id(
    kind: &str,
    attestation: &Map<String, Value>,
) -> Result<String, CanonicalError> {
    let mut body = attestation.clone();
    body.remove("id");
    let digest = jcs_sha256(&Value::Object(body))?;
    Ok(format!("attestation:{kind}:sha256:{digest}"))
}

/// Strings of a list in order, without repetitions. Anything else stays.
fn sorted_unique(value: &Value) -> Value {
    let strings = value
        .as_array()
        .and_then(|items| items.iter().map(Value::as_str).collect::<Option<Vec<_>>>());
    match strings {
        Some(mut strings) => {
            strings.sort_unstable();
            strings.dedup();
            json!(strings)
        }
        None => value.clone(),
    }
}

/// The record fields that make up a claim.
pub const CLAIM_FIELDS: [&str; 12] = [
    "schema",
    "domain",
    "record_kind",
    "entity_id",
    "record_id",
    "legacy_ids",
    "dataset_id",
    "language",
    "library_ref",
    "applicability",
    "payload",
    "evidence_refs",
];

/// The claim of a record: what `claim_sha256` covers. Materialized trust of
/// semantic facts is not part of it.
#[must_use]
pub fn claim_preimage(record: &Map<String, Value>) -> Map<String, Value> {
    let mut preimage = Map::new();
    for field in CLAIM_FIELDS {
        let Some(value) = record.get(field) else {
            continue;
        };
        let mut value = match field {
            "legacy_ids" | "evidence_refs" => sorted_unique(value),
            _ => value.clone(),
        };
        if field == "payload" && record.get("domain") == Some(&json!("semantic")) {
            if let Some(facts) = value.get_mut("facts").and_then(Value::as_array_mut) {
                for fact in facts.iter_mut().filter_map(Value::as_object_mut) {
                    fact.remove("trust");
                }
            }
        }
        preimage.insert(field.to_owned(), value);
    }
    preimage
}

/// The digest of a record's claim.
pub fn claim_sha256(record: &Map<String, Value>) -> Result<String, CanonicalError> {
    jcs_sha256(&Value::Object(claim_preimage(record)))
}

/// The digest of the finished record.
pub fn record_sha256(record: &Map<String, Value>) -> Result<String, CanonicalError> {
    let mut body = record.clone();
    body.remove("record_sha256");
    jcs_sha256(&Value::Object(body))
}

/// What a claim says about its entity whichever dataset it comes from.
#[must_use]
pub fn shared_content(record: &Map<String, Value>) -> Map<String, Value> {
    let mut content = claim_preimage(record);
    for field in ["dataset_id", "evidence_refs", "applicability", "legacy_ids"] {
        content.remove(field);
    }
    content
}

/// One trust scope: an applicability, its id and the outcome in it.
pub fn trust_scope(
    applicability: &Value,
    verification: &str,
    consumer_policy: &str,
    attestation_refs: &[String],
    conflict_refs: &[String],
) -> Result<Value, CanonicalError> {
    let mut scope = applicability.clone();
    scope["scope_id"] = json!(jcs_sha256(applicability)?);
    scope["verification"] = json!(verification);
    scope["consumer_policy"] = json!(consumer_policy);
    scope["attestation_refs"] = json!(attestation_refs);
    scope["conflict_refs"] = json!(conflict_refs);
    Ok(scope)
}

/// Disjoint, ascending `(start, len)` intervals of the relocated bytes, from
/// fields in any order.
#[must_use]
pub fn relocation_mask(fields: impl IntoIterator<Item = (u32, u32)>) -> Vec<(u32, u32)> {
    let mut fields: Vec<(u32, u32)> = fields.into_iter().collect();
    fields.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::new();
    for (start, len) in fields {
        match merged.last_mut() {
            Some(last) if start <= last.0 + last.1 => {
                last.1 = last.1.max(start + len - last.0);
            }
            _ => merged.push((start, len)),
        }
    }
    merged
}
