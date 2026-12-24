//! Fact-level claim hashing of SemanticDB.
//!
//! Each semantic fact is a claim that is attested on its own. Its hash covers
//! the claim inputs and leaves out the author and derived fields (trust, and
//! the v1 `verification`, `analysis_use` and `fact_sha256`). The record claim
//! covers the facts' claim content but not their materialized trust.

use crate::error::Result;
use crate::kb::common::{canonical_json, invalid, sha256_hex};
use crate::value::{Map, Value};

const EXCLUDED_CLAIM_FIELDS: [&str; 8] = [
    "trust",
    "claim_sha256",
    "verification",
    "analysis_use",
    "fact_sha256",
    "author",
    "id",
    "fact_id",
];

/// The `id` of a fact, or its `fact_id`.
pub fn fact_identifier(fact: &Value) -> Result<&str> {
    let value = match fact.entry("id")? {
        Some(value) => value,
        None => fact.get("fact_id")?,
    };
    match value {
        Value::Str(id) if !id.is_empty() => Ok(id),
        _ => Err(invalid("semantic fact requires id/fact_id")),
    }
}

/// The claim preimage of a fact, bound to the entity and the applicability of
/// its record, so that the same content elsewhere cannot reuse an attestation.
pub fn fact_claim_preimage(
    fact: &Value,
    subject_ref: &Value,
    applicability: &Value,
) -> Result<Value> {
    let Value::Dict(fields) = fact else {
        return Err(invalid("semantic fact must be an object"));
    };
    if !matches!(subject_ref, Value::Str(text) if !text.is_empty()) {
        return Err(invalid(
            "semantic fact claim requires a non-empty subject_ref",
        ));
    }
    if !matches!(applicability, Value::Dict(map) if !map.is_empty()) {
        return Err(invalid(
            "semantic fact claim requires non-empty applicability",
        ));
    }
    let mut preimage = Map::new();
    preimage.insert("fact_id".to_owned(), Value::str(fact_identifier(fact)?));
    preimage.insert("subject_ref".to_owned(), subject_ref.clone());
    preimage.insert("applicability".to_owned(), applicability.clone());
    for (key, value) in fields {
        if !EXCLUDED_CLAIM_FIELDS.contains(&key.as_str()) {
            preimage.insert(key.clone(), value.clone());
        }
    }
    Ok(Value::Dict(preimage))
}

pub fn fact_claim_sha256(
    fact: &Value,
    subject_ref: &Value,
    applicability: &Value,
) -> Result<String> {
    let preimage = fact_claim_preimage(fact, subject_ref, applicability)?;
    Ok(sha256_hex(canonical_json(&preimage)?.as_bytes()))
}
