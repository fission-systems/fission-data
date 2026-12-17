//! Fission-facing knowledge resolver over a verified logical generation.
//!
//! Provides real function identification and type/prototype recovery queries
//! that respect target applicability and return the materialized trust policy
//! decision for the caller (Fission must only apply knowledge whose decision is
//! permissible under its consumer policy).

use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::canonical::sha256_hex;
use crate::error::{Error, Result};
use crate::generation::VerifiedGeneration;
use crate::target::{parse_targets, ConsumerContext};
use crate::trust::{resolve_trust, TrustDecision};

/// Function fingerprint supplied by a consumer (for example Fission bytes).
#[derive(Debug, Clone, Default)]
pub struct FunctionFingerprint {
    pub code_sha256: Option<String>,
    pub normalized_code_sha256: Option<String>,
    pub size: Option<u64>,
    pub symbol: Option<String>,
}

/// One resolved FunctionDB implementation candidate.
#[derive(Debug, Clone, Serialize)]
pub struct FunctionMatch {
    pub entity_id: String,
    pub dataset_id: String,
    pub symbol_name: Option<String>,
    pub symbol_ref: Option<String>,
    pub instance_ref: Option<String>,
    pub definition_ref: Option<String>,
    pub code_sha256: Option<String>,
    pub normalized_code_sha256: Option<String>,
    pub size: Option<u64>,
    pub build_refs: Vec<String>,
    pub trust: TrustDecision,
}

impl FunctionMatch {
    #[must_use]
    pub fn is_analysis_usable(&self) -> bool {
        self.trust.is_analysis_usable()
    }
}

/// One resolved layout claim for a structural type.
#[derive(Debug, Clone, Serialize)]
pub struct ResolvedLayout {
    pub entity_id: String,
    pub dataset_id: String,
    pub build_refs: Vec<String>,
    pub size: Option<u64>,
    pub alignment: Option<u64>,
    pub layout: Option<Value>,
    pub fields: Vec<Value>,
    pub enumerators: Vec<Value>,
    pub parameters: Vec<Value>,
    pub return_type: Option<String>,
    pub return_type_canonical: Option<String>,
    pub variadic: bool,
    pub underlying_type: Option<String>,
    pub layout_sha256: Option<String>,
    pub structural_sha256: Option<String>,
    pub trust: TrustDecision,
}

impl ResolvedLayout {
    #[must_use]
    pub fn is_analysis_usable(&self) -> bool {
        self.trust.is_analysis_usable()
    }
}

/// Resolved structural type entity plus applicable build-scoped layouts.
#[derive(Debug, Clone, Serialize)]
pub struct TypeResolution {
    pub structural_entity_id: String,
    pub kind: String,
    pub qualified_name: String,
    pub names: Vec<String>,
    pub layouts: Vec<ResolvedLayout>,
}

/// Verified generation wrapper exposing Fission knowledge queries.
pub struct KnowledgeResolver {
    generation: VerifiedGeneration,
}

fn scope_matches_targets(applicability: &Value, context: &ConsumerContext) -> Result<bool> {
    let object = applicability
        .as_object()
        .ok_or_else(|| Error::Target("applicability must be an object".into()))?;
    if let Some(languages) = object.get("languages") {
        let values: BTreeSet<String> = languages
            .as_array()
            .ok_or_else(|| Error::Target("applicability languages must be an array".into()))?
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| Error::Target("language must be a string".into()))
            })
            .collect::<Result<_>>()?;
        if context.languages.is_empty() || !context.languages.is_subset(&values) {
            return Ok(false);
        }
    }
    if let Some(targets_value) = object.get("targets") {
        let targets = parse_targets(targets_value)?;
        let scope_keys: BTreeSet<String> = targets
            .iter()
            .map(|target| target.canonical_key())
            .collect::<Result<_>>()?;
        if context.targets.is_empty() {
            return Ok(false);
        }
        for target in &context.targets {
            if !scope_keys.contains(&target.canonical_key()?) {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

fn entity_matches_targets(entity: &Value, context: &ConsumerContext) -> Result<bool> {
    if let Some(scopes) = entity.get("applicability_scopes").and_then(Value::as_array) {
        for scope in scopes {
            if scope_matches_targets(scope, context)? {
                return Ok(true);
            }
        }
        return Ok(false);
    }
    if let Some(applicability) = entity.get("applicability") {
        return scope_matches_targets(applicability, context);
    }
    Ok(false)
}

fn with_candidate_build_refs(entity: &Value, context: &ConsumerContext) -> ConsumerContext {
    let mut enriched = context.clone();
    if enriched.build_refs.is_empty() {
        if let Some(refs) = entity
            .get("applicability")
            .and_then(|value| value.get("build_refs"))
            .and_then(Value::as_array)
        {
            for item in refs {
                if let Some(build_ref) = item.as_str() {
                    enriched.build_refs.insert(build_ref.to_owned());
                }
            }
        }
    }
    enriched
}

fn string_field(value: &Value, field: &str) -> Option<String> {
    value.get(field).and_then(Value::as_str).map(str::to_owned)
}

fn string_array(value: &Value, field: &str) -> Vec<String> {
    value
        .get(field)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn value_array(value: &Value, field: &str) -> Vec<Value> {
    value
        .get(field)
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

fn normalized_function_sha256(bytes: &[u8], payload: &Value) -> Option<String> {
    let relocations = payload.get("relocations")?.as_array()?;
    let mut normalized = bytes.to_vec();
    for relocation in relocations {
        let offset = usize::try_from(relocation.get("offset")?.as_u64()?).ok()?;
        let width = usize::try_from(relocation.get("width")?.as_u64()?).ok()?;
        if width == 0 {
            return None;
        }
        let end = offset.checked_add(width)?;
        if end > normalized.len() {
            return None;
        }
        normalized[offset..end].fill(0);
    }
    Some(sha256_hex(&normalized))
}

impl KnowledgeResolver {
    /// Load and verify a generation plus all of its physical shards.
    pub fn open(directory: &Path) -> Result<Self> {
        let generation = VerifiedGeneration::load(directory)?;
        Ok(Self { generation })
    }

    #[must_use]
    pub fn generation(&self) -> &VerifiedGeneration {
        &self.generation
    }

    fn symbol_name(&self, symbol_ref: &str) -> Option<String> {
        let entity = self.generation.generation().entity(symbol_ref)?;
        let payload = entity.get("payload")?;
        string_field(payload, "canonical_name").or_else(|| string_field(payload, "mangled"))
    }

    fn function_match_for_entity(
        &self,
        entity: &Value,
        payload: &Value,
        context: &ConsumerContext,
    ) -> Result<Option<FunctionMatch>> {
        if !entity_matches_targets(entity, context)? {
            return Ok(None);
        }
        let code_sha = string_field(payload, "code_sha256");
        let normalized_sha = string_field(payload, "normalized_code_sha256");
        let symbol_ref = string_field(payload, "symbol_ref");
        let symbol_name = symbol_ref.as_deref().and_then(|id| self.symbol_name(id));
        let instance_ref = string_field(payload, "instance_ref");
        let definition_ref = instance_ref.as_deref().and_then(|instance_id| {
            self.generation
                .generation()
                .entity(instance_id)
                .and_then(|instance| instance.get("payload"))
                .and_then(|instance_payload| string_field(instance_payload, "definition_ref"))
        });
        let dataset_ids = string_array(entity, "dataset_ids");
        let dataset_id = dataset_ids
            .first()
            .cloned()
            .unwrap_or_else(|| "<unknown>".into());
        let build_refs = entity
            .get("applicability")
            .map(|applicability| string_array(applicability, "build_refs"))
            .unwrap_or_default();
        let trust_context = with_candidate_build_refs(entity, context);
        let trust = resolve_trust(entity, &trust_context)?;
        Ok(Some(FunctionMatch {
            entity_id: string_field(entity, "entity_id")
                .ok_or_else(|| Error::Generation("entity missing entity_id".into()))?,
            dataset_id,
            symbol_name,
            symbol_ref,
            instance_ref,
            definition_ref,
            code_sha256: code_sha,
            normalized_code_sha256: normalized_sha,
            size: payload.get("size").and_then(Value::as_u64),
            build_refs,
            trust,
        }))
    }

    /// Identify function implementation candidates by code/normalized hash,
    /// size and optional symbol, filtered to the consumer target context.
    pub fn identify_function(
        &self,
        fingerprint: &FunctionFingerprint,
        context: &ConsumerContext,
    ) -> Result<Vec<FunctionMatch>> {
        if fingerprint.code_sha256.is_none()
            && fingerprint.normalized_code_sha256.is_none()
            && fingerprint.symbol.is_none()
        {
            return Err(Error::Generation(
                "function fingerprint needs at least one hash or symbol".into(),
            ));
        }
        let mut matches = Vec::new();
        for (_, entity) in self.generation.generation().entities() {
            if entity.get("domain").and_then(Value::as_str) != Some("function")
                || entity.get("record_kind").and_then(Value::as_str) != Some("implementation")
            {
                continue;
            }
            let Some(payload) = entity.get("payload") else {
                continue;
            };
            if let Some(size) = fingerprint.size {
                if payload.get("size").and_then(Value::as_u64) != Some(size) {
                    continue;
                }
            }
            let code_sha = string_field(payload, "code_sha256");
            let normalized_sha = string_field(payload, "normalized_code_sha256");
            // Raw and normalized hashes are independent contracts: never
            // compare a raw hash against normalized_code_sha256 or vice versa.
            let raw_matches = match fingerprint.code_sha256.as_deref() {
                Some(raw) => code_sha.as_deref() == Some(raw),
                None => true,
            };
            let normalized_matches = match fingerprint.normalized_code_sha256.as_deref() {
                Some(normalized) => normalized_sha.as_deref() == Some(normalized),
                None => true,
            };
            let has_hash =
                fingerprint.code_sha256.is_some() || fingerprint.normalized_code_sha256.is_some();
            if has_hash && !(raw_matches && normalized_matches) {
                continue;
            }
            let symbol_ref = string_field(payload, "symbol_ref");
            let symbol_name = symbol_ref.as_deref().and_then(|id| self.symbol_name(id));
            if let Some(symbol) = fingerprint.symbol.as_deref() {
                let matches_symbol =
                    symbol_name.as_deref() == Some(symbol) || symbol_ref.as_deref() == Some(symbol);
                if !matches_symbol {
                    continue;
                }
            } else if fingerprint.code_sha256.is_none()
                && fingerprint.normalized_code_sha256.is_none()
            {
                continue;
            }
            if let Some(candidate) = self.function_match_for_entity(entity, payload, context)? {
                matches.push(candidate);
            }
        }
        matches.sort_by(|left, right| left.entity_id.cmp(&right.entity_id));
        Ok(matches)
    }

    /// Identify function implementation candidates directly from function bytes.
    ///
    /// The raw SHA-256 is compared against each candidate's `code_sha256`.
    /// If that does not match (for example because a linker resolved
    /// relocations in the bytes), the candidate's own relocation descriptors
    /// are used to zero those byte ranges before comparing the normalized
    /// SHA-256 with `normalized_code_sha256`.
    pub fn identify_function_bytes(
        &self,
        bytes: &[u8],
        context: &ConsumerContext,
    ) -> Result<Vec<FunctionMatch>> {
        let size = u64::try_from(bytes.len())
            .map_err(|_| Error::Generation("function byte length does not fit u64".into()))?;
        let raw_sha = sha256_hex(bytes);
        let mut matches = Vec::new();
        for (_, entity) in self.generation.generation().entities() {
            if entity.get("domain").and_then(Value::as_str) != Some("function")
                || entity.get("record_kind").and_then(Value::as_str) != Some("implementation")
            {
                continue;
            }
            let Some(payload) = entity.get("payload") else {
                continue;
            };
            if payload.get("size").and_then(Value::as_u64) != Some(size) {
                continue;
            }
            let code_sha = string_field(payload, "code_sha256");
            let raw_matches = code_sha.as_deref() == Some(raw_sha.as_str());
            let normalized_matches = if raw_matches {
                false
            } else {
                match string_field(payload, "normalized_code_sha256") {
                    Some(expected) => normalized_function_sha256(bytes, payload)
                        .is_some_and(|normalized| normalized == expected),
                    None => false,
                }
            };
            if !(raw_matches || normalized_matches) {
                continue;
            }
            if let Some(candidate) = self.function_match_for_entity(entity, payload, context)? {
                matches.push(candidate);
            }
        }
        matches.sort_by(|left, right| left.entity_id.cmp(&right.entity_id));
        Ok(matches)
    }

    /// Resolve a named type (struct/union/enum/typedef/prototype) with all
    /// applicable build-scoped layouts for the consumer target context.
    pub fn resolve_type(
        &self,
        name: &str,
        context: &ConsumerContext,
    ) -> Result<Option<TypeResolution>> {
        let mut structural_entities: BTreeMap<String, (Value, Vec<String>)> = BTreeMap::new();
        for (entity_id, entity) in self.generation.generation().entities() {
            if entity.get("domain").and_then(Value::as_str) != Some("type")
                || entity.get("record_kind").and_then(Value::as_str) != Some("structural")
            {
                continue;
            }
            let Some(payload) = entity.get("payload") else {
                continue;
            };
            let qualified_name = string_field(payload, "qualified_name").unwrap_or_default();
            let names = string_array(payload, "names");
            if qualified_name == name || names.iter().any(|item| item == name) {
                structural_entities.insert(entity_id.clone(), (entity.clone(), names));
            }
        }
        let Some((structural_id, (structural, names))) = structural_entities.into_iter().next()
        else {
            return Ok(None);
        };
        self.resolve_structural_type(&structural_id, &structural, names, context)
    }

    fn resolve_structural_type(
        &self,
        structural_id: &str,
        structural: &Value,
        names: Vec<String>,
        context: &ConsumerContext,
    ) -> Result<Option<TypeResolution>> {
        let payload = structural
            .get("payload")
            .ok_or_else(|| Error::Generation("structural type missing payload".into()))?;
        let kind = string_field(payload, "kind").unwrap_or_default();
        let qualified_name = string_field(payload, "qualified_name").unwrap_or_default();
        let mut layouts = Vec::new();
        for (entity_id, entity) in self.generation.generation().entities() {
            if entity.get("domain").and_then(Value::as_str) != Some("type")
                || entity.get("record_kind").and_then(Value::as_str) != Some("layout")
            {
                continue;
            }
            let Some(layout_payload) = entity.get("payload") else {
                continue;
            };
            if string_field(layout_payload, "type_ref").as_deref() != Some(structural_id) {
                continue;
            }
            if !entity_matches_targets(entity, context)? {
                continue;
            }
            let dataset_ids = string_array(entity, "dataset_ids");
            let dataset_id = dataset_ids
                .first()
                .cloned()
                .unwrap_or_else(|| "<unknown>".into());
            let build_refs = entity
                .get("applicability")
                .map(|applicability| string_array(applicability, "build_refs"))
                .unwrap_or_default();
            let trust_context = with_candidate_build_refs(entity, context);
            let trust = resolve_trust(entity, &trust_context)?;
            let layout = layout_payload.get("layout").cloned();
            layouts.push(ResolvedLayout {
                entity_id: entity_id.clone(),
                dataset_id,
                build_refs,
                size: layout_payload
                    .get("layout")
                    .and_then(|value| value.get("size"))
                    .and_then(Value::as_u64),
                alignment: layout_payload
                    .get("layout")
                    .and_then(|value| value.get("alignment"))
                    .and_then(Value::as_u64),
                layout,
                fields: value_array(layout_payload, "fields"),
                enumerators: value_array(layout_payload, "enumerators"),
                parameters: value_array(layout_payload, "parameters"),
                return_type: string_field(layout_payload, "return_type"),
                return_type_canonical: string_field(layout_payload, "return_type_canonical"),
                variadic: layout_payload
                    .get("variadic")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                underlying_type: string_field(layout_payload, "underlying_type"),
                layout_sha256: string_field(layout_payload, "layout_sha256"),
                structural_sha256: string_field(layout_payload, "structural_sha256"),
                trust,
            });
        }
        layouts.sort_by(|left, right| left.entity_id.cmp(&right.entity_id));
        Ok(Some(TypeResolution {
            structural_entity_id: structural_id.to_owned(),
            kind,
            qualified_name,
            names,
            layouts,
        }))
    }

    /// Resolve all struct/union aggregate types with target-applicable layouts.
    pub fn resolve_aggregates(&self, context: &ConsumerContext) -> Result<Vec<TypeResolution>> {
        let structural_entities = self
            .generation
            .generation()
            .entities()
            .filter(|(_, entity)| {
                entity.get("domain").and_then(Value::as_str) == Some("type")
                    && entity.get("record_kind").and_then(Value::as_str) == Some("structural")
            })
            .filter_map(|(entity_id, entity)| {
                let payload = entity.get("payload")?;
                let kind = string_field(payload, "kind")?;
                if !matches!(kind.as_str(), "struct" | "union") {
                    return None;
                }
                Some((
                    entity_id.clone(),
                    entity.clone(),
                    string_array(payload, "names"),
                ))
            })
            .collect::<Vec<_>>();
        let mut resolutions = Vec::new();
        for (structural_id, structural, names) in structural_entities {
            if let Some(resolution) =
                self.resolve_structural_type(&structural_id, &structural, names, context)?
            {
                if !resolution.layouts.is_empty() {
                    resolutions.push(resolution);
                }
            }
        }
        resolutions.sort_by(|left, right| {
            left.qualified_name
                .cmp(&right.qualified_name)
                .then(left.structural_entity_id.cmp(&right.structural_entity_id))
        });
        Ok(resolutions)
    }

    /// Resolve a function prototype signature by symbol name.
    pub fn resolve_prototype(
        &self,
        symbol: &str,
        context: &ConsumerContext,
    ) -> Result<Option<TypeResolution>> {
        let resolution = self.resolve_type(symbol, context)?;
        Ok(resolution.filter(|value| value.kind == "prototype"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn relocation_normalization_zeroes_only_declared_ranges() {
        let payload = json!({
            "relocations": [
                {"offset": 2, "type": 4, "width": 2},
                {"offset": 6, "type": 4, "width": 2}
            ]
        });
        let bytes = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let normalized = bytes
            .iter()
            .enumerate()
            .map(|(index, byte)| match index {
                2 | 3 | 6 | 7 => 0,
                _ => *byte,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            normalized_function_sha256(&bytes, &payload).as_deref(),
            Some(sha256_hex(&normalized).as_str())
        );
        // Out-of-bounds relocations fail closed instead of panicking.
        let bad = json!({"relocations": [{"offset": 7, "width": 2}]});
        assert!(normalized_function_sha256(&bytes, &bad).is_none());
        let zero_width = json!({"relocations": [{"offset": 0, "width": 0}]});
        assert!(normalized_function_sha256(&bytes, &zero_width).is_none());
        assert!(normalized_function_sha256(&bytes, &json!({})).is_none());
    }
}
