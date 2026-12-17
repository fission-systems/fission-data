//! Generation manifest, entity/alias index reader and composite alias lookup.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Deserialize;
use serde_json::Value;

use crate::canonical::{jcs_sha256, parse_canonical_json, sha256_hex};
use crate::error::{Error, Result};
use crate::trust::validate_trust_projection;

pub const GENERATION_SCHEMA: &str = "fission-kb/generation/1";

#[derive(Debug, Clone, Deserialize)]
pub struct ShardLocator {
    pub kind: String,
    pub path: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ShardEntry {
    pub dataset_id: String,
    pub manifest_sha256: String,
    pub locator: ShardLocator,
    #[serde(default)]
    pub rulesets: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub domains: BTreeMap<String, Value>,
    #[serde(default)]
    pub compatibility: Option<Value>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FileInfo {
    pub path: String,
    pub record_count: usize,
    pub sha256: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GenerationFiles {
    pub entities: FileInfo,
    pub aliases: FileInfo,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GenerationManifest {
    pub schema: String,
    pub generation_id: String,
    pub projection_schema: String,
    pub shards: Vec<ShardEntry>,
    pub counts: Value,
    pub conflicts: Vec<Value>,
    pub files: GenerationFiles,
    pub entity_index_sha256: String,
    pub alias_index_sha256: String,
}

/// Loaded logical generation with entity index and composite alias resolver.
pub struct GenerationReader {
    manifest: GenerationManifest,
    entities: BTreeMap<String, Value>,
    aliases: BTreeMap<(String, String), String>,
    alias_index: BTreeMap<String, BTreeMap<String, String>>,
}

fn canonical_lines(bytes: &[u8], label: &str) -> Result<Vec<Value>> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| Error::Generation(format!("{label}: not valid UTF-8")))?;
    let mut values = Vec::new();
    for (line_number, line) in text.split('\n').enumerate() {
        if line.is_empty() {
            continue;
        }
        let value = parse_canonical_json(line.as_bytes()).map_err(|error| {
            Error::Generation(format!("{label}: line {}: {error}", line_number + 1))
        })?;
        values.push(value);
    }
    Ok(values)
}

impl GenerationReader {
    /// Load and validate a generation directory produced by `tools/build_generation.py`.
    pub fn load(directory: &Path) -> Result<Self> {
        let manifest_bytes = std::fs::read(directory.join("generation.json"))?;
        let manifest: GenerationManifest = serde_json::from_slice(&manifest_bytes)?;
        if manifest.schema != GENERATION_SCHEMA {
            return Err(Error::Generation(format!(
                "unsupported generation schema {:?}",
                manifest.schema
            )));
        }
        if manifest.projection_schema != crate::trust::PROJECTION_SCHEMA {
            return Err(Error::Generation(format!(
                "unsupported projection schema {:?}",
                manifest.projection_schema
            )));
        }
        if !manifest.conflicts.is_empty() {
            return Err(Error::Generation(format!(
                "generation has {} unresolved conflict(s)",
                manifest.conflicts.len()
            )));
        }
        for shard in &manifest.shards {
            if shard.locator.kind != "sibling_directory" || shard.locator.path.is_empty() {
                return Err(Error::Generation(format!(
                    "shard {} has unsupported locator",
                    shard.dataset_id
                )));
            }
        }

        let entity_bytes = std::fs::read(directory.join(&manifest.files.entities.path))?;
        if sha256_hex(&entity_bytes) != manifest.files.entities.sha256 {
            return Err(Error::Generation("entity index digest mismatch".into()));
        }
        let entity_values = canonical_lines(&entity_bytes, "entities")?;
        if entity_values.len() != manifest.files.entities.record_count {
            return Err(Error::Generation("entity record count mismatch".into()));
        }
        if jcs_sha256(&Value::Array(entity_values.clone()))? != manifest.entity_index_sha256 {
            return Err(Error::Generation(
                "entity index canonical hash mismatch".into(),
            ));
        }
        let mut entities = BTreeMap::new();
        for value in &entity_values {
            let entity_id = value
                .get("entity_id")
                .and_then(Value::as_str)
                .ok_or_else(|| Error::Generation("entity missing entity_id".into()))?
                .to_owned();
            if entities.insert(entity_id.clone(), value.clone()).is_some() {
                return Err(Error::Generation(format!(
                    "duplicate entity_id {entity_id}"
                )));
            }
            validate_trust_projection(value)?;
        }

        let alias_bytes = std::fs::read(directory.join(&manifest.files.aliases.path))?;
        if sha256_hex(&alias_bytes) != manifest.files.aliases.sha256 {
            return Err(Error::Generation("alias index digest mismatch".into()));
        }
        let alias_values = canonical_lines(&alias_bytes, "aliases")?;
        if alias_values.len() != manifest.files.aliases.record_count {
            return Err(Error::Generation("alias record count mismatch".into()));
        }
        if jcs_sha256(&Value::Array(alias_values.clone()))? != manifest.alias_index_sha256 {
            return Err(Error::Generation(
                "alias index canonical hash mismatch".into(),
            ));
        }
        let mut aliases = BTreeMap::new();
        let mut alias_index: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        for row in &alias_values {
            let dataset_id = row
                .get("dataset_id")
                .and_then(Value::as_str)
                .ok_or_else(|| Error::Generation("alias row missing dataset_id".into()))?;
            let legacy_id = row
                .get("legacy_id")
                .and_then(Value::as_str)
                .ok_or_else(|| Error::Generation("alias row missing legacy_id".into()))?;
            let target_ref = row
                .get("target_ref")
                .and_then(Value::as_str)
                .ok_or_else(|| Error::Generation("alias row missing target_ref".into()))?;
            if !entities.contains_key(target_ref) {
                return Err(Error::Generation(format!(
                    "alias {dataset_id}/{legacy_id} targets unknown entity {target_ref}"
                )));
            }
            if aliases
                .insert(
                    (dataset_id.to_owned(), legacy_id.to_owned()),
                    target_ref.to_owned(),
                )
                .is_some()
            {
                return Err(Error::Generation(format!(
                    "duplicate composite alias ({dataset_id}, {legacy_id})"
                )));
            }
            alias_index
                .entry(legacy_id.to_owned())
                .or_default()
                .insert(dataset_id.to_owned(), target_ref.to_owned());
        }
        Ok(Self {
            manifest,
            entities,
            aliases,
            alias_index,
        })
    }

    #[must_use]
    pub fn manifest(&self) -> &GenerationManifest {
        &self.manifest
    }

    #[must_use]
    pub fn entity(&self, entity_id: &str) -> Option<&Value> {
        self.entities.get(entity_id)
    }

    pub fn entities(&self) -> impl Iterator<Item = (&String, &Value)> {
        self.entities.iter()
    }

    /// Resolve a legacy id only through the composite `(dataset_id, legacy_id)` key.
    pub fn resolve_legacy_alias(&self, legacy_id: &str, dataset_id: &str) -> Result<&str> {
        if dataset_id.is_empty() {
            return Err(Error::Alias(
                "dataset_id is required for legacy alias resolution".into(),
            ));
        }
        if legacy_id.is_empty() {
            return Err(Error::Alias("legacy_id is required".into()));
        }
        self.aliases
            .get(&(dataset_id.to_owned(), legacy_id.to_owned()))
            .map(String::as_str)
            .ok_or_else(|| {
                Error::Alias(format!(
                    "no legacy alias for dataset_id={dataset_id:?} legacy_id={legacy_id:?}"
                ))
            })
    }

    #[must_use]
    pub fn alias_index(&self) -> &BTreeMap<String, BTreeMap<String, String>> {
        &self.alias_index
    }

    #[must_use]
    pub fn shard_locator(&self, dataset_id: &str) -> Option<&ShardLocator> {
        self.manifest
            .shards
            .iter()
            .find(|shard| shard.dataset_id == dataset_id)
            .map(|shard| &shard.locator)
    }

    #[must_use]
    pub fn shared_legacy_ids(&self) -> BTreeSet<String> {
        self.alias_index
            .iter()
            .filter(|(_, mapping)| mapping.len() > 1)
            .map(|(legacy_id, _)| legacy_id.clone())
            .collect()
    }
}
