//! Generation manifest, entity/alias index reader and composite alias lookup.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::Value;

use crate::canonical::{jcs_sha256, parse_canonical_json, sha256_hex};
use crate::error::{Error, Result};
use crate::fpk2::Fpk2Reader;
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
    manifest_sha256: String,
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
    /// Load and validate a generation directory produced by `cargo xtask build-generation`.
    pub fn load(directory: &Path) -> Result<Self> {
        let manifest_bytes = std::fs::read(directory.join("generation.json"))?;
        let manifest_sha256 = sha256_hex(&manifest_bytes);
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
            manifest_sha256,
            entities,
            aliases,
            alias_index,
        })
    }

    #[must_use]
    pub fn manifest(&self) -> &GenerationManifest {
        &self.manifest
    }

    /// SHA-256 digest of the generation.json manifest bytes as loaded.
    #[must_use]
    pub fn manifest_sha256(&self) -> &str {
        &self.manifest_sha256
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

    pub fn aliases(&self) -> impl Iterator<Item = (&(String, String), &String)> {
        self.aliases.iter()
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

fn canonical_jsonl_lines(bytes: &[u8], label: &str) -> Result<Vec<(String, Value)>> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| Error::Generation(format!("{label}: not valid UTF-8")))?;
    let mut rows = Vec::new();
    for (line_number, line) in text.split('\n').enumerate() {
        if line.is_empty() {
            continue;
        }
        let value = parse_canonical_json(line.as_bytes()).map_err(|error| {
            Error::Generation(format!("{label}: line {}: {error}", line_number + 1))
        })?;
        rows.push((line.to_owned(), value));
    }
    Ok(rows)
}

#[derive(Debug, Clone, Deserialize)]
struct ShardDomainDoc {
    kind: u16,
    jsonl: String,
    fpk: String,
    record_count: usize,
    jsonl_sha256: String,
    fpk_sha256: String,
}

#[derive(Debug, Clone, Deserialize)]
struct ShardCompatibilityDoc {
    kind: u16,
    jsonl: String,
    fpk: String,
    record_count: usize,
    jsonl_sha256: String,
    fpk_sha256: String,
}

#[derive(Debug, Clone, Deserialize)]
struct ShardManifestDoc {
    dataset_id: String,
    domains: BTreeMap<String, ShardDomainDoc>,
    #[serde(default)]
    compatibility: Option<ShardCompatibilityDoc>,
}

/// Validated physical shard: manifest/FPK2 digests, deep decode and JSONL match.
pub struct ShardReader {
    dataset_id: String,
    directory: PathBuf,
    manifest_sha256: String,
    records: BTreeMap<String, Value>,
    compatibility: BTreeMap<String, String>,
    domain_record_counts: BTreeMap<String, usize>,
    validated_fpk2_tables: usize,
}

impl ShardReader {
    pub fn load(directory: &Path) -> Result<Self> {
        let manifest_bytes = std::fs::read(directory.join("dataset.json"))?;
        let manifest: ShardManifestDoc = serde_json::from_slice(&manifest_bytes)?;
        if manifest.dataset_id.is_empty() {
            return Err(Error::Generation(
                "shard manifest missing dataset_id".into(),
            ));
        }
        let manifest_sha256 = sha256_hex(&manifest_bytes);
        let mut records = BTreeMap::new();
        let mut compatibility = BTreeMap::new();
        let mut domain_record_counts = BTreeMap::new();
        let mut validated_fpk2_tables = 0;

        for (domain, info) in &manifest.domains {
            let jsonl_path = directory.join(&info.jsonl);
            let jsonl_bytes = std::fs::read(&jsonl_path)?;
            if sha256_hex(&jsonl_bytes) != info.jsonl_sha256 {
                return Err(Error::Generation(format!(
                    "{}: JSONL digest mismatch",
                    jsonl_path.display()
                )));
            }
            let rows = canonical_jsonl_lines(&jsonl_bytes, &info.jsonl)?;
            if rows.len() != info.record_count {
                return Err(Error::Generation(format!(
                    "{}: record count mismatch",
                    jsonl_path.display()
                )));
            }
            let fpk_path = directory.join(&info.fpk);
            let fpk_bytes = std::fs::read(&fpk_path)?;
            if sha256_hex(&fpk_bytes) != info.fpk_sha256 {
                return Err(Error::Generation(format!(
                    "{}: FPK digest mismatch",
                    fpk_path.display()
                )));
            }
            let mut reader = Fpk2Reader::open(&fpk_bytes)?;
            if reader.info().kind != info.kind {
                return Err(Error::Generation(format!(
                    "{}: FPK kind {} does not match manifest kind {}",
                    fpk_path.display(),
                    reader.info().kind,
                    info.kind
                )));
            }
            reader.validate_deep()?;
            let decoded = reader.collect_rows()?;
            if decoded.len() != rows.len()
                || decoded
                    .iter()
                    .zip(rows.iter())
                    .any(|(decoded_row, (line, _))| decoded_row != line)
            {
                return Err(Error::Generation(format!(
                    "{}: FPK2 rows do not exactly match {}",
                    fpk_path.display(),
                    info.jsonl
                )));
            }
            validated_fpk2_tables += 1;
            domain_record_counts.insert(domain.clone(), rows.len());
            if domain != "provenance" {
                for (_, value) in rows {
                    let entity_id = value
                        .get("entity_id")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            Error::Generation(format!("{}: record missing entity_id", info.jsonl))
                        })?
                        .to_owned();
                    if records.insert(entity_id.clone(), value).is_some() {
                        return Err(Error::Generation(format!(
                            "shard {}: duplicate entity_id {entity_id}",
                            manifest.dataset_id
                        )));
                    }
                }
            }
        }
        if let Some(compatibility_info) = &manifest.compatibility {
            if compatibility_info.kind != 29 {
                return Err(Error::Generation(
                    "compatibility table kind must be 29".into(),
                ));
            }
            let jsonl_bytes = std::fs::read(directory.join(&compatibility_info.jsonl))?;
            if sha256_hex(&jsonl_bytes) != compatibility_info.jsonl_sha256 {
                return Err(Error::Generation(
                    "shard compatibility JSONL digest mismatch".into(),
                ));
            }
            let rows = canonical_jsonl_lines(&jsonl_bytes, &compatibility_info.jsonl)?;
            if rows.len() != compatibility_info.record_count {
                return Err(Error::Generation(
                    "shard compatibility record count mismatch".into(),
                ));
            }
            let fpk_bytes = std::fs::read(directory.join(&compatibility_info.fpk))?;
            if sha256_hex(&fpk_bytes) != compatibility_info.fpk_sha256 {
                return Err(Error::Generation(
                    "shard compatibility FPK digest mismatch".into(),
                ));
            }
            let mut reader = Fpk2Reader::open(&fpk_bytes)?;
            if reader.info().kind != 29 {
                return Err(Error::Generation(
                    "shard compatibility FPK kind must be 29".into(),
                ));
            }
            reader.validate_deep()?;
            let decoded = reader.collect_rows()?;
            if decoded.len() != rows.len()
                || decoded
                    .iter()
                    .zip(rows.iter())
                    .any(|(decoded_row, (line, _))| decoded_row != line)
            {
                return Err(Error::Generation(
                    "shard compatibility FPK2 rows do not match JSONL".into(),
                ));
            }
            validated_fpk2_tables += 1;
            for (_, row) in rows {
                let legacy_id = row
                    .get("legacy_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| Error::Generation("alias row missing legacy_id".into()))?;
                let dataset_id = row
                    .get("dataset_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| Error::Generation("alias row missing dataset_id".into()))?;
                if dataset_id != manifest.dataset_id {
                    return Err(Error::Generation(
                        "alias row dataset_id does not match shard dataset_id".into(),
                    ));
                }
                let target_ref = row
                    .get("target_ref")
                    .and_then(Value::as_str)
                    .ok_or_else(|| Error::Generation("alias row missing target_ref".into()))?;
                if compatibility
                    .insert(legacy_id.to_owned(), target_ref.to_owned())
                    .is_some()
                {
                    return Err(Error::Generation(format!(
                        "shard {}: duplicate legacy alias {legacy_id}",
                        manifest.dataset_id
                    )));
                }
            }
        }
        Ok(Self {
            dataset_id: manifest.dataset_id,
            directory: directory.to_path_buf(),
            manifest_sha256,
            records,
            compatibility,
            domain_record_counts,
            validated_fpk2_tables,
        })
    }

    #[must_use]
    pub fn dataset_id(&self) -> &str {
        &self.dataset_id
    }

    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    #[must_use]
    pub fn manifest_sha256(&self) -> &str {
        &self.manifest_sha256
    }

    #[must_use]
    pub fn record(&self, entity_id: &str) -> Option<&Value> {
        self.records.get(entity_id)
    }

    #[must_use]
    pub fn compatibility_target(&self, legacy_id: &str) -> Option<&str> {
        self.compatibility.get(legacy_id).map(String::as_str)
    }

    #[must_use]
    pub fn validated_fpk2_tables(&self) -> usize {
        self.validated_fpk2_tables
    }

    #[must_use]
    pub fn domain_record_count(&self, domain: &str) -> Option<usize> {
        self.domain_record_counts.get(domain).copied()
    }
}

/// Generation whose logical index has been verified against every physical shard.
pub struct VerifiedGeneration {
    generation: GenerationReader,
    shards: BTreeMap<String, ShardReader>,
}

impl VerifiedGeneration {
    pub fn load(directory: &Path) -> Result<Self> {
        let generation = GenerationReader::load(directory)?;
        let shard_entries = generation.manifest().shards.clone();
        let mut shards = BTreeMap::new();
        for entry in &shard_entries {
            if entry.locator.kind != "sibling_directory" {
                return Err(Error::Generation(format!(
                    "shard {} has unsupported locator kind",
                    entry.dataset_id
                )));
            }
            let shard = ShardReader::load(&directory.join(&entry.locator.path))?;
            if shard.dataset_id != entry.dataset_id {
                return Err(Error::Generation(format!(
                    "shard locator {} resolved to dataset_id {} instead of {}",
                    entry.locator.path, shard.dataset_id, entry.dataset_id
                )));
            }
            if shard.manifest_sha256 != entry.manifest_sha256 {
                return Err(Error::Generation(format!(
                    "shard {} manifest digest does not match generation manifest",
                    entry.dataset_id
                )));
            }
            if shards.insert(entry.dataset_id.clone(), shard).is_some() {
                return Err(Error::Generation(
                    "duplicate dataset_id in generation shards".into(),
                ));
            }
        }
        if shards.len() != shard_entries.len() {
            return Err(Error::Generation("generation shard count mismatch".into()));
        }

        // Every logical entity must correspond to the union of physical shard
        // records, with shared projections pointing at original member claims.
        let mut shard_entity_ids = BTreeSet::new();
        for shard in shards.values() {
            for entity_id in shard.records.keys() {
                shard_entity_ids.insert(entity_id.clone());
            }
        }
        let generation_entity_ids: BTreeSet<String> = generation
            .entities()
            .map(|(entity_id, _)| entity_id.clone())
            .collect();
        if shard_entity_ids != generation_entity_ids {
            return Err(Error::Generation(
                "generation entities do not exactly match physical shard entities".into(),
            ));
        }
        for (entity_id, entity) in generation.entities() {
            let sharing = entity
                .get("sharing")
                .and_then(Value::as_str)
                .ok_or_else(|| Error::Generation(format!("{entity_id}: sharing required")))?;
            match sharing {
                "shared" => {
                    let claims = entity
                        .get("projection")
                        .and_then(|projection| projection.get("claims"))
                        .and_then(Value::as_array)
                        .ok_or_else(|| {
                            Error::Generation(format!("{entity_id}: projection claims required"))
                        })?;
                    if claims.is_empty() {
                        return Err(Error::Generation(format!(
                            "{entity_id}: shared projection has no claims"
                        )));
                    }
                    for claim in claims {
                        let dataset_id = claim
                            .get("dataset_id")
                            .and_then(Value::as_str)
                            .ok_or_else(|| {
                                Error::Generation(format!("{entity_id}: claim dataset_id required"))
                            })?;
                        let shard = shards.get(dataset_id).ok_or_else(|| {
                            Error::Generation(format!(
                                "{entity_id}: claim references unknown dataset {dataset_id}"
                            ))
                        })?;
                        let record = shard.record(entity_id).ok_or_else(|| {
                            Error::Generation(format!(
                                "{entity_id}: missing original record in shard {dataset_id}"
                            ))
                        })?;
                        for field in ["claim_sha256", "record_sha256"] {
                            if record.get(field) != claim.get(field) {
                                return Err(Error::Generation(format!(
                                    "{entity_id}: member {field} does not match original shard record"
                                )));
                            }
                        }
                    }
                }
                "build_scoped" => {
                    let dataset_id = entity
                        .get("dataset_ids")
                        .and_then(Value::as_array)
                        .and_then(|ids| {
                            if ids.len() == 1 {
                                ids[0].as_str()
                            } else {
                                None
                            }
                        })
                        .ok_or_else(|| {
                            Error::Generation(format!(
                                "{entity_id}: build_scoped entity must have one dataset_id"
                            ))
                        })?;
                    let shard = shards.get(dataset_id).ok_or_else(|| {
                        Error::Generation(format!("{entity_id}: unknown dataset {dataset_id}"))
                    })?;
                    let record = shard.record(entity_id).ok_or_else(|| {
                        Error::Generation(format!(
                            "{entity_id}: missing original record in shard {dataset_id}"
                        ))
                    })?;
                    for field in ["claim_sha256", "record_sha256"] {
                        if record.get(field) != entity.get(field) {
                            return Err(Error::Generation(format!(
                                "{entity_id}: build_scoped {field} does not match original shard record"
                            )));
                        }
                    }
                }
                other => {
                    return Err(Error::Generation(format!(
                        "{entity_id}: unknown sharing {other:?}"
                    )))
                }
            }
        }

        // Aliases must exist in the same shard compatibility table and target
        // an entity that belongs to that dataset.
        for ((dataset_id, legacy_id), target_ref) in generation.aliases() {
            let shard = shards.get(dataset_id).ok_or_else(|| {
                Error::Generation(format!(
                    "alias {dataset_id}/{legacy_id} references unknown dataset"
                ))
            })?;
            if shard.compatibility_target(legacy_id) != Some(target_ref.as_str()) {
                return Err(Error::Generation(format!(
                    "alias {dataset_id}/{legacy_id} is not present in shard compatibility table"
                )));
            }
            if shard.record(target_ref).is_none() {
                return Err(Error::Generation(format!(
                    "alias {dataset_id}/{legacy_id} target {target_ref} is not in that shard"
                )));
            }
            let target = generation.entity(target_ref).ok_or_else(|| {
                Error::Generation(format!("alias target {target_ref} missing from generation"))
            })?;
            let belongs = target
                .get("dataset_ids")
                .and_then(Value::as_array)
                .is_some_and(|ids| {
                    ids.iter()
                        .any(|id| id.as_str() == Some(dataset_id.as_str()))
                });
            if !belongs {
                return Err(Error::Generation(format!(
                    "alias {dataset_id}/{legacy_id} target {target_ref} does not belong to dataset {dataset_id}"
                )));
            }
        }
        Ok(Self { generation, shards })
    }

    #[must_use]
    pub fn generation(&self) -> &GenerationReader {
        &self.generation
    }

    #[must_use]
    pub fn shard(&self, dataset_id: &str) -> Option<&ShardReader> {
        self.shards.get(dataset_id)
    }

    pub fn resolve_legacy_alias(&self, legacy_id: &str, dataset_id: &str) -> Result<&str> {
        self.generation.resolve_legacy_alias(legacy_id, dataset_id)
    }
}
