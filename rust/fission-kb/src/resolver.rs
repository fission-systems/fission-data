//! Fission-facing knowledge resolver over a verified logical generation.
//!
//! Provides real function identification and type/prototype recovery queries
//! that respect target applicability and return the materialized trust policy
//! decision for the caller (Fission must only apply knowledge whose decision is
//! permissible under its consumer policy).

use serde::Serialize;
use serde_json::Value;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

mod fpk3;

use crate::byte_identification::ByteIdentificationIndex;
use crate::error::{Error, Result};
use crate::fpk3::reader::{Fpk3Reader, OpenOptions, ValidationState};
use crate::generation::VerifiedGeneration;
use crate::provenance::{KnowledgeClaimProvenance, KnowledgeProvenance};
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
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
    pub provenance: KnowledgeProvenance,
}

impl FunctionMatch {
    #[must_use]
    pub fn is_analysis_usable(&self) -> bool {
        self.trust.is_analysis_usable()
    }
}

/// One resolved layout claim for a structural type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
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
    pub provenance: KnowledgeProvenance,
}

impl ResolvedLayout {
    #[must_use]
    pub fn is_analysis_usable(&self) -> bool {
        self.trust.is_analysis_usable()
    }
}

/// Resolved structural type entity plus applicable build-scoped layouts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TypeResolution {
    pub structural_entity_id: String,
    pub kind: String,
    pub qualified_name: String,
    pub names: Vec<String>,
    pub layouts: Vec<ResolvedLayout>,
    pub provenance: KnowledgeProvenance,
}

/// One SemanticDB fact with the trust decision materialized for that fact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResolvedSemanticFact {
    pub fact_id: String,
    pub predicate: String,
    pub certainty: String,
    pub value: Value,
    pub condition: Option<Value>,
    /// Where the fact holds: inputs, platforms and the build conditions it
    /// depends on (empty `build_conditions` means the default build).
    pub scope: Value,
    pub trust: TrustDecision,
}

impl ResolvedSemanticFact {
    #[must_use]
    pub fn is_analysis_usable(&self) -> bool {
        self.trust.is_analysis_usable()
    }
}

/// SemanticDB record for one public API symbol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SemanticResolution {
    pub entity_id: String,
    pub symbol: String,
    pub category: Option<String>,
    pub resolution: Option<String>,
    pub facts: Vec<ResolvedSemanticFact>,
    pub trust: TrustDecision,
    pub provenance: KnowledgeProvenance,
}

/// A PatternDB toolchain-metadata rule that matched, with its CompilerDB descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ToolchainDetection {
    pub pattern_entity_id: String,
    pub pattern_name: String,
    pub compiler_entity_id: String,
    pub family: String,
    pub descriptor: Value,
    pub trust: TrustDecision,
    pub provenance: KnowledgeProvenance,
}

/// LibraryDB package that owns a SymbolDB symbol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LibraryMembership {
    pub library_entity_id: String,
    pub library_name: String,
    pub library_version: String,
    pub symbol_entity_id: String,
    pub linkage_scope: Option<String>,
    pub public_api: bool,
    pub trust: TrustDecision,
    pub provenance: KnowledgeProvenance,
}

/// RuntimeDB observation of a library build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuntimeObservation {
    pub entity_id: String,
    pub scenario_id: String,
    pub contract_id: Option<String>,
    pub contract_result: String,
    pub build_refs: Vec<String>,
    pub trust: TrustDecision,
    pub provenance: KnowledgeProvenance,
}

/// Fission knowledge queries over a verified generation or an FPK3 image.
///
/// Both backends run the same query code and return identical results for
/// the same generation (FPK3 spec, section 17).
pub struct KnowledgeResolver {
    backend: Backend,
}

enum Backend {
    /// A generation directory loaded and cross-verified into memory.
    Generation(Box<GenerationBackend>),
    /// An FPK3 image, read on demand.
    Fpk3(Box<fpk3::Fpk3Backend>),
}

struct GenerationBackend {
    generation: VerifiedGeneration,
    index: ResolverIndex,
}

type Ids<'a> = Cow<'a, [String]>;

impl Backend {
    fn entity(&self, entity_id: &str) -> Result<Option<Cow<'_, Value>>> {
        match self {
            Self::Generation(backend) => Ok(backend
                .generation
                .generation()
                .entity(entity_id)
                .map(Cow::Borrowed)),
            Self::Fpk3(backend) => Ok(backend.entity(entity_id)?.map(Cow::Owned)),
        }
    }

    fn generation_id(&self) -> &str {
        match self {
            Self::Generation(backend) => &backend.generation.generation().manifest().generation_id,
            Self::Fpk3(backend) => backend.reader.generation_id(),
        }
    }

    fn generation_manifest_sha256(&self) -> &str {
        match self {
            Self::Generation(backend) => backend.generation.generation().manifest_sha256(),
            Self::Fpk3(backend) => backend.reader.generation_manifest_sha256(),
        }
    }

    fn shard_manifest_sha256(&self, dataset_id: &str) -> Result<Option<String>> {
        match self {
            Self::Generation(backend) => Ok(backend
                .generation
                .shard(dataset_id)
                .map(|shard| shard.manifest_sha256().to_owned())),
            Self::Fpk3(backend) => backend.shard_manifest_sha256(dataset_id),
        }
    }

    fn function_candidates(&self, fingerprint: &FunctionFingerprint) -> Result<Ids<'_>> {
        match self {
            Self::Generation(backend) => Ok(Cow::Borrowed(match fingerprint.size {
                Some(size) => backend
                    .index
                    .function_impls_by_size
                    .get(&size)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]),
                None => &backend.index.function_impls,
            })),
            Self::Fpk3(backend) => backend.function_candidates(fingerprint).map(Cow::Owned),
        }
    }

    /// Implementations matching `bytes`, sorted by entity id.
    fn function_bytes(&self, bytes: &[u8]) -> Result<Vec<String>> {
        match self {
            Self::Generation(backend) => Ok(backend
                .index
                .function_bytes
                .lookup(bytes)
                .into_iter()
                .map(str::to_owned)
                .collect()),
            Self::Fpk3(backend) => backend.function_bytes(bytes),
        }
    }

    fn structural_by_name(&self, name: &str) -> Result<Ids<'_>> {
        match self {
            Self::Generation(backend) => Ok(borrowed(backend.index.structural_by_name.get(name))),
            Self::Fpk3(backend) => backend.structural_by_name(name).map(Cow::Owned),
        }
    }

    fn aggregate_structural_ids(&self) -> Result<Ids<'_>> {
        match self {
            Self::Generation(backend) => Ok(Cow::Borrowed(&backend.index.aggregate_structural_ids)),
            Self::Fpk3(backend) => backend.aggregate_structural_ids().map(Cow::Owned),
        }
    }

    fn layouts_by_type(&self, structural_id: &str) -> Result<Ids<'_>> {
        match self {
            Self::Generation(backend) => Ok(borrowed(
                backend.index.layouts_by_type_ref.get(structural_id),
            )),
            Self::Fpk3(backend) => backend.layouts_by_type(structural_id).map(Cow::Owned),
        }
    }

    fn semantic_by_symbol(&self, symbol: &str) -> Result<Ids<'_>> {
        match self {
            Self::Generation(backend) => Ok(borrowed(backend.index.semantic_by_symbol.get(symbol))),
            Self::Fpk3(backend) => backend.semantic_by_symbol(symbol).map(Cow::Owned),
        }
    }

    fn symbols_by_name(&self, name: &str) -> Result<Ids<'_>> {
        match self {
            Self::Generation(backend) => Ok(borrowed(backend.index.symbols_by_name.get(name))),
            Self::Fpk3(backend) => backend.symbols_by_name(name).map(Cow::Owned),
        }
    }

    fn toolchain_patterns(&self) -> Result<Ids<'_>> {
        match self {
            Self::Generation(backend) => Ok(Cow::Borrowed(&backend.index.toolchain_patterns)),
            Self::Fpk3(backend) => backend.toolchain_patterns().map(Cow::Owned),
        }
    }

    fn runtime_observations(&self) -> Result<Ids<'_>> {
        match self {
            Self::Generation(backend) => Ok(Cow::Borrowed(&backend.index.runtime_observations)),
            Self::Fpk3(backend) => backend.runtime_observations().map(Cow::Owned),
        }
    }
}

fn borrowed(ids: Option<&Vec<String>>) -> Ids<'_> {
    Cow::Borrowed(ids.map(Vec::as_slice).unwrap_or(&[]))
}

/// Entity-id indexes built once when the resolver opens a generation, so
/// per-function queries do not scan every entity in the generation.
struct ResolverIndex {
    function_impls: Vec<String>,
    function_impls_by_size: BTreeMap<u64, Vec<String>>,
    function_bytes: ByteIdentificationIndex,
    structural_by_name: BTreeMap<String, Vec<String>>,
    aggregate_structural_ids: Vec<String>,
    layouts_by_type_ref: BTreeMap<String, Vec<String>>,
    semantic_by_symbol: BTreeMap<String, Vec<String>>,
    symbols_by_name: BTreeMap<String, Vec<String>>,
    toolchain_patterns: Vec<String>,
    runtime_observations: Vec<String>,
}

impl ResolverIndex {
    fn build(generation: &VerifiedGeneration) -> Self {
        let mut index = Self {
            function_impls: Vec::new(),
            function_impls_by_size: BTreeMap::new(),
            function_bytes: ByteIdentificationIndex::default(),
            structural_by_name: BTreeMap::new(),
            aggregate_structural_ids: Vec::new(),
            layouts_by_type_ref: BTreeMap::new(),
            semantic_by_symbol: BTreeMap::new(),
            symbols_by_name: BTreeMap::new(),
            toolchain_patterns: Vec::new(),
            runtime_observations: Vec::new(),
        };
        for (entity_id, entity) in generation.generation().entities() {
            let domain = entity.get("domain").and_then(Value::as_str);
            let record_kind = entity.get("record_kind").and_then(Value::as_str);
            match (domain, record_kind) {
                (Some("function"), Some("implementation")) => {
                    index.function_impls.push(entity_id.clone());
                    let Some(payload) = entity.get("payload") else {
                        continue;
                    };
                    if let Some(size) = payload.get("size").and_then(Value::as_u64) {
                        index
                            .function_impls_by_size
                            .entry(size)
                            .or_default()
                            .push(entity_id.clone());
                    }
                    index.function_bytes.insert(entity_id, payload);
                }
                (Some("type"), Some("structural")) => {
                    let Some(payload) = entity.get("payload") else {
                        continue;
                    };
                    let kind = string_field(payload, "kind").unwrap_or_default();
                    let qualified_name =
                        string_field(payload, "qualified_name").unwrap_or_default();
                    let mut names = string_array(payload, "names");
                    if !qualified_name.is_empty() {
                        names.push(qualified_name);
                    }
                    names.sort();
                    names.dedup();
                    for name in names {
                        index
                            .structural_by_name
                            .entry(name)
                            .or_default()
                            .push(entity_id.clone());
                    }
                    if matches!(kind.as_str(), "struct" | "union") {
                        index.aggregate_structural_ids.push(entity_id.clone());
                    }
                }
                (Some("type"), Some("layout")) => {
                    let Some(payload) = entity.get("payload") else {
                        continue;
                    };
                    let Some(type_ref) = string_field(payload, "type_ref") else {
                        continue;
                    };
                    index
                        .layouts_by_type_ref
                        .entry(type_ref)
                        .or_default()
                        .push(entity_id.clone());
                }
                (Some("semantic"), Some("record")) => {
                    if let Some(symbol) = entity
                        .get("payload")
                        .and_then(|payload| string_field(payload, "symbol"))
                    {
                        index
                            .semantic_by_symbol
                            .entry(symbol)
                            .or_default()
                            .push(entity_id.clone());
                    }
                }
                (Some("symbol"), Some("symbol")) => {
                    if let Some(name) = entity
                        .get("payload")
                        .and_then(|payload| string_field(payload, "canonical_name"))
                    {
                        index
                            .symbols_by_name
                            .entry(name)
                            .or_default()
                            .push(entity_id.clone());
                    }
                }
                (Some("pattern"), Some("rule")) => {
                    let kind = entity
                        .get("payload")
                        .and_then(|payload| string_field(payload, "pattern_kind"));
                    if kind.as_deref() == Some("toolchain-metadata") {
                        index.toolchain_patterns.push(entity_id.clone());
                    }
                }
                (Some("runtime"), Some("observation")) => {
                    index.runtime_observations.push(entity_id.clone());
                }
                _ => {}
            }
        }
        // Entity iteration is sorted by entity id, so existing vectors are
        // already deterministic; dedup defensively for repeated name fields.
        index.function_impls.sort();
        index.function_impls.dedup();
        for ids in index.function_impls_by_size.values_mut() {
            ids.sort();
            ids.dedup();
        }
        for ids in index.structural_by_name.values_mut() {
            ids.sort();
            ids.dedup();
        }
        for ids in index.layouts_by_type_ref.values_mut() {
            ids.sort();
            ids.dedup();
        }
        index
    }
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

/// NUL-separated strings of a metadata section such as ELF `.comment`.
fn section_strings(bytes: &[u8]) -> Vec<String> {
    bytes
        .split(|byte| *byte == 0)
        .filter(|item| !item.is_empty())
        .map(|item| String::from_utf8_lossy(item).into_owned())
        .collect()
}

impl KnowledgeResolver {
    /// Load and verify a generation plus all of its physical shards.
    pub fn open(directory: &Path) -> Result<Self> {
        let generation = VerifiedGeneration::load(directory)?;
        let index = ResolverIndex::build(&generation);
        Ok(Self {
            backend: Backend::Generation(Box::new(GenerationBackend { generation, index })),
        })
    }

    /// Open an FPK3 image file, read on demand through a bounded cache of
    /// verified pages.
    pub fn open_fpk3(path: &Path, options: &OpenOptions) -> Result<Self> {
        Ok(Self::from_fpk3(Fpk3Reader::open_file(path, options)?))
    }

    /// Query an opened FPK3 image.
    #[must_use]
    pub fn from_fpk3(reader: Fpk3Reader) -> Self {
        Self {
            backend: Backend::Fpk3(Box::new(fpk3::Fpk3Backend { reader })),
        }
    }

    /// The verified generation, when the resolver was opened from a
    /// generation directory.
    #[must_use]
    pub fn generation(&self) -> Option<&VerifiedGeneration> {
        match &self.backend {
            Backend::Generation(backend) => Some(&backend.generation),
            Backend::Fpk3(_) => None,
        }
    }

    /// The FPK3 image, when the resolver was opened from one.
    #[must_use]
    pub fn fpk3(&self) -> Option<&Fpk3Reader> {
        match &self.backend {
            Backend::Generation(_) => None,
            Backend::Fpk3(backend) => Some(&backend.reader),
        }
    }

    /// The validation state of an FPK3 image (spec section 8.4). Consumers
    /// must not treat knowledge from an image below `ReleaseAuthenticated` as
    /// analysis-usable unless the user opts in. `None` for a generation
    /// directory, whose shards are verified against its own manifest.
    #[must_use]
    pub fn validation_state(&self) -> Option<ValidationState> {
        self.fpk3().map(Fpk3Reader::validation_state)
    }

    fn symbol_name(&self, symbol_ref: &str) -> Result<Option<String>> {
        let Some(entity) = self.backend.entity(symbol_ref)? else {
            return Ok(None);
        };
        let Some(payload) = entity.get("payload") else {
            return Ok(None);
        };
        Ok(string_field(payload, "canonical_name").or_else(|| string_field(payload, "mangled")))
    }

    fn knowledge_provenance(
        &self,
        entity: &Value,
        context: &ConsumerContext,
        trust: &TrustDecision,
    ) -> Result<KnowledgeProvenance> {
        let entity_id = string_field(entity, "entity_id")
            .ok_or_else(|| Error::Generation("entity missing entity_id".into()))?;
        let record_id = string_field(entity, "record_id").unwrap_or_else(|| entity_id.clone());
        let sharing = string_field(entity, "sharing");
        let is_shared = sharing.as_deref() == Some("shared");
        let raw_claims: Vec<&Value> = if is_shared {
            entity
                .get("projection")
                .and_then(|projection| projection.get("claims"))
                .and_then(Value::as_array)
                .map(|claims| claims.iter().collect())
                .unwrap_or_default()
        } else {
            entity
                .get("members")
                .and_then(Value::as_array)
                .map(|members| members.iter().collect())
                .unwrap_or_default()
        };
        let mut claims = Vec::new();
        for raw in raw_claims {
            let dataset_id = string_field(raw, "dataset_id")
                .or_else(|| string_field(entity, "dataset_id"))
                .or_else(|| string_array(entity, "dataset_ids").into_iter().next())
                .unwrap_or_else(|| "<unknown>".into());
            let record_id = string_field(raw, "record_id").unwrap_or_else(|| record_id.clone());
            let claim_sha256 =
                string_field(raw, "claim_sha256").or_else(|| string_field(entity, "claim_sha256"));
            let record_sha256 = string_field(raw, "record_sha256")
                .or_else(|| string_field(entity, "record_sha256"));
            // Attestations bind to the original shard claim only. An empty
            // member claim attestation list is preserved as empty; never
            // borrow the merged entity's attestations from other claims.
            let attestation_refs = string_array(raw, "attestation_refs");
            let shard_manifest_sha256 = self.backend.shard_manifest_sha256(&dataset_id)?;
            claims.push(KnowledgeClaimProvenance {
                dataset_id,
                record_id,
                claim_sha256,
                record_sha256,
                attestation_refs,
                shard_manifest_sha256,
            });
        }
        if claims.is_empty() {
            let dataset_id = string_field(entity, "dataset_id")
                .or_else(|| string_array(entity, "dataset_ids").into_iter().next())
                .unwrap_or_else(|| "<unknown>".into());
            claims.push(KnowledgeClaimProvenance {
                shard_manifest_sha256: self.backend.shard_manifest_sha256(&dataset_id)?,
                dataset_id,
                record_id: record_id.clone(),
                claim_sha256: string_field(entity, "claim_sha256"),
                record_sha256: string_field(entity, "record_sha256"),
                attestation_refs: string_array(entity, "attestation_refs"),
            });
        }
        claims.sort_by(|left, right| {
            left.dataset_id
                .cmp(&right.dataset_id)
                .then(left.record_id.cmp(&right.record_id))
        });
        let mut dataset_ids = string_array(entity, "dataset_ids");
        if dataset_ids.is_empty() {
            dataset_ids = claims
                .iter()
                .map(|claim| claim.dataset_id.clone())
                .collect();
        }
        dataset_ids.sort();
        dataset_ids.dedup();
        let mut build_refs = entity
            .get("applicability")
            .map(|applicability| string_array(applicability, "build_refs"))
            .unwrap_or_default();
        if build_refs.is_empty() {
            if let Some(scopes) = entity.get("applicability_scopes").and_then(Value::as_array) {
                for scope in scopes {
                    build_refs.extend(string_array(scope, "build_refs"));
                }
            }
        }
        build_refs.sort();
        build_refs.dedup();
        Ok(KnowledgeProvenance {
            generation_id: self.backend.generation_id().to_owned(),
            generation_manifest_sha256: self.backend.generation_manifest_sha256().to_owned(),
            entity_id,
            record_id,
            domain: string_field(entity, "domain"),
            record_kind: string_field(entity, "record_kind"),
            schema: string_field(entity, "schema"),
            sharing,
            claims,
            dataset_ids,
            build_refs,
            target_context: context.targets.clone(),
            evidence_refs: string_array(entity, "evidence_refs"),
            attestation_refs: string_array(entity, "attestation_refs"),
            trust: trust.clone(),
            language: string_field(entity, "language"),
            library_ref: string_field(entity, "library_ref"),
        })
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
        let symbol_name = match symbol_ref.as_deref() {
            Some(id) => self.symbol_name(id)?,
            None => None,
        };
        let instance_ref = string_field(payload, "instance_ref");
        let definition_ref = match instance_ref.as_deref() {
            Some(instance_id) => self.backend.entity(instance_id)?.and_then(|instance| {
                instance
                    .get("payload")
                    .and_then(|instance_payload| string_field(instance_payload, "definition_ref"))
            }),
            None => None,
        };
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
        let provenance = self.knowledge_provenance(entity, context, &trust)?;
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
            provenance,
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
        let candidate_ids = self.backend.function_candidates(fingerprint)?;
        let mut matches = Vec::new();
        for entity_id in candidate_ids.iter() {
            let Some(entity) = self.backend.entity(entity_id)? else {
                continue;
            };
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
            let symbol_name = match symbol_ref.as_deref() {
                Some(id) if fingerprint.symbol.is_some() => self.symbol_name(id)?,
                _ => None,
            };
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
            if let Some(candidate) = self.function_match_for_entity(&entity, payload, context)? {
                matches.push(candidate);
            }
        }
        matches.sort_by(|left, right| left.entity_id.cmp(&right.entity_id));
        Ok(matches)
    }

    /// Identify function implementation candidates directly from function bytes.
    ///
    /// The raw SHA-256 is compared against each candidate's `code_sha256`.
    /// A candidate also matches when the bytes, with its own relocation fields
    /// zeroed, hash to its `normalized_code_sha256` (for example because a
    /// linker resolved relocations in the bytes). Candidates are grouped by
    /// relocation mask, so this hashes the input once per distinct mask among
    /// implementations of the same size, not once per candidate.
    pub fn identify_function_bytes(
        &self,
        bytes: &[u8],
        context: &ConsumerContext,
    ) -> Result<Vec<FunctionMatch>> {
        let mut matches = Vec::new();
        // Entity ids come back sorted, so matches are in entity-id order.
        for entity_id in self.backend.function_bytes(bytes)? {
            let Some(entity) = self.backend.entity(&entity_id)? else {
                continue;
            };
            let Some(payload) = entity.get("payload") else {
                continue;
            };
            if let Some(candidate) = self.function_match_for_entity(&entity, payload, context)? {
                matches.push(candidate);
            }
        }
        Ok(matches)
    }

    /// Resolve a named type (struct/union/enum/typedef/prototype) with all
    /// applicable build-scoped layouts for the consumer target context.
    pub fn resolve_type(
        &self,
        name: &str,
        context: &ConsumerContext,
    ) -> Result<Option<TypeResolution>> {
        let Some(structural_id) = self.backend.structural_by_name(name)?.first().cloned() else {
            return Ok(None);
        };
        let Some(structural) = self.backend.entity(&structural_id)?.map(Cow::into_owned) else {
            return Ok(None);
        };
        let names = structural
            .get("payload")
            .map(|payload| string_array(payload, "names"))
            .unwrap_or_default();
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
        let structural_trust = resolve_trust(structural, context)?;
        let structural_provenance =
            self.knowledge_provenance(structural, context, &structural_trust)?;
        let mut layouts = Vec::new();
        let layout_ids = self.backend.layouts_by_type(structural_id)?;
        for entity_id in layout_ids.iter() {
            let Some(entity) = self.backend.entity(entity_id)? else {
                continue;
            };
            let entity: &Value = &entity;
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
            let provenance = self.knowledge_provenance(entity, context, &trust)?;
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
                provenance,
            });
        }
        layouts.sort_by(|left, right| left.entity_id.cmp(&right.entity_id));
        Ok(Some(TypeResolution {
            structural_entity_id: structural_id.to_owned(),
            kind,
            qualified_name,
            names,
            layouts,
            provenance: structural_provenance,
        }))
    }

    /// Resolve all struct/union aggregate types with target-applicable layouts.
    pub fn resolve_aggregates(&self, context: &ConsumerContext) -> Result<Vec<TypeResolution>> {
        let mut resolutions = Vec::new();
        for structural_id in self.backend.aggregate_structural_ids()?.iter() {
            let Some(structural) = self.backend.entity(structural_id)?.map(Cow::into_owned) else {
                continue;
            };
            let names = structural
                .get("payload")
                .map(|payload| string_array(payload, "names"))
                .unwrap_or_default();
            if let Some(resolution) =
                self.resolve_structural_type(structural_id, &structural, names, context)?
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

    fn entity_trust_and_provenance(
        &self,
        entity: &Value,
        context: &ConsumerContext,
    ) -> Result<(TrustDecision, KnowledgeProvenance)> {
        let trust = resolve_trust(entity, &with_candidate_build_refs(entity, context))?;
        let provenance = self.knowledge_provenance(entity, context, &trust)?;
        Ok((trust, provenance))
    }

    /// Resolve the SemanticDB record for a public API symbol.
    ///
    /// Every fact carries its own trust decision. Callers must not apply a
    /// fact whose decision is not analysis-usable unless they run an explicit,
    /// opt-in experiment over unreviewed knowledge.
    pub fn resolve_semantics(
        &self,
        symbol: &str,
        context: &ConsumerContext,
    ) -> Result<Option<SemanticResolution>> {
        for entity_id in self.backend.semantic_by_symbol(symbol)?.iter() {
            let Some(entity) = self.backend.entity(entity_id)? else {
                continue;
            };
            let entity: &Value = &entity;
            if !entity_matches_targets(entity, context)? {
                continue;
            }
            let payload = entity.get("payload").cloned().unwrap_or(Value::Null);
            let (trust, provenance) = self.entity_trust_and_provenance(entity, context)?;
            let trust_context = with_candidate_build_refs(entity, context);
            let mut facts = Vec::new();
            for fact in value_array(&payload, "facts") {
                let fact_id = string_field(&fact, "fact_id")
                    .or_else(|| string_field(&fact, "id"))
                    .ok_or_else(|| Error::Generation(format!("{entity_id}: fact missing id")))?;
                let trust_view = serde_json::json!({
                    "entity_id": fact_id,
                    "trust": fact.get("trust").cloned().unwrap_or(Value::Null),
                });
                let fact_trust = resolve_trust(&trust_view, &trust_context)?;
                facts.push(ResolvedSemanticFact {
                    predicate: string_field(&fact, "predicate").unwrap_or_default(),
                    certainty: string_field(&fact, "certainty").unwrap_or_default(),
                    value: fact.get("value").cloned().unwrap_or(Value::Null),
                    condition: fact
                        .get("condition")
                        .filter(|value| !value.is_null())
                        .cloned(),
                    scope: fact.get("scope").cloned().unwrap_or(Value::Null),
                    fact_id,
                    trust: fact_trust,
                });
            }
            return Ok(Some(SemanticResolution {
                entity_id: entity_id.clone(),
                symbol: symbol.to_owned(),
                category: string_field(&payload, "category"),
                resolution: string_field(&payload, "resolution"),
                facts,
                trust,
                provenance,
            }));
        }
        Ok(None)
    }

    /// Match PatternDB toolchain-metadata rules against one binary section.
    ///
    /// Only rules whose target is a CompilerDB `compiler` descriptor are
    /// reported; the descriptor names the toolchain that produced the code.
    pub fn detect_toolchain(
        &self,
        section: &str,
        bytes: &[u8],
        context: &ConsumerContext,
    ) -> Result<Vec<ToolchainDetection>> {
        let strings = section_strings(bytes);
        let mut detections = Vec::new();
        for pattern_id in self.backend.toolchain_patterns()?.iter() {
            let Some(pattern) = self.backend.entity(pattern_id)? else {
                continue;
            };
            let pattern: &Value = &pattern;
            if !entity_matches_targets(pattern, context)? {
                continue;
            }
            let Some(payload) = pattern.get("payload") else {
                continue;
            };
            if string_field(payload, "section").as_deref() != Some(section) {
                continue;
            }
            let Some(rule) = payload.get("match") else {
                continue;
            };
            let Some(text) = string_field(rule, "text") else {
                continue;
            };
            let matched = match string_field(rule, "kind").as_deref() {
                Some("substring") => strings.iter().any(|item| item.contains(&text)),
                Some("exact") => strings.contains(&text),
                _ => false,
            };
            if !matched {
                continue;
            }
            for target in string_array(payload, "targets") {
                let Some(compiler) = self.backend.entity(&target)? else {
                    continue;
                };
                if compiler.get("record_kind").and_then(Value::as_str) != Some("compiler") {
                    continue;
                }
                let compiler_payload = compiler.get("payload").cloned().unwrap_or(Value::Null);
                let (trust, provenance) = self.entity_trust_and_provenance(pattern, context)?;
                detections.push(ToolchainDetection {
                    pattern_entity_id: pattern_id.clone(),
                    pattern_name: string_field(payload, "pattern_name").unwrap_or_default(),
                    compiler_entity_id: target.clone(),
                    family: string_field(&compiler_payload, "family").unwrap_or_default(),
                    descriptor: compiler_payload
                        .get("descriptor")
                        .cloned()
                        .unwrap_or(Value::Null),
                    trust,
                    provenance,
                });
            }
        }
        Ok(detections)
    }

    /// Resolve the LibraryDB package owning a SymbolDB symbol name.
    pub fn library_membership(
        &self,
        symbol: &str,
        context: &ConsumerContext,
    ) -> Result<Option<LibraryMembership>> {
        for symbol_id in self.backend.symbols_by_name(symbol)?.iter() {
            let Some(entity) = self.backend.entity(symbol_id)? else {
                continue;
            };
            let entity: &Value = &entity;
            if !entity_matches_targets(entity, context)? {
                continue;
            }
            let payload = entity.get("payload").cloned().unwrap_or(Value::Null);
            let library_id = string_field(entity, "library_ref").or_else(|| {
                string_array(&payload, "references")
                    .into_iter()
                    .find(|reference| reference.starts_with("library:"))
            });
            let Some(library_id) = library_id else {
                continue;
            };
            let Some(library) = self.backend.entity(&library_id)? else {
                continue;
            };
            let library_payload = library.get("payload").cloned().unwrap_or(Value::Null);
            let public_api = string_array(&library_payload, "public_api_symbols")
                .iter()
                .any(|name| name == symbol);
            let (trust, provenance) = self.entity_trust_and_provenance(entity, context)?;
            return Ok(Some(LibraryMembership {
                library_entity_id: library_id,
                library_name: string_field(&library_payload, "name").unwrap_or_default(),
                library_version: string_field(&library_payload, "version").unwrap_or_default(),
                symbol_entity_id: symbol_id.clone(),
                linkage_scope: string_field(&payload, "linkage_scope"),
                public_api,
                trust,
                provenance,
            }));
        }
        Ok(None)
    }

    /// RuntimeDB observations recorded for a library package.
    pub fn runtime_observations(
        &self,
        library_ref: &str,
        context: &ConsumerContext,
    ) -> Result<Vec<RuntimeObservation>> {
        let mut observations = Vec::new();
        for entity_id in self.backend.runtime_observations()?.iter() {
            let Some(entity) = self.backend.entity(entity_id)? else {
                continue;
            };
            let entity: &Value = &entity;
            if !entity_matches_targets(entity, context)? {
                continue;
            }
            let payload = entity.get("payload").cloned().unwrap_or(Value::Null);
            let owned = string_field(entity, "library_ref").as_deref() == Some(library_ref)
                || string_array(&payload, "references")
                    .iter()
                    .any(|reference| reference == library_ref);
            if !owned {
                continue;
            }
            let build_refs = entity
                .get("applicability")
                .map(|applicability| string_array(applicability, "build_refs"))
                .unwrap_or_default();
            let (trust, provenance) = self.entity_trust_and_provenance(entity, context)?;
            observations.push(RuntimeObservation {
                entity_id: entity_id.clone(),
                scenario_id: string_field(&payload, "scenario_id").unwrap_or_default(),
                contract_id: string_field(&payload, "contract_id"),
                contract_result: string_field(&payload, "contract_result").unwrap_or_default(),
                build_refs,
                trust,
                provenance,
            });
        }
        Ok(observations)
    }
}
