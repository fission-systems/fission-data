//! Fission-facing knowledge resolver over a verified logical generation.
//!
//! Provides real function identification and type/prototype recovery queries
//! that respect target applicability and return the materialized trust policy
//! decision for the caller (Fission must only apply knowledge whose decision is
//! permissible under its consumer policy).

use serde::Serialize;
use serde_json::Value;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::path::Path;

mod detection;
mod entity;
mod fpk3;

use crate::byte_identification::ByteIdentificationIndex;
use crate::detection::PATTERN_KIND as DETECTION_PATTERN_KIND;
use crate::error::{Error, Result};
use crate::fpk3::reader::{Fpk3Reader, OpenOptions, ValidationState};
use crate::generation::VerifiedGeneration;
use crate::provenance::{KnowledgeClaimProvenance, KnowledgeProvenance};
use crate::target::ConsumerContext;
use crate::trust::{resolve_trust_object, TrustDecision};

pub use crate::byte_identification::identifies_by_bytes;
use entity::{Entity, FunctionPayload, InstancePayload, Query, SymbolPayload, Text, Texts};
#[doc(hidden)]
pub use fpk3::code_sample;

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

/// An FPK3 entity a query has to look at.
struct Candidate {
    entity_id: String,
    row: u32,
}

/// Entities a query has to look at, sorted by entity id.
enum Candidates<'a> {
    Ids(&'a [String]),
    Rows(Vec<Candidate>),
}

impl Candidates<'_> {
    fn len(&self) -> usize {
        match self {
            Self::Ids(ids) => ids.len(),
            Self::Rows(rows) => rows.len(),
        }
    }
}

impl Backend {
    fn entity(&self, entity_id: &str) -> Result<Option<Entity<'_>>> {
        match self {
            Self::Generation(backend) => Ok(backend
                .generation
                .generation()
                .entity(entity_id)
                .map(Entity::Record)),
            Self::Fpk3(backend) => Ok(backend.entity(entity_id)?.map(Entity::Row)),
        }
    }

    /// Entity `index` of `candidates`.
    fn candidate(&self, candidates: &Candidates<'_>, index: usize) -> Result<Option<Entity<'_>>> {
        match (self, candidates) {
            (Self::Fpk3(backend), Candidates::Rows(rows)) => rows
                .get(index)
                .map(|found| backend.entity_at(found.row, &found.entity_id))
                .transpose()
                .map(|entity| entity.map(Entity::Row)),
            (_, Candidates::Ids(ids)) => match ids.get(index) {
                Some(entity_id) => self.entity(entity_id),
                None => Ok(None),
            },
            (Self::Generation(_), Candidates::Rows(_)) => Ok(None),
        }
    }

    /// The name in the symbol payload of `symbol_ref`, which an FPK3 row may
    /// already have resolved to `row`.
    fn symbol_name(&self, symbol_ref: &str, row: Option<u32>) -> Result<Option<String>> {
        if let (Self::Fpk3(backend), Some(row)) = (self, row) {
            return backend.symbol_name(row);
        }
        Ok(match self.entity(symbol_ref)? {
            Some(entity) => entity
                .payload_as::<SymbolPayload>()?
                .and_then(SymbolPayload::name),
            None => None,
        })
    }

    /// The definition in the payload of `instance_ref`, with `row` as above.
    fn definition_ref(&self, instance_ref: &str, row: Option<u32>) -> Result<Option<String>> {
        if let (Self::Fpk3(backend), Some(row)) = (self, row) {
            return backend.definition_ref(row);
        }
        Ok(match self.entity(instance_ref)? {
            Some(entity) => entity
                .payload_as::<InstancePayload>()?
                .and_then(|instance| instance.definition_ref),
            None => None,
        })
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

    fn function_candidates(&self, fingerprint: &FunctionFingerprint) -> Result<Candidates<'_>> {
        match self {
            Self::Generation(backend) => Ok(Candidates::Ids(match fingerprint.size {
                Some(size) => backend
                    .index
                    .function_impls_by_size
                    .get(&size)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]),
                None => &backend.index.function_impls,
            })),
            Self::Fpk3(backend) => backend
                .function_candidates(fingerprint)
                .map(Candidates::Rows),
        }
    }

    /// Implementations matching `bytes`, sorted by entity id.
    fn function_bytes(&self, bytes: &[u8]) -> Result<Vec<Entity<'_>>> {
        match self {
            Self::Generation(backend) => Ok(backend
                .index
                .function_bytes
                .lookup(bytes)
                .into_iter()
                .filter_map(|entity_id| backend.generation.generation().entity(entity_id))
                .map(Entity::Record)
                .collect()),
            Self::Fpk3(backend) => backend
                .function_bytes(bytes)?
                .iter()
                .map(|found| {
                    backend
                        .entity_at(found.row, &found.entity_id)
                        .map(Entity::Row)
                })
                .collect(),
        }
    }

    fn structural_by_name(&self, name: &str) -> Result<Candidates<'_>> {
        match self {
            Self::Generation(backend) => Ok(borrowed(backend.index.structural_by_name.get(name))),
            Self::Fpk3(backend) => backend.structural_by_name(name).map(Candidates::Rows),
        }
    }

    fn aggregate_structural_ids(&self) -> Result<Candidates<'_>> {
        match self {
            Self::Generation(backend) => {
                Ok(Candidates::Ids(&backend.index.aggregate_structural_ids))
            }
            Self::Fpk3(backend) => backend.aggregate_structural_ids().map(Candidates::Rows),
        }
    }

    /// The layouts of a structural type.
    fn layouts_by_type(&self, structural: &Entity<'_>) -> Result<Candidates<'_>> {
        match (self, structural) {
            (Self::Fpk3(backend), Entity::Row(row)) => {
                backend.layouts_by_type(row.index()).map(Candidates::Rows)
            }
            (Self::Generation(backend), _) => Ok(borrowed(
                backend
                    .index
                    .layouts_by_type_ref
                    .get(&structural.entity_id()?),
            )),
            (Self::Fpk3(_), Entity::Record(_)) => Ok(Candidates::Ids(&[])),
        }
    }

    fn semantic_by_symbol(&self, symbol: &str) -> Result<Candidates<'_>> {
        match self {
            Self::Generation(backend) => Ok(borrowed(backend.index.semantic_by_symbol.get(symbol))),
            Self::Fpk3(backend) => backend.semantic_by_symbol(symbol).map(Candidates::Rows),
        }
    }

    fn symbols_by_name(&self, name: &str) -> Result<Candidates<'_>> {
        match self {
            Self::Generation(backend) => Ok(borrowed(backend.index.symbols_by_name.get(name))),
            Self::Fpk3(backend) => backend.symbols_by_name(name).map(Candidates::Rows),
        }
    }

    fn toolchain_patterns(&self) -> Result<Candidates<'_>> {
        match self {
            Self::Generation(backend) => Ok(Candidates::Ids(&backend.index.toolchain_patterns)),
            Self::Fpk3(backend) => backend.toolchain_patterns().map(Candidates::Rows),
        }
    }

    fn detection_patterns(&self) -> Result<Candidates<'_>> {
        match self {
            Self::Generation(backend) => Ok(Candidates::Ids(&backend.index.detection_patterns)),
            Self::Fpk3(backend) => backend
                .patterns_of_kind(DETECTION_PATTERN_KIND)
                .map(Candidates::Rows),
        }
    }

    fn runtime_observations(&self) -> Result<Candidates<'_>> {
        match self {
            Self::Generation(backend) => Ok(Candidates::Ids(&backend.index.runtime_observations)),
            Self::Fpk3(backend) => backend.runtime_observations().map(Candidates::Rows),
        }
    }
}

fn borrowed(ids: Option<&Vec<String>>) -> Candidates<'_> {
    Candidates::Ids(ids.map(Vec::as_slice).unwrap_or(&[]))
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
    detection_patterns: Vec<String>,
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
            detection_patterns: Vec::new(),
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
                    match kind.as_deref() {
                        Some("toolchain-metadata") => {
                            index.toolchain_patterns.push(entity_id.clone());
                        }
                        Some(DETECTION_PATTERN_KIND) => {
                            index.detection_patterns.push(entity_id.clone());
                        }
                        _ => {}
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

fn rule_matches(kind: &str, text: &str, strings: &[String]) -> bool {
    match kind {
        "substring" => strings.iter().any(|item| item.contains(text)),
        "exact" => strings.iter().any(|item| item == text),
        _ => false,
    }
}

/// Whether a toolchain rule of `kind` (`substring` or `exact`) for `text`
/// matches the contents of a section, as
/// [`KnowledgeResolver::detect_toolchain`] matches it. The builder of a rule
/// checks it with this.
#[must_use]
pub fn toolchain_rule_matches(kind: &str, text: &str, section: &[u8]) -> bool {
    rule_matches(kind, text, &section_strings(section))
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
            backend: Backend::Fpk3(Box::new(fpk3::Fpk3Backend::new(reader))),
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

    fn knowledge_provenance(
        &self,
        entity: &Entity<'_>,
        context: &ConsumerContext,
        trust: &TrustDecision,
    ) -> Result<KnowledgeProvenance> {
        let entity_id = entity.entity_id()?;
        let record_id = entity
            .text(Text::RecordId)?
            .unwrap_or_else(|| entity_id.clone());
        let mut dataset_ids = entity.texts(Texts::DatasetIds)?;
        let mut claims = Vec::new();
        for raw in entity.claims()? {
            let dataset_id = match raw.dataset_id {
                Some(dataset_id) => dataset_id,
                None => entity
                    .text(Text::DatasetId)?
                    .or_else(|| dataset_ids.first().cloned())
                    .unwrap_or_else(|| "<unknown>".into()),
            };
            let claim_sha256 = match raw.claim_sha256 {
                Some(digest) => Some(digest),
                None => entity.text(Text::ClaimSha256)?,
            };
            let record_sha256 = match raw.record_sha256 {
                Some(digest) => Some(digest),
                None => entity.text(Text::RecordSha256)?,
            };
            claims.push(KnowledgeClaimProvenance {
                shard_manifest_sha256: self.backend.shard_manifest_sha256(&dataset_id)?,
                dataset_id,
                record_id: raw.record_id.unwrap_or_else(|| record_id.clone()),
                claim_sha256,
                record_sha256,
                // Attestations bind to the original shard claim only. An
                // empty member claim attestation list is preserved as empty;
                // never borrow the merged entity's attestations from other
                // claims.
                attestation_refs: raw.attestation_refs,
            });
        }
        if claims.is_empty() {
            let dataset_id = entity
                .text(Text::DatasetId)?
                .or_else(|| dataset_ids.first().cloned())
                .unwrap_or_else(|| "<unknown>".into());
            claims.push(KnowledgeClaimProvenance {
                shard_manifest_sha256: self.backend.shard_manifest_sha256(&dataset_id)?,
                dataset_id,
                record_id: record_id.clone(),
                claim_sha256: entity.text(Text::ClaimSha256)?,
                record_sha256: entity.text(Text::RecordSha256)?,
                attestation_refs: entity.texts(Texts::AttestationRefs)?,
            });
        }
        claims.sort_by(|left, right| {
            left.dataset_id
                .cmp(&right.dataset_id)
                .then_with(|| left.record_id.cmp(&right.record_id))
        });
        if dataset_ids.is_empty() {
            dataset_ids = claims
                .iter()
                .map(|claim| claim.dataset_id.clone())
                .collect();
        }
        dataset_ids.sort();
        dataset_ids.dedup();
        let mut build_refs = entity.build_refs()?;
        if build_refs.is_empty() {
            build_refs = entity.scoped_build_refs()?;
        }
        build_refs.sort();
        build_refs.dedup();
        Ok(KnowledgeProvenance {
            generation_id: self.backend.generation_id().to_owned(),
            generation_manifest_sha256: self.backend.generation_manifest_sha256().to_owned(),
            entity_id,
            record_id,
            domain: entity.text(Text::Domain)?,
            record_kind: entity.text(Text::RecordKind)?,
            schema: entity.text(Text::Schema)?,
            sharing: entity.text(Text::Sharing)?,
            claims,
            dataset_ids,
            build_refs,
            target_context: context.targets.clone(),
            evidence_refs: entity.texts(Texts::EvidenceRefs)?,
            attestation_refs: entity.texts(Texts::AttestationRefs)?,
            trust: trust.clone(),
            language: entity.text(Text::Language)?,
            library_ref: entity.text(Text::LibraryRef)?,
        })
    }

    fn function_match_for_entity(
        &self,
        entity: &Entity<'_>,
        function: FunctionPayload,
        query: &Query<'_>,
    ) -> Result<Option<FunctionMatch>> {
        if !entity.matches_targets(query)? {
            return Ok(None);
        }
        let symbol_name = match function.symbol_ref.as_deref() {
            Some(id) => self.backend.symbol_name(id, function.symbol_row)?,
            None => None,
        };
        let definition_ref = match function.instance_ref.as_deref() {
            Some(id) => self.backend.definition_ref(id, function.instance_row)?,
            None => None,
        };
        let (trust, provenance) = self.trust_and_provenance(entity, query)?;
        Ok(Some(FunctionMatch {
            entity_id: entity.entity_id()?,
            dataset_id: first_dataset_id(entity)?,
            symbol_name,
            symbol_ref: function.symbol_ref,
            instance_ref: function.instance_ref,
            definition_ref,
            code_sha256: function.code_sha256,
            normalized_code_sha256: function.normalized_code_sha256,
            size: function.size,
            build_refs: entity.build_refs()?,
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
        let query = Query::new(context)?;
        let candidates = self.backend.function_candidates(fingerprint)?;
        let mut matches = Vec::new();
        for index in 0..candidates.len() {
            let Some(entity) = self.backend.candidate(&candidates, index)? else {
                continue;
            };
            let Some(function) = entity.function()? else {
                continue;
            };
            if fingerprint.size.is_some() && function.size != fingerprint.size {
                continue;
            }
            // Raw and normalized hashes are independent contracts: never
            // compare a raw hash against normalized_code_sha256 or vice versa.
            let agrees = |wanted: &Option<String>, stored: &Option<String>| {
                wanted.is_none() || wanted == stored
            };
            if !agrees(&fingerprint.code_sha256, &function.code_sha256)
                || !agrees(
                    &fingerprint.normalized_code_sha256,
                    &function.normalized_code_sha256,
                )
            {
                continue;
            }
            if let Some(symbol) = fingerprint.symbol.as_deref() {
                let Some(symbol_ref) = function.symbol_ref.as_deref() else {
                    continue;
                };
                if symbol_ref != symbol
                    && self
                        .backend
                        .symbol_name(symbol_ref, function.symbol_row)?
                        .as_deref()
                        != Some(symbol)
                {
                    continue;
                }
            }
            if let Some(found) = self.function_match_for_entity(&entity, function, &query)? {
                matches.push(found);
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
    ///
    /// Implementations with too little code to tell functions apart are not
    /// returned; see [`identifies_by_bytes`].
    pub fn identify_function_bytes(
        &self,
        bytes: &[u8],
        context: &ConsumerContext,
    ) -> Result<Vec<FunctionMatch>> {
        let entities = self.backend.function_bytes(bytes)?;
        if entities.is_empty() {
            // Most functions of a real binary match nothing.
            return Ok(Vec::new());
        }
        let query = Query::new(context)?;
        let size = bytes.len() as u64;
        let mut matches = Vec::new();
        // Entities come back sorted, so matches are in entity-id order.
        for entity in entities {
            if !identifies_by_bytes(size, entity.masked_bytes(size)?) {
                continue;
            }
            let Some(function) = entity.function()? else {
                continue;
            };
            if let Some(found) = self.function_match_for_entity(&entity, function, &query)? {
                matches.push(found);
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
        let candidates = self.backend.structural_by_name(name)?;
        match self.backend.candidate(&candidates, 0)? {
            Some(structural) => self
                .resolve_structural_type(&structural, &Query::new(context)?)
                .map(Some),
            None => Ok(None),
        }
    }

    fn resolve_structural_type(
        &self,
        structural: &Entity<'_>,
        query: &Query<'_>,
    ) -> Result<TypeResolution> {
        let structural_id = structural.entity_id()?;
        let payload = structural
            .structural()?
            .ok_or_else(|| Error::Generation("structural type missing payload".into()))?;
        let structural_trust = structural.trust_as_given(query)?;
        let structural_provenance =
            self.knowledge_provenance(structural, query.context, &structural_trust)?;
        let mut layouts = Vec::new();
        let candidates = self.backend.layouts_by_type(structural)?;
        for index in 0..candidates.len() {
            let Some(entity) = self.backend.candidate(&candidates, index)? else {
                continue;
            };
            if !entity.matches_targets(query)? {
                continue;
            }
            let Some(payload) = entity.layout()? else {
                continue;
            };
            if !payload.describes(structural) {
                continue;
            }
            let layout_field = |field: &str| {
                payload
                    .layout
                    .as_ref()
                    .and_then(|layout| layout.get(field))
                    .and_then(Value::as_u64)
            };
            let (trust, provenance) = self.trust_and_provenance(&entity, query)?;
            layouts.push(ResolvedLayout {
                entity_id: entity.entity_id()?,
                dataset_id: first_dataset_id(&entity)?,
                build_refs: entity.build_refs()?,
                size: layout_field("size"),
                alignment: layout_field("alignment"),
                layout: payload.layout,
                fields: payload.fields,
                enumerators: payload.enumerators,
                parameters: payload.parameters,
                return_type: payload.return_type,
                return_type_canonical: payload.return_type_canonical,
                variadic: payload.variadic.unwrap_or(false),
                underlying_type: payload.underlying_type,
                layout_sha256: payload.layout_sha256,
                structural_sha256: payload.structural_sha256,
                trust,
                provenance,
            });
        }
        layouts.sort_by(|left, right| left.entity_id.cmp(&right.entity_id));
        Ok(TypeResolution {
            structural_entity_id: structural_id,
            kind: payload.kind.unwrap_or_default(),
            qualified_name: payload.qualified_name.unwrap_or_default(),
            names: payload.names,
            layouts,
            provenance: structural_provenance,
        })
    }

    /// Resolve all struct/union aggregate types with target-applicable layouts.
    pub fn resolve_aggregates(&self, context: &ConsumerContext) -> Result<Vec<TypeResolution>> {
        let query = Query::new(context)?;
        let mut resolutions = Vec::new();
        let candidates = self.backend.aggregate_structural_ids()?;
        for index in 0..candidates.len() {
            let Some(structural) = self.backend.candidate(&candidates, index)? else {
                continue;
            };
            let resolution = self.resolve_structural_type(&structural, &query)?;
            if !resolution.layouts.is_empty() {
                resolutions.push(resolution);
            }
        }
        resolutions.sort_by(|left, right| {
            left.qualified_name
                .cmp(&right.qualified_name)
                .then_with(|| left.structural_entity_id.cmp(&right.structural_entity_id))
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

    fn trust_and_provenance(
        &self,
        entity: &Entity<'_>,
        query: &Query<'_>,
    ) -> Result<(TrustDecision, KnowledgeProvenance)> {
        let trust = entity.trust(query)?;
        let provenance = self.knowledge_provenance(entity, query.context, &trust)?;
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
        let query = Query::new(context)?;
        let candidates = self.backend.semantic_by_symbol(symbol)?;
        for index in 0..candidates.len() {
            let Some(entity) = self.backend.candidate(&candidates, index)? else {
                continue;
            };
            if !entity.matches_targets(&query)? {
                continue;
            }
            let entity_id = entity.entity_id()?;
            let payload = entity.payload()?.unwrap_or(Cow::Owned(Value::Null));
            let (trust, provenance) = self.trust_and_provenance(&entity, &query)?;
            let build_refs = entity.trust_build_refs(&query)?;
            let fact_query = query.trust(&build_refs);
            let mut facts = Vec::new();
            for fact in value_array(&payload, "facts") {
                let fact_id = string_field(&fact, "fact_id")
                    .or_else(|| string_field(&fact, "id"))
                    .ok_or_else(|| Error::Generation(format!("{entity_id}: fact missing id")))?;
                let null = Value::Null;
                let fact_trust = resolve_trust_object(
                    Some(fact.get("trust").unwrap_or(&null)),
                    &fact_query,
                    &fact_id,
                )?;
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
                entity_id,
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
        let query = Query::new(context)?;
        let strings = section_strings(bytes);
        let mut detections = Vec::new();
        let candidates = self.backend.toolchain_patterns()?;
        for index in 0..candidates.len() {
            let Some(pattern) = self.backend.candidate(&candidates, index)? else {
                continue;
            };
            if !pattern.matches_targets(&query)? {
                continue;
            }
            let Some(payload) = pattern.payload()? else {
                continue;
            };
            if string_field(&payload, "section").as_deref() != Some(section) {
                continue;
            }
            let Some(rule) = payload.get("match") else {
                continue;
            };
            let Some(text) = string_field(rule, "text") else {
                continue;
            };
            let kind = string_field(rule, "kind").unwrap_or_default();
            if !rule_matches(&kind, &text, &strings) {
                continue;
            }
            for target in string_array(&payload, "targets") {
                let Some(compiler) = self.backend.entity(&target)? else {
                    continue;
                };
                if compiler.text(Text::RecordKind)?.as_deref() != Some("compiler") {
                    continue;
                }
                let compiler_payload = compiler.payload()?.unwrap_or(Cow::Owned(Value::Null));
                let (trust, provenance) = self.trust_and_provenance(&pattern, &query)?;
                detections.push(ToolchainDetection {
                    pattern_entity_id: pattern.entity_id()?,
                    pattern_name: string_field(&payload, "pattern_name").unwrap_or_default(),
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
        let query = Query::new(context)?;
        let candidates = self.backend.symbols_by_name(symbol)?;
        for index in 0..candidates.len() {
            let Some(entity) = self.backend.candidate(&candidates, index)? else {
                continue;
            };
            if !entity.matches_targets(&query)? {
                continue;
            }
            let payload = entity.payload()?.unwrap_or(Cow::Owned(Value::Null));
            let library_id = entity.text(Text::LibraryRef)?.or_else(|| {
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
            let library_payload = library.payload()?.unwrap_or(Cow::Owned(Value::Null));
            let public_api = string_array(&library_payload, "public_api_symbols")
                .iter()
                .any(|name| name == symbol);
            let (trust, provenance) = self.trust_and_provenance(&entity, &query)?;
            return Ok(Some(LibraryMembership {
                library_entity_id: library_id,
                library_name: string_field(&library_payload, "name").unwrap_or_default(),
                library_version: string_field(&library_payload, "version").unwrap_or_default(),
                symbol_entity_id: entity.entity_id()?,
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
        let query = Query::new(context)?;
        let mut observations = Vec::new();
        let candidates = self.backend.runtime_observations()?;
        for index in 0..candidates.len() {
            let Some(entity) = self.backend.candidate(&candidates, index)? else {
                continue;
            };
            if !entity.matches_targets(&query)? {
                continue;
            }
            let payload = entity.payload()?.unwrap_or(Cow::Owned(Value::Null));
            let owned = entity.text(Text::LibraryRef)?.as_deref() == Some(library_ref)
                || string_array(&payload, "references")
                    .iter()
                    .any(|reference| reference == library_ref);
            if !owned {
                continue;
            }
            let (trust, provenance) = self.trust_and_provenance(&entity, &query)?;
            observations.push(RuntimeObservation {
                entity_id: entity.entity_id()?,
                scenario_id: string_field(&payload, "scenario_id").unwrap_or_default(),
                contract_id: string_field(&payload, "contract_id"),
                contract_result: string_field(&payload, "contract_result").unwrap_or_default(),
                build_refs: entity.build_refs()?,
                trust,
                provenance,
            });
        }
        Ok(observations)
    }
}

fn first_dataset_id(entity: &Entity<'_>) -> Result<String> {
    Ok(entity
        .texts(Texts::DatasetIds)?
        .into_iter()
        .next()
        .unwrap_or_else(|| "<unknown>".into()))
}
