//! The release descriptor and the coverage/readiness ledger (design section
//! 13).
//!
//! `catalog/release.toml` is the single authored source for release identity.
//! The coverage ledger is derived from the validated committed FKB shards and
//! their attestations; it is never authored by hand. Every domain and language
//! has separate implementation, data, verification and support-claim fields,
//! and a blocked-only or placeholder cell can never claim support.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use fission_kb::release::{is_target, is_version, SupportClaim, DOMAINS, LANGUAGES};

use crate::error::Result;
use crate::kb::common::{invalid, is_semver};
use crate::kb::generation::{ShardCache, Validators};
use crate::schema;
use crate::text::{decode, join, load_json, load_toml, read_bytes, read_text};
use crate::value::Value;

pub const RELEASE_DESCRIPTOR_PATH: &str = "catalog/release.toml";
pub const LEDGER_PATH: &str = "catalog/coverage.toml";
pub const RELEASE_DESCRIPTOR_SCHEMA_PATH: &str = "schemas/release-descriptor.schema.json";
pub const LEDGER_SCHEMA_PATH: &str = "schemas/coverage-ledger.schema.json";
pub const RELEASE_DESCRIPTOR_SCHEMA: &str = "fission-kb/release-descriptor/1";
pub const LEDGER_SCHEMA: &str = "fission-kb/coverage-ledger/1";

const RULESET_KEYS: [&str; 4] = [
    "identity_ruleset_version",
    "layout_ruleset_version",
    "schema_version",
    "trust_policy_version",
];
const VERIFICATION_STATES: [&str; 5] =
    ["unverified", "reviewed", "tested", "proven", "conflicting"];

/// The implementation state of a domain for a language (design section 13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Implementation {
    NotStarted,
    SchemaOnly,
    Implemented,
    Verified,
}

impl Implementation {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotStarted => "not_started",
            Self::SchemaOnly => "schema_only",
            Self::Implemented => "implemented",
            Self::Verified => "verified",
        }
    }

    fn parse(text: &str) -> Result<Self> {
        match text {
            "not_started" => Ok(Self::NotStarted),
            "schema_only" => Ok(Self::SchemaOnly),
            "implemented" => Ok(Self::Implemented),
            "verified" => Ok(Self::Verified),
            _ => Err(invalid(format!(
                "unsupported implementation state {text:?}"
            ))),
        }
    }
}

/// The data state of a domain for a language (design section 13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataState {
    None,
    FixtureGenerated,
    Validated,
}

impl DataState {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::FixtureGenerated => "fixture_generated",
            Self::Validated => "validated",
        }
    }

    fn parse(text: &str) -> Result<Self> {
        match text {
            "none" => Ok(Self::None),
            "fixture_generated" => Ok(Self::FixtureGenerated),
            "validated" => Ok(Self::Validated),
            _ => Err(invalid(format!("unsupported data state {text:?}"))),
        }
    }
}

fn claim_parse(text: &str) -> Result<SupportClaim> {
    match text {
        "supported" => Ok(SupportClaim::Supported),
        "in_progress" => Ok(SupportClaim::InProgress),
        "not_supported" => Ok(SupportClaim::NotSupported),
        _ => Err(invalid(format!("unsupported support claim {text:?}"))),
    }
}

#[must_use]
pub fn claim_text(claim: SupportClaim) -> &'static str {
    match claim {
        SupportClaim::Supported => "supported",
        SupportClaim::InProgress => "in_progress",
        SupportClaim::NotSupported => "not_supported",
    }
}

/// Per-trust aggregation of the claims counted for one cell.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Verification {
    /// Records (entities) of the domain and language in the generation.
    pub records: u64,
    /// Semantic facts; zero for every other domain.
    pub facts: u64,
    /// Claims counted for trust: records for ordinary domains and facts for
    /// SemanticDB.
    pub claims: u64,
    pub unverified: u64,
    pub reviewed: u64,
    pub tested: u64,
    pub proven: u64,
    pub conflicting: u64,
    /// Claims with no non-blocked scope.
    pub blocked: u64,
    /// Claims that have at least one non-blocked verified scope.
    pub verified_claims: u64,
    /// Claims with an approved independent review attestation bound to their
    /// claim hash.
    pub independently_reviewed_claims: u64,
    pub review_attestations: u64,
    pub test_attestations: u64,
    pub proof_attestations: u64,
    /// Review attestations whose status is stale and that target a counted
    /// claim.
    pub stale_reviews: u64,
    /// Semantic records that carry no facts (placeholders).
    pub placeholder_records: u64,
}

impl Verification {
    fn state_sum(&self) -> u64 {
        self.unverified + self.reviewed + self.tested + self.proven + self.conflicting
    }

    fn fields(&self) -> [(&'static str, u64); 16] {
        [
            ("records", self.records),
            ("facts", self.facts),
            ("claims", self.claims),
            ("unverified", self.unverified),
            ("reviewed", self.reviewed),
            ("tested", self.tested),
            ("proven", self.proven),
            ("conflicting", self.conflicting),
            ("blocked", self.blocked),
            ("verified_claims", self.verified_claims),
            (
                "independently_reviewed_claims",
                self.independently_reviewed_claims,
            ),
            ("review_attestations", self.review_attestations),
            ("test_attestations", self.test_attestations),
            ("proof_attestations", self.proof_attestations),
            ("stale_reviews", self.stale_reviews),
            ("placeholder_records", self.placeholder_records),
        ]
    }
}

/// The readiness cell of one domain and language.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cell {
    pub implementation: Implementation,
    pub data: DataState,
    pub verification: Verification,
    pub support_claim: SupportClaim,
}

/// The derived 9 domains × 4 languages readiness ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ledger {
    pub generation_id: String,
    pub coverage: BTreeMap<String, BTreeMap<String, Cell>>,
}

impl Ledger {
    #[must_use]
    pub fn cell(&self, domain: &str, language: &str) -> Option<&Cell> {
        self.coverage.get(domain)?.get(language)
    }

    /// How many cells have a `supported` support claim.
    #[must_use]
    pub fn supported_count(&self) -> usize {
        DOMAINS
            .iter()
            .flat_map(|domain| LANGUAGES.iter().map(move |language| (*domain, *language)))
            .filter(|(domain, language)| {
                self.cell(domain, language)
                    .is_some_and(|cell| cell.support_claim == SupportClaim::Supported)
            })
            .count()
    }

    /// The ledger as schema-validated values.
    #[must_use]
    pub fn to_value(&self) -> Value {
        let mut coverage = crate::value::Map::new();
        for domain in DOMAINS {
            let mut languages = crate::value::Map::new();
            for language in LANGUAGES {
                let cell = self
                    .cell(domain, language)
                    .expect("a ledger has every domain and language cell");
                let mut verification = crate::value::Map::new();
                for (name, value) in cell.verification.fields() {
                    verification.insert(name.to_owned(), Value::Int(i128::from(value)));
                }
                let mut fields = crate::value::Map::new();
                fields.insert(
                    "implementation".to_owned(),
                    Value::str(cell.implementation.as_str()),
                );
                fields.insert("data".to_owned(), Value::str(cell.data.as_str()));
                fields.insert("verification".to_owned(), Value::Dict(verification));
                fields.insert(
                    "support_claim".to_owned(),
                    Value::str(claim_text(cell.support_claim)),
                );
                languages.insert(language.to_owned(), Value::Dict(fields));
            }
            coverage.insert(domain.to_owned(), Value::Dict(languages));
        }
        Value::table([
            ("schema_version", Value::Int(1)),
            ("schema", Value::str(LEDGER_SCHEMA)),
            ("generation_id", Value::str(self.generation_id.as_str())),
            ("coverage", Value::Dict(coverage)),
        ])
    }
}

/// The authored release identity (`catalog/release.toml`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseDescriptor {
    pub version: String,
    pub tag: String,
    pub target: String,
    pub consumer_baseline: String,
    pub registry_version: String,
    pub generation: String,
    pub rulesets: BTreeMap<String, String>,
    pub packs: BTreeMap<String, String>,
    pub licenses: Vec<String>,
    pub knowledge_breaking_changes: Vec<String>,
}

fn schema_errors(root: &Path, document: &Value, schema_path: &str) -> Result<Vec<String>> {
    let schema = load_json(&root.join(schema_path))?;
    schema::validate(document, &schema, "$")
}

fn string_field<'a>(document: &'a Value, field: &str) -> Result<&'a str> {
    match document.get(field)? {
        Value::Str(text) if !text.is_empty() => Ok(text),
        _ => Err(invalid(format!("{field} must be a non-empty string"))),
    }
}

fn string_map(value: &Value, field: &str) -> Result<BTreeMap<String, String>> {
    let mut result = BTreeMap::new();
    for (key, item) in value.as_map()? {
        let Value::Str(text) = item else {
            return Err(invalid(format!("{field}.{key} must be a string")));
        };
        result.insert(key.clone(), text.clone());
    }
    Ok(result)
}

fn is_commit(text: &str) -> bool {
    text.len() == 40
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn is_safe_generation_path(text: &str) -> bool {
    !text.is_empty()
        && text.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        })
}

fn expected_sources_consumer(root: &Path) -> Result<String> {
    let sources = load_toml(&root.join("catalog/sources.toml"))?;
    let commit = sources
        .get("toolchain")?
        .get("function_consumer_fission_commit")?
        .clone();
    match commit {
        Value::Str(text) if is_commit(&text) => Ok(text),
        _ => Err(invalid(
            "catalog/sources.toml: toolchain.function_consumer_fission_commit is not a full commit",
        )),
    }
}

fn expected_registry_version(root: &Path) -> Result<String> {
    let registry = load_toml(&root.join("schemas/fpk-kinds.toml"))?;
    match registry.get("registry_version")? {
        Value::Str(text) if !text.is_empty() => Ok(text.clone()),
        _ => Err(invalid(
            "schemas/fpk-kinds.toml: registry_version is missing",
        )),
    }
}

/// Loads and validates `catalog/release.toml`.
pub fn load_release_descriptor(root: &Path) -> Result<ReleaseDescriptor> {
    let path = root.join(RELEASE_DESCRIPTOR_PATH);
    let document = load_toml(&path)?;
    let errors = schema_errors(root, &document, RELEASE_DESCRIPTOR_SCHEMA_PATH)?;
    if !errors.is_empty() {
        return Err(invalid(format!(
            "{RELEASE_DESCRIPTOR_PATH}: schema: {}",
            errors.join("; ")
        )));
    }
    let fail = |detail: String| invalid(format!("{RELEASE_DESCRIPTOR_PATH}: {detail}"));
    if *document.get("schema_version")? != Value::Int(1)
        || *document.get("schema")? != Value::str(RELEASE_DESCRIPTOR_SCHEMA)
    {
        return Err(fail("unsupported schema".to_owned()));
    }
    let version = string_field(&document, "version")?.to_owned();
    let tag = string_field(&document, "tag")?.to_owned();
    if !is_version(&version) {
        return Err(fail(format!("version {version:?} is not X.Y.Z")));
    }
    if tag != format!("fkb-{version}") {
        return Err(fail(format!("tag must be fkb-{version}")));
    }
    let target = string_field(&document, "target")?.to_owned();
    if !is_target(&target) {
        return Err(fail(format!(
            "target {target:?} is not <os>-<architecture>"
        )));
    }
    let consumer_baseline = string_field(&document, "consumer_baseline")?.to_owned();
    if !is_commit(&consumer_baseline) {
        return Err(fail(
            "consumer_baseline must be a full 40-character lowercase commit SHA".to_owned(),
        ));
    }
    let expected = expected_sources_consumer(root)?;
    if consumer_baseline != expected {
        return Err(fail(format!(
            "consumer_baseline {consumer_baseline} differs from catalog/sources.toml \
             toolchain.function_consumer_fission_commit {expected}"
        )));
    }
    let registry_version = string_field(&document, "registry_version")?.to_owned();
    let expected = expected_registry_version(root)?;
    if registry_version != expected {
        return Err(fail(format!(
            "registry_version {registry_version} differs from schemas/fpk-kinds.toml {expected}"
        )));
    }
    let generation = string_field(&document, "generation")?.to_owned();
    if !is_safe_generation_path(&generation) {
        return Err(fail(format!(
            "generation {generation:?} is not a safe relative generation id"
        )));
    }
    let rulesets = string_map(document.get("rulesets")?, "rulesets")?;
    if rulesets.keys().map(String::as_str).collect::<Vec<_>>() != RULESET_KEYS {
        return Err(fail(format!(
            "rulesets must hold exactly {}",
            RULESET_KEYS.join(", ")
        )));
    }
    if rulesets.values().any(|value| !is_semver(value)) {
        return Err(fail("rulesets must be semantic versions".to_owned()));
    }
    let packs = string_map(document.get("packs")?, "packs")?;
    for (language, pack_version) in &packs {
        if !LANGUAGES.contains(&language.as_str()) {
            return Err(fail(format!("unknown language pack {language:?}")));
        }
        if !is_semver(pack_version) {
            return Err(fail(format!(
                "pack version for {language} is not a semantic version"
            )));
        }
    }
    let licenses = document
        .items_of("licenses")?
        .iter()
        .map(|item| item.as_str().map(str::to_owned))
        .collect::<Result<Vec<_>>>()?;
    if licenses.is_empty() {
        return Err(fail("licenses must not be empty".to_owned()));
    }
    let catalog = load_toml(&root.join("catalog/licenses.toml"))?;
    let mut known = BTreeMap::new();
    for license in catalog.items_of("license")? {
        if let Ok(id) = license.get("id")?.as_str() {
            known.insert(id.to_owned(), license);
        }
    }
    for id in &licenses {
        let Some(record) = known.get(id) else {
            return Err(fail(format!("unknown license {id:?}")));
        };
        if record.get("status")?.as_str().ok() != Some("verified")
            || record.get("spdx")?.as_str().ok() == Some("NOASSERTION")
        {
            return Err(fail(format!("license {id:?} is not verified")));
        }
    }
    let breaking = document
        .items_of("knowledge_breaking_changes")?
        .iter()
        .map(|item| match item {
            Value::Str(text) if !text.is_empty() => Ok(text.clone()),
            _ => Err(invalid(
                "knowledge_breaking_changes entries must be non-empty strings",
            )),
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(ReleaseDescriptor {
        version,
        tag,
        target,
        consumer_baseline,
        registry_version,
        generation,
        rulesets,
        packs,
        licenses,
        knowledge_breaking_changes: breaking,
    })
}

fn rank(state: &str) -> i8 {
    match state {
        "proven" => 4,
        "tested" => 3,
        "reviewed" => 2,
        "conflicting" => -1,
        _ => 0,
    }
}

fn state_name(rank: i8) -> &'static str {
    match rank {
        4 => "proven",
        3 => "tested",
        2 => "reviewed",
        -1 => "conflicting",
        _ => "unverified",
    }
}

struct ClaimClass {
    state: &'static str,
    usable: bool,
    attestation_refs: BTreeSet<String>,
}

fn classify_trust(trust: &Value) -> Result<ClaimClass> {
    let scopes = trust.items_of("scopes")?;
    let mut best_usable: Option<i8> = None;
    let mut best_blocked: Option<i8> = None;
    let mut attestation_refs = BTreeSet::new();
    for scope in &scopes {
        let verification = scope
            .entry("verification")?
            .and_then(|value| value.as_str().ok())
            .unwrap_or("unverified");
        if !VERIFICATION_STATES.contains(&verification) {
            return Err(invalid(format!(
                "unsupported trust verification {verification:?}"
            )));
        }
        let policy = scope
            .entry("consumer_policy")?
            .and_then(|value| value.as_str().ok())
            .unwrap_or("blocked");
        for reference in scope.items_of("attestation_refs")? {
            if let Ok(id) = reference.as_str() {
                attestation_refs.insert(id.to_owned());
            }
        }
        let verification_rank = rank(verification);
        let usable =
            policy != "blocked" && matches!(verification, "reviewed" | "tested" | "proven");
        if usable {
            best_usable =
                Some(best_usable.map_or(verification_rank, |old| old.max(verification_rank)));
        } else {
            best_blocked =
                Some(best_blocked.map_or(verification_rank, |old| old.max(verification_rank)));
        }
    }
    if let Some(best) = best_usable {
        Ok(ClaimClass {
            state: state_name(best),
            usable: true,
            attestation_refs,
        })
    } else {
        let best = best_blocked.unwrap_or(0);
        Ok(ClaimClass {
            state: state_name(best),
            usable: false,
            attestation_refs,
        })
    }
}

fn add_state(verification: &mut Verification, state: &str) {
    match state {
        "reviewed" => verification.reviewed += 1,
        "tested" => verification.tested += 1,
        "proven" => verification.proven += 1,
        "conflicting" => verification.conflicting += 1,
        _ => verification.unverified += 1,
    }
}

struct AttestationIndex<'a> {
    by_id: BTreeMap<String, &'a Value>,
    stale_reviews: Vec<&'a Value>,
}

impl<'a> AttestationIndex<'a> {
    fn new(provenance: &'a [Value]) -> Self {
        let mut by_id = BTreeMap::new();
        let mut stale_reviews = Vec::new();
        for row in provenance {
            let id = row.get("id").ok().and_then(|value| value.as_str().ok());
            if let Some(id) = id {
                by_id.insert(id.to_owned(), row);
            }
            if row.get("kind").ok().and_then(|v| v.as_str().ok()) == Some("review")
                && row.get("status").ok().and_then(|v| v.as_str().ok()) == Some("stale")
            {
                stale_reviews.push(row);
            }
        }
        Self {
            by_id,
            stale_reviews,
        }
    }

    fn valid_approval(row: &Value) -> bool {
        let status = row
            .entry("status")
            .ok()
            .flatten()
            .and_then(|value| value.as_str().ok())
            .unwrap_or("valid");
        let result = row
            .entry("result")
            .ok()
            .flatten()
            .and_then(|value| value.as_str().ok())
            .unwrap_or("approve");
        status == "valid" && result == "approve"
    }
}

struct CellAccumulator<'a> {
    domain: &'a str,
    provenance: AttestationIndex<'a>,
    verification: Verification,
    claim_hashes: BTreeSet<String>,
    review_refs: BTreeSet<String>,
    test_refs: BTreeSet<String>,
    proof_refs: BTreeSet<String>,
}

impl<'a> CellAccumulator<'a> {
    fn new(domain: &'a str, provenance: &'a [Value]) -> Self {
        Self {
            domain,
            provenance: AttestationIndex::new(provenance),
            verification: Verification::default(),
            claim_hashes: BTreeSet::new(),
            review_refs: BTreeSet::new(),
            test_refs: BTreeSet::new(),
            proof_refs: BTreeSet::new(),
        }
    }

    fn count_claim(&mut self, claim_hash: Option<&str>, trust: &Value) -> Result<()> {
        let class = classify_trust(trust)?;
        add_state(&mut self.verification, class.state);
        if class.usable {
            self.verification.verified_claims += 1;
        } else {
            self.verification.blocked += 1;
        }
        if let Some(hash) = claim_hash {
            self.claim_hashes.insert(hash.to_owned());
        }
        let mut reviewed = false;
        for id in &class.attestation_refs {
            let Some(row) = self.provenance.by_id.get(id) else {
                continue;
            };
            let kind = row.get("kind").ok().and_then(|value| value.as_str().ok());
            let target = row
                .get("target_claim_sha256")
                .ok()
                .and_then(|value| value.as_str().ok());
            match kind {
                Some("review") => {
                    self.review_refs.insert(id.clone());
                    if AttestationIndex::valid_approval(row)
                        && claim_hash.is_some_and(|hash| target == Some(hash))
                    {
                        reviewed = true;
                    }
                }
                Some("test") => {
                    self.test_refs.insert(id.clone());
                }
                Some("proof") => {
                    self.proof_refs.insert(id.clone());
                }
                _ => {}
            }
        }
        if reviewed {
            self.verification.independently_reviewed_claims += 1;
        }
        Ok(())
    }

    fn stale_review_count(&self) -> usize {
        self.provenance
            .stale_reviews
            .iter()
            .filter(|row| {
                row.get("target_claim_sha256")
                    .ok()
                    .and_then(|value| value.as_str().ok())
                    .is_some_and(|target| self.claim_hashes.contains(target))
            })
            .count()
    }

    fn finish(mut self, records: u64, facts: u64, validated: bool) -> Result<Cell> {
        self.verification.records = records;
        self.verification.facts = facts;
        self.verification.review_attestations = self.review_refs.len() as u64;
        self.verification.test_attestations = self.test_refs.len() as u64;
        self.verification.proof_attestations = self.proof_refs.len() as u64;
        self.verification.stale_reviews = self.stale_review_count() as u64;
        let semantic = self.domain == "semantic";
        cell_from_verification(
            self.domain,
            self.verification,
            records,
            facts,
            validated,
            semantic,
        )
    }
}

fn cell_from_verification(
    _domain: &str,
    verification: Verification,
    records: u64,
    facts: u64,
    validated: bool,
    semantic: bool,
) -> Result<Cell> {
    let data = if records == 0 {
        DataState::None
    } else if validated {
        DataState::Validated
    } else {
        DataState::FixtureGenerated
    };
    let all_claims_verified = verification.claims > 0
        && verification.verified_claims == verification.claims
        && verification.blocked == 0
        && verification.conflicting == 0
        && verification.stale_reviews == 0
        && verification.placeholder_records == 0;
    let implementation = if records == 0 {
        Implementation::SchemaOnly
    } else if all_claims_verified && (!semantic || facts > 0) {
        Implementation::Verified
    } else {
        Implementation::Implemented
    };
    let semantic_ok = !semantic
        || (facts > 0 && verification.claims == facts && verification.placeholder_records == 0);
    let support_claim = if implementation == Implementation::Verified
        && data == DataState::Validated
        && all_claims_verified
        && semantic_ok
    {
        SupportClaim::Supported
    } else if data == DataState::None || verification.verified_claims == 0 {
        SupportClaim::NotSupported
    } else {
        SupportClaim::InProgress
    };
    Ok(Cell {
        implementation,
        data,
        verification,
        support_claim,
    })
}

/// Evaluates the records of one domain and language against their
/// materialized trust and the provenance attestations that support them.
///
/// This is the pure core of the ledger derivation; [`build_ledger`] feeds it
/// validated committed records. Semantic cells count facts as claims; a
/// semantic record with no facts is a placeholder.
pub fn evaluate_records(
    domain: &str,
    records: &[Value],
    provenance: &[Value],
    validated: bool,
) -> Result<Cell> {
    if !DOMAINS.contains(&domain) {
        return Err(invalid(format!("unknown domain {domain:?}")));
    }
    let mut accumulator = CellAccumulator::new(domain, provenance);
    let mut facts_count = 0_u64;
    for record in records {
        if domain == "semantic" {
            let payload = record.get("payload")?;
            let facts = payload.items_of("facts")?;
            if facts.is_empty() {
                accumulator.verification.placeholder_records += 1;
            }
            for fact in &facts {
                facts_count += 1;
                accumulator.verification.claims += 1;
                let hash = fact
                    .get("claim_sha256")
                    .ok()
                    .and_then(|value| value.as_str().ok());
                let trust = fact.get("trust")?;
                accumulator.count_claim(hash, trust)?;
            }
        } else {
            accumulator.verification.claims += 1;
            let hash = record
                .get("claim_sha256")
                .ok()
                .and_then(|value| value.as_str().ok());
            let trust = record.get("trust")?;
            accumulator.count_claim(hash, trust)?;
        }
    }
    accumulator.finish(records.len() as u64, facts_count, validated)
}

fn evaluate_provenance_cell(rows: &[Value], validated: bool) -> Result<Cell> {
    let mut verification = Verification {
        records: rows.len() as u64,
        claims: rows.len() as u64,
        ..Verification::default()
    };
    for row in rows {
        let id = row.get("id").ok().and_then(|value| value.as_str().ok());
        if id.is_some_and(|id| id.starts_with("evidence:")) {
            verification.proven += 1;
            verification.verified_claims += 1;
        } else if id.is_some_and(|id| id.starts_with("attestation:")) {
            let kind = row
                .get("kind")
                .ok()
                .and_then(|value| value.as_str().ok())
                .unwrap_or_default();
            let status = row
                .entry("status")
                .ok()
                .flatten()
                .and_then(|value| value.as_str().ok())
                .unwrap_or("valid");
            let result = row
                .entry("result")
                .ok()
                .flatten()
                .and_then(|value| value.as_str().ok())
                .unwrap_or("approve");
            let approved = status == "valid" && result == "approve";
            if kind == "review" && status == "stale" {
                verification.stale_reviews += 1;
            }
            if !approved {
                verification.unverified += 1;
                verification.blocked += 1;
                continue;
            }
            match kind {
                "review" => {
                    verification.reviewed += 1;
                    verification.review_attestations += 1;
                }
                "test" => {
                    verification.tested += 1;
                    verification.test_attestations += 1;
                }
                "proof" => {
                    verification.proven += 1;
                    verification.proof_attestations += 1;
                }
                _ => {
                    verification.unverified += 1;
                    verification.blocked += 1;
                    continue;
                }
            }
            verification.verified_claims += 1;
        } else {
            verification.unverified += 1;
            verification.blocked += 1;
        }
    }
    let records = verification.records;
    cell_from_verification("provenance", verification, records, 0, validated, false)
}

fn entity_languages(entity: &Value) -> Result<BTreeSet<String>> {
    let mut languages = BTreeSet::new();
    if let Ok(language) = entity.get("language").and_then(Value::as_str) {
        if LANGUAGES.contains(&language) {
            languages.insert(language.to_owned());
        }
    }
    if languages.is_empty() {
        if let Some(applicability) = entity
            .entry("applicability")?
            .filter(|v| matches!(v, Value::Dict(_)))
        {
            for item in applicability.items_of("languages")? {
                if let Ok(language) = item.as_str() {
                    if LANGUAGES.contains(&language) {
                        languages.insert(language.to_owned());
                    }
                }
            }
        }
    }
    if languages.is_empty() {
        return Err(invalid(format!(
            "record {} has no language in the capability matrix",
            entity
                .get("entity_id")
                .map_or_else(|_| "<unknown>".to_owned(), Value::to_string)
        )));
    }
    Ok(languages)
}

fn collect_trust_attestations(
    trust: &Value,
    languages: &BTreeSet<String>,
    refs: &mut BTreeMap<String, BTreeSet<String>>,
) -> Result<()> {
    for scope in trust.items_of("scopes")? {
        for reference in scope.items_of("attestation_refs")? {
            if let Ok(id) = reference.as_str() {
                refs.entry(id.to_owned())
                    .or_default()
                    .extend(languages.iter().cloned());
            }
        }
    }
    Ok(())
}

fn check_manifest_target(manifest: &Value, expected: &str) -> Result<()> {
    let target = manifest.get("target")?;
    let os = target.get("os")?.as_str()?;
    let architecture = target.get("architecture")?.as_str()?;
    let found = format!("{os}-{architecture}");
    if found != expected {
        return Err(invalid(format!(
            "generation target {found} differs from release descriptor target {expected}"
        )));
    }
    Ok(())
}

fn check_rulesets(manifest: &Value, expected: &BTreeMap<String, String>) -> Result<()> {
    let found = string_map(manifest.get("rulesets")?, "rulesets")?;
    if found != *expected {
        return Err(invalid(format!(
            "shard rulesets differ from release descriptor rulesets: {found:?} != {expected:?}"
        )));
    }
    Ok(())
}

fn check_evidence_licenses(evidence: &[Value], licenses: &[String]) -> Result<()> {
    for row in evidence {
        if row.get("kind").ok().and_then(|value| value.as_str().ok()) != Some("license") {
            continue;
        }
        let spdx = row.get("payload")?.get("spdx")?.as_str()?.to_owned();
        if !licenses.contains(&spdx) {
            return Err(invalid(format!(
                "license evidence {spdx:?} is not listed in catalog/release.toml licenses"
            )));
        }
    }
    Ok(())
}

/// Derives the coverage ledger from the descriptor and the validated committed
/// generation.
pub fn build_ledger(root: &Path) -> Result<Ledger> {
    build_ledger_with(root, &mut ShardCache::default())
}

fn build_ledger_with(root: &Path, cache: &mut ShardCache) -> Result<Ledger> {
    let descriptor = load_release_descriptor(root)?;
    let validators = Validators::load(root)?;
    let generation_path = descriptor
        .generation
        .strip_prefix("phase1/")
        .unwrap_or(&descriptor.generation);
    let generation_dir = join(root, &format!("datasets/fkb/{generation_path}"));
    let manifest_path = generation_dir.join("generation.json");
    let manifest_bytes = read_bytes(&manifest_path)?;
    let manifest = crate::json::parse(decode(&manifest_bytes)?)?;
    if manifest.get("schema")?.as_str()? != "fission-kb/generation/1" {
        return Err(invalid(format!(
            "{}: unsupported generation schema",
            manifest_path.display()
        )));
    }
    if manifest.get("generation_id")?.as_str()? != descriptor.generation {
        return Err(invalid(format!(
            "{}: generation_id differs from catalog/release.toml generation {:?}",
            manifest_path.display(),
            descriptor.generation
        )));
    }
    let entries = manifest.items_of("shards")?;
    if entries.is_empty() {
        return Err(invalid(format!(
            "{}: generation has no shards",
            manifest_path.display()
        )));
    }
    let mut validated_shards = Vec::new();
    for entry in &entries {
        let locator = entry.get("locator")?;
        if locator.get("kind")?.as_str()? != "sibling_directory" {
            return Err(invalid("unsupported shard locator kind"));
        }
        let relative = locator.get("path")?.as_str()?;
        if !is_safe_generation_path(relative) || relative.contains('/') {
            return Err(invalid(format!("unsafe shard locator path {relative:?}")));
        }
        let directory = generation_dir.join(relative);
        let shard = cache.load(&validators, &directory)?;
        if shard.shard().dataset_id != entry.get("dataset_id")?.as_str()? {
            return Err(invalid(format!(
                "{}: dataset_id differs from generation.json",
                directory.display()
            )));
        }
        check_rulesets(&shard.shard().manifest, &descriptor.rulesets)?;
        check_manifest_target(&shard.shard().manifest, &descriptor.target)?;
        check_evidence_licenses(&shard.shard().evidence, &descriptor.licenses)?;
        validated_shards.push(shard);
    }
    let generation =
        validators.assemble_generation(&validated_shards, &descriptor.generation, true)?;
    if !generation.conflicts.is_empty() {
        return Err(invalid(format!(
            "generation {} has unresolved conflicts",
            descriptor.generation
        )));
    }

    // Provenance objects are shared by content id across the shards.
    let mut provenance_by_id: BTreeMap<String, Value> = BTreeMap::new();
    for shard in &validated_shards {
        for row in &shard.shard().evidence {
            let id = row.get("id")?.as_str()?.to_owned();
            if let Some(existing) = provenance_by_id.get(&id) {
                if existing != row {
                    return Err(invalid(format!(
                        "provenance object {id} differs between shards"
                    )));
                }
            } else {
                provenance_by_id.insert(id, row.clone());
            }
        }
    }
    let provenance_rows: Vec<Value> = provenance_by_id.values().cloned().collect();

    // Attribute evidence and attestations to languages through the entities
    // and trust scopes that reference them.
    let mut reference_languages: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut records_by_cell: BTreeMap<(String, String), Vec<Value>> = BTreeMap::new();
    for entity in generation.entities.values() {
        let domain = entity.get("domain")?.as_str()?.to_owned();
        if !DOMAINS.contains(&domain.as_str()) {
            return Err(invalid(format!("unknown domain {domain:?} in generation")));
        }
        let languages = entity_languages(entity)?;
        for language in &languages {
            records_by_cell
                .entry((domain.clone(), language.clone()))
                .or_default()
                .push(entity.clone());
        }
        for reference in entity.items_of("evidence_refs")? {
            if let Ok(id) = reference.as_str() {
                reference_languages
                    .entry(id.to_owned())
                    .or_default()
                    .extend(languages.iter().cloned());
            }
        }
        if let Some(trust) = entity.entry("trust")? {
            collect_trust_attestations(trust, &languages, &mut reference_languages)?;
        }
        if domain == "semantic" {
            if let Some(payload) = entity.entry("payload")? {
                for fact in payload.items_of("facts")? {
                    if let Some(trust) = fact.entry("trust")? {
                        collect_trust_attestations(trust, &languages, &mut reference_languages)?;
                    }
                }
            }
        }
    }
    let mut provenance_by_language: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for (id, row) in &provenance_by_id {
        let mut languages = reference_languages.remove(id).unwrap_or_default();
        if languages.is_empty() {
            if let Some(scope) = row.entry("scope")?.filter(|v| matches!(v, Value::Dict(_))) {
                for item in scope.items_of("languages")? {
                    if let Ok(language) = item.as_str() {
                        if LANGUAGES.contains(&language) {
                            languages.insert(language.to_owned());
                        }
                    }
                }
            }
        }
        for language in languages {
            provenance_by_language
                .entry(language)
                .or_default()
                .push(row.clone());
        }
    }

    let mut coverage: BTreeMap<String, BTreeMap<String, Cell>> = BTreeMap::new();
    for domain in DOMAINS {
        let mut cells = BTreeMap::new();
        for language in LANGUAGES {
            let cell = if domain == "provenance" {
                let rows = provenance_by_language
                    .get(language)
                    .map_or(&[][..], Vec::as_slice);
                evaluate_provenance_cell(rows, true)?
            } else {
                let records = records_by_cell
                    .get(&(domain.to_owned(), language.to_owned()))
                    .map_or(&[][..], Vec::as_slice);
                evaluate_records(domain, records, &provenance_rows, true)?
            };
            cells.insert(language.to_owned(), cell);
        }
        coverage.insert(domain.to_owned(), cells);
    }

    // A language with data must declare its pack in the release descriptor.
    for language in LANGUAGES {
        let has_data = DOMAINS.iter().any(|domain| {
            coverage
                .get(*domain)
                .and_then(|cells| cells.get(language))
                .is_some_and(|cell| cell.data != DataState::None)
        });
        if has_data && !descriptor.packs.contains_key(language) {
            return Err(invalid(format!(
                "catalog/release.toml: packs has no version for language {language} that has data"
            )));
        }
    }
    Ok(Ledger {
        generation_id: descriptor.generation,
        coverage,
    })
}

/// Deterministic TOML text of a ledger.
#[must_use]
pub fn render_ledger(ledger: &Ledger) -> String {
    let mut out = String::new();
    out.push_str(
        "# Generated by `cargo xtask ledger --write` from catalog/release.toml and the\n\
         # committed FKB datasets and attestations. Do not edit by hand.\n\n",
    );
    out.push_str("schema_version = 1\n");
    out.push_str(&format!("schema = {:?}\n", LEDGER_SCHEMA));
    out.push_str(&format!("generation_id = {:?}\n", ledger.generation_id));
    for domain in DOMAINS {
        for language in LANGUAGES {
            let cell = ledger
                .cell(domain, language)
                .expect("a ledger has every domain and language cell");
            out.push_str(&format!("\n[coverage.{domain}.{language}]\n"));
            out.push_str(&format!(
                "implementation = {:?}\n",
                cell.implementation.as_str()
            ));
            out.push_str(&format!("data = {:?}\n", cell.data.as_str()));
            out.push_str(&format!(
                "support_claim = {:?}\n",
                claim_text(cell.support_claim)
            ));
            out.push_str(&format!("\n[coverage.{domain}.{language}.verification]\n"));
            for (name, value) in cell.verification.fields() {
                out.push_str(&format!("{name} = {value}\n"));
            }
        }
    }
    out
}

/// The cells whose `support_claim` is not `supported`, as `domain/language`.
#[must_use]
pub fn unsupported_cells(ledger: &Ledger) -> Vec<String> {
    let mut cells = Vec::new();
    for domain in DOMAINS {
        for language in LANGUAGES {
            if let Some(cell) = ledger.cell(domain, language) {
                if cell.support_claim != SupportClaim::Supported {
                    cells.push(format!("{domain}/{language}"));
                }
            }
        }
    }
    cells
}

/// The release coverage gate. It names every unsupported cell and fails when
/// any exists.
pub fn coverage_gate(ledger: &Ledger) -> Result<()> {
    let unsupported = unsupported_cells(ledger);
    if unsupported.is_empty() {
        return Ok(());
    }
    let mut lines = vec![format!(
        "coverage gate: {} unsupported cell(s):",
        unsupported.len()
    )];
    for domain in DOMAINS {
        for language in LANGUAGES {
            let Some(cell) = ledger.cell(domain, language) else {
                continue;
            };
            if cell.support_claim == SupportClaim::Supported {
                continue;
            }
            lines.push(format!(
                "{domain}/{language}: support_claim={} implementation={} data={} \
                 claims={} verified={} blocked={} stale_reviews={} placeholder_records={}",
                claim_text(cell.support_claim),
                cell.implementation.as_str(),
                cell.data.as_str(),
                cell.verification.claims,
                cell.verification.verified_claims,
                cell.verification.blocked,
                cell.verification.stale_reviews,
                cell.verification.placeholder_records,
            ));
        }
    }
    Err(invalid(lines.join("\n")))
}

fn integer_field(value: &Value, field: &str) -> Result<u64> {
    match value.get(field)? {
        Value::Int(number) if *number >= 0 => {
            u64::try_from(*number).map_err(|_| invalid(format!("{field} is out of range")))
        }
        _ => Err(invalid(format!("{field} must be a non-negative integer"))),
    }
}

fn parse_cell(domain: &str, language: &str, value: &Value) -> Result<Cell> {
    let fail = |detail: String| {
        invalid(format!(
            "catalog/coverage.toml: {domain}/{language}: {detail}"
        ))
    };
    let implementation = Implementation::parse(
        value
            .get("implementation")?
            .as_str()
            .map_err(|_| fail("implementation must be a string".to_owned()))?,
    )
    .map_err(|error| fail(error.to_string()))?;
    let data = DataState::parse(
        value
            .get("data")?
            .as_str()
            .map_err(|_| fail("data must be a string".to_owned()))?,
    )
    .map_err(|error| fail(error.to_string()))?;
    let support_claim = claim_parse(
        value
            .get("support_claim")?
            .as_str()
            .map_err(|_| fail("support_claim must be a string".to_owned()))?,
    )
    .map_err(|error| fail(error.to_string()))?;
    let verification_value = value.get("verification")?;
    let number = |field: &str| {
        integer_field(verification_value, field).map_err(|error| fail(error.to_string()))
    };
    let verification = Verification {
        records: number("records")?,
        facts: number("facts")?,
        claims: number("claims")?,
        unverified: number("unverified")?,
        reviewed: number("reviewed")?,
        tested: number("tested")?,
        proven: number("proven")?,
        conflicting: number("conflicting")?,
        blocked: number("blocked")?,
        verified_claims: number("verified_claims")?,
        independently_reviewed_claims: number("independently_reviewed_claims")?,
        review_attestations: number("review_attestations")?,
        test_attestations: number("test_attestations")?,
        proof_attestations: number("proof_attestations")?,
        stale_reviews: number("stale_reviews")?,
        placeholder_records: number("placeholder_records")?,
    };
    if verification.state_sum() != verification.claims {
        return Err(fail(format!(
            "verification states sum to {} but claims is {}",
            verification.state_sum(),
            verification.claims
        )));
    }
    if verification.verified_claims > verification.claims
        || verification.blocked > verification.claims
        || verification.independently_reviewed_claims > verification.claims
        || verification.placeholder_records > verification.records
        || verification.facts > verification.claims
    {
        return Err(fail("verification counters are inconsistent".to_owned()));
    }
    if domain != "semantic" && verification.facts != 0 {
        return Err(fail("only semantic cells may count facts".to_owned()));
    }
    if support_claim == SupportClaim::Supported {
        let semantic_ok = domain != "semantic"
            || (verification.facts > 0 && verification.claims == verification.facts);
        if implementation != Implementation::Verified
            || data != DataState::Validated
            || verification.claims == 0
            || verification.verified_claims != verification.claims
            || verification.blocked != 0
            || verification.conflicting != 0
            || verification.stale_reviews != 0
            || verification.placeholder_records != 0
            || !semantic_ok
        {
            return Err(fail(
                "support_claim is supported but the cell does not meet the readiness gate; \
                 blocked-only or placeholder cells cannot be supported"
                    .to_owned(),
            ));
        }
    }
    Ok(Cell {
        implementation,
        data,
        verification,
        support_claim,
    })
}

/// Checks a ledger document against the schema, the descriptor and the
/// readiness invariant. This does not need the dataset files; [`build_ledger`]
/// compares against regeneration.
pub fn validate_ledger_value(root: &Path, document: &Value) -> Result<()> {
    let errors = schema_errors(root, document, LEDGER_SCHEMA_PATH)?;
    if !errors.is_empty() {
        return Err(invalid(format!(
            "catalog/coverage.toml: schema: {}",
            errors.join("; ")
        )));
    }
    if *document.get("schema_version")? != Value::Int(1)
        || document.get("schema")?.as_str()? != LEDGER_SCHEMA
    {
        return Err(invalid("catalog/coverage.toml: unsupported schema"));
    }
    let generation_id = document.get("generation_id")?.as_str()?;
    let descriptor = load_release_descriptor(root)?;
    if descriptor.generation != generation_id {
        return Err(invalid(format!(
            "catalog/coverage.toml: generation_id {generation_id:?} differs from \
             catalog/release.toml generation {:?}",
            descriptor.generation
        )));
    }
    let coverage = document.get("coverage")?;
    for domain in DOMAINS {
        let cells = coverage.get(domain)?;
        for language in LANGUAGES {
            parse_cell(domain, language, cells.get(language)?)?;
        }
    }
    Ok(())
}

/// Validates `catalog/coverage.toml` and checks it against regeneration.
pub fn check_committed_ledger(root: &Path) -> Result<Ledger> {
    check_committed_ledger_with(root, &mut ShardCache::default())
}

/// [`check_committed_ledger`] with the shards of a validation run.
pub(crate) fn check_committed_ledger_with(root: &Path, cache: &mut ShardCache) -> Result<Ledger> {
    let path = root.join(LEDGER_PATH);
    let document = load_toml(&path)?;
    validate_ledger_value(root, &document)?;
    let ledger = build_ledger_with(root, cache)?;
    if render_ledger(&ledger) != read_text(&path)? {
        return Err(invalid(
            "catalog/coverage.toml is out of date with regenerated coverage; \
             run `cargo xtask ledger --write`",
        ));
    }
    Ok(ledger)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn implementation_states_parse() {
        for state in [
            Implementation::NotStarted,
            Implementation::SchemaOnly,
            Implementation::Implemented,
            Implementation::Verified,
        ] {
            assert_eq!(Implementation::parse(state.as_str()).unwrap(), state);
        }
        for state in [
            DataState::None,
            DataState::FixtureGenerated,
            DataState::Validated,
        ] {
            assert_eq!(DataState::parse(state.as_str()).unwrap(), state);
        }
    }
}
