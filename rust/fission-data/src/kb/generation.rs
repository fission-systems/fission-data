//! Logical generations: validated shards, reconciled into one index.
//!
//! A shard is loaded and checked with the envelope, provenance, reference,
//! legacy alias and FPK2 rules. An entity that shards share becomes a
//! read-only projection of their claims, never a new claim; a build-scoped
//! entity stays the claim of its shard. A legacy id resolves only together
//! with its dataset id.

use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use fission_kb::identity;

use crate::error::{Error, Result};
use crate::kb::authority::{AuthorityRegistry, DEFAULT_AUTHORITIES};
use crate::kb::common::{
    canonical_json, from_json, invalid, jcs_sha256, parse_canonical_json, sha256_hex, strings,
    subscript,
};
use crate::kb::envelope::{claim_preimage, Provenance, Rules};
use crate::kb::extractors::extractors_for_kind;
use crate::kb::fpk2;
use crate::kb::policies::validate_reference_policies;
use crate::kb::provenance::verify_evidence;
use crate::kb::references::{validate_legacy_aliases, validate_reference_closure, KnownIds};
use crate::kb::registry::{load_registry, validate_fpk2_semantics, Registry, DEFAULT_REGISTRY};
use crate::repr::repr_str;
use crate::text::{decode, join, read_bytes, split_lines};
use crate::value::{distinct, sorted, Map, Value};

pub const PROJECTION_SCHEMA: &str = "fission-kb/shared-entity-projection/1";
pub const GENERATION_SCHEMA: &str = "fission-kb/generation/1";

const DERIVATION_PRECEDENCE: [&str; 4] = [
    "ai_assisted",
    "manual",
    "measured",
    "deterministic_generated",
];

/// The domains and record kinds whose entities datasets may share.
const SHARED_PROFILES: [(&str, &str); 12] = [
    ("library", "package"),
    ("library", "variant"),
    ("compiler", "compiler"),
    ("function", "definition"),
    ("function", "instance"),
    ("symbol", "symbol"),
    ("symbol", "definition"),
    ("symbol", "instance"),
    ("type", "structural"),
    ("semantic", "record"),
    ("semantic", "fact"),
    ("pattern", "rule"),
];

fn origin_rank(origin: &Value) -> u8 {
    match origin.as_str() {
        Ok("identified") => 1,
        Ok("source_verified") => 2,
        _ => 0,
    }
}

/// The files of one dataset as they were read.
#[derive(Debug, Clone)]
pub struct Shard {
    pub dataset_id: String,
    pub directory: PathBuf,
    pub manifest: Value,
    pub manifest_sha256: String,
    /// The records of every domain but provenance.
    pub records: Vec<Value>,
    pub evidence: Vec<Value>,
    pub compatibility_rows: Vec<Value>,
    pub rows_by_domain: BTreeMap<String, Vec<Value>>,
}

/// What [`Validators::validate_shard`] counted.
#[derive(Debug, Clone)]
pub struct Validation {
    pub records: usize,
    pub evidence: usize,
    pub attestations: usize,
    pub references: usize,
    pub aliases: usize,
    pub fpk2_tables: usize,
    pub rulesets: Value,
}

/// A shard that passed every check. The assembler accepts only this type.
#[derive(Debug, Clone)]
pub struct ValidatedShard {
    shard: Shard,
    validation: Option<Validation>,
}

impl ValidatedShard {
    /// A shard that was not checked, to test how the assembler handles
    /// conflicting input.
    #[doc(hidden)]
    pub fn assume_validated(shard: Shard) -> Self {
        Self {
            shard,
            validation: None,
        }
    }

    pub fn shard(&self) -> &Shard {
        &self.shard
    }

    pub fn validation(&self) -> Option<&Validation> {
        self.validation.as_ref()
    }
}

fn hex_matches(data: &[u8], stated: Option<&Value>) -> bool {
    stated.is_some_and(|stated| *stated == Value::Str(sha256_hex(data)))
}

fn counts_as(length: usize, stated: &Value) -> bool {
    *stated == Value::Int(length as i128)
}

fn lines_of(data: &[u8]) -> Result<Vec<&str>> {
    Ok(split_lines(decode(data)?))
}

/// The path that a manifest gives for one of its files.
fn member_path(directory: &Path, info: &Value, field: &str) -> Result<PathBuf> {
    Ok(join(directory, subscript(info, field)?.as_str()?))
}

pub(crate) fn load_raw_shard(directory: &Path) -> Result<Shard> {
    let manifest_bytes = read_bytes(&directory.join("dataset.json"))?;
    let manifest = crate::json::parse(decode(&manifest_bytes)?)?;
    let shown = directory.display();
    let dataset_id = match manifest.get("dataset_id")? {
        Value::Str(id) if !id.is_empty() => id.clone(),
        _ => return Err(invalid(format!("{shown}: dataset.json has no dataset_id"))),
    };
    let domains = match manifest.get("domains")? {
        Value::Dict(domains) if !domains.is_empty() => domains,
        _ => return Err(invalid(format!("{shown}: dataset manifest has no domains"))),
    };
    let mut records = Vec::new();
    let mut evidence = Vec::new();
    let mut rows_by_domain = BTreeMap::new();
    let ordered: BTreeMap<&String, &Value> = domains.iter().collect();
    for (domain, info) in ordered {
        let jsonl_path = member_path(directory, info, "jsonl")?;
        let fpk_path = member_path(directory, info, "fpk")?;
        let data = read_bytes(&jsonl_path)?;
        if !hex_matches(&data, info.entry("jsonl_sha256")?) {
            return Err(invalid(format!(
                "{}: JSONL digest mismatch",
                jsonl_path.display()
            )));
        }
        if !hex_matches(&read_bytes(&fpk_path)?, info.entry("fpk_sha256")?) {
            return Err(invalid(format!(
                "{}: FPK digest mismatch",
                fpk_path.display()
            )));
        }
        let lines = lines_of(&data)?;
        if !counts_as(lines.len(), info.get("record_count")?) {
            return Err(invalid(format!(
                "{}: record count mismatch",
                jsonl_path.display()
            )));
        }
        let rows = lines
            .iter()
            .map(|line| parse_canonical_json(line.as_bytes()))
            .collect::<Result<Vec<_>>>()?;
        if domain == "provenance" {
            evidence.extend(rows.iter().cloned());
        } else {
            records.extend(rows.iter().cloned());
        }
        rows_by_domain.insert(domain.clone(), rows);
    }
    let mut compatibility_rows = Vec::new();
    let info = manifest.get("compatibility")?;
    if !info.is_none() {
        let path = member_path(directory, info, "jsonl")?;
        let data = read_bytes(&path)?;
        if !hex_matches(&data, info.entry("jsonl_sha256")?) {
            return Err(invalid(format!(
                "{}: compatibility JSONL digest mismatch",
                path.display()
            )));
        }
        let table = read_bytes(&member_path(directory, info, "fpk")?)?;
        if !hex_matches(&table, info.entry("fpk_sha256")?) {
            return Err(invalid(format!(
                "{shown}: compatibility FPK digest mismatch"
            )));
        }
        compatibility_rows = lines_of(&data)?
            .iter()
            .map(|line| parse_canonical_json(line.as_bytes()))
            .collect::<Result<_>>()?;
        if !counts_as(compatibility_rows.len(), info.get("record_count")?) {
            return Err(invalid(format!(
                "{shown}: compatibility record count mismatch"
            )));
        }
    }
    Ok(Shard {
        dataset_id,
        directory: directory.to_path_buf(),
        manifest_sha256: sha256_hex(&manifest_bytes),
        manifest,
        records,
        evidence,
        compatibility_rows,
        rows_by_domain,
    })
}

/// The rules and registries that shards are checked with.
#[derive(Debug)]
pub struct Validators {
    pub rules: Rules,
    pub registry: Registry,
    pub authority: AuthorityRegistry,
}

/// What may replace the rulesets of a manifest, and what else trust is
/// recomputed from.
#[derive(Debug, Clone, Copy, Default)]
pub struct ShardInputs<'a> {
    pub rulesets: Option<&'a Value>,
    pub conflicts_by_claim: Option<&'a BTreeMap<String, Vec<Value>>>,
    pub claim_authors: Option<&'a Value>,
}

/// The error with the table that it is about.
fn in_table(path: &Path, error: Error) -> Error {
    Error::new(error.kind, format!("{}: {}", path.display(), error.message))
}

fn decoded_rows(reader: &mut fission_kb::fpk2::Fpk2Reader<'_>, data: &[u8]) -> Result<Vec<Value>> {
    (0..reader.info().record_count)
        .map(|ordinal| {
            let row = reader
                .get_row(ordinal)
                .map_err(|error| fpk2::reader_error(&error, data))?;
            parse_canonical_json(row.as_bytes())
        })
        .collect()
}

fn kind_id(kind: &Value) -> Option<u16> {
    match kind {
        Value::Int(kind) => u16::try_from(*kind).ok(),
        _ => None,
    }
}

/// The attestations of a shard by the claim they target, so that a record is
/// checked against its own and not against every one.
#[derive(Default)]
struct Attestations<'a> {
    by_claim: HashMap<&'a str, Vec<&'a Value>>,
    /// Those that name no claim, which the rules refuse for any record.
    untargeted: Vec<&'a Value>,
}

impl<'a> Attestations<'a> {
    fn add(&mut self, row: &'a Value) {
        match row.get("target_claim_sha256").and_then(Value::as_str) {
            Ok(claim) => self.by_claim.entry(claim).or_default().push(row),
            Err(_) => self.untargeted.push(row),
        }
    }

    /// The attestations of the claims of a record and of its facts.
    fn of(&self, record: &Value) -> Vec<Value> {
        let claim = |value: &Value| {
            let claim = value.get("claim_sha256").and_then(Value::as_str);
            claim.ok().and_then(|claim| self.by_claim.get(claim))
        };
        let facts = record
            .get("payload")
            .and_then(|payload| payload.items_of("facts"))
            .unwrap_or_default();
        std::iter::once(record)
            .chain(&facts)
            .filter_map(claim)
            .flatten()
            .chain(&self.untargeted)
            .map(|row| (*row).clone())
            .collect()
    }
}

/// The evidence that a record and its attestations cite.
fn cited_evidence(
    record: &Value,
    attestations: &[Value],
    evidence: &HashMap<&str, &Value>,
) -> Vec<Value> {
    let cited: BTreeSet<String> = std::iter::once(record)
        .chain(attestations)
        .filter_map(|value| value.items_of("evidence_refs").ok())
        .flatten()
        .filter_map(|reference| reference.as_str().ok().map(str::to_owned))
        .collect();
    cited
        .iter()
        .filter_map(|id| evidence.get(id.as_str()).map(|row| (*row).clone()))
        .collect()
}

impl Validators {
    /// Loads the rules and registries of the repository at `root`.
    pub fn load(root: &Path) -> Result<Self> {
        Ok(Self {
            rules: Rules::load(root)?,
            registry: load_registry(&root.join(DEFAULT_REGISTRY))?,
            authority: AuthorityRegistry::load(&root.join(DEFAULT_AUTHORITIES))?,
        })
    }

    /// Runs every record, provenance, reference, alias and table check on a
    /// shard.
    pub fn validate_shard(&self, shard: Shard, inputs: ShardInputs<'_>) -> Result<ValidatedShard> {
        let manifest = &shard.manifest;
        let id = &shard.dataset_id;
        let rulesets = match inputs.rulesets {
            Some(rulesets) => rulesets,
            None => manifest.get("rulesets")?,
        };
        if !matches!(rulesets, Value::Dict(map) if !map.is_empty()) {
            return Err(invalid(format!(
                "{id}: shard manifest has no rulesets; cannot verify trust"
            )));
        }

        let mut evidence = HashMap::new();
        let mut attestations = Attestations::default();
        let mut attestation_count = 0;
        let mut known = KnownIds::default();
        for row in &shard.evidence {
            let identifier = row.get("id")?;
            let Value::Str(identifier) = identifier else {
                return Err(invalid(format!("{id}: provenance row without id")));
            };
            if identifier.starts_with("evidence:") {
                verify_evidence(row)?;
                if evidence.insert(identifier.as_str(), row).is_some() {
                    return Err(invalid(format!("{id}: duplicate evidence id {identifier}")));
                }
                known.evidence.insert(identifier.clone());
            } else if identifier.starts_with("attestation:") {
                known.attestations.insert(identifier.clone());
                attestations.add(row);
                attestation_count += 1;
            } else {
                return Err(invalid(format!(
                    "{id}: unsupported provenance object {}",
                    repr_str(identifier)
                )));
            }
        }
        for record in &shard.records {
            let relevant = attestations.of(record);
            self.rules.validate_record_against_provenance(
                record,
                &Provenance {
                    evidence_records: &cited_evidence(record, &relevant, &evidence),
                    attestations: &relevant,
                    authority_registry: &self.authority,
                    rulesets,
                    conflicts_by_claim: inputs.conflicts_by_claim,
                    claim_authors: inputs.claim_authors,
                },
            )?;
        }
        let closure = validate_reference_closure(&shard.records, &known)?;
        validate_reference_policies(&shard.records, &shard.evidence)?;
        let aliases = validate_legacy_aliases(&shard.compatibility_rows, &shard.records)?;
        let tables = self.validate_tables(&shard)?;

        let validation = Validation {
            records: shard.records.len(),
            evidence: evidence.len(),
            attestations: attestation_count,
            references: closure.references,
            aliases: aliases.len(),
            fpk2_tables: tables,
            rulesets: rulesets.clone(),
        };
        Ok(ValidatedShard {
            shard,
            validation: Some(validation),
        })
    }

    /// The FPK2 tables must decode to the rows of the JSONL files and have the
    /// registered indexes. Returns how many tables there are.
    fn validate_tables(&self, shard: &Shard) -> Result<usize> {
        let domains: BTreeMap<&String, &Value> =
            shard.manifest.at("domains")?.as_map()?.iter().collect();
        let empty = Vec::new();
        let mut checked = 0;
        for (domain, info) in domains {
            let kind = subscript(info, "kind")?;
            let path = member_path(&shard.directory, info, "fpk")?;
            let data = read_bytes(&path)?;
            let shown = path.display();
            if Value::Str(sha256_hex(&data)) != *subscript(info, "fpk_sha256")? {
                return Err(invalid(format!("{shown}: FPK digest mismatch")));
            }
            let mut reader = fpk2::open(&data).map_err(|error| in_table(&path, error))?;
            reader
                .validate_deep()
                .map_err(|error| in_table(&path, fpk2::reader_error(&error, &data)))?;
            let found = reader.info().kind;
            if kind_id(kind) != Some(found) {
                return Err(invalid(format!(
                    "{shown}: FPK kind {found} != manifest kind {kind}"
                )));
            }
            let extractors = extractors_for_kind(i128::from(found))?;
            let mut reader = validate_fpk2_semantics(&data, found, &extractors, &self.registry)?;
            let expected = shard.rows_by_domain.get(domain).unwrap_or(&empty);
            if decoded_rows(&mut reader, &data)? != *expected {
                return Err(invalid(format!(
                    "{shown}: FPK2 rows do not exactly match {}",
                    subscript(info, "jsonl")?
                )));
            }
            checked += 1;
        }
        let info = shard.manifest.get("compatibility")?;
        if !info.is_none() {
            let path = member_path(&shard.directory, info, "fpk")?;
            let data = read_bytes(&path)?;
            let shown = path.display();
            if Value::Str(sha256_hex(&data)) != *subscript(info, "fpk_sha256")? {
                return Err(invalid(format!(
                    "{shown}: compatibility FPK digest mismatch"
                )));
            }
            let extractors = extractors_for_kind(29)?;
            let mut reader = validate_fpk2_semantics(&data, 29, &extractors, &self.registry)
                .map_err(|error| in_table(&path, error))?;
            if decoded_rows(&mut reader, &data)? != shard.compatibility_rows {
                return Err(invalid(format!(
                    "{shown}: compatibility FPK2 rows do not match JSONL"
                )));
            }
            checked += 1;
        }
        Ok(checked)
    }

    /// Reads the files of a dataset directory and validates them.
    pub fn load_shard(&self, directory: &Path) -> Result<ValidatedShard> {
        self.validate_shard(load_raw_shard(directory)?, ShardInputs::default())
    }

    /// The content of a shard directory, checked only against the digests and
    /// counts of its manifest.
    pub fn load_raw_shard(&self, directory: &Path) -> Result<Shard> {
        load_raw_shard(directory)
    }
}

/// The committed shards that one validation run has checked, by directory.
///
/// Several checks of a run read the same datasets. Each is read and checked
/// once, and every check gets that result or that error. The files must not
/// change while the cache lives, and every [`Validators`] given to it must be
/// loaded from the same repository.
#[derive(Debug, Default)]
pub(crate) struct ShardCache {
    loaded: HashMap<PathBuf, Result<Rc<ValidatedShard>>>,
}

impl ShardCache {
    /// [`Validators::load_shard`], run once for each directory.
    pub(crate) fn load(
        &mut self,
        validators: &Validators,
        directory: &Path,
    ) -> Result<Rc<ValidatedShard>> {
        self.loaded
            .entry(directory.to_path_buf())
            .or_insert_with(|| validators.load_shard(directory).map(Rc::new))
            .clone()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.loaded.len()
    }
}

pub fn is_shared_profile(record: &Value) -> Result<bool> {
    let (domain, kind) = (record.get("domain")?, record.get("record_kind")?);
    Ok(SHARED_PROFILES
        .iter()
        .any(|(d, k)| *domain == Value::str(*d) && *kind == Value::str(*k)))
}

/// The digest of what a claim says about its entity whichever dataset it
/// comes from. Applicability is excluded: it stays bound in the claim hash and
/// the trust scopes of each shard.
pub fn shared_content_sha256(record: &Value) -> Result<String> {
    let content = identity::shared_content(&claim_preimage(record)?);
    jcs_sha256(&from_json(serde_json::Value::Object(content)))
}

fn table_or_empty<'a>(value: &'a Value, key: &str, empty: &'a Value) -> Result<&'a Value> {
    Ok(value.entry(key)?.unwrap_or(empty))
}

/// The distinct values of the `key` lists of the scopes of a trust object, in
/// order.
fn scope_refs(trust: &Value, key: &str) -> Result<Vec<Value>> {
    let mut refs = Vec::new();
    for scope in trust.items_of("scopes")? {
        refs.extend(scope.items_of(key)?);
    }
    sorted(distinct(refs)?.into_values().collect())
}

fn fact_attestation_refs(record: &Value) -> Result<Value> {
    let mut result = Map::new();
    if *record.get("domain")? != Value::str("semantic") {
        return Ok(Value::Dict(result));
    }
    let empty = Value::Dict(Map::new());
    for fact in table_or_empty(record, "payload", &empty)?.items_of("facts")? {
        let Value::Str(id) = fact_id(&fact)? else {
            continue;
        };
        let trust = table_or_empty(&fact, "trust", &empty)?;
        result.insert(
            id.clone(),
            Value::List(scope_refs(trust, "attestation_refs")?),
        );
    }
    Ok(Value::Dict(result))
}

fn fact_id(fact: &Value) -> Result<&Value> {
    match fact.entry("id")? {
        Some(id) => Ok(id),
        None => fact.get("fact_id"),
    }
}

fn member_entry(dataset_id: &str, record: &Value) -> Result<Value> {
    let facts = fact_attestation_refs(record)?;
    let empty = Value::Dict(Map::new());
    let trust = table_or_empty(record, "trust", &empty)?;
    Ok(Value::table([
        ("dataset_id", Value::str(dataset_id)),
        ("record_id", subscript(record, "record_id")?.clone()),
        ("claim_sha256", subscript(record, "claim_sha256")?.clone()),
        ("record_sha256", subscript(record, "record_sha256")?.clone()),
        (
            "attestation_refs",
            Value::List(scope_refs(trust, "attestation_refs")?),
        ),
        ("fact_attestation_refs", facts),
    ]))
}

/// The values as a list in ascending order. They may be lists themselves,
/// which [`sorted`] does not take.
fn ascending(items: Vec<Value>) -> Result<Value> {
    let mut result: Vec<Value> = Vec::with_capacity(items.len());
    for item in items {
        let mut at = result.len();
        while at > 0 && item.lt(&result[at - 1])? {
            at -= 1;
        }
        result.insert(at, item);
    }
    Ok(Value::List(result))
}

fn union(a: &Value, b: &Value, key: &str) -> Result<Value> {
    let mut items = a.items_of(key)?;
    items.extend(b.items_of(key)?);
    sorted(distinct(items)?.into_values().collect()).map(Value::List)
}

fn merge_scope_lists(
    members: &[&Value],
    subject: &str,
    conflicts: &mut Vec<Value>,
) -> Result<Vec<Value>> {
    let mut by_id: BTreeMap<String, Value> = BTreeMap::new();
    for member in members {
        for scope in subscript(subscript(member, "trust")?, "scopes")?.items()? {
            let Value::Str(scope_id) = scope.get("scope_id")? else {
                return Err(invalid(format!("{subject}: trust scope missing scope_id")));
            };
            let Some(existing) = by_id.get_mut(scope_id) else {
                by_id.insert(scope_id.clone(), scope.clone());
                continue;
            };
            let outcome = |scope: &Value| -> Result<Value> {
                Ok(Value::List(vec![
                    scope.get("verification")?.clone(),
                    scope.get("consumer_policy")?.clone(),
                ]))
            };
            let (old, new) = (outcome(existing)?, outcome(&scope)?);
            if old != new {
                conflicts.push(Value::table([
                    ("kind", Value::str("trust_scope_conflict")),
                    ("subject", Value::str(subject)),
                    ("scope_id", Value::str(scope_id.as_str())),
                    ("outcomes", ascending(vec![old, new])?),
                ]));
                continue;
            }
            let attestations = union(existing, &scope, "attestation_refs")?;
            let conflict_refs = union(existing, &scope, "conflict_refs")?;
            let existing = existing.as_map_mut()?;
            existing.insert("attestation_refs".to_owned(), attestations);
            existing.insert("conflict_refs".to_owned(), conflict_refs);
        }
    }
    Ok(by_id.into_values().collect())
}

impl Validators {
    /// The trust of a shared entity or fact: the weakest origin, the first
    /// derivation in precedence and the union of the scopes.
    fn merge_trust(
        &self,
        members: &[&Value],
        subject: &str,
        conflicts: &mut Vec<Value>,
    ) -> Result<Value> {
        let mut origins = Vec::new();
        let mut derivations = Vec::new();
        for member in members {
            let trust = subscript(member, "trust")?;
            origins.push(subscript(trust, "origin")?.clone());
            derivations.push(subscript(trust, "derivation")?.clone());
        }
        let derivations = sorted(distinct(derivations)?.into_values().collect())?;
        if derivations.len() > 1 {
            conflicts.push(Value::table([
                ("kind", Value::str("trust_derivation_conflict")),
                ("subject", Value::str(subject)),
                ("derivations", Value::List(derivations.clone())),
            ]));
        }
        let origin = origins
            .into_iter()
            .min_by_key(origin_rank)
            .ok_or_else(|| invalid("at least one shard is required"))?;
        let derivation = DERIVATION_PRECEDENCE
            .into_iter()
            .find(|known| derivations.contains(&Value::str(*known)))
            .ok_or_else(|| invalid(format!("{subject}: no supported derivation")))?;
        let scopes = merge_scope_lists(members, subject, conflicts)?;
        let merged = Value::table([
            ("origin", origin),
            ("derivation", Value::str(derivation)),
            ("scopes", Value::List(scopes)),
        ]);
        if let Err(error) = self.rules.validate_trust(&merged, None) {
            if !error.is_value() {
                return Err(error);
            }
            conflicts.push(Value::table([
                ("kind", Value::str("trust_projection_conflict")),
                ("subject", Value::str(subject)),
                ("error", Value::Str(error.message)),
            ]));
        }
        // The projection refers to exactly the attestations of its members.
        let mut member_refs = Vec::new();
        let empty = Value::Dict(Map::new());
        for member in members {
            let trust = table_or_empty(member, "trust", &empty)?;
            member_refs.extend(scope_refs(trust, "attestation_refs")?);
        }
        let member_refs = sorted(distinct(member_refs)?.into_values().collect())?;
        let projected = scope_refs(&merged, "attestation_refs")?;
        if projected != member_refs {
            let without = |from: &[Value], other: &[Value]| {
                Value::List(
                    from.iter()
                        .filter(|item| !other.contains(item))
                        .cloned()
                        .collect(),
                )
            };
            conflicts.push(Value::table([
                ("kind", Value::str("trust_attestation_ref_mismatch")),
                ("subject", Value::str(subject)),
                ("missing", without(&member_refs, &projected)),
                ("extra", without(&projected, &member_refs)),
            ]));
        }
        Ok(merged)
    }

    /// The payload of a shared semantic record, with the trust of each fact
    /// merged.
    fn merge_fact_trust(
        &self,
        records: &[&Value],
        subject: &str,
        conflicts: &mut Vec<Value>,
    ) -> Result<Value> {
        let Some(first) = records.first() else {
            return Err(invalid("at least one shard is required"));
        };
        let mut payload = subscript(first, "payload")?.clone();
        let Value::List(facts) = payload.get("facts")?.clone() else {
            return Ok(payload);
        };
        let mut by_member: Vec<BTreeMap<String, Value>> = Vec::new();
        for record in records {
            let mut member = BTreeMap::new();
            for fact in subscript(record, "payload")?.items_of("facts")? {
                let Value::Str(id) = fact_id(&fact)?.clone() else {
                    return Err(invalid(format!("{subject}: semantic fact missing id")));
                };
                member.insert(id, fact);
            }
            by_member.push(member);
        }
        let ids: BTreeSet<&str> = by_member[0].keys().map(String::as_str).collect();
        for member in &by_member[1..] {
            let other: BTreeSet<&str> = member.keys().map(String::as_str).collect();
            if other != ids {
                conflicts.push(Value::table([
                    ("kind", Value::str("semantic_fact_set_conflict")),
                    ("subject", Value::str(subject)),
                    (
                        "fact_ids",
                        Value::List(ids.union(&other).map(|id| Value::str(*id)).collect()),
                    ),
                ]));
            }
        }
        let mut merged = Vec::new();
        for fact in &facts {
            let id = fact_id(fact)?.as_str()?;
            let members: Vec<&Value> = by_member.iter().filter_map(|m| m.get(id)).collect();
            let claims = members
                .iter()
                .map(|fact| fact.get("claim_sha256").cloned())
                .collect::<Result<Vec<_>>>()?;
            let claims = distinct(claims)?;
            if claims.len() != 1 {
                let mut shown: Vec<String> = claims.values().map(Value::to_string).collect();
                shown.sort_unstable();
                conflicts.push(Value::table([
                    ("kind", Value::str("fact_claim_conflict")),
                    ("subject", Value::str(subject)),
                    ("fact_id", Value::str(id)),
                    (
                        "claim_sha256s",
                        Value::List(shown.into_iter().map(Value::Str).collect()),
                    ),
                ]));
                continue;
            }
            let mut merged_fact = members[0].clone();
            let trust = self.merge_trust(&members, &format!("{subject}#{id}"), conflicts)?;
            merged_fact.as_map_mut()?.insert("trust".to_owned(), trust);
            merged.push(merged_fact);
        }
        payload
            .as_map_mut()?
            .insert("facts".to_owned(), Value::List(merged));
        Ok(payload)
    }
}

/// An assembled generation.
#[derive(Debug, Clone)]
pub struct Generation {
    pub generation_id: String,
    pub entities: BTreeMap<String, Value>,
    /// The entity of each `(dataset_id, legacy_id)`.
    pub aliases: BTreeMap<(String, String), String>,
    /// The entity of each legacy id, by dataset.
    pub alias_index: BTreeMap<String, BTreeMap<String, String>>,
    pub conflicts: Vec<Value>,
    pub manifest: Value,
}

struct Members<'a> {
    entries: Vec<Value>,
    datasets: Vec<&'a str>,
    records: Vec<&'a Value>,
}

impl Validators {
    fn shared_entry(
        &self,
        entity_id: &str,
        members: &Members<'_>,
        fingerprint: String,
        conflicts: &mut Vec<Value>,
    ) -> Result<Value> {
        let records = &members.records;
        let trust = self.merge_trust(records, entity_id, conflicts)?;
        let mut entry = records[0].as_map()?.clone();
        for field in ["claim_sha256", "record_sha256", "dataset_id"] {
            entry.shift_remove(field);
        }
        let mut set = |key: &str, value: Value| entry.insert(key.to_owned(), value);
        set("sharing", Value::str("shared"));
        set("dataset_ids", strings(members.datasets.iter().copied()));
        set("members", Value::List(members.entries.clone()));
        set("content_sha256", Value::Str(fingerprint));
        let mut scopes = BTreeSet::new();
        let mut evidence = Vec::new();
        for record in records {
            scopes.insert(canonical_json(subscript(record, "applicability")?)?);
            evidence.extend(record.items_of("evidence_refs")?);
        }
        set(
            "applicability_scopes",
            Value::List(
                scopes
                    .iter()
                    .map(|scope| parse_canonical_json(scope.as_bytes()))
                    .collect::<Result<_>>()?,
            ),
        );
        let applicability = if scopes.len() == 1 {
            Some(subscript(records[0], "applicability")?.clone())
        } else {
            None
        };
        set(
            "evidence_refs",
            Value::List(sorted(distinct(evidence)?.into_values().collect())?),
        );
        set(
            "attestation_refs",
            Value::List(scope_refs(&trust, "attestation_refs")?),
        );
        set("trust", trust);
        if *records[0].get("domain")? == Value::str("semantic") {
            set(
                "payload",
                self.merge_fact_trust(records, entity_id, conflicts)?,
            );
        }
        // A read-only projection; no claim is made.
        set(
            "projection",
            Value::table([
                ("schema", Value::str(PROJECTION_SCHEMA)),
                ("is_new_claim", Value::Bool(false)),
                ("claims", Value::List(members.entries.clone())),
                (
                    "attestation_binding",
                    Value::str(
                        "attestations apply only to the shard claim/fact claim hash they target",
                    ),
                ),
                (
                    "scope_resolution",
                    Value::str(
                        "resolve applicable member claim trust for the consumer context; the \
                         merged view is not itself attestable",
                    ),
                ),
            ]),
        );
        match applicability {
            Some(applicability) => {
                entry.insert("applicability".to_owned(), applicability);
            }
            None => {
                entry.shift_remove("applicability");
            }
        }
        Ok(Value::Dict(entry))
    }

    /// Assembles validated shards into a logical generation. With `strict`, a
    /// generation that has conflicts is rejected.
    pub fn assemble_generation<S: Borrow<ValidatedShard>>(
        &self,
        shards: &[S],
        generation_id: &str,
        strict: bool,
    ) -> Result<Generation> {
        if generation_id.is_empty() {
            return Err(invalid("generation_id is required"));
        }
        if shards.is_empty() {
            return Err(invalid("at least one shard is required"));
        }
        let mut shards: Vec<&Shard> = shards.iter().map(|shard| shard.borrow().shard()).collect();
        shards.sort_by(|a, b| a.dataset_id.cmp(&b.dataset_id));
        if shards
            .windows(2)
            .any(|pair| pair[0].dataset_id == pair[1].dataset_id)
        {
            return Err(invalid("duplicate dataset_id across shards"));
        }

        let mut conflicts = Vec::new();
        let mut grouped: BTreeMap<&str, Vec<(&str, &Value)>> = BTreeMap::new();
        for shard in &shards {
            let id = shard.dataset_id.as_str();
            let mut seen = BTreeSet::new();
            for record in &shard.records {
                let entity_id = match record.get("entity_id")? {
                    Value::Str(entity) if !entity.is_empty() => entity.as_str(),
                    _ => return Err(invalid(format!("{id}: record without entity_id"))),
                };
                if !seen.insert(entity_id) {
                    return Err(invalid(format!("{id}: duplicate entity_id {entity_id}")));
                }
                grouped.entry(entity_id).or_default().push((id, record));
            }
        }

        let mut entities = BTreeMap::new();
        let (mut shared_count, mut build_scoped_count, mut across) = (0, 0, 0);
        for (entity_id, group) in grouped {
            let datasets: Vec<&str> = group.iter().map(|(id, _)| *id).collect();
            let records: Vec<&Value> = group.iter().map(|(_, record)| *record).collect();
            let conflict = |kind: &str, field: &str, value: Value| {
                Value::table([
                    ("kind", Value::str(kind)),
                    ("entity_id", Value::str(entity_id)),
                    ("dataset_ids", strings(datasets.iter().copied())),
                    (field, value),
                ])
            };
            let mut profiles = Vec::new();
            for record in &records {
                let profile = Value::List(vec![
                    record.get("domain")?.clone(),
                    record.get("record_kind")?.clone(),
                ]);
                if !profiles.contains(&profile) {
                    profiles.push(profile);
                }
            }
            if profiles.len() != 1 {
                let profiles = ascending(profiles)?;
                conflicts.push(conflict("entity_profile_conflict", "profiles", profiles));
                continue;
            }
            let members = Members {
                entries: group
                    .iter()
                    .map(|(id, record)| member_entry(id, record))
                    .collect::<Result<_>>()?,
                datasets: datasets.clone(),
                records: records.clone(),
            };
            let entry = if is_shared_profile(records[0])? {
                let fingerprints: BTreeSet<String> = records
                    .iter()
                    .map(|record| shared_content_sha256(record))
                    .collect::<Result<_>>()?;
                if fingerprints.len() != 1 {
                    let found = strings(fingerprints.iter().map(String::as_str));
                    conflicts.push(conflict(
                        "shared_entity_content_conflict",
                        "content_sha256s",
                        found,
                    ));
                    continue;
                }
                let fingerprint = fingerprints.into_iter().next().unwrap_or_default();
                let entry = self.shared_entry(entity_id, &members, fingerprint, &mut conflicts)?;
                shared_count += 1;
                across += usize::from(group.len() > 1);
                entry
            } else {
                if group.len() != 1 {
                    conflicts.push(Value::table([
                        ("kind", Value::str("duplicate_build_scoped_entity")),
                        ("entity_id", Value::str(entity_id)),
                        ("dataset_ids", strings(datasets.iter().copied())),
                    ]));
                    continue;
                }
                let mut entry = records[0].as_map()?.clone();
                let mut set = |key: &str, value: Value| entry.insert(key.to_owned(), value);
                set("sharing", Value::str("build_scoped"));
                set("dataset_ids", strings(datasets.iter().copied()));
                set("members", Value::List(members.entries.clone()));
                set(
                    "content_sha256",
                    Value::Str(shared_content_sha256(records[0])?),
                );
                set("projection", Value::None);
                build_scoped_count += 1;
                Value::Dict(entry)
            };
            entities.insert(entity_id.to_owned(), entry);
        }

        let mut aliases = BTreeMap::new();
        let mut alias_index: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        for shard in &shards {
            for alias in &shard.compatibility_rows {
                let (Some(legacy_id), Some(dataset_id), Some(target_ref)) = (
                    non_empty(alias, "legacy_id")?,
                    non_empty(alias, "dataset_id")?,
                    non_empty(alias, "target_ref")?,
                ) else {
                    return Err(invalid(format!(
                        "{}: malformed compatibility row",
                        shard.dataset_id
                    )));
                };
                let mut conflict = |kind: &str, extra: &[(&str, &str)]| {
                    let mut entry = Map::new();
                    entry.insert("kind".to_owned(), Value::str(kind));
                    entry.insert("dataset_id".to_owned(), Value::str(dataset_id));
                    entry.insert("legacy_id".to_owned(), Value::str(legacy_id));
                    for (key, value) in extra {
                        entry.insert((*key).to_owned(), Value::str(*value));
                    }
                    conflicts.push(Value::Dict(entry));
                };
                if dataset_id != shard.dataset_id {
                    conflict(
                        "alias_dataset_mismatch",
                        &[("shard_dataset_id", &shard.dataset_id)],
                    );
                    continue;
                }
                let key = (dataset_id.to_owned(), legacy_id.to_owned());
                if aliases.contains_key(&key) {
                    conflict("duplicate_composite_alias", &[]);
                    continue;
                }
                if !entities.contains_key(target_ref) {
                    conflict("dangling_generation_alias", &[("target_ref", target_ref)]);
                    continue;
                }
                aliases.insert(key, target_ref.to_owned());
                alias_index
                    .entry(legacy_id.to_owned())
                    .or_default()
                    .insert(dataset_id.to_owned(), target_ref.to_owned());
            }
        }

        if !conflicts.is_empty() && strict {
            return Err(invalid(format!(
                "generation {generation_id} has {} conflict(s)",
                conflicts.len()
            )));
        }

        let count = |number: usize| Value::Int(number as i128);
        let counts = Value::table([
            ("shards", count(shards.len())),
            ("entities_total", count(entities.len())),
            ("entities_shared", count(shared_count)),
            ("entities_shared_across_shards", count(across)),
            ("entities_shared_single_shard", count(shared_count - across)),
            ("entities_build_scoped", count(build_scoped_count)),
            ("aliases_total", count(aliases.len())),
            ("legacy_ids_total", count(alias_index.len())),
            (
                "legacy_ids_shared_across_datasets",
                count(alias_index.values().filter(|m| m.len() > 1).count()),
            ),
            (
                "legacy_ids_common_all_shards",
                count(
                    alias_index
                        .values()
                        .filter(|m| m.len() == shards.len())
                        .count(),
                ),
            ),
            ("conflicts", count(conflicts.len())),
        ]);
        let shard_metadata = shards
            .iter()
            .map(|shard| shard_entry(shard))
            .collect::<Result<_>>()?;
        let entity_entries = Value::List(entities.values().cloned().collect());
        let alias_entries = Value::List(alias_entries(&aliases));
        let manifest = Value::table([
            ("schema", Value::str(GENERATION_SCHEMA)),
            ("generation_id", Value::str(generation_id)),
            ("projection_schema", Value::str(PROJECTION_SCHEMA)),
            ("shards", Value::List(shard_metadata)),
            ("counts", counts),
            ("conflicts", Value::List(conflicts.clone())),
            (
                "entity_index_sha256",
                Value::Str(jcs_sha256(&entity_entries)?),
            ),
            (
                "alias_index_sha256",
                Value::Str(jcs_sha256(&alias_entries)?),
            ),
        ]);
        Ok(Generation {
            generation_id: generation_id.to_owned(),
            entities,
            aliases,
            alias_index,
            conflicts,
            manifest,
        })
    }
}

/// The text of a member that is a non-empty string.
fn non_empty<'a>(value: &'a Value, key: &str) -> Result<Option<&'a str>> {
    Ok(match value.get(key)? {
        Value::Str(text) if !text.is_empty() => Some(text.as_str()),
        _ => None,
    })
}

fn alias_entries(aliases: &BTreeMap<(String, String), String>) -> Vec<Value> {
    aliases
        .iter()
        .map(|((dataset_id, legacy_id), target_ref)| {
            Value::table([
                ("dataset_id", Value::str(dataset_id.as_str())),
                ("legacy_id", Value::str(legacy_id.as_str())),
                ("target_ref", Value::str(target_ref.as_str())),
            ])
        })
        .collect()
}

/// What a generation manifest says about one shard.
pub(crate) fn shard_entry(shard: &Shard) -> Result<Value> {
    let name = shard
        .directory
        .file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
    let domains: BTreeMap<&String, &Value> =
        shard.manifest.at("domains")?.as_map()?.iter().collect();
    let mut tables = Map::new();
    for (domain, info) in domains {
        let mut entry = Map::new();
        for field in ["kind", "record_count", "jsonl_sha256", "fpk_sha256"] {
            entry.insert(field.to_owned(), subscript(info, field)?.clone());
        }
        tables.insert(domain.clone(), Value::Dict(entry));
    }
    Ok(Value::table([
        ("dataset_id", Value::str(shard.dataset_id.as_str())),
        (
            "manifest_sha256",
            Value::str(shard.manifest_sha256.as_str()),
        ),
        (
            "locator",
            Value::table([
                ("kind", Value::str("sibling_directory")),
                ("path", Value::Str(name)),
            ]),
        ),
        ("rulesets", shard.manifest.get("rulesets")?.clone()),
        ("domains", Value::Dict(tables)),
        (
            "compatibility",
            shard.manifest.get("compatibility")?.clone(),
        ),
    ]))
}

/// Resolves a legacy id, which means something only within its dataset.
pub fn resolve_legacy_alias<'a>(
    generation: &'a Generation,
    legacy_id: &str,
    dataset_id: &str,
) -> Result<&'a str> {
    if dataset_id.is_empty() {
        return Err(invalid(
            "dataset_id is required for legacy alias resolution",
        ));
    }
    if legacy_id.is_empty() {
        return Err(invalid("legacy_id is required"));
    }
    generation
        .aliases
        .get(&(dataset_id.to_owned(), legacy_id.to_owned()))
        .map(String::as_str)
        .ok_or_else(|| {
            invalid(format!(
                "no legacy alias for dataset_id={} legacy_id={}",
                repr_str(dataset_id),
                repr_str(legacy_id)
            ))
        })
}

fn jsonl(entries: &[Value]) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    for entry in entries {
        data.extend_from_slice(canonical_json(entry)?.as_bytes());
        data.push(b'\n');
    }
    Ok(data)
}

fn write_file(path: &Path, data: &[u8]) -> Result<()> {
    std::fs::write(path, data).map_err(|error| Error::os(&error, path))
}

/// The index files of a generation, each with its name, the manifest last.
pub type GenerationFiles = [(&'static str, Vec<u8>); 3];

/// The manifest of a generation and its index files.
pub fn generation_files(generation: &Generation) -> Result<(Value, GenerationFiles)> {
    let entities: Vec<Value> = generation.entities.values().cloned().collect();
    let aliases = alias_entries(&generation.aliases);
    let file = |path: &str, entries: &[Value], data: &[u8]| {
        Value::table([
            ("path", Value::str(path)),
            ("record_count", Value::Int(entries.len() as i128)),
            ("sha256", Value::Str(sha256_hex(data))),
        ])
    };
    let entity_bytes = jsonl(&entities)?;
    let alias_bytes = jsonl(&aliases)?;
    let mut manifest = generation.manifest.clone();
    let fields = manifest.as_map_mut()?;
    fields.insert(
        "files".to_owned(),
        Value::table([
            (
                "entities",
                file("generation-entities.jsonl", &entities, &entity_bytes),
            ),
            (
                "aliases",
                file("generation-aliases.jsonl", &aliases, &alias_bytes),
            ),
        ]),
    );
    if let Some(counts) = fields.get_mut("counts") {
        let counts = counts.as_map_mut()?;
        counts.insert(
            "entities_total".to_owned(),
            Value::Int(entities.len() as i128),
        );
        counts.insert(
            "aliases_total".to_owned(),
            Value::Int(aliases.len() as i128),
        );
    }
    let text = crate::json::indented(&manifest)? + "\n";
    let files = [
        ("generation-entities.jsonl", entity_bytes),
        ("generation-aliases.jsonl", alias_bytes),
        ("generation.json", text.into_bytes()),
    ];
    Ok((manifest, files))
}

/// Writes the three index files of a generation and returns the manifest.
pub fn write_generation(generation: &Generation, out_dir: &Path) -> Result<Value> {
    std::fs::create_dir_all(out_dir).map_err(|error| Error::os(&error, out_dir))?;
    let (manifest, files) = generation_files(generation)?;
    for (name, data) in files {
        write_file(&out_dir.join(name), &data)?;
    }
    Ok(manifest)
}

/// The `counts` of a manifest as the command line reports them.
pub fn summary(manifest: &Value) -> Result<String> {
    let counts = subscript(manifest, "counts")?;
    let number = |key: &str| subscript(counts, key);
    Ok(format!(
        "assembled {}: shards={} entities={} (shared={} build_scoped={}) aliases={} \
         shared_legacy_ids={}",
        subscript(manifest, "generation_id")?,
        number("shards")?,
        number("entities_total")?,
        number("entities_shared")?,
        number("entities_build_scoped")?,
        number("aliases_total")?,
        number("legacy_ids_shared_across_datasets")?,
    ))
}

/// Assembles the shards below `version_root` and writes the generation there.
/// Returns the manifest.
pub fn build_generation(root: &Path, version_root: &Path, generation_id: &str) -> Result<Value> {
    let validators = Validators::load(root)?;
    let mut directories: Vec<PathBuf> = std::fs::read_dir(version_root)
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| path.join("dataset.json").exists())
                .collect()
        })
        .unwrap_or_default();
    directories.sort();
    let shards = directories
        .iter()
        .map(|directory| validators.load_shard(directory))
        .collect::<Result<Vec<_>>>()?;
    let generation = validators.assemble_generation(&shards, generation_id, true)?;
    write_generation(&generation, version_root)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ZLIB_O2: &str = "datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2";

    fn repository() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    #[test]
    fn a_shard_is_checked_once_per_cache() {
        let validators = Validators::load(&repository()).unwrap();
        let directory = repository().join(ZLIB_O2);
        let mut cache = ShardCache::default();

        let first = cache.load(&validators, &directory).unwrap();
        let second = cache.load(&validators, &directory).unwrap();

        assert!(Rc::ptr_eq(&first, &second));
    }

    #[test]
    fn a_failed_check_is_reported_again_to_the_next_caller() {
        let validators = Validators::load(&repository()).unwrap();
        let out = tempfile::tempdir().unwrap();
        let mut cache = ShardCache::default();

        let first = cache.load(&validators, out.path()).unwrap_err();
        // Readable now, but the cache already holds the answer of this run.
        for entry in std::fs::read_dir(repository().join(ZLIB_O2)).unwrap() {
            let entry = entry.unwrap();
            std::fs::copy(entry.path(), out.path().join(entry.file_name())).unwrap();
        }
        assert!(ShardCache::default().load(&validators, out.path()).is_ok());
        let second = cache.load(&validators, out.path()).unwrap_err();

        assert_eq!(first.message, second.message);
        assert_eq!(first.kind, second.kind);
    }
}
