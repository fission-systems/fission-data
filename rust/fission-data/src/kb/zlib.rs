//! The builder of the zlib vertical slice: all nine FKB domains of one
//! optimization level, as envelope v2 JSONL and FPK2 tables.
//!
//! It reads the zlib 1.3.1 FunctionDB, TypeDB and SemanticDB datasets, the
//! pinned catalog metadata and the captured fixtures, and writes the same
//! bytes every time.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::compilerdb::image_reference;
use crate::error::{Error, Result};
use crate::kb::artifacts::require_files;
use crate::kb::capture::{
    observation_path, replay_path, COMMENT_PATH, OTHER_TOOLCHAIN, PATTERN_PATH,
};
use crate::kb::checks::{self, Check, Executed};
use crate::kb::common::{
    canonical_json, invalid, jcs_sha256, sha256_hex, strings, subscript, text_at,
};
use crate::kb::envelope::{compute_claim_sha256, compute_record_sha256};
use crate::kb::extractors::extractors_for_kind;
use crate::kb::fpk2::pack_fpk2;
use crate::kb::generation::Validators;
use crate::kb::identity::{self, Plan, SymbolName};
use crate::kb::layout_probe;
use crate::kb::provenance::{
    make_attestation, make_evidence, verify_attestations, verify_evidence,
    verify_record_provenance, Approval, Verification,
};
use crate::kb::references::{
    normalize_references, validate_legacy_aliases, validate_reference_closure, KnownIds,
};
use crate::kb::registry::{index_row, validate_fpk2_semantics};
use crate::kb::self_identification;
use crate::kb::semantic::fact_claim_sha256;
use crate::kb::trust::materialize_trust;
use crate::repr::repr_str;
use crate::text::{is_space, read_bytes, read_text, split_lines};
use crate::toolchains::Pins;
use crate::value::{repr_tuple, Map, Value};
use fission_kb::resolver::toolchain_rule_matches;

pub const VARIANTS: [&str; 3] = ["O0", "O2", "Os"];
pub const DEFAULT_VARIANT: &str = "O2";
/// The directory of the committed variants, below the repository root.
pub const VERSION_ROOT: &str = "datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0";
/// The id of the generation of the committed variants.
pub const GENERATION_ID: &str = "phase1/zlib/1.3.1/linux-x86_64-gcc-13.3.0";
/// The row block size of the committed tables.
pub const BLOCK_TARGET: u32 = 4096;

/// The domains of a dataset with their table kind and file name, in manifest
/// order.
pub const DOMAIN_TABLES: [(&str, u16, &str); 9] = [
    ("function", 20, "functions"),
    ("type", 21, "types"),
    ("semantic", 22, "semantics"),
    ("symbol", 23, "symbols"),
    ("library", 24, "libraries"),
    ("compiler", 25, "compilers"),
    ("provenance", 26, "provenance"),
    ("runtime", 27, "runtime"),
    ("pattern", 28, "patterns"),
];
pub const COMPATIBILITY_KIND: u16 = 29;
pub const COMPATIBILITY_FILE: &str = "compatibility";

const LIBRARY: &str = "zlib";
const VERSION: &str = "1.3.1";
const PLATFORM: &str = "linux-x86_64";
const COMPILER: &str = "gcc";
const COMPILER_VERSION: &str = "13.3.0";
/// What the `[[function_build]]` and `[[type_build]]` entries of this slice
/// state, apart from the optimization level.
const BUILD_KEYS: [(&str, &str); 5] = [
    ("library", LIBRARY),
    ("library_version", VERSION),
    ("platform", PLATFORM),
    ("compiler", COMPILER),
    ("compiler_version", COMPILER_VERSION),
];
const RUNTIME_CONTRACT: &str = "zlib-compress-roundtrip/1";
const RUNTIME_STDOUT: &str = "crc32=a4ec469b compressed=35 output=27";
const COMMENT_NEEDLE: &str = "GCC: (GNU) 13.3.0";

/// 1.1.0 of the identity rules excludes parameter names from function
/// declarations and picks shared prototypes independently of their order.
pub fn rulesets() -> Value {
    Value::table([
        ("schema_version", Value::str("2.0.0")),
        ("identity_ruleset_version", Value::str("1.1.0")),
        ("layout_ruleset_version", Value::str("1.0.0")),
        ("trust_policy_version", Value::str("1.0.0")),
    ])
}

const IDENTITY_RULESET: &str = "1.1.0";
const LAYOUT_RULESET: &str = "1.0.0";

/// The target that every record of the slice applies to.
pub fn target() -> Value {
    Value::table([
        ("architecture", Value::str("x86_64")),
        ("os", Value::str("linux")),
        ("binary_format", Value::str("elf")),
        ("endianness", Value::str("little")),
        ("pointer_width", Value::Int(64)),
        ("data_model", Value::str("LP64")),
        ("abi_ref", Value::str("abi:sysv-amd64")),
    ])
}

/// The applicability of a record that no build narrows.
fn base_applicability() -> Value {
    Value::table([
        ("languages", strings(["c"])),
        ("targets", Value::List(vec![target()])),
    ])
}

pub fn dataset_id(variant: &str) -> String {
    format!("phase1/zlib/1.3.1/linux-x86_64-gcc-13.3.0/{variant}")
}

/// The evidence a dataset refers to and the attestations made while sealing
/// its records.
#[derive(Debug, Default)]
pub struct Sealer {
    /// The evidence by id.
    evidence: BTreeMap<String, Value>,
    attestations: BTreeMap<String, Value>,
    base_evidence_refs: Vec<String>,
    /// The tool authority that attests, instead of the zlib builders.
    authority: Option<String>,
    /// The rulesets records are sealed under, instead of the zlib ones.
    rulesets: Option<Value>,
}

impl Sealer {
    /// A sealer over evidence that exists.
    pub fn with_evidence(records: impl IntoIterator<Item = Value>) -> Result<Self> {
        let mut sealer = Self::default();
        for record in records {
            verify_evidence(&record)?;
            sealer.insert_evidence(record)?;
        }
        Ok(sealer)
    }

    /// Attests with the registered tool authority `authority`.
    #[must_use]
    pub fn attesting_as(mut self, authority: &str) -> Self {
        self.authority = Some(authority.to_owned());
        self
    }

    /// Seals records under `rulesets`.
    #[must_use]
    pub fn sealing_under(mut self, rulesets: Value) -> Self {
        self.rulesets = Some(rulesets);
        self
    }

    fn insert_evidence(&mut self, record: Value) -> Result<String> {
        let id = text_at(&record, "id")?.to_owned();
        self.evidence.entry(id.clone()).or_insert(record);
        Ok(id)
    }

    pub(crate) fn add_evidence(&mut self, kind: &str, payload: &Value) -> Result<String> {
        let record = make_evidence(kind, payload)?;
        self.insert_evidence(record)
    }

    pub(crate) fn set_base_evidence_refs(&mut self, refs: Vec<String>) {
        self.base_evidence_refs = refs;
    }

    pub(crate) fn evidence_ids(&self) -> BTreeSet<String> {
        self.evidence.keys().cloned().collect()
    }

    pub(crate) fn attestation_ids(&self) -> BTreeSet<String> {
        self.attestations.keys().cloned().collect()
    }

    /// The attestations made so far.
    pub fn attestations(&self) -> impl Iterator<Item = &Value> {
        self.attestations.values()
    }

    /// Evidence and attestations by id, the rows of the provenance table.
    pub(crate) fn provenance_rows(&self) -> Result<Vec<Value>> {
        let mut rows = BTreeMap::new();
        for row in self.evidence.values().chain(self.attestations.values()) {
            rows.insert(text_at(row, "id")?.to_owned(), row.clone());
        }
        Ok(rows.into_values().collect())
    }

    /// The trust of a claim that nothing attests.
    pub fn empty_trust(
        validators: &Validators,
        claim_sha256: &str,
        derivation: &str,
        applicability: &Value,
    ) -> Result<Value> {
        let rulesets = rulesets();
        let claim = Value::str(claim_sha256);
        let verified = verify_attestations(
            &[],
            &Verification {
                evidence_records: &[],
                claim_sha256s: std::slice::from_ref(&claim),
                rulesets: &rulesets,
                claim_authors: None,
                authority_registry: &validators.authority,
            },
        )?;
        materialize_trust(
            &Value::table([
                ("claim_sha256", claim.clone()),
                ("origin", Value::str("source_verified")),
                ("derivation", Value::str(derivation)),
                ("applicability", applicability.clone()),
            ]),
            &verified,
            &[],
            &rulesets,
        )
    }

    /// Completes a record: references, evidence, trust and hashes. A record
    /// gets a test attestation only when [`Self::seal_checked`] is given the
    /// result of the check its kind needs (see [`Check::of`]); every other
    /// record stays unverified and blocked.
    pub fn seal(
        &mut self,
        validators: &Validators,
        record: Value,
        extra_evidence: &[String],
        derivation: Option<&str>,
    ) -> Result<Value> {
        self.seal_checked(validators, record, extra_evidence, derivation, |_| Ok(None))
    }

    /// [`Self::seal`] for a record whose kind needs a check. `run` gets the
    /// claim of the record and returns what the check showed, or nothing if it
    /// was not run. A result becomes evidence, and only a passing one is
    /// attested.
    pub fn seal_checked(
        &mut self,
        validators: &Validators,
        mut record: Value,
        extra_evidence: &[String],
        derivation: Option<&str>,
        run: impl FnOnce(&str) -> Result<Option<Executed>>,
    ) -> Result<Value> {
        normalize_references(&mut record)?;
        let refs: BTreeSet<&String> = self
            .base_evidence_refs
            .iter()
            .chain(extra_evidence)
            .collect();
        let refs: Vec<String> = refs.into_iter().cloned().collect();
        record
            .as_map_mut()?
            .insert("evidence_refs".to_owned(), strings(&refs));
        // Only the cited evidence, so that sealing a dataset is not quadratic.
        let mut cited: Vec<Value> = refs
            .iter()
            .filter_map(|id| self.evidence.get(id))
            .cloned()
            .collect();
        let (origin, derived) = verify_record_provenance(&record, &cited)?;
        if origin != "source_verified" {
            return Err(invalid(format!(
                "record origin must be source_verified, got {origin}"
            )));
        }
        if let Some(supplied) = derivation.filter(|supplied| *supplied != derived) {
            return Err(invalid(format!(
                "supplied derivation {} does not match derived {}",
                repr_str(supplied),
                repr_str(derived)
            )));
        }
        let rulesets = self.rulesets.clone().unwrap_or_else(rulesets);
        let claim_sha = compute_claim_sha256(&record)?;
        let applicability = subscript(&record, "applicability")?.clone();
        let domain = text_at(&record, "domain")?;
        let mut active = Vec::new();
        let mut attested_refs = refs.clone();
        let attest = match Check::of(domain, text_at(&record, "record_kind")?) {
            None => false,
            Some(check) => match run(&claim_sha)? {
                None => false,
                Some(executed) => {
                    let subject = text_at(&record, "entity_id")?;
                    let payload = executed.payload(check, &claim_sha, subject);
                    let id = self.add_evidence(checks::EVIDENCE_KIND, &payload)?;
                    if let Some(evidence) = self.evidence.get(&id) {
                        cited.push(evidence.clone());
                    }
                    attested_refs.push(id);
                    attested_refs.sort();
                    executed.passed
                }
            },
        };
        if attest {
            let authority = match &self.authority {
                Some(authority) => authority.as_str(),
                None if domain == "runtime" => "fkb-zlib-runtime-fixture",
                None => "fkb-zlib-builder",
            };
            let author = Value::table([
                ("authority_id", Value::str(authority)),
                ("name", Value::str(authority)),
                ("kind", Value::str("tool")),
                ("independent", Value::Bool(true)),
            ]);
            let attestation = make_attestation(
                "test",
                &claim_sha,
                &rulesets,
                &applicability,
                &Approval::new(&author, &attested_refs),
            )?;
            self.attestations
                .insert(text_at(&attestation, "id")?.to_owned(), attestation.clone());
            active.push(attestation);
        }
        let claim = Value::str(claim_sha.as_str());
        let verified = verify_attestations(
            &active,
            &Verification {
                evidence_records: &cited,
                claim_sha256s: std::slice::from_ref(&claim),
                rulesets: &rulesets,
                claim_authors: None,
                authority_registry: &validators.authority,
            },
        )?;
        let trust = materialize_trust(
            &Value::table([
                ("claim_sha256", claim.clone()),
                ("origin", Value::str(origin)),
                ("derivation", Value::str(derived)),
                ("applicability", applicability),
            ]),
            &verified,
            &[],
            &rulesets,
        )?;
        let mut attested = BTreeSet::new();
        for scope in trust.items_of("scopes")? {
            for reference in scope.items_of("attestation_refs")? {
                attested.insert(reference.as_str()?.to_owned());
            }
        }
        let fields = record.as_map_mut()?;
        fields.insert("trust".to_owned(), trust);
        fields.insert("attestation_refs".to_owned(), strings(&attested));
        fields.insert("claim_sha256".to_owned(), claim);
        let record_sha = compute_record_sha256(&record)?;
        record
            .as_map_mut()?
            .insert("record_sha256".to_owned(), Value::Str(record_sha));
        validators.rules.validate_record(&record)?;
        Ok(record)
    }
}

/// Which references the envelope of a record carries.
#[derive(Debug, Clone, Copy, Default)]
struct Refs<'a> {
    library: bool,
    build: Option<&'a str>,
    legacy: Option<&'a str>,
}

const LIBRARY_ONLY: Refs<'static> = Refs {
    library: true,
    build: None,
    legacy: None,
};

struct Sources {
    root: PathBuf,
    catalog: Value,
}

impl Sources {
    fn rows(&self, relative: &str) -> Result<Vec<Value>> {
        let text = read_text(&self.root.join(relative))?;
        split_lines(&text)
            .into_iter()
            .filter(|line| !line.is_empty())
            .map(crate::json::parse)
            .collect()
    }

    fn json(&self, relative: &str) -> Result<(Vec<u8>, Value)> {
        let data = read_bytes(&self.root.join(relative))?;
        let value = crate::json::parse(crate::text::decode(&data)?)?;
        Ok((data, value))
    }

    /// The entries of `table` that have the string stated under every key.
    fn matching(&self, table: &str, keys: &[(&str, &str)]) -> Result<Vec<Value>> {
        let mut found = self.catalog.items_of(table)?;
        found.retain(|entry| {
            keys.iter().all(|(key, value)| {
                let stated = entry.entry(key).ok().flatten();
                stated.and_then(|stated| stated.as_str().ok()) == Some(*value)
            })
        });
        Ok(found)
    }

    /// The one `[[function_build]]` or `[[type_build]]` of this slice at an
    /// optimization level.
    fn build_of(&self, table: &str, variant: &str) -> Result<Value> {
        let mut keys = BUILD_KEYS.to_vec();
        keys.push(("optimization", variant));
        self.only(table, &keys)
    }

    /// The entry that [`Self::matching`] finds; it must be exactly one.
    fn only(&self, table: &str, keys: &[(&str, &str)]) -> Result<Value> {
        <[Value; 1]>::try_from(self.matching(table, keys)?)
            .map(|[entry]| entry)
            .map_err(|found| {
                let keys: Vec<String> = keys
                    .iter()
                    .map(|(key, value)| format!("{key} = {}", repr_str(value)))
                    .collect();
                invalid(format!(
                    "sources.toml has {} [[{table}]] entries with {}, not one",
                    found.len(),
                    keys.join(", ")
                ))
            })
    }
}

/// The catalog entries one optimization variant is built from.
struct Inputs {
    source: Value,
    function_build: Value,
    type_build: Value,
    semantic_build: Value,
}

impl Inputs {
    fn select(sources: &Sources, variant: &str) -> Result<Self> {
        let function_build = sources.build_of("function_build", variant)?;
        let type_build = sources.build_of("type_build", variant)?;
        let function_dataset = text_at(&function_build, "id")?;
        let source = text_at(&function_build, "source")?;
        if text_at(&type_build, "function_dataset")? != function_dataset
            || text_at(&type_build, "source")? != source
        {
            return Err(invalid(format!(
                "{} is not a type build of {function_dataset}",
                text_at(&type_build, "id")?
            )));
        }
        let source = sources.only("source", &[("id", source)])?;
        let semantic_build = sources.only(
            "semantic_build",
            &[("library", LIBRARY), ("library_version", VERSION)],
        )?;
        for (datasets, build) in [
            ("function_datasets", &function_build),
            ("type_datasets", &type_build),
        ] {
            let id = subscript(build, "id")?;
            if !semantic_build.items_of(datasets)?.contains(id) {
                return Err(invalid(format!(
                    "{} does not cover {}",
                    text_at(&semantic_build, "id")?,
                    id.as_str()?
                )));
            }
        }
        Ok(Self {
            source,
            function_build,
            type_build,
            semantic_build,
        })
    }
}

/// The pinned source and the function build of one variant of this slice.
pub(crate) fn pinned_build(root: &Path, variant: &str) -> Result<(Value, Value)> {
    let sources = Sources {
        root: root.to_path_buf(),
        catalog: crate::matrix::read_catalog(root)?,
    };
    let inputs = Inputs::select(&sources, variant)?;
    Ok((inputs.source, inputs.function_build))
}

/// The pinned type build of one variant of this slice.
pub(crate) fn pinned_type_build(root: &Path, variant: &str) -> Result<Value> {
    let sources = Sources {
        root: root.to_path_buf(),
        catalog: crate::matrix::read_catalog(root)?,
    };
    Ok(Inputs::select(&sources, variant)?.type_build)
}

/// A domain, its table kind, its file name and its rows.
type DomainRows = (&'static str, u16, &'static str, Vec<Value>);

struct Builder<'a> {
    validators: &'a Validators,
    sources: Sources,
    variant: String,
    dataset_id: String,
    source: Value,
    function_build: Value,
    function_rows: Vec<Value>,
    type_rows: Vec<Value>,
    semantic_rows: Vec<Value>,
    prototypes: BTreeMap<String, Prototype>,
    library_id: String,
    compiler_id: String,
    build_id: String,
    flags: Value,
    /// The results of the function self-identification check, with the digest
    /// of their file; none leaves every implementation unverified.
    identifications: Option<(Value, String)>,
    /// The results of the type layout probe check, with the digest of their
    /// file; none leaves every layout unverified.
    layout_probes: Option<(Value, String)>,
    /// Whether to run deterministic metadata and cross-domain checks on
    /// compiler, library, symbol, function definition/instance and structural
    /// type records. Disabled for `build_zlib_without_results`.
    verify_metadata: bool,
    sealer: Sealer,
    records: BTreeMap<&'static str, Vec<Value>>,
    legacy_aliases: BTreeMap<String, String>,
}

/// The signature of a function, the same for every variant.
struct Prototype {
    /// `(name, canonical type)`.
    parameters: Vec<(Value, Value)>,
    return_type: Value,
    variadic: bool,
}

/// Signatures by v1 function id. Identity ignores parameter names; the names
/// shown are chosen from the sorted set of the spellings seen. Using one
/// variant's prototypes would make declarations drift where another build
/// drops a prototype.
fn shared_prototypes(sources: &Sources) -> Result<BTreeMap<String, Prototype>> {
    type Identity = (Vec<Value>, Value, bool);
    type Variants = BTreeMap<String, Vec<(Value, Value)>>;
    type Identities = BTreeMap<String, (Identity, Variants)>;
    let mut signatures: BTreeMap<String, Identities> = BTreeMap::new();
    for variant in VARIANTS {
        let spec = sources.build_of("type_build", variant)?;
        for row in sources.rows(text_at(&spec, "jsonl")?)? {
            if *subscript(&row, "kind")? != Value::str("prototype") {
                continue;
            }
            let mut display = Vec::new();
            for parameter in row.items_of("parameters")? {
                let name = parameter.entry("name")?.cloned();
                display.push((
                    name.unwrap_or_else(|| Value::str("")),
                    subscript(&parameter, "canonical_type")?.clone(),
                ));
            }
            let types: Vec<Value> = display.iter().map(|(_, ty)| ty.clone()).collect();
            let return_type = row.get("return_type_canonical")?;
            let return_type = if return_type.truthy() {
                return_type.clone()
            } else {
                Value::str("unknown")
            };
            let variadic = row.entry("variadic")?.is_some_and(Value::truthy);
            let identity_key = canonical_json(&Value::List(vec![
                Value::List(types.clone()),
                return_type.clone(),
                Value::Bool(variadic),
            ]))?;
            let display_key = canonical_json(&Value::List(
                display
                    .iter()
                    .map(|(name, ty)| Value::List(vec![name.clone(), ty.clone()]))
                    .collect(),
            ))?;
            for function_id in row.items_of("associated_function_ids")? {
                signatures
                    .entry(function_id.as_str()?.to_owned())
                    .or_default()
                    .entry(identity_key.clone())
                    .or_insert_with(|| {
                        let identity = (types.clone(), return_type.clone(), variadic);
                        (identity, Variants::new())
                    })
                    .1
                    .insert(display_key.clone(), display.clone());
            }
        }
    }
    let mut result = BTreeMap::new();
    for (function_id, by_identity) in signatures {
        if by_identity.len() != 1 {
            let shown: Vec<String> = by_identity
                .values()
                .map(|((types, return_type, variadic), _)| {
                    let types: Vec<&Value> = types.iter().collect();
                    format!(
                        "({}, {}, {})",
                        repr_tuple(&types),
                        return_type.repr(),
                        Value::Bool(*variadic)
                    )
                })
                .collect();
            return Err(invalid(format!(
                "inconsistent prototype types across variants for {function_id}: [{}]",
                shown.join(", ")
            )));
        }
        for ((_, return_type, variadic), variants) in by_identity.into_values() {
            // The smallest spelling in canonical form.
            if let Some(parameters) = variants.into_values().next() {
                result.insert(
                    function_id.clone(),
                    Prototype {
                        parameters,
                        return_type,
                        variadic,
                    },
                );
            }
        }
    }
    Ok(result)
}

/// The names of the functions of a captured program whose code starts with
/// `prefix` (hexadecimal).
fn functions_starting_with(program: &Value, prefix: &str) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for function in program.items_of("function_starts")? {
        if text_at(&function, "bytes_hex")?.starts_with(prefix) {
            names.push(text_at(&function, "name")?.to_owned());
        }
    }
    Ok(names)
}

fn satisfies_contract(exit_code: &Value, stdout: &Value) -> Result<bool> {
    Ok(*exit_code == Value::Int(0) && stdout.as_str()?.trim_matches(is_space) == RUNTIME_STDOUT)
}

/// The self-identification result of the implementation `id`, if the results
/// hold one of the claim it has now.
fn identified(
    identifications: Option<&(Value, String)>,
    id: &str,
    claim_sha256: &str,
) -> Result<Option<Executed>> {
    let Some((results, sha256)) = identifications else {
        return Ok(None);
    };
    let Some(entry) = subscript(results, "implementations")?.entry(id)? else {
        return Ok(None);
    };
    if text_at(entry, "claim_sha256")? != claim_sha256 {
        return Ok(None);
    }
    Ok(Some(Executed {
        passed: text_at(entry, "result")? == "pass",
        inputs: vec![(self_identification::PATH.to_owned(), sha256.clone())],
        detail: Value::table([("found", subscript(entry, "found")?.clone())]),
    }))
}

fn hex_bytes(text: &str) -> Result<Vec<u8>> {
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    digits
        .chunks(2)
        .map(|pair| {
            std::str::from_utf8(pair)
                .ok()
                .filter(|pair| pair.len() == 2)
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                .ok_or_else(|| invalid("non-hexadecimal number found in fromhex() arg"))
        })
        .collect()
}

fn list_at(value: &Value, key: &str) -> Result<Value> {
    Ok(Value::List(subscript(value, key)?.items()?))
}

fn list_or_empty(value: &Value, key: &str) -> Result<Value> {
    Ok(value
        .entry(key)?
        .cloned()
        .unwrap_or_else(|| Value::List(Vec::new())))
}

#[derive(Default)]
struct Definition {
    qualified_name: String,
    symbol_refs: BTreeSet<String>,
    instance_refs: BTreeSet<String>,
    params: Value,
    return_type: Value,
    scope: Value,
}

struct Instance {
    definition_ref: String,
    symbol_refs: BTreeSet<String>,
}

struct Symbol {
    name: String,
    linkage_scope: &'static str,
    definition_refs: BTreeSet<String>,
    instance_refs: BTreeSet<String>,
}

struct Structural {
    kind: Value,
    qualified_name: Value,
    structural_sha256: Value,
    associated_instance_refs: BTreeSet<String>,
    source: Value,
}

/// v2 ids by the v1 id of a function.
#[derive(Default)]
struct FunctionIds {
    instance: BTreeMap<String, String>,
    symbol: BTreeMap<String, String>,
}

fn sorted_by<'a>(rows: &'a [Value], key: &str) -> Result<Vec<(&'a str, &'a Value)>> {
    let mut sorted = rows
        .iter()
        .map(|row| Ok((text_at(row, key)?, row)))
        .collect::<Result<Vec<_>>>()?;
    sorted.sort_by_key(|(id, _)| *id);
    Ok(sorted)
}

fn mapped<'a>(ids: &[Value], map: &'a BTreeMap<String, String>) -> BTreeSet<&'a String> {
    ids.iter()
        .filter_map(|id| id.as_str().ok().and_then(|id| map.get(id)))
        .collect()
}

impl<'a> Builder<'a> {
    fn new(validators: &'a Validators, root: &Path, variant: &str) -> Result<Self> {
        if !VARIANTS.contains(&variant) {
            return Err(invalid(format!(
                "unsupported optimization variant {}",
                repr_str(variant)
            )));
        }
        let sources = Sources {
            root: root.to_path_buf(),
            catalog: crate::matrix::read_catalog(root)?,
        };
        let Inputs {
            source,
            function_build,
            type_build,
            semantic_build,
        } = Inputs::select(&sources, variant)?;
        let function_rows = sources.rows(text_at(&function_build, "jsonl")?)?;
        let type_rows = sources.rows(text_at(&type_build, "jsonl")?)?;
        let semantic_rows = sources.rows(&format!(
            "{}/semantics.jsonl",
            text_at(&semantic_build, "out_dir")?
        ))?;
        let prototypes = shared_prototypes(&sources)?;

        let compiler_id = identity::compiler_id(
            COMPILER,
            &Value::table([
                ("version", Value::str(COMPILER_VERSION)),
                ("vendor", Value::str("gnu")),
                ("target", Value::str("x86_64-linux-gnu")),
            ]),
        )?;
        let flags = list_at(&function_build, "flags")?;
        let build_id = identity::build_id(
            LIBRARY,
            VERSION,
            &Value::table([
                ("compiler_ref", Value::str(compiler_id.as_str())),
                ("flags", flags.clone()),
                ("optimization", Value::str(variant)),
                ("target", target()),
                ("abi", Value::str("sysv")),
                (
                    "source_archive_sha256",
                    subscript(&source, "archive_sha256")?.clone(),
                ),
                (
                    "toolchain_image",
                    subscript(&function_build, "toolchain_image")?.clone(),
                ),
                ("build_role", Value::str("library")),
            ]),
        )?;
        let mut builder = Self {
            validators,
            sources,
            variant: variant.to_owned(),
            dataset_id: dataset_id(variant),
            source,
            function_build,
            function_rows,
            type_rows,
            semantic_rows,
            prototypes,
            library_id: format!("library:native:{LIBRARY}:{VERSION}"),
            compiler_id,
            build_id,
            flags,
            identifications: None,
            layout_probes: None,
            verify_metadata: true,
            sealer: Sealer::default(),
            records: DOMAIN_TABLES
                .iter()
                .filter(|(domain, ..)| *domain != "provenance")
                .map(|(domain, ..)| (*domain, Vec::new()))
                .collect(),
            legacy_aliases: BTreeMap::new(),
        };
        builder.add_base_evidence()?;
        Ok(builder)
    }

    fn add_base_evidence(&mut self) -> Result<()> {
        let pick = |from: &Value, keys: &[&str]| -> Result<Value> {
            let mut picked = Map::new();
            for key in keys {
                picked.insert((*key).to_owned(), subscript(from, key)?.clone());
            }
            Ok(Value::Dict(picked))
        };
        let source = pick(
            &self.source,
            &[
                "id",
                "repository",
                "commit",
                "archive_sha256",
                "archive_bytes",
            ],
        )?;
        let toolchain = Value::table([
            (
                "image",
                subscript(&self.function_build, "toolchain_image")?.clone(),
            ),
            (
                "platform",
                subscript(
                    subscript(&self.sources.catalog, "toolchain")?,
                    "function_toolchain_platform",
                )?
                .clone(),
            ),
            ("compiler", Value::str(COMPILER)),
            ("compiler_version", Value::str(COMPILER_VERSION)),
        ]);
        let license = read_bytes(&self.sources.root.join("licenses/zlib.LICENSE"))?;
        let license = Value::table([
            ("spdx", Value::str("Zlib")),
            ("text_file", Value::str("licenses/zlib.LICENSE")),
            ("sha256", Value::Str(sha256_hex(&license))),
        ]);
        let mut ids = BTreeSet::new();
        for (kind, payload) in [
            ("source-archive", source),
            ("toolchain", toolchain),
            ("license", license),
        ] {
            ids.insert(self.sealer.add_evidence(kind, &payload)?);
        }
        self.sealer.base_evidence_refs = ids.into_iter().collect();
        Ok(())
    }

    fn envelope(
        &self,
        domain: &str,
        record_kind: &str,
        entity_id: &str,
        refs: Refs<'_>,
        payload: Value,
    ) -> Value {
        let mut applicability = base_applicability();
        if let (Some(build), Value::Dict(fields)) = (refs.build, &mut applicability) {
            fields.insert("build_refs".to_owned(), strings([build]));
        }
        let mut record = Value::table([
            ("schema", Value::Str(format!("fission-kb/{domain}/2"))),
            ("domain", Value::str(domain)),
            ("record_kind", Value::str(record_kind)),
            ("entity_id", Value::str(entity_id)),
            ("record_id", Value::str(entity_id)),
            ("dataset_id", Value::str(self.dataset_id.as_str())),
            ("language", Value::str("c")),
            ("applicability", applicability),
            ("payload", payload),
        ]);
        if let Value::Dict(fields) = &mut record {
            if refs.library {
                let library = Value::str(self.library_id.as_str());
                fields.insert("library_ref".to_owned(), library);
            }
            if let Some(legacy) = refs.legacy {
                fields.insert("legacy_ids".to_owned(), strings([legacy]));
            }
        }
        record
    }

    /// Reads the committed results of the self-identification check, if there
    /// are any. The lookups run against every build, so results that do not
    /// cover the FunctionDB dataset of each are refused.
    fn load_identifications(&mut self) -> Result<()> {
        if !self.sources.root.join(self_identification::PATH).exists() {
            return Ok(());
        }
        let (bytes, results) = self.sources.json(self_identification::PATH)?;
        require_files(&self.sources.root, &results)?;
        let check =
            *subscript(&results, "check")? == Value::str(Check::FunctionSelfIdentification.name());
        let inputs = results.items_of("inputs")?;
        for variant in VARIANTS {
            let mut keys = BUILD_KEYS.to_vec();
            keys.push(("optimization", variant));
            let build = self.sources.only("function_build", &keys)?;
            let dataset = subscript(&build, "jsonl")?;
            let covered = inputs
                .iter()
                .any(|input| input.entry("path").ok().flatten() == Some(dataset));
            if !check || !covered {
                return Err(invalid(format!(
                    "{} does not hold the self-identification results of {}",
                    self_identification::PATH,
                    dataset.as_str()?
                )));
            }
        }
        self.identifications = Some((results, sha256_hex(&bytes)));
        Ok(())
    }

    /// Reads the committed results of the type layout probe check, if there
    /// are any. The probes run on the type dataset of every build, so results
    /// that do not cover each of them are refused.
    fn load_layout_probes(&mut self) -> Result<()> {
        if !self.sources.root.join(layout_probe::PATH).exists() {
            return Ok(());
        }
        let (bytes, results) = self.sources.json(layout_probe::PATH)?;
        require_files(&self.sources.root, &results)?;
        let check = *subscript(&results, "check")? == Value::str(Check::TypeLayoutProbe.name());
        let inputs = results.items_of("inputs")?;
        for variant in VARIANTS {
            let build = self.sources.build_of("type_build", variant)?;
            let dataset = subscript(&build, "jsonl")?;
            let covered = inputs
                .iter()
                .any(|input| input.entry("path").ok().flatten() == Some(dataset));
            if !check || !covered {
                return Err(invalid(format!(
                    "{} does not hold the layout probes of {}",
                    layout_probe::PATH,
                    dataset.as_str()?
                )));
            }
        }
        self.layout_probes = Some((results, sha256_hex(&bytes)));
        Ok(())
    }

    /// Reads the SHA-256 of a repository-relative input file.
    fn input_ref(&self, rel: &str) -> Result<(String, String)> {
        let bytes = read_bytes(&self.sources.root.join(rel))?;
        Ok((rel.to_owned(), sha256_hex(&bytes)))
    }

    /// Checks a symbol record against the extracted v1 function dataset.
    fn check_symbol(&self, symbol: &Symbol) -> Result<Option<Executed>> {
        if !self.verify_metadata {
            return Ok(None);
        }
        let fn_jsonl = text_at(&self.function_build, "jsonl")?;
        let matched = self.function_rows.iter().any(|row| {
            let ok_name = text_at(row, "symbol").ok() == Some(symbol.name.as_str());
            let ok_scope = row
                .get("binding")
                .ok()
                .and_then(|b| b.as_str().ok())
                .is_some_and(|b| {
                    let scope = if b == "local" { "local" } else { "exported" };
                    scope == symbol.linkage_scope
                });
            ok_name && ok_scope
        });
        Ok(Some(Executed {
            passed: matched
                && !symbol.definition_refs.is_empty()
                && !symbol.instance_refs.is_empty(),
            inputs: vec![self.input_ref(fn_jsonl)?],
            detail: Value::table([
                ("canonical_name", Value::str(symbol.name.as_str())),
                ("linkage_scope", Value::str(symbol.linkage_scope)),
            ]),
        }))
    }

    /// Checks a function definition against the extracted v1 function and
    /// prototype datasets.
    fn check_definition(&self, definition: &Definition) -> Result<Option<Executed>> {
        if !self.verify_metadata {
            return Ok(None);
        }
        let fn_jsonl = text_at(&self.function_build, "jsonl")?;
        let type_build = self.sources.build_of("type_build", &self.variant)?;
        let type_jsonl = text_at(&type_build, "jsonl")?;
        let matched = self
            .function_rows
            .iter()
            .any(|row| text_at(row, "symbol").ok() == Some(definition.qualified_name.as_str()));
        Ok(Some(Executed {
            passed: matched
                && !definition.symbol_refs.is_empty()
                && !definition.instance_refs.is_empty(),
            inputs: vec![self.input_ref(fn_jsonl)?, self.input_ref(type_jsonl)?],
            detail: Value::table([(
                "qualified_name",
                Value::str(definition.qualified_name.as_str()),
            )]),
        }))
    }

    /// Checks a function instance against the extracted v1 function dataset.
    fn check_instance(
        &self,
        instance: &Instance,
        definitions: &BTreeMap<String, Definition>,
    ) -> Result<Option<Executed>> {
        if !self.verify_metadata {
            return Ok(None);
        }
        let fn_jsonl = text_at(&self.function_build, "jsonl")?;
        let matched =
            definitions.contains_key(&instance.definition_ref) && !instance.symbol_refs.is_empty();
        Ok(Some(Executed {
            passed: matched,
            inputs: vec![self.input_ref(fn_jsonl)?],
            detail: Value::table([(
                "definition_ref",
                Value::str(instance.definition_ref.as_str()),
            )]),
        }))
    }

    /// Checks a structural type record against the v1 type dataset and its
    /// layout probe results.
    fn check_structural_type(
        &self,
        info: &Structural,
        layout_ids: &[String],
    ) -> Result<Option<Executed>> {
        if !self.verify_metadata {
            return Ok(None);
        }
        let Some((probes, probes_sha)) = &self.layout_probes else {
            return Ok(None);
        };
        let type_build = self.sources.build_of("type_build", &self.variant)?;
        let type_jsonl = text_at(&type_build, "jsonl")?;
        let results = subscript(probes, "layouts")?;
        let layout_passed = !layout_ids.is_empty()
            && layout_ids.iter().all(|id| {
                results
                    .entry(id)
                    .ok()
                    .flatten()
                    .and_then(|entry| entry.entry("result").ok().flatten())
                    .is_some_and(|res| *res == Value::str("pass"))
            });
        let matched = self.type_rows.iter().any(|row| {
            row.get("kind").ok() == Some(&info.kind)
                && row.get("qualified_name").ok() == Some(&info.qualified_name)
                && row.get("structural_sha256").ok() == Some(&info.structural_sha256)
        });
        Ok(Some(Executed {
            passed: matched && layout_passed,
            inputs: vec![
                self.input_ref(type_jsonl)?,
                (layout_probe::PATH.to_owned(), probes_sha.clone()),
            ],
            detail: Value::table([
                ("qualified_name", info.qualified_name.clone()),
                ("layout_count", Value::Int(layout_ids.len() as i128)),
            ]),
        }))
    }

    /// Whether every row of the extracted function dataset states the compiler,
    /// the optimization and the flags that this slice records for its build.
    fn rows_state_the_build(&self) -> bool {
        let stated = Value::table([
            ("compiler", Value::str(COMPILER)),
            ("compiler_version", Value::str(COMPILER_VERSION)),
            ("flags", self.flags.clone()),
            ("optimization", Value::str(self.variant.as_str())),
        ]);
        self.rows_state("build", &stated)
    }

    /// Whether every row of the extracted function dataset states `wanted`
    /// below `key`. A dataset without rows states nothing.
    fn rows_state(&self, key: &str, wanted: &Value) -> bool {
        !self.function_rows.is_empty()
            && self
                .function_rows
                .iter()
                .all(|row| row.get(key).ok() == Some(wanted))
    }

    /// Checks the library package record against pinned source and license
    /// catalogs and the committed license text.
    fn check_library(&self, library: &Value) -> Result<Option<Executed>> {
        if !self.verify_metadata {
            return Ok(None);
        }
        let licenses = crate::text::load_toml(&self.sources.root.join("catalog/licenses.toml"))?;
        let spdx = text_at(library, "license")?;
        let license_ok = licenses.items_of("license")?.iter().any(|entry| {
            entry.get("id").ok().and_then(|v| v.as_str().ok()) == Some(spdx)
                && entry.get("status").ok().and_then(|v| v.as_str().ok()) == Some("verified")
                && entry.get("text").ok().and_then(|v| v.as_str().ok())
                    == Some("licenses/zlib.LICENSE")
        });
        let source_ok = library.get("name")? == &Value::str(LIBRARY)
            && library.get("version")? == &Value::str(VERSION)
            && library.get("upstream")? == subscript(&self.source, "repository")?
            && library.get("source_commit")? == subscript(&self.source, "commit")?;
        let extracted_ok = self.rows_state(
            "library",
            &Value::table([
                ("license", Value::str(spdx)),
                ("name", Value::str(LIBRARY)),
                ("version", Value::str(VERSION)),
            ]),
        );
        Ok(Some(Executed {
            passed: license_ok && source_ok && extracted_ok,
            inputs: vec![
                self.input_ref(text_at(&self.function_build, "jsonl")?)?,
                self.input_ref("licenses/zlib.LICENSE")?,
            ],
            detail: Value::table([
                ("name", library.get("name")?.clone()),
                ("version", library.get("version")?.clone()),
                ("license", Value::str(spdx)),
            ]),
        }))
    }

    /// Checks a compiler descriptor against pinned toolchains and against what
    /// the extracted dataset says built it.
    ///
    /// The shared catalogs are compared, not named as inputs: a digest of a
    /// whole catalog would tie the dataset to the entries of every other library
    /// and toolchain. What is compared is in the record, which the claim hash
    /// binds.
    fn check_compiler(&self) -> Result<Option<Executed>> {
        if !self.verify_metadata {
            return Ok(None);
        }
        let pins = Pins::load(&self.sources.root)?;
        let toolchain = pins.toolchain(&format!("{COMPILER}-{COMPILER_VERSION}"))?;
        let platform = text_at(
            subscript(&self.sources.catalog, "toolchain")?,
            "function_toolchain_platform",
        )?;
        let matched = toolchain.image.as_deref()
            == Some(text_at(&self.function_build, "toolchain_image")?)
            && pins.manifest_image(toolchain, platform).is_some()
            && toolchain.family == COMPILER
            && toolchain.version == COMPILER_VERSION
            && self.rows_state_the_build();
        Ok(Some(Executed {
            passed: matched,
            inputs: vec![self.input_ref(text_at(&self.function_build, "jsonl")?)?],
            detail: Value::table([
                ("family", Value::str(COMPILER)),
                ("version", Value::str(COMPILER_VERSION)),
            ]),
        }))
    }

    /// Checks a build record against pinned catalogs (or its raw observation
    /// capture for runtime-fixture builds).
    fn check_build(
        &self,
        build: &Value,
        raw_input: Option<(&str, &str)>,
    ) -> Result<Option<Executed>> {
        if !self.verify_metadata {
            return Ok(None);
        }
        let matched = build.get("compiler_ref")? == &Value::str(self.compiler_id.as_str())
            && build.get("optimization")? == &Value::str(self.variant.as_str())
            && build.get("toolchain_image")? == subscript(&self.function_build, "toolchain_image")?
            && build.get("source_archive_sha256")? == subscript(&self.source, "archive_sha256")?
            && self.rows_state_the_build();
        let mut inputs = vec![self.input_ref(text_at(&self.function_build, "jsonl")?)?];
        if let Some((path, sha)) = raw_input {
            inputs.push((path.to_owned(), sha.to_owned()));
        }
        Ok(Some(Executed {
            passed: matched,
            inputs,
            detail: Value::table([
                ("optimization", Value::str(self.variant.as_str())),
                ("build_role", build.get("build_role")?.clone()),
            ]),
        }))
    }

    /// Seals a record and adds it to its domain.
    #[allow(clippy::too_many_arguments)]
    fn add(
        &mut self,
        domain: &'static str,
        record_kind: &str,
        entity_id: &str,
        refs: Refs<'_>,
        payload: Value,
        extra_evidence: &[String],
        derivation: Option<&str>,
    ) -> Result<()> {
        let record = self.envelope(domain, record_kind, entity_id, refs, payload);
        let record = self
            .sealer
            .seal(self.validators, record, extra_evidence, derivation)?;
        self.records.entry(domain).or_default().push(record);
        Ok(())
    }

    /// [`Self::add`] for a record whose check ran on the captures of `inputs`.
    #[allow(clippy::too_many_arguments)]
    fn add_checked(
        &mut self,
        domain: &'static str,
        record_kind: &str,
        entity_id: &str,
        refs: Refs<'_>,
        payload: Value,
        extra_evidence: &[String],
        derivation: Option<&str>,
        executed: Option<Executed>,
    ) -> Result<()> {
        let record = self.envelope(domain, record_kind, entity_id, refs, payload);
        let record = self.sealer.seal_checked(
            self.validators,
            record,
            extra_evidence,
            derivation,
            |_| Ok(executed),
        )?;
        self.records.entry(domain).or_default().push(record);
        Ok(())
    }

    fn build_symbols_and_functions(&mut self) -> Result<FunctionIds> {
        let mut definitions: BTreeMap<String, Definition> = BTreeMap::new();
        let mut instances: BTreeMap<String, Instance> = BTreeMap::new();
        let mut symbols: BTreeMap<String, Symbol> = BTreeMap::new();
        let mut implementations = Vec::new();
        let mut ids = FunctionIds::default();

        let rows = std::mem::take(&mut self.function_rows);
        for (function_id, row) in sorted_by(&rows, "function_id")? {
            let name = text_at(row, "symbol")?;
            let object = text_at(row, "object")?;
            let binding = subscript(row, "binding")?;
            let local = *binding == Value::str("local");
            let linkage_scope = if local { "local" } else { "exported" };
            let scope = if local {
                Value::table([
                    ("library", Value::str(LIBRARY)),
                    ("module", Value::str("object")),
                    ("object", Value::str(object)),
                    (
                        "source",
                        subscript(subscript(row, "source")?, "file")?.clone(),
                    ),
                ])
            } else {
                Value::table([
                    ("library", Value::str(LIBRARY)),
                    ("module", Value::str("external")),
                ])
            };
            let mut params = Vec::new();
            let mut identity_params = Vec::new();
            let mut return_type = Value::str("unknown");
            let mut variadic = false;
            if let Some(prototype) = self.prototypes.get(function_id) {
                for (parameter, ty) in &prototype.parameters {
                    params.push(Value::table([
                        ("name", parameter.clone()),
                        ("type", ty.clone()),
                    ]));
                    // Names are display metadata: renaming a parameter does
                    // not change what the function is.
                    identity_params.push(Value::table([("type", ty.clone())]));
                }
                return_type = prototype.return_type.clone();
                variadic = prototype.variadic;
            }
            let declaration = Value::table([
                ("kind", Value::str("function")),
                ("scope", scope.clone()),
                ("name", Value::str(name)),
                ("params", Value::List(identity_params)),
                ("return_type", return_type.clone()),
                ("variadic", Value::Bool(variadic)),
                ("generic_params", Value::List(Vec::new())),
                ("qualifiers", Value::List(Vec::new())),
                ("attributes", Value::List(Vec::new())),
            ]);
            let fndef = identity::fndef_id(LIBRARY, VERSION, "c", IDENTITY_RULESET, &declaration)?;
            let fninst =
                identity::fninst_id(LIBRARY, VERSION, "c", &fndef, &Value::List(Vec::new()))?;
            let symbol = identity::symbol_id(
                LIBRARY,
                VERSION,
                "c-plain",
                SymbolName {
                    canonical_name: name,
                    linkage_scope,
                    tu_scope: local.then_some(object),
                    enclosing_scope: None,
                },
            )?;
            ids.instance.insert(function_id.to_owned(), fninst.clone());
            ids.symbol.insert(function_id.to_owned(), symbol.clone());
            let definition = definitions
                .entry(fndef.clone())
                .or_insert_with(|| Definition {
                    qualified_name: name.to_owned(),
                    params: Value::List(params),
                    return_type,
                    scope,
                    ..Definition::default()
                });
            definition.symbol_refs.insert(symbol.clone());
            definition.instance_refs.insert(fninst.clone());
            instances
                .entry(fninst.clone())
                .or_insert_with(|| Instance {
                    definition_ref: fndef.clone(),
                    symbol_refs: BTreeSet::new(),
                })
                .symbol_refs
                .insert(symbol.clone());
            let entry = symbols.entry(symbol.clone()).or_insert_with(|| Symbol {
                name: name.to_owned(),
                linkage_scope,
                definition_refs: BTreeSet::new(),
                instance_refs: BTreeSet::new(),
            });
            entry.definition_refs.insert(fndef);
            entry.instance_refs.insert(fninst.clone());

            let code_sha256 = subscript(row, "code_sha256")?;
            let normalized = subscript(row, "normalized_code_sha256")?;
            let discriminator = Value::table([
                ("object", Value::str(object)),
                ("section", Value::str(".text")),
                ("symbol", Value::str(name)),
                ("binding", binding.clone()),
                ("occurrence", Value::Int(0)),
                ("code_sha256", code_sha256.clone()),
                ("normalized_code_sha256", normalized.clone()),
            ]);
            let implementation = identity::fnimpl_id(
                LIBRARY,
                VERSION,
                "c",
                &fninst,
                &self.build_id,
                &discriminator,
            )?;
            self.legacy_aliases
                .insert(function_id.to_owned(), implementation.clone());
            let mut payload = Value::table([
                ("instance_ref", Value::Str(fninst)),
                ("symbol_ref", Value::Str(symbol)),
                ("object", Value::str(object)),
                ("binding", binding.clone()),
                ("code_sha256", code_sha256.clone()),
                ("normalized_code_sha256", normalized.clone()),
            ]);
            if let Value::Dict(fields) = &mut payload {
                for field in [
                    "address",
                    "size",
                    "normalized_code_sample",
                    "relocation_count",
                    "relocations",
                    "source",
                ] {
                    fields.insert(field.to_owned(), subscript(row, field)?.clone());
                }
            }
            let record = self.envelope(
                "function",
                "implementation",
                &implementation,
                Refs {
                    library: true,
                    build: Some(&self.build_id),
                    legacy: Some(function_id),
                },
                payload,
            );
            let identifications = self.identifications.as_ref();
            implementations.push(self.sealer.seal_checked(
                self.validators,
                record,
                &[],
                None,
                |claim| identified(identifications, &implementation, claim),
            )?);
        }
        self.function_rows = rows;

        for (id, symbol) in &symbols {
            let payload = Value::table([
                ("scheme", Value::str("c-plain")),
                ("canonical_name", Value::str(symbol.name.as_str())),
                ("mangled", Value::str(symbol.name.as_str())),
                ("linkage_scope", Value::str(symbol.linkage_scope)),
                ("definition_refs", strings(&symbol.definition_refs)),
                ("instance_refs", strings(&symbol.instance_refs)),
            ]);
            let checked = self.check_symbol(symbol)?;
            self.add_checked(
                "symbol",
                "symbol",
                id,
                LIBRARY_ONLY,
                payload,
                &[],
                None,
                checked,
            )?;
        }
        for (id, definition) in &definitions {
            let payload = Value::table([
                (
                    "qualified_name",
                    Value::str(definition.qualified_name.as_str()),
                ),
                (
                    "symbol_ref",
                    Value::str(definition.symbol_refs.first().map_or("", String::as_str)),
                ),
                ("instance_refs", strings(&definition.instance_refs)),
                ("params", definition.params.clone()),
                ("return_type", definition.return_type.clone()),
                ("scope", definition.scope.clone()),
            ]);
            let checked = self.check_definition(definition)?;
            self.add_checked(
                "function",
                "definition",
                id,
                LIBRARY_ONLY,
                payload,
                &[],
                None,
                checked,
            )?;
        }
        for (id, instance) in &instances {
            let payload = Value::table([
                (
                    "definition_ref",
                    Value::str(instance.definition_ref.as_str()),
                ),
                (
                    "symbol_ref",
                    Value::str(instance.symbol_refs.first().map_or("", String::as_str)),
                ),
                ("instance_ref", Value::str(id.as_str())),
            ]);
            let checked = self.check_instance(instance, &definitions)?;
            self.add_checked(
                "function",
                "instance",
                id,
                LIBRARY_ONLY,
                payload,
                &[],
                None,
                checked,
            )?;
        }
        self.records
            .entry("function")
            .or_default()
            .extend(implementations);
        Ok(ids)
    }

    /// Returns the v2 type of each v1 type id.
    fn build_types(&mut self, functions: &FunctionIds) -> Result<BTreeMap<String, String>> {
        let mut structural: BTreeMap<String, Structural> = BTreeMap::new();
        let mut layouts_by_type: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut layouts = Vec::new();
        let mut legacy_types = BTreeMap::new();
        let rows = std::mem::take(&mut self.type_rows);
        for (legacy_id, row) in sorted_by(&rows, "type_id")? {
            let kind = subscript(row, "kind")?;
            let prototype = *kind == Value::str("prototype");
            let qualified_name = subscript(row, "qualified_name")?;
            let structural_sha256 = subscript(row, "structural_sha256")?;
            let declaration = Value::table([
                (
                    "kind",
                    Value::str(if prototype { "prototype" } else { "type" }),
                ),
                ("language_kind", kind.clone()),
                ("qualified_name", qualified_name.clone()),
                ("structural_sha256", structural_sha256.clone()),
            ]);
            let type_id =
                identity::typedef_id(LIBRARY, VERSION, "c", IDENTITY_RULESET, &declaration)?;
            let associated = mapped(
                &row.items_of("associated_function_ids")?,
                &functions.instance,
            );
            let entry = match structural.entry(type_id.clone()) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => entry.insert(Structural {
                    kind: kind.clone(),
                    qualified_name: qualified_name.clone(),
                    structural_sha256: structural_sha256.clone(),
                    associated_instance_refs: BTreeSet::new(),
                    source: row.get("source")?.clone(),
                }),
            };
            entry
                .associated_instance_refs
                .extend(associated.into_iter().cloned());
            let layout_id = identity::typelayout_id(
                LIBRARY,
                VERSION,
                "c",
                &type_id,
                &self.build_id,
                &target(),
                LAYOUT_RULESET,
            )?;
            layouts_by_type
                .entry(type_id.clone())
                .or_default()
                .push(layout_id.clone());
            let mut payload = Value::table([
                ("type_ref", Value::str(type_id.as_str())),
                ("names", Value::List(vec![qualified_name.clone()])),
                ("symbol_refs", Value::List(Vec::new())),
                ("typelayout_refs", strings([&layout_id])),
                ("layout", subscript(row, "layout")?.clone()),
                ("layout_sha256", subscript(row, "layout_sha256")?.clone()),
                ("structural_sha256", structural_sha256.clone()),
                ("source", row.get("source")?.clone()),
                ("objects", list_or_empty(row, "objects")?),
            ]);
            if let Value::Dict(fields) = &mut payload {
                let mut set = |key: &str, value: Value| {
                    fields.insert(key.to_owned(), value);
                };
                if prototype {
                    set("parameters", list_or_empty(row, "parameters")?);
                    set("return_type", row.get("return_type")?.clone());
                    set(
                        "return_type_canonical",
                        row.get("return_type_canonical")?.clone(),
                    );
                    let variadic = row.entry("variadic")?.cloned();
                    set("variadic", variadic.unwrap_or(Value::Bool(false)));
                } else {
                    set("fields", list_or_empty(row, "fields")?);
                    set("enumerators", list_or_empty(row, "enumerators")?);
                    set("underlying_type", row.get("underlying_type")?.clone());
                    set(
                        "underlying_type_canonical",
                        row.get("underlying_type_canonical")?.clone(),
                    );
                }
            }
            self.legacy_aliases
                .insert(legacy_id.to_owned(), layout_id.clone());
            legacy_types.insert(legacy_id.to_owned(), type_id);
            let record = self.envelope(
                "type",
                "layout",
                &layout_id,
                Refs {
                    library: true,
                    build: Some(&self.build_id),
                    legacy: Some(legacy_id),
                },
                payload,
            );
            let probes = self.layout_probes.as_ref();
            layouts.push(self.sealer.seal_checked(
                self.validators,
                record,
                &[],
                None,
                |claim| layout_probe::executed(probes, &layout_id, claim),
            )?);
        }
        self.type_rows = rows;

        for (type_id, info) in structural {
            let layout_ids = layouts_by_type
                .get(&type_id)
                .map(Vec::as_slice)
                .unwrap_or_default();
            let checked = self.check_structural_type(&info, layout_ids)?;
            let payload = Value::table([
                ("kind", info.kind),
                ("qualified_name", info.qualified_name.clone()),
                ("names", Value::List(vec![info.qualified_name])),
                ("symbol_refs", Value::List(Vec::new())),
                ("typelayout_refs", Value::List(Vec::new())),
                ("structural_sha256", info.structural_sha256),
                (
                    "associated_instance_refs",
                    strings(&info.associated_instance_refs),
                ),
                ("source", info.source),
            ]);
            self.add_checked(
                "type",
                "structural",
                &type_id,
                LIBRARY_ONLY,
                payload,
                &[],
                None,
                checked,
            )?;
        }
        self.records.entry("type").or_default().extend(layouts);
        Ok(legacy_types)
    }

    fn build_semantic(
        &mut self,
        functions: &FunctionIds,
        legacy_types: &BTreeMap<String, String>,
    ) -> Result<()> {
        const CITATION: [&str; 5] = ["source", "file", "line_start", "line_end", "sha256"];
        let mut citations: BTreeMap<String, String> = BTreeMap::new();
        let empty = Value::Dict(Map::new());
        let rows = std::mem::take(&mut self.semantic_rows);
        for (semantic_id, row) in sorted_by(&rows, "semantic_id")? {
            let mut facts = Vec::new();
            let mut cited = BTreeSet::new();
            for fact in row.items_of("facts")? {
                let mut copy: Map = fact
                    .as_map()?
                    .iter()
                    .filter(|(key, _)| {
                        !["verification", "analysis_use", "fact_sha256"].contains(&key.as_str())
                    })
                    .map(|(key, value)| (key.clone(), value.clone()))
                    .collect();
                copy.insert("id".to_owned(), subscript(&fact, "fact_id")?.clone());
                // Each fact has its own claim, bound to the entity and the
                // applicability of its record.
                let applicability = base_applicability();
                let claim = fact_claim_sha256(
                    &Value::Dict(copy.clone()),
                    &Value::str(semantic_id),
                    &applicability,
                )?;
                let trust =
                    Sealer::empty_trust(self.validators, &claim, "ai_assisted", &applicability)?;
                copy.insert("trust".to_owned(), trust);
                copy.insert("claim_sha256".to_owned(), Value::Str(claim));
                facts.push(Value::Dict(copy));
                for citation in fact.items_of("evidence")? {
                    let mut payload = Map::new();
                    for key in CITATION {
                        payload.insert(key.to_owned(), citation.get(key)?.clone());
                    }
                    let payload = Value::Dict(payload);
                    let key = canonical_json(&payload)?;
                    let id = match citations.get(&key) {
                        Some(id) => id.clone(),
                        None => {
                            let id = self.sealer.add_evidence("source-citation", &payload)?;
                            citations.insert(key, id.clone());
                            id
                        }
                    };
                    cited.insert(id);
                }
            }
            let references = row.entry("references")?.unwrap_or(&empty);
            let function_ids = references.items_of("function_ids")?;
            let prototype_ids = references.items_of("prototype_ids")?;
            let payload = Value::table([
                ("symbol", subscript(row, "symbol")?.clone()),
                ("category", row.get("category")?.clone()),
                ("facts", Value::List(facts)),
                ("legacy_semantic_id", Value::str(semantic_id)),
                ("resolution", references.get("resolution")?.clone()),
                (
                    "unresolved_reason",
                    references.get("unresolved_reason")?.clone(),
                ),
                (
                    "instance_refs",
                    strings(mapped(&function_ids, &functions.instance)),
                ),
                (
                    "symbol_refs",
                    strings(mapped(&function_ids, &functions.symbol)),
                ),
                ("type_refs", strings(mapped(&prototype_ids, legacy_types))),
            ]);
            let cited: Vec<String> = cited.into_iter().collect();
            self.add(
                "semantic",
                "record",
                semantic_id,
                LIBRARY_ONLY,
                payload,
                &cited,
                None,
            )?;
        }
        self.semantic_rows = rows;
        Ok(())
    }

    fn build_library_compiler(&mut self) -> Result<()> {
        let distinct = |rows: &[Value], key: &str| -> Result<BTreeSet<String>> {
            rows.iter()
                .map(|row| text_at(row, key).map(str::to_owned))
                .collect()
        };
        let objects = distinct(&self.function_rows, "object")?;
        let public_api = distinct(&self.semantic_rows, "symbol")?;
        let library = Value::table([
            ("name", Value::str(LIBRARY)),
            ("version", Value::str(VERSION)),
            ("license", Value::str("Zlib")),
            ("upstream", subscript(&self.source, "repository")?.clone()),
            ("source_commit", subscript(&self.source, "commit")?.clone()),
            ("components", strings(&objects)),
            ("public_api_symbols", strings(&public_api)),
        ]);
        let library_id = self.library_id.clone();
        let none = Refs::default();
        let lib_checked = self.check_library(&library)?;
        self.add_checked(
            "library",
            "package",
            &library_id,
            none,
            library,
            &[],
            None,
            lib_checked,
        )?;

        let compiler = Value::table([
            ("family", Value::str(COMPILER)),
            (
                "descriptor",
                Value::table([
                    ("version", Value::str(COMPILER_VERSION)),
                    ("vendor", Value::str("gnu")),
                    ("target", Value::str("x86_64-linux-gnu")),
                    ("frontend", Value::str(COMPILER)),
                ]),
            ),
        ]);
        let compiler_id = self.compiler_id.clone();
        let comp_checked = self.check_compiler()?;
        self.add_checked(
            "compiler",
            "compiler",
            &compiler_id,
            none,
            compiler,
            &[],
            None,
            comp_checked,
        )?;
        let build = self.build_payload(&self.flags, None)?;
        let build_id = self.build_id.clone();
        let build_checked = self.check_build(&build, None)?;
        self.add_checked(
            "compiler",
            "build",
            &build_id,
            LIBRARY_ONLY,
            build,
            &[],
            None,
            build_checked,
        )
    }

    /// The payload of a build record; a runtime fixture adds what it compiled.
    fn build_payload(
        &self,
        flags: &Value,
        fixture: Option<(&Value, &Value, &str)>,
    ) -> Result<Value> {
        let mut payload = Value::table([
            ("compiler_ref", Value::str(self.compiler_id.as_str())),
            ("flags", flags.clone()),
            ("optimization", Value::str(self.variant.as_str())),
            ("target", target()),
            ("abi", Value::str("sysv")),
            (
                "source_archive_sha256",
                subscript(&self.source, "archive_sha256")?.clone(),
            ),
            (
                "toolchain_image",
                subscript(&self.function_build, "toolchain_image")?.clone(),
            ),
            ("build_role", Value::str("library")),
        ]);
        if let (Some((fixture_flags, fixture, digest)), Value::Dict(fields)) =
            (fixture, &mut payload)
        {
            fields.insert("fixture_flags".to_owned(), fixture_flags.clone());
            fields.insert("fixture".to_owned(), fixture.clone());
            fields.insert("fixture_sha256".to_owned(), Value::str(digest));
            fields.insert("build_role".to_owned(), Value::str("runtime-fixture"));
        }
        Ok(payload)
    }

    /// Refuses an observation of another toolchain, library build or source
    /// file than the ones the records describe.
    fn check_observation(&self, path: &str, raw: &Value) -> Result<()> {
        require_files(&self.sources.root, raw)?;
        let toolchain = subscript(&self.sources.catalog, "toolchain")?;
        let zlib = subscript(raw, "zlib")?;
        for (name, found, wanted) in [
            (
                "image",
                subscript(raw, "image")?,
                subscript(&self.function_build, "toolchain_image")?,
            ),
            (
                "platform",
                subscript(raw, "platform")?,
                subscript(toolchain, "function_toolchain_platform")?,
            ),
            (
                "zlib version",
                subscript(zlib, "version")?,
                &Value::str(VERSION),
            ),
            (
                "zlib optimization",
                subscript(zlib, "optimization")?,
                &Value::str(self.variant.as_str()),
            ),
            ("zlib flags", subscript(zlib, "flags")?, &self.flags),
        ] {
            if found != wanted {
                return Err(invalid(format!(
                    "{path} is not a capture of {}: its {name} is {}, not {}",
                    text_at(&self.function_build, "id")?,
                    found.repr(),
                    wanted.repr()
                )));
            }
        }
        Ok(())
    }

    fn build_runtime(&mut self) -> Result<()> {
        let path = observation_path(&self.variant);
        let (raw_bytes, raw) = self.sources.json(&path)?;
        self.check_observation(&path, &raw)?;
        let raw_sha = sha256_hex(&raw_bytes);
        let fixture = subscript(&raw, "fixture")?;
        let fixture_digest = sha256_hex(&read_bytes(&self.sources.root.join(fixture.as_str()?))?);
        let environment_digest = jcs_sha256(&Value::table([
            ("environment", subscript(&raw, "environment")?.clone()),
            ("toolchain", subscript(&raw, "toolchain")?.clone()),
        ]))?;
        let zlib_flags = list_at(subscript(&raw, "zlib")?, "flags")?;
        let fixture_flags = list_at(subscript(&raw, "fixture_compile")?, "flags")?;
        let payload = self.build_payload(
            &zlib_flags,
            Some((&fixture_flags, fixture, &fixture_digest)),
        )?;
        // The build spec is the payload of the build record.
        let build_id = identity::build_id(LIBRARY, VERSION, &payload)?;
        let build_checked = self.check_build(&payload, Some((&path, &raw_sha)))?;
        self.add_checked(
            "compiler",
            "build",
            &build_id,
            LIBRARY_ONLY,
            payload,
            &[],
            None,
            build_checked,
        )?;

        let scenario = subscript(&raw, "scenario")?;
        let plan_id = identity::runtime_id(
            LIBRARY,
            VERSION,
            scenario.as_str()?,
            Plan {
                contract_id: RUNTIME_CONTRACT,
                build_ref: &build_id,
                fixture_digest: &fixture_digest,
                environment_digest: &environment_digest,
                planned_attempt_index: 0,
            },
        )?;
        let observation_id = identity::observation_id(LIBRARY, VERSION, &raw_sha)?;
        let exit_code = subscript(&raw, "exit_code")?;
        let stdout = subscript(&raw, "stdout")?;
        let stderr = subscript(&raw, "stderr")?;
        let evidence = self.sealer.add_evidence(
            "runtime-raw-observation",
            &Value::table([
                ("path", Value::str(path.as_str())),
                ("sha256", Value::str(raw_sha.as_str())),
                ("scenario", scenario.clone()),
                ("exit_code", exit_code.clone()),
                ("stdout", stdout.clone()),
                ("stderr", stderr.clone()),
                ("environment", subscript(&raw, "environment")?.clone()),
                ("toolchain", subscript(&raw, "toolchain")?.clone()),
                ("image", subscript(&raw, "image")?.clone()),
                ("platform", subscript(&raw, "platform")?.clone()),
            ]),
        )?;
        let evidence = [evidence];
        let refs = Refs {
            library: true,
            build: Some(&build_id),
            legacy: None,
        };
        let plan = Value::table([
            ("scenario_id", scenario.clone()),
            ("contract_id", Value::str(RUNTIME_CONTRACT)),
            ("fixture_sha256", Value::str(fixture_digest.as_str())),
            (
                "environment_sha256",
                Value::str(environment_digest.as_str()),
            ),
        ]);
        if !satisfies_contract(exit_code, stdout)? {
            return Err(invalid(
                "captured runtime observation does not satisfy its contract",
            ));
        }
        let replayed = self.replay(&path, &raw, &raw_sha)?;
        self.add_checked(
            "runtime",
            "plan",
            &plan_id,
            refs,
            plan,
            &evidence,
            None,
            replayed.clone(),
        )?;
        let observation = Value::table([
            ("scenario_id", scenario.clone()),
            ("contract_id", Value::str(RUNTIME_CONTRACT)),
            ("observation_ordinal", Value::Int(1)),
            ("raw_observation_sha256", Value::Str(raw_sha)),
            ("raw_observation_path", Value::Str(path)),
            ("plan_ref", Value::Str(plan_id)),
            ("exit_code", exit_code.clone()),
            ("stdout", stdout.clone()),
            ("stderr", stderr.clone()),
            ("contract_result", Value::str("pass")),
        ]);
        self.add_checked(
            "runtime",
            "observation",
            &observation_id,
            refs,
            observation,
            &evidence,
            Some("measured"),
            replayed,
        )
    }

    /// Refuses a pattern capture unless `pinned`, which a rule must match, was
    /// built by the pinned image, and `other`, which it must not, by the image
    /// of [`OTHER_TOOLCHAIN`].
    fn check_pattern_capture(&self, path: &str, pinned: &Value, other: &Value) -> Result<()> {
        let pins = Pins::load(&self.sources.root)?;
        let toolchain = subscript(&self.sources.catalog, "toolchain")?;
        let platform = text_at(toolchain, "function_toolchain_platform")?;
        let other_image = image_reference(&pins, pins.toolchain(OTHER_TOOLCHAIN)?, platform)?;
        for (program, wanted) in [
            (pinned, subscript(&self.function_build, "toolchain_image")?),
            (other, &Value::Str(other_image)),
        ] {
            let found = subscript(program, "image")?;
            if found != wanted {
                return Err(invalid(format!(
                    "{path} is not a capture of the pinned and the other toolchain: an image is \
                     {}, not {}",
                    found.repr(),
                    wanted.repr()
                )));
            }
        }
        Ok(())
    }

    /// Compares the second run of the fixture with the observation at `path`;
    /// nothing if there is no second run.
    fn replay(&self, path: &str, raw: &Value, raw_sha: &str) -> Result<Option<Executed>> {
        let replay_path = replay_path(&self.variant);
        if !self.sources.root.join(&replay_path).exists() {
            return Ok(None);
        }
        let (bytes, replay) = self.sources.json(&replay_path)?;
        require_files(&self.sources.root, &replay)?;
        let mut passed = *subscript(&replay, "observation")? == Value::str(path)
            && satisfies_contract(
                subscript(&replay, "exit_code")?,
                subscript(&replay, "stdout")?,
            )?;
        for key in [
            "environment",
            "executable_sha256",
            "exit_code",
            "image",
            "platform",
            "stderr",
            "stdout",
            "toolchain",
        ] {
            passed &= subscript(&replay, key)? == subscript(raw, key)?;
        }
        Ok(Some(Executed {
            passed,
            inputs: vec![
                (path.to_owned(), raw_sha.to_owned()),
                (replay_path, sha256_hex(&bytes)),
            ],
            detail: Value::table([
                ("contract_id", Value::str(RUNTIME_CONTRACT)),
                ("exit_code", subscript(&replay, "exit_code")?.clone()),
                ("stdout", subscript(&replay, "stdout")?.clone()),
            ]),
        }))
    }

    fn build_pattern(&mut self) -> Result<()> {
        let path = PATTERN_PATH;
        let (bytes, raw) = self.sources.json(path)?;
        require_files(&self.sources.root, &raw)?;
        let functions = subscript(&raw, "functions")?;
        let positive = subscript(functions, "phase1_pattern_target")?;
        let negative = subscript(functions, "phase1_pattern_negative")?;
        let positive_hex = text_at(positive, "bytes_hex")?;
        let negative_hex = text_at(negative, "bytes_hex")?;
        let positive_bytes = hex_bytes(positive_hex)?;
        hex_bytes(negative_hex)?;
        let prefix: String = positive_bytes
            .iter()
            .take(4)
            .map(|byte| format!("{byte:02x}"))
            .collect();
        // The rule is taken from the object; it is checked on programs that
        // were linked or built apart from it.
        let program = subscript(&raw, "linked")?;
        let other = subscript(&raw, "other_toolchain")?;
        self.check_pattern_capture(path, program, other)?;
        let linked = functions_starting_with(program, &prefix)?;
        let foreign = functions_starting_with(other, &prefix)?;
        let positive_match = linked.iter().any(|name| name == "phase1_pattern_target");
        let negative_match = negative_hex.contains(&prefix)
            || linked.iter().any(|name| name == "phase1_pattern_negative");
        let matched = Executed {
            passed: linked == ["phase1_pattern_target"]
                && !negative_match
                && foreign.is_empty()
                && !other.items_of("function_starts")?.is_empty(),
            inputs: vec![(path.to_owned(), sha256_hex(&bytes))],
            detail: Value::table([
                ("linked_artifact", subscript(program, "artifact")?.clone()),
                ("linked_matches", strings(&linked)),
                (
                    "other_toolchain_artifact",
                    subscript(other, "artifact")?.clone(),
                ),
                ("other_toolchain_matches", strings(&foreign)),
            ]),
        };
        let positive_sha = subscript(positive, "sha256")?;
        let negative_sha = subscript(negative, "sha256")?;
        let evidence = self.sealer.add_evidence(
            "pattern-fixture",
            &Value::table([
                ("path", Value::str(path)),
                ("sha256", Value::Str(sha256_hex(&bytes))),
                ("fixture", subscript(&raw, "fixture")?.clone()),
                ("fixture_sha256", subscript(&raw, "fixture_sha256")?.clone()),
                ("positive_sha256", positive_sha.clone()),
                ("negative_sha256", negative_sha.clone()),
                ("compiler", subscript(&raw, "compiler")?.clone()),
            ]),
        )?;
        let payload = Value::table([
            ("pattern_kind", Value::str("function-start")),
            ("pattern_name", Value::str("phase1-pattern-target-prefix")),
            ("pattern_hex", Value::Str(prefix)),
            ("positive_function", Value::str("phase1_pattern_target")),
            ("negative_function", Value::str("phase1_pattern_negative")),
            ("positive_bytes_sha256", positive_sha.clone()),
            ("negative_bytes_sha256", negative_sha.clone()),
            ("positive_match", Value::Bool(positive_match)),
            ("negative_match", Value::Bool(negative_match)),
            ("targets", Value::List(Vec::new())),
        ]);
        self.add_checked(
            "pattern",
            "rule",
            "pattern:c:function-start:phase1-pattern-target",
            Refs::default(),
            payload,
            &[evidence],
            None,
            Some(matched),
        )?;
        self.build_toolchain_pattern()
    }

    /// A metadata-tier rule: the `.comment` string of the pinned toolchain.
    fn build_toolchain_pattern(&mut self) -> Result<()> {
        let path = COMMENT_PATH;
        let (bytes, raw) = self.sources.json(path)?;
        let positives = subscript(&raw, "positive")?.as_map()?;
        let mut levels: Vec<&str> = positives.keys().map(String::as_str).collect();
        levels.sort_unstable();
        if levels != VARIANTS {
            return Err(invalid(
                "toolchain fixture must cover every pinned optimization level",
            ));
        }
        let mut digests = BTreeSet::new();
        let mut artifacts = Vec::new();
        // Every build of the pinned toolchain matches, and a program that
        // another toolchain linked, which has its own `.comment`, does not.
        let matches = |comment: &[u8]| toolchain_rule_matches("substring", COMMENT_NEEDLE, comment);
        let negative = subscript(&raw, "negative")?;
        // The capture states the image that linked its positives.
        self.check_pattern_capture(path, &raw, negative)?;
        let mut positive_match = true;
        for variant in positives.values() {
            positive_match &= matches(&hex_bytes(text_at(variant, "comment_hex")?)?);
        }
        let foreign = hex_bytes(text_at(negative, "comment_hex")?)?;
        let negative_match = matches(&foreign);
        for variant in positives.values() {
            digests.insert(text_at(variant, "comment_sha256")?.to_owned());
            artifacts.push(text_at(variant, "artifact")?.to_owned());
        }
        artifacts.sort_unstable();
        let negative_artifact = subscript(negative, "artifact")?;
        let evidence = self.sealer.add_evidence(
            "pattern-fixture",
            &Value::table([
                ("path", Value::str(path)),
                ("sha256", Value::Str(sha256_hex(&bytes))),
                ("section", subscript(&raw, "section")?.clone()),
                ("positive_comment_sha256", strings(&digests)),
                ("negative_artifact", negative_artifact.clone()),
                ("compiler", subscript(&raw, "compiler")?.clone()),
            ]),
        )?;
        let matched = Executed {
            passed: positive_match && !foreign.is_empty() && !negative_match,
            inputs: vec![(path.to_owned(), sha256_hex(&bytes))],
            detail: Value::table([
                ("matched_artifacts", strings(&artifacts)),
                ("unmatched_artifact", negative_artifact.clone()),
                (
                    "unmatched_comment_strings",
                    subscript(negative, "comment_strings")?.clone(),
                ),
            ]),
        };
        let payload = Value::table([
            ("pattern_kind", Value::str("toolchain-metadata")),
            ("pattern_name", Value::str("gcc-13.3.0-elf-comment")),
            ("tier", Value::str("metadata")),
            ("binary_format", Value::str("elf")),
            ("section", Value::str(".comment")),
            (
                "match",
                Value::table([
                    ("kind", Value::str("substring")),
                    ("text", Value::str(COMMENT_NEEDLE)),
                ]),
            ),
            ("positive_artifacts", strings(&artifacts)),
            ("negative_artifact", negative_artifact.clone()),
            ("positive_match", Value::Bool(positive_match)),
            ("negative_match", Value::Bool(negative_match)),
            ("targets", strings([&self.compiler_id])),
        ]);
        self.add_checked(
            "pattern",
            "rule",
            "pattern:c:toolchain-metadata:gcc-13.3.0-elf-comment",
            Refs::default(),
            payload,
            &[evidence],
            None,
            Some(matched),
        )
    }

    /// The rows of every domain, in the order of their tables.
    fn domain_rows(&self) -> Result<Vec<DomainRows>> {
        DOMAIN_TABLES
            .into_iter()
            .map(|(domain, kind, file)| {
                let rows = if domain == "provenance" {
                    self.sealer.provenance_rows()?
                } else {
                    let records = self.records.get(domain).map_or(&[][..], Vec::as_slice);
                    by_entity(records.iter())?
                };
                Ok((domain, kind, file, rows))
            })
            .collect()
    }

    fn build(mut self, out_root: &Path) -> Result<Value> {
        self.build_library_compiler()?;
        let functions = self.build_symbols_and_functions()?;
        let legacy_types = self.build_types(&functions)?;
        self.build_semantic(&functions, &legacy_types)?;
        self.build_runtime()?;
        self.build_pattern()?;

        for row in self
            .records
            .values()
            .flatten()
            .chain(self.sealer.evidence.values())
        {
            require_files(&self.sources.root, row)?;
        }

        let all_records = by_entity(self.records.values().flatten())?;
        let known = KnownIds {
            evidence: self.sealer.evidence.keys().cloned().collect(),
            attestations: self.sealer.attestations.keys().cloned().collect(),
            ..KnownIds::default()
        };
        validate_reference_closure(&all_records, &known)?;

        // The aliases are kept in legacy id order.
        let compatibility: Vec<Value> = self
            .legacy_aliases
            .iter()
            .map(|(legacy_id, target_ref)| alias_row(legacy_id, target_ref, &self.dataset_id))
            .collect();
        validate_legacy_aliases(&compatibility, &all_records)?;

        std::fs::create_dir_all(out_root).map_err(|error| Error::os(&error, out_root))?;
        let mut domains = Map::new();
        for (domain, kind, file, rows) in self.domain_rows()? {
            let table = fpk2_table(self.validators, kind, &rows)?;
            let entry = write_table(out_root, kind, file, &rows, &table)?;
            domains.insert(domain.to_owned(), entry);
        }
        let table = fpk2_table(self.validators, COMPATIBILITY_KIND, &compatibility)?;
        let compatibility = write_table(
            out_root,
            COMPATIBILITY_KIND,
            COMPATIBILITY_FILE,
            &compatibility,
            &table,
        )?;
        let manifest = Value::table([
            ("schema", Value::str("fission-kb/phase1-dataset/1")),
            ("dataset_id", Value::str(self.dataset_id.as_str())),
            (
                "library",
                Value::table([
                    ("name", Value::str(LIBRARY)),
                    ("version", Value::str(VERSION)),
                    ("license", Value::str("Zlib")),
                ]),
            ),
            ("target", target()),
            (
                "compiler",
                Value::table([
                    ("family", Value::str(COMPILER)),
                    ("version", Value::str(COMPILER_VERSION)),
                ]),
            ),
            ("optimization", Value::str(self.variant.as_str())),
            ("rulesets", rulesets()),
            ("domains", Value::Dict(domains)),
            ("compatibility", compatibility),
        ]);
        write_manifest(&out_root.join("dataset.json"), &manifest)?;
        Ok(manifest)
    }
}

/// The records by entity id.
pub(crate) fn by_entity<'a>(records: impl Iterator<Item = &'a Value>) -> Result<Vec<Value>> {
    let mut sorted = records
        .map(|record| Ok((text_at(record, "entity_id")?, record)))
        .collect::<Result<Vec<_>>>()?;
    sorted.sort_by_key(|(id, _)| *id);
    Ok(sorted
        .into_iter()
        .map(|(_, record)| record.clone())
        .collect())
}

/// A row of the compatibility table: the v2 entity of a v1 id in a dataset.
pub fn alias_row(legacy_id: &str, target_ref: &str, dataset_id: &str) -> Value {
    let namespace = legacy_id.split(':').next().unwrap_or_default();
    Value::table([
        ("legacy_id", Value::str(legacy_id)),
        ("target_ref", Value::str(target_ref)),
        ("dataset_id", Value::str(dataset_id)),
        ("namespace", Value::str(namespace)),
    ])
}

/// The manifest entry of a table and its JSONL file.
pub fn table_entry(
    kind: u16,
    file: &str,
    record_count: usize,
    jsonl_sha256: &str,
    fpk_sha256: &str,
) -> Value {
    Value::table([
        ("kind", Value::Int(i128::from(kind))),
        ("format", Value::str("fpk2")),
        ("container", Value::str(file)),
        ("jsonl", Value::Str(format!("{file}.jsonl"))),
        ("fpk", Value::Str(format!("{file}.fpk"))),
        ("record_count", Value::Int(record_count as i128)),
        ("jsonl_sha256", Value::str(jsonl_sha256)),
        ("fpk_sha256", Value::str(fpk_sha256)),
    ])
}

/// A checked FPK2 table of `rows`.
pub(crate) fn fpk2_table(validators: &Validators, kind: u16, rows: &[Value]) -> Result<Vec<u8>> {
    let registry = &validators.registry;
    let spec = registry
        .get(&kind)
        .ok_or_else(|| Error::missing(&Value::Int(i128::from(kind))))?;
    let extractors = extractors_for_kind(i128::from(kind))?;
    let packed = rows
        .iter()
        .map(|row| index_row(&extractors, canonical_json(row)?))
        .collect::<Result<Vec<_>>>()?;
    let table = pack_fpk2(kind, &packed, &spec.index_specs(), BLOCK_TARGET)?;
    let reader = validate_fpk2_semantics(&table, kind, &extractors, registry)?;
    if reader.info().record_count != rows.len() as u64 {
        return Err(invalid(format!("row count mismatch for kind {kind}")));
    }
    Ok(table)
}

/// The canonical rows of a JSONL file.
pub(crate) fn jsonl_bytes(rows: &[Value]) -> Result<Vec<u8>> {
    let mut jsonl = Vec::new();
    for row in rows {
        jsonl.extend_from_slice(canonical_json(row)?.as_bytes());
        jsonl.push(b'\n');
    }
    Ok(jsonl)
}

pub(crate) fn write_table(
    out_root: &Path,
    kind: u16,
    file: &str,
    rows: &[Value],
    table: &[u8],
) -> Result<Value> {
    let jsonl = jsonl_bytes(rows)?;
    for (extension, data) in [("jsonl", jsonl.as_slice()), ("fpk", table)] {
        let path = out_root.join(format!("{file}.{extension}"));
        std::fs::write(&path, data).map_err(|error| Error::os(&error, &path))?;
    }
    Ok(table_entry(
        kind,
        file,
        rows.len(),
        &sha256_hex(&jsonl),
        &sha256_hex(table),
    ))
}

/// Writes a manifest as the datasets hold it and returns its bytes.
pub fn write_manifest(path: &Path, manifest: &Value) -> Result<Vec<u8>> {
    let data = (crate::json::indented(manifest)? + "\n").into_bytes();
    std::fs::write(path, &data).map_err(|error| Error::os(&error, path))?;
    Ok(data)
}

/// Builds one optimization variant from the repository at `root` into
/// `out_root` and returns its manifest.
pub fn build_zlib(root: &Path, out_root: &Path, variant: &str) -> Result<Value> {
    let validators = Validators::load(root)?;
    let mut builder = Builder::new(&validators, root, variant)?;
    builder.load_identifications()?;
    builder.load_layout_probes()?;
    builder.build(out_root)
}

/// [`build_zlib`] without the results of the executed checks, which leaves
/// every checked record unverified. The checks run on such a build.
pub(crate) fn build_zlib_without_results(
    root: &Path,
    out_root: &Path,
    variant: &str,
) -> Result<Value> {
    let validators = Validators::load(root)?;
    let mut builder = Builder::new(&validators, root, variant)?;
    builder.verify_metadata = false;
    builder.build(out_root)
}

/// What the command line reports about a built dataset.
pub fn summary(manifest: &Value, out_root: &Path) -> Result<String> {
    let counts = subscript(manifest, "domains")?
        .as_map()?
        .iter()
        .map(|(name, info)| Ok(format!("{name}={}", subscript(info, "record_count")?)))
        .collect::<Result<Vec<_>>>()?;
    Ok(format!(
        "wrote {} to {}: {}",
        subscript(manifest, "dataset_id")?,
        out_root.display(),
        counts.join(", ")
    ))
}
