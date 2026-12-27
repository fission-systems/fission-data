//! All nine domains of a two-function C library, from records to tables.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use fission_data::kb::authority::AuthorityRegistry;
use fission_data::kb::checks::{self, Check, Executed};
use fission_data::kb::common::{canonical_json, jcs_sha256, sha256_hex};
use fission_data::kb::envelope::{compute_claim_sha256, compute_record_sha256, Provenance, Rules};
use fission_data::kb::extractors::extractors_for_kind;
use fission_data::kb::fpk2::pack_fpk2;
use fission_data::kb::identity::{
    build_id, compiler_id, fndef_id, fnimpl_id, fninst_id, observation_id, runtime_id, symbol_id,
    typedef_id, typelayout_id, Plan, SymbolName,
};
use fission_data::kb::provenance::{
    derive_derivation, make_attestation, make_evidence, verify_attestations, verify_evidence,
    Approval, Verification, VerifiedAttestationSet,
};
use fission_data::kb::references::{normalize_references, validate_reference_closure, KnownIds};
use fission_data::kb::registry::{
    index_row, load_registry, validate_fpk2_semantics, DEFAULT_REGISTRY,
};
use fission_data::kb::semantic::fact_claim_sha256;
use fission_data::kb::trust::materialize_trust;
use fission_data::value::Value;
use fission_kb::fpk2::IndexKey;

use crate::support::{member, repository_root, set, text, value};

const DATASET: &str = "phase0/minlib/1.0.0/linux-x86_64-gcc-13.3.0/O2";
const RULES: &str = "1.0.0";

fn target() -> Value {
    value(
        r#"{"architecture": "x86_64", "os": "linux", "binary_format": "elf",
            "endianness": "little", "pointer_width": 64, "data_model": "LP64",
            "abi_ref": "abi:sysv-amd64"}"#,
    )
}

fn everywhere() -> Value {
    Value::table([
        ("languages", value(r#"["c"]"#)),
        ("targets", Value::List(vec![target()])),
    ])
}

fn rulesets() -> Value {
    value(
        r#"{"schema_version": "2.0.0", "identity_ruleset_version": "1.0.0",
            "layout_ruleset_version": "1.0.0", "trust_policy_version": "1.0.0"}"#,
    )
}

fn authorities() -> AuthorityRegistry {
    AuthorityRegistry::from_document(&value(
        r#"{"schema_version": 1, "registry_version": "phase0-test-1", "authorities": [
            {"id": "fixture-runner", "name": "phase0-fixture-runner", "kind": "tool",
             "roles": ["test", "proof"]}]}"#,
    ))
    .unwrap()
}

fn id_of(record: &Value) -> String {
    text(record, &["id"]).to_owned()
}

fn strings(items: &[&str]) -> Value {
    Value::List(items.iter().map(|item| Value::str(*item)).collect())
}

/// Attaches verified provenance, materialized trust and both hashes. A record
/// whose kind needs a check gets a passing result of it, which is appended to
/// `results`: the fixture stands in for a run of the check.
fn finalize(
    rules: &Rules,
    record: &mut Value,
    evidence: &[Value],
    results: &mut Vec<Value>,
) -> Value {
    let authorities = authorities();
    let rulesets = rulesets();
    let verified = |attestations: &[Value], evidence: &[Value], claim: &Value| {
        verify_attestations(
            attestations,
            &Verification {
                evidence_records: evidence,
                claim_sha256s: std::slice::from_ref(claim),
                rulesets: &rulesets,
                claim_authors: None,
                authority_registry: &authorities,
            },
        )
        .unwrap()
    };
    let materialize = |claim: &Value,
                       derivation: &str,
                       applicability: Value,
                       attested: &VerifiedAttestationSet| {
        let claim = Value::table([
            ("claim_sha256", claim.clone()),
            ("origin", Value::str("source_verified")),
            ("derivation", Value::str(derivation)),
            ("applicability", applicability),
        ]);
        materialize_trust(&claim, attested, &[], &rulesets).unwrap()
    };
    normalize_references(record).unwrap();
    let derivation = derive_derivation(record).unwrap();
    let entity_id = record.get("entity_id").unwrap().clone();
    let applicability = record.get("applicability").unwrap().clone();
    if text(record, &["domain"]) == "semantic" {
        let payload = record.as_map_mut().unwrap().get_mut("payload").unwrap();
        let Some(Value::List(facts)) = payload.as_map_mut().unwrap().get_mut("facts") else {
            panic!("a semantic record has facts");
        };
        for fact in facts {
            let claim = fact_claim_sha256(fact, &entity_id, &applicability).unwrap();
            let claim = Value::Str(claim);
            let trust = materialize(
                &claim,
                derivation,
                everywhere(),
                &verified(&[], &[], &claim),
            );
            set(fact, "trust", trust);
            set(fact, "claim_sha256", claim);
        }
    }
    let claim = compute_claim_sha256(record).unwrap();
    let author = value(
        r#"{"authority_id": "fixture-runner", "name": "phase0-fixture-runner", "kind": "tool",
            "independent": true}"#,
    );
    let mut evidence = evidence.to_vec();
    if let Some(check) = Check::of(text(record, &["domain"]), text(record, &["record_kind"])) {
        let executed = Executed {
            passed: true,
            inputs: vec![("phase0/stand-in".to_owned(), "0".repeat(64))],
            detail: Value::table([]),
        };
        let payload = executed.payload(check, &claim, entity_id.as_str().unwrap());
        let result = make_evidence(checks::EVIDENCE_KIND, &payload).unwrap();
        results.push(result.clone());
        evidence.push(result);
    }
    let mut evidence_refs: Vec<String> = evidence.iter().map(id_of).collect();
    evidence_refs.sort();
    let attestation = make_attestation(
        "test",
        &claim,
        &rulesets,
        &everywhere(),
        &Approval::new(&author, &evidence_refs),
    )
    .unwrap();
    let claim = Value::Str(claim);
    let active = std::slice::from_ref(&attestation);
    let trust = materialize(
        &claim,
        derivation,
        applicability,
        &verified(active, &evidence, &claim),
    );
    set(record, "trust", trust);
    let attested = strings(&[&id_of(&attestation)]);
    set(record, "attestation_refs", attested);
    set(record, "claim_sha256", claim);
    let digest = compute_record_sha256(record).unwrap();
    set(record, "record_sha256", Value::Str(digest));
    rules.validate_record(record).unwrap();
    attestation
}

struct Envelope<'a> {
    domain: &'a str,
    kind: &'a str,
    id: &'a str,
    library: bool,
    build: Option<&'a str>,
    payload: Value,
}

fn envelope(parts: Envelope<'_>) -> Value {
    let mut applicability = everywhere();
    if let Some(build) = parts.build {
        set(&mut applicability, "build_refs", strings(&[build]));
    }
    let mut record = Value::table([
        (
            "schema",
            Value::Str(format!("fission-kb/{}/2", parts.domain)),
        ),
        ("domain", Value::str(parts.domain)),
        ("record_kind", Value::str(parts.kind)),
        ("entity_id", Value::str(parts.id)),
        ("record_id", Value::str(parts.id)),
        ("dataset_id", Value::str(DATASET)),
        ("language", Value::str("c")),
        ("applicability", applicability),
        ("payload", parts.payload),
    ]);
    if parts.library {
        set(
            &mut record,
            "library_ref",
            Value::str("library:native:minlib:1.0.0"),
        );
    }
    record
}

/// The evidence and the unsealed records of the fixture library.
fn fixture() -> (Vec<Value>, Vec<Value>) {
    let file = |path: &str| fs::read(repository_root().join(path)).unwrap();
    let source = file("fixtures/phase0/minimal.c");
    let header = file("fixtures/phase0/minimal.h");
    let files = value(&format!(
        r#"{{"files": [
            {{"path": "fixtures/phase0/minimal.c", "sha256": "{}"}},
            {{"path": "fixtures/phase0/minimal.h", "sha256": "{}"}}]}}"#,
        sha256_hex(&source),
        sha256_hex(&header)
    ));
    let output = jcs_sha256(&value(r#"{"sum": 3}"#)).unwrap();
    let log = value(&format!(
        r#"{{"scenario": "phase0-add-basic", "exit": 0, "output_sha256": "{output}"}}"#
    ));
    let evidence = vec![
        make_evidence("source", &files).unwrap(),
        make_evidence("test-log", &log).unwrap(),
    ];

    let library = "library:native:minlib:1.0.0";
    let compiler = compiler_id(
        "gcc",
        &value(r#"{"version": "13.3.0", "vendor": "gnu", "target": "x86_64-linux-gnu"}"#),
    )
    .unwrap();
    let mut spec = value(&format!(
        r#"{{"compiler_ref": "{compiler}", "flags": ["-O2"], "abi": "sysv"}}"#
    ));
    set(&mut spec, "target", target());
    let build = build_id("minlib", "1.0.0", &spec).unwrap();
    let symbol = symbol_id(
        "minlib",
        "1.0.0",
        "c-plain",
        SymbolName {
            canonical_name: "phase0_add",
            linkage_scope: "exported",
            tu_scope: None,
            enclosing_scope: None,
        },
    )
    .unwrap();
    let declaration = value(
        r#"{"kind": "function", "scope": {"module": "minimal"}, "name": "phase0_add",
            "params": [{"name": "a", "type": "i32"}, {"name": "b", "type": "i32"}],
            "return_type": "i32", "generic_params": [], "qualifiers": [], "attributes": []}"#,
    );
    let definition = fndef_id("minlib", "1.0.0", "c", RULES, &declaration).unwrap();
    let instance = fninst_id("minlib", "1.0.0", "c", &definition, &value("[]")).unwrap();
    let ones = "1".repeat(64);
    let twos = "2".repeat(64);
    let implementation = fnimpl_id(
        "minlib",
        "1.0.0",
        "c",
        &instance,
        &build,
        &value(&format!(
            r#"{{"object": "minimal.o", "section": ".text", "symbol": "phase0_add",
                "binding": "global", "occurrence": 0, "code_sha256": "{ones}",
                "normalized_code_sha256": "{twos}"}}"#
        )),
    )
    .unwrap();
    let structure = value(
        r#"{"kind": "struct", "scope": {"module": "minimal"}, "name": "phase0_pair",
            "fields": [{"name": "left", "type": "i32"}, {"name": "right", "type": "i32"}]}"#,
    );
    let typedef = typedef_id("minlib", "1.0.0", "c", RULES, &structure).unwrap();
    let layout = typelayout_id("minlib", "1.0.0", "c", &typedef, &build, &target(), RULES).unwrap();
    let fixture_digest = sha256_hex(&source);
    let environment = jcs_sha256(&value(
        r#"{"runner": "phase0", "os": "linux", "arch": "x86_64"}"#,
    ))
    .unwrap();
    let plan = runtime_id(
        "minlib",
        "1.0.0",
        "phase0-add-basic",
        Plan {
            contract_id: "phase0-add/1",
            build_ref: &build,
            fixture_digest: &fixture_digest,
            environment_digest: &environment,
            planned_attempt_index: 0,
        },
    )
    .unwrap();
    let raw = jcs_sha256(&value(r#"{"exit": 0, "stdout": "3\n"}"#)).unwrap();
    let observation = observation_id("minlib", "1.0.0", &raw).unwrap();

    let record = |domain, kind, id: &str, library, build: Option<&str>, payload: String| {
        envelope(Envelope {
            domain,
            kind,
            id,
            library,
            build,
            payload: value(&payload),
        })
    };
    let target_text = canonical_json(&target()).unwrap();
    let evidence_refs = {
        let mut refs: Vec<String> = evidence.iter().map(id_of).collect();
        refs.sort();
        Value::List(refs.into_iter().map(Value::Str).collect())
    };
    let mut records = vec![
        record(
            "library",
            "package",
            library,
            false,
            None,
            r#"{"name": "minlib", "version": "1.0.0", "license": "Zlib",
                "components": ["minimal.c"]}"#
                .to_owned(),
        ),
        record(
            "compiler",
            "compiler",
            &compiler,
            false,
            None,
            r#"{"family": "gcc", "descriptor": {"version": "13.3.0", "vendor": "gnu"}}"#.to_owned(),
        ),
        record(
            "compiler",
            "build",
            &build,
            true,
            None,
            format!(
                r#"{{"compiler_ref": "{compiler}", "flags": ["-O2"], "target": {target_text},
                    "references": ["{compiler}", "{library}"]}}"#
            ),
        ),
        record(
            "symbol",
            "symbol",
            &symbol,
            true,
            None,
            format!(
                r#"{{"scheme": "c-plain", "canonical_name": "phase0_add",
                    "mangled": "phase0_add", "linkage_scope": "exported",
                    "definition_refs": ["{definition}"], "instance_refs": ["{instance}"],
                    "references": ["{definition}", "{instance}"]}}"#
            ),
        ),
        record(
            "function",
            "definition",
            &definition,
            true,
            None,
            format!(
                r#"{{"qualified_name": "phase0_add", "symbol_ref": "{symbol}",
                    "references": ["{symbol}"]}}"#
            ),
        ),
        record(
            "function",
            "instance",
            &instance,
            true,
            None,
            format!(
                r#"{{"definition_ref": "{definition}", "symbol_ref": "{symbol}",
                    "instance_ref": "{instance}",
                    "references": ["{definition}", "{symbol}"]}}"#
            ),
        ),
        record(
            "function",
            "implementation",
            &implementation,
            true,
            Some(&build),
            format!(
                r#"{{"instance_ref": "{instance}", "symbol_ref": "{symbol}",
                    "code_sha256": "{ones}", "normalized_code_sha256": "{twos}", "size": 12,
                    "references": ["{instance}", "{symbol}", "{build}"]}}"#
            ),
        ),
        record(
            "type",
            "structural",
            &typedef,
            true,
            None,
            format!(
                r#"{{"kind": "typedef", "qualified_name": "phase0_pair",
                    "names": ["phase0_pair"], "symbol_refs": [], "typelayout_refs": [],
                    "associated_instance_refs": ["{instance}"],
                    "references": ["{instance}"]}}"#
            ),
        ),
        record(
            "type",
            "layout",
            &layout,
            true,
            Some(&build),
            format!(
                r#"{{"type_ref": "{typedef}", "names": ["phase0_pair"], "symbol_refs": [],
                    "typelayout_refs": ["{layout}"], "size": 8, "alignment": 4,
                    "references": ["{typedef}", "{instance}", "{build}"]}}"#
            ),
        ),
        record(
            "semantic",
            "record",
            "semantic:minlib:1.0.0:phase0_add",
            true,
            None,
            format!(
                r#"{{"symbol": "phase0_add", "facts": [
                    {{"id": "semantic:minlib:1.0.0:phase0_add#return.value",
                      "predicate": "return.value", "summary": "returns a + b"}}],
                    "symbol_refs": ["{symbol}"], "instance_refs": ["{instance}"],
                    "type_refs": ["{typedef}"]}}"#
            ),
        ),
        record(
            "runtime",
            "plan",
            &plan,
            true,
            Some(&build),
            r#"{"scenario_id": "phase0-add-basic", "contract_id": "phase0-add/1",
                "references": []}"#
                .to_owned(),
        ),
        record(
            "runtime",
            "observation",
            &observation,
            true,
            Some(&build),
            format!(
                r#"{{"scenario_id": "phase0-add-basic", "contract_id": "phase0-add/1",
                    "observation_ordinal": 1, "raw_observation_sha256": "{raw}",
                    "plan_ref": "{plan}", "references": ["{plan}"]}}"#
            ),
        ),
        record(
            "pattern",
            "rule",
            "pattern:c:function-start:phase0-add",
            true,
            None,
            format!(
                r#"{{"pattern_kind": "function-start", "targets": ["{symbol}"],
                    "references": ["{symbol}"]}}"#
            ),
        ),
    ];
    for record in &mut records {
        set(record, "evidence_refs", evidence_refs.clone());
    }
    (evidence, records)
}

/// The FPK2 tables of kinds 20 to 28, with every record checked on the way.
fn tables() -> BTreeMap<u16, Vec<u8>> {
    let rules = Rules::load(&repository_root()).unwrap();
    let registry = load_registry(&repository_root().join(DEFAULT_REGISTRY)).unwrap();
    let (mut evidence, mut records) = fixture();
    let mut results = Vec::new();
    let attestations: Vec<Value> = records
        .iter_mut()
        .map(|record| finalize(&rules, record, &evidence, &mut results))
        .collect();
    // Every checked record profile in the nine-domain fixture produces a
    // check result (all domains except semantic record).
    assert_eq!(results.len(), 12);
    evidence.extend(results);
    let known = KnownIds {
        evidence: evidence.iter().map(id_of).collect(),
        attestations: attestations.iter().map(id_of).collect(),
        ..KnownIds::default()
    };
    validate_reference_closure(&records, &known).unwrap();
    for record in &evidence {
        verify_evidence(record).unwrap();
    }
    let authorities = authorities();
    let rulesets = rulesets();
    for record in &records {
        rules
            .validate_record_against_provenance(
                record,
                &Provenance {
                    evidence_records: &evidence,
                    attestations: &attestations,
                    authority_registry: &authorities,
                    rulesets: &rulesets,
                    conflicts_by_claim: None,
                    claim_authors: None,
                },
            )
            .unwrap();
    }

    let domains = [
        (20, "function"),
        (21, "type"),
        (22, "semantic"),
        (23, "symbol"),
        (24, "library"),
        (25, "compiler"),
        (26, "provenance"),
        (27, "runtime"),
        (28, "pattern"),
    ];
    domains
        .into_iter()
        .map(|(kind, domain)| {
            let key = |row: &Value| -> String {
                match row.entry("entity_id").unwrap() {
                    Some(id) => id.as_str().unwrap().to_owned(),
                    None => id_of(row),
                }
            };
            let mut rows: Vec<&Value> = if domain == "provenance" {
                evidence.iter().chain(&attestations).collect()
            } else {
                records
                    .iter()
                    .filter(|record| text(record, &["domain"]) == domain)
                    .collect()
            };
            rows.sort_by_key(|row| key(row));
            let extractors = extractors_for_kind(i128::from(kind)).unwrap();
            let packed: Vec<_> = rows
                .iter()
                .map(|row| index_row(&extractors, canonical_json(row).unwrap()).unwrap())
                .collect();
            let specs = registry[&kind].index_specs();
            (kind, pack_fpk2(kind, &packed, &specs, 512).unwrap())
        })
        .collect()
}

#[test]
fn the_nine_domain_fixture_builds_and_rebuilds_the_same_tables() {
    let first = tables();
    let kinds: BTreeSet<u16> = first.keys().copied().collect();
    assert_eq!(kinds, (20..29).collect::<BTreeSet<u16>>());
    let registry = load_registry(&repository_root().join(DEFAULT_REGISTRY)).unwrap();
    for (&kind, table) in &first {
        let extractors = extractors_for_kind(i128::from(kind)).unwrap();
        let mut reader = validate_fpk2_semantics(table, kind, &extractors, &registry).unwrap();
        assert_eq!(reader.info().kind, kind);
        let rows = reader.collect_rows().unwrap();
        assert!(!rows.is_empty());
        assert_eq!(rows.len() as u64, reader.info().record_count);
        if kind != 26 && registry[&kind].indexes.contains_key("primary") {
            for row in &rows {
                let id = value(row);
                let id = member(&id, &["entity_id"]).as_str().unwrap();
                let found = reader.lookup("primary", IndexKey::Utf8(id)).unwrap();
                assert_eq!(found.len(), 1);
            }
        }
    }
    assert!(first == tables());
}
