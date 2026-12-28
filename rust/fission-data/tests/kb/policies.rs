//! Reference-edge policies: generation and evidence DAGs, type containment,
//! bounded generic expansion, symbol association and external references.

use fission_data::kb::policies::{
    validate_evidence_derivation, validate_external_references, validate_generation_dag,
    validate_generic_expansion, validate_reference_policies, validate_symbol_association,
    validate_type_containment,
};
use fission_data::kb::references::validate_reference_closure;
use fission_data::kb::references::KnownIds;
use fission_data::value::Value;

use crate::support::{committed, member_mut, set, text, value};

fn record(domain: &str, kind: &str, id: &str, payload: Value) -> Value {
    Value::table([
        ("domain", Value::str(domain)),
        ("record_kind", Value::str(kind)),
        ("entity_id", Value::str(id)),
        ("payload", payload),
    ])
}

fn digest(character: char) -> String {
    std::iter::repeat_n(character, 64).collect()
}

fn external(identifier: &str, sha256: &str, reason: &str) -> Value {
    Value::table([
        ("ref", Value::str(identifier)),
        ("sha256", Value::str(sha256)),
        ("reason", Value::str(reason)),
    ])
}

fn symbol_association() -> Vec<Value> {
    let definition = "fndef:test:F";
    let instance = "fninst:test:I";
    let symbol = "symbol:test:S";
    let implementation = "fnimpl:test:P";
    vec![
        record(
            "function",
            "definition",
            definition,
            value(&format!(
                r#"{{"symbol_ref": "{symbol}", "instance_refs": ["{instance}"],
                    "references": ["{instance}", "{symbol}"]}}"#
            )),
        ),
        record(
            "function",
            "instance",
            instance,
            value(&format!(
                r#"{{"definition_ref": "{definition}", "symbol_ref": "{symbol}",
                    "instance_ref": "{instance}",
                    "references": ["{definition}", "{symbol}"]}}"#
            )),
        ),
        record(
            "function",
            "implementation",
            implementation,
            value(&format!(
                r#"{{"instance_ref": "{instance}", "symbol_ref": "{symbol}",
                    "references": ["{instance}", "{symbol}"]}}"#
            )),
        ),
        record(
            "symbol",
            "symbol",
            symbol,
            value(&format!(
                r#"{{"definition_refs": ["{definition}"], "instance_refs": ["{instance}"],
                    "references": ["{definition}", "{instance}"]}}"#
            )),
        ),
    ]
}

/// A function with two instances, each with its own symbol. `generic_params`
/// is the definition's; the definition names no symbol of its own.
fn two_instances(generic_params: &str) -> Vec<Value> {
    let definition = "fndef:test:G";
    let mut records = vec![record(
        "function",
        "definition",
        definition,
        value(&format!(
            r#"{{"generic_params": {generic_params},
                "instance_refs": ["fninst:test:A", "fninst:test:B"]}}"#
        )),
    )];
    for name in ["A", "B"] {
        let instance = format!("fninst:test:{name}");
        let symbol = format!("symbol:test:{name}");
        records.push(record(
            "function",
            "instance",
            &instance,
            value(&format!(
                r#"{{"definition_ref": "{definition}", "symbol_ref": "{symbol}",
                    "instance_ref": "{instance}"}}"#
            )),
        ));
        records.push(record(
            "symbol",
            "symbol",
            &symbol,
            value(&format!(
                r#"{{"definition_refs": ["{definition}"], "instance_refs": ["{instance}"]}}"#
            )),
        ));
    }
    records
}

#[test]
fn the_symbols_of_a_generic_functions_instances_may_all_list_it() {
    validate_symbol_association(&two_instances(r#"[{"kind": "type", "index": 0}]"#)).unwrap();
    // A function without type parameters has one symbol, which it names.
    let error = validate_symbol_association(&two_instances("[]")).unwrap_err();
    assert!(error.to_string().contains("points to another symbol"));
}

#[test]
fn a_generation_cycle_fails_and_a_clean_generation_passes() {
    let build = "build:test:B";
    let library = "library:test:L";
    let compiler = "compiler:test:C";
    let build_record = record(
        "compiler",
        "build",
        build,
        value(&format!(r#"{{"compiler_ref": "{compiler}"}}"#)),
    );
    let mut build_record = build_record;
    set(&mut build_record, "library_ref", Value::str(library));
    let library_record = record("library", "package", library, value(r#"{"name": "test"}"#));
    let clean = vec![
        build_record.clone(),
        library_record.clone(),
        record(
            "compiler",
            "compiler",
            compiler,
            value(r#"{"family": "gcc"}"#),
        ),
    ];
    validate_generation_dag(&clean).unwrap();

    let mut cyclic_library = library_record;
    set(
        &mut cyclic_library,
        "applicability",
        value(&format!(
            r#"{{"languages": ["c"], "build_refs": ["{build}"]}}"#
        )),
    );
    let error = validate_generation_dag(&[build_record, cyclic_library]).unwrap_err();
    assert!(error.to_string().contains("generation dependency cycle"));

    // A self reference through a library is also a cycle.
    let mut self_build = record("compiler", "build", build, value("{}"));
    set(&mut self_build, "library_ref", Value::str(build));
    let error = validate_generation_dag(&[self_build]).unwrap_err();
    assert!(error.to_string().contains("generation dependency cycle"));
}

#[test]
fn an_evidence_derivation_cycle_or_attestation_input_fails() {
    let first = format!("evidence:test:sha256:{}", digest('a'));
    let second = format!("evidence:test:sha256:{}", digest('b'));
    let one = Value::table([
        ("id", Value::str(&first)),
        ("kind", Value::str("test")),
        (
            "payload",
            value(&format!(r#"{{"derived_from": ["{second}"]}}"#)),
        ),
    ]);
    let two = Value::table([
        ("id", Value::str(&second)),
        ("kind", Value::str("test")),
        (
            "payload",
            value(&format!(r#"{{"derived_from": ["{first}"]}}"#)),
        ),
    ]);
    let error = validate_evidence_derivation(&[one.clone(), two]).unwrap_err();
    assert!(error.to_string().contains("evidence derivation cycle"));

    let self_derived = Value::table([
        ("id", Value::str(&first)),
        ("kind", Value::str("test")),
        (
            "payload",
            value(&format!(r#"{{"derived_from": ["{first}"]}}"#)),
        ),
    ]);
    let error = validate_evidence_derivation(&[self_derived]).unwrap_err();
    assert!(error.to_string().contains("evidence derivation cycle"));

    let dangling = Value::table([
        ("id", Value::str(&first)),
        ("kind", Value::str("test")),
        (
            "payload",
            value(r#"{"derived_from": ["evidence:test:sha256:missing"]}"#),
        ),
    ]);
    let error = validate_evidence_derivation(&[dangling]).unwrap_err();
    assert!(error.to_string().contains("dangling evidence derivation"));

    let attestation = format!("attestation:test:sha256:{}", digest('c'));
    let from_attestation = Value::table([
        ("id", Value::str(&first)),
        ("kind", Value::str("test")),
        (
            "payload",
            value(&format!(r#"{{"derived_from": ["{attestation}"]}}"#)),
        ),
    ]);
    let error = validate_evidence_derivation(&[from_attestation]).unwrap_err();
    assert!(error.to_string().contains("attestation"));

    let acyclic = Value::table([
        ("id", Value::str(&first)),
        ("kind", Value::str("test")),
        (
            "payload",
            value(&format!(r#"{{"derived_from": ["{second}"]}}"#)),
        ),
    ]);
    let source = Value::table([
        ("id", Value::str(&second)),
        ("kind", Value::str("source")),
        ("payload", value("{}")),
    ]);
    assert_eq!(validate_evidence_derivation(&[acyclic, source]).unwrap(), 1);
}

fn type_records(first_fields: &str, second_fields: &str) -> Vec<Value> {
    let a = "typedef:test:A";
    let b = "typedef:test:B";
    let structural = |id: &str, name: &str| {
        record(
            "type",
            "structural",
            id,
            value(&format!(
                r#"{{"kind": "struct", "qualified_name": "{name}", "names": ["{name}"]}}"#
            )),
        )
    };
    let layout = |id: &str, type_ref: &str, fields: &str| {
        record(
            "type",
            "layout",
            id,
            value(&format!(
                r#"{{"type_ref": "{type_ref}", "fields": [{fields}],
                    "references": ["{type_ref}"]}}"#
            )),
        )
    };
    vec![
        structural(a, "A"),
        structural(b, "B"),
        layout("typelayout:test:A", a, first_fields),
        layout("typelayout:test:B", b, second_fields),
    ]
}

#[test]
fn a_by_value_type_containment_cycle_fails_and_pointers_pass() {
    let a = "typedef:test:A";
    let _b = "typedef:test:B";
    let direct = type_records(
        r#"{"name": "other", "canonical_type": "struct:B"}"#,
        r#"{"name": "other", "canonical_type": "struct:A"}"#,
    );
    let error = validate_type_containment(&direct).unwrap_err();
    assert!(error.to_string().contains("by-value containment cycle"));

    let self_by_value = type_records(
        r#"{"name": "self", "canonical_type": "struct:A"}"#,
        r#"{"name": "other", "canonical_type": "u8"}"#,
    );
    let error = validate_type_containment(&self_by_value).unwrap_err();
    assert!(error.to_string().contains("by-value containment cycle"));

    let array_cycle = type_records(
        r#"{"name": "items", "canonical_type": "array(4;struct:B)"}"#,
        r#"{"name": "items", "canonical_type": "array(4;struct:A)"}"#,
    );
    let error = validate_type_containment(&array_cycle).unwrap_err();
    assert!(error.to_string().contains("by-value containment cycle"));

    // A pointer or reference breaks the cycle: both sides or one side may be
    // indirect.
    let self_pointer = type_records(
        r#"{"name": "self", "canonical_type": "ptr(struct:A)"}"#,
        r#"{"name": "other", "canonical_type": "u8"}"#,
    );
    let summary = validate_type_containment(&self_pointer).unwrap();
    assert_eq!(summary.edges, 0);

    let one_pointer = type_records(
        r#"{"name": "next", "canonical_type": "struct:B"}"#,
        r#"{"name": "back", "canonical_type": "ptr(struct:A)"}"#,
    );
    let summary = validate_type_containment(&one_pointer).unwrap();
    assert!(summary.edges >= 1);

    let structured_pointer = vec![record(
        "type",
        "structural",
        a,
        value(
            r#"{"kind": "struct", "qualified_name": "A", "names": ["A"],
                    "fields": [{"name": "self", "type": {"kind": "pointer", "target": "struct:A"}}]}"#,
        ),
    )];
    validate_type_containment(&structured_pointer).unwrap();
}

#[test]
fn generic_arguments_match_parameters_and_expansion_is_bounded() {
    let definition = "fndef:test:F";
    let instance = "fninst:test:I";
    let generic_definition = record(
        "function",
        "definition",
        definition,
        value(r#"{"generic_params": [{"kind": "type", "index": 0}]}"#),
    );
    let instance_with = |arguments: &str| {
        record(
            "function",
            "instance",
            instance,
            value(&format!(
                r#"{{"definition_ref": "{definition}", "generic_arguments": {arguments}}}"#
            )),
        )
    };
    let missing = instance_with("[]");
    let error = validate_generic_expansion(&[generic_definition.clone(), missing]).unwrap_err();
    assert!(error.to_string().contains("generic argument"));

    let wrong_kind = instance_with(r#"[{"kind": "const", "type": "usize", "value": 4}]"#);
    let error = validate_generic_expansion(&[generic_definition.clone(), wrong_kind]).unwrap_err();
    assert!(error.to_string().contains("generic argument"));

    let matching = instance_with(r#"[{"kind": "type", "type": "u32"}]"#);
    validate_generic_expansion(&[generic_definition, matching]).unwrap();

    // A type instantiation whose argument count disagrees with its generic
    // definition is rejected.
    let node = "typedef:test:Node";
    let node_definition = record(
        "type",
        "structural",
        node,
        value(
            r#"{"kind": "typedef", "qualified_name": "Node", "names": ["Node"],
                "generic_params": [{"kind": "type", "index": 0}]}"#,
        ),
    );
    let instantiation = record(
        "type",
        "structural",
        "typeinst:test:Node_u32",
        value(&format!(
            r#"{{"kind": "typeinst", "generic_ref": "{node}",
                "generic_arguments": []}}"#
        )),
    );
    let error = validate_generic_expansion(&[node_definition.clone(), instantiation]).unwrap_err();
    assert!(error.to_string().contains("generic argument"));

    // Recursion through a pointer is well-founded.
    let pointer_node = record(
        "type",
        "structural",
        node,
        value(&format!(
            r#"{{"kind": "typedef", "qualified_name": "Node", "names": ["Node"],
                "generic_params": [{{"kind": "type", "index": 0}}],
                "fields": [{{"name": "next", "type": {{"kind": "pointer",
                    "target": {{"kind": "instantiation", "generic_ref": "{node}",
                        "arguments": [{{"kind": "type", "type": "u32"}}]}}}}}}]}}"#
        )),
    );
    validate_generic_expansion(&[pointer_node]).unwrap();

    // Recursion through a nominal boundary passes generic expansion.
    let nominal_node = record(
        "type",
        "structural",
        node,
        value(&format!(
            r#"{{"kind": "typedef", "qualified_name": "Node", "names": ["Node"],
                "generic_params": [{{"kind": "type", "index": 0}}],
                "fields": [{{"name": "next", "type": {{"kind": "nominal",
                    "type_ref": "{node}"}}}}]}}"#
        )),
    );
    validate_generic_expansion(&[nominal_node]).unwrap();

    // Direct by-value self-instantiation has no boundary and fails.
    let by_value_node = record(
        "type",
        "structural",
        node,
        value(&format!(
            r#"{{"kind": "typedef", "qualified_name": "Node", "names": ["Node"],
                "generic_params": [{{"kind": "type", "index": 0}}],
                "fields": [{{"name": "next", "type": {{"kind": "instantiation",
                    "generic_ref": "{node}",
                    "arguments": [{{"kind": "type", "type": "u32"}}]}}}}]}}"#
        )),
    );
    let error = validate_generic_expansion(&[by_value_node]).unwrap_err();
    assert!(
        error.to_string().contains("generic expansion")
            || error.to_string().contains("containment cycle")
    );
}

#[test]
fn symbol_association_must_hold_in_both_directions() {
    let records = symbol_association();
    assert!(validate_symbol_association(&records).unwrap() >= 4);

    let without_definition_reverse = |change: &dyn Fn(&mut Value)| {
        let mut records = records.clone();
        let symbol = records
            .iter_mut()
            .find(|row| text(row, &["domain"]) == "symbol")
            .unwrap();
        change(symbol);
        records
    };
    let missing_definition = without_definition_reverse(&|symbol| {
        set(
            member_mut(symbol, &["payload"]),
            "definition_refs",
            value("[]"),
        );
    });
    let error = validate_symbol_association(&missing_definition).unwrap_err();
    assert!(error.to_string().contains("symbol association"));

    let missing_instance = without_definition_reverse(&|symbol| {
        set(
            member_mut(symbol, &["payload"]),
            "instance_refs",
            value("[]"),
        );
    });
    let error = validate_symbol_association(&missing_instance).unwrap_err();
    assert!(error.to_string().contains("symbol association"));

    let mut missing_definition_reverse = records.clone();
    let definition = missing_definition_reverse
        .iter_mut()
        .find(|row| {
            text(row, &["domain"]) == "function" && text(row, &["record_kind"]) == "definition"
        })
        .unwrap();
    set(
        member_mut(definition, &["payload"]),
        "instance_refs",
        value("[]"),
    );
    let error = validate_symbol_association(&missing_definition_reverse).unwrap_err();
    assert!(error.to_string().contains("symbol association"));

    let mut missing_one_sided = records.clone();
    let definition = missing_one_sided
        .iter_mut()
        .find(|row| {
            text(row, &["domain"]) == "function" && text(row, &["record_kind"]) == "definition"
        })
        .unwrap();
    let payload = member_mut(definition, &["payload"]);
    payload.as_map_mut().unwrap().shift_remove("symbol_ref");
    let error = validate_symbol_association(&missing_one_sided).unwrap_err();
    assert!(error.to_string().contains("symbol association"));

    let mut mismatched_implementation = records.clone();
    let implementation = mismatched_implementation
        .iter_mut()
        .find(|row| text(row, &["record_kind"]) == "implementation")
        .unwrap();
    set(
        member_mut(implementation, &["payload"]),
        "symbol_ref",
        Value::str("symbol:test:other"),
    );
    let error = validate_symbol_association(&mismatched_implementation).unwrap_err();
    assert!(error.to_string().contains("symbol association"));

    // A definition/instance pair cannot point at different symbols.
    let mut different_symbols = records;
    let instance = different_symbols
        .iter_mut()
        .find(|row| {
            text(row, &["domain"]) == "function" && text(row, &["record_kind"]) == "instance"
        })
        .unwrap();
    set(
        member_mut(instance, &["payload"]),
        "symbol_ref",
        Value::str("symbol:test:other"),
    );
    let error = validate_symbol_association(&different_symbols).unwrap_err();
    assert!(error.to_string().contains("symbol association"));
}

#[test]
fn pinned_external_references_close_and_unpinned_ones_do_not() {
    let unknown = "symbol:external:test:sha256:outside";
    let mut record = record(
        "function",
        "definition",
        "fndef:test:F",
        value(&format!(
            r#"{{"symbol_ref": "{unknown}", "references": ["{unknown}"]}}"#
        )),
    );
    set(
        &mut record,
        "external_refs",
        Value::List(vec![external(unknown, &digest('d'), "external dependency")]),
    );
    assert_eq!(validate_external_references(&[record.clone()]).unwrap(), 1);
    validate_reference_closure(&[record.clone()], &KnownIds::default()).unwrap();

    let mut no_digest = record.clone();
    set(
        &mut no_digest,
        "external_refs",
        value(&format!(
            r#"[{{"ref": "{unknown}", "reason": "external"}}]"#
        )),
    );
    assert!(validate_external_references(&[no_digest.clone()]).is_err());
    assert!(validate_reference_closure(&[no_digest], &KnownIds::default()).is_err());

    let mut bad_digest = record.clone();
    set(
        &mut bad_digest,
        "external_refs",
        Value::List(vec![external(unknown, "not-a-digest", "external")]),
    );
    assert!(validate_external_references(&[bad_digest]).is_err());

    let mut no_reason = record.clone();
    set(
        &mut no_reason,
        "external_refs",
        Value::List(vec![external(unknown, &digest('d'), "")]),
    );
    assert!(validate_external_references(&[no_reason]).is_err());

    let mut payload_declared = record.clone();
    payload_declared
        .as_map_mut()
        .unwrap()
        .shift_remove("external_refs");
    set(
        member_mut(&mut payload_declared, &["payload"]),
        "external_refs",
        Value::List(vec![external(unknown, &digest('d'), "external")]),
    );
    validate_reference_closure(&[payload_declared], &KnownIds::default()).unwrap();

    let mut undeclared = record;
    undeclared
        .as_map_mut()
        .unwrap()
        .shift_remove("external_refs");
    assert!(validate_reference_closure(&[undeclared], &KnownIds::default()).is_err());
}

#[test]
fn observation_cycles_are_allowed_and_committed_data_passes() {
    let first = "observation:test:sha256:first";
    let second = "observation:test:sha256:second";
    let records = vec![
        record(
            "runtime",
            "observation",
            first,
            value(&format!(
                r#"{{"observation_refs": ["{second}"], "references": ["{second}"]}}"#
            )),
        ),
        record(
            "runtime",
            "observation",
            second,
            value(&format!(
                r#"{{"observation_refs": ["{first}"], "references": ["{first}"]}}"#
            )),
        ),
    ];
    validate_reference_closure(&records, &KnownIds::default()).unwrap();
    let stats = validate_reference_policies(&records, &[]).unwrap();
    assert_eq!(stats.records, 2);

    let committed = committed();
    for shard in &committed.shards {
        let stats =
            validate_reference_policies(&shard.shard().records, &shard.shard().evidence).unwrap();
        assert!(stats.generation_edges > 0);
        assert!(stats.symbol_associations > 0);
    }
}
