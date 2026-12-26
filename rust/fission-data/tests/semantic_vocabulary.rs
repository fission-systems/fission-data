//! The closed SemanticDB vocabulary and its schemas, case by case.

mod common;

use std::collections::BTreeSet;

use common::repository_root;
use fission_data::fpk::sha256_hex;
use fission_data::schema;
use fission_data::semantic::{
    check_condition, check_fact, fact_id, fact_key, fact_sha256, line_range_sha256,
    SEMANTIC_FPK_KIND,
};
use fission_data::text::{load_json, parse_toml};
use fission_data::value::{Key, Value};

/// The closed vocabulary, in the order in which both schemas list it.
const CATEGORIES: [&str; 34] = [
    "memory.allocation",
    "memory.copy",
    "memory.compare",
    "string.length",
    "string.compare",
    "string.transform",
    "math.arithmetic",
    "math.trigonometric",
    "collection.search",
    "collection.sort",
    "compression.encode",
    "compression.decode",
    "compression.configure",
    "compression.oneshot",
    "checksum.compute",
    "checksum.update",
    "checksum.combine",
    "resource.create",
    "resource.release",
    "resource.reset",
    "runtime.initialization",
    "runtime.cleanup",
    "control.termination",
    "control.nonlocal",
    "io.file.open",
    "io.file.close",
    "io.file.read",
    "io.file.write",
    "io.file.seek",
    "io.file.status",
    "library.version",
    "library.introspection",
    "error.reporting",
    "uncategorized",
];

/// The value of a TOML literal.
fn toml(literal: &str) -> Value {
    parse_toml(&format!("v = {literal}"))
        .unwrap()
        .at("v")
        .unwrap()
        .clone()
}

fn set(value: &mut Value, key: &str, entry: Value) {
    value.as_map_mut().unwrap().insert(key.to_owned(), entry);
}

fn applicability() -> Value {
    toml("{ platforms = ['linux-x86_64'], architectures = ['x86_64'], build_conditions = [] }")
}

/// An acceptable fact with no condition.
fn valid_fact() -> Value {
    let mut fact = toml(&format!(
        "{{ predicate = 'return.kind', certainty = 'must', value = 'static_string', \
         scope = {{ inputs = 'all', platforms = ['linux-x86_64'], build_conditions = [] }}, \
         evidence = [{{ kind = 'source', source = 'zlib-1.3.1', file = 'zutil.c', \
         line_start = 27, line_end = 29, sha256 = '{}' }}], \
         author = {{ name = 'Claude (Anthropic)', kind = 'ai-assisted' }} }}",
        "a".repeat(64)
    ));
    set(&mut fact, "condition", Value::None);
    fact
}

fn with(changes: &[(&str, &str)]) -> Value {
    let mut fact = valid_fact();
    for (key, literal) in changes {
        set(&mut fact, key, toml(literal));
    }
    fact
}

fn names(params: &[&str]) -> BTreeSet<Key> {
    params
        .iter()
        .map(|&name| Key::Str(name.to_owned()))
        .collect()
}

fn fact_errors(fact: &Value, params: Option<&[&str]>) -> Vec<String> {
    let params = params.map(names);
    check_fact(fact, params.as_ref(), &Value::str("zlib"), &applicability()).unwrap()
}

fn mentions(errors: &[String], word: &str) -> bool {
    errors.iter().any(|error| error.contains(word))
}

fn load_schema(name: &str) -> Value {
    load_json(&repository_root().join("schemas").join(name)).unwrap()
}

fn schema_errors(document: &Value, name: &str) -> Vec<String> {
    schema::validate(document, &load_schema(name), "$").unwrap()
}

/// The categories a schema allows.
fn categories(name: &str) -> Vec<String> {
    load_schema(name)
        .at("properties")
        .unwrap()
        .at("category")
        .unwrap()
        .at("enum")
        .unwrap()
        .items()
        .unwrap()
        .iter()
        .map(Value::to_string)
        .collect()
}

#[test]
fn categories_are_closed_and_complete() {
    let categories = categories("semantic.schema.json");
    assert_eq!(categories, CATEGORIES);
    assert_eq!(categories.len(), 34);
    assert_eq!(categories.iter().collect::<BTreeSet<_>>().len(), 34);
    for name in ["io.file.open", "uncategorized", "library.version"] {
        assert!(categories.iter().any(|category| category == name), "{name}");
    }
}

#[test]
fn the_category_enums_of_both_schemas_agree() {
    assert_eq!(
        categories("semantic-annotation.schema.json"),
        categories("semantic.schema.json")
    );
}

#[test]
fn the_fpk_kind_is_22() {
    assert_eq!(SEMANTIC_FPK_KIND, 22);
}

#[test]
fn the_id_of_a_single_valued_fact_is_its_predicate() {
    let fact = toml("{ predicate = 'return.kind', value = 'static_string' }");
    let mut fact = fact;
    set(&mut fact, "condition", Value::None);
    assert_eq!(
        fact_id("semantic:zlib:1.3.1:zlibVersion", &fact).unwrap(),
        "semantic:zlib:1.3.1:zlibVersion#return.kind"
    );
}

#[test]
fn fact_ids_carry_the_target_and_the_condition() {
    let fact = toml(
        "{ predicate = 'effects.allocation', value = 'heap', \
         condition = { return = 'value', op = 'eq', value = 'Z_OK' }, \
         condition_tag = 'status_ok' }",
    );
    assert_eq!(
        fact_id("semantic:zlib:1.3.1:deflateInit_", &fact).unwrap(),
        "semantic:zlib:1.3.1:deflateInit_#effects.allocation/heap@status_ok"
    );
}

#[test]
fn fact_ids_include_the_build_configuration() {
    let scoped = |build_conditions: &str| {
        let mut fact = toml(&format!(
            "{{ predicate = 'effects.global_state_write', value = 'global', \
             scope = {{ inputs = 'all', platforms = ['linux-x86_64'], \
             build_conditions = {build_conditions} }} }}"
        ));
        set(&mut fact, "condition", Value::None);
        fact_id("semantic:zlib:1.3.1:crc32", &fact).unwrap()
    };
    assert_eq!(
        scoped("['zlib.z_solo', 'zlib.dynamic_crc_table']"),
        "semantic:zlib:1.3.1:crc32#effects.global_state_write/global\
         ~zlib.dynamic_crc_table+zlib.z_solo"
    );
    assert_eq!(
        scoped("[]"),
        "semantic:zlib:1.3.1:crc32#effects.global_state_write/global"
    );
}

#[test]
fn memory_and_contract_facts_are_keyed_by_their_targets() {
    let mut memory = toml(
        "{ predicate = 'memory.writes', \
         value = { target = 'param:dest', extent = 'param:destLen' } }",
    );
    set(&mut memory, "condition", Value::None);
    assert_eq!(fact_key(&memory).unwrap(), "memory.writes/param:dest");
    let mut contract = toml(
        "{ predicate = 'contract.requires', value = { all_of = [\
         { param = 'strm', op = 'not_null' }, { param = 'level', op = 'ge', value = -1 }] } }",
    );
    set(&mut contract, "condition", Value::None);
    assert_eq!(
        fact_key(&contract).unwrap(),
        "contract.requires/param:level+param:strm"
    );
}

#[test]
fn an_unknown_fact_without_a_value_has_no_target() {
    let mut fact = toml("{ predicate = 'memory.writes' }");
    set(&mut fact, "value", Value::None);
    set(&mut fact, "condition", Value::None);
    assert_eq!(fact_key(&fact).unwrap(), "memory.writes");
}

#[test]
fn the_fact_hash_ignores_bookkeeping() {
    let mut fact = valid_fact();
    let id = fact_id("semantic:zlib:1.3.1:zlibVersion", &fact).unwrap();
    set(&mut fact, "fact_id", Value::Str(id));
    let mut other = fact.clone();
    set(
        &mut other,
        "author",
        toml("{ name = 'Someone', kind = 'human' }"),
    );
    set(&mut other, "verification", toml("{ status = 'reviewed' }"));
    set(&mut other, "analysis_use", Value::str("hint"));
    assert_eq!(fact_sha256(&fact).unwrap(), fact_sha256(&other).unwrap());
    let mut evidence = other.at("evidence").unwrap().items().unwrap();
    set(&mut evidence[0], "line_end", Value::Int(30));
    set(&mut other, "evidence", Value::List(evidence));
    assert_ne!(fact_sha256(&fact).unwrap(), fact_sha256(&other).unwrap());
}

#[test]
fn line_ranges_are_hashed_with_their_newlines() {
    let data = b"a\nb\nc\n";
    assert_eq!(
        line_range_sha256(data, 2, 3).unwrap(),
        sha256_hex(b"b\nc\n")
    );
    for (start, end) in [(3, 4), (0, 1), (3, 2)] {
        assert!(
            line_range_sha256(data, start, end).is_err(),
            "{start}-{end}"
        );
    }
}

#[test]
fn a_valid_fact_has_no_errors() {
    assert_eq!(fact_errors(&valid_fact(), None), Vec::<String>::new());
}

#[test]
fn derived_fields_are_rejected() {
    let fact = with(&[("verification", "{ status = 'reviewed' }")]);
    let errors = fact_errors(&fact, None);
    assert!(mentions(&errors, "verification"), "{errors:?}");
}

#[test]
fn evidence_is_required_unless_the_certainty_is_unknown() {
    let errors = fact_errors(&with(&[("evidence", "[]")]), None);
    assert!(mentions(&errors, "evidence"), "{errors:?}");
    let mut unknown = with(&[("certainty", "'unknown'"), ("evidence", "[]")]);
    set(&mut unknown, "value", Value::None);
    assert_eq!(fact_errors(&unknown, None), Vec::<String>::new());
}

#[test]
fn an_unknown_fact_must_not_carry_a_value() {
    assert!(!fact_errors(&with(&[("certainty", "'unknown'")]), None).is_empty());
}

#[test]
fn bad_values_are_rejected() {
    assert!(!fact_errors(&with(&[("value", "'banana'")]), None).is_empty());
    let status = with(&[
        ("predicate", "'return.status_values'"),
        ("value", "['Z_FINISH']"),
    ]);
    assert!(!fact_errors(&status, None).is_empty());
}

#[test]
fn a_condition_needs_a_tag() {
    let mut fact = with(&[
        (
            "condition",
            "{ return = 'value', op = 'eq', value = 'Z_OK' }",
        ),
        (
            "scope",
            "{ inputs = 'condition', platforms = ['linux-x86_64'], build_conditions = [] }",
        ),
    ]);
    assert!(!fact_errors(&fact, None).is_empty());
    set(&mut fact, "condition_tag", Value::str("status_ok"));
    assert_eq!(fact_errors(&fact, None), Vec::<String>::new());
}

#[test]
fn conditions_reject_nesting_code_and_unknown_names() {
    let errors = |literal: &str, param: &str| {
        check_condition(
            &toml(literal),
            Some(&names(&[param])),
            &Value::str("zlib"),
            "condition",
        )
        .unwrap()
    };
    for (condition, param) in [
        (
            "{ all_of = [{ any_of = [{ param = 'strm', op = 'is_null' }] }] }",
            "strm",
        ),
        (
            "{ param = 'strm', op = 'eq', value = 0, expr = 'x>0' }",
            "strm",
        ),
        ("{ param = 'nope', op = 'is_null' }", "strm"),
        (
            "{ param = 'level', op = 'lt', value = 'Z_FINISH' }",
            "level",
        ),
    ] {
        assert!(!errors(condition, param).is_empty(), "{condition}");
    }
    let accepted = "{ all_of = [{ param = 'strm', op = 'not_null' }, \
                    { return = 'value', op = 'eq', value = 'Z_OK' }] }";
    assert_eq!(errors(accepted, "strm"), Vec::<String>::new());
}

#[test]
fn a_scope_platform_must_be_applicable() {
    let fact = with(&[(
        "scope",
        "{ inputs = 'all', platforms = ['windows'], build_conditions = [] }",
    )]);
    let errors = fact_errors(&fact, None);
    assert!(mentions(&errors, "platform"), "{errors:?}");
}

#[test]
fn a_target_parameter_must_exist() {
    let fact = with(&[
        ("predicate", "'memory.reads'"),
        ("value", "{ target = 'param:buf', extent = 'param:len' }"),
    ]);
    assert_eq!(
        fact_errors(&fact, Some(&["crc", "buf", "len"])),
        Vec::<String>::new()
    );
    assert!(!fact_errors(&fact, Some(&["crc"])).is_empty());
}

/// The smallest annotation document.
fn skeleton() -> Value {
    let mut skeleton =
        toml("{ schema_version = 1, symbol = 'zlibVersion', category = 'library.version' }");
    set(&mut skeleton, "applicability", applicability());
    skeleton
}

/// `valid_fact` as it is written in an annotation, without a null condition.
fn authored_fact() -> Value {
    let mut fact = valid_fact();
    fact.as_map_mut().unwrap().shift_remove("condition");
    fact
}

#[test]
fn the_annotation_schema_accepts_a_minimal_skeleton() {
    assert_eq!(
        schema_errors(&skeleton(), "semantic-annotation.schema.json"),
        Vec::<String>::new()
    );
}

#[test]
fn the_annotation_schema_accepts_facts_and_unresolved_records() {
    let mut document = skeleton();
    set(&mut document, "fact", Value::List(vec![authored_fact()]));
    assert_eq!(
        schema_errors(&document, "semantic-annotation.schema.json"),
        Vec::<String>::new()
    );
    let mut unresolved = skeleton();
    set(
        &mut unresolved,
        "applicability",
        toml("{ platforms = [], architectures = [], build_conditions = [] }"),
    );
    set(
        &mut unresolved,
        "unresolved",
        toml("{ reason = 'macro', macro_target = 'deflateInit_' }"),
    );
    assert_eq!(
        schema_errors(&unresolved, "semantic-annotation.schema.json"),
        Vec::<String>::new()
    );
}

#[test]
fn the_annotation_schema_rejects_derived_fields() {
    let mut fact = authored_fact();
    set(&mut fact, "analysis_use", Value::str("hint"));
    let mut document = skeleton();
    set(&mut document, "fact", Value::List(vec![fact]));
    assert!(!schema_errors(&document, "semantic-annotation.schema.json").is_empty());
}

#[test]
fn the_review_schema_requires_independence() {
    let mut review = toml(&format!(
        "{{ schema_version = 1, review_id = 'zlib-1.3.1-r1-alice', \
         reviewer = {{ name = 'Alice', kind = 'human', affiliation = 'Example' }}, \
         independence = {{ authored_reviewed_facts = false, statement = 'Did not author.' }}, \
         date = '2027-01-05', method = 'source_review', source = 'zlib-1.3.1', \
         annotation_commit = '{}', \
         entry = [{{ fact_id = 'semantic:zlib:1.3.1:crc32#return.kind', \
         fact_sha256 = '{}', decision = 'approve', comment = 'ok' }}] }}",
        "a".repeat(40),
        "b".repeat(64)
    ));
    assert_eq!(
        schema_errors(&review, "semantic-review.schema.json"),
        Vec::<String>::new()
    );
    review.as_map_mut().unwrap().shift_remove("independence");
    assert!(!schema_errors(&review, "semantic-review.schema.json").is_empty());
}
