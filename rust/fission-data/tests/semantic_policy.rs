//! The verification policy, case by case as `tests/test_semantic_policy.py`
//! states it.

use std::collections::BTreeMap;

use fission_data::policy::{
    analysis_use, check_review, derive_verification, provably_disjoint, Counters,
};
use fission_data::semantic::{fact_id, fact_sha256};
use fission_data::text::parse_toml;
use fission_data::value::{Key, Value};

const SID: &str = "semantic:zlib:1.3.1:deflateInit_";
const AUTHOR: &str = "Claude (Anthropic)";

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

fn scope(inputs: &str, platforms: &str, build_conditions: &str) -> Value {
    toml(&format!(
        "{{ inputs = '{inputs}', platforms = {platforms}, build_conditions = {build_conditions} }}"
    ))
}

const LINUX: &str = "['linux-x86_64']";
const HEAP: &str = "'heap'";

/// A fact with its identifier and hash; `value` and `condition` are TOML
/// literals.
fn fact_on(
    platforms: &str,
    predicate: &str,
    certainty: &str,
    value: Option<&str>,
    condition: Option<(&str, &str)>,
) -> Value {
    let inputs = if condition.is_some() {
        "condition"
    } else {
        "all"
    };
    let mut fact = toml(&format!(
        "{{ predicate = '{predicate}', certainty = '{certainty}', \
         evidence = [{{ kind = 'source', source = 'zlib-1.3.1', file = 'deflate.c', \
         line_start = 1, line_end = 2, sha256 = '{}' }}], \
         author = {{ name = '{AUTHOR}', kind = 'ai-assisted' }} }}",
        "b".repeat(64)
    ));
    set(&mut fact, "value", value.map_or(Value::None, toml));
    set(
        &mut fact,
        "condition",
        condition.map_or(Value::None, |(atom, _)| toml(atom)),
    );
    set(&mut fact, "scope", scope(inputs, platforms, "[]"));
    if let Some((_, tag)) = condition {
        set(&mut fact, "condition_tag", Value::str(tag));
    }
    let id = fact_id(SID, &fact).unwrap();
    set(&mut fact, "fact_id", Value::Str(id));
    let digest = fact_sha256(&fact).unwrap();
    set(&mut fact, "fact_sha256", Value::Str(digest));
    fact
}

fn fact(
    predicate: &str,
    certainty: &str,
    value: Option<&str>,
    condition: Option<(&str, &str)>,
) -> Value {
    fact_on(LINUX, predicate, certainty, value, condition)
}

fn kind_fact() -> Value {
    fact("return.kind", "must", Some("'status_code'"), None)
}

fn text(fact: &Value, key: &str) -> String {
    fact.at(key).unwrap().to_string()
}

fn status(fact: &Value) -> String {
    text(fact.at("verification").unwrap(), "status")
}

fn by_id(facts: &[Value]) -> BTreeMap<Key, Value> {
    facts
        .iter()
        .map(|fact| (fact.at("fact_id").unwrap().key().unwrap(), fact.clone()))
        .collect()
}

/// Derives the verification of `facts` as the facts of one record.
fn derive(facts: &mut [Value], reviews: &[Value], resolved: bool) -> Counters {
    let all = by_id(facts);
    derive_verification(facts, reviews, resolved, &all).unwrap()
}

/// The statuses of two or more facts of one record, without reviews.
fn statuses(mut facts: Vec<Value>) -> Vec<String> {
    derive(&mut facts, &[], true);
    facts.iter().map(status).collect()
}

fn entry(fact: &Value, decision: &str) -> Value {
    toml(&format!(
        "{{ fact_id = '{}', fact_sha256 = '{}', decision = '{decision}', \
         comment = 'Checked against cited lines.' }}",
        text(fact, "fact_id"),
        text(fact, "fact_sha256")
    ))
}

fn reviewer(name: &str, kind: &str) -> Value {
    toml(&format!(
        "{{ name = '{name}', kind = '{kind}', affiliation = 'Example' }}"
    ))
}

fn review(fact: &Value, decision: &str) -> Value {
    let mut review = parse_toml(&format!(
        "schema_version = 1\nreview_id = 'r1'\n\
         independence = {{ authored_reviewed_facts = false, statement = 'Did not author.' }}\n\
         date = '2027-01-05'\nmethod = 'source_review'\nsource = 'zlib-1.3.1'\n\
         annotation_commit = '{}'\n",
        "a".repeat(40)
    ))
    .unwrap();
    set(&mut review, "reviewer", reviewer("Alice", "human"));
    set(
        &mut review,
        "entry",
        Value::List(vec![entry(fact, decision)]),
    );
    review
}

fn errors_of(review: &Value, fact: &Value) -> Vec<String> {
    check_review(review, &by_id(std::slice::from_ref(fact)))
        .unwrap()
        .0
}

const RETURN_OK: (&str, &str) = ("{ return = 'value', op = 'eq', value = 'Z_OK' }", "ok");
const RETURN_FAIL: (&str, &str) = ("{ return = 'value', op = 'ne', value = 'Z_OK' }", "fail");
const STRM_NULL: (&str, &str) = ("{ param = 'strm', op = 'is_null' }", "strm_null");
const STRM_OK: (&str, &str) = ("{ param = 'strm', op = 'not_null' }", "strm_ok");
const LEN_ZERO: (&str, &str) = ("{ param = 'len', op = 'eq', value = 0 }", "len0");

fn allocation(certainty: &str, condition: Option<(&str, &str)>) -> Value {
    fact("effects.allocation", certainty, Some(HEAP), condition)
}

#[test]
fn disjoint_status_codes() {
    let a = allocation("must", Some(RETURN_OK));
    let b = allocation("never", Some(RETURN_FAIL));
    assert!(provably_disjoint(&a, &b).unwrap());
    assert_eq!(statuses(vec![a, b]), ["unverified", "unverified"]);
}

#[test]
fn overlapping_ranges_conflict() {
    let a = allocation(
        "must",
        Some(("{ param = 'level', op = 'ge', value = 0 }", "lo")),
    );
    let b = allocation(
        "never",
        Some(("{ param = 'level', op = 'le', value = 9 }", "hi")),
    );
    assert!(!provably_disjoint(&a, &b).unwrap());
    let mut facts = [a, b];
    derive(&mut facts, &[], true);
    for fact in &facts {
        assert_eq!(status(fact), "conflicting");
        assert_eq!(text(fact, "analysis_use"), "blocked");
    }
}

#[test]
fn non_intersecting_ranges_are_disjoint() {
    let a = allocation(
        "must",
        Some(("{ param = 'level', op = 'gt', value = 9 }", "hi")),
    );
    let b = allocation(
        "never",
        Some(("{ param = 'level', op = 'le', value = 9 }", "lo")),
    );
    assert!(provably_disjoint(&a, &b).unwrap());
}

#[test]
fn null_checks_are_disjoint() {
    let a = allocation("must", Some(STRM_OK));
    let b = allocation("never", Some(STRM_NULL));
    assert!(provably_disjoint(&a, &b).unwrap());
}

#[test]
fn any_of_is_never_disjoint() {
    let any = "{ any_of = [{ return = 'value', op = 'eq', value = 'Z_OK' }] }";
    let a = allocation("must", Some((any, "a")));
    let b = allocation("never", Some(RETURN_FAIL));
    assert!(!provably_disjoint(&a, &b).unwrap());
}

#[test]
fn disjoint_platforms() {
    let a = fact_on(LINUX, "effects.allocation", "must", Some(HEAP), None);
    let b = fact_on(
        "['windows-x86_64']",
        "effects.allocation",
        "never",
        Some(HEAP),
        None,
    );
    assert!(provably_disjoint(&a, &b).unwrap());
}

#[test]
fn different_build_configurations_are_disjoint() {
    let global = |certainty| {
        fact(
            "effects.global_state_write",
            certainty,
            Some("'global'"),
            None,
        )
    };
    let a = global("never");
    let mut b = global("must");
    set(
        &mut b,
        "scope",
        scope("all", LINUX, "['zlib.dynamic_crc_table']"),
    );
    assert!(provably_disjoint(&a, &b).unwrap());
    assert_eq!(statuses(vec![a, b])[0], "unverified");
}

#[test]
fn unconditional_overlaps_conditional() {
    let a = allocation("never", None);
    let b = allocation("must", Some(RETURN_OK));
    assert_eq!(statuses(vec![a, b]), ["conflicting", "conflicting"]);
}

#[test]
fn untargeted_never_conflicts_with_targeted_must() {
    let a = fact("effects.allocation", "never", None, None);
    let mut facts = [a, allocation("must", None)];
    derive(&mut facts, &[], true);
    assert_eq!(status(&facts[0]), "conflicting");
    assert_eq!(status(&facts[1]), "conflicting");
    assert_eq!(text(&facts[1], "analysis_use"), "blocked");
}

#[test]
fn untargeted_must_allows_targeted_never() {
    let a = fact("effects.allocation", "must", None, None);
    let b = allocation("never", None);
    assert_eq!(statuses(vec![a, b]), ["unverified", "unverified"]);
}

fn status_values(values: &str, condition: Option<(&str, &str)>) -> Value {
    fact("return.status_values", "must", Some(values), condition)
}

#[test]
fn must_status_values_without_common_value_conflict() {
    let a = status_values("['Z_OK']", None);
    let b = status_values("['Z_STREAM_ERROR']", Some(STRM_NULL));
    assert_eq!(statuses(vec![a, b]), ["conflicting", "conflicting"]);
}

#[test]
fn must_status_values_refinement_is_consistent() {
    let a = status_values("['Z_OK', 'Z_STREAM_ERROR']", None);
    let b = status_values("['Z_STREAM_ERROR']", Some(STRM_NULL));
    assert_eq!(statuses(vec![a, b])[0], "unverified");
}

fn range(value: &str, condition: Option<(&str, &str)>) -> Value {
    fact("return.range", "must", Some(value), condition)
}

#[test]
fn must_disjoint_ranges_conflict() {
    let a = range("{ min = 0, max = 9 }", None);
    let b = range("{ min = 10, max = 20 }", Some(LEN_ZERO));
    assert_eq!(statuses(vec![a, b])[0], "conflicting");
}

#[test]
fn must_one_sided_ranges() {
    for (first, second, expected) in [
        ("{ min = 0 }", "{ max = -1 }", "conflicting"),
        ("{ min = 0 }", "{ max = 0 }", "unverified"),
        ("{ max = 9 }", "{ min = 5, max = 20 }", "unverified"),
        ("{ max = 9 }", "{ min = 10 }", "conflicting"),
        ("{ min = 0 }", "{ min = 100 }", "unverified"),
    ] {
        let facts = vec![range(first, None), range(second, Some(LEN_ZERO))];
        assert_eq!(statuses(facts)[0], expected, "{first} {second}");
    }
}

#[test]
fn must_different_return_kinds_conflict() {
    let a = kind_fact();
    let b = fact("return.kind", "must", Some("'pointer'"), Some(STRM_NULL));
    assert_eq!(statuses(vec![a, b])[0], "conflicting");
}

#[test]
fn must_concrete_extents_that_differ_conflict() {
    let reads = |extent: &str, condition| {
        let value = format!("{{ target = 'param:version', extent = '{extent}' }}");
        fact("memory.reads", "must", Some(&value), condition)
    };
    let a = reads("bytes:1", None);
    let b = reads(
        "bytes:8",
        Some(("{ param = 'level', op = 'eq', value = 0 }", "l0")),
    );
    let c = reads(
        "unknown",
        Some(("{ param = 'level', op = 'eq', value = 1 }", "l1")),
    );
    let statuses = statuses(vec![a, b, c]);
    assert_eq!(statuses[0], "conflicting");
    assert_eq!(statuses[2], "unverified");
}

#[test]
fn must_lifecycle_resources_that_differ_conflict() {
    let creates = |resource: &str, condition| {
        let value = format!("{{ handle = 'param:strm', resource = '{resource}' }}");
        fact("lifecycle.creates", "must", Some(&value), condition)
    };
    let a = creates("zlib.z_stream_state", None);
    let b = creates(
        "zlib.gz_state",
        Some(("{ param = 'level', op = 'eq', value = 0 }", "l0")),
    );
    assert_eq!(statuses(vec![a, b])[0], "conflicting");
}

#[test]
fn must_different_values_on_disjoint_scopes_do_not_conflict() {
    let a = status_values("['Z_OK']", Some(STRM_OK));
    let b = status_values("['Z_STREAM_ERROR']", Some(STRM_NULL));
    assert_eq!(statuses(vec![a, b])[0], "unverified");
}

#[test]
fn different_targets_do_not_conflict() {
    let writes = |certainty, target: &str| {
        let value = format!("{{ target = '{target}', extent = 'unknown' }}");
        fact("memory.writes", certainty, Some(&value), None)
    };
    let a = writes("must", "param:strm");
    let b = writes("never", "param:version");
    assert_eq!(statuses(vec![a, b])[0], "unverified");
}

#[test]
fn valid_human_review_marks_reviewed() {
    let fact = kind_fact();
    let review = review(&fact, "approve");
    let (errors, warnings) = check_review(&review, &by_id(std::slice::from_ref(&fact))).unwrap();
    assert_eq!((errors, warnings), (Vec::new(), Vec::new()));
    let mut facts = [fact];
    let counters = derive(&mut facts, &[review], true);
    let verification = facts[0].at("verification").unwrap();
    assert_eq!(text(verification, "status"), "reviewed");
    assert_eq!(text(verification, "method"), "source_review");
    assert_eq!(*verification.at("review_ids").unwrap(), toml("['r1']"));
    assert_eq!(
        verification.at("scope").unwrap(),
        facts[0].at("scope").unwrap()
    );
    assert_eq!(text(&facts[0], "analysis_use"), "hint");
    assert_eq!(counters, Counters::default());
}

#[test]
fn stale_review_is_ignored() {
    let fact = kind_fact();
    let mut review = review(&fact, "approve");
    let mut stale = entry(&fact, "approve");
    set(&mut stale, "fact_sha256", Value::str("0".repeat(64)));
    set(&mut review, "entry", Value::List(vec![stale]));
    let (errors, warnings) = check_review(&review, &by_id(std::slice::from_ref(&fact))).unwrap();
    assert_eq!(errors, Vec::<String>::new());
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].contains("stale"), "{warnings:?}");
    let mut facts = [fact];
    let counters = derive(&mut facts, &[review], true);
    assert_eq!(status(&facts[0]), "unverified");
    assert_eq!(text(&facts[0], "analysis_use"), "blocked");
    assert_eq!(counters.stale_reviews, 1);
}

/// Asserts that `review` is refused with an error containing `message`, and
/// promotes nothing.
fn assert_refused(fact: Value, review: Value, message: &str) {
    let errors = errors_of(&review, &fact);
    assert!(
        errors.iter().any(|error| error.contains(message)),
        "{errors:?}"
    );
    let mut facts = [fact];
    derive(&mut facts, &[review], true);
    assert_eq!(status(&facts[0]), "unverified");
}

#[test]
fn ai_reviewer_is_invalid() {
    let fact = kind_fact();
    let mut by_a_model = review(&fact, "approve");
    set(&mut by_a_model, "reviewer", reviewer("Bot", "ai"));
    assert_refused(fact, by_a_model, "reviewer.kind must be 'human'");
}

#[test]
fn self_review_is_invalid() {
    let fact = kind_fact();
    let mut own = review(&fact, "approve");
    set(&mut own, "reviewer", reviewer(AUTHOR, "human"));
    assert_refused(fact, own, "author");
}

#[test]
fn independence_must_be_declared() {
    let fact = kind_fact();
    let mut review = review(&fact, "approve");
    set(
        &mut review,
        "independence",
        toml("{ authored_reviewed_facts = true, statement = '' }"),
    );
    assert_refused(fact, review, "independence.authored_reviewed_facts");
}

#[test]
fn unknown_fact_and_bad_commit_are_errors() {
    let fact = kind_fact();
    let mut review = review(&fact, "approve");
    set(&mut review, "annotation_commit", Value::str("HEAD"));
    let unknown = toml(&format!(
        "{{ fact_id = '{SID}#nope', fact_sha256 = '{}', decision = 'approve', comment = '' }}",
        "0".repeat(64)
    ));
    set(
        &mut review,
        "entry",
        Value::List(vec![entry(&fact, "approve"), unknown]),
    );
    assert_eq!(errors_of(&review, &fact).len(), 2);
}

#[test]
fn review_spanning_records_stays_valid() {
    let fact = kind_fact();
    let mut other = self::fact("return.kind", "must", Some("'value'"), None);
    set(
        &mut other,
        "fact_id",
        Value::str("semantic:zlib:1.3.1:crc32#return.kind"),
    );
    let mut review = review(&fact, "approve");
    set(
        &mut review,
        "entry",
        Value::List(vec![entry(&fact, "approve"), entry(&other, "approve")]),
    );
    let all = by_id(&[fact.clone(), other]);
    let mut facts = [fact];
    derive_verification(&mut facts, &[review], true, &all).unwrap();
    assert_eq!(status(&facts[0]), "reviewed");
}

#[test]
fn reject_makes_conflicting() {
    let fact = kind_fact();
    let rejection = review(&fact, "reject");
    let mut facts = [fact];
    derive(&mut facts, &[rejection], true);
    assert_eq!(status(&facts[0]), "conflicting");
    assert_eq!(text(&facts[0], "analysis_use"), "blocked");
}

#[test]
fn needs_change_withholds_promotion_despite_approval() {
    let fact = kind_fact();
    let approve = review(&fact, "approve");
    let mut objection = review(&fact, "needs_change");
    set(&mut objection, "review_id", Value::str("r2"));
    set(&mut objection, "reviewer", reviewer("Bob", "human"));
    let mut facts = [fact];
    let counters = derive(&mut facts, &[approve, objection], true);
    assert_eq!(status(&facts[0]), "unverified");
    assert_eq!(text(&facts[0], "analysis_use"), "blocked");
    assert_eq!(counters.needs_change, 1);
}

#[test]
fn self_approval_detected_despite_case_and_spacing() {
    let fact = kind_fact();
    let mut own = review(&fact, "approve");
    set(
        &mut own,
        "reviewer",
        reviewer("  claude  (ANTHROPIC) ", "human"),
    );
    assert_refused(fact, own, "author");
}

#[test]
fn needs_change_is_counted() {
    let fact = kind_fact();
    let objection = review(&fact, "needs_change");
    let mut facts = [fact];
    let counters = derive(&mut facts, &[objection], true);
    assert_eq!(status(&facts[0]), "unverified");
    assert_eq!(counters.needs_change, 1);
}

#[test]
fn unresolved_is_blocked() {
    let fact = kind_fact();
    let approval = review(&fact, "approve");
    let mut facts = [fact];
    derive(&mut facts, &[approval], false);
    assert_eq!(status(&facts[0]), "reviewed");
    assert_eq!(text(&facts[0], "analysis_use"), "blocked");
}

#[test]
fn unknown_certainty_is_blocked() {
    let fact = fact("return.kind", "unknown", None, None);
    let approval = review(&fact, "approve");
    let mut facts = [fact];
    derive(&mut facts, &[approval], true);
    assert_eq!(text(&facts[0], "analysis_use"), "blocked");
}

/// The analysis use of `fact` once a harness tested it over `verified`.
fn tested(fact: &Value, verified: Value) -> &'static str {
    let mut fact = fact.clone();
    let mut verification = toml("{ status = 'tested', method = 'harness', review_ids = [] }");
    set(&mut verification, "scope", verified);
    set(&mut fact, "verification", verification);
    analysis_use(&fact, true).unwrap()
}

#[test]
fn tested_scope_must_cover_claim() {
    let fact = allocation("never", None);
    assert_eq!(tested(&fact, scope("condition", LINUX, "[]")), "blocked");
    assert_eq!(tested(&fact, scope("all", LINUX, "[]")), "scoped");
    assert_eq!(
        tested(&fact, scope("all", "['windows-x86_64']", "[]")),
        "blocked"
    );
    assert_eq!(
        tested(&fact, scope("all", LINUX, "['zlib.z_solo']")),
        "blocked"
    );
}

#[test]
fn conditional_verification_scope_covers_nothing() {
    let fact = allocation("never", Some(STRM_NULL));
    assert_eq!(tested(&fact, scope("condition", LINUX, "[]")), "blocked");
    assert_eq!(tested(&fact, scope("all", LINUX, "[]")), "scoped");
}
