//! Derives each fact's `verification` and `analysis_use` from hash-bound human
//! reviews and from conflicts between facts; a port of
//! `tools/semantic_policy.py`. See `docs/SEMANTIC_MODEL.md`.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::{Error, Result};
use crate::pattern;
use crate::semantic::{atom_operand, fact_key, fact_target, value_kind, ValueKind, ZLIB_CONSTANTS};
use crate::text::is_space;
use crate::value::{distinct, Key, Value};

/// The value of a named constant; other literals stand for themselves.
fn resolve(literal: &Value) -> Value {
    literal
        .as_str()
        .ok()
        .and_then(|name| ZLIB_CONSTANTS.iter().find(|(known, _)| *known == name))
        .map_or_else(|| literal.clone(), |(_, value)| Value::Int(*value))
}

/// The closed range of integers an atom admits, if it is a range.
fn interval(atom: &Value) -> Result<Option<(i128, i128)>> {
    let op = atom.get("op")?;
    let Value::Int(value) = resolve(atom.get("value")?) else {
        return Ok(None);
    };
    Ok(match op.as_str().unwrap_or_default() {
        "eq" => Some((value, value)),
        "lt" => Some((i128::MIN, value.saturating_sub(1))),
        "le" => Some((i128::MIN, value)),
        "gt" => Some((value.saturating_add(1), i128::MAX)),
        "ge" => Some((value, i128::MAX)),
        _ => None,
    })
}

fn atoms_disjoint(a: &Value, b: &Value) -> Result<bool> {
    let Some(operand) = atom_operand(a)? else {
        return Ok(false);
    };
    if operand.starts_with("build:") || Some(operand) != atom_operand(b)? {
        return Ok(false);
    }
    let ops = [a.at("op")?.to_string(), b.at("op")?.to_string()];
    let both = |x: &str, y: &str| (ops[0] == x && ops[1] == y) || (ops[0] == y && ops[1] == x);
    if both("is_null", "not_null") {
        return Ok(true);
    }
    if both("eq", "ne") {
        return Ok(resolve(a.get("value")?) == resolve(b.get("value")?));
    }
    Ok(match (interval(a)?, interval(b)?) {
        (Some(left), Some(right)) => left.1 < right.0 || right.1 < left.0,
        _ => false,
    })
}

fn conjunction(condition: &Value) -> Result<Option<Vec<Value>>> {
    if condition.has("any_of")? {
        return Ok(None);
    }
    Ok(Some(if condition.has("all_of")? {
        condition.at("all_of")?.items()?
    } else {
        vec![condition.clone()]
    }))
}

fn key_set(value: &Value) -> Result<BTreeSet<Key>> {
    Ok(distinct(value.items()?)?.into_keys().collect())
}

/// Whether two facts can be seen never to describe the same call.
pub fn provably_disjoint(a: &Value, b: &Value) -> Result<bool> {
    let (scope_a, scope_b) = (a.at("scope")?, b.at("scope")?);
    let (platforms_a, platforms_b) = (scope_a.at("platforms")?, scope_b.at("platforms")?);
    if platforms_a.truthy()
        && platforms_b.truthy()
        && key_set(platforms_a)?.is_disjoint(&key_set(platforms_b)?)
    {
        return Ok(true);
    }
    // Build conditions name an exact build configuration ([] = the default
    // one), so different sets never describe the same binary.
    if key_set(scope_a.at("build_conditions")?)? != key_set(scope_b.at("build_conditions")?)? {
        return Ok(true);
    }
    let (condition_a, condition_b) = (a.get("condition")?, b.get("condition")?);
    if condition_a.is_none() || condition_b.is_none() {
        return Ok(false);
    }
    let (Some(atoms_a), Some(atoms_b)) = (conjunction(condition_a)?, conjunction(condition_b)?)
    else {
        return Ok(false);
    };
    for x in &atoms_a {
        for y in &atoms_b {
            if atoms_disjoint(x, y)? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// A person name normalized for the self-approval check.
fn person(name: &Value) -> String {
    let name = if name.truthy() {
        name.to_string()
    } else {
        String::new()
    };
    normalize_name(&name)
}

/// A name with case folded and white space collapsed, for comparing names.
pub(crate) fn normalize_name(name: &str) -> String {
    let words: Vec<&str> = name.split(is_space).filter(|w| !w.is_empty()).collect();
    caseless::default_case_fold_str(&words.join(" "))
}

/// The errors and warnings of one review record. Reviews whose `fact_sha256`
/// no longer matches are stale, which is a warning.
pub fn check_review(
    review: &Value,
    facts: &BTreeMap<Key, Value>,
) -> Result<(Vec<String>, Vec<String>)> {
    let review_id = review
        .entry("review_id")?
        .map_or_else(|| "<unknown>".to_owned(), Value::to_string);
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let empty = Value::table([]);
    let reviewer = review.entry("reviewer")?.unwrap_or(&empty);
    if reviewer.get("kind")?.as_str().ok() != Some("human") {
        errors.push(format!("{review_id}: reviewer.kind must be 'human'"));
    }
    let independence = review.entry("independence")?.unwrap_or(&empty);
    if !matches!(
        independence.get("authored_reviewed_facts")?,
        Value::Bool(false)
    ) {
        errors.push(format!(
            "{review_id}: independence.authored_reviewed_facts must be false"
        ));
    }
    if review.get("method")?.as_str().ok() != Some("source_review") {
        errors.push(format!("{review_id}: method must be 'source_review'"));
    }
    let commit = review
        .entry("annotation_commit")?
        .map_or_else(String::new, Value::to_string);
    if !pattern::is_hex(&commit, 40) {
        errors.push(format!(
            "{review_id}: annotation_commit must be a 40-hex git commit"
        ));
    }
    for entry in review.items_of("entry")? {
        let fact_id = entry.get("fact_id")?;
        let decision = entry.get("decision")?;
        if !matches!(decision.as_str(), Ok("approve" | "reject" | "needs_change")) {
            errors.push(format!(
                "{review_id}: {fact_id}: invalid decision {}",
                decision.repr()
            ));
        }
        let Some(fact) = facts.get(&fact_id.key()?) else {
            errors.push(format!("{review_id}: unknown fact {fact_id}"));
            continue;
        };
        if entry.get("fact_sha256")? != fact.at("fact_sha256")? {
            warnings.push(format!("{review_id}: stale review of {fact_id}"));
            continue;
        }
        if decision.as_str().ok() == Some("approve")
            && person(fact.at("author")?.at("name")?) == person(reviewer.get("name")?)
        {
            errors.push(format!(
                "{review_id}: reviewer is the author of approved fact {fact_id}"
            ));
        }
    }
    Ok((errors, warnings))
}

/// Whether two `must` values for the same fact key cannot both hold.
fn must_values_incompatible(predicate: &Value, a: &Value, b: &Value) -> Result<bool> {
    let kind = value_kind(predicate)?.ok_or_else(|| Error::missing(predicate))?;
    Ok(match kind {
        ValueKind::Constants => key_set(a)?.is_disjoint(&key_set(b)?),
        ValueKind::Range => {
            // A missing bound is unbounded on that side.
            let (below, above) = (Value::Float(f64::NEG_INFINITY), Value::Float(f64::INFINITY));
            let low_a = a.entry("min")?.unwrap_or(&below);
            let high_a = a.entry("max")?.unwrap_or(&above);
            let low_b = b.entry("min")?.unwrap_or(&below);
            let high_b = b.entry("max")?.unwrap_or(&above);
            high_a.lt(low_b)? || high_b.lt(low_a)?
        }
        ValueKind::ReturnKind | ValueKind::Ownership => a != b,
        ValueKind::Lifecycle => a.get("resource")? != b.get("resource")?,
        ValueKind::MemoryAccess => {
            let (x, y) = (a.at("extent")?, b.at("extent")?);
            let unknown = Value::str("unknown");
            *x != unknown && *y != unknown && x != y
        }
        _ => false,
    })
}

fn conflicting_ids(facts: &[Value]) -> Result<BTreeSet<Key>> {
    let mut conflicting = BTreeSet::new();
    for (index, a) in facts.iter().enumerate() {
        for b in &facts[index + 1..] {
            let certainty_a = a.at("certainty")?.as_str()?;
            let certainty_b = b.at("certainty")?.as_str()?;
            let conflict = if certainty_a == "must" && certainty_b == "must" {
                fact_key(a)? == fact_key(b)?
                    && must_values_incompatible(a.at("predicate")?, a.at("value")?, b.at("value")?)?
                    && !provably_disjoint(a, b)?
            } else if matches!(
                (certainty_a, certainty_b),
                ("must", "never") | ("never", "must")
            ) {
                let related = fact_key(a)? == fact_key(b)? || {
                    // A target-less `never` denies every target of the predicate.
                    let (never, must) = if certainty_a == "never" {
                        (a, b)
                    } else {
                        (b, a)
                    };
                    never.at("predicate")? == must.at("predicate")? && fact_target(never)?.is_none()
                };
                related && !provably_disjoint(a, b)?
            } else {
                false
            };
            if conflict {
                conflicting.insert(a.at("fact_id")?.key()?);
                conflicting.insert(b.at("fact_id")?.key()?);
            }
        }
    }
    Ok(conflicting)
}

/// Whether verification over the scope `outer` covers a claim made for `inner`.
fn scope_covers(outer: &Value, inner: &Value) -> Result<bool> {
    if outer.is_none() {
        return Ok(false);
    }
    if !key_set(inner.at("platforms")?)?.is_subset(&key_set(outer.at("platforms")?)?) {
        return Ok(false);
    }
    if key_set(outer.at("build_conditions")?)? != key_set(inner.at("build_conditions")?)? {
        return Ok(false);
    }
    // A verification scope does not record which condition was exercised, so
    // only verification over all inputs can cover a claim.
    Ok(outer.at("inputs")?.as_str().ok() == Some("all"))
}

/// What an analysis may do with a fact that carries its `verification`.
pub fn analysis_use(fact: &Value, resolved: bool) -> Result<&'static str> {
    let verification = fact.at("verification")?;
    let status = verification.at("status")?.as_str()?;
    if !resolved || fact.at("certainty")?.as_str()? == "unknown" {
        return Ok("blocked");
    }
    Ok(match status {
        "reviewed" => "hint",
        "tested" | "proven" if scope_covers(verification.at("scope")?, fact.at("scope")?)? => {
            "scoped"
        }
        _ => "blocked",
    })
}

/// Reviews that no longer apply, or ask for a change.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Counters {
    pub stale_reviews: usize,
    pub needs_change: usize,
}

fn verification(status: &str, method: &str, scope: Value, review_ids: Vec<Value>) -> Value {
    Value::table([
        ("status", Value::str(status)),
        ("method", Value::str(method)),
        ("scope", scope),
        ("review_ids", Value::List(review_ids)),
    ])
}

/// Adds `verification` and `analysis_use` to the facts of one record. Review
/// validity is judged against `all_facts`, every fact of the dataset, so that a
/// review covering several records is not rejected for entries outside this one.
pub fn derive_verification(
    facts: &mut [Value],
    reviews: &[Value],
    resolved: bool,
    all_facts: &BTreeMap<Key, Value>,
) -> Result<Counters> {
    let mut indices = BTreeMap::new();
    for (index, fact) in facts.iter().enumerate() {
        indices.insert(fact.at("fact_id")?.key()?, index);
    }
    let mut counters = Counters::default();
    // Per fact: the decisions and the review each came from.
    let mut decisions: BTreeMap<Key, Vec<(String, Value)>> = BTreeMap::new();
    for review in reviews {
        let (errors, _) = check_review(review, all_facts)?;
        for entry in review.items_of("entry")? {
            let key = entry.get("fact_id")?.key()?;
            let Some(&index) = indices.get(&key) else {
                continue;
            };
            if entry.get("fact_sha256")? != facts[index].at("fact_sha256")? {
                counters.stale_reviews += 1;
                continue;
            }
            if !errors.is_empty() {
                continue;
            }
            let decision = entry.at("decision")?.to_string();
            if decision == "needs_change" {
                counters.needs_change += 1;
            }
            decisions
                .entry(key)
                .or_default()
                .push((decision, review.at("review_id")?.clone()));
        }
    }
    let conflicting = conflicting_ids(facts)?;
    for fact in facts {
        let key = fact.at("fact_id")?.key()?;
        let entries = decisions.get(&key).map(Vec::as_slice).unwrap_or_default();
        let has = |wanted: &str| entries.iter().any(|(decision, _)| decision == wanted);
        let unverified = || verification("unverified", "none", Value::None, Vec::new());
        let result = if conflicting.contains(&key) || has("reject") {
            verification("conflicting", "none", Value::None, Vec::new())
        } else if has("needs_change") {
            // An open change request on the current claim withholds promotion.
            unverified()
        } else if has("approve") {
            let approvals = entries
                .iter()
                .filter(|(decision, _)| decision == "approve")
                .map(|(_, review_id)| review_id.clone())
                .collect();
            let ids = crate::value::sorted(distinct(approvals)?.into_values().collect())?;
            let scope = fact.at("scope")?.clone();
            verification("reviewed", "source_review", scope, ids)
        } else {
            unverified()
        };
        fact.as_map_mut()?.insert("verification".to_owned(), result);
        // `tested` and `proven` are never derived, so nothing is ever `scoped`.
        let usage = analysis_use(fact, resolved)?;
        fact.as_map_mut()?
            .insert("analysis_use".to_owned(), Value::str(usage));
    }
    Ok(counters)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::semantic::{fact_id, fact_sha256};
    use crate::text::parse_toml;

    fn fact(predicate: &str, certainty: &str, extra: &str) -> Value {
        let inputs = if extra.contains("condition =") {
            "condition"
        } else {
            "all"
        };
        let mut fact = parse_toml(&format!(
            "predicate = '{predicate}'\ncertainty = '{certainty}'\nauthor = {{ name = 'Claude (Anthropic)', kind = 'ai-assisted' }}\nevidence = []\n{extra}"
        ))
        .unwrap();
        let map = fact.as_map_mut().unwrap();
        for key in ["value", "condition"] {
            map.entry(key.to_owned()).or_insert(Value::None);
        }
        map.entry("scope".to_owned()).or_insert_with(|| {
            parse_toml(&format!(
                "inputs = '{inputs}'\nplatforms = ['linux-x86_64']\nbuild_conditions = []"
            ))
            .unwrap()
        });
        let id = fact_id("semantic:zlib:1.3.1:f", &fact).unwrap();
        fact.as_map_mut()
            .unwrap()
            .insert("fact_id".to_owned(), Value::Str(id));
        let digest = fact_sha256(&fact).unwrap();
        fact.as_map_mut()
            .unwrap()
            .insert("fact_sha256".to_owned(), Value::Str(digest));
        fact
    }

    fn status(facts: &mut [Value], reviews: &[Value]) -> Vec<String> {
        let all = facts
            .iter()
            .map(|f| (f.at("fact_id").unwrap().key().unwrap(), f.clone()))
            .collect();
        derive_verification(facts, reviews, true, &all).unwrap();
        facts
            .iter()
            .map(|f| {
                let verification = f.at("verification").unwrap();
                format!(
                    "{}/{}",
                    verification.at("status").unwrap(),
                    f.at("analysis_use").unwrap()
                )
            })
            .collect()
    }

    fn conflicts(a: Value, b: Value) -> bool {
        status(&mut [a, b], &[])[0] == "conflicting/blocked"
    }

    #[test]
    fn must_and_never_conflict_unless_provably_disjoint() {
        let heap = |certainty: &str, condition: &str| {
            fact(
                "effects.allocation",
                certainty,
                &format!("value = 'heap'\ncondition_tag = 't'\ncondition = {condition}"),
            )
        };
        for (a, b, expected) in [
            (
                "{ return = 'value', op = 'eq', value = 'Z_OK' }",
                "{ return = 'value', op = 'ne', value = 0 }",
                false,
            ),
            (
                "{ param = 'level', op = 'ge', value = 0 }",
                "{ param = 'level', op = 'le', value = 9 }",
                true,
            ),
            (
                "{ param = 'level', op = 'gt', value = 9 }",
                "{ param = 'level', op = 'le', value = 9 }",
                false,
            ),
            (
                "{ param = 's', op = 'not_null' }",
                "{ param = 's', op = 'is_null' }",
                false,
            ),
            (
                "{ any_of = [{ param = 's', op = 'not_null' }] }",
                "{ param = 's', op = 'is_null' }",
                true,
            ),
        ] {
            assert_eq!(
                conflicts(heap("must", a), heap("never", b)),
                expected,
                "{a} {b}"
            );
        }
        let untargeted = fact("effects.allocation", "never", "");
        let targeted = fact("effects.allocation", "must", "value = 'heap'");
        assert!(conflicts(untargeted, targeted));
        assert!(!conflicts(
            fact("effects.allocation", "must", ""),
            fact("effects.allocation", "never", "value = 'heap'")
        ));
    }

    #[test]
    fn two_must_values_conflict_when_they_cannot_both_hold() {
        for (predicate, a, b, expected) in [
            (
                "return.status_values",
                "['Z_OK']",
                "['Z_STREAM_ERROR']",
                true,
            ),
            (
                "return.status_values",
                "['Z_OK', 'Z_STREAM_ERROR']",
                "['Z_STREAM_ERROR']",
                false,
            ),
            ("return.range", "{ min = 0 }", "{ max = -1 }", true),
            ("return.range", "{ min = 0 }", "{ max = 0 }", false),
            ("return.range", "{ min = 0 }", "{ min = 100 }", false),
            ("return.kind", "'status_code'", "'pointer'", true),
            (
                "memory.reads",
                "{ target = 'global', extent = 'bytes:1' }",
                "{ target = 'global', extent = 'bytes:8' }",
                true,
            ),
            (
                "memory.reads",
                "{ target = 'global', extent = 'bytes:1' }",
                "{ target = 'global', extent = 'unknown' }",
                false,
            ),
        ] {
            let a_fact = fact(predicate, "must", &format!("value = {a}"));
            let b_fact = fact(predicate, "must", &format!("value = {b}"));
            assert_eq!(conflicts(a_fact, b_fact), expected, "{a} {b}");
        }
    }

    fn review(fact: &Value, decision: &str, id: &str, reviewer: &str) -> Value {
        parse_toml(&format!(
            "review_id = '{id}'\nmethod = 'source_review'\nannotation_commit = '{}'\nreviewer = {{ name = '{reviewer}', kind = 'human' }}\nindependence = {{ authored_reviewed_facts = false }}\n[[entry]]\nfact_id = '{}'\nfact_sha256 = '{}'\ndecision = '{decision}'",
            "a".repeat(40),
            fact.at("fact_id").unwrap(),
            fact.at("fact_sha256").unwrap(),
        ))
        .unwrap()
    }

    #[test]
    fn only_an_unopposed_review_by_someone_else_promotes_a_fact() {
        let base = fact("return.kind", "must", "value = 'status_code'");
        let run = |reviews: &[Value]| status(&mut [base.clone()], reviews).remove(0);
        let approve = review(&base, "approve", "r1", "Alice");
        assert_eq!(run(std::slice::from_ref(&approve)), "reviewed/hint");
        let own = review(&base, "approve", "r1", "  claude  (ANTHROPIC) ");
        assert_eq!(run(&[own]), "unverified/blocked");
        assert_eq!(
            run(&[review(&base, "reject", "r1", "Bob")]),
            "conflicting/blocked"
        );
        let objection = review(&base, "needs_change", "r2", "Bob");
        assert_eq!(run(&[approve, objection]), "unverified/blocked");
    }
}
