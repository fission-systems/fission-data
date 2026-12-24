//! Deterministic trust materialization with scope partitions (design
//! section 3).
//!
//! Trust is derived from verified immutable attestations and conflict sets,
//! partitioned into disjoint applicability scopes. Attestations are accepted
//! only as a [`VerifiedAttestationSet`], which only the provenance module can
//! make. Resolving the scope for a consumer is the reader's work
//! (`fission_kb::trust::resolve_trust`).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use fission_kb::identity::trust_scope;
use fission_kb::trust::{max_consumer_policy, DERIVATIONS, ORIGINS};

/// The applicability of a scope: a product over languages, targets (as
/// canonical JSON), build references and conditions.
pub use fission_kb::trust::ScopeSet as Scope;

use crate::error::Result;
use crate::kb::common::{
    canonical_json, from_json, invalid, is_hex64, jcs_sha256, member, parse_canonical_json,
    repr_strings, subscript, to_json, unknown_keys, validate_languages, validate_target_context,
};
use crate::kb::provenance::VerifiedAttestationSet;
use crate::value::{sorted, Map, Value};

pub const DIMENSIONS: [&str; 4] = ["languages", "targets", "build_refs", "conditions"];

/// Verification levels and their rank; a conflict ranks below everything.
const VERIFICATION_RANK: [(&str, i8); 5] = [
    ("unverified", 0),
    ("reviewed", 2),
    ("tested", 3),
    ("proven", 4),
    ("conflicting", -1),
];

fn string_list(value: &Value, field: &str) -> Result<BTreeSet<String>> {
    let items = match value {
        Value::List(items) if !items.is_empty() => items,
        _ => return Err(invalid(format!("scope {field} must be a non-empty list"))),
    };
    items
        .iter()
        .map(|item| match item {
            Value::Str(text) if !text.is_empty() => Ok(text.clone()),
            _ => Err(invalid(format!(
                "scope {field} entries must be non-empty strings"
            ))),
        })
        .collect()
}

/// The scope that an applicability object describes.
pub fn normalize_scope(applicability: &Value) -> Result<Scope> {
    let Value::Dict(map) = applicability else {
        return Err(invalid("applicability must be an object"));
    };
    let unknown = unknown_keys(map, &DIMENSIONS);
    if !unknown.is_empty() {
        return Err(invalid(format!(
            "unknown applicability fields: {}",
            repr_strings(unknown)
        )));
    }
    let mut scope = Scope::default();
    if let Some(languages) = map.get("languages") {
        scope.languages = Some(validate_languages(languages)?.into_iter().collect());
    }
    if let Some(targets) = map.get("targets") {
        let targets = match targets {
            Value::List(items) if !items.is_empty() => items,
            _ => return Err(invalid("scope targets must be a non-empty list")),
        };
        scope.targets = Some(
            targets
                .iter()
                .map(|target| canonical_json(&validate_target_context(target)?))
                .collect::<Result<_>>()?,
        );
    }
    if let Some(build_refs) = map.get("build_refs") {
        scope.build_refs = Some(string_list(build_refs, "build_refs")?);
    }
    if let Some(conditions) = map.get("conditions") {
        scope.conditions = Some(string_list(conditions, "conditions")?);
    }
    Ok(scope)
}

/// The applicability object of a scope, with every list sorted.
pub fn scope_to_applicability(scope: &Scope) -> Result<Value> {
    let mut result = Map::new();
    for (name, values) in DIMENSIONS.into_iter().zip(scope.dimensions()) {
        let Some(values) = values else {
            continue;
        };
        let items = values
            .iter()
            .map(|value| {
                if name == "targets" {
                    validate_target_context(&parse_canonical_json(value.as_bytes())?)
                } else {
                    Ok(Value::str(value.as_str()))
                }
            })
            .collect::<Result<_>>()?;
        result.insert(name.to_owned(), Value::List(items));
    }
    Ok(Value::Dict(result))
}

pub fn scope_id(scope: &Scope) -> Result<String> {
    jcs_sha256(&scope_to_applicability(scope)?)
}

/// The applicability shared by two applicability objects, if there is any.
pub fn applicability_intersection(a: &Value, b: &Value) -> Result<Option<Value>> {
    normalize_scope(a)?
        .intersect(&normalize_scope(b)?)
        .map(|scope| scope_to_applicability(&scope))
        .transpose()
}

struct Support {
    id: Value,
    rank: i8,
    scope: Scope,
}

struct Conflict {
    id: Value,
    scope: Scope,
}

#[derive(PartialEq)]
struct Outcome {
    verification: &'static str,
    policy: &'static str,
    attestation_refs: Vec<Value>,
    conflict_refs: Vec<Value>,
}

/// The attestations that support a claim, with their rank and scope.
fn supporting(
    attestations: &[Value],
    claim_sha256: &str,
    rulesets: &Value,
) -> Result<Vec<Support>> {
    let mut valid = Vec::new();
    for attestation in attestations {
        if !matches!(attestation, Value::Dict(_)) {
            return Err(invalid("attestation must be an object"));
        }
        let field = |key: &str, default: &str| -> Result<bool> {
            Ok(attestation
                .entry(key)?
                .is_none_or(|value| *value == Value::str(default)))
        };
        if *attestation.get("target_claim_sha256")? != Value::str(claim_sha256)
            || !field("status", "valid")?
            || !field("result", "approve")?
            || attestation.get("ruleset_hashes")? != rulesets
        {
            continue;
        }
        let kind = attestation.get("kind")?;
        let rank = match kind.as_str().unwrap_or_default() {
            "review" => 2,
            "test" => 3,
            "proof" => 4,
            _ => {
                return Err(invalid(format!(
                    "unsupported attestation kind {}",
                    kind.repr()
                )))
            }
        };
        let empty = Value::Dict(Map::new());
        valid.push(Support {
            id: attestation.get("id")?.clone(),
            rank,
            scope: normalize_scope(attestation.entry("scope")?.unwrap_or(&empty))?,
        });
    }
    Ok(valid)
}

fn evaluate_cell(
    cell: &Scope,
    attestations: &[Support],
    conflicts: &[Conflict],
    origin: &str,
) -> Result<Outcome> {
    // A conflict without an id still blocks; only attestations skip theirs.
    let conflict_refs = sorted(
        conflicts
            .iter()
            .filter(|conflict| conflict.scope.intersect(cell).is_some())
            .map(|conflict| conflict.id.clone())
            .collect(),
    )?;
    let blocked = |verification, conflict_refs| Outcome {
        verification,
        policy: "blocked",
        attestation_refs: Vec::new(),
        conflict_refs,
    };
    if !conflict_refs.is_empty() {
        return Ok(blocked("conflicting", conflict_refs));
    }
    let covering: Vec<&Support> = attestations
        .iter()
        .filter(|support| support.scope.covers(cell))
        .collect();
    let Some(best_rank) = covering.iter().map(|support| support.rank).max() else {
        return Ok(blocked("unverified", Vec::new()));
    };
    let verification: &'static str = VERIFICATION_RANK
        .into_iter()
        .find(|&(name, rank)| rank == best_rank && name != "unverified")
        .map_or("unverified", |(name, _)| name);
    Ok(Outcome {
        verification,
        policy: max_consumer_policy(origin, verification)
            .map_err(|error| invalid(error.to_string()))?,
        attestation_refs: sorted(
            covering
                .iter()
                .filter(|support| !support.id.is_none())
                .map(|support| support.id.clone())
                .collect(),
        )?,
        conflict_refs: Vec::new(),
    })
}

type Cell = [Option<BTreeSet<String>>; 4];

/// Greedily merges regions that differ in exactly one dimension and have the
/// same outcome.
fn merge_regions(mut regions: Vec<(Cell, Outcome)>) -> Vec<(Cell, Outcome)> {
    let mergeable = |a: &(Cell, Outcome), b: &(Cell, Outcome)| -> Option<usize> {
        if a.1 != b.1 {
            return None;
        }
        let mut differing = None;
        for (dimension, (left, right)) in a.0.iter().zip(&b.0).enumerate() {
            if left == right {
                continue;
            }
            if left.is_none() || right.is_none() || differing.is_some() {
                return None;
            }
            differing = Some(dimension);
        }
        differing
    };
    loop {
        let found = (0..regions.len()).find_map(|i| {
            (i + 1..regions.len())
                .find_map(|j| mergeable(&regions[i], &regions[j]).map(|d| (i, j, d)))
        });
        let Some((i, j, dimension)) = found else {
            return regions;
        };
        let removed = regions.remove(j);
        if let (Some(into), Some(from)) = (&mut regions[i].0[dimension], &removed.0[dimension]) {
            into.extend(from.iter().cloned());
        }
    }
}

/// Derives the scoped trust of one claim (record or fact).
///
/// `claim` needs `claim_sha256`, `origin`, `derivation` and `applicability`.
/// Conflicts carry `id`, `target_claim_sha256` and `scope`. The result is
/// derived entirely from the inputs.
pub fn materialize_trust(
    claim: &Value,
    attestations: &VerifiedAttestationSet,
    conflicts: &[Value],
    rulesets: &Value,
) -> Result<Value> {
    if !matches!(claim, Value::Dict(_)) {
        return Err(invalid("claim must be an object"));
    }
    if attestations.rulesets() != rulesets {
        return Err(invalid(
            "verified attestation rulesets do not match materialization rulesets",
        ));
    }
    let claim_sha = match claim.get("claim_sha256")? {
        Value::Str(text) if text.chars().count() == 64 => text.as_str(),
        _ => return Err(invalid("claim_sha256 must be a 64-hex digest")),
    };
    let origin = claim.get("origin")?;
    let derivation = claim.get("derivation")?;
    if !member(origin, ORIGINS)? {
        return Err(invalid(format!("unsupported origin {}", origin.repr())));
    }
    if !member(derivation, DERIVATIONS)? {
        return Err(invalid(format!(
            "unsupported derivation {}",
            derivation.repr()
        )));
    }
    let empty = Value::Dict(Map::new());
    let claim_scope = normalize_scope(claim.entry("applicability")?.unwrap_or(&empty))?;
    if claim_scope
        .dimensions()
        .iter()
        .any(|values| values.as_ref().is_some_and(BTreeSet::is_empty))
    {
        return Err(invalid("claim applicability must not be empty"));
    }
    if !matches!(rulesets, Value::Dict(map) if !map.is_empty()) {
        return Err(invalid("rulesets must be a non-empty mapping"));
    }
    if !attestations.claim_sha256s().contains(claim_sha) {
        return Err(invalid(
            "claim hash is not covered by the verified attestation set",
        ));
    }
    let support = supporting(attestations.attestations(), claim_sha, rulesets)?;
    let mut active = Vec::new();
    for conflict in conflicts {
        if !matches!(conflict, Value::Dict(_)) {
            return Err(invalid("conflict must be an object"));
        }
        if *conflict.get("target_claim_sha256")? != Value::str(claim_sha)
            || conflict
                .entry("status")?
                .is_some_and(|status| *status != Value::str("active"))
        {
            continue;
        }
        let scope = normalize_scope(conflict.entry("scope")?.unwrap_or(&empty))?;
        if scope.intersect(&claim_scope).is_none() {
            continue;
        }
        active.push(Conflict {
            id: conflict.get("id")?.clone(),
            scope,
        });
    }

    // Atomic boundaries from the claim and every scoped input.
    let inputs: Vec<&Scope> = support
        .iter()
        .map(|support| &support.scope)
        .chain(active.iter().map(|conflict| &conflict.scope))
        .collect();
    let atoms: Vec<Vec<Option<&String>>> = claim_scope
        .dimensions()
        .into_iter()
        .enumerate()
        .map(|(dimension, claimed)| {
            let values: BTreeSet<&String> = match claimed {
                Some(values) => values.iter().collect(),
                None => inputs
                    .iter()
                    .filter_map(|scope| scope.dimensions()[dimension].as_ref())
                    .flatten()
                    .collect(),
            };
            if values.is_empty() {
                vec![None]
            } else {
                values.into_iter().map(Some).collect()
            }
        })
        .collect();

    // Only cells within the claim scope.
    let mut cells = Vec::new();
    let total: usize = atoms.iter().map(Vec::len).product();
    for index in 0..total {
        let mut rest = index;
        let mut cell: Cell = Default::default();
        for (dimension, values) in atoms.iter().enumerate().rev() {
            cell[dimension] = values[rest % values.len()].map(|v| BTreeSet::from([v.clone()]));
            rest /= values.len();
        }
        let scope = Scope::from_dimensions(cell.clone());
        if scope.intersect(&claim_scope).is_none() {
            continue;
        }
        let outcome = evaluate_cell(&scope, &support, &active, origin.as_str()?)?;
        cells.push((cell, outcome));
    }

    let mut scopes: BTreeMap<String, Value> = BTreeMap::new();
    for (cell, outcome) in merge_regions(cells) {
        let applicability = scope_to_applicability(&Scope::from_dimensions(cell))?;
        let mut scope = trust_scope(
            &to_json(&applicability)?,
            outcome.verification,
            outcome.policy,
            &[],
            &[],
        )
        .map_err(|error| invalid(error.to_string()))?;
        scope["attestation_refs"] = to_json(&Value::List(outcome.attestation_refs))?;
        scope["conflict_refs"] = to_json(&Value::List(outcome.conflict_refs))?;
        // Regions are disjoint, so their applicabilities are distinct.
        scopes.insert(canonical_json(&applicability)?, from_json(scope));
    }
    Ok(Value::table([
        ("origin", origin.clone()),
        ("derivation", derivation.clone()),
        ("scopes", Value::List(scopes.into_values().collect())),
    ]))
}

/// Turns a [`find_conflicts`] descriptor into a canonical conflict record,
/// which binds every participating claim id to its claim hash.
pub fn canonical_conflict_record(conflict: &Value, claim_sha256s: &Value) -> Result<Value> {
    if !matches!(conflict, Value::Dict(_)) {
        return Err(invalid("conflict descriptor must be an object"));
    }
    let claims = match conflict.get("claims")? {
        Value::List(items)
            if items.len() >= 2
                && items
                    .iter()
                    .all(|item| matches!(item, Value::Str(text) if !text.is_empty())) =>
        {
            items
        }
        _ => {
            return Err(invalid(
                "conflict claims must contain at least two claim ids",
            ))
        }
    };
    let sorted: BTreeSet<&str> = claims.iter().map(Value::as_str).collect::<Result<_>>()?;
    if sorted.len() != claims.len() {
        return Err(invalid("conflict claims must be unique"));
    }
    let mut bound = Map::new();
    for claim_id in &sorted {
        let shown = Value::str(*claim_id).repr();
        let found = match claim_sha256s {
            Value::Dict(map) => map.get(*claim_id),
            other if !other.has(claim_id)? => None,
            other => Some(subscript(other, claim_id)?),
        };
        let Some(claim_sha) = found else {
            return Err(invalid(format!(
                "conflict claim {shown} has no claim hash mapping"
            )));
        };
        if !matches!(claim_sha, Value::Str(text) if is_hex64(text)) {
            return Err(invalid(format!(
                "conflict claim {shown} has invalid claim hash"
            )));
        }
        bound.insert((*claim_id).to_owned(), claim_sha.clone());
    }
    let target = conflict.get("target")?;
    let aspect = conflict.get("aspect")?;
    let text = |value: &Value| matches!(value, Value::Str(text) if !text.is_empty());
    if !text(target) || !text(aspect) {
        return Err(invalid("conflict requires string target and aspect"));
    }
    let active = Value::str("active");
    let status = conflict.entry("status")?.unwrap_or(&active);
    if *status != active && *status != Value::str("resolved") {
        return Err(invalid(format!(
            "unsupported conflict status {}",
            status.repr()
        )));
    }
    let empty = Value::Dict(Map::new());
    let scope = scope_to_applicability(&normalize_scope(
        conflict.entry("scope")?.unwrap_or(&empty),
    )?)?;
    let id = conflict.get("id")?;
    if !text(id) {
        return Err(invalid("conflict id is required"));
    }
    Ok(Value::table([
        ("schema", Value::str("fission-kb/conflict/1")),
        ("id", id.clone()),
        (
            "claims",
            Value::List(sorted.into_iter().map(Value::str).collect()),
        ),
        ("claim_sha256s", Value::Dict(bound)),
        ("target", target.clone()),
        ("aspect", aspect.clone()),
        ("scope", scope),
        ("status", status.clone()),
    ]))
}

/// The inputs of [`materialize_trust`] that canonical conflict records hold
/// for one claim.
pub fn project_conflicts_for_claim(
    conflicts: &[Value],
    claim_id: &str,
    claim_sha256: &str,
) -> Result<Vec<Value>> {
    if claim_id.is_empty() {
        return Err(invalid("claim_id is required for conflict projection"));
    }
    if !is_hex64(claim_sha256) {
        return Err(invalid("claim_sha256 is required for conflict projection"));
    }
    let mut projected: Vec<(Value, Value)> = Vec::new();
    for conflict in conflicts {
        if !matches!(conflict, Value::Dict(_))
            || *conflict.get("schema")? != Value::str("fission-kb/conflict/1")
        {
            return Err(invalid(
                "conflicts must be canonical fission-kb/conflict/1 records",
            ));
        }
        let (claims, bound) = (conflict.get("claims")?, conflict.get("claim_sha256s")?);
        if !matches!(claims, Value::List(_)) || !matches!(bound, Value::Dict(_)) {
            return Err(invalid("malformed canonical conflict record"));
        }
        if !claims.has(claim_id)? {
            continue;
        }
        if *bound.get(claim_id)? != Value::str(claim_sha256) {
            return Err(invalid(
                "conflict claim hash mapping does not match the projected claim",
            ));
        }
        let id = subscript(conflict, "id")?;
        let active = Value::str("active");
        projected.push((
            id.clone(),
            Value::table([
                ("id", id.clone()),
                ("target_claim_sha256", Value::str(claim_sha256)),
                ("scope", subscript(conflict, "scope")?.clone()),
                (
                    "status",
                    conflict.entry("status")?.unwrap_or(&active).clone(),
                ),
            ]),
        ));
    }
    // Fails here if the ids cannot be ordered.
    sorted(projected.iter().map(|(id, _)| id.clone()).collect())?;
    projected.sort_by(|(a, _), (b, _)| a.compare(b).ok().flatten().unwrap_or(Ordering::Equal));
    Ok(projected.into_iter().map(|(_, record)| record).collect())
}

/// Finds incompatible claims over overlapping applicability scopes. Each claim
/// has `id`, `target`, `aspect`, `value` and `applicability`; no winner is
/// picked.
pub fn find_conflicts(claims: &[Value]) -> Result<Vec<Value>> {
    let mut grouped: BTreeMap<(String, String), Vec<&Value>> = BTreeMap::new();
    for claim in claims {
        let (Value::Str(target), Value::Str(aspect)) = (claim.get("target")?, claim.get("aspect")?)
        else {
            return Err(invalid(
                "claims require string target and aspect for conflict detection",
            ));
        };
        grouped
            .entry((target.clone(), aspect.clone()))
            .or_default()
            .push(claim);
    }
    let mut conflicts = Vec::new();
    for ((target, aspect), claims) in grouped {
        let mut group = claims
            .into_iter()
            .map(|claim| Ok((subscript(claim, "id")?.as_str()?.to_owned(), claim)))
            .collect::<Result<Vec<_>>>()?;
        group.sort_by(|a, b| a.0.cmp(&b.0));
        for (i, (a_id, a)) in group.iter().enumerate() {
            for (b_id, b) in &group[i + 1..] {
                if canonical_json(a.get("value")?)? == canonical_json(b.get("value")?)? {
                    continue;
                }
                let Some(overlap) = applicability_intersection(
                    subscript(a, "applicability")?,
                    subscript(b, "applicability")?,
                )?
                else {
                    continue;
                };
                let claims = Value::List(vec![Value::str(a_id), Value::str(b_id)]);
                let digest = jcs_sha256(&Value::table([
                    ("claims", claims.clone()),
                    ("scope", overlap.clone()),
                ]))?;
                conflicts.push(Value::table([
                    ("id", Value::str(format!("conflict:{}", &digest[..32]))),
                    ("claims", claims),
                    ("target", Value::str(target.as_str())),
                    ("aspect", Value::str(aspect.as_str())),
                    ("scope", overlap),
                ]));
            }
        }
    }
    Ok(conflicts)
}
