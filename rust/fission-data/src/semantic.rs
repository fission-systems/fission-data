//! SemanticDB vocabulary, identifiers and fact hashing; a port of
//! `tools/semanticdb.py`. The normative model is `docs/SEMANTIC_MODEL.md`.
//!
//! Checking is declarative: conditions are inspected by shape and never
//! evaluated.

use std::collections::BTreeSet;

use crate::error::{Error, Result};
use crate::fpk::sha256_hex;
use crate::json::canonical;
use crate::pattern;
use crate::repr::repr_str;
use crate::value::{distinct, is_sorted_unique, sorted, Key, Value};

pub const SEMANTIC_FPK_KIND: u16 = 22;
pub const SCHEMA_VERSION: i128 = 1;

pub const CERTAINTIES: &[&str] = &["must", "may", "never", "unknown"];
pub const STATUSES: &[&str] = &["unverified", "reviewed", "tested", "proven", "conflicting"];
pub const ANALYSIS_USES: &[&str] = &["blocked", "hint", "scoped"];

/// What a predicate's value is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueKind {
    None,
    Target,
    MemoryAccess,
    ReturnKind,
    Ownership,
    Range,
    Constants,
    ParamRef,
    ParamRefs,
    Lifecycle,
    Condition,
}

const PREDICATES: &[(&str, ValueKind)] = &[
    ("properties.pure", ValueKind::None),
    ("properties.deterministic", ValueKind::None),
    ("properties.returns_normally", ValueKind::None),
    ("properties.thread_safe", ValueKind::None),
    ("effects.memory_read", ValueKind::Target),
    ("effects.memory_write", ValueKind::Target),
    ("effects.allocation", ValueKind::Target),
    ("effects.deallocation", ValueKind::Target),
    ("effects.external_io", ValueKind::None),
    ("effects.global_state_write", ValueKind::Target),
    ("memory.reads", ValueKind::MemoryAccess),
    ("memory.writes", ValueKind::MemoryAccess),
    ("return.kind", ValueKind::ReturnKind),
    ("return.nullable", ValueKind::None),
    ("return.ownership", ValueKind::Ownership),
    ("return.range", ValueKind::Range),
    ("return.status_values", ValueKind::Constants),
    ("alias.returns_param", ValueKind::ParamRef),
    ("alias.may_alias", ValueKind::ParamRefs),
    ("lifecycle.creates", ValueKind::Lifecycle),
    ("lifecycle.releases", ValueKind::Lifecycle),
    ("lifecycle.requires_live", ValueKind::Lifecycle),
    ("contract.requires", ValueKind::Condition),
    ("contract.ensures", ValueKind::Condition),
];

pub const CORE_PREDICATES: &[&str] = &[
    "properties.pure",
    "properties.deterministic",
    "properties.returns_normally",
    "effects.memory_read",
    "effects.memory_write",
    "effects.allocation",
    "effects.deallocation",
    "effects.external_io",
    "effects.global_state_write",
    "return.kind",
];

const RETURN_KINDS: &[&str] = &["status_code", "value", "pointer", "static_string", "void"];
const OWNERSHIPS: &[&str] = &["borrowed", "owned", "none"];

/// The named integer constants of zlib, as `zlib.h` defines them.
pub const ZLIB_CONSTANTS: &[(&str, i128)] = &[
    ("Z_OK", 0),
    ("Z_STREAM_END", 1),
    ("Z_NEED_DICT", 2),
    ("Z_ERRNO", -1),
    ("Z_STREAM_ERROR", -2),
    ("Z_DATA_ERROR", -3),
    ("Z_MEM_ERROR", -4),
    ("Z_BUF_ERROR", -5),
    ("Z_VERSION_ERROR", -6),
    ("Z_NO_COMPRESSION", 0),
    ("Z_BEST_SPEED", 1),
    ("Z_BEST_COMPRESSION", 9),
    ("Z_DEFAULT_COMPRESSION", -1),
    ("Z_DEFLATED", 8),
    ("Z_NULL", 0),
];

/// Per-library closed vocabularies.
struct Library {
    resources: &'static [&'static str],
    build_conditions: &'static [&'static str],
    constants: &'static [(&'static str, i128)],
}

/// The vocabulary of `library`; empty for a library without one.
fn vocabulary(library: &Value) -> Result<Library> {
    Ok(match library.key()? {
        Key::Str(name) if name == "zlib" => Library {
            resources: &["zlib.z_stream_state", "zlib.gz_state"],
            build_conditions: &["zlib.z_solo", "zlib.dynamic_crc_table"],
            constants: ZLIB_CONSTANTS,
        },
        _ => Library {
            resources: &[],
            build_conditions: &[],
            constants: &[],
        },
    })
}

const CONDITION_OPS: &[&str] = &["eq", "ne", "lt", "le", "gt", "ge", "is_null", "not_null"];
const UNARY_OPS: &[&str] = &["is_null", "not_null"];

const FACT_KEYS_REQUIRED: &[&str] = &[
    "predicate",
    "certainty",
    "value",
    "condition",
    "scope",
    "evidence",
    "author",
];
const FACT_KEYS_DERIVED: &[&str] = &["verification", "analysis_use", "fact_sha256", "fact_id"];
const HASHED_FACT_KEYS: &[&str] = &[
    "fact_id",
    "predicate",
    "certainty",
    "value",
    "condition",
    "scope",
    "evidence",
];

const IDENT: &str = "^[A-Za-z_][A-Za-z0-9_]*$";
const TAG: &str = "^[a-z0-9_]+$";
const PARAM: &str = "^param:([A-Za-z_][A-Za-z0-9_]*)$";
const TARGET: &str =
    r"^(?:param:([A-Za-z_][A-Za-z0-9_]*)(?:\.[A-Za-z_][A-Za-z0-9_]*)?|global|heap|return)$";
const EXTENT: &str = "^(?:param:([A-Za-z_][A-Za-z0-9_]*)|bytes:[0-9]+|unknown)$";

/// Parameter names of a prototype, or `None` to accept any.
pub type ParamNames<'a> = Option<&'a BTreeSet<Key>>;

pub fn value_kind(predicate: &Value) -> Result<Option<ValueKind>> {
    predicate.key()?;
    Ok(predicate.as_str().ok().and_then(|predicate| {
        PREDICATES
            .iter()
            .find(|(name, _)| *name == predicate)
            .map(|(_, kind)| *kind)
    }))
}

fn kind_of(predicate: &Value) -> Result<ValueKind> {
    value_kind(predicate)?.ok_or_else(|| Error::missing(predicate))
}

/// Whether `value` is one of the strings of `vocabulary`.
fn is_one_of(value: &Value, vocabulary: &[&str]) -> bool {
    value.as_str().is_ok_and(|text| vocabulary.contains(&text))
}

fn is_int(value: &Value) -> bool {
    matches!(value, Value::Int(_))
}

fn key_set(map: &crate::value::Map) -> BTreeSet<&str> {
    map.keys().map(String::as_str).collect()
}

fn str_list(items: impl IntoIterator<Item = impl AsRef<str>>) -> String {
    let items: Vec<String> = items
        .into_iter()
        .map(|item| repr_str(item.as_ref()))
        .collect();
    format!("[{}]", items.join(", "))
}

/// The captures of the first group when `pattern` matches the whole value.
fn matches(pattern: &str, text: &str) -> Result<Option<Option<String>>> {
    pattern::with(pattern, |regex| {
        regex
            .captures(text)
            .map(|found| found.get(1).map(|group| group.as_str().to_owned()))
    })
}

pub fn semantic_id(library: &Value, version: &Value, symbol: &Value) -> String {
    format!("semantic:{library}:{version}:{symbol}")
}

/// The atoms of a condition: the list under `all_of` or `any_of`, or itself.
pub fn atoms(condition: &Value) -> Result<Vec<Value>> {
    for group in ["all_of", "any_of"] {
        if condition.has(group)? {
            return condition.at(group)?.items();
        }
    }
    Ok(vec![condition.clone()])
}

pub fn atom_operand(atom: &Value) -> Result<Option<String>> {
    Ok(if atom.has("param")? {
        Some(format!("param:{}", atom.at("param")?))
    } else if atom.has("return")? {
        Some("return".to_owned())
    } else if atom.has("build_condition")? {
        Some(format!("build:{}", atom.at("build_condition")?))
    } else {
        None
    })
}

fn condition_operands(condition: &Value) -> Result<Vec<String>> {
    let mut operands = BTreeSet::new();
    for atom in atoms(condition)? {
        operands.extend(atom_operand(&atom)?);
    }
    Ok(operands.into_iter().collect())
}

fn join_strings(items: &[Value], separator: &str) -> Result<String> {
    let items: Result<Vec<&str>> = items.iter().map(Value::as_str).collect();
    Ok(items?.join(separator))
}

/// What a fact is about, within its predicate.
pub fn fact_target(fact: &Value) -> Result<Option<Value>> {
    let value = fact.get("value")?;
    if value.is_none() {
        return Ok(None);
    }
    let target = match value_kind(fact.get("predicate")?)? {
        Some(ValueKind::Target | ValueKind::ParamRef) => value.clone(),
        Some(ValueKind::MemoryAccess) => value.at("target")?.clone(),
        Some(ValueKind::ParamRefs) => Value::Str(join_strings(&value.items()?, "+")?),
        Some(ValueKind::Lifecycle) => value.at("handle")?.clone(),
        Some(ValueKind::Condition) => Value::Str(condition_operands(value)?.join("+")),
        _ => return Ok(None),
    };
    Ok((!target.is_none()).then_some(target))
}

pub fn fact_key(fact: &Value) -> Result<String> {
    Ok(match fact_target(fact)? {
        None => fact.at("predicate")?.to_string(),
        Some(target) => format!("{}/{target}", fact.at("predicate")?),
    })
}

pub fn fact_id(semantic_id: &str, fact: &Value) -> Result<String> {
    let mut result = format!("{semantic_id}#{}", fact_key(fact)?);
    if !fact.get("condition")?.is_none() {
        result.push_str(&format!("@{}", fact.at("condition_tag")?));
    }
    let scope = fact.get("scope")?;
    if scope.truthy() {
        let conditions = scope.get("build_conditions")?;
        if conditions.truthy() {
            let configuration = sorted(conditions.items()?)?;
            result.push('~');
            result.push_str(&join_strings(&configuration, "+")?);
        }
    }
    Ok(result)
}

pub fn fact_sha256(fact: &Value) -> Result<String> {
    let mut payload = crate::value::Map::new();
    for key in HASHED_FACT_KEYS {
        payload.insert((*key).to_owned(), fact.get(key)?.clone());
    }
    Ok(sha256_hex(canonical(&Value::Dict(payload))?.as_bytes()))
}

/// The SHA-256 of lines `start..=end` (1-based), each with its newline.
pub fn line_range_sha256(data: &[u8], start: i128, end: i128) -> Result<String> {
    let mut lines: Vec<&[u8]> = data.split(|&byte| byte == b'\n').collect();
    if data.ends_with(b"\n") {
        lines.pop();
    }
    if !(1 <= start && start <= end && end <= lines.len() as i128) {
        return Err(Error::value(format!(
            "line range {start}-{end} outside 1-{}",
            lines.len()
        )));
    }
    let mut selected = Vec::new();
    for line in &lines[start as usize - 1..end as usize] {
        selected.extend_from_slice(line);
        selected.push(b'\n');
    }
    Ok(sha256_hex(&selected))
}

fn check_param(name: &Value, names: ParamNames, location: &str) -> Result<Vec<String>> {
    if let Some(names) = names {
        if !names.contains(&name.key()?) {
            return Ok(vec![format!(
                "{location}: unknown parameter {}",
                name.repr()
            )]);
        }
    }
    Ok(Vec::new())
}

fn check_target(value: &Value, names: ParamNames, location: &str) -> Result<Vec<String>> {
    let Ok(text) = value.as_str() else {
        return Ok(vec![format!("{location}: target must be a string")]);
    };
    match matches(TARGET, text)? {
        None => Ok(vec![format!("{location}: invalid target {}", value.repr())]),
        Some(Some(name)) => check_param(&Value::Str(name), names, location),
        Some(None) => Ok(Vec::new()),
    }
}

fn check_param_ref(value: &Value, names: ParamNames, location: &str) -> Result<Vec<String>> {
    let Ok(text) = value.as_str() else {
        return Ok(vec![format!(
            "{location}: parameter reference must be a string"
        )]);
    };
    match matches(PARAM, text)? {
        Some(Some(name)) => check_param(&Value::Str(name), names, location),
        _ => Ok(vec![format!(
            "{location}: invalid parameter reference {}",
            value.repr()
        )]),
    }
}

fn check_atom(
    atom: &Value,
    names: ParamNames,
    library: &Value,
    location: &str,
) -> Result<Vec<String>> {
    let fail = |message: String| Ok(vec![format!("{location}: {message}")]);
    let Value::Dict(map) = atom else {
        return fail("condition atom must be a table".to_owned());
    };
    if let Some(condition) = map.get("build_condition") {
        if map.len() != 1 {
            return fail("build_condition atom has extra keys".to_owned());
        }
        if !is_one_of(condition, vocabulary(library)?.build_conditions) {
            return fail(format!("unknown build condition {}", condition.repr()));
        }
        return Ok(Vec::new());
    }
    let mut errors = Vec::new();
    let operand_key = if let Some(param) = map.get("param") {
        let valid = match param.as_str() {
            Ok(text) => pattern::search(IDENT, text)?,
            Err(_) => false,
        };
        if valid {
            errors.extend(check_param(param, names, location)?);
        } else {
            errors.push(format!(
                "{location}: invalid parameter name {}",
                param.repr()
            ));
        }
        "param"
    } else if let Some(operand) = map.get("return") {
        if operand.as_str().ok() != Some("value") {
            errors.push(format!("{location}: return operand must be 'value'"));
        }
        "return"
    } else {
        return fail("condition atom needs param, return or build_condition".to_owned());
    };
    let op = atom.get("op")?;
    if !is_one_of(op, CONDITION_OPS) {
        errors.push(format!("{location}: unknown operator {}", op.repr()));
        return Ok(errors);
    }
    let unary = is_one_of(op, UNARY_OPS);
    let extra: BTreeSet<&str> = key_set(map)
        .into_iter()
        .filter(|key| !(*key == operand_key || *key == "op" || (!unary && *key == "value")))
        .collect();
    if !extra.is_empty() {
        errors.push(format!(
            "{location}: unexpected condition keys {}",
            str_list(extra)
        ));
    }
    if unary {
        return Ok(errors);
    }
    let Some(literal) = map.get("value") else {
        errors.push(format!("{location}: operator {} needs a value", op.repr()));
        return Ok(errors);
    };
    let constants = vocabulary(library)?.constants;
    let named = literal
        .as_str()
        .is_ok_and(|text| constants.iter().any(|(name, _)| *name == text));
    if !is_int(literal) && !named {
        errors.push(format!(
            "{location}: literal {} is not an integer or named constant",
            literal.repr()
        ));
    }
    Ok(errors)
}

pub fn check_condition(
    condition: &Value,
    names: ParamNames,
    library: &Value,
    location: &str,
) -> Result<Vec<String>> {
    let Value::Dict(map) = condition else {
        return Ok(vec![format!("{location}: must be a table")]);
    };
    for group in ["all_of", "any_of"] {
        let Some(atoms) = map.get(group) else {
            continue;
        };
        if map.len() != 1 {
            return Ok(vec![format!("{location}: {group} has extra keys")]);
        }
        let Some(atoms) = (match atoms {
            Value::List(atoms) if !atoms.is_empty() => Some(atoms),
            _ => None,
        }) else {
            return Ok(vec![format!(
                "{location}: {group} must be a non-empty list"
            )]);
        };
        let mut errors = Vec::new();
        for (index, atom) in atoms.iter().enumerate() {
            let nested = atom
                .as_map()
                .is_ok_and(|map| map.contains_key("all_of") || map.contains_key("any_of"));
            if nested {
                errors.push(format!("{location}: nested all_of/any_of is not supported"));
                continue;
            }
            errors.extend(check_atom(
                atom,
                names,
                library,
                &format!("{location}[{index}]"),
            )?);
        }
        return Ok(errors);
    }
    check_atom(condition, names, library, location)
}

fn has_keys(value: &Value, keys: &[&str]) -> bool {
    value
        .as_map()
        .is_ok_and(|map| map.len() == keys.len() && keys.iter().all(|key| map.contains_key(*key)))
}

fn check_value(
    predicate: &Value,
    value: &Value,
    names: ParamNames,
    library: &Value,
) -> Result<Vec<String>> {
    let kind = kind_of(predicate)?;
    let location = format!("{predicate} value");
    let fail = |message: String| Ok(vec![format!("{location}: {message}")]);
    let invalid = || fail(format!("invalid {}", value.repr()));
    if value.is_none() {
        if matches!(kind, ValueKind::None | ValueKind::Target) {
            return Ok(Vec::new());
        }
        return fail("required".to_owned());
    }
    match kind {
        ValueKind::None => fail("must be null".to_owned()),
        ValueKind::Target => check_target(value, names, &location),
        ValueKind::MemoryAccess => {
            if !has_keys(value, &["target", "extent"]) {
                return fail("must be {target, extent}".to_owned());
            }
            let mut errors = check_target(value.at("target")?, names, &location)?;
            let extent = value.at("extent")?;
            let found = match extent.as_str() {
                Ok(text) => matches(EXTENT, text)?,
                Err(_) => None,
            };
            match found {
                None => errors.push(format!("{location}: invalid extent {}", extent.repr())),
                Some(Some(name)) => {
                    errors.extend(check_param(&Value::Str(name), names, &location)?);
                }
                Some(None) => {}
            }
            Ok(errors)
        }
        ValueKind::ReturnKind if is_one_of(value, RETURN_KINDS) => Ok(Vec::new()),
        ValueKind::ReturnKind => invalid(),
        ValueKind::Ownership if is_one_of(value, OWNERSHIPS) => Ok(Vec::new()),
        ValueKind::Ownership => invalid(),
        ValueKind::Range => {
            let map = value.as_map().ok().filter(|map| {
                !map.is_empty() && map.keys().all(|key| key == "min" || key == "max")
            });
            let Some(map) = map else {
                return fail("must be {min?, max?} with at least one bound".to_owned());
            };
            if !map.values().all(is_int) {
                return fail("bounds must be integers".to_owned());
            }
            if let (Some(min), Some(max)) = (map.get("min"), map.get("max")) {
                if min.gt(max)? {
                    return fail("min exceeds max".to_owned());
                }
            }
            Ok(Vec::new())
        }
        ValueKind::Constants => {
            let constants = vocabulary(library)?.constants;
            let valid = matches!(value, Value::List(items) if !items.is_empty())
                && is_sorted_unique(value)?
                && value.items()?.iter().all(|item| {
                    item.as_str()
                        .is_ok_and(|text| constants.iter().any(|(name, _)| *name == text))
                });
            if valid {
                Ok(Vec::new())
            } else {
                fail("must be a sorted unique list of named constants".to_owned())
            }
        }
        ValueKind::ParamRef => check_param_ref(value, names, &location),
        ValueKind::ParamRefs => {
            let valid =
                matches!(value, Value::List(items) if items.len() >= 2) && is_sorted_unique(value)?;
            if !valid {
                return fail("must be a sorted unique list of at least two parameters".to_owned());
            }
            let mut errors = Vec::new();
            for item in value.items()? {
                errors.extend(check_param_ref(&item, names, &location)?);
            }
            Ok(errors)
        }
        ValueKind::Lifecycle => {
            if !has_keys(value, &["resource", "handle"]) {
                return fail("must be {resource, handle}".to_owned());
            }
            let mut errors = Vec::new();
            let resource = value.at("resource")?;
            if !is_one_of(resource, vocabulary(library)?.resources) {
                errors.push(format!("{location}: unknown resource {}", resource.repr()));
            }
            let handle = value.at("handle")?;
            if handle.as_str().ok() != Some("return") {
                errors.extend(check_param_ref(handle, names, &location)?);
            }
            Ok(errors)
        }
        ValueKind::Condition => check_condition(value, names, library, &location),
    }
}

/// The distinct elements of `items` that are not in `allowed`, sorted.
fn outside(items: &Value, allowed: &[Value]) -> Result<Vec<Value>> {
    let allowed = distinct(allowed.to_vec())?;
    sorted(
        distinct(items.items()?)?
            .into_iter()
            .filter(|(key, _)| !allowed.contains_key(key))
            .map(|(_, item)| item)
            .collect(),
    )
}

fn check_scope(
    scope: &Value,
    fact: &Value,
    library: &Value,
    applicability: &Value,
) -> Result<Vec<String>> {
    if !has_keys(scope, &["inputs", "platforms", "build_conditions"]) {
        return Ok(vec![
            "scope: must be {inputs, platforms, build_conditions}".to_owned()
        ]);
    }
    let mut errors = Vec::new();
    let has_condition = !fact.get("condition")?.is_none();
    let inputs = scope.at("inputs")?;
    if !is_one_of(inputs, &["all", "condition"]) {
        errors.push(format!("scope: invalid inputs {}", inputs.repr()));
    } else if (inputs.as_str()? == "condition") != has_condition {
        errors.push("scope: inputs must be 'condition' exactly when a condition is set".to_owned());
    }
    let platforms = scope.at("platforms")?;
    match platforms {
        Value::List(items) if !items.is_empty() => {
            let missing = outside(platforms, &applicability.items_of("platforms")?)?;
            if !missing.is_empty() {
                errors.push(format!(
                    "scope: platforms {} outside record applicability",
                    crate::value::repr_list(&missing)
                ));
            }
        }
        _ => errors.push("scope: platforms must be a non-empty list".to_owned()),
    }
    let conditions = scope.at("build_conditions")?;
    if let Value::List(_) = conditions {
        let known: Vec<Value> = vocabulary(library)?
            .build_conditions
            .iter()
            .map(|name| Value::str(*name))
            .collect();
        let unknown = outside(conditions, &known)?;
        if !unknown.is_empty() {
            errors.push(format!(
                "scope: unknown build conditions {}",
                crate::value::repr_list(&unknown)
            ));
        }
    } else {
        errors.push("scope: build_conditions must be a list".to_owned());
    }
    Ok(errors)
}

fn check_evidence(evidence: &Value) -> Result<Vec<String>> {
    const KEYS: &[&str] = &["kind", "source", "file", "line_start", "line_end", "sha256"];
    let Value::List(items) = evidence else {
        return Ok(vec!["evidence: must be a list".to_owned()]);
    };
    let mut errors = Vec::new();
    for (index, item) in items.iter().enumerate() {
        let location = format!("evidence[{index}]");
        if !has_keys(item, KEYS) {
            let mut keys = KEYS.to_vec();
            keys.sort_unstable();
            errors.push(format!("{location}: must have exactly {}", str_list(keys)));
            continue;
        }
        let kind = item.at("kind")?;
        if !is_one_of(kind, &["source", "documentation"]) {
            errors.push(format!("{location}: invalid kind {}", kind.repr()));
        }
        let non_empty = |value: &Value| value.as_str().is_ok_and(|text| !text.is_empty());
        if !non_empty(item.at("source")?) {
            errors.push(format!("{location}: source must be non-empty"));
        }
        let file = item.at("file")?;
        if !non_empty(file) || file.as_str()?.contains("..") {
            errors.push(format!("{location}: invalid file {}", file.repr()));
        }
        let (start, end) = (item.at("line_start")?, item.at("line_end")?);
        let ordered = match (start, end) {
            (Value::Int(start), Value::Int(end)) => 1 <= *start && start <= end,
            _ => false,
        };
        if !ordered {
            errors.push(format!("{location}: invalid line range {start}-{end}"));
        }
        let digest = item.at("sha256")?;
        if !digest.as_str().is_ok_and(|text| pattern::is_hex(text, 64)) {
            errors.push(format!(
                "{location}: sha256 must be 64 lowercase hex digits"
            ));
        }
    }
    Ok(errors)
}

/// The defects of an authored fact.
pub fn check_fact(
    fact: &Value,
    names: ParamNames,
    library: &Value,
    applicability: &Value,
) -> Result<Vec<String>> {
    let map = fact.as_map()?;
    let mut errors = Vec::new();
    let mut derived: Vec<&str> = FACT_KEYS_DERIVED
        .iter()
        .copied()
        .filter(|key| map.contains_key(*key))
        .collect();
    derived.sort_unstable();
    if !derived.is_empty() {
        errors.push(format!(
            "derived fields must not be authored: {}",
            str_list(derived)
        ));
    }
    let missing: Vec<&str> = FACT_KEYS_REQUIRED
        .iter()
        .copied()
        .filter(|key| !map.contains_key(*key))
        .collect();
    if !missing.is_empty() {
        errors.push(format!("missing fact fields {}", str_list(missing)));
        return Ok(errors);
    }
    let extra: BTreeSet<&str> = key_set(map)
        .into_iter()
        .filter(|key| {
            !(FACT_KEYS_REQUIRED.contains(key)
                || *key == "condition_tag"
                || FACT_KEYS_DERIVED.contains(key))
        })
        .collect();
    if !extra.is_empty() {
        errors.push(format!("unexpected fact fields {}", str_list(extra)));
    }
    let predicate = fact.at("predicate")?;
    if value_kind(predicate)?.is_none() {
        errors.push(format!("unknown predicate {}", predicate.repr()));
        return Ok(errors);
    }
    let certainty = fact.at("certainty")?;
    if !is_one_of(certainty, CERTAINTIES) {
        errors.push(format!("invalid certainty {}", certainty.repr()));
    }
    if certainty.as_str().ok() == Some("unknown") {
        if !fact.at("value")?.is_none() {
            errors.push("unknown certainty must not carry a value".to_owned());
        }
    } else {
        errors.extend(check_value(predicate, fact.at("value")?, names, library)?);
        if !fact.at("evidence")?.truthy() {
            errors.push(format!(
                "evidence required for certainty {}",
                certainty.repr()
            ));
        }
    }
    let condition = fact.at("condition")?;
    if !condition.is_none() {
        errors.extend(check_condition(condition, names, library, "condition")?);
        let tagged = match fact.get("condition_tag")?.as_str() {
            Ok(tag) => pattern::search(TAG, tag)?,
            Err(_) => false,
        };
        if !tagged {
            errors.push("condition_tag [a-z0-9_]+ required with a condition".to_owned());
        }
    } else if map.contains_key("condition_tag") {
        errors.push("condition_tag only allowed with a condition".to_owned());
    }
    errors.extend(check_scope(
        fact.at("scope")?,
        fact,
        library,
        applicability,
    )?);
    errors.extend(check_evidence(fact.at("evidence")?)?);
    let author = fact.at("author")?;
    let valid = has_keys(author, &["name", "kind"])
        && author
            .at("name")?
            .as_str()
            .is_ok_and(|name| !name.is_empty())
        && is_one_of(author.at("kind")?, &["human", "ai-assisted"]);
    if !valid {
        errors.push("author must be {name, kind: human|ai-assisted}".to_owned());
    }
    Ok(errors)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::parse_toml;

    const FACT: &str = r#"
        predicate = "return.kind"
        certainty = "must"
        value = "static_string"
        scope = { inputs = "all", platforms = ["linux-x86_64"], build_conditions = [] }
        author = { name = "Claude (Anthropic)", kind = "ai-assisted" }
        evidence = [{ kind = "source", source = "zlib-1.3.1", file = "zutil.c", line_start = 27, line_end = 29, sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }]
    "#;

    fn fact(changes: &str) -> Value {
        let mut fact = parse_toml(FACT).unwrap();
        let map = fact.as_map_mut().unwrap();
        map.insert("condition".to_owned(), Value::None);
        for (key, value) in parse_toml(changes).unwrap().as_map().unwrap() {
            map.insert(key.clone(), value.clone());
        }
        fact
    }

    fn errors(changes: &str, names: &[&str]) -> Vec<String> {
        let names: BTreeSet<Key> = names.iter().map(|&n| Key::Str(n.to_owned())).collect();
        let applicability = parse_toml("platforms = ['linux-x86_64']").unwrap();
        check_fact(
            &fact(changes),
            (!names.is_empty()).then_some(&names),
            &Value::str("zlib"),
            &applicability,
        )
        .unwrap()
    }

    #[test]
    fn each_defect_of_a_fact_is_reported() {
        assert_eq!(errors("", &[]), Vec::<String>::new());
        for (changes, message) in [
            (
                "verification = { status = 'reviewed' }",
                "derived fields must not be authored: ['verification']",
            ),
            ("evidence = []", "evidence required for certainty 'must'"),
            ("certainty = 'unknown'", "unknown certainty must not carry a value"),
            ("value = 'banana'", "return.kind value: invalid 'banana'"),
            (
                "predicate = 'return.status_values'\nvalue = ['Z_FINISH']",
                "return.status_values value: must be a sorted unique list of named constants",
            ),
            (
                "scope = { inputs = 'all', platforms = ['windows'], build_conditions = [] }",
                "scope: platforms ['windows'] outside record applicability",
            ),
            (
                "condition = { param = 'x', op = 'is_null' }\nscope = { inputs = 'condition', platforms = ['linux-x86_64'], build_conditions = [] }",
                "condition_tag [a-z0-9_]+ required with a condition",
            ),
            ("condition_tag = 'x'", "condition_tag only allowed with a condition"),
        ] {
            assert_eq!(errors(changes, &[]), [message], "{changes}");
        }
        assert_eq!(
            errors("predicate = 'memory.reads'\nvalue = { target = 'param:buf', extent = 'param:len' }", &["buf"]),
            ["memory.reads value: unknown parameter 'len'"]
        );
    }

    #[test]
    fn conditions_are_checked_by_shape() {
        let check = |text: &str| {
            let names = BTreeSet::from([Key::Str("strm".to_owned()), Key::Str("level".to_owned())]);
            let condition = parse_toml(text).unwrap();
            check_condition(&condition, Some(&names), &Value::str("zlib"), "condition").unwrap()
        };
        assert!(check("all_of = [{ param = 'strm', op = 'not_null' }, { return = 'value', op = 'eq', value = 'Z_OK' }]").is_empty());
        for text in [
            "all_of = [{ any_of = [{ param = 'strm', op = 'is_null' }] }]",
            "param = 'strm'\nop = 'eq'\nvalue = 0\nexpr = 'x>0'",
            "param = 'nope'\nop = 'is_null'",
            "param = 'level'\nop = 'lt'\nvalue = 'Z_FINISH'",
        ] {
            assert_eq!(check(text).len(), 1, "{text}");
        }
    }

    #[test]
    fn identifiers_carry_target_condition_and_build_configuration() {
        let fact = parse_toml(
            "predicate = 'effects.global_state_write'\nvalue = 'global'\ncondition = { return = 'value', op = 'eq', value = 'Z_OK' }\ncondition_tag = 'ok'\nscope = { build_conditions = ['zlib.z_solo', 'zlib.dynamic_crc_table'] }",
        )
        .unwrap();
        assert_eq!(
            fact_id("semantic:zlib:1.3.1:crc32", &fact).unwrap(),
            "semantic:zlib:1.3.1:crc32#effects.global_state_write/global@ok~zlib.dynamic_crc_table+zlib.z_solo"
        );
    }

    #[test]
    fn line_ranges_are_inclusive_and_bounded() {
        let data = b"a\nb\nc\n";
        assert_eq!(
            line_range_sha256(data, 2, 3).unwrap(),
            sha256_hex(b"b\nc\n")
        );
        for (start, end) in [(3, 4), (0, 1), (3, 2)] {
            assert!(line_range_sha256(data, start, end).is_err());
        }
    }
}
