//! Typed reference closure of records, and legacy alias tables.
//!
//! Typed payload fields must resolve to the right domain and record kind,
//! `payload.references` must be exactly the sorted set of all declared entity
//! references, and evidence, attestation and trust references must close.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::error::Result;
use crate::kb::common::{hashable, invalid, repr_strings, subscript};
use crate::repr::repr_str;
use crate::value::{is_sorted_unique, Key, Map, Value};

struct Field {
    name: &'static str,
    domain: &'static str,
    kind: &'static str,
    list: bool,
}

const fn field(name: &'static str, domain: &'static str, kind: &'static str, list: bool) -> Field {
    Field {
        name,
        domain,
        kind,
        list,
    }
}

const PAYLOAD_FIELD_RULES: [Field; 20] = [
    field("compiler_ref", "compiler", "compiler", false),
    field("symbol_ref", "symbol", "symbol", false),
    field("symbol_refs", "symbol", "symbol", true),
    field("definition_ref", "function", "definition", false),
    field("definition_refs", "function", "definition", true),
    field("instance_ref", "function", "instance", false),
    field("instance_refs", "function", "instance", true),
    field("associated_instance_refs", "function", "instance", true),
    field("associated_definition_refs", "function", "definition", true),
    field("function_ref", "function", "implementation", false),
    field("function_refs", "function", "implementation", true),
    field("build_ref", "compiler", "build", false),
    field("type_ref", "type", "structural", false),
    field("type_refs", "type", "structural", true),
    field("generic_ref", "type", "structural", false),
    field("typelayout_refs", "type", "layout", true),
    field("plan_ref", "runtime", "plan", false),
    field("observation_ref", "runtime", "observation", false),
    field("observation_refs", "runtime", "observation", true),
    field("plan_refs", "runtime", "plan", true),
];

/// A reference to an entity outside the release manifest, pinned by digest
/// with a reason for the dependency.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalRef {
    pub digest: String,
    pub reason: String,
}

fn external_value<'a>(entry: &'a Value, keys: &[&str]) -> Result<Option<&'a str>> {
    let map = entry.as_map()?;
    let found: Vec<&str> = keys
        .iter()
        .filter_map(|key| map.get(*key))
        .map(|value| match value {
            Value::Str(text) if !text.is_empty() => Ok(text.as_str()),
            _ => Err(invalid("external ref fields must be non-empty strings")),
        })
        .collect::<Result<Vec<_>>>()?;
    if found.len() > 1 {
        return Err(invalid(
            "external ref has more than one name for the same field",
        ));
    }
    Ok(found.into_iter().next())
}

fn external_list(
    value: &Value,
    field: &str,
    refs: &mut BTreeMap<String, ExternalRef>,
) -> Result<()> {
    let items = match value {
        Value::List(items) => items,
        _ => return Err(invalid(format!("{field} must be a list"))),
    };
    for item in items {
        if !matches!(item, Value::Dict(_)) {
            return Err(invalid(format!("{field} entries must be objects")));
        }
        let target = external_value(item, &["ref", "reference", "target_ref", "id"])?
            .ok_or_else(|| invalid(format!("{field} entry requires a ref")))?;
        let digest = external_value(item, &["sha256", "digest", "pinned_digest"])?
            .ok_or_else(|| invalid(format!("external ref {target} requires a pinned sha256")))?;
        if !crate::kb::common::is_hex64(digest) {
            return Err(invalid(format!(
                "external ref {target} sha256 must be 64 lowercase hexadecimal characters"
            )));
        }
        let reason = item
            .get("reason")?
            .as_str()
            .ok()
            .filter(|reason| !reason.trim().is_empty())
            .ok_or_else(|| invalid(format!("external ref {target} requires a reason")))?;
        let declaration = ExternalRef {
            digest: digest.to_owned(),
            reason: reason.to_owned(),
        };
        if let Some(previous) = refs.get(target) {
            if previous != &declaration {
                return Err(invalid(format!(
                    "external ref {target} is declared twice with different digests or reasons"
                )));
            }
            return Err(invalid(format!(
                "external ref {target} is declared more than once"
            )));
        }
        refs.insert(target.to_owned(), declaration);
    }
    Ok(())
}

/// The external references a record declares, pinned by digest with reason.
/// They are the only unresolved entity references that may pass closure.
pub fn external_references(record: &Value) -> Result<BTreeMap<String, ExternalRef>> {
    let mut refs = BTreeMap::new();
    for field in ["external_refs", "external_references"] {
        if let Some(value) = record.entry(field)? {
            external_list(value, field, &mut refs)?;
        }
    }
    if let Some(Value::Dict(payload)) = record.entry("payload")? {
        for field in ["external_refs", "external_references"] {
            if let Some(value) = payload.get(field) {
                external_list(value, &format!("payload.{field}"), &mut refs)?;
            }
        }
    }
    Ok(refs)
}

/// Domains a pattern may target, with the record kinds where it is limited.
/// Toolchain patterns may target a compiler descriptor, never a build.
const PATTERN_TARGET_KINDS: [(&str, Option<&str>); 5] = [
    ("function", None),
    ("symbol", None),
    ("type", None),
    ("library", None),
    ("compiler", Some("compiler")),
];

fn sorted_unique<'a>(value: &'a Value, field: &str) -> Result<Vec<&'a str>> {
    let items = match value {
        Value::List(items) => items
            .iter()
            .map(|item| match item {
                Value::Str(text) if !text.is_empty() => Some(text.as_str()),
                _ => None,
            })
            .collect::<Option<Vec<_>>>(),
        _ => None,
    };
    let Some(items) = items else {
        return Err(invalid(format!(
            "{field} must be a list of non-empty strings"
        )));
    };
    if !is_sorted_unique(value)? {
        return Err(invalid(format!("{field} must be sorted and unique")));
    }
    Ok(items)
}

fn applicability<'a>(record: &'a Value, empty: &'a Value) -> Result<&'a Value> {
    Ok(record.entry("applicability")?.unwrap_or(empty))
}

fn build_refs<'a>(applicability: &'a Value, field: &str) -> Result<Vec<&'a str>> {
    match applicability.entry("build_refs")? {
        Some(value) => sorted_unique(value, field),
        None => Ok(Vec::new()),
    }
}

/// The canonical sorted list of the entities that a record refers to.
pub fn expected_entity_references(record: &Value) -> Result<Vec<String>> {
    let mut refs = BTreeSet::new();
    if let Some(value) = record.entry("library_ref")? {
        match value {
            Value::Str(text) if !text.is_empty() => refs.insert(text.clone()),
            _ => return Err(invalid("library_ref must be a non-empty string")),
        };
    }
    let empty = Value::Dict(Map::new());
    let applicability = applicability(record, &empty)?;
    if !matches!(applicability, Value::Dict(_)) {
        return Err(invalid("applicability must be an object"));
    }
    refs.extend(
        build_refs(applicability, "applicability.build_refs")?
            .into_iter()
            .map(str::to_owned),
    );
    let payload = record.get("payload")?;
    let Value::Dict(fields) = payload else {
        return Err(invalid("record payload must be an object"));
    };
    for rule in &PAYLOAD_FIELD_RULES {
        let Some(value) = fields.get(rule.name) else {
            continue;
        };
        let name = format!("payload.{}", rule.name);
        if rule.list {
            refs.extend(sorted_unique(value, &name)?.into_iter().map(str::to_owned));
        } else {
            match value {
                Value::Str(text) if !text.is_empty() => refs.insert(text.clone()),
                _ => return Err(invalid(format!("{name} must be a non-empty string"))),
            };
        }
    }
    if *record.get("domain")? == Value::str("pattern") {
        if let Some(targets) = fields.get("targets") {
            refs.extend(
                sorted_unique(targets, "payload.targets")?
                    .into_iter()
                    .map(str::to_owned),
            );
        }
    }
    Ok(refs.into_iter().collect())
}

/// Sets `payload.references` to the canonical reference set.
pub fn normalize_references(record: &mut Value) -> Result<Vec<String>> {
    let refs = expected_entity_references(record)?;
    let payload = record.as_map_mut()?.get_mut("payload");
    let Some(Value::Dict(payload)) = payload else {
        return Err(invalid("record payload must be an object"));
    };
    payload.insert(
        "references".to_owned(),
        Value::List(refs.iter().map(Value::str).collect()),
    );
    Ok(refs)
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ClosureStats {
    pub records: usize,
    pub references: usize,
}

/// The ids that records may refer to besides each other.
#[derive(Debug, Default)]
pub struct KnownIds {
    pub evidence: BTreeSet<String>,
    pub attestations: BTreeSet<String>,
    pub conflicts: BTreeSet<String>,
    /// Entities of other datasets.
    pub entities: BTreeSet<String>,
}

fn holds(set: &BTreeSet<String>, value: &Value) -> Result<bool> {
    hashable(value)?;
    Ok(value.as_str().is_ok_and(|text| set.contains(text)))
}

struct Closure<'a> {
    index: HashMap<&'a str, (&'a str, &'a str)>,
    known: &'a KnownIds,
    externals: BTreeMap<String, ExternalRef>,
    checked: usize,
}

impl Closure<'_> {
    fn typed(
        &mut self,
        entity_id: &str,
        field: &str,
        reference: &Value,
        domain: Option<&str>,
        kinds: &[&str],
    ) -> Result<()> {
        self.checked += 1;
        hashable(reference)?;
        let target = reference
            .as_str()
            .ok()
            .and_then(|reference| self.index.get(reference));
        let Some(&(target_domain, target_kind)) = target else {
            let external = reference
                .as_str()
                .is_ok_and(|text| self.externals.contains_key(text));
            if holds(&self.known.entities, reference)? || external {
                return Ok(());
            }
            return Err(invalid(format!(
                "record {entity_id}: {field} -> dangling {reference}"
            )));
        };
        if let Some(domain) = domain.filter(|domain| *domain != target_domain) {
            return Err(invalid(format!(
                "record {entity_id}: {field} -> {reference} targets {target_domain}, \
                 expected {domain}"
            )));
        }
        if !kinds.is_empty() && !kinds.contains(&target_kind) {
            return Err(invalid(format!(
                "record {entity_id}: {field} -> {reference} targets kind {target_kind}, \
                 expected {}",
                repr_strings(kinds.iter().copied())
            )));
        }
        Ok(())
    }

    fn known_refs(
        &mut self,
        entity_id: &str,
        refs: Vec<Value>,
        known: fn(&KnownIds) -> &BTreeSet<String>,
        what: &str,
    ) -> Result<()> {
        for reference in refs {
            self.checked += 1;
            let external = reference
                .as_str()
                .is_ok_and(|text| self.externals.contains_key(text));
            if !holds(known(self.known), &reference)? && !external {
                return Err(invalid(format!(
                    "record {entity_id}: dangling {what} reference {reference}"
                )));
            }
        }
        Ok(())
    }

    fn trust(
        &mut self,
        entity_id: &str,
        trust: &Value,
        attestation: &str,
        conflict: &str,
    ) -> Result<()> {
        for scope in trust.items_of("scopes")? {
            self.known_refs(
                entity_id,
                scope.items_of("attestation_refs")?,
                |known| &known.attestations,
                attestation,
            )?;
            self.known_refs(
                entity_id,
                scope.items_of("conflict_refs")?,
                |known| &known.conflicts,
                conflict,
            )?;
        }
        Ok(())
    }

    fn record(&mut self, entity_id: &str, record: &Value) -> Result<()> {
        if let Some(library_ref) = record.entry("library_ref")? {
            let kinds = ["package", "variant"];
            self.typed(
                entity_id,
                "library_ref",
                library_ref,
                Some("library"),
                &kinds,
            )?;
        }
        let empty = Value::Dict(Map::new());
        let applicability = applicability(record, &empty)?;
        if !matches!(applicability, Value::Dict(_)) {
            return Err(invalid(format!(
                "record {entity_id}: applicability must be an object"
            )));
        }
        let name = format!("record {entity_id} applicability.build_refs");
        for reference in build_refs(applicability, &name)? {
            self.typed(
                entity_id,
                "applicability.build_refs",
                &Value::str(reference),
                Some("compiler"),
                &["build"],
            )?;
        }

        let payload = record.get("payload")?;
        let Value::Dict(fields) = payload else {
            return Err(invalid(format!(
                "record {entity_id}: payload must be an object"
            )));
        };
        for rule in &PAYLOAD_FIELD_RULES {
            let Some(value) = fields.get(rule.name) else {
                continue;
            };
            let field = format!("payload.{}", rule.name);
            if rule.list {
                let name = format!("record {entity_id} {field}");
                for reference in sorted_unique(value, &name)? {
                    let reference = Value::str(reference);
                    self.typed(
                        entity_id,
                        &field,
                        &reference,
                        Some(rule.domain),
                        &[rule.kind],
                    )?;
                }
            } else {
                if !matches!(value, Value::Str(text) if !text.is_empty()) {
                    return Err(invalid(format!(
                        "record {entity_id}: {field} must be a string"
                    )));
                }
                self.typed(entity_id, &field, value, Some(rule.domain), &[rule.kind])?;
            }
        }
        if *record.get("domain")? == Value::str("pattern") {
            if let Some(targets) = fields.get("targets") {
                let name = format!("record {entity_id} payload.targets");
                for reference in sorted_unique(targets, &name)? {
                    let value = Value::str(reference);
                    self.typed(entity_id, "payload.targets", &value, None, &[])?;
                    let Some(&(domain, kind)) = self.index.get(reference) else {
                        continue;
                    };
                    let Some((_, allowed)) =
                        PATTERN_TARGET_KINDS.iter().find(|(d, _)| *d == domain)
                    else {
                        return Err(invalid(format!(
                            "record {entity_id}: payload.targets -> {reference} has \
                             unsupported domain {domain}"
                        )));
                    };
                    if allowed.is_some_and(|allowed| allowed != kind) {
                        return Err(invalid(format!(
                            "record {entity_id}: payload.targets -> {reference} has \
                             unsupported kind {domain}/{kind}"
                        )));
                    }
                }
            }
        }

        let Some(references) = fields.get("references") else {
            return Err(invalid(format!(
                "record {entity_id}: payload.references is required"
            )));
        };
        let name = format!("record {entity_id} payload.references");
        let references = sorted_unique(references, &name)?;
        let expected = expected_entity_references(record)?;
        if references != expected {
            let missing = expected
                .iter()
                .map(String::as_str)
                .filter(|r| !references.contains(r));
            let extra = references
                .iter()
                .copied()
                .filter(|r| !expected.iter().any(|e| e == r));
            return Err(invalid(format!(
                "record {entity_id}: payload.references does not match typed references; \
                 missing={} extra={}",
                repr_strings(missing),
                repr_strings(extra)
            )));
        }
        for reference in references {
            self.typed(
                entity_id,
                "payload.references",
                &Value::str(reference),
                None,
                &[],
            )?;
        }

        self.known_refs(
            entity_id,
            record.items_of("evidence_refs")?,
            |known| &known.evidence,
            "evidence",
        )?;
        self.known_refs(
            entity_id,
            record.items_of("attestation_refs")?,
            |known| &known.attestations,
            "attestation",
        )?;
        if let Some(trust @ Value::Dict(_)) = record.entry("trust")? {
            self.trust(entity_id, trust, "trust attestation", "conflict")?;
        }
        if *record.get("domain")? == Value::str("semantic") {
            if let Some(Value::List(facts)) = fields.get("facts") {
                for fact in facts {
                    if !matches!(fact, Value::Dict(_)) {
                        continue;
                    }
                    if let Some(trust @ Value::Dict(_)) = fact.entry("trust")? {
                        let (attestation, conflict) = ("fact attestation", "fact conflict");
                        self.trust(entity_id, trust, attestation, conflict)?;
                    }
                }
            }
        }
        Ok(())
    }
}

/// Checks typed, domain-aware reference closure over `records`.
pub fn validate_reference_closure(records: &[Value], known: &KnownIds) -> Result<ClosureStats> {
    let mut index = HashMap::new();
    for record in records {
        let entity_id = match record.get("entity_id")? {
            Value::Str(id) if !id.is_empty() => id.as_str(),
            _ => return Err(invalid("record is missing entity_id")),
        };
        if index.contains_key(entity_id) {
            return Err(invalid(format!("duplicate entity_id {entity_id}")));
        }
        let (Value::Str(domain), Value::Str(kind)) =
            (record.get("domain")?, record.get("record_kind")?)
        else {
            return Err(invalid(format!(
                "record {entity_id}: missing domain/record_kind"
            )));
        };
        index.insert(entity_id, (domain.as_str(), kind.as_str()));
    }
    let mut closure = Closure {
        index,
        known,
        externals: BTreeMap::new(),
        checked: 0,
    };
    for record in records {
        let entity_id = record.get("entity_id")?.as_str()?;
        closure.externals = external_references(record)?;
        closure.record(entity_id, record)?;
    }
    Ok(ClosureStats {
        records: records.len(),
        references: closure.checked,
    })
}

/// Legacy namespace, and the target namespace, domain and kind it maps to.
fn namespace_rule(namespace: &str) -> Option<(&'static str, &'static str, &'static str)> {
    match namespace {
        "function" => Some(("fnimpl", "function", "implementation")),
        "type" => Some(("typelayout", "type", "layout")),
        _ => None,
    }
}

/// Checks dataset-scoped alias rows against the records: the rows and the
/// `legacy_ids` of the records must agree in both directions, and only
/// `function:` to `fnimpl:` and `type:` to `typelayout:` are supported.
/// Returns the target of every legacy id.
pub fn validate_legacy_aliases(
    aliases: &[Value],
    records: &[Value],
) -> Result<BTreeMap<String, String>> {
    let mut index: HashMap<Key, &Value> = HashMap::new();
    for record in records {
        index.insert(hashable(subscript(record, "entity_id")?)?, record);
    }
    if index.len() != records.len() {
        return Err(invalid(
            "duplicate entity_id while validating legacy aliases",
        ));
    }
    let mut alias_map: BTreeMap<String, String> = BTreeMap::new();
    // Targets in the order of their first alias.
    let mut targets: Vec<&str> = Vec::new();
    let mut aliases_by_target: HashMap<&str, BTreeSet<&str>> = HashMap::new();
    for alias in aliases {
        if !matches!(alias, Value::Dict(_)) {
            return Err(invalid("legacy alias row must be an object"));
        }
        let legacy_id = match alias.get("legacy_id")? {
            Value::Str(id) if !id.is_empty() => id.as_str(),
            _ => return Err(invalid("legacy alias requires legacy_id")),
        };
        let fail = |reason: String| invalid(format!("legacy alias {legacy_id}: {reason}"));
        let target_ref = match alias.get("target_ref")? {
            Value::Str(target) if !target.is_empty() => target.as_str(),
            _ => return Err(fail("target_ref required".into())),
        };
        if alias_map.contains_key(legacy_id) {
            return Err(invalid(format!("duplicate legacy alias {legacy_id}")));
        }
        let Some((namespace, _)) = legacy_id.split_once(':') else {
            return Err(invalid(format!("malformed legacy id {legacy_id}")));
        };
        let Some((prefix, domain, kind)) = namespace_rule(namespace) else {
            return Err(fail(format!(
                "unsupported namespace {}",
                repr_str(namespace)
            )));
        };
        let alias_namespace = alias.get("namespace")?;
        if *alias_namespace != Value::str(namespace) {
            return Err(fail(format!(
                "namespace {} does not match ID prefix",
                alias_namespace.repr()
            )));
        }
        let dataset_id = match alias.get("dataset_id")? {
            Value::Str(id) if !id.is_empty() => id.as_str(),
            _ => return Err(fail("dataset_id required".into())),
        };
        let Some(target) = index.get(&Key::Str(target_ref.to_owned())) else {
            return Err(fail(format!("dangling target_ref {target_ref}")));
        };
        if *target.get("dataset_id")? != Value::str(dataset_id) {
            return Err(fail(format!(
                "dataset_id {} does not match target record",
                repr_str(dataset_id)
            )));
        }
        if !target_ref.starts_with(&format!("{prefix}:")) {
            return Err(fail(format!("target_ref must use {prefix}: namespace")));
        }
        if *target.get("domain")? != Value::str(domain)
            || *target.get("record_kind")? != Value::str(kind)
        {
            return Err(fail(format!("target record must be {domain}/{kind}")));
        }
        alias_map.insert(legacy_id.to_owned(), target_ref.to_owned());
        if !aliases_by_target.contains_key(target_ref) {
            targets.push(target_ref);
        }
        aliases_by_target
            .entry(target_ref)
            .or_default()
            .insert(legacy_id);
    }

    // The legacy ids of the records are unique and exactly the alias keys
    // that target them.
    let mut declared_by_record: HashMap<String, BTreeSet<&str>> = HashMap::new();
    let mut declared: BTreeSet<&str> = BTreeSet::new();
    let empty = Value::List(Vec::new());
    for record in records {
        let legacy_ids = record.entry("legacy_ids")?.unwrap_or(&empty);
        let strings = match legacy_ids {
            Value::List(items) => items
                .iter()
                .map(|item| match item {
                    Value::Str(text) if !text.is_empty() => Some(text.as_str()),
                    _ => None,
                })
                .collect::<Option<Vec<_>>>(),
            _ => None,
        };
        let shown = record.get("entity_id")?;
        let Some(strings) = strings else {
            return Err(invalid(format!(
                "record {shown}: legacy_ids must be strings"
            )));
        };
        if !is_sorted_unique(legacy_ids)? {
            return Err(invalid(format!(
                "record {shown}: legacy_ids must be sorted and unique"
            )));
        }
        let entity_id = subscript(record, "entity_id")?.to_string();
        declared_by_record.insert(entity_id.clone(), strings.iter().copied().collect());
        for legacy_id in strings {
            if !declared.insert(legacy_id) {
                return Err(invalid(format!(
                    "legacy id {legacy_id} appears on multiple records"
                )));
            }
            if alias_map.get(legacy_id) != Some(&entity_id) {
                return Err(invalid(format!(
                    "legacy id {legacy_id} on {entity_id} is missing from alias table or maps \
                     elsewhere"
                )));
            }
            let Some((prefix, domain, kind)) = legacy_id
                .split_once(':')
                .and_then(|(namespace, _)| namespace_rule(namespace))
            else {
                return Err(invalid(format!(
                    "record {entity_id}: unsupported legacy id namespace {legacy_id}"
                )));
            };
            if *record.get("domain")? != Value::str(domain)
                || *record.get("record_kind")? != Value::str(kind)
                || !entity_id.starts_with(&format!("{prefix}:"))
            {
                return Err(invalid(format!(
                    "record {entity_id}: legacy id {legacy_id} is only valid on {domain}/{kind}"
                )));
            }
        }
    }
    let nothing = BTreeSet::new();
    for entity_id in targets {
        let declared = declared_by_record.get(entity_id).unwrap_or(&nothing);
        let aliased = &aliases_by_target[entity_id];
        if declared != aliased {
            return Err(invalid(format!(
                "record {entity_id}: legacy_ids {} do not exactly match alias table {}",
                repr_strings(declared.iter().copied()),
                repr_strings(aliased.iter().copied())
            )));
        }
    }
    let extra: Vec<&str> = alias_map
        .keys()
        .map(String::as_str)
        .filter(|legacy_id| !declared.contains(legacy_id))
        .collect();
    if !extra.is_empty() {
        return Err(invalid(format!(
            "alias table contains legacy ids not declared by any record: {}",
            repr_strings(extra)
        )));
    }
    Ok(alias_map)
}
