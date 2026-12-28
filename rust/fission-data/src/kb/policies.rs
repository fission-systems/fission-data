//! Reference-edge policies (design section 2 and section 4).
//!
//! Only the generation, ownership and evidence derivation graph is globally
//! acyclic. Knowledge relations follow per-edge rules instead: symbol
//! associations must hold in both directions, type containment cycles must
//! pass through pointers or indirection, generic instantiation must be
//! well-founded and its arguments must match the definition's parameters,
//! observation links may cycle, and external references must carry a pinned
//! digest and a reason.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::error::Result;
use crate::kb::common::{invalid, subscript, text_at};
use crate::kb::identity::canonical_generic_arguments;
use crate::kb::references::{external_references, ExternalRef};
use crate::value::{Map, Value};

/// The largest by-value type containment path that is reported as valid.
pub const MAX_TYPE_DEPTH: usize = 256;
/// The largest generic expansion path that is reported as valid.
pub const MAX_GENERIC_EXPANSION_DEPTH: usize = 64;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ContainmentSummary {
    pub types: usize,
    pub edges: usize,
    pub max_depth: usize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GenericSummary {
    pub instances: usize,
    pub expansions: usize,
    pub max_depth: usize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PolicyStats {
    pub records: usize,
    pub generation_edges: usize,
    pub evidence_edges: usize,
    pub containment_types: usize,
    pub containment_edges: usize,
    pub max_containment_depth: usize,
    pub generic_instances: usize,
    pub generic_expansions: usize,
    pub max_generic_depth: usize,
    pub symbol_associations: usize,
    pub external_refs: usize,
}

/// Runs every reference-edge policy over the records and provenance rows of a
/// shard.
pub fn validate_reference_policies(records: &[Value], provenance: &[Value]) -> Result<PolicyStats> {
    let generation_edges = validate_generation_dag(records)?;
    let evidence_edges = validate_evidence_derivation(provenance)?;
    let containment = validate_type_containment(records)?;
    let generic = validate_generic_expansion(records)?;
    let symbol_associations = validate_symbol_association(records)?;
    let external_refs = validate_external_references(records)?;
    Ok(PolicyStats {
        records: records.len(),
        generation_edges,
        evidence_edges,
        containment_types: containment.types,
        containment_edges: containment.edges,
        max_containment_depth: containment.max_depth,
        generic_instances: generic.instances,
        generic_expansions: generic.expansions,
        max_generic_depth: generic.max_depth,
        symbol_associations,
        external_refs,
    })
}

fn add_edge(graph: &mut BTreeMap<String, BTreeSet<String>>, from: &str, to: &str) -> bool {
    graph
        .entry(from.to_owned())
        .or_default()
        .insert(to.to_owned())
}

fn detect_cycle(graph: &BTreeMap<String, BTreeSet<String>>, label: &str) -> Result<()> {
    fn visit(
        node: &str,
        graph: &BTreeMap<String, BTreeSet<String>>,
        state: &mut HashMap<String, u8>,
        stack: &mut Vec<String>,
        label: &str,
    ) -> Result<()> {
        state.insert(node.to_owned(), 1);
        stack.push(node.to_owned());
        if let Some(nexts) = graph.get(node) {
            for next in nexts {
                match state.get(next).copied().unwrap_or(0) {
                    0 => visit(next, graph, state, stack, label)?,
                    1 => {
                        let start = stack.iter().position(|item| item == next).unwrap_or(0);
                        let mut cycle = stack[start..].to_vec();
                        cycle.push(next.clone());
                        return Err(invalid(format!("{label}: {}", cycle.join(" -> "))));
                    }
                    _ => {}
                }
            }
        }
        stack.pop();
        state.insert(node.to_owned(), 2);
        Ok(())
    }

    let mut state = HashMap::new();
    let mut stack = Vec::new();
    for node in graph.keys() {
        if state.get(node).copied().unwrap_or(0) == 0 {
            visit(node, graph, &mut state, &mut stack, label)?;
        }
    }
    Ok(())
}

fn longest_paths(graph: &BTreeMap<String, BTreeSet<String>>) -> Result<usize> {
    fn depth(
        node: &str,
        graph: &BTreeMap<String, BTreeSet<String>>,
        memo: &mut HashMap<String, usize>,
    ) -> usize {
        if let Some(found) = memo.get(node) {
            return *found;
        }
        let longest = graph.get(node).map_or(0, |nexts| {
            nexts
                .iter()
                .filter(|next| graph.contains_key(*next))
                .map(|next| 1 + depth(next, graph, memo))
                .max()
                .unwrap_or(0)
        });
        memo.insert(node.to_owned(), longest);
        longest
    }

    let mut memo = HashMap::new();
    let mut longest = 0;
    for node in graph.keys() {
        longest = longest.max(depth(node, graph, &mut memo));
    }
    Ok(longest)
}

fn string_field<'a>(value: &'a Value, key: &str) -> Result<Option<&'a str>> {
    match value.entry(key)? {
        None | Some(Value::None) => Ok(None),
        Some(Value::Str(text)) if !text.is_empty() => Ok(Some(text.as_str())),
        Some(Value::Str(_)) => Ok(None),
        Some(other) => Err(invalid(format!(
            "{key} must be a string, got {}",
            other.type_name()
        ))),
    }
}

/// Whether a function definition declares type parameters.
fn is_generic(payload: &Value) -> Result<bool> {
    Ok(matches!(
        payload.entry("generic_params")?,
        Some(Value::List(parameters)) if !parameters.is_empty()
    ))
}

fn string_list(value: &Value, key: &str) -> Result<Vec<String>> {
    match value.entry(key)? {
        None | Some(Value::None) => Ok(Vec::new()),
        Some(Value::List(items)) => items
            .iter()
            .map(|item| match item {
                Value::Str(text) if !text.is_empty() => Ok(text.clone()),
                _ => Err(invalid(format!(
                    "{key} must be a list of non-empty strings"
                ))),
            })
            .collect(),
        Some(_) => Err(invalid(format!("{key} must be a list"))),
    }
}

fn has_string(value: &Value, key: &str, wanted: &str) -> Result<bool> {
    Ok(string_list(value, key)?.iter().any(|item| item == wanted))
}

/// The build, toolchain and dataset ownership edges must form a DAG.
pub fn validate_generation_dag(records: &[Value]) -> Result<usize> {
    let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut edges = 0;
    for record in records {
        let id = text_at(record, "entity_id")?.to_owned();
        graph.entry(id.clone()).or_default();
        let mut targets = Vec::new();
        if let Some(library_ref) = string_field(record, "library_ref")? {
            targets.push(library_ref.to_owned());
        }
        if let Some(Value::Dict(applicability)) = record.entry("applicability")? {
            for build in string_list(&Value::Dict(applicability.clone()), "build_refs")? {
                targets.push(build);
            }
        }
        if let Some(Value::Dict(payload)) = record.entry("payload")? {
            for key in ["compiler_ref", "type_ref"] {
                if let Some(target) = string_field(&Value::Dict(payload.clone()), key)? {
                    targets.push(target.to_owned());
                }
            }
        }
        for target in targets {
            if add_edge(&mut graph, &id, &target) {
                edges += 1;
            }
        }
    }
    detect_cycle(&graph, "generation dependency cycle")?;
    Ok(edges)
}

fn collect_provenance_refs(value: &Value, refs: &mut BTreeSet<String>) {
    match value {
        Value::Str(text) => {
            if text.starts_with("evidence:") || text.starts_with("attestation:") {
                refs.insert(text.clone());
            }
        }
        Value::List(items) => {
            for item in items {
                collect_provenance_refs(item, refs);
            }
        }
        Value::Dict(map) => {
            for child in map.values() {
                collect_provenance_refs(child, refs);
            }
        }
        _ => {}
    }
}

/// Evidence derivation edges, and attestation targets, must be acyclic. An
/// attestation is not an input to evidence or to another attestation.
pub fn validate_evidence_derivation(provenance: &[Value]) -> Result<usize> {
    let mut evidence_ids = BTreeSet::new();
    let mut attestation_ids = BTreeSet::new();
    for row in provenance {
        if let Some(id) = string_field(row, "id")? {
            if id.starts_with("evidence:") {
                evidence_ids.insert(id.to_owned());
            } else if id.starts_with("attestation:") {
                attestation_ids.insert(id.to_owned());
            }
        }
    }

    let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut edges = 0;
    for row in provenance {
        let Some(id) = string_field(row, "id")? else {
            continue;
        };
        if id.starts_with("evidence:") {
            let mut refs = BTreeSet::new();
            if let Some(payload) = row.entry("payload")? {
                collect_provenance_refs(payload, &mut refs);
            }
            for reference in refs {
                if reference.starts_with("attestation:") || attestation_ids.contains(&reference) {
                    return Err(invalid(format!(
                        "evidence {id} derives from attestation {reference}; \
                         an attestation is not an input to evidence"
                    )));
                }
                if !evidence_ids.contains(&reference) {
                    return Err(invalid(format!(
                        "evidence {id}: dangling evidence derivation {reference}"
                    )));
                }
                if add_edge(&mut graph, id, &reference) {
                    edges += 1;
                }
            }
            graph.entry(id.to_owned()).or_default();
        } else if id.starts_with("attestation:") {
            for reference in string_list(row, "evidence_refs")? {
                if reference.starts_with("attestation:") || attestation_ids.contains(&reference) {
                    return Err(invalid(format!(
                        "attestation {id} references attestation {reference}; \
                         an attestation cannot derive from an attestation"
                    )));
                }
                if !evidence_ids.contains(&reference) {
                    return Err(invalid(format!(
                        "attestation {id}: dangling evidence reference {reference}"
                    )));
                }
            }
        }
    }
    detect_cycle(&graph, "evidence derivation cycle")?;
    Ok(edges)
}

fn split_call(text: &str) -> Option<(&str, &str)> {
    let open = text.find('(')?;
    if !text.ends_with(')') {
        return None;
    }
    let head = text[..open].trim();
    if head.contains(' ') {
        return None;
    }
    Some((head, &text[open + 1..text.len() - 1]))
}

fn split_top_level<'a>(text: &'a str, separators: &[char]) -> Vec<&'a str> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    for (index, character) in text.char_indices() {
        match character {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            _ => {}
        }
        if depth == 0 && separators.contains(&character) {
            parts.push(&text[start..index]);
            start = index + character.len_utf8();
        }
    }
    parts.push(&text[start..]);
    parts
}

fn is_zero_length(text: &str) -> bool {
    text.trim().parse::<u128>().is_ok_and(|length| length == 0)
}

fn value_is_zero_length(value: &Value) -> bool {
    match value {
        Value::Int(length) => *length == 0,
        Value::Str(text) => is_zero_length(text),
        _ => false,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WalkMode {
    ByValue,
    Expansion,
}

struct TypeWalker<'a> {
    mode: WalkMode,
    emit: &'a mut dyn FnMut(&str) -> Result<()>,
}

impl TypeWalker<'_> {
    fn walk_string(&mut self, text: &str) -> Result<()> {
        self.walk_canonical(text.trim())
    }

    fn walk_canonical(&mut self, text: &str) -> Result<()> {
        if text.is_empty() {
            return Ok(());
        }
        if let Some((head, inner)) = split_call(text) {
            match head {
                "ptr" | "pointer" | "ref" | "reference" | "fn" | "function"
                | "function_prototype" | "prototype" | "opaque" | "slice" => Ok(()),
                "array" => {
                    let parts = split_top_level(inner, &[';', ',']);
                    if parts.len() >= 2 {
                        let (length, element) = if is_zero_length(parts[0]) {
                            (parts[0], parts[1])
                        } else if is_zero_length(parts[1]) {
                            (parts[1], parts[0])
                        } else if parts[0].trim().parse::<u128>().is_ok() {
                            (parts[0], parts[1])
                        } else {
                            (parts[1], parts[0])
                        };
                        if is_zero_length(length) {
                            return Ok(());
                        }
                        self.walk_canonical(element.trim())
                    } else {
                        self.walk_canonical(inner.trim())
                    }
                }
                "const" | "volatile" | "restrict" | "atomic" | "mut" => {
                    self.walk_canonical(inner.trim())
                }
                "nominal" => {
                    if self.mode == WalkMode::Expansion {
                        return Ok(());
                    }
                    let inner = inner.trim();
                    if inner.contains('(') {
                        self.walk_canonical(inner)
                    } else {
                        (self.emit)(inner)
                    }
                }
                "instantiation" => {
                    let parts = split_top_level(inner, &[';', ',']);
                    if let Some(first) = parts.first() {
                        let first = first.trim();
                        if first.contains('(') {
                            self.walk_canonical(first)?;
                        } else if !first.is_empty() {
                            (self.emit)(first)?;
                        }
                    }
                    for part in parts.iter().skip(1) {
                        self.walk_canonical(part.trim())?;
                    }
                    Ok(())
                }
                "tuple" => {
                    for part in split_top_level(inner, &[',']) {
                        self.walk_canonical(part.trim())?;
                    }
                    Ok(())
                }
                _ => {
                    for part in split_top_level(inner, &[';', ',']) {
                        self.walk_canonical(part.trim())?;
                    }
                    Ok(())
                }
            }
        } else if text.contains(' ') {
            Ok(())
        } else {
            (self.emit)(text)
        }
    }

    fn walk_value(&mut self, value: &Value) -> Result<()> {
        match value {
            Value::Str(text) => self.walk_string(text),
            Value::List(items) => {
                for item in items {
                    self.walk_value(item)?;
                }
                Ok(())
            }
            Value::Dict(map) => self.walk_object(map),
            _ => Ok(()),
        }
    }

    fn walk_object(&mut self, map: &Map) -> Result<()> {
        if map.len() == 1 {
            let key = map.keys().next().map(String::as_str).unwrap_or_default();
            match key {
                "pointer" | "ptr" | "reference" | "ref" | "fn" | "function_prototype"
                | "opaque" | "slice" => return Ok(()),
                "nominal" => {
                    if self.mode == WalkMode::Expansion {
                        return Ok(());
                    }
                    if let Some(child) = map.get(key) {
                        return self.walk_value(child);
                    }
                }
                "array" => {
                    if let Some(child) = map.get(key) {
                        return self.walk_value(child);
                    }
                }
                _ => {}
            }
        }
        let kind = map
            .get("kind")
            .and_then(|value| value.as_str().ok())
            .unwrap_or_default();
        match kind {
            "pointer" | "ptr" | "reference" | "ref" | "function_prototype" | "function" | "fn"
            | "opaque" | "slice" => Ok(()),
            "array" => {
                if let Some(length) = map.get("length") {
                    if value_is_zero_length(length) {
                        return Ok(());
                    }
                }
                for key in ["target", "element", "elem", "type", "item"] {
                    if let Some(child) = map.get(key) {
                        return self.walk_value(child);
                    }
                }
                Ok(())
            }
            "nominal" => {
                if self.mode == WalkMode::Expansion {
                    return Ok(());
                }
                for key in ["type_ref", "target", "ref", "id"] {
                    if let Some(Value::Str(text)) = map.get(key) {
                        return (self.emit)(text.trim());
                    }
                }
                if let Some(child) = map.get("target") {
                    return self.walk_value(child);
                }
                Ok(())
            }
            "instantiation" => {
                for key in ["generic_ref", "definition_ref", "type_ref"] {
                    if let Some(Value::Str(text)) = map.get(key) {
                        (self.emit)(text.trim())?;
                    }
                }
                for key in ["arguments", "args", "generic_arguments"] {
                    if let Some(child) = map.get(key) {
                        self.walk_value(child)?;
                    }
                }
                Ok(())
            }
            "tuple" => {
                for key in ["elements", "items"] {
                    if let Some(child) = map.get(key) {
                        self.walk_value(child)?;
                    }
                }
                Ok(())
            }
            _ => {
                for (key, child) in map {
                    if matches!(
                        key.as_str(),
                        "name"
                            | "names"
                            | "qualified_name"
                            | "offset"
                            | "size"
                            | "alignment"
                            | "alignment_source"
                            | "sha256"
                            | "structural_sha256"
                            | "layout_sha256"
                            | "source"
                            | "references"
                            | "schema"
                            | "domain"
                            | "record_kind"
                            | "kind"
                    ) {
                        continue;
                    }
                    if matches!(key.as_str(), "type_ref" | "generic_ref") {
                        if let Value::Str(text) = child {
                            (self.emit)(text.trim())?;
                            continue;
                        }
                    }
                    if matches!(key.as_str(), "fields" | "members" | "variants") {
                        self.walk_fields(child)?;
                        continue;
                    }
                    self.walk_value(child)?;
                }
                Ok(())
            }
        }
    }

    fn walk_fields(&mut self, value: &Value) -> Result<()> {
        match value {
            Value::List(items) => {
                for item in items {
                    self.walk_field(item)?;
                }
                Ok(())
            }
            Value::Dict(map) => {
                for child in map.values() {
                    self.walk_field(child)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn walk_field(&mut self, field: &Value) -> Result<()> {
        let Value::Dict(map) = field else {
            return self.walk_value(field);
        };
        for key in ["fields", "variants"] {
            if let Some(child) = map.get(key) {
                self.walk_fields(child)?;
            }
        }
        let chosen = ["canonical_type", "type", "type_expr", "expr", "signature"]
            .into_iter()
            .find(|key| map.contains_key(*key));
        if let Some(key) = chosen {
            if let Some(child) = map.get(key) {
                self.walk_value(child)?;
            }
        } else {
            for (key, child) in map {
                if matches!(
                    key.as_str(),
                    "name" | "names" | "offset" | "size" | "alignment" | "bits" | "bit_offset"
                ) {
                    continue;
                }
                self.walk_value(child)?;
            }
        }
        Ok(())
    }
}

fn walk_payload_containments(payload: &Value, walker: &mut TypeWalker<'_>) -> Result<()> {
    if let Some(fields) = payload.entry("fields")? {
        walker.walk_fields(fields)?;
    }
    for key in ["underlying_type_canonical", "underlying_type"] {
        if let Some(value) = payload.entry(key)? {
            walker.walk_value(value)?;
        }
    }
    for key in ["members", "variants", "bases", "elements"] {
        if let Some(value) = payload.entry(key)? {
            match key {
                "variants" | "members" => walker.walk_fields(value)?,
                _ => walker.walk_value(value)?,
            }
        }
    }
    Ok(())
}

struct TypeIndex {
    nodes: BTreeMap<String, Vec<usize>>,
    names: HashMap<String, Vec<String>>,
    structural: BTreeSet<String>,
}

fn build_type_index(records: &[Value]) -> Result<TypeIndex> {
    let mut nodes: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut names: HashMap<String, Vec<String>> = HashMap::new();
    let mut structural = BTreeSet::new();
    for (index, record) in records.iter().enumerate() {
        if text_at(record, "domain")? != "type" {
            continue;
        }
        let kind = text_at(record, "record_kind")?;
        let id = text_at(record, "entity_id")?;
        if kind == "structural" {
            structural.insert(id.to_owned());
            nodes.entry(id.to_owned()).or_default().push(index);
            let payload = subscript(record, "payload")?;
            let type_kind = payload.get("kind")?.as_str().ok().unwrap_or_default();
            let mut candidates = Vec::new();
            if let Some(name) = string_field(payload, "qualified_name")? {
                candidates.push(name.to_owned());
            }
            candidates.extend(string_list(payload, "names")?);
            for name in candidates {
                if name.is_empty() || name == "<anonymous>" {
                    continue;
                }
                if !type_kind.is_empty() {
                    names
                        .entry(format!("{type_kind}:{name}"))
                        .or_default()
                        .push(id.to_owned());
                }
                names.entry(name).or_default().push(id.to_owned());
            }
        }
    }
    for (index, record) in records.iter().enumerate() {
        if text_at(record, "domain")? != "type" || text_at(record, "record_kind")? != "layout" {
            continue;
        }
        let payload = subscript(record, "payload")?;
        let node = string_field(payload, "type_ref")?
            .filter(|target| structural.contains(*target))
            .map(str::to_owned)
            .unwrap_or_else(|| text_at(record, "entity_id").unwrap_or_default().to_owned());
        nodes.entry(node).or_default().push(index);
    }
    for targets in names.values_mut() {
        targets.sort();
        targets.dedup();
    }
    Ok(TypeIndex {
        nodes,
        names,
        structural,
    })
}

fn resolve_type_token(
    token: &str,
    names: &HashMap<String, Vec<String>>,
    structural: &BTreeSet<String>,
) -> Vec<String> {
    let token = token.trim();
    if structural.contains(token) {
        return vec![token.to_owned()];
    }
    names.get(token).cloned().unwrap_or_default()
}

fn node_is_zero_sized(records: &[Value], indexes: &[usize]) -> Result<bool> {
    for index in indexes {
        let payload = subscript(&records[*index], "payload")?;
        for key in [
            "zero_size",
            "zero_sized",
            "zero_size_legal",
            "zero_sized_legal",
        ] {
            if *payload.get(key)? == Value::Bool(true) {
                return Ok(true);
            }
        }
        if let Some(Value::Dict(layout)) = payload.entry("layout")? {
            if *layout.get("size").unwrap_or(&Value::None) == Value::Int(0)
                && payload.entry("fields")?.is_some()
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Builds the by-value containment graph of TypeDB and rejects every cycle
/// that does not pass through a pointer, reference or legal zero-size type.
/// The maximum valid recursion depth is checked and reported.
pub fn validate_type_containment(records: &[Value]) -> Result<ContainmentSummary> {
    let index = build_type_index(records)?;
    let mut zero_sized = BTreeMap::new();
    for (node, indexes) in &index.nodes {
        zero_sized.insert(node.clone(), node_is_zero_sized(records, indexes)?);
    }
    let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut edges = 0;
    for (node, indexes) in &index.nodes {
        graph.entry(node.clone()).or_default();
        let source_zero = zero_sized.get(node).copied().unwrap_or(false);
        let mut targets = BTreeSet::new();
        for record_index in indexes {
            let payload = subscript(&records[*record_index], "payload")?;
            let names = &index.names;
            let structural = &index.structural;
            let mut emit = |token: &str| -> Result<()> {
                for target in resolve_type_token(token, names, structural) {
                    targets.insert(target);
                }
                Ok(())
            };
            let mut walker = TypeWalker {
                mode: WalkMode::ByValue,
                emit: &mut emit,
            };
            walk_payload_containments(payload, &mut walker)?;
        }
        for target in targets {
            let target_zero = zero_sized.get(&target).copied().unwrap_or(false);
            if source_zero || target_zero {
                continue;
            }
            if add_edge(&mut graph, node, &target) {
                edges += 1;
            }
        }
    }
    detect_cycle(&graph, "by-value containment cycle")?;
    let max_depth = longest_paths(&graph)?;
    if max_depth > MAX_TYPE_DEPTH {
        return Err(invalid(format!(
            "type containment recursion depth {max_depth} exceeds bound {MAX_TYPE_DEPTH}"
        )));
    }
    Ok(ContainmentSummary {
        types: index.nodes.len(),
        edges,
        max_depth,
    })
}

fn generic_params(payload: &Value) -> Result<Vec<Value>> {
    for key in ["generic_params", "generic_parameters"] {
        match payload.entry(key)? {
            None | Some(Value::None) => continue,
            Some(Value::List(items)) => {
                if items.iter().any(|item| !matches!(item, Value::Dict(_))) {
                    return Err(invalid(format!("{key} entries must be objects")));
                }
                return Ok(items.clone());
            }
            Some(_) => return Err(invalid(format!("{key} must be a list"))),
        }
    }
    Ok(Vec::new())
}

fn generic_arguments(payload: &Value) -> Result<Value> {
    for key in ["generic_arguments", "arguments"] {
        match payload.entry(key)? {
            None | Some(Value::None) => continue,
            Some(value) => return Ok(value.clone()),
        }
    }
    Ok(Value::List(Vec::new()))
}

fn check_generic_arguments(label: &str, params: &[Value], arguments: &Value) -> Result<usize> {
    let canonical = canonical_generic_arguments(arguments)
        .map_err(|error| invalid(format!("{label}: generic argument error: {error}")))?;
    let Value::List(items) = canonical else {
        return Err(invalid(format!(
            "{label}: generic arguments must be a list"
        )));
    };
    if items.len() != params.len() {
        return Err(invalid(format!(
            "{label}: generic argument count {} does not match definition parameter count {}",
            items.len(),
            params.len()
        )));
    }
    for (index, (param, argument)) in params.iter().zip(&items).enumerate() {
        let param_kind = param
            .get("kind")
            .ok()
            .and_then(|value| value.as_str().ok())
            .unwrap_or_default();
        let argument_kind = argument
            .get("kind")
            .ok()
            .and_then(|value| value.as_str().ok())
            .unwrap_or_default();
        let accepted = match param_kind {
            "type" => argument_kind == "type",
            "const" => matches!(argument_kind, "const" | "symbolic"),
            "lifetime" => matches!(argument_kind, "symbolic" | "lifetime"),
            _ => true,
        };
        if !accepted {
            return Err(invalid(format!(
                "{label}: generic argument {index} has kind {argument_kind} but definition \
                 parameter has kind {param_kind}"
            )));
        }
    }
    Ok(items.len())
}

fn collect_instantiation_expressions(
    value: &Value,
    context: &str,
    typedefs: &HashMap<String, &Value>,
    count: &mut usize,
    depth: usize,
) -> Result<()> {
    if depth > MAX_GENERIC_EXPANSION_DEPTH {
        return Err(invalid(format!(
            "{context}: unbounded generic expansion exceeds depth {MAX_GENERIC_EXPANSION_DEPTH}"
        )));
    }
    match value {
        Value::List(items) => {
            for item in items {
                collect_instantiation_expressions(item, context, typedefs, count, depth + 1)?;
            }
        }
        Value::Dict(map) => {
            let kind = map
                .get("kind")
                .and_then(|value| value.as_str().ok())
                .unwrap_or_default();
            if kind == "instantiation" {
                *count += 1;
                let generic_ref = ["generic_ref", "definition_ref", "type_ref"]
                    .into_iter()
                    .find_map(|key| map.get(key).and_then(|value| value.as_str().ok()))
                    .filter(|value| !value.is_empty());
                let Some(generic_ref) = generic_ref else {
                    return Err(invalid(format!(
                        "{context}: instantiation expression requires generic_ref"
                    )));
                };
                let Some(definition) = typedefs.get(generic_ref) else {
                    return Err(invalid(format!(
                        "{context}: instantiation generic_ref -> dangling {generic_ref}"
                    )));
                };
                let definition_payload = subscript(definition, "payload")?;
                let params = generic_params(definition_payload)?;
                let arguments = generic_arguments(value)?;
                check_generic_arguments(&format!("{context}: {generic_ref}"), &params, &arguments)?;
            }
            for child in map.values() {
                collect_instantiation_expressions(child, context, typedefs, count, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Generic instantiations must match their definition's generic parameters,
/// and recursive instantiation expansion must pass through a nominal or
/// indirection boundary and stay within the depth bound.
pub fn validate_generic_expansion(records: &[Value]) -> Result<GenericSummary> {
    let mut definitions: HashMap<String, &Value> = HashMap::new();
    let mut instances: HashMap<String, &Value> = HashMap::new();
    let mut typedefs: HashMap<String, &Value> = HashMap::new();
    let mut type_nodes: BTreeMap<String, Vec<&Value>> = BTreeMap::new();
    let mut type_names: HashMap<String, Vec<String>> = HashMap::new();
    let mut structural_ids = BTreeSet::new();

    for record in records {
        let domain = text_at(record, "domain")?;
        let kind = text_at(record, "record_kind")?;
        let id = text_at(record, "entity_id")?;
        if domain == "function" && kind == "definition" {
            definitions.insert(id.to_owned(), record);
        } else if domain == "function" && kind == "instance" {
            instances.insert(id.to_owned(), record);
        } else if domain == "type" && kind == "structural" {
            structural_ids.insert(id.to_owned());
            type_nodes.entry(id.to_owned()).or_default().push(record);
            let payload = subscript(record, "payload")?;
            if id.starts_with("typedef:")
                || payload.get("kind")?.as_str().ok().is_some_and(|kind| {
                    kind == "typedef" || kind == "struct" || kind == "union" || kind == "enum"
                })
            {
                typedefs.insert(id.to_owned(), record);
            }
            let type_kind = payload.get("kind")?.as_str().ok().unwrap_or_default();
            let mut candidates = Vec::new();
            if let Some(name) = string_field(payload, "qualified_name")? {
                candidates.push(name.to_owned());
            }
            candidates.extend(string_list(payload, "names")?);
            for name in candidates {
                if name.is_empty() || name == "<anonymous>" {
                    continue;
                }
                if !type_kind.is_empty() {
                    type_names
                        .entry(format!("{type_kind}:{name}"))
                        .or_default()
                        .push(id.to_owned());
                }
                type_names.entry(name).or_default().push(id.to_owned());
            }
        }
    }
    for targets in type_names.values_mut() {
        targets.sort();
        targets.dedup();
    }
    // Every structural record that is not explicitly a type instantiation is a
    // potential generic definition target, including the ones created above.
    for record in records {
        if text_at(record, "domain")? == "type" && text_at(record, "record_kind")? == "structural" {
            let id = text_at(record, "entity_id")?;
            if !typedefs.contains_key(id) {
                typedefs.insert(id.to_owned(), record);
            }
        }
    }

    let mut instances_count = 0;
    let mut expansions_count = 0;

    for (id, record) in &instances {
        let payload = subscript(record, "payload")?;
        let Some(definition_ref) = string_field(payload, "definition_ref")? else {
            return Err(invalid(format!(
                "generic instance {id} requires definition_ref"
            )));
        };
        let Some(definition) = definitions.get(definition_ref) else {
            return Err(invalid(format!(
                "generic instance {id}: definition_ref -> dangling {definition_ref}"
            )));
        };
        let params = generic_params(subscript(definition, "payload")?)?;
        let arguments = generic_arguments(payload)?;
        check_generic_arguments(&format!("generic instance {id}"), &params, &arguments)?;
        instances_count += 1;
        let mut found = 0;
        collect_instantiation_expressions(
            &arguments,
            &format!("generic instance {id}"),
            &typedefs,
            &mut found,
            0,
        )?;
        expansions_count += found;
    }

    // Type instantiations as first-class records.
    for record in records {
        if text_at(record, "domain")? != "type" || text_at(record, "record_kind")? != "structural" {
            continue;
        }
        let id = text_at(record, "entity_id")?;
        let payload = subscript(record, "payload")?;
        let is_typeinst = id.starts_with("typeinst:")
            || payload
                .get("kind")?
                .as_str()
                .ok()
                .is_some_and(|kind| kind == "typeinst" || kind == "instantiation")
            || payload.entry("generic_ref")?.is_some();
        if !is_typeinst {
            continue;
        }
        let Some(generic_ref) = ["generic_ref", "definition_ref", "type_ref"]
            .into_iter()
            .find_map(|key| string_field(payload, key).ok().flatten())
        else {
            return Err(invalid(format!(
                "type instance {id} requires a generic_ref"
            )));
        };
        let Some(definition) = typedefs.get(generic_ref) else {
            return Err(invalid(format!(
                "type instance {id}: generic_ref -> dangling {generic_ref}"
            )));
        };
        let params = generic_params(subscript(definition, "payload")?)?;
        let arguments = generic_arguments(payload)?;
        check_generic_arguments(&format!("type instance {id}"), &params, &arguments)?;
        instances_count += 1;
    }

    // Structured instantiation expressions anywhere in type records.
    let mut found = 0usize;
    for record in records {
        if text_at(record, "domain")? != "type" {
            continue;
        }
        let id = text_at(record, "entity_id")?;
        let payload = subscript(record, "payload")?;
        collect_instantiation_expressions(
            payload,
            &format!("type record {id}"),
            &typedefs,
            &mut found,
            0,
        )?;
    }
    expansions_count += found;

    // Expansion edges: a type definition that reaches itself (or mutually
    // recurses) through an instantiation without a pointer or nominal boundary
    // can expand forever.
    let mut expansion_graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (node, node_records) in &type_nodes {
        expansion_graph.entry(node.clone()).or_default();
        let mut targets = BTreeSet::new();
        for record in node_records {
            let payload = subscript(record, "payload")?;
            let mut emit = |token: &str| -> Result<()> {
                for target in resolve_type_token(token, &type_names, &structural_ids) {
                    targets.insert(target);
                }
                Ok(())
            };
            let mut walker = TypeWalker {
                mode: WalkMode::Expansion,
                emit: &mut emit,
            };
            walk_payload_containments(payload, &mut walker)?;
        }
        for target in targets {
            if target != *node {
                add_edge(&mut expansion_graph, node, &target);
            } else {
                // A direct instantiation of the definition itself is not
                // well-founded; only an indirection or nominal boundary can
                // stop expansion, and those are not emitted by the walker.
                return Err(invalid(format!(
                    "unbounded generic expansion: {node} expands into itself"
                )));
            }
        }
    }
    // Layout records can also contain structured instantiation expressions.
    for record in records {
        if text_at(record, "domain")? != "type" || text_at(record, "record_kind")? != "layout" {
            continue;
        }
        let payload = subscript(record, "payload")?;
        let node = string_field(payload, "type_ref")?
            .unwrap_or_else(|| text_at(record, "entity_id").unwrap_or_default())
            .to_owned();
        if !type_nodes.contains_key(&node) {
            continue;
        }
        let mut targets = BTreeSet::new();
        let mut emit = |token: &str| -> Result<()> {
            for target in resolve_type_token(token, &type_names, &structural_ids) {
                targets.insert(target);
            }
            Ok(())
        };
        let mut walker = TypeWalker {
            mode: WalkMode::Expansion,
            emit: &mut emit,
        };
        walk_payload_containments(payload, &mut walker)?;
        for target in targets {
            if target != node {
                add_edge(&mut expansion_graph, &node, &target);
            }
        }
    }
    detect_cycle(&expansion_graph, "unbounded generic expansion")?;
    let max_depth = longest_paths(&expansion_graph)?;
    if max_depth > MAX_GENERIC_EXPANSION_DEPTH {
        return Err(invalid(format!(
            "unbounded generic expansion: depth {max_depth} exceeds bound \
             {MAX_GENERIC_EXPANSION_DEPTH}"
        )));
    }
    Ok(GenericSummary {
        instances: instances_count,
        expansions: expansions_count,
        max_depth,
    })
}

fn string_or_list(payload: &Value, key: &str) -> Result<Vec<String>> {
    match payload.entry(key)? {
        None | Some(Value::None) => Ok(Vec::new()),
        Some(Value::Str(text)) if !text.is_empty() => Ok(vec![text.clone()]),
        Some(Value::List(items)) => items
            .iter()
            .map(|item| match item {
                Value::Str(text) if !text.is_empty() => Ok(text.clone()),
                _ => Err(invalid(format!(
                    "{key} must be a string or a list of non-empty strings"
                ))),
            })
            .collect(),
        Some(_) => Err(invalid(format!(
            "{key} must be a string or a list of strings"
        ))),
    }
}

fn relation_targets(payload: &Value, single: &str, plural: &str) -> Result<Vec<String>> {
    let mut targets = if single == plural {
        string_or_list(payload, plural)?
    } else {
        let mut targets = string_list(payload, plural)?;
        if let Some(target) = string_field(payload, single)? {
            targets.push(target.to_owned());
        }
        targets
    };
    targets.sort();
    targets.dedup();
    Ok(targets)
}

fn symbol_record_matches_definition(sym: &Value, definition: &str) -> Result<bool> {
    let payload = subscript(sym, "payload")?;
    Ok(
        relation_targets(payload, "definition_ref", "definition_refs")?
            .iter()
            .any(|target| target == definition),
    )
}

fn symbol_record_matches_instance(sym: &Value, instance: &str) -> Result<bool> {
    let payload = subscript(sym, "payload")?;
    Ok(relation_targets(payload, "instance_ref", "instance_refs")?
        .iter()
        .any(|target| target == instance))
}

fn is_external_declared(record: &Value, reference: &str) -> Result<bool> {
    Ok(external_references(record)?.contains_key(reference))
}

/// FunctionDB/SymbolDB implementation, definition, instance and symbol
/// references are one bidirectional mapping: no one-sided references and no
/// definition/instance pair pointing at different symbols.
pub fn validate_symbol_association(records: &[Value]) -> Result<usize> {
    let mut definitions: HashMap<&str, &Value> = HashMap::new();
    let mut instances: HashMap<&str, &Value> = HashMap::new();
    let mut implementations: HashMap<&str, &Value> = HashMap::new();
    let mut symbols: HashMap<&str, &Value> = HashMap::new();
    let mut type_structurals: HashMap<&str, &Value> = HashMap::new();

    for record in records {
        let domain = text_at(record, "domain")?;
        let kind = text_at(record, "record_kind")?;
        let id = text_at(record, "entity_id")?;
        if domain == "function" && kind == "definition" {
            definitions.insert(id, record);
        } else if domain == "function" && kind == "instance" {
            instances.insert(id, record);
        } else if domain == "function" && kind == "implementation" {
            implementations.insert(id, record);
        } else if domain == "symbol" {
            symbols.insert(id, record);
        } else if domain == "type" && kind == "structural" {
            type_structurals.insert(id, record);
        }
    }

    let fail = |message: String| Err(invalid(format!("symbol association: {message}")));
    let mut checked = 0usize;

    for (id, record) in &definitions {
        let payload = subscript(record, "payload")?;
        let symbol_ref = string_field(payload, "symbol_ref")?;
        if let Some(symbol_ref) = symbol_ref {
            checked += 1;
            if let Some(symbol) = symbols.get(symbol_ref) {
                let symbol_kind = text_at(symbol, "record_kind")?;
                let matches = match symbol_kind {
                    "symbol" | "definition" => symbol_record_matches_definition(symbol, id)?,
                    _ => false,
                };
                if !matches {
                    return fail(format!(
                        "definition {id} points to symbol {symbol_ref}, which does not point \
                         back to it"
                    ));
                }
            } else if !is_external_declared(record, symbol_ref)? {
                return fail(format!(
                    "definition {id}: symbol_ref -> dangling {symbol_ref}"
                ));
            }
        }
        let instance_refs = string_list(payload, "instance_refs")?;
        for instance_ref in instance_refs {
            checked += 1;
            if let Some(instance) = instances.get(instance_ref.as_str()) {
                let instance_payload = subscript(instance, "payload")?;
                if string_field(instance_payload, "definition_ref")? != Some(id) {
                    return fail(format!(
                        "definition {id} lists instance {instance_ref}, which points to \
                         another definition"
                    ));
                }
                if let (Some(definition_symbol), Some(instance_symbol)) =
                    (symbol_ref, string_field(instance_payload, "symbol_ref")?)
                {
                    if definition_symbol != instance_symbol {
                        return fail(format!(
                            "definition {id} and instance {instance_ref} point to different \
                             symbols {definition_symbol} and {instance_symbol}"
                        ));
                    }
                }
            } else if !is_external_declared(record, &instance_ref)? {
                return fail(format!(
                    "definition {id}: instance_refs -> dangling {instance_ref}"
                ));
            }
        }
    }

    for (id, record) in &instances {
        let payload = subscript(record, "payload")?;
        if let Some(self_ref) = string_field(payload, "instance_ref")? {
            if self_ref != *id {
                return fail(format!(
                    "instance {id} has instance_ref {self_ref} pointing at another entity"
                ));
            }
        }
        let definition_ref = string_field(payload, "definition_ref")?;
        if let Some(definition_ref) = definition_ref {
            checked += 1;
            if let Some(definition) = definitions.get(definition_ref) {
                let definition_payload = subscript(definition, "payload")?;
                if !has_string(definition_payload, "instance_refs", id)? {
                    return fail(format!(
                        "instance {id} points to definition {definition_ref}, which does not \
                         list it"
                    ));
                }
                if let (Some(definition_symbol), Some(instance_symbol)) = (
                    string_field(definition_payload, "symbol_ref")?,
                    string_field(payload, "symbol_ref")?,
                ) {
                    if definition_symbol != instance_symbol {
                        return fail(format!(
                            "instance {id} and definition {definition_ref} point to different \
                             symbols {instance_symbol} and {definition_symbol}"
                        ));
                    }
                }
            } else if !is_external_declared(record, definition_ref)? {
                return fail(format!(
                    "instance {id}: definition_ref -> dangling {definition_ref}"
                ));
            }
        }
        let symbol_ref = string_field(payload, "symbol_ref")?;
        if let Some(symbol_ref) = symbol_ref {
            checked += 1;
            if let Some(symbol) = symbols.get(symbol_ref) {
                let symbol_kind = text_at(symbol, "record_kind")?;
                let matches = match symbol_kind {
                    "symbol" | "instance" => symbol_record_matches_instance(symbol, id)?,
                    _ => false,
                };
                if !matches {
                    return fail(format!(
                        "instance {id} points to symbol {symbol_ref}, which does not point \
                         back to it"
                    ));
                }
                if let Some(definition_ref) = definition_ref {
                    let symbol_payload = subscript(symbol, "payload")?;
                    let listed = string_list(symbol_payload, "definition_refs")?;
                    if symbol_kind == "symbol"
                        && !listed.is_empty()
                        && !listed.iter().any(|item| item == definition_ref)
                    {
                        return fail(format!(
                            "symbol {symbol_ref} lists instance {id} but not its definition \
                             {definition_ref}"
                        ));
                    }
                }
            } else if !is_external_declared(record, symbol_ref)? {
                return fail(format!(
                    "instance {id}: symbol_ref -> dangling {symbol_ref}"
                ));
            }
        }
    }

    for (id, record) in &implementations {
        let payload = subscript(record, "payload")?;
        let Some(instance_ref) = string_field(payload, "instance_ref")? else {
            return fail(format!("implementation {id} requires instance_ref"));
        };
        let Some(symbol_ref) = string_field(payload, "symbol_ref")? else {
            return fail(format!("implementation {id} requires symbol_ref"));
        };
        checked += 2;
        if let Some(instance) = instances.get(instance_ref) {
            let instance_payload = subscript(instance, "payload")?;
            if let Some(instance_symbol) = string_field(instance_payload, "symbol_ref")? {
                if instance_symbol != symbol_ref {
                    return fail(format!(
                        "implementation {id} has symbol {symbol_ref} but its instance \
                         {instance_ref} has symbol {instance_symbol}"
                    ));
                }
            }
        } else if !is_external_declared(record, instance_ref)? {
            return fail(format!(
                "implementation {id}: instance_ref -> dangling {instance_ref}"
            ));
        }
        if let Some(symbol) = symbols.get(symbol_ref) {
            if !symbol_record_matches_instance(symbol, instance_ref)? {
                return fail(format!(
                    "implementation {id} points to symbol {symbol_ref}, which does not list \
                     instance {instance_ref}"
                ));
            }
        } else if !is_external_declared(record, symbol_ref)? {
            return fail(format!(
                "implementation {id}: symbol_ref -> dangling {symbol_ref}"
            ));
        }
    }

    for (id, record) in &symbols {
        let payload = subscript(record, "payload")?;
        match text_at(record, "record_kind")? {
            "symbol" => {
                let definition_refs = string_list(payload, "definition_refs")?;
                let instance_refs = string_list(payload, "instance_refs")?;
                for definition_ref in &definition_refs {
                    checked += 1;
                    if let Some(definition) = definitions.get(definition_ref.as_str()) {
                        let definition_payload = subscript(definition, "payload")?;
                        // A generic function has no symbol of its own: the
                        // symbols of its instances all list it.
                        let listed = match string_field(definition_payload, "symbol_ref")? {
                            Some(own) => own == *id,
                            None => is_generic(definition_payload)?,
                        };
                        if !listed {
                            return fail(format!(
                                "symbol {id} lists definition {definition_ref}, which points \
                                 to another symbol"
                            ));
                        }
                    } else if !is_external_declared(record, definition_ref)? {
                        return fail(format!(
                            "symbol {id}: definition_refs -> dangling {definition_ref}"
                        ));
                    }
                }
                for instance_ref in &instance_refs {
                    checked += 1;
                    if let Some(instance) = instances.get(instance_ref.as_str()) {
                        let instance_payload = subscript(instance, "payload")?;
                        if string_field(instance_payload, "symbol_ref")? != Some(*id) {
                            return fail(format!(
                                "symbol {id} lists instance {instance_ref}, which points to \
                                 another symbol"
                            ));
                        }
                        if let Some(definition_ref) =
                            string_field(instance_payload, "definition_ref")?
                        {
                            if !definition_refs.iter().any(|item| item == definition_ref) {
                                return fail(format!(
                                    "symbol {id} lists instance {instance_ref} but not its \
                                     definition {definition_ref}"
                                ));
                            }
                        }
                    } else if !is_external_declared(record, instance_ref)? {
                        return fail(format!(
                            "symbol {id}: instance_refs -> dangling {instance_ref}"
                        ));
                    }
                }
            }
            "definition" => {
                let targets = relation_targets(payload, "definition_ref", "definition_refs")?;
                if targets.is_empty() {
                    return fail(format!("symbol definition {id} requires definition_ref"));
                }
                for target in targets {
                    checked += 1;
                    if let Some(definition) = definitions.get(target.as_str()) {
                        let definition_payload = subscript(definition, "payload")?;
                        if string_field(definition_payload, "symbol_ref")? != Some(*id) {
                            return fail(format!(
                                "symbol definition {id} lists definition {target}, which points \
                                 to another symbol"
                            ));
                        }
                    } else if !is_external_declared(record, &target)? {
                        return fail(format!(
                            "symbol definition {id}: dangling definition {target}"
                        ));
                    }
                }
            }
            "instance" => {
                let targets = relation_targets(payload, "instance_ref", "instance_refs")?;
                if targets.is_empty() {
                    return fail(format!("symbol instance {id} requires instance_ref"));
                }
                for target in targets {
                    checked += 1;
                    if let Some(instance) = instances.get(target.as_str()) {
                        let instance_payload = subscript(instance, "payload")?;
                        if string_field(instance_payload, "symbol_ref")? != Some(*id) {
                            return fail(format!(
                                "symbol instance {id} lists instance {target}, which points to \
                                 another symbol"
                            ));
                        }
                    } else if !is_external_declared(record, &target)? {
                        return fail(format!("symbol instance {id}: dangling instance {target}"));
                    }
                }
            }
            other => {
                return fail(format!(
                    "symbol record {id} has unsupported record_kind {other}"
                ));
            }
        }
        let type_refs: Vec<String> = ["type_ref", "type_refs", "structural_ref", "structural_refs"]
            .into_iter()
            .map(|key| string_or_list(payload, key))
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .flatten()
            .collect();
        for target in type_refs {
            checked += 1;
            if let Some(structural) = type_structurals.get(target.as_str()) {
                if !has_string(subscript(structural, "payload")?, "symbol_refs", id)? {
                    return fail(format!(
                        "symbol {id} lists type {target}, which does not list it in symbol_refs"
                    ));
                }
            } else if !is_external_declared(record, &target)? {
                return fail(format!("symbol {id}: dangling type reference {target}"));
            }
        }
    }

    for (id, record) in &type_structurals {
        let payload = subscript(record, "payload")?;
        for symbol_ref in string_list(payload, "symbol_refs")? {
            checked += 1;
            if let Some(symbol) = symbols.get(symbol_ref.as_str()) {
                let symbol_payload = subscript(symbol, "payload")?;
                let reverse = relation_targets(symbol_payload, "type_ref", "type_refs")?
                    .iter()
                    .any(|target| target == id)
                    || relation_targets(symbol_payload, "structural_ref", "structural_refs")?
                        .iter()
                        .any(|target| target == id);
                if !reverse {
                    return fail(format!(
                        "type {id} symbol_refs lists {symbol_ref}, which does not point back \
                         to it"
                    ));
                }
            } else if !is_external_declared(record, &symbol_ref)? {
                return fail(format!("type {id}: symbol_refs -> dangling {symbol_ref}"));
            }
        }
    }

    Ok(checked)
}

/// Checks the declarations of external references: each has a non-empty
/// reference, a pinned 64-hex digest and a non-empty reason, and no reference
/// is declared twice with conflicting data.
pub fn validate_external_references(records: &[Value]) -> Result<usize> {
    let mut count = 0;
    for record in records {
        let refs: BTreeMap<String, ExternalRef> = external_references(record)?;
        count += refs.len();
    }
    Ok(count)
}
