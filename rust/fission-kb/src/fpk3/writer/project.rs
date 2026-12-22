//! Projection of canonical generation records into the typed, string-level
//! form the writer interns (FPK3 spec, sections 6, 7, 10 and 11).
//!
//! Every reader of a source field is strict: a present field must have the
//! JSON type its column expects, and objects that feed trust or target
//! matching may not carry keys the hot tables cannot represent.

use serde_json::{Map, Value};

use super::WriteError;
use crate::target::TargetContext;

pub(super) type Digest = [u8; 32];

/// Normative enum table (spec section 4.1): domain, then its record kinds.
/// `(name, enum value)` pairs.
pub(super) type EnumTable = &'static [(&'static str, u8)];

pub(super) const DOMAINS: &[(&str, u8, EnumTable)] = &[
    (
        "function",
        1,
        &[("definition", 1), ("instance", 2), ("implementation", 3)],
    ),
    ("type", 2, &[("structural", 1), ("layout", 2)]),
    ("semantic", 3, &[("record", 1), ("fact", 2)]),
    (
        "symbol",
        4,
        &[("symbol", 1), ("definition", 2), ("instance", 3)],
    ),
    ("library", 5, &[("package", 1), ("variant", 2)]),
    ("compiler", 6, &[("compiler", 1), ("build", 2)]),
    ("provenance", 7, &[("evidence", 1), ("attestation", 2)]),
    ("runtime", 8, &[("plan", 1), ("observation", 2)]),
    ("pattern", 9, &[("rule", 1), ("validation", 2)]),
];
pub(super) const SHARINGS: &[(&str, u8)] = &[("shared", 1), ("build_scoped", 2)];

pub(super) const DOMAIN_FUNCTION: u8 = 1;
pub(super) const DOMAIN_TYPE: u8 = 2;
const DOMAIN_SEMANTIC: u8 = 3;
pub(super) const DOMAIN_SYMBOL: u8 = 4;
const SHARING_SHARED: u8 = 1;

const APPLICABILITY_KEYS: &[&str] = &["languages", "targets", "build_refs", "conditions"];
const TRUST_KEYS: &[&str] = &["origin", "derivation", "scopes"];
const SCOPE_KEYS: &[&str] = &[
    "verification",
    "consumer_policy",
    "languages",
    "targets",
    "build_refs",
    "conditions",
    "attestation_refs",
    "conflict_refs",
    "scope_id",
];
/// Payload fields that a layout query returns (spec section 10.3).
const LAYOUT_DETAIL_KEYS: &[&str] = &[
    "layout",
    "fields",
    "enumerators",
    "parameters",
    "return_type",
    "return_type_canonical",
    "variadic",
    "underlying_type",
];
const RELOCATION_KEYS: &[&str] = &["offset", "width", "type"];

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct TargetSrc {
    pub architecture: String,
    pub os: String,
    pub binary_format: String,
    pub abi_ref: String,
    pub data_model: String,
    pub endianness: String,
    pub pointer_width: u32,
}

#[derive(Debug, Clone, Default)]
pub(super) struct ApplicabilitySrc {
    pub languages: Option<Vec<String>>,
    pub targets: Option<Vec<TargetSrc>>,
    pub build_refs: Option<Vec<String>>,
    pub conditions: Option<Vec<String>>,
}

#[derive(Debug, Clone)]
pub(super) struct ScopeSrc {
    pub verification: Option<String>,
    pub consumer_policy: Option<String>,
    pub applicability: ApplicabilitySrc,
    pub attestation_refs: Option<Vec<String>>,
    pub conflict_refs: Option<Vec<String>>,
    pub scope_id: Option<Digest>,
}

#[derive(Debug, Clone)]
pub(super) struct TrustSrc {
    pub origin: Option<String>,
    pub derivation: Option<String>,
    pub scopes: Vec<ScopeSrc>,
}

#[derive(Debug, Clone)]
pub(super) struct ClaimSrc {
    pub dataset_id: Option<String>,
    pub record_id: Option<String>,
    pub claim_sha256: Option<Digest>,
    pub record_sha256: Option<Digest>,
    pub attestation_refs: Option<Vec<String>>,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct RelocationSrc {
    pub offset: u32,
    pub width: u8,
    pub kind: u16,
}

#[derive(Debug, Clone)]
pub(super) struct ImplSrc {
    pub size: u32,
    pub instance_ref: Option<String>,
    pub symbol_ref: Option<String>,
    /// The single `applicability.build_refs` entry, if there is exactly one.
    pub build_ref: Option<String>,
    pub code_sha256: Option<Digest>,
    pub normalized_code_sha256: Option<Digest>,
    pub object: Option<String>,
    pub binding: Option<String>,
    pub address: u64,
    pub source_file: Option<String>,
    pub source_line: u32,
    pub relocations: Vec<RelocationSrc>,
    /// `normalized_code_sample`, if the record has one.
    pub sample: Option<[u8; 8]>,
    /// Canonical mask; `None` when the implementation has no mask group.
    pub mask: Option<Vec<(u32, u32)>>,
}

/// The `TYPE_LAYOUTS` fields of a layout (spec section 10.3).
#[derive(Debug, Clone)]
pub(super) struct LayoutSrc {
    /// `payload.type_ref`, before checking that it names an entity.
    pub type_ref: Option<String>,
    /// JCS of the payload fields in [`LAYOUT_DETAIL_KEYS`].
    pub detail: String,
    pub layout_sha256: Option<Digest>,
    pub structural_sha256: Option<Digest>,
}

#[derive(Debug, Clone)]
pub(super) struct EntitySrc {
    pub entity_id: String,
    pub domain: u8,
    pub record_kind: u8,
    pub sharing: u8,
    pub language: Option<String>,
    pub schema: Option<String>,
    pub library_ref: Option<String>,
    pub record_id: Option<String>,
    pub dataset_id: Option<String>,
    pub trust: Option<TrustSrc>,
    pub applicability: Option<ApplicabilitySrc>,
    pub applicability_scopes: Option<Vec<ApplicabilitySrc>>,
    pub content_sha256: Option<Digest>,
    pub claim_sha256: Option<Digest>,
    pub record_sha256: Option<Digest>,
    pub dataset_ids: Vec<String>,
    pub evidence_refs: Vec<String>,
    pub attestation_refs: Vec<String>,
    pub legacy_ids: Vec<String>,
    pub claims: Vec<ClaimSrc>,
    pub implementation: Option<ImplSrc>,
    pub layout: Option<LayoutSrc>,
    /// `semantic.symbol` key.
    pub semantic_symbol: Option<String>,
    /// `payload.symbol_ref` and `payload.type_ref`, which place the entity
    /// next to the one it describes (section 6.1).
    pub anchor_refs: [Option<String>; 2],
    /// Payload fields with their own `ENTITIES` columns (section 6.1).
    pub canonical_name: Option<String>,
    pub mangled: Option<String>,
    pub definition_ref: Option<String>,
    pub kind: Option<String>,
    /// The same for structural types only.
    pub qualified_name: Option<String>,
    pub names: Vec<String>,
    /// JCS of `payload`, empty when the record has none.
    pub payload_jcs: String,
}

fn invalid(entity_id: &str, message: impl std::fmt::Display) -> WriteError {
    WriteError::Invalid(format!("{entity_id}: {message}"))
}

fn object<'a>(
    value: &'a Value,
    id: &str,
    what: &str,
) -> Result<&'a Map<String, Value>, WriteError> {
    value
        .as_object()
        .ok_or_else(|| invalid(id, format!("{what} must be an object")))
}

fn only_keys(
    map: &Map<String, Value>,
    allowed: &[&str],
    id: &str,
    what: &str,
) -> Result<(), WriteError> {
    match map.keys().find(|key| !allowed.contains(&key.as_str())) {
        Some(key) => Err(invalid(id, format!("{what} has unsupported key {key:?}"))),
        None => Ok(()),
    }
}

fn opt_string(map: &Map<String, Value>, key: &str, id: &str) -> Result<Option<String>, WriteError> {
    match map.get(key) {
        None => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(invalid(id, format!("{key} must be a string"))),
    }
}

fn opt_strings(
    map: &Map<String, Value>,
    key: &str,
    id: &str,
) -> Result<Option<Vec<String>>, WriteError> {
    let Some(value) = map.get(key) else {
        return Ok(None);
    };
    let items = value
        .as_array()
        .ok_or_else(|| invalid(id, format!("{key} must be an array")))?;
    items
        .iter()
        .map(|item| {
            item.as_str()
                .map(str::to_owned)
                .ok_or_else(|| invalid(id, format!("{key} entries must be strings")))
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

/// Decode 64 lowercase hex characters.
pub(super) fn parse_digest(text: &str) -> Option<Digest> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut digest = [0_u8; 32];
    for (index, pair) in bytes.chunks_exact(2).enumerate() {
        let high = hex_value(pair[0])?;
        let low = hex_value(pair[1])?;
        digest[index] = (high << 4) | low;
    }
    Some(digest)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn opt_digest(map: &Map<String, Value>, key: &str, id: &str) -> Result<Option<Digest>, WriteError> {
    match opt_string(map, key, id)? {
        None => Ok(None),
        Some(text) => parse_digest(&text)
            .map(Some)
            .ok_or_else(|| invalid(id, format!("{key} must be 64 lowercase hex characters"))),
    }
}

fn opt_u64(map: &Map<String, Value>, key: &str, id: &str) -> Result<Option<u64>, WriteError> {
    match map.get(key) {
        None => Ok(None),
        Some(value) => value
            .as_u64()
            .map(Some)
            .ok_or_else(|| invalid(id, format!("{key} must be a non-negative integer"))),
    }
}

fn target(value: &Value, id: &str) -> Result<TargetSrc, WriteError> {
    let context = TargetContext::from_value(value)
        .map_err(|error| invalid(id, format!("target: {error}")))?;
    Ok(TargetSrc {
        pointer_width: u32::try_from(context.pointer_width)
            .map_err(|_| invalid(id, "target pointer_width does not fit u32"))?,
        architecture: context.architecture,
        os: context.os,
        binary_format: context.binary_format,
        abi_ref: context.abi_ref,
        data_model: context.data_model,
        endianness: context.endianness,
    })
}

fn applicability(value: &Value, id: &str, what: &str) -> Result<ApplicabilitySrc, WriteError> {
    let map = object(value, id, what)?;
    only_keys(map, APPLICABILITY_KEYS, id, what)?;
    applicability_fields(map, id)
}

fn applicability_fields(
    map: &Map<String, Value>,
    id: &str,
) -> Result<ApplicabilitySrc, WriteError> {
    let targets = match map.get("targets") {
        None => None,
        Some(value) => Some(
            value
                .as_array()
                .ok_or_else(|| invalid(id, "targets must be an array"))?
                .iter()
                .map(|item| target(item, id))
                .collect::<Result<Vec<_>, _>>()?,
        ),
    };
    Ok(ApplicabilitySrc {
        languages: opt_strings(map, "languages", id)?,
        targets,
        build_refs: opt_strings(map, "build_refs", id)?,
        conditions: opt_strings(map, "conditions", id)?,
    })
}

fn trust(value: &Value, id: &str) -> Result<TrustSrc, WriteError> {
    let map = object(value, id, "trust")?;
    only_keys(map, TRUST_KEYS, id, "trust")?;
    let scopes = match map.get("scopes") {
        None => Vec::new(),
        Some(value) => value
            .as_array()
            .ok_or_else(|| invalid(id, "trust scopes must be an array"))?
            .iter()
            .map(|scope| {
                let scope_map = object(scope, id, "trust scope")?;
                only_keys(scope_map, SCOPE_KEYS, id, "trust scope")?;
                Ok(ScopeSrc {
                    verification: opt_string(scope_map, "verification", id)?,
                    consumer_policy: opt_string(scope_map, "consumer_policy", id)?,
                    applicability: applicability_fields(scope_map, id)?,
                    attestation_refs: opt_strings(scope_map, "attestation_refs", id)?,
                    conflict_refs: opt_strings(scope_map, "conflict_refs", id)?,
                    scope_id: opt_digest(scope_map, "scope_id", id)?,
                })
            })
            .collect::<Result<Vec<_>, WriteError>>()?,
    };
    Ok(TrustSrc {
        origin: opt_string(map, "origin", id)?,
        derivation: opt_string(map, "derivation", id)?,
        scopes,
    })
}

fn claim(value: &Value, id: &str) -> Result<ClaimSrc, WriteError> {
    let map = object(value, id, "claim")?;
    Ok(ClaimSrc {
        dataset_id: opt_string(map, "dataset_id", id)?,
        record_id: opt_string(map, "record_id", id)?,
        claim_sha256: opt_digest(map, "claim_sha256", id)?,
        record_sha256: opt_digest(map, "record_sha256", id)?,
        attestation_refs: opt_strings(map, "attestation_refs", id)?,
    })
}

fn enum_value(
    table: &[(&str, u8)],
    value: Option<&str>,
    id: &str,
    field: &str,
) -> Result<u8, WriteError> {
    let value = value.ok_or_else(|| invalid(id, format!("{field} is required")))?;
    table
        .iter()
        .find(|(name, _)| *name == value)
        .map(|(_, number)| *number)
        .ok_or_else(|| invalid(id, format!("unknown {field} {value:?}")))
}

/// Disjoint, non-adjacent `(start, len)` intervals of the relocations.
fn canonical_mask(
    relocations: &[RelocationSrc],
    size: u32,
    id: &str,
) -> Result<Vec<(u32, u32)>, WriteError> {
    let mut intervals: Vec<(u64, u64)> = relocations
        .iter()
        .map(|relocation| {
            let start = u64::from(relocation.offset);
            (start, start + u64::from(relocation.width))
        })
        .collect();
    intervals.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(intervals.len());
    for (start, end) in intervals {
        if end > u64::from(size) {
            return Err(invalid(id, "relocation mask extends past size"));
        }
        match merged.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    // Every end is at most `size`, a u32, so the narrowing cannot fail.
    Ok(merged
        .into_iter()
        .map(|(start, end)| (start as u32, (end - start) as u32))
        .collect())
}

/// Sixteen lowercase hex digits.
fn parse_sample(text: &str) -> Option<[u8; 8]> {
    let lowercase = |byte: u8| matches!(byte, b'0'..=b'9' | b'a'..=b'f');
    if text.len() != 16 || !text.bytes().all(lowercase) {
        return None;
    }
    u64::from_str_radix(text, 16).ok().map(u64::to_be_bytes)
}

fn implementation(
    payload: &Map<String, Value>,
    applicability: Option<&ApplicabilitySrc>,
    id: &str,
) -> Result<ImplSrc, WriteError> {
    let size = opt_u64(payload, "size", id)?
        .ok_or_else(|| invalid(id, "implementation payload needs an integer size"))?;
    let size = u32::try_from(size).map_err(|_| invalid(id, "size does not fit u32"))?;
    let relocations = match payload.get("relocations") {
        None => None,
        Some(value) => Some(
            value
                .as_array()
                .ok_or_else(|| invalid(id, "relocations must be an array"))?
                .iter()
                .map(|item| {
                    let map = object(item, id, "relocation")?;
                    only_keys(map, RELOCATION_KEYS, id, "relocation")?;
                    let field = |key: &str| {
                        opt_u64(map, key, id)?
                            .ok_or_else(|| invalid(id, format!("relocation {key} is required")))
                    };
                    Ok(RelocationSrc {
                        offset: u32::try_from(field("offset")?)
                            .map_err(|_| invalid(id, "relocation offset does not fit u32"))?,
                        width: u8::try_from(field("width")?)
                            .ok()
                            .filter(|width| *width > 0)
                            .ok_or_else(|| invalid(id, "relocation width must be 1 to 255"))?,
                        kind: u16::try_from(field("type")?)
                            .map_err(|_| invalid(id, "relocation type does not fit u16"))?,
                    })
                })
                .collect::<Result<Vec<_>, WriteError>>()?,
        ),
    };
    let normalized_code_sha256 = opt_digest(payload, "normalized_code_sha256", id)?;
    let mask = match &relocations {
        Some(relocations) => {
            let mask = canonical_mask(relocations, size, id)?;
            normalized_code_sha256.map(|_| mask)
        }
        None => None,
    };
    let (source_file, source_line) = match payload.get("source") {
        None => (None, 0),
        Some(value) => {
            let source = object(value, id, "source")?;
            let line = opt_u64(source, "line", id)?.unwrap_or(0);
            (
                opt_string(source, "file", id)?,
                u32::try_from(line).map_err(|_| invalid(id, "source line does not fit u32"))?,
            )
        }
    };
    let build_ref = applicability
        .and_then(|applicability| applicability.build_refs.as_ref())
        .filter(|refs| refs.len() == 1)
        .map(|refs| refs[0].clone());
    Ok(ImplSrc {
        size,
        instance_ref: opt_string(payload, "instance_ref", id)?,
        symbol_ref: opt_string(payload, "symbol_ref", id)?,
        build_ref,
        code_sha256: opt_digest(payload, "code_sha256", id)?,
        normalized_code_sha256,
        object: opt_string(payload, "object", id)?,
        binding: opt_string(payload, "binding", id)?,
        address: opt_u64(payload, "address", id)?.unwrap_or(0),
        source_file,
        source_line,
        sample: opt_string(payload, "normalized_code_sample", id)?
            .map(|text| {
                parse_sample(&text)
                    .ok_or_else(|| invalid(id, "normalized_code_sample must be 16 hex digits"))
            })
            .transpose()?,
        relocations: relocations.unwrap_or_default(),
        mask,
    })
}

fn layout(payload: Option<&Map<String, Value>>, id: &str) -> Result<LayoutSrc, WriteError> {
    let empty = Map::new();
    let payload = payload.unwrap_or(&empty);
    let detail: Map<String, Value> = payload
        .iter()
        .filter(|(key, _)| LAYOUT_DETAIL_KEYS.contains(&key.as_str()))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    Ok(LayoutSrc {
        type_ref: payload
            .get("type_ref")
            .and_then(Value::as_str)
            .map(str::to_owned),
        detail: crate::canonical::canonical_json(&Value::Object(detail))
            .map_err(|error| invalid(id, format!("payload: {error}")))?,
        layout_sha256: opt_digest(payload, "layout_sha256", id)?,
        structural_sha256: opt_digest(payload, "structural_sha256", id)?,
    })
}

/// Project one canonical generation record.
pub(super) fn entity(record: &Value) -> Result<EntitySrc, WriteError> {
    let map = record
        .as_object()
        .ok_or_else(|| WriteError::Invalid("entity record must be an object".into()))?;
    let entity_id = opt_string(map, "entity_id", "<record>")?
        .ok_or_else(|| WriteError::Invalid("entity record without entity_id".into()))?;
    let id = entity_id.as_str();

    let domain_name = opt_string(map, "domain", id)?;
    let (domain, kinds) = DOMAINS
        .iter()
        .find(|(name, _, _)| Some(*name) == domain_name.as_deref())
        .map(|(_, number, kinds)| (*number, *kinds))
        .ok_or_else(|| invalid(id, format!("unknown or missing domain {domain_name:?}")))?;
    let record_kind = enum_value(
        kinds,
        opt_string(map, "record_kind", id)?.as_deref(),
        id,
        "record_kind",
    )?;
    let sharing = enum_value(
        SHARINGS,
        opt_string(map, "sharing", id)?.as_deref(),
        id,
        "sharing",
    )?;

    let applicability_value = match map.get("applicability") {
        None => None,
        Some(value) => Some(applicability(value, id, "applicability")?),
    };
    let applicability_scopes = match map.get("applicability_scopes") {
        None => None,
        Some(value) => Some(
            value
                .as_array()
                .ok_or_else(|| invalid(id, "applicability_scopes must be an array"))?
                .iter()
                .map(|scope| applicability(scope, id, "applicability scope"))
                .collect::<Result<Vec<_>, _>>()?,
        ),
    };
    let claim_values: Vec<&Value> = if sharing == SHARING_SHARED {
        match map.get("projection") {
            None | Some(Value::Null) => Vec::new(),
            Some(projection) => match object(projection, id, "projection")?.get("claims") {
                None => Vec::new(),
                Some(claims) => claims
                    .as_array()
                    .ok_or_else(|| invalid(id, "projection claims must be an array"))?
                    .iter()
                    .collect(),
            },
        }
    } else {
        match map.get("members") {
            None => Vec::new(),
            Some(members) => members
                .as_array()
                .ok_or_else(|| invalid(id, "members must be an array"))?
                .iter()
                .collect(),
        }
    };

    let payload = match map.get("payload") {
        None => None,
        Some(value) => Some(object(value, id, "payload")?),
    };
    let payload_jcs = match map.get("payload") {
        None => String::new(),
        Some(value) => crate::canonical::canonical_json(value)
            .map_err(|error| invalid(id, format!("payload: {error}")))?,
    };

    let mut source = EntitySrc {
        entity_id: entity_id.clone(),
        domain,
        record_kind,
        sharing,
        language: opt_string(map, "language", id)?,
        schema: opt_string(map, "schema", id)?,
        library_ref: opt_string(map, "library_ref", id)?,
        record_id: opt_string(map, "record_id", id)?,
        dataset_id: opt_string(map, "dataset_id", id)?,
        trust: match map.get("trust") {
            None => None,
            Some(value) => Some(trust(value, id)?),
        },
        applicability: None,
        applicability_scopes,
        content_sha256: opt_digest(map, "content_sha256", id)?,
        claim_sha256: opt_digest(map, "claim_sha256", id)?,
        record_sha256: opt_digest(map, "record_sha256", id)?,
        dataset_ids: opt_strings(map, "dataset_ids", id)?.unwrap_or_default(),
        evidence_refs: opt_strings(map, "evidence_refs", id)?.unwrap_or_default(),
        attestation_refs: opt_strings(map, "attestation_refs", id)?.unwrap_or_default(),
        legacy_ids: opt_strings(map, "legacy_ids", id)?.unwrap_or_default(),
        claims: claim_values
            .into_iter()
            .map(|value| claim(value, id))
            .collect::<Result<Vec<_>, _>>()?,
        implementation: None,
        layout: None,
        semantic_symbol: None,
        anchor_refs: [None, None],
        canonical_name: None,
        mangled: None,
        definition_ref: None,
        kind: None,
        qualified_name: None,
        names: Vec::new(),
        payload_jcs,
    };

    // Typed rows and index keys mirror `ResolverIndex::build`: missing or
    // mistyped payload fields contribute no key.
    let text = |key: &str| {
        payload
            .and_then(|payload| payload.get(key))
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    source.anchor_refs = [text("symbol_ref"), text("type_ref")];
    source.canonical_name = text("canonical_name");
    source.mangled = text("mangled");
    source.definition_ref = text("definition_ref");
    source.kind = text("kind");
    match (domain, record_kind) {
        (DOMAIN_FUNCTION, 3) => {
            let payload =
                payload.ok_or_else(|| invalid(id, "implementation record needs a payload"))?;
            source.implementation =
                Some(implementation(payload, applicability_value.as_ref(), id)?);
        }
        (DOMAIN_TYPE, 1) => {
            source.names = payload
                .and_then(|payload| payload.get("names"))
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            source.qualified_name = text("qualified_name");
        }
        (DOMAIN_TYPE, 2) => source.layout = Some(layout(payload, id)?),
        (DOMAIN_SEMANTIC, 1) => source.semantic_symbol = text("symbol"),
        _ => {}
    }
    source.applicability = applicability_value;
    Ok(source)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn reloc(offset: u32, width: u8) -> RelocationSrc {
        RelocationSrc {
            offset,
            width,
            kind: 0,
        }
    }

    #[test]
    fn mask_merges_overlapping_and_touching_intervals() {
        let mask = canonical_mask(
            &[reloc(8, 4), reloc(0, 4), reloc(4, 2), reloc(9, 1)],
            16,
            "x",
        )
        .unwrap();
        assert_eq!(mask, vec![(0, 6), (8, 4)]);
    }

    #[test]
    fn mask_past_size_is_rejected() {
        assert!(canonical_mask(&[reloc(14, 4)], 16, "x").is_err());
    }

    #[test]
    fn absent_and_empty_applicability_lists_stay_distinct() {
        let source = applicability(&json!({"languages": []}), "x", "a").unwrap();
        assert_eq!(source.languages, Some(vec![]));
        assert!(source.targets.is_none());
    }

    #[test]
    fn unknown_scope_key_is_rejected() {
        let value = json!({"scopes": [{"verification": "tested", "extra": 1}]});
        assert!(trust(&value, "x").is_err());
    }

    #[test]
    fn null_where_a_string_is_expected_is_rejected() {
        let record = json!({
            "entity_id": "e", "domain": "symbol", "record_kind": "symbol",
            "sharing": "shared", "language": null
        });
        assert!(entity(&record).is_err());
    }
}
