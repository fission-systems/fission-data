//! Approval authority registry for attestations.
//!
//! Content digests prove that provenance objects are immutable and that their
//! references close; this module proves that the author is a registered
//! reviewer or tool, allowed the role and the scope. An empty registry grants
//! nothing.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::error::{Error, Result};
use crate::kb::common::{canonical_json, invalid, jcs_sha256, member, repr_strings};
use crate::kb::trust::{normalize_scope, Scope};
use crate::policy::normalize_name;
use crate::repr::repr_str;
use crate::text::{is_space, load_toml};
use crate::value::{Map, Value};

pub const DEFAULT_AUTHORITIES: &str = "schemas/common/provenance-authorities.toml";
const ROLES: [&str; 3] = ["proof", "review", "test"];
const ACTOR_KINDS: [&str; 4] = ["human", "tool", "ai", "ai-assisted"];

#[derive(Debug, Clone)]
pub struct Authority {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub roles: BTreeSet<String>,
    pub scope: Scope,
}

#[derive(Debug, Clone)]
pub struct AuthorityRegistry {
    pub registry_version: String,
    pub registry_sha256: String,
    authorities: BTreeMap<String, Authority>,
}

fn authority(raw: &Value) -> Result<Authority> {
    let Value::Dict(map) = raw else {
        return Err(invalid("authority entry must be an object"));
    };
    let field = |key: &str| map.get(key).unwrap_or(&Value::None);
    let ident = match field("id") {
        Value::Str(ident) if !ident.is_empty() && !ident.chars().any(is_space) => ident,
        _ => return Err(invalid("authority id must be a non-empty identifier")),
    };
    let fail = |reason: &str| invalid(format!("authority {ident}: {reason}"));
    let name = match field("name") {
        Value::Str(name) if !name.chars().all(is_space) => name,
        _ => return Err(fail("name is required")),
    };
    let kind = field("kind");
    if !member(kind, &ACTOR_KINDS)? {
        return Err(fail("kind must be human, tool, ai, or ai-assisted"));
    }
    let subset = || {
        fail(&format!(
            "roles must be a non-empty subset of {}",
            repr_strings(ROLES)
        ))
    };
    let roles = match field("roles") {
        Value::List(roles) if !roles.is_empty() => roles,
        _ => return Err(subset()),
    };
    for role in roles {
        if !member(role, &ROLES)? {
            return Err(subset());
        }
    }
    let unique: BTreeSet<String> = roles
        .iter()
        .map(|role| role.as_str().map(str::to_owned))
        .collect::<Result<_>>()?;
    if unique.len() != roles.len() {
        return Err(fail("duplicate roles"));
    }
    let empty = Value::Dict(Map::new());
    let scope = normalize_scope(map.get("scope").unwrap_or(&empty)).map_err(|error| {
        if error.is_value() {
            fail(&format!("invalid scope: {}", error.message))
        } else {
            error
        }
    })?;
    Ok(Authority {
        id: ident.clone(),
        name: name.clone(),
        kind: kind.as_str()?.to_owned(),
        roles: unique,
        scope,
    })
}

impl AuthorityRegistry {
    pub fn from_document(document: &Value) -> Result<Self> {
        if !matches!(document, Value::Dict(_)) {
            return Err(invalid("authority registry document must be an object"));
        }
        if *document.get("schema_version")? != Value::Int(1) {
            return Err(invalid("unsupported authority registry schema_version"));
        }
        let version = match document.get("registry_version")? {
            Value::Str(version) if !version.is_empty() => version,
            _ => return Err(invalid("authority registry_version is required")),
        };
        let empty = Value::List(Vec::new());
        let Value::List(entries) = document.entry("authorities")?.unwrap_or(&empty) else {
            return Err(invalid("authorities must be a list"));
        };
        let mut authorities: BTreeMap<String, Authority> = BTreeMap::new();
        let mut names = BTreeSet::new();
        for raw in entries {
            let authority = authority(raw)?;
            if authorities.contains_key(&authority.id) {
                return Err(invalid(format!("duplicate authority id {}", authority.id)));
            }
            if !names.insert(normalize_name(&authority.name)) {
                return Err(invalid(format!(
                    "duplicate authority name {}",
                    repr_str(&authority.name)
                )));
            }
            authorities.insert(authority.id.clone(), authority);
        }
        // Sorted by canonical text, so the digest does not depend on the order
        // of the file.
        let mut sorted = entries
            .iter()
            .map(|entry| Ok((canonical_json(entry)?, entry.clone())))
            .collect::<Result<Vec<_>>>()?;
        sorted.sort_by(|a, b| a.0.cmp(&b.0));
        let digest = jcs_sha256(&Value::table([
            ("schema_version", document.get("schema_version")?.clone()),
            ("registry_version", Value::str(version.as_str())),
            (
                "authorities",
                Value::List(sorted.into_iter().map(|(_, entry)| entry).collect()),
            ),
        ]))?;
        Ok(Self {
            registry_version: version.clone(),
            registry_sha256: digest,
            authorities,
        })
    }

    /// The registry of a TOML file.
    pub fn load(path: &Path) -> Result<Self> {
        let document = load_toml(path)
            .map_err(|error| invalid(format!("cannot load authority registry: {error}")))?;
        Self::from_document(&document)
    }

    #[must_use]
    pub fn authorities(&self) -> &BTreeMap<String, Authority> {
        &self.authorities
    }

    /// The authority behind an attestation author, if it may approve `scope`
    /// in this role.
    pub fn authorize(
        &self,
        authority_id: &Value,
        name: &Value,
        kind: &Value,
        role: &str,
        scope: &Value,
    ) -> Result<&Authority> {
        let authority = authority_id
            .as_str()
            .ok()
            .and_then(|id| self.authorities.get(id))
            .ok_or_else(|| invalid("attestation author is not a registered authority"))?;
        if !name
            .as_str()
            .is_ok_and(|name| normalize_name(name) == normalize_name(&authority.name))
        {
            return Err(invalid(
                "attestation author name does not match registered authority",
            ));
        }
        if *kind != Value::str(authority.kind.as_str()) {
            return Err(invalid(
                "attestation author kind does not match registered authority",
            ));
        }
        if !authority.roles.contains(role) {
            return Err(invalid(format!(
                "authority {} is not authorized for role {}",
                authority.id,
                repr_str(role)
            )));
        }
        let requested = normalize_scope(scope).map_err(|error: Error| {
            if error.is_value() {
                invalid(format!("invalid approval scope: {}", error.message))
            } else {
                error
            }
        })?;
        if !authority.scope.covers(&requested) {
            return Err(invalid(
                "attestation scope exceeds registered authority approval scope",
            ));
        }
        Ok(authority)
    }
}
