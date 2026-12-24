//! Canonical FKB entity identities (design sections 4 and 5).
//!
//! All keys are purpose-separated SHA-256 digests of canonical JSON. Only the
//! identity and layout ruleset versions take part in them: releasing new data
//! does not change what an entity is called. The preimages that the names
//! builder shares are in `fission_kb::identity`; this module checks the parts.

use fission_kb::identity as keys;
use serde_json::json;

use crate::error::Result;
use crate::kb::common::{
    invalid, is_hex64, is_semver, repr_strings, require_tag_segment, to_json,
    validate_target_context,
};
use crate::repr::repr_str;
use crate::value::Value;

pub const SYMBOL_SCHEMES: [&str; 7] = [
    "itanium",
    "msvc",
    "rust-legacy",
    "rust-v0",
    "go",
    "c-plain",
    "unspecified",
];
pub const LINKAGE_SCOPES: [&str; 5] = ["external", "exported", "imported", "internal", "local"];

const TYPED_LANGUAGES: [&str; 4] = ["c", "cpp", "rust", "go"];

fn canonical<T>(
    result: std::result::Result<T, fission_kb::canonical::CanonicalError>,
) -> Result<T> {
    result.map_err(|error| invalid(error.to_string()))
}

fn check_language(language: &str) -> Result<()> {
    if !TYPED_LANGUAGES.contains(&language) {
        return Err(invalid(format!(
            "unsupported identity language {}",
            repr_str(language)
        )));
    }
    Ok(())
}

fn check_ruleset(version: &str, field: &str) -> Result<()> {
    if !is_semver(version) {
        return Err(invalid(format!(
            "{field} must be a semantic version-like string"
        )));
    }
    Ok(())
}

fn check_scope(library: &str, version: &str) -> Result<()> {
    require_tag_segment(library, "library")?;
    require_tag_segment(version, "version")
}

fn require_digest(text: &str, field: &str) -> Result<()> {
    if !is_hex64(text) {
        return Err(invalid(format!(
            "{field} must be 64 lowercase hexadecimal characters"
        )));
    }
    Ok(())
}

/// The reference must be `<prefix><digest>`.
fn require_reference(reference: &str, prefix: &str, message: &str, field: &str) -> Result<()> {
    let digest = reference
        .strip_prefix(prefix)
        .ok_or_else(|| invalid(message))?;
    require_digest(digest, field)
}

/// Ordered generic arguments (types and const or non-type values) in the form
/// that identities hash.
pub fn canonical_generic_arguments(arguments: &Value) -> Result<Value> {
    let items = match arguments {
        Value::None => return Ok(Value::List(Vec::new())),
        Value::List(items) => items,
        _ => return Err(invalid("generic arguments must be a list")),
    };
    let mut result = Vec::new();
    for argument in items {
        let Value::Dict(argument) = argument else {
            return Err(invalid("each generic argument must be an object"));
        };
        let kind = argument.get("kind").unwrap_or(&Value::None);
        let entry = match kind.as_str().unwrap_or_default() {
            "type" => {
                let Some(ty) = argument.get("type") else {
                    return Err(invalid("type generic argument requires a type expression"));
                };
                Value::table([("kind", Value::str("type")), ("type", ty.clone())])
            }
            "const" => {
                let (Some(ty), Some(value)) = (argument.get("type"), argument.get("value")) else {
                    return Err(invalid("const generic argument requires type and value"));
                };
                if !matches!(ty, Value::Str(text) if !text.is_empty()) {
                    return Err(invalid(
                        "const generic argument type must be a non-empty string",
                    ));
                }
                // Typed values keep a boolean apart from 1 or 0 and keep large
                // generic integers out of JSON numbers.
                let (tag, field, encoded) = match value {
                    Value::Bool(_) => ("bool", "value", value.clone()),
                    Value::Int(number) => ("int", "decimal", Value::str(number.to_string())),
                    Value::Str(_) => ("string", "value", value.clone()),
                    _ => {
                        return Err(invalid(
                            "const generic value must be an integer, bool or string",
                        ))
                    }
                };
                let encoded = Value::table([("kind", Value::str(tag)), (field, encoded)]);
                Value::table([
                    ("kind", Value::str("const")),
                    ("type", ty.clone()),
                    ("value", encoded),
                ])
            }
            "symbolic" => {
                let expression = argument.get("expression").unwrap_or(&Value::None);
                if !matches!(expression, Value::Str(text) if !text.is_empty()) {
                    return Err(invalid(
                        "symbolic generic argument requires an expression string",
                    ));
                }
                Value::table([
                    ("kind", Value::str("symbolic")),
                    ("expression", expression.clone()),
                ])
            }
            _ => {
                return Err(invalid(format!(
                    "unsupported generic argument kind {}",
                    kind.repr()
                )))
            }
        };
        result.push(entry);
    }
    Ok(Value::List(result))
}

fn check_declaration(
    language: &str,
    identity_ruleset_version: &str,
    declaration: &Value,
) -> Result<()> {
    check_language(language)?;
    check_ruleset(identity_ruleset_version, "identity_ruleset_version")?;
    let Value::Dict(declaration) = declaration else {
        return Err(invalid("declaration must be an object"));
    };
    let mut overlap: Vec<&str> = ["identity_ruleset_version", "language", "pack_version"]
        .into_iter()
        .filter(|key| declaration.contains_key(*key))
        .collect();
    overlap.sort_unstable();
    if !overlap.is_empty() {
        return Err(invalid(format!(
            "declaration must not contain version/language fields: {}",
            repr_strings(overlap)
        )));
    }
    if declaration.is_empty() {
        return Err(invalid("declaration must not be empty"));
    }
    Ok(())
}

/// The digest of one normalized declaration, behind `fndef` and `typedef` ids.
pub fn declaration_key(
    language: &str,
    identity_ruleset_version: &str,
    declaration: &Value,
) -> Result<String> {
    check_declaration(language, identity_ruleset_version, declaration)?;
    canonical(keys::declaration_key(
        language,
        identity_ruleset_version,
        &to_json(declaration)?,
    ))
}

pub fn fndef_id(
    library: &str,
    version: &str,
    language: &str,
    identity_ruleset_version: &str,
    declaration: &Value,
) -> Result<String> {
    check_language(language)?;
    check_scope(library, version)?;
    check_declaration(language, identity_ruleset_version, declaration)?;
    canonical(keys::function_definition_id(
        library,
        version,
        language,
        identity_ruleset_version,
        &to_json(declaration)?,
    ))
}

pub fn fninst_id(
    library: &str,
    version: &str,
    language: &str,
    fndef: &str,
    generic_arguments: &Value,
) -> Result<String> {
    check_language(language)?;
    check_scope(library, version)?;
    require_reference(
        fndef,
        &format!("fndef:{library}:{version}:{language}:sha256:"),
        "fndef reference does not match library/version/language",
        "fndef digest",
    )?;
    let arguments = canonical_generic_arguments(generic_arguments)?;
    canonical(keys::function_instance_id(
        library,
        version,
        language,
        fndef,
        &to_json(&arguments)?,
    ))
}

pub fn fnimpl_id(
    library: &str,
    version: &str,
    language: &str,
    fninst: &str,
    build: &str,
    discriminator: &Value,
) -> Result<String> {
    check_language(language)?;
    check_scope(library, version)?;
    require_reference(
        fninst,
        &format!("fninst:{library}:{version}:{language}:sha256:"),
        "fninst reference does not match library/version/language",
        "fninst digest",
    )?;
    if !build.starts_with(&format!("build:{library}:{version}:sha256:")) {
        return Err(invalid("build reference does not match library/version"));
    }
    require_digest(
        build.rsplit(":sha256:").next().unwrap_or_default(),
        "build digest",
    )?;
    let Value::Dict(fields) = discriminator else {
        return Err(invalid("implementation discriminator must be an object"));
    };
    let missing: Vec<&str> = [
        "binding",
        "code_sha256",
        "normalized_code_sha256",
        "object",
        "occurrence",
        "symbol",
    ]
    .into_iter()
    .filter(|key| !fields.contains_key(*key))
    .collect();
    if !missing.is_empty() {
        return Err(invalid(format!(
            "implementation discriminator missing {}",
            repr_strings(missing)
        )));
    }
    for name in ["code_sha256", "normalized_code_sha256"] {
        require_digest(fields[name].as_str().unwrap_or_default(), name)?;
    }
    if !matches!(fields["occurrence"], Value::Int(number) if number >= 0) {
        return Err(invalid(
            "implementation occurrence must be a non-negative integer",
        ));
    }
    canonical(keys::function_implementation_id(
        library,
        version,
        language,
        fninst,
        build,
        &to_json(discriminator)?,
    ))
}

/// The parts of a symbol identity; see [`symbol_key`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SymbolName<'a> {
    pub canonical_name: &'a str,
    pub linkage_scope: &'a str,
    pub tu_scope: Option<&'a str>,
    pub enclosing_scope: Option<&'a str>,
}

fn symbol<'a>(scheme: &'a str, name: SymbolName<'a>) -> Result<keys::Symbol<'a>> {
    if !SYMBOL_SCHEMES.contains(&scheme) {
        return Err(invalid(format!(
            "unsupported symbol scheme {}",
            repr_str(scheme)
        )));
    }
    if name.canonical_name.is_empty() {
        return Err(invalid("canonical_name must be a non-empty string"));
    }
    if !LINKAGE_SCOPES.contains(&name.linkage_scope) {
        return Err(invalid(format!(
            "unsupported linkage scope {}",
            repr_str(name.linkage_scope)
        )));
    }
    let local = matches!(name.linkage_scope, "internal" | "local");
    if local && name.tu_scope.is_none_or(str::is_empty) {
        return Err(invalid(
            "internal/local symbols require a translation-unit/object scope",
        ));
    }
    if name.enclosing_scope == Some("") {
        return Err(invalid(
            "enclosing_scope must be a non-empty string when present",
        ));
    }
    Ok(keys::Symbol {
        scheme,
        canonical_name: name.canonical_name,
        linkage_scope: name.linkage_scope,
        tu_scope: name.tu_scope.filter(|_| local),
        enclosing_scope: name.enclosing_scope,
    })
}

pub fn symbol_key(scheme: &str, name: SymbolName<'_>) -> Result<String> {
    canonical(symbol(scheme, name)?.key())
}

pub fn symbol_id(
    library: &str,
    version: &str,
    scheme: &str,
    name: SymbolName<'_>,
) -> Result<String> {
    check_scope(library, version)?;
    canonical(symbol(scheme, name)?.id(library, version))
}

pub fn typedef_id(
    library: &str,
    version: &str,
    language: &str,
    identity_ruleset_version: &str,
    declaration: &Value,
) -> Result<String> {
    check_language(language)?;
    check_scope(library, version)?;
    check_ruleset(identity_ruleset_version, "identity_ruleset_version")?;
    let digest = declaration_key(language, identity_ruleset_version, declaration)?;
    // Apart from `fndef`, although the declaration is normalized the same way.
    let digest = canonical(keys::identity_key(
        "type-declaration",
        json!({
            "language": language,
            "identity_ruleset_version": identity_ruleset_version,
            "declaration_digest": digest,
        }),
    ))?;
    Ok(format!(
        "typedef:{library}:{version}:{language}:sha256:{digest}"
    ))
}

pub fn typeinst_id(
    library: &str,
    version: &str,
    language: &str,
    typedef: &str,
    generic_arguments: &Value,
) -> Result<String> {
    check_language(language)?;
    check_scope(library, version)?;
    require_reference(
        typedef,
        &format!("typedef:{library}:{version}:{language}:sha256:"),
        "typedef reference does not match library/version/language",
        "typedef digest",
    )?;
    let arguments = canonical_generic_arguments(generic_arguments)?;
    let digest = canonical(keys::identity_key(
        "type-instance",
        json!({
            "language": language,
            "type_definition_id": typedef,
            "generic_arguments": to_json(&arguments)?,
        }),
    ))?;
    Ok(format!(
        "typeinst:{library}:{version}:{language}:sha256:{digest}"
    ))
}

pub fn typelayout_id(
    library: &str,
    version: &str,
    language: &str,
    type_ref: &str,
    build: &str,
    target_context: &Value,
    layout_ruleset_version: &str,
) -> Result<String> {
    check_language(language)?;
    check_scope(library, version)?;
    let tail = format!("{library}:{version}:{language}:sha256:");
    if !["typedef", "typeinst"]
        .iter()
        .any(|kind| type_ref.starts_with(&format!("{kind}:{tail}")))
    {
        return Err(invalid(
            "type reference does not match library/version/language",
        ));
    }
    require_digest(
        type_ref.rsplit(":sha256:").next().unwrap_or_default(),
        "type digest",
    )?;
    if !build.starts_with(&format!("build:{library}:{version}:sha256:")) {
        return Err(invalid("build reference does not match library/version"));
    }
    check_ruleset(layout_ruleset_version, "layout_ruleset_version")?;
    let target = validate_target_context(target_context)?;
    let digest = canonical(keys::identity_key(
        "type-layout",
        json!({
            "language": language,
            "type_ref": type_ref,
            "build_id": build,
            "target_context": to_json(&target)?,
            "layout_ruleset_version": layout_ruleset_version,
        }),
    ))?;
    Ok(format!(
        "typelayout:{library}:{version}:{language}:sha256:{digest}"
    ))
}

fn is_family(text: &str) -> bool {
    fission_kb::target::is_lowercase_identifier(text.strip_suffix('\n').unwrap_or(text))
}

pub fn compiler_id(family: &str, descriptor: &Value) -> Result<String> {
    if !is_family(family) {
        return Err(invalid("compiler family must be a lowercase identifier"));
    }
    if !matches!(descriptor, Value::Dict(map) if !map.is_empty()) {
        return Err(invalid("compiler descriptor must be a non-empty object"));
    }
    let digest = canonical(keys::identity_key(
        "compiler",
        json!({"family": family, "descriptor": to_json(descriptor)?}),
    ))?;
    Ok(format!("compiler:{family}:sha256:{digest}"))
}

pub fn build_id(library: &str, version: &str, build_spec: &Value) -> Result<String> {
    check_scope(library, version)?;
    if !matches!(build_spec, Value::Dict(map) if !map.is_empty()) {
        return Err(invalid("build spec must be a non-empty object"));
    }
    canonical(keys::build_id(library, version, &to_json(build_spec)?))
}

/// One planned runtime execution.
#[derive(Debug, Clone, Copy)]
pub struct Plan<'a> {
    pub contract_id: &'a str,
    pub build_ref: &'a str,
    pub fixture_digest: &'a str,
    pub environment_digest: &'a str,
    pub planned_attempt_index: i64,
}

pub fn runtime_id(
    library: &str,
    version: &str,
    scenario_id: &str,
    plan: Plan<'_>,
) -> Result<String> {
    check_scope(library, version)?;
    require_tag_segment(scenario_id, "scenario_id")?;
    if plan.contract_id.is_empty() {
        return Err(invalid("contract_id must be a non-empty string"));
    }
    if !plan.build_ref.starts_with("build:") {
        return Err(invalid("build_ref must be a build ID"));
    }
    require_digest(plan.fixture_digest, "fixture_digest")?;
    require_digest(plan.environment_digest, "environment_digest")?;
    if plan.planned_attempt_index < 0 {
        return Err(invalid(
            "planned_attempt_index must be a non-negative integer",
        ));
    }
    let digest = canonical(keys::identity_key(
        "runtime-execution",
        json!({
            "library": library,
            "version": version,
            "scenario_id": scenario_id,
            "contract_id": plan.contract_id,
            "build_ref": plan.build_ref,
            "fixture_digest": plan.fixture_digest,
            "environment_digest": plan.environment_digest,
            "planned_attempt_index": plan.planned_attempt_index,
        }),
    ))?;
    Ok(format!(
        "runtime:{library}:{version}:{scenario_id}:sha256:{digest}"
    ))
}

/// The content-addressed identity of one raw observation.
pub fn observation_id(
    library: &str,
    version: &str,
    raw_observation_sha256: &str,
) -> Result<String> {
    check_scope(library, version)?;
    require_digest(raw_observation_sha256, "raw_observation_sha256")?;
    Ok(format!(
        "observation:{library}:{version}:sha256:{raw_observation_sha256}"
    ))
}

/// The namespace of a v2 identity; a malformed identity is an error.
pub fn id_namespace(identifier: &str) -> Result<&str> {
    let (namespace, rest) = identifier
        .split_once(':')
        .ok_or_else(|| invalid("identifier must be a namespaced string"))?;
    // What stands between the namespace and `sha256:<digest>`.
    let fields: usize = match namespace {
        "fndef" | "fninst" | "fnimpl" | "symbol" | "typedef" | "typeinst" | "typelayout" => 3,
        "compiler" => 1,
        "build" | "observation" => 2,
        "runtime" => 3,
        _ => {
            return Err(invalid(format!(
                "unsupported v2 identity namespace {}",
                repr_str(namespace)
            )))
        }
    };
    let parts: Vec<&str> = rest.split(':').collect();
    let well_formed = parts.len() == fields + 2
        && parts.iter().all(|part| !part.is_empty())
        && parts[fields] == "sha256"
        && is_hex64(parts[fields + 1])
        && match namespace {
            "symbol" => SYMBOL_SCHEMES.contains(&parts[2]),
            "compiler" => fission_kb::target::is_lowercase_identifier(parts[0]),
            "build" | "observation" | "runtime" => true,
            _ => TYPED_LANGUAGES.contains(&parts[2]),
        };
    if !well_formed {
        return Err(invalid(format!("malformed {namespace} identity")));
    }
    Ok(namespace)
}
