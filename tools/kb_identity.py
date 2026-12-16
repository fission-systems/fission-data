"""Canonical FKB entity identities (design sections 4-5).

All canonical keys are purpose-separated JCS SHA-256 digests. Only identity and
layout ruleset versions participate in keys; the data ``pack_version`` does not
participate, so releasing new pack data does not change entity identities.
"""

from __future__ import annotations

import re
from typing import Any, Mapping, Sequence

from kb_common import (
    ABI_REF_RE,
    HEX64_RE,
    KBError,
    SEMVERISH_RE,
    canonical_json,
    jcs_sha256,
    require_hex64,
    require_tag_segment,
    validate_languages,
    validate_target_context,
)

KEY_GRAMMAR = "fission-kb/identity-key/1"
SYMBOL_SCHEMES = {
    "itanium",
    "msvc",
    "rust-legacy",
    "rust-v0",
    "go",
    "c-plain",
    "unspecified",
}
LINKAGE_SCOPES = {"external", "exported", "imported", "internal", "local"}


def _language(language: str) -> str:
    if language not in {"c", "cpp", "rust", "go"}:
        raise KBError(f"unsupported identity language {language!r}")
    return language


def _ruleset(version: str, field: str) -> str:
    if not isinstance(version, str) or not SEMVERISH_RE.match(version):
        raise KBError(f"{field} must be a semantic version-like string")
    return version


def _key(purpose: str, payload: Mapping[str, Any]) -> str:
    body = {"grammar": KEY_GRAMMAR, "purpose": purpose}
    body.update(payload)
    return jcs_sha256(body)


def canonical_generic_arguments(arguments: Sequence[Mapping[str, Any]] | None) -> list[dict[str, Any]]:
    """Canonicalize ordered generic arguments (types and const/non-type values)."""

    if arguments is None:
        return []
    if isinstance(arguments, (str, bytes)) or not isinstance(arguments, Sequence):
        raise KBError("generic arguments must be a list")
    result: list[dict[str, Any]] = []
    for argument in arguments:
        if not isinstance(argument, Mapping):
            raise KBError("each generic argument must be an object")
        kind = argument.get("kind")
        if kind == "type":
            if "type" not in argument:
                raise KBError("type generic argument requires a type expression")
            result.append({"kind": "type", "type": argument["type"]})
        elif kind == "const":
            if "type" not in argument or "value" not in argument:
                raise KBError("const generic argument requires type and value")
            if not isinstance(argument["type"], str) or not argument["type"]:
                raise KBError("const generic argument type must be a non-empty string")
            value = argument["value"]
            if isinstance(value, bool):
                # Typed values keep bool distinct from integer 1/0 and keep
                # arbitrarily large generic integers out of JSON numbers.
                encoded = {"kind": "bool", "value": value}
            elif isinstance(value, int):
                encoded = {"kind": "int", "decimal": str(value)}
            elif isinstance(value, str):
                encoded = {"kind": "string", "value": value}
            else:
                raise KBError("const generic value must be an integer, bool or string")
            result.append(
                {"kind": "const", "type": argument["type"], "value": encoded}
            )
        elif kind == "symbolic":
            if not isinstance(argument.get("expression"), str) or not argument["expression"]:
                raise KBError("symbolic generic argument requires an expression string")
            result.append({"kind": "symbolic", "expression": argument["expression"]})
        else:
            raise KBError(f"unsupported generic argument kind {kind!r}")
    return result


def declaration_key(
    language: str,
    identity_ruleset_version: str,
    declaration: Mapping[str, Any],
) -> str:
    """Hash one normalized declaration object for fndef/typedef identity."""

    _language(language)
    ruleset = _ruleset(identity_ruleset_version, "identity_ruleset_version")
    if not isinstance(declaration, Mapping):
        raise KBError("declaration must be an object")
    forbidden = {"pack_version", "identity_ruleset_version", "language"}
    overlap = forbidden & set(declaration.keys())
    if overlap:
        raise KBError(f"declaration must not contain version/language fields: {sorted(overlap)}")
    if not declaration:
        raise KBError("declaration must not be empty")
    return _key(
        "declaration",
        {
            "language": language,
            "identity_ruleset_version": ruleset,
            "declaration": declaration,
        },
    )


def fndef_id(
    library: str,
    version: str,
    language: str,
    identity_ruleset_version: str,
    declaration: Mapping[str, Any],
) -> str:
    _language(language)
    require_tag_segment(library, "library")
    require_tag_segment(version, "version")
    digest = declaration_key(language, identity_ruleset_version, declaration)
    return f"fndef:{library}:{version}:{language}:sha256:{digest}"


def fninst_id(
    library: str,
    version: str,
    language: str,
    fndef: str,
    generic_arguments: Sequence[Mapping[str, Any]] | None = None,
) -> str:
    _language(language)
    require_tag_segment(library, "library")
    require_tag_segment(version, "version")
    prefix = f"fndef:{library}:{version}:{language}:sha256:"
    if not isinstance(fndef, str) or not fndef.startswith(prefix):
        raise KBError("fndef reference does not match library/version/language")
    require_hex64(fndef[len(prefix):], "fndef digest")
    args = canonical_generic_arguments(generic_arguments)
    digest = _key(
        "instance",
        {"language": language, "definition_id": fndef, "generic_arguments": args},
    )
    return f"fninst:{library}:{version}:{language}:sha256:{digest}"


def fnimpl_id(
    library: str,
    version: str,
    language: str,
    fninst: str,
    build: str,
    discriminator: Mapping[str, Any],
) -> str:
    _language(language)
    require_tag_segment(library, "library")
    require_tag_segment(version, "version")
    inst_prefix = f"fninst:{library}:{version}:{language}:sha256:"
    if not isinstance(fninst, str) or not fninst.startswith(inst_prefix):
        raise KBError("fninst reference does not match library/version/language")
    require_hex64(fninst[len(inst_prefix):], "fninst digest")
    if not isinstance(build, str) or not build.startswith(f"build:{library}:{version}:sha256:"):
        raise KBError("build reference does not match library/version")
    require_hex64(build.split(":sha256:")[-1], "build digest")
    if not isinstance(discriminator, Mapping):
        raise KBError("implementation discriminator must be an object")
    required = {
        "object",
        "symbol",
        "binding",
        "occurrence",
        "code_sha256",
        "normalized_code_sha256",
    }
    missing = required - set(discriminator.keys())
    if missing:
        raise KBError(f"implementation discriminator missing {sorted(missing)}")
    require_hex64(discriminator["code_sha256"], "code_sha256")
    require_hex64(discriminator["normalized_code_sha256"], "normalized_code_sha256")
    occurrence = discriminator["occurrence"]
    if isinstance(occurrence, bool) or not isinstance(occurrence, int) or occurrence < 0:
        raise KBError("implementation occurrence must be a non-negative integer")
    digest = _key(
        "implementation",
        {
            "language": language,
            "instance_id": fninst,
            "build_id": build,
            "discriminator": discriminator,
        },
    )
    return f"fnimpl:{library}:{version}:{language}:sha256:{digest}"


def symbol_key(
    scheme: str,
    *,
    canonical_name: str,
    linkage_scope: str,
    tu_scope: str | None = None,
    enclosing_scope: str | None = None,
) -> str:
    if scheme not in SYMBOL_SCHEMES:
        raise KBError(f"unsupported symbol scheme {scheme!r}")
    if not isinstance(canonical_name, str) or not canonical_name:
        raise KBError("canonical_name must be a non-empty string")
    if linkage_scope not in LINKAGE_SCOPES:
        raise KBError(f"unsupported linkage scope {linkage_scope!r}")
    if linkage_scope in {"internal", "local"}:
        if not isinstance(tu_scope, str) or not tu_scope:
            raise KBError("internal/local symbols require a translation-unit/object scope")
    else:
        tu_scope = None
    if enclosing_scope is not None and (not isinstance(enclosing_scope, str) or not enclosing_scope):
        raise KBError("enclosing_scope must be a non-empty string when present")
    return _key(
        "symbol",
        {
            "scheme": scheme,
            "canonical_name": canonical_name,
            "linkage_scope": linkage_scope,
            "tu_scope": tu_scope,
            "enclosing_scope": enclosing_scope,
        },
    )


def symbol_id(
    library: str,
    version: str,
    scheme: str,
    *,
    canonical_name: str,
    linkage_scope: str,
    tu_scope: str | None = None,
    enclosing_scope: str | None = None,
) -> str:
    require_tag_segment(library, "library")
    require_tag_segment(version, "version")
    digest = symbol_key(
        scheme,
        canonical_name=canonical_name,
        linkage_scope=linkage_scope,
        tu_scope=tu_scope,
        enclosing_scope=enclosing_scope,
    )
    return f"symbol:{library}:{version}:{scheme}:sha256:{digest}"


def typedef_id(
    library: str,
    version: str,
    language: str,
    identity_ruleset_version: str,
    declaration: Mapping[str, Any],
) -> str:
    _language(language)
    require_tag_segment(library, "library")
    require_tag_segment(version, "version")
    ruleset = _ruleset(identity_ruleset_version, "identity_ruleset_version")
    digest = declaration_key(language, ruleset, declaration)
    # Domain-separate from fndef despite the same declaration normalization.
    digest = _key(
        "type-declaration",
        {
            "language": language,
            "identity_ruleset_version": ruleset,
            "declaration_digest": digest,
        },
    )
    return f"typedef:{library}:{version}:{language}:sha256:{digest}"


def typeinst_id(
    library: str,
    version: str,
    language: str,
    typedef: str,
    generic_arguments: Sequence[Mapping[str, Any]] | None = None,
) -> str:
    _language(language)
    require_tag_segment(library, "library")
    require_tag_segment(version, "version")
    prefix = f"typedef:{library}:{version}:{language}:sha256:"
    if not isinstance(typedef, str) or not typedef.startswith(prefix):
        raise KBError("typedef reference does not match library/version/language")
    require_hex64(typedef[len(prefix):], "typedef digest")
    args = canonical_generic_arguments(generic_arguments)
    digest = _key(
        "type-instance",
        {"language": language, "type_definition_id": typedef, "generic_arguments": args},
    )
    return f"typeinst:{library}:{version}:{language}:sha256:{digest}"


def typelayout_id(
    library: str,
    version: str,
    language: str,
    type_ref: str,
    build: str,
    target_context: Mapping[str, Any],
    layout_ruleset_version: str,
) -> str:
    _language(language)
    require_tag_segment(library, "library")
    require_tag_segment(version, "version")
    type_prefixes = (
        f"typedef:{library}:{version}:{language}:sha256:",
        f"typeinst:{library}:{version}:{language}:sha256:",
    )
    if not isinstance(type_ref, str) or not type_ref.startswith(type_prefixes):
        raise KBError("type reference does not match library/version/language")
    require_hex64(type_ref.split(":sha256:")[-1], "type digest")
    if not isinstance(build, str) or not build.startswith(f"build:{library}:{version}:sha256:"):
        raise KBError("build reference does not match library/version")
    ruleset = _ruleset(layout_ruleset_version, "layout_ruleset_version")
    target = validate_target_context(target_context)
    digest = _key(
        "type-layout",
        {
            "language": language,
            "type_ref": type_ref,
            "build_id": build,
            "target_context": target,
            "layout_ruleset_version": ruleset,
        },
    )
    return f"typelayout:{library}:{version}:{language}:sha256:{digest}"


def compiler_id(family: str, descriptor: Mapping[str, Any]) -> str:
    if not isinstance(family, str) or not re.match(r"^[a-z0-9][a-z0-9._-]*$", family):
        raise KBError("compiler family must be a lowercase identifier")
    if not isinstance(descriptor, Mapping) or not descriptor:
        raise KBError("compiler descriptor must be a non-empty object")
    digest = _key("compiler", {"family": family, "descriptor": descriptor})
    return f"compiler:{family}:sha256:{digest}"


def build_id(library: str, version: str, build_spec: Mapping[str, Any]) -> str:
    require_tag_segment(library, "library")
    require_tag_segment(version, "version")
    if not isinstance(build_spec, Mapping) or not build_spec:
        raise KBError("build spec must be a non-empty object")
    digest = _key("build", {"library": library, "version": version, "spec": build_spec})
    return f"build:{library}:{version}:sha256:{digest}"


def runtime_id(
    library: str,
    version: str,
    scenario_id: str,
    *,
    contract_id: str,
    build_ref: str,
    fixture_digest: str,
    environment_digest: str,
    planned_attempt_index: int,
) -> str:
    require_tag_segment(library, "library")
    require_tag_segment(version, "version")
    require_tag_segment(scenario_id, "scenario_id")
    if not isinstance(contract_id, str) or not contract_id:
        raise KBError("contract_id must be a non-empty string")
    if not isinstance(build_ref, str) or not build_ref.startswith("build:"):
        raise KBError("build_ref must be a build ID")
    require_hex64(fixture_digest, "fixture_digest")
    require_hex64(environment_digest, "environment_digest")
    if (
        isinstance(planned_attempt_index, bool)
        or not isinstance(planned_attempt_index, int)
        or planned_attempt_index < 0
    ):
        raise KBError("planned_attempt_index must be a non-negative integer")
    digest = _key(
        "runtime-execution",
        {
            "library": library,
            "version": version,
            "scenario_id": scenario_id,
            "contract_id": contract_id,
            "build_ref": build_ref,
            "fixture_digest": fixture_digest,
            "environment_digest": environment_digest,
            "planned_attempt_index": planned_attempt_index,
        },
    )
    return f"runtime:{library}:{version}:{scenario_id}:sha256:{digest}"


def observation_id(library: str, version: str, raw_observation_sha256: str) -> str:
    """Content-addressed identity for one immutable raw observation artifact."""

    require_tag_segment(library, "library")
    require_tag_segment(version, "version")
    require_hex64(raw_observation_sha256, "raw_observation_sha256")
    return f"observation:{library}:{version}:sha256:{raw_observation_sha256}"


_ID_PATTERNS = {
    "fndef": re.compile(r"^fndef:[^:]+:[^:]+:(?:c|cpp|rust|go):sha256:[0-9a-f]{64}$"),
    "fninst": re.compile(r"^fninst:[^:]+:[^:]+:(?:c|cpp|rust|go):sha256:[0-9a-f]{64}$"),
    "fnimpl": re.compile(r"^fnimpl:[^:]+:[^:]+:(?:c|cpp|rust|go):sha256:[0-9a-f]{64}$"),
    "symbol": re.compile(
        r"^symbol:[^:]+:[^:]+:(?:" + "|".join(sorted(SYMBOL_SCHEMES)) + r"):sha256:[0-9a-f]{64}$"
    ),
    "typedef": re.compile(r"^typedef:[^:]+:[^:]+:(?:c|cpp|rust|go):sha256:[0-9a-f]{64}$"),
    "typeinst": re.compile(r"^typeinst:[^:]+:[^:]+:(?:c|cpp|rust|go):sha256:[0-9a-f]{64}$"),
    "typelayout": re.compile(r"^typelayout:[^:]+:[^:]+:(?:c|cpp|rust|go):sha256:[0-9a-f]{64}$"),
    "compiler": re.compile(r"^compiler:[a-z0-9][a-z0-9._-]*:sha256:[0-9a-f]{64}$"),
    "build": re.compile(r"^build:[^:]+:[^:]+:sha256:[0-9a-f]{64}$"),
    "runtime": re.compile(r"^runtime:[^:]+:[^:]+:[^:]+:sha256:[0-9a-f]{64}$"),
    "observation": re.compile(r"^observation:[^:]+:[^:]+:sha256:[0-9a-f]{64}$"),
}


def id_namespace(identifier: str) -> str:
    """Return the namespace of a v2 identity, rejecting malformed strings."""

    if not isinstance(identifier, str) or ":" not in identifier:
        raise KBError("identifier must be a namespaced string")
    namespace = identifier.split(":", 1)[0]
    pattern = _ID_PATTERNS.get(namespace)
    if pattern is None:
        raise KBError(f"unsupported v2 identity namespace {namespace!r}")
    if not pattern.match(identifier):
        raise KBError(f"malformed {namespace} identity")
    return namespace
