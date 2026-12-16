"""Shared FKB envelope v2 primitives: JCS hashing, target contexts and versions.

This module is dependency-free and defines the deterministic building blocks
used by the Phase 0 identity, trust and FPK2 tooling. It intentionally does not
implement analysis or domain builders.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Mapping

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SEMVERISH_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$")
ABI_REF_RE = re.compile(r"^abi:[a-z0-9][a-z0-9._-]*$")

LANGUAGES = {"c", "cpp", "rust", "go"}
MULTI_LANGUAGE = "multi"

ARCHITECTURES = {"x86_64", "aarch64", "arm", "riscv64", "x86"}
BINARY_FORMATS = {"elf", "pe", "macho"}
ENDIANNESS = {"little", "big"}
POINTER_WIDTHS = {16, 32, 64}
DATA_MODELS = {"LP64", "ILP32", "LLP64", "LP32"}

TARGET_KEYS = {
    "architecture",
    "os",
    "binary_format",
    "endianness",
    "pointer_width",
    "data_model",
    "abi_ref",
}


class KBError(ValueError):
    """Base error for FKB contract violations."""


class CanonicalizationError(KBError):
    """A value cannot be canonically serialized under the FKB JCS profile."""


def _utf16_sort_key(value: str) -> bytes:
    return value.encode("utf-16-be")


def _canonical(value: Any) -> Any:
    if value is None or isinstance(value, (bool, str)):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise CanonicalizationError("non-finite numbers are not canonical")
        if not value.is_integer():
            raise CanonicalizationError(
                "fractional numbers are not supported in FKB JCS records; "
                "use typed canonical values"
            )
        return int(value)
    if isinstance(value, (list, tuple)):
        return [_canonical(item) for item in value]
    if isinstance(value, Mapping):
        result: dict[str, Any] = {}
        for key in sorted(value.keys(), key=_utf16_sort_key):
            if not isinstance(key, str):
                raise CanonicalizationError("object keys must be strings")
            result[key] = _canonical(value[key])
        return result
    raise CanonicalizationError(f"unsupported canonical value type {type(value).__name__}")


def canonical_json(value: Any) -> str:
    """Return deterministic FKB JCS bytes as UTF-8 text.

    Object keys are sorted by UTF-16 code units (as RFC 8785 requires), no
    whitespace is emitted, and non-ASCII text is preserved. Floats are rejected
    unless integral because analysis claims use typed integer/string values.
    """

    normalized = _canonical(value)
    try:
        return json.dumps(
            normalized,
            ensure_ascii=False,
            separators=(",", ":"),
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:  # pragma: no cover - defensive
        raise CanonicalizationError(str(exc)) from exc


def jcs_bytes(value: Any) -> bytes:
    return canonical_json(value).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def jcs_sha256(value: Any) -> str:
    return sha256_bytes(jcs_bytes(value))


def require_hex64(value: str, field: str = "digest") -> str:
    if not isinstance(value, str) or not HEX64_RE.match(value):
        raise KBError(f"{field} must be 64 lowercase hexadecimal characters")
    return value


def require_tag_segment(value: str, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise KBError(f"{field} must be a non-empty string")
    if ":" in value or "/" in value or "%" in value or any(ord(c) < 32 for c in value):
        raise KBError(f"{field} contains an unsafe ID segment")
    return value


@dataclass(frozen=True)
class VersionAxes:
    """Independent FKB version axes (design section 5)."""

    pack_version: str
    identity_ruleset_version: str
    schema_version: str
    layout_ruleset_version: str
    trust_policy_version: str

    def validate(self) -> "VersionAxes":
        for name in (
            "pack_version",
            "identity_ruleset_version",
            "schema_version",
            "layout_ruleset_version",
            "trust_policy_version",
        ):
            value = getattr(self, name)
            if not isinstance(value, str) or not SEMVERISH_RE.match(value):
                raise KBError(f"{name} must be a semantic version-like string")
        return self


def validate_target_context(context: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and canonicalize one complete target tuple."""

    if not isinstance(context, Mapping):
        raise KBError("target context must be an object")
    keys = set(context.keys())
    if keys != TARGET_KEYS:
        missing = sorted(TARGET_KEYS - keys)
        extra = sorted(keys - TARGET_KEYS)
        raise KBError(f"target context keys mismatch; missing={missing} extra={extra}")
    architecture = context["architecture"]
    os_name = context["os"]
    binary_format = context["binary_format"]
    endianness = context["endianness"]
    pointer_width = context["pointer_width"]
    data_model = context["data_model"]
    abi_ref = context["abi_ref"]
    if architecture not in ARCHITECTURES:
        raise KBError(f"unsupported architecture {architecture!r}")
    if not isinstance(os_name, str) or not re.match(r"^[a-z0-9][a-z0-9._-]*$", os_name):
        raise KBError("os must be a lowercase identifier")
    if binary_format not in BINARY_FORMATS:
        raise KBError(f"unsupported binary_format {binary_format!r}")
    if endianness not in ENDIANNESS:
        raise KBError(f"unsupported endianness {endianness!r}")
    if isinstance(pointer_width, bool) or pointer_width not in POINTER_WIDTHS:
        raise KBError(f"unsupported pointer_width {pointer_width!r}")
    if data_model not in DATA_MODELS:
        raise KBError(f"unsupported data_model {data_model!r}")
    if not isinstance(abi_ref, str) or not ABI_REF_RE.match(abi_ref):
        raise KBError("abi_ref must match abi:<id>")
    # Reject incoherent data model/pointer width pairs.
    if pointer_width == 64 and data_model == "ILP32":
        raise KBError("64-bit pointer width cannot use ILP32 data model")
    if pointer_width == 32 and data_model in ("LP64", "LLP64"):
        raise KBError("32-bit pointer width cannot use a 64-bit data model")
    return {
        "architecture": architecture,
        "os": os_name,
        "binary_format": binary_format,
        "endianness": endianness,
        "pointer_width": pointer_width,
        "data_model": data_model,
        "abi_ref": abi_ref,
    }


def canonical_target(context: Mapping[str, Any]) -> str:
    """Return the canonical JSON string used to compare target tuples."""

    return canonical_json(validate_target_context(context))


def validate_languages(languages: Any) -> list[str]:
    if not isinstance(languages, list) or not languages:
        raise KBError("languages must be a non-empty list")
    result: list[str] = []
    for language in languages:
        if language not in LANGUAGES and language != MULTI_LANGUAGE:
            raise KBError(f"unsupported language {language!r}")
        if language in result:
            continue
        result.append(language)
    return sorted(result)


def require_pack_allows_target(
    context: Mapping[str, Any], allowed: list[Mapping[str, Any]], pack_id: str
) -> None:
    """Reject a target tuple not enumerated by the language pack."""

    target = validate_target_context(context)
    allowed_set = {canonical_target(item) for item in allowed}
    if canonical_json(target) not in allowed_set:
        raise KBError(f"target context is not allowed by pack {pack_id}")
