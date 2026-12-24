#!/usr/bin/env python3
"""SemanticDB vocabulary, identifiers and fact hashing.

Used by tools/build_semanticdb.py. The validator (rust/fission-data) declares
the same closed vocabularies, fact identifiers and hashes, and rejects committed
outputs that differ from its own rebuild, so a change has to be made in both.
The normative model is docs/SEMANTIC_MODEL.md.

Everything here is declarative checking: conditions are inspected by shape and
never evaluated.
"""

from __future__ import annotations

import hashlib
import re

from typedb import canonical_json

SEMANTIC_FPK_KIND = 22
SCHEMA_VERSION = 1

CERTAINTIES = ("must", "may", "never", "unknown")
STATUSES = ("unverified", "reviewed", "tested", "proven", "conflicting")
ANALYSIS_USES = ("blocked", "hint", "scoped")

CATEGORIES = (
    "memory.allocation",
    "memory.copy",
    "memory.compare",
    "string.length",
    "string.compare",
    "string.transform",
    "math.arithmetic",
    "math.trigonometric",
    "collection.search",
    "collection.sort",
    "compression.encode",
    "compression.decode",
    "compression.configure",
    "compression.oneshot",
    "checksum.compute",
    "checksum.update",
    "checksum.combine",
    "resource.create",
    "resource.release",
    "resource.reset",
    "runtime.initialization",
    "runtime.cleanup",
    "control.termination",
    "control.nonlocal",
    "io.file.open",
    "io.file.close",
    "io.file.read",
    "io.file.write",
    "io.file.seek",
    "io.file.status",
    "library.version",
    "library.introspection",
    "error.reporting",
    "uncategorized",
)

PREDICATES = {
    "properties.pure": "none",
    "properties.deterministic": "none",
    "properties.returns_normally": "none",
    "properties.thread_safe": "none",
    "effects.memory_read": "target",
    "effects.memory_write": "target",
    "effects.allocation": "target",
    "effects.deallocation": "target",
    "effects.external_io": "none",
    "effects.global_state_write": "target",
    "memory.reads": "memory_access",
    "memory.writes": "memory_access",
    "return.kind": "return_kind",
    "return.nullable": "none",
    "return.ownership": "ownership",
    "return.range": "range",
    "return.status_values": "constants",
    "alias.returns_param": "param_ref",
    "alias.may_alias": "param_refs",
    "lifecycle.creates": "lifecycle",
    "lifecycle.releases": "lifecycle",
    "lifecycle.requires_live": "lifecycle",
    "contract.requires": "condition",
    "contract.ensures": "condition",
}

CORE_PREDICATES = (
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
)

RETURN_KINDS = ("status_code", "value", "pointer", "static_string", "void")
OWNERSHIPS = ("borrowed", "owned", "none")

RESOURCE_TAGS = {"zlib": ("zlib.z_stream_state", "zlib.gz_state")}
BUILD_CONDITIONS = {"zlib": ("zlib.z_solo", "zlib.dynamic_crc_table")}
NAMED_CONSTANTS = {
    "zlib": {
        "Z_OK": 0,
        "Z_STREAM_END": 1,
        "Z_NEED_DICT": 2,
        "Z_ERRNO": -1,
        "Z_STREAM_ERROR": -2,
        "Z_DATA_ERROR": -3,
        "Z_MEM_ERROR": -4,
        "Z_BUF_ERROR": -5,
        "Z_VERSION_ERROR": -6,
        "Z_NO_COMPRESSION": 0,
        "Z_BEST_SPEED": 1,
        "Z_BEST_COMPRESSION": 9,
        "Z_DEFAULT_COMPRESSION": -1,
        "Z_DEFLATED": 8,
        "Z_NULL": 0,
    }
}

CONDITION_OPS = ("eq", "ne", "lt", "le", "gt", "ge", "is_null", "not_null")
UNARY_OPS = ("is_null", "not_null")
ORDER_OPS = ("lt", "le", "gt", "ge")

FACT_KEYS_REQUIRED = (
    "predicate",
    "certainty",
    "value",
    "condition",
    "scope",
    "evidence",
    "author",
)
FACT_KEYS_DERIVED = ("verification", "analysis_use", "fact_sha256", "fact_id")
HASHED_FACT_KEYS = (
    "fact_id",
    "predicate",
    "certainty",
    "value",
    "condition",
    "scope",
    "evidence",
)

IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
TAG_RE = re.compile(r"^[a-z0-9_]+$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
PARAM_RE = re.compile(r"^param:([A-Za-z_][A-Za-z0-9_]*)$")
TARGET_RE = re.compile(
    r"^(?:param:([A-Za-z_][A-Za-z0-9_]*)(?:\.[A-Za-z_][A-Za-z0-9_]*)?|global|heap|return)$"
)
EXTENT_RE = re.compile(r"^(?:param:([A-Za-z_][A-Za-z0-9_]*)|bytes:[0-9]+|unknown)$")


def semantic_id(library: str, version: str, symbol: str) -> str:
    return f"semantic:{library}:{version}:{symbol}"


def _atoms(condition: dict) -> list[dict]:
    if "all_of" in condition:
        return list(condition["all_of"])
    if "any_of" in condition:
        return list(condition["any_of"])
    return [condition]


def atom_operand(atom: dict) -> str | None:
    if "param" in atom:
        return f"param:{atom['param']}"
    if "return" in atom:
        return "return"
    if "build_condition" in atom:
        return f"build:{atom['build_condition']}"
    return None


def condition_operands(condition: dict) -> list[str]:
    operands = {atom_operand(atom) for atom in _atoms(condition)}
    return sorted(operand for operand in operands if operand is not None)


def fact_target(fact: dict) -> str | None:
    value = fact.get("value")
    if value is None:
        return None
    kind = PREDICATES.get(fact.get("predicate"))
    if kind in ("target", "param_ref"):
        return value
    if kind == "memory_access":
        return value["target"]
    if kind == "param_refs":
        return "+".join(value)
    if kind == "lifecycle":
        return value["handle"]
    if kind == "condition":
        return "+".join(condition_operands(value))
    return None


def fact_key(fact: dict) -> str:
    target = fact_target(fact)
    if target is None:
        return fact["predicate"]
    return f"{fact['predicate']}/{target}"


def fact_id(semantic_id: str, fact: dict) -> str:
    result = f"{semantic_id}#{fact_key(fact)}"
    if fact.get("condition") is not None:
        result += f"@{fact['condition_tag']}"
    configuration = sorted((fact.get("scope") or {}).get("build_conditions") or [])
    if configuration:
        result += "~" + "+".join(configuration)
    return result


def fact_sha256(fact: dict) -> str:
    payload = {key: fact.get(key) for key in HASHED_FACT_KEYS}
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def line_range_sha256(data: bytes, start: int, end: int) -> str:
    lines = data.split(b"\n")
    if data.endswith(b"\n"):
        lines.pop()
    if not (1 <= start <= end <= len(lines)):
        raise ValueError(
            f"line range {start}-{end} outside 1-{len(lines)}"
        )
    selected = b"".join(line + b"\n" for line in lines[start - 1 : end])
    return hashlib.sha256(selected).hexdigest()


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _check_param(name: str, param_names: set[str] | None, where: str) -> list[str]:
    if param_names is not None and name not in param_names:
        return [f"{where}: unknown parameter {name!r}"]
    return []


def _check_target(value: object, param_names: set[str] | None, where: str) -> list[str]:
    if not isinstance(value, str):
        return [f"{where}: target must be a string"]
    match = TARGET_RE.match(value)
    if not match:
        return [f"{where}: invalid target {value!r}"]
    if match.group(1):
        return _check_param(match.group(1), param_names, where)
    return []


def _check_param_ref(value: object, param_names: set[str] | None, where: str) -> list[str]:
    if not isinstance(value, str):
        return [f"{where}: parameter reference must be a string"]
    match = PARAM_RE.match(value)
    if not match:
        return [f"{where}: invalid parameter reference {value!r}"]
    return _check_param(match.group(1), param_names, where)


def _check_atom(
    atom: object, param_names: set[str] | None, library: str, where: str
) -> list[str]:
    if not isinstance(atom, dict):
        return [f"{where}: condition atom must be a table"]
    if "build_condition" in atom:
        if set(atom) != {"build_condition"}:
            return [f"{where}: build_condition atom has extra keys"]
        if atom["build_condition"] not in BUILD_CONDITIONS.get(library, ()):
            return [f"{where}: unknown build condition {atom['build_condition']!r}"]
        return []
    errors: list[str] = []
    if "param" in atom:
        operand_keys = {"param"}
        if not isinstance(atom["param"], str) or not IDENT_RE.match(atom["param"]):
            errors.append(f"{where}: invalid parameter name {atom['param']!r}")
        else:
            errors.extend(_check_param(atom["param"], param_names, where))
    elif "return" in atom:
        operand_keys = {"return"}
        if atom["return"] != "value":
            errors.append(f"{where}: return operand must be 'value'")
    else:
        return [f"{where}: condition atom needs param, return or build_condition"]
    op = atom.get("op")
    if op not in CONDITION_OPS:
        return errors + [f"{where}: unknown operator {op!r}"]
    allowed = operand_keys | {"op"} | (set() if op in UNARY_OPS else {"value"})
    extra = set(atom) - allowed
    if extra:
        errors.append(f"{where}: unexpected condition keys {sorted(extra)}")
    if op in UNARY_OPS:
        return errors
    if "value" not in atom:
        return errors + [f"{where}: operator {op!r} needs a value"]
    literal = atom["value"]
    constants = NAMED_CONSTANTS.get(library, {})
    if _is_int(literal):
        return errors
    if isinstance(literal, str) and literal in constants:
        return errors
    return errors + [f"{where}: literal {literal!r} is not an integer or named constant"]


def check_condition(
    condition: object, param_names: set[str] | None, library: str, where: str = "condition"
) -> list[str]:
    if not isinstance(condition, dict):
        return [f"{where}: must be a table"]
    for group in ("all_of", "any_of"):
        if group in condition:
            if set(condition) != {group}:
                return [f"{where}: {group} has extra keys"]
            atoms = condition[group]
            if not isinstance(atoms, list) or not atoms:
                return [f"{where}: {group} must be a non-empty list"]
            errors: list[str] = []
            for index, atom in enumerate(atoms):
                if isinstance(atom, dict) and ({"all_of", "any_of"} & set(atom)):
                    errors.append(f"{where}: nested all_of/any_of is not supported")
                    continue
                errors.extend(_check_atom(atom, param_names, library, f"{where}[{index}]"))
            return errors
    return _check_atom(condition, param_names, library, where)


def _check_value(
    predicate: str, value: object, param_names: set[str] | None, library: str
) -> list[str]:
    kind = PREDICATES[predicate]
    where = f"{predicate} value"
    if value is None:
        if kind in ("none", "target"):
            return []
        return [f"{where}: required"]
    if kind == "none":
        return [f"{where}: must be null"]
    if kind == "target":
        return _check_target(value, param_names, where)
    if kind == "memory_access":
        if not isinstance(value, dict) or set(value) != {"target", "extent"}:
            return [f"{where}: must be {{target, extent}}"]
        errors = _check_target(value["target"], param_names, where)
        extent = value["extent"]
        match = EXTENT_RE.match(extent) if isinstance(extent, str) else None
        if not match:
            errors.append(f"{where}: invalid extent {extent!r}")
        elif match.group(1):
            errors.extend(_check_param(match.group(1), param_names, where))
        return errors
    if kind == "return_kind":
        return [] if value in RETURN_KINDS else [f"{where}: invalid {value!r}"]
    if kind == "ownership":
        return [] if value in OWNERSHIPS else [f"{where}: invalid {value!r}"]
    if kind == "range":
        if not isinstance(value, dict) or not value or set(value) - {"min", "max"}:
            return [f"{where}: must be {{min?, max?}} with at least one bound"]
        if not all(_is_int(bound) for bound in value.values()):
            return [f"{where}: bounds must be integers"]
        if "min" in value and "max" in value and value["min"] > value["max"]:
            return [f"{where}: min exceeds max"]
        return []
    if kind == "constants":
        constants = NAMED_CONSTANTS.get(library, {})
        if (
            not isinstance(value, list)
            or not value
            or value != sorted(set(value))
            or not all(isinstance(item, str) and item in constants for item in value)
        ):
            return [f"{where}: must be a sorted unique list of named constants"]
        return []
    if kind == "param_ref":
        return _check_param_ref(value, param_names, where)
    if kind == "param_refs":
        if not isinstance(value, list) or len(value) < 2 or value != sorted(set(value)):
            return [f"{where}: must be a sorted unique list of at least two parameters"]
        errors = []
        for item in value:
            errors.extend(_check_param_ref(item, param_names, where))
        return errors
    if kind == "lifecycle":
        if not isinstance(value, dict) or set(value) != {"resource", "handle"}:
            return [f"{where}: must be {{resource, handle}}"]
        errors = []
        if value["resource"] not in RESOURCE_TAGS.get(library, ()):
            errors.append(f"{where}: unknown resource {value['resource']!r}")
        if value["handle"] != "return":
            errors.extend(_check_param_ref(value["handle"], param_names, where))
        return errors
    if kind == "condition":
        return check_condition(value, param_names, library, where)
    raise AssertionError(f"unhandled value kind {kind}")


def _check_scope(scope: object, fact: dict, library: str, applicability: dict) -> list[str]:
    if not isinstance(scope, dict) or set(scope) != {"inputs", "platforms", "build_conditions"}:
        return ["scope: must be {inputs, platforms, build_conditions}"]
    errors: list[str] = []
    has_condition = fact.get("condition") is not None
    if scope["inputs"] not in ("all", "condition"):
        errors.append(f"scope: invalid inputs {scope['inputs']!r}")
    elif (scope["inputs"] == "condition") != has_condition:
        errors.append("scope: inputs must be 'condition' exactly when a condition is set")
    platforms = scope["platforms"]
    if not isinstance(platforms, list) or not platforms:
        errors.append("scope: platforms must be a non-empty list")
    else:
        outside = sorted(set(platforms) - set(applicability.get("platforms", [])))
        if outside:
            errors.append(f"scope: platforms {outside} outside record applicability")
    conditions = scope["build_conditions"]
    if not isinstance(conditions, list):
        errors.append("scope: build_conditions must be a list")
    else:
        unknown = sorted(set(conditions) - set(BUILD_CONDITIONS.get(library, ())))
        if unknown:
            errors.append(f"scope: unknown build conditions {unknown}")
    return errors


def _check_evidence(evidence: object) -> list[str]:
    if not isinstance(evidence, list):
        return ["evidence: must be a list"]
    errors: list[str] = []
    keys = {"kind", "source", "file", "line_start", "line_end", "sha256"}
    for index, item in enumerate(evidence):
        where = f"evidence[{index}]"
        if not isinstance(item, dict) or set(item) != keys:
            errors.append(f"{where}: must have exactly {sorted(keys)}")
            continue
        if item["kind"] not in ("source", "documentation"):
            errors.append(f"{where}: invalid kind {item['kind']!r}")
        if not isinstance(item["source"], str) or not item["source"]:
            errors.append(f"{where}: source must be non-empty")
        if not isinstance(item["file"], str) or not item["file"] or ".." in item["file"]:
            errors.append(f"{where}: invalid file {item['file']!r}")
        start, end = item["line_start"], item["line_end"]
        if not (_is_int(start) and _is_int(end) and 1 <= start <= end):
            errors.append(f"{where}: invalid line range {start}-{end}")
        if not isinstance(item["sha256"], str) or not SHA256_RE.match(item["sha256"]):
            errors.append(f"{where}: sha256 must be 64 lowercase hex digits")
    return errors


def check_fact(
    fact: dict, param_names: set[str] | None, library: str, applicability: dict
) -> list[str]:
    errors: list[str] = []
    derived = sorted(key for key in FACT_KEYS_DERIVED if key in fact)
    if derived:
        errors.append(f"derived fields must not be authored: {derived}")
    missing = [key for key in FACT_KEYS_REQUIRED if key not in fact]
    if missing:
        return errors + [f"missing fact fields {missing}"]
    allowed = set(FACT_KEYS_REQUIRED) | {"condition_tag"} | set(FACT_KEYS_DERIVED)
    extra = sorted(set(fact) - allowed)
    if extra:
        errors.append(f"unexpected fact fields {extra}")
    predicate = fact["predicate"]
    if predicate not in PREDICATES:
        return errors + [f"unknown predicate {predicate!r}"]
    certainty = fact["certainty"]
    if certainty not in CERTAINTIES:
        errors.append(f"invalid certainty {certainty!r}")
    if certainty == "unknown":
        if fact["value"] is not None:
            errors.append("unknown certainty must not carry a value")
    else:
        errors.extend(_check_value(predicate, fact["value"], param_names, library))
        if not fact["evidence"]:
            errors.append(f"evidence required for certainty {certainty!r}")
    condition = fact["condition"]
    if condition is not None:
        errors.extend(check_condition(condition, param_names, library))
        tag = fact.get("condition_tag")
        if not isinstance(tag, str) or not TAG_RE.match(tag):
            errors.append("condition_tag [a-z0-9_]+ required with a condition")
    elif "condition_tag" in fact:
        errors.append("condition_tag only allowed with a condition")
    errors.extend(_check_scope(fact["scope"], fact, library, applicability))
    errors.extend(_check_evidence(fact["evidence"]))
    author = fact["author"]
    if (
        not isinstance(author, dict)
        or set(author) != {"name", "kind"}
        or not isinstance(author["name"], str)
        or not author["name"]
        or author["kind"] not in ("human", "ai-assisted")
    ):
        errors.append("author must be {name, kind: human|ai-assisted}")
    return errors
