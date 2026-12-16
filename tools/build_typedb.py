#!/usr/bin/env python3
"""Build native TypeDB JSONL/FPK datasets from DWARF in pinned C objects.

Runs inside the pinned Linux x86_64 GCC container. For every [[type_build]]
entry in catalog/sources.toml it compiles the source archive with the exact
flags, reads DWARF type/prototype DIEs with readelf, renders source-level type
expressions and layout fields, and writes deterministic types.jsonl,
types.fpk (FPK kind 21) and types.stats.json.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from build_functiondb import (  # noqa: E402
    compile_library,
    load_toml,
    run_quiet,
    safe_extract,
    sha256_file,
)
from fpk_pack import pack_records  # noqa: E402
from typedb import TYPE_FPK_KIND, canonical_json, compute_hashes  # noqa: E402

DIE_RE = re.compile(r"^\s*<(\d+)><([0-9a-f]+)>:\s*(.*)$")
TAG_RE = re.compile(r"\((DW_TAG_[a-z_]+)\)")
ATTR_RE = re.compile(r"^\s*<[0-9a-f]+>\s+(DW_AT_[a-z_]+)\s*:\s*(.*)$")
REF_RE = re.compile(r"<0x([0-9a-f]+)>")


def parse_string(value: str) -> str:
    value = value.strip()
    if "): " in value:
        value = value.rsplit("): ", 1)[-1]
    return value.strip()


def parse_ref(value: str | None) -> int | None:
    if not value:
        return None
    match = REF_RE.search(value)
    if not match:
        return None
    return int(match.group(1), 16)


def parse_int(value: str | None) -> int | None:
    if value is None:
        return None
    token = value.strip().split()[0].strip(",")
    try:
        return int(token, 0)
    except ValueError:
        return None


def parse_dies(output: str) -> list[list[dict]]:
    """Parse readelf --debug-dump=info into independent CU DIE lists."""
    dies: list[dict] = []
    stack: list[int] = []
    for line in output.splitlines():
        match = DIE_RE.match(line)
        if match:
            depth = int(match.group(1))
            offset = int(match.group(2), 16)
            tag_match = TAG_RE.search(match.group(3))
            if not tag_match:
                continue
            tag = tag_match.group(1)
            die = {
                "depth": depth,
                "offset": offset,
                "tag": tag,
                "attrs": {},
                "children": [],
            }
            index = len(dies)
            dies.append(die)
            if depth > 0 and depth - 1 < len(stack):
                parent = stack[depth - 1]
                dies[parent]["children"].append(index)
            stack = stack[:depth]
            stack.append(index)
            continue
        attr_match = ATTR_RE.match(line)
        if attr_match and dies:
            dies[-1]["attrs"][attr_match.group(1)] = attr_match.group(2).strip()
    groups: list[list[int]] = []
    current: list[int] = []
    for index, die in enumerate(dies):
        if die["depth"] == 0 and current:
            groups.append(current)
            current = []
        current.append(index)
    if current:
        groups.append(current)
    return [[dies[index] for index in group] for group in groups]


def parse_file_table(object_path: Path) -> dict[int, str]:
    output = run_quiet(
        ["readelf", "--debug-dump=rawline", str(object_path)],
        cwd=object_path.parent,
    )
    files: dict[int, str] = {}
    in_table = False
    for line in output.splitlines():
        if "The File Name Table" in line:
            in_table = True
            continue
        if in_table:
            if not line.strip():
                in_table = False
                continue
            match = re.match(r"^\s*(\d+)\s+\d+\s+(?:.*?\): )?(.*)$", line)
            if match and line.strip().split()[0].isdigit():
                files[int(match.group(1))] = Path(match.group(2).strip()).name
    return files


class TypeContext:
    def __init__(
        self,
        dies: list[dict],
        files: dict[int, str],
        library_files: set[str],
        function_ids_by_symbol: dict[str, list[str]],
        pointer_bytes: int,
    ) -> None:
        self.dies = dies
        self.by_offset = {die["offset"]: die for die in dies}
        self.files = files
        self.library_files = library_files
        self.function_ids_by_symbol = function_ids_by_symbol
        self.pointer_bytes = pointer_bytes
        self.unresolved: set[int] = set()
        self.complete_by_name: dict[tuple[str, str], dict] = {}
        for die in dies:
            if die["tag"] not in (
                "DW_TAG_structure_type",
                "DW_TAG_union_type",
                "DW_TAG_enumeration_type",
            ):
                continue
            name = parse_string(die["attrs"].get("DW_AT_name", ""))
            if name and parse_int(die["attrs"].get("DW_AT_byte_size")) is not None:
                self.complete_by_name[(die["tag"], name)] = die

    def _definition(self, die: dict) -> dict:
        if die["tag"] in (
            "DW_TAG_structure_type",
            "DW_TAG_union_type",
            "DW_TAG_enumeration_type",
        ) and parse_int(die["attrs"].get("DW_AT_byte_size")) is None:
            name = parse_string(die["attrs"].get("DW_AT_name", ""))
            return self.complete_by_name.get((die["tag"], name), die)
        return die

    def _die(self, ref: int | None) -> dict | None:
        if ref is None:
            return None
        die = self.by_offset.get(ref)
        if die is None:
            self.unresolved.add(ref)
        return die

    def display(self, ref: int | None, seen: frozenset[int] = frozenset()) -> str:
        die = self._die(ref)
        if die is None:
            return "void"
        if die["offset"] in seen:
            return parse_string(die["attrs"].get("DW_AT_name", "")) or "void"
        tag = die["tag"]
        name = parse_string(die["attrs"].get("DW_AT_name", ""))
        if tag == "DW_TAG_base_type":
            return name or "int"
        if tag == "DW_TAG_typedef":
            return name or self.display(parse_ref(die["attrs"].get("DW_AT_type")), seen | {die["offset"]})
        if tag == "DW_TAG_structure_type":
            return f"struct {name}" if name else "struct <anonymous>"
        if tag == "DW_TAG_union_type":
            return f"union {name}" if name else "union <anonymous>"
        if tag == "DW_TAG_enumeration_type":
            return f"enum {name}" if name else "enum <anonymous>"
        if tag == "DW_TAG_pointer_type":
            target_ref = parse_ref(die["attrs"].get("DW_AT_type"))
            target_die = self._die(target_ref)
            if target_die is not None and target_die["tag"] == "DW_TAG_subroutine_type":
                return self._render_subroutine(target_die, seen | {die["offset"]})
            inner = self.display(target_ref, seen | {die["offset"]})
            return f"{inner}*"
        if tag in ("DW_TAG_const_type", "DW_TAG_volatile_type", "DW_TAG_restrict_type", "DW_TAG_atomic_type"):
            prefix = {
                "DW_TAG_const_type": "const",
                "DW_TAG_volatile_type": "volatile",
                "DW_TAG_restrict_type": "restrict",
                "DW_TAG_atomic_type": "_Atomic",
            }[tag]
            inner = self.display(parse_ref(die["attrs"].get("DW_AT_type")), seen | {die["offset"]})
            return f"{prefix} {inner}"
        if tag == "DW_TAG_array_type":
            elem = self.display(parse_ref(die["attrs"].get("DW_AT_type")), seen | {die["offset"]})
            dims = []
            for child in self._die_children.get(die["offset"], []):
                if child["tag"] == "DW_TAG_subrange_type":
                    upper = parse_int(child["attrs"].get("DW_AT_upper_bound"))
                    dims.append(str(upper + 1) if upper is not None else "")
            suffix = "".join(f"[{dim}]" for dim in dims)
            return f"{elem}{suffix}"
        if tag == "DW_TAG_subroutine_type":
            return self._render_subroutine(die, seen | {die["offset"]})
        if tag == "DW_TAG_unspecified_type":
            return name or "void"
        if tag == "DW_TAG_structure_type" or tag == "DW_TAG_class_type":
            return name or "struct <anonymous>"
        return name or tag.removeprefix("DW_TAG_")

    def _render_subroutine(self, die: dict, seen: frozenset[int]) -> str:
        return_type = self.display(parse_ref(die["attrs"].get("DW_AT_type")), seen)
        params = self.parameters(die, seen)
        return f"{return_type} (*)({', '.join(p['type'] for p in params) or 'void'})"

    def canonical(self, ref: int | None, seen: frozenset[int] = frozenset()) -> str:
        die = self._die(ref)
        if die is None:
            return "void"
        if die["offset"] in seen:
            return "recursive"
        tag = die["tag"]
        attrs = die["attrs"]
        if tag == "DW_TAG_base_type":
            encoding = parse_int(attrs.get("DW_AT_encoding"))
            size = parse_int(attrs.get("DW_AT_byte_size")) or 0
            bits = size * 8
            if encoding == 2:
                return "bool"
            if encoding in (4, 3, 9, 15):
                return f"f{bits}"
            if encoding in (5, 6):
                return f"i{bits}"
            if encoding in (7, 8):
                return f"u{bits}"
            name = parse_string(attrs.get("DW_AT_name", ""))
            return f"base:{name}:{bits}"
        if tag == "DW_TAG_typedef":
            return self.canonical(parse_ref(attrs.get("DW_AT_type")), seen | {die["offset"]})
        if tag == "DW_TAG_pointer_type":
            target_ref = parse_ref(attrs.get("DW_AT_type"))
            target_die = self._die(target_ref)
            if target_die is not None and target_die["tag"] == "DW_TAG_subroutine_type":
                return self.canonical_subroutine(target_die, seen | {die["offset"]})
            return f"ptr({self.canonical(target_ref, seen | {die['offset']})})"
        if tag in ("DW_TAG_const_type", "DW_TAG_volatile_type", "DW_TAG_restrict_type", "DW_TAG_atomic_type"):
            prefix = {
                "DW_TAG_const_type": "const",
                "DW_TAG_volatile_type": "volatile",
                "DW_TAG_restrict_type": "restrict",
                "DW_TAG_atomic_type": "atomic",
            }[tag]
            inner = self.canonical(parse_ref(attrs.get("DW_AT_type")), seen | {die["offset"]})
            return f"{prefix}({inner})"
        if tag == "DW_TAG_array_type":
            elem = self.canonical(parse_ref(attrs.get("DW_AT_type")), seen | {die["offset"]})
            dims = []
            for child in self._die_children.get(die["offset"], []):
                if child["tag"] == "DW_TAG_subrange_type":
                    upper = parse_int(child["attrs"].get("DW_AT_upper_bound"))
                    dims.append(str(upper + 1) if upper is not None else "?")
            return f"array({','.join(dims)};{elem})"
        if tag == "DW_TAG_subroutine_type":
            return self.canonical_subroutine(die, seen | {die["offset"]})
        if tag == "DW_TAG_structure_type":
            name = parse_string(attrs.get("DW_AT_name", ""))
            return f"struct:{name}" if name else "struct:<anonymous>"
        if tag == "DW_TAG_union_type":
            name = parse_string(attrs.get("DW_AT_name", ""))
            return f"union:{name}" if name else "union:<anonymous>"
        if tag == "DW_TAG_enumeration_type":
            name = parse_string(attrs.get("DW_AT_name", ""))
            return f"enum:{name}" if name else "enum:<anonymous>"
        if tag == "DW_TAG_unspecified_type":
            return "void"
        return f"raw:{self.display(ref, seen)}"

    def canonical_subroutine(self, die: dict, seen: frozenset[int]) -> str:
        return_type = self.canonical(parse_ref(die["attrs"].get("DW_AT_type")), seen)
        params = self.parameters(die, seen)
        variadic = any(
            child["tag"] == "DW_TAG_unspecified_parameters"
            for child in self._die_children.get(die["offset"], [])
        )
        types = ",".join(item["canonical_type"] for item in params)
        return f"fn({return_type};{types}{';...' if variadic else ''})"

    def parameters(self, die: dict, seen: frozenset[int]) -> list[dict]:
        params = []
        for child in self._die_children.get(die["offset"], []):
            if child["tag"] == "DW_TAG_formal_parameter":
                name = parse_string(child["attrs"].get("DW_AT_name", ""))
                ref = parse_ref(child["attrs"].get("DW_AT_type"))
                params.append(
                    {
                        "name": name,
                        "type": self.display(ref, seen),
                        "canonical_type": self.canonical(ref, seen),
                    }
                )
        return params

    def alignment_source(self, ref: int | None, seen: frozenset[int] = frozenset()) -> str:
        die = self._die(ref)
        if die is None:
            return "inferred"
        if "DW_AT_alignment" in die["attrs"]:
            return "dwarf"
        if die["offset"] in seen:
            return "inferred"
        if die["tag"] in (
            "DW_TAG_typedef",
            "DW_TAG_const_type",
            "DW_TAG_volatile_type",
            "DW_TAG_restrict_type",
            "DW_TAG_atomic_type",
        ):
            return self.alignment_source(
                parse_ref(die["attrs"].get("DW_AT_type")), seen | {die["offset"]}
            )
        return "inferred"

    def type_size(self, ref: int | None, seen: frozenset[int] = frozenset()) -> int | None:
        die = self._die(ref)
        if die is None:
            return None
        if die["offset"] in seen:
            return None
        bare = parse_int(die["attrs"].get("DW_AT_byte_size"))
        tag = die["tag"]
        if tag in ("DW_TAG_structure_type", "DW_TAG_union_type", "DW_TAG_enumeration_type"):
            definition = self._definition(die)
            if definition["offset"] != die["offset"]:
                return self.type_size(definition["offset"], seen | {die["offset"]})
            return bare
        if tag == "DW_TAG_base_type":
            return bare
        if tag == "DW_TAG_typedef":
            return bare if bare is not None else self.type_size(parse_ref(die["attrs"].get("DW_AT_type")), seen | {die["offset"]})
        if tag == "DW_TAG_pointer_type":
            return self.pointer_bytes
        if tag in ("DW_TAG_const_type", "DW_TAG_volatile_type", "DW_TAG_restrict_type", "DW_TAG_atomic_type"):
            return self.type_size(parse_ref(die["attrs"].get("DW_AT_type")), seen | {die["offset"]})
        if tag == "DW_TAG_array_type":
            elem = self.type_size(parse_ref(die["attrs"].get("DW_AT_type")), seen | {die["offset"]})
            if elem is None:
                return None
            total = elem
            dims = 0
            for child in self._die_children.get(die["offset"], []):
                if child["tag"] == "DW_TAG_subrange_type":
                    upper = parse_int(child["attrs"].get("DW_AT_upper_bound"))
                    if upper is None:
                        return 0
                    total *= upper + 1
                    dims += 1
            return total if dims else elem
        return None

    def type_alignment(self, ref: int | None, seen: frozenset[int] = frozenset()) -> int | None:
        die = self._die(ref)
        if die is None:
            return None
        if die["offset"] in seen:
            return None
        explicit = parse_int(die["attrs"].get("DW_AT_alignment"))
        if explicit is not None:
            return explicit
        tag = die["tag"]
        if tag in ("DW_TAG_structure_type", "DW_TAG_union_type"):
            definition = self._definition(die)
            if definition["offset"] != die["offset"]:
                return self.type_alignment(definition["offset"], seen | {die["offset"]})
        if tag == "DW_TAG_base_type":
            return parse_int(die["attrs"].get("DW_AT_byte_size"))
        if tag == "DW_TAG_pointer_type":
            return self.pointer_bytes
        if tag in ("DW_TAG_enumeration_type",):
            size = parse_int(die["attrs"].get("DW_AT_byte_size"))
            return size
        if tag in ("DW_TAG_typedef", "DW_TAG_const_type", "DW_TAG_volatile_type", "DW_TAG_restrict_type", "DW_TAG_atomic_type"):
            return self.type_alignment(parse_ref(die["attrs"].get("DW_AT_type")), seen | {die["offset"]})
        if tag == "DW_TAG_array_type":
            return self.type_alignment(parse_ref(die["attrs"].get("DW_AT_type")), seen | {die["offset"]})
        if tag in ("DW_TAG_structure_type", "DW_TAG_union_type"):
            alignments = []
            for child in self._die_children.get(die["offset"], []):
                if child["tag"] == "DW_TAG_member":
                    member_type = parse_ref(child["attrs"].get("DW_AT_type"))
                    member_align = self.type_alignment(member_type, seen | {die["offset"]})
                    if member_align:
                        alignments.append(member_align)
            return max(alignments) if alignments else 1
        return None


def _attach_children(dies: list[dict]) -> None:
    stack: list[dict] = []
    for die in dies:
        die["_children_list"] = []
        depth = die["depth"]
        if depth > 0 and depth - 1 < len(stack):
            stack[depth - 1]["_children_list"].append(die)
        stack = stack[:depth]
        stack.append(die)


def _type_id(library: str, version: str, platform: str, kind: str, name: str) -> str:
    return f"type:{library}:{version}:{platform}:{kind}:{name}"


def _decl_source(ctx: TypeContext, die: dict) -> tuple[str, int] | None:
    index = parse_int(die["attrs"].get("DW_AT_decl_file"))
    line = parse_int(die["attrs"].get("DW_AT_decl_line"))
    if index is None or line is None:
        return None
    file_name = ctx.files.get(index)
    if file_name is None:
        return None
    return file_name, line


def extract_typedb_from_object(
    object_path: Path,
    object_name: str,
    spec: dict,
    library_files: set[str],
    function_ids_by_symbol: dict[str, list[str]],
) -> tuple[list[dict], dict]:
    info = run_quiet(
        ["readelf", "--debug-dump=info", str(object_path)],
        cwd=object_path.parent,
    )
    files = parse_file_table(object_path)
    groups = parse_dies(info)
    records: list[dict] = []
    stats = {
        "objects_scanned": 1,
        "named_types_total": 0,
        "named_types_emitted": 0,
        "skipped_anonymous": 0,
        "skipped_external_file": 0,
        "skipped_missing_source": 0,
        "skipped_forward_declaration": 0,
        "skipped_non_library_subprogram": 0,
        "unresolved_type_refs": 0,
    }
    for dies in groups:
        _attach_children(dies)
        ctx = TypeContext(
            dies,
            files,
            library_files,
            function_ids_by_symbol,
            pointer_bytes=8 if spec["platform"] == "linux-x86_64" else 4,
        )
        ctx._die_children = {die["offset"]: die.pop("_children_list", []) for die in dies}
        for die in dies:
            tag = die["tag"]
            attrs = die["attrs"]
            if tag in ("DW_TAG_structure_type", "DW_TAG_union_type", "DW_TAG_enumeration_type"):
                name = parse_string(attrs.get("DW_AT_name", ""))
                if not name:
                    stats["skipped_anonymous"] += 1
                    continue
                stats["named_types_total"] += 1
                source = _decl_source(ctx, die)
                if source is None:
                    stats["skipped_missing_source"] += 1
                    continue
                if source[0] not in library_files:
                    stats["skipped_external_file"] += 1
                    continue
                size = ctx.type_size(die["offset"])
                if size is None:
                    stats["skipped_forward_declaration"] += 1
                    continue
                kind = {
                    "DW_TAG_structure_type": "struct",
                    "DW_TAG_union_type": "union",
                    "DW_TAG_enumeration_type": "enum",
                }[tag]
                fields = []
                enumerators = []
                if kind == "enum":
                    for child in ctx._die_children.get(die["offset"], []):
                        if child["tag"] == "DW_TAG_enumerator":
                            ename = parse_string(child["attrs"].get("DW_AT_name", ""))
                            value = parse_int(child["attrs"].get("DW_AT_const_value"))
                            if ename and value is not None:
                                enumerators.append({"name": ename, "value": value})
                    enumerators.sort(key=lambda item: (item["value"], item["name"]))
                else:
                    for child in ctx._die_children.get(die["offset"], []):
                        if child["tag"] != "DW_TAG_member":
                            continue
                        member_name = parse_string(child["attrs"].get("DW_AT_name", ""))
                        member_ref = parse_ref(child["attrs"].get("DW_AT_type"))
                        member_type = ctx.display(member_ref)
                        member_size = ctx.type_size(member_ref) or 0
                        offset = parse_int(child["attrs"].get("DW_AT_data_member_location"))
                        if offset is None:
                            bit_offset_attr = parse_int(child["attrs"].get("DW_AT_data_bit_offset"))
                            offset = (bit_offset_attr // 8) if bit_offset_attr is not None else 0
                        field = {
                            "name": member_name,
                            "type": member_type,
                            "canonical_type": ctx.canonical(member_ref),
                            "offset": offset,
                            "size": member_size,
                        }
                        bit_size = parse_int(child["attrs"].get("DW_AT_bit_size"))
                        if bit_size is not None:
                            field["bit_size"] = bit_size
                            bit_offset = parse_int(child["attrs"].get("DW_AT_data_bit_offset"))
                            if bit_offset is not None:
                                field["bit_offset"] = bit_offset
                        fields.append(field)
                alignment = ctx.type_alignment(die["offset"]) or 1
                alignment_source = ctx.alignment_source(die["offset"])
                type_id = _type_id(
                    spec["library"], spec["library_version"], spec["platform"], kind, name
                )
                record = {
                    "schema_version": 1,
                    "dataset": spec["id"],
                    "type_id": type_id,
                    "library": {
                        "name": spec["library"],
                        "version": spec["library_version"],
                        "license": spec["license"],
                    },
                    "target": {
                        "architecture": "x86_64",
                        "os": "linux",
                        "abi": "sysv",
                        "endianness": "little",
                        "pointer_bits": 64,
                    },
                    "build": {
                        "compiler": spec["compiler"],
                        "compiler_version": spec["compiler_version"],
                        "optimization": spec["optimization"],
                        "flags": list(spec["flags"]),
                    },
                    "kind": kind,
                    "qualified_name": name,
                    "layout": {
                        "size": size,
                        "alignment": alignment,
                        "alignment_source": alignment_source,
                    },
                    "fields": fields,
                    "enumerators": enumerators,
                    "underlying_type": None,
                    "underlying_type_canonical": None,
                    "return_type": None,
                    "return_type_canonical": None,
                    "parameters": [],
                    "variadic": False,
                    "associated_function_ids": [],
                    "objects": [object_name],
                    "source": {"file": source[0], "line": source[1]},
                }
                record["structural_sha256"], record["layout_sha256"] = compute_hashes(record)
                records.append(record)
                stats["named_types_emitted"] += 1
                stats["unresolved_type_refs"] += len(ctx.unresolved)
                ctx.unresolved.clear()
            elif tag == "DW_TAG_typedef":
                name = parse_string(attrs.get("DW_AT_name", ""))
                if not name:
                    stats["skipped_anonymous"] += 1
                    continue
                stats["named_types_total"] += 1
                source = _decl_source(ctx, die)
                if source is None:
                    stats["skipped_missing_source"] += 1
                    continue
                if source[0] not in library_files:
                    stats["skipped_external_file"] += 1
                    continue
                target_ref = parse_ref(attrs.get("DW_AT_type"))
                underlying = ctx.display(target_ref)
                underlying_canonical = ctx.canonical(target_ref)
                size = ctx.type_size(target_ref) or 0
                alignment = ctx.type_alignment(target_ref) or 1
                alignment_source = ctx.alignment_source(target_ref)
                enumerators = []
                target_die = ctx._die(target_ref)
                if (
                    target_die is not None
                    and target_die["tag"] == "DW_TAG_enumeration_type"
                    and not parse_string(target_die["attrs"].get("DW_AT_name", ""))
                ):
                    for child in ctx._die_children.get(target_die["offset"], []):
                        if child["tag"] == "DW_TAG_enumerator":
                            ename = parse_string(child["attrs"].get("DW_AT_name", ""))
                            value = parse_int(child["attrs"].get("DW_AT_const_value"))
                            if ename and value is not None:
                                enumerators.append({"name": ename, "value": value})
                    enumerators.sort(key=lambda item: (item["value"], item["name"]))
                type_id = _type_id(
                    spec["library"], spec["library_version"], spec["platform"], "typedef", name
                )
                record = {
                    "schema_version": 1,
                    "dataset": spec["id"],
                    "type_id": type_id,
                    "library": {
                        "name": spec["library"],
                        "version": spec["library_version"],
                        "license": spec["license"],
                    },
                    "target": {
                        "architecture": "x86_64",
                        "os": "linux",
                        "abi": "sysv",
                        "endianness": "little",
                        "pointer_bits": 64,
                    },
                    "build": {
                        "compiler": spec["compiler"],
                        "compiler_version": spec["compiler_version"],
                        "optimization": spec["optimization"],
                        "flags": list(spec["flags"]),
                    },
                    "kind": "typedef",
                    "qualified_name": name,
                    "layout": {
                        "size": size,
                        "alignment": alignment,
                        "alignment_source": alignment_source,
                    },
                    "fields": [],
                    "enumerators": enumerators,
                    "underlying_type": underlying,
                    "underlying_type_canonical": underlying_canonical,
                    "return_type": None,
                    "return_type_canonical": None,
                    "parameters": [],
                    "variadic": False,
                    "associated_function_ids": [],
                    "objects": [object_name],
                    "source": {"file": source[0], "line": source[1]},
                }
                record["structural_sha256"], record["layout_sha256"] = compute_hashes(record)
                records.append(record)
                stats["named_types_emitted"] += 1
                stats["unresolved_type_refs"] += len(ctx.unresolved)
                ctx.unresolved.clear()
        # Prototypes are keyed by symbol and only emitted for library functions
        # present in FunctionDB.
        for die in dies:
            if die["tag"] != "DW_TAG_subprogram":
                continue
            if "DW_AT_declaration" in die["attrs"]:
                # Header declarations repeat across every object and omit
                # parameter names; the defining object carries the full
                # prototype.
                continue
            name = parse_string(die["attrs"].get("DW_AT_name", ""))
            if not name:
                continue
            if name not in function_ids_by_symbol:
                stats["skipped_non_library_subprogram"] += 1
                continue
            source = _decl_source(ctx, die)
            if source is None:
                stats["skipped_missing_source"] += 1
                continue
            if source[0] not in library_files:
                stats["skipped_external_file"] += 1
                continue
            return_ref = parse_ref(die["attrs"].get("DW_AT_type"))
            return_type = ctx.display(return_ref)
            return_type_canonical = ctx.canonical(return_ref)
            parameters = ctx.parameters(die, frozenset())
            variadic = any(
                child["tag"] == "DW_TAG_unspecified_parameters"
                for child in ctx._die_children.get(die["offset"], [])
            )
            type_id = _type_id(
                spec["library"], spec["library_version"], spec["platform"], "prototype", name
            )
            record = {
                "schema_version": 1,
                "dataset": spec["id"],
                "type_id": type_id,
                "library": {
                    "name": spec["library"],
                    "version": spec["library_version"],
                    "license": spec["license"],
                },
                "target": {
                    "architecture": "x86_64",
                    "os": "linux",
                    "abi": "sysv",
                    "endianness": "little",
                    "pointer_bits": 64,
                },
                "build": {
                    "compiler": spec["compiler"],
                    "compiler_version": spec["compiler_version"],
                    "optimization": spec["optimization"],
                    "flags": list(spec["flags"]),
                },
                "kind": "prototype",
                "qualified_name": name,
                "layout": {"size": 0, "alignment": 0, "alignment_source": "none"},
                "fields": [],
                "enumerators": [],
                "underlying_type": None,
                "underlying_type_canonical": None,
                "return_type": return_type,
                "return_type_canonical": return_type_canonical,
                "parameters": parameters,
                "variadic": variadic,
                "associated_function_ids": sorted(function_ids_by_symbol[name]),
                "objects": [object_name],
                "source": {"file": source[0], "line": source[1]},
            }
            record["structural_sha256"], record["layout_sha256"] = compute_hashes(record)
            records.append(record)
    return records, stats


def merge_records(records: list[dict]) -> tuple[list[dict], int]:
    merged: dict[str, dict] = {}
    duplicates = 0
    for record in records:
        type_id = record["type_id"]
        if type_id not in merged:
            merged[type_id] = record
            continue
        existing = merged[type_id]
        if existing["structural_sha256"] != record["structural_sha256"]:
            raise ValueError(
                f"conflicting definitions for {type_id} in "
                f"{existing['objects']} vs {record['objects']}"
            )
        same_layout = existing["layout_sha256"] == record["layout_sha256"]
        existing_size = existing["layout"]["size"]
        new_size = record["layout"]["size"]
        if not same_layout and existing_size > 0 and new_size > 0:
            raise ValueError(
                f"conflicting layout for {type_id} in "
                f"{existing['objects']} vs {record['objects']}"
            )
        duplicates += 1
        combined_objects = set(existing["objects"]) | set(record["objects"])
        combined_functions = set(existing["associated_function_ids"]) | set(
            record["associated_function_ids"]
        )
        if not same_layout and existing_size == 0 and new_size > 0:
            merged[type_id] = dict(record)
            existing = merged[type_id]
        existing["objects"] = sorted(combined_objects)
        existing["associated_function_ids"] = sorted(combined_functions)
    return [merged[key] for key in sorted(merged)], duplicates


def build_variant(
    root: Path,
    out_root: Path,
    inputs: Path,
    spec: dict,
    source: dict,
    provenance: dict,
) -> None:
    archive_name = source["archive_url"].rsplit("/", 1)[-1]
    archive_path = inputs / archive_name
    if not archive_path.is_file():
        raise FileNotFoundError(
            f"missing {archive_path}; run tools/fetch_sources.py first"
        )
    if archive_path.stat().st_size != source["archive_bytes"] or sha256_file(
        archive_path
    ) != source["archive_sha256"]:
        raise RuntimeError(f"{archive_path}: does not match pinned archive digest")

    source_root = safe_extract(archive_path, source["archive_root"])
    compile_library(source_root, list(spec["flags"]), spec)
    library_files = {
        path.name
        for path in source_root.iterdir()
        if path.is_file() and path.suffix in (".c", ".h")
    }

    function_dataset = spec["function_dataset"]
    function_jsonl = (
        out_root
        / "databases"
        / "functions"
        / function_dataset.removeprefix("functions/")
        / "functions.jsonl"
    )
    if not function_jsonl.is_file():
        raise FileNotFoundError(
            f"missing FunctionDB JSONL {function_jsonl}; build FunctionDB first"
        )
    function_ids_by_symbol: dict[str, list[str]] = {}
    for line in function_jsonl.read_text(encoding="utf-8").splitlines():
        record = json.loads(line)
        function_ids_by_symbol.setdefault(record["symbol"], []).append(
            record["function_id"]
        )

    object_names = sorted(run_quiet(["ar", "t", "libz.a"], cwd=source_root).split())
    all_records: list[dict] = []
    per_object_stats: list[dict] = []
    for object_name in object_names:
        records, stats = extract_typedb_from_object(
            source_root / object_name,
            object_name,
            {**spec, "license": provenance["license"]},
            library_files,
            function_ids_by_symbol,
        )
        all_records.extend(records)
        per_object_stats.append(
            {"object": object_name, **{k: v for k, v in stats.items() if k != "objects_scanned"}}
        )
    records, duplicates = merge_records(all_records)

    jsonl_lines = [canonical_json(record) for record in records]
    jsonl_data = ("\n".join(jsonl_lines) + "\n").encode("utf-8") if jsonl_lines else b""
    jsonl_path = out_root / spec["jsonl"]
    jsonl_path.parent.mkdir(parents=True, exist_ok=True)
    jsonl_path.write_bytes(jsonl_data)
    fpk_records = [
        f"{record['type_id']}|{line}" for record, line in zip(records, jsonl_lines)
    ]
    fpk_path = out_root / spec["fpk"]
    fpk_path.write_bytes(pack_records(fpk_records, TYPE_FPK_KIND))

    by_kind = Counter(record["kind"] for record in records)
    stats = {
        "schema_version": 1,
        "dataset": spec["id"],
        "objects_total": len(object_names),
        "types_emitted": len(records),
        "duplicates_merged": duplicates,
        "by_kind": {kind: by_kind.get(kind, 0) for kind in sorted(by_kind)},
        "skipped_anonymous": sum(item["skipped_anonymous"] for item in per_object_stats),
        "skipped_external_file": sum(
            item["skipped_external_file"] for item in per_object_stats
        ),
        "skipped_missing_source": sum(
            item["skipped_missing_source"] for item in per_object_stats
        ),
        "skipped_forward_declaration": sum(
            item["skipped_forward_declaration"] for item in per_object_stats
        ),
        "skipped_non_library_subprogram": sum(
            item["skipped_non_library_subprogram"] for item in per_object_stats
        ),
        "unresolved_type_refs": sum(
            item["unresolved_type_refs"] for item in per_object_stats
        ),
        "by_object": sorted(per_object_stats, key=lambda item: item["object"]),
    }
    stats_path = jsonl_path.with_name("types.stats.json")
    stats_path.write_bytes(
        (json.dumps(stats, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode(
            "utf-8"
        )
    )
    print(
        f"{spec['id']}: {len(records)} types, "
        f"jsonl={len(jsonl_data)} bytes, fpk={fpk_path.stat().st_size} bytes, "
        f"merged_duplicates={duplicates}"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="repository root (default: parent of tools/)",
    )
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--out-root", type=Path, default=None)
    args = parser.parse_args()
    root = args.root.resolve()
    out_root = args.out_root.resolve() if args.out_root else root
    inputs = args.inputs.resolve()

    sources_doc = load_toml(root / "catalog" / "sources.toml")
    provenance_doc = load_toml(root / "catalog" / "provenance.toml")
    provenance_by_id = {
        record["id"]: record for record in provenance_doc["provenance"]
    }
    source_by_id = {source["id"]: source for source in sources_doc["source"]}
    builds = sources_doc.get("type_build", [])
    if not builds:
        print("no [[type_build]] entries in catalog/sources.toml")
        return 0
    for spec in builds:
        source = source_by_id[spec["source"]]
        provenance = provenance_by_id[spec["source"]]
        build_variant(root, out_root, inputs, spec, source, provenance)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
