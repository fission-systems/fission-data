#!/usr/bin/env python3
"""Measure how much FKB knowledge two versions of one C library could share.

Compares native FunctionDB/TypeDB JSONL datasets, extracted source trees and
SemanticDB annotations of an OLD and a NEW library version built with the same
toolchain and flags, and reports per-domain overlap under:

1. the current identity scheme (library version embedded in every canonical
   ID, as derived by tools/build_zlib_v2.py), and
2. a hypothetical version-free identity (the same canonical key preimages
   without the library/version component).

The input datasets are not part of the repository catalog: build them out of
tree with the pinned extractors (see docs/ZLIB_VERSION_OVERLAP.md), then run:

  python3 tools/measure_version_overlap.py \\
      --catalog SCRATCH/root/catalog/sources.toml --data-root SCRATCH/out \\
      --library zlib --old 1.2.13 --new 1.3.1 \\
      --variant linux-x86_64-gcc-13.3.0 \\
      --old-source SCRATCH/src-1.2.13/zlib-1.2.13 \\
      --new-source SCRATCH/src-1.3.1/zlib-1.3.1 \\
      --annotations source/semantics/annotations/zlib/1.3.1 \\
      --generation datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0 \\
      --json SCRATCH/overlap.json

Output is deterministic: the same inputs give byte-identical JSON.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tomllib
from collections import Counter
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))

from kb_common import canonical_json, jcs_sha256  # noqa: E402
from kb_identity import (  # noqa: E402
    build_id,
    compiler_id,
    fndef_id,
    fnimpl_id,
    fninst_id,
    symbol_id,
    typedef_id,
    typelayout_id,
)
from semanticdb import line_range_sha256  # noqa: E402

LANGUAGE = "c"
# Rulesets and target context used by tools/build_zlib_v2.py; kept in sync by
# the --generation self-check, which re-derives the committed entity IDs.
IDENTITY_RULESET = "1.1.0"
LAYOUT_RULESET = "1.0.0"
TARGET = {
    "architecture": "x86_64",
    "os": "linux",
    "binary_format": "elf",
    "endianness": "little",
    "pointer_width": 64,
    "data_model": "LP64",
    "abi_ref": "abi:sysv-amd64",
}
COMPILER_DESCRIPTOR = {"version": "13.3.0", "vendor": "gnu", "target": "x86_64-linux-gnu"}
# Matches ANSI, OF((...)) and Z_ARG((...)) declarations (zlib 1.2.x uses Z_ARG for
# the variadic gzprintf/gzvprintf).
PUBLIC_API_RE = re.compile(r"ZEXTERN\s+[^;]*?\bZEXPORT[A-Z]*\s+(\w+)\s*(?:OF\s*|Z_ARG\s*)?\(")
C_KEYWORDS = {"if", "while", "for", "switch", "return", "sizeof", "do", "else", "case"}


# ---------------------------------------------------------------------------
# Generic helpers


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    with path.open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def percent(part: int, whole: int) -> float:
    """Percentage rounded to one decimal; 0.0 for an empty denominator."""

    if whole == 0:
        return 0.0
    return round(100.0 * part / whole, 1)


def overlap(old: Iterable[Any], new: Iterable[Any]) -> dict[str, Any]:
    """Set overlap with counts and percentages relative to each side."""

    old_set, new_set = set(old), set(new)
    shared = old_set & new_set
    return {
        "old": len(old_set),
        "new": len(new_set),
        "shared": len(shared),
        "old_only": len(old_set - new_set),
        "new_only": len(new_set - old_set),
        "shared_pct_of_old": percent(len(shared), len(old_set)),
        "shared_pct_of_new": percent(len(shared), len(new_set)),
        "union": len(old_set | new_set),
    }


def digest_of(identifier: str) -> str:
    """Strip the `<namespace>:<library>:<version>:...:sha256:` prefix."""

    namespace = identifier.split(":", 1)[0]
    return f"{namespace}:{identifier.rsplit(':sha256:', 1)[1]}"


# ---------------------------------------------------------------------------
# Version data


class VersionData:
    """FunctionDB/TypeDB rows of one library version across optimization levels."""

    def __init__(
        self,
        data_root: Path,
        library: str,
        version: str,
        variant: str,
        opts: Sequence[str],
        source_spec: Mapping[str, Any],
        function_builds: Mapping[str, Mapping[str, Any]],
    ):
        self.library = library
        self.version = version
        self.opts = list(opts)
        self.source_spec = source_spec
        self.function_builds = function_builds
        self.functions: dict[str, list[dict[str, Any]]] = {}
        self.types: dict[str, list[dict[str, Any]]] = {}
        for opt in self.opts:
            self.functions[opt] = read_jsonl(
                data_root / "databases" / "functions" / library / version / variant / opt / "functions.jsonl"
            )
            self.types[opt] = read_jsonl(
                data_root / "databases" / "types" / library / version / variant / opt / "types.jsonl"
            )
        self.signatures = shared_signatures(self.types)

    def function_rows(self) -> Iterable[tuple[str, dict[str, Any]]]:
        for opt in self.opts:
            for row in self.functions[opt]:
                yield opt, row

    def type_rows(self) -> Iterable[tuple[str, dict[str, Any]]]:
        for opt in self.opts:
            for row in self.types[opt]:
                yield opt, row


def function_key(row: Mapping[str, Any]) -> tuple[str, str]:
    """Version-free (object, symbol) key of one FunctionDB row."""

    return (row["object"], row["symbol"])


def shared_signatures(
    types_by_opt: Mapping[str, Sequence[Mapping[str, Any]]],
) -> dict[tuple[str, str], tuple[tuple[str, ...], str, bool]]:
    """Prototype identity per (object, symbol), shared across all variants.

    Mirrors Builder._load_shared_prototypes in tools/build_zlib_v2.py:
    parameter names are excluded and the signature must agree across variants.
    """

    found: dict[tuple[str, str], set[tuple[tuple[str, ...], str, bool]]] = {}
    for rows in types_by_opt.values():
        for row in rows:
            if row["kind"] != "prototype":
                continue
            identity = (
                tuple(item["canonical_type"] for item in row.get("parameters", [])),
                row.get("return_type_canonical") or "unknown",
                bool(row.get("variadic", False)),
            )
            for function_id in row.get("associated_function_ids", []):
                # function:<lib>:<version>:<platform>:<object>:<symbol>
                _, _, _, _, object_name, symbol = function_id.split(":", 5)
                found.setdefault((object_name, symbol), set()).add(identity)
    result = {}
    for key, identities in found.items():
        if len(identities) != 1:
            raise ValueError(f"inconsistent prototype across variants for {key}: {sorted(identities)}")
        result[key] = next(iter(identities))
    return result


def declaration_for(
    library: str,
    row: Mapping[str, Any],
    signature: tuple[tuple[str, ...], str, bool] | None,
) -> dict[str, Any]:
    """The fndef declaration preimage used by tools/build_zlib_v2.py."""

    if row["binding"] == "local":
        scope: dict[str, Any] = {
            "library": library,
            "module": "object",
            "object": row["object"],
            "source": row["source"]["file"],
        }
    else:
        scope = {"library": library, "module": "external"}
    params: list[dict[str, str]] = []
    return_type, variadic = "unknown", False
    if signature is not None:
        params = [{"type": canonical_type} for canonical_type in signature[0]]
        return_type, variadic = signature[1], signature[2]
    return {
        "kind": "function",
        "scope": scope,
        "name": row["symbol"],
        "params": params,
        "return_type": return_type,
        "variadic": variadic,
        "generic_params": [],
        "qualifiers": [],
        "attributes": [],
    }


def symbol_for(data: VersionData, row: Mapping[str, Any]) -> str:
    local = row["binding"] == "local"
    return symbol_id(
        data.library,
        data.version,
        "c-plain",
        canonical_name=row["symbol"],
        linkage_scope="local" if local else "exported",
        tu_scope=row["object"] if local else None,
    )


def build_for(data: VersionData, opt: str) -> str:
    spec = data.function_builds[opt]
    return build_id(
        data.library,
        data.version,
        {
            "compiler_ref": compiler_id("gcc", COMPILER_DESCRIPTOR),
            "flags": list(spec["flags"]),
            "optimization": opt,
            "target": TARGET,
            "abi": "sysv",
            "source_archive_sha256": data.source_spec["archive_sha256"],
            "toolchain_image": spec["toolchain_image"],
            "build_role": "library",
        },
    )


def current_ids(data: VersionData) -> dict[str, set[str]]:
    """Canonical v2 entity IDs as tools/build_zlib_v2.py derives them."""

    ids: dict[str, set[str]] = {
        name: set() for name in ("fndef", "fninst", "fnimpl", "symbol", "typedef", "typelayout", "build")
    }
    for opt in data.opts:
        ids["build"].add(build_for(data, opt))
    for opt, row in data.function_rows():
        declaration = declaration_for(data.library, row, data.signatures.get(function_key(row)))
        fndef = fndef_id(data.library, data.version, LANGUAGE, IDENTITY_RULESET, declaration)
        fninst = fninst_id(data.library, data.version, LANGUAGE, fndef, [])
        ids["fndef"].add(fndef)
        ids["fninst"].add(fninst)
        ids["symbol"].add(symbol_for(data, row))
        discriminator = {
            "object": row["object"],
            "section": ".text",
            "symbol": row["symbol"],
            "binding": row["binding"],
            "occurrence": 0,
            "code_sha256": row["code_sha256"],
            "normalized_code_sha256": row["normalized_code_sha256"],
        }
        ids["fnimpl"].add(
            fnimpl_id(data.library, data.version, LANGUAGE, fninst, build_for(data, opt), discriminator)
        )
    for opt, row in data.type_rows():
        type_id = typedef_id(data.library, data.version, LANGUAGE, IDENTITY_RULESET, type_declaration(row))
        ids["typedef"].add(type_id)
        ids["typelayout"].add(
            typelayout_id(
                data.library, data.version, LANGUAGE, type_id, build_for(data, opt), TARGET, LAYOUT_RULESET
            )
        )
    return ids


def type_declaration(row: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "kind": "prototype" if row["kind"] == "prototype" else "type",
        "language_kind": row["kind"],
        "qualified_name": row["qualified_name"],
        "structural_sha256": row["structural_sha256"],
    }


def version_free_function_keys(data: VersionData) -> dict[str, dict[tuple[str, str], str]]:
    """Version-free fndef/fninst/symbol keys per (object, symbol).

    fndef and symbol digests are already version-free: only the ID prefix
    carries the version. fninst hashes the full fndef ID string, so its
    version-free form re-hashes the fndef digest instead.
    """

    keys: dict[str, dict[tuple[str, str], str]] = {"fndef": {}, "fninst": {}, "symbol": {}}
    for _opt, row in data.function_rows():
        declaration = declaration_for(data.library, row, data.signatures.get(function_key(row)))
        fndef = digest_of(fndef_id(data.library, data.version, LANGUAGE, IDENTITY_RULESET, declaration))
        keys["fndef"][function_key(row)] = fndef
        keys["fninst"][function_key(row)] = "fninst:" + jcs_sha256(
            {"purpose": "instance", "definition": fndef, "generic_arguments": []}
        )
        keys["symbol"][function_key(row)] = digest_of(symbol_for(data, row))
    return keys


# ---------------------------------------------------------------------------
# C source helpers


BRANCH_STRATEGIES = ("first", "last", "all")


def mask_branches(text: str, keep: str) -> str:
    """Blank all but one branch of every `#if`/`#elif`/`#else` chain.

    ``keep`` is ``first`` (drop `#elif`/`#else` branches), ``last`` (drop all
    but the final branch) or ``all`` (drop nothing). Alternative branches often
    repeat an opening brace (`if (a) {` / `#else` / `if (b) {`), which would
    unbalance brace matching. Lengths and newlines are preserved.
    """

    if keep == "all":
        return text
    if keep not in BRANCH_STRATEGIES:
        raise ValueError(f"unknown branch strategy {keep!r}")
    lines = text.split("\n")
    # Pass 1: assign every line to (chain id, branch index) per nesting level.
    chains: list[list[int]] = []  # chain id -> branch start lines
    stack: list[int] = []  # open chain ids
    membership: list[tuple[tuple[int, int], ...]] = []
    for line in lines:
        directive = re.match(r"\s*#\s*(\w+)", line)
        word = directive.group(1) if directive else None
        if word in ("if", "ifdef", "ifndef"):
            chains.append([0])
            stack.append(len(chains) - 1)
            membership.append(tuple((c, len(chains[c]) - 1) for c in stack[:-1]))
            continue
        if word in ("elif", "else") and stack:
            chains[stack[-1]].append(0)
            membership.append(tuple((c, len(chains[c]) - 1) for c in stack[:-1]))
            continue
        if word == "endif" and stack:
            stack.pop()
            membership.append(tuple((c, len(chains[c]) - 1) for c in stack))
            continue
        membership.append(tuple((c, len(chains[c]) - 1) for c in stack))
    # Pass 2: blank lines that sit in a dropped branch at any level.
    for index, levels in enumerate(membership):
        for chain, branch in levels:
            kept = 0 if keep == "first" else len(chains[chain]) - 1
            if branch != kept:
                lines[index] = " " * len(lines[index])
                break
    return "\n".join(lines)


def mask_c(text: str, keep: str = "first") -> str:
    """Blank comments, string/char literals, preprocessor lines and the
    preprocessor branches not selected by ``keep`` (see ``mask_branches``).

    Every masked character becomes a space; newlines are kept so offsets and
    line numbers stay aligned with the original text.
    """

    text = mask_branches(text, keep)
    out = list(text)
    i, n = 0, len(text)
    at_line_start = True
    while i < n:
        c = text[i]
        if at_line_start and c in " \t":
            i += 1
            continue
        if at_line_start and c == "#":
            # Preprocessor directive, including backslash continuations.
            while i < n and text[i] != "\n":
                if text[i] == "\\" and i + 1 < n and text[i + 1] == "\n":
                    out[i] = " "
                    i += 2
                    continue
                out[i] = " "
                i += 1
            continue
        at_line_start = c == "\n"
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            for j in range(i, end):
                if out[j] != "\n":
                    out[j] = " "
            i = end
            continue
        if text.startswith("//", i):
            while i < n and text[i] != "\n":
                out[i] = " "
                i += 1
            continue
        if c in "\"'":
            j = i + 1
            while j < n and text[j] != c and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            for k in range(i, min(j + 1, n)):
                if out[k] != "\n":
                    out[k] = " "
            i = j + 1
            continue
        i += 1
    return "".join(out)


def _match_close(masked: str, start: int, open_char: str, close_char: str) -> int:
    depth = 0
    for index in range(start, len(masked)):
        char = masked[index]
        if char == open_char:
            depth += 1
        elif char == close_char:
            depth -= 1
            if depth == 0:
                return index
    return -1


def find_function_definitions(
    text: str, keep: str = "first"
) -> dict[str, list[tuple[int, int, int]]]:
    """Locate top-level C function definitions (ANSI and K&R).

    Returns name -> list of (definition_line_start, body_open, body_close)
    character offsets into ``text``. Prototypes, calls and macros are skipped.
    ``keep`` selects which preprocessor branch is parsed (see ``mask_branches``).
    """

    masked = mask_c(text, keep)
    depth_at = [0] * (len(masked) + 1)
    depth = 0
    for index, char in enumerate(masked):
        depth_at[index] = depth
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
    result: dict[str, list[tuple[int, int, int]]] = {}
    for match in re.finditer(r"\b([A-Za-z_]\w*)\s*\(", masked):
        name = match.group(1)
        if name in C_KEYWORDS or depth_at[match.start()] != 0:
            continue
        paren_open = match.end() - 1
        paren_close = _match_close(masked, paren_open, "(", ")")
        if paren_close < 0:
            continue
        cursor = paren_close + 1
        while cursor < len(masked) and masked[cursor].isspace():
            cursor += 1
        if cursor >= len(masked):
            continue
        if masked[cursor] == "{":
            body_open = cursor
        elif masked[cursor].isalpha() or masked[cursor] == "_":
            # K&R parameter declarations: identifiers up to the body brace.
            body_open = masked.find("{", cursor)
            if body_open < 0:
                continue
            declarations = masked[cursor:body_open].strip()
            if "}" in declarations or not declarations.endswith(";") or "=" in declarations:
                continue
        else:
            continue
        body_close = _match_close(masked, body_open, "{", "}")
        if body_close < 0:
            continue
        line_start = text.rfind("\n", 0, match.start()) + 1
        result.setdefault(name, []).append((line_start, body_open, body_close))
    return result


def definition_texts(text: str, name: str) -> tuple[str, str] | None:
    """(full definition text, body text) of every definition of ``name``.

    GCC clone suffixes (``.part.0``, ``.constprop.0``) are stripped. The
    preprocessor branch strategies are tried in ``BRANCH_STRATEGIES`` order and
    the first that finds the name wins; multiple definitions found by one
    strategy are joined in source order so the comparison stays deterministic.
    """

    name = name.split(".", 1)[0]
    found = None
    for keep in BRANCH_STRATEGIES:
        found = find_function_definitions(text, keep).get(name)
        if found:
            break
    if not found:
        return None
    full = "\n".join(text[start : close + 1] for start, _open, close in found)
    body = "\n".join(text[open_ : close + 1] for _start, open_, close in found)
    return full, body


def find_line_block(lines: Sequence[bytes], block: Sequence[bytes]) -> list[int]:
    """1-based start lines where ``block`` occurs verbatim in ``lines``."""

    if not block or len(block) > len(lines):
        return []
    first = block[0]
    width = len(block)
    return [
        index + 1
        for index in range(len(lines) - width + 1)
        if lines[index] == first and list(lines[index : index + width]) == list(block)
    ]


def split_lines(data: bytes) -> list[bytes]:
    """Lines as tools/semanticdb.line_range_sha256 counts them."""

    lines = data.split(b"\n")
    if data.endswith(b"\n"):
        lines.pop()
    return lines


def public_api(zlib_h: str) -> list[str]:
    return sorted(set(PUBLIC_API_RE.findall(zlib_h)))


# ---------------------------------------------------------------------------
# SemanticDB evidence re-citation


def load_facts(annotation_dir: Path) -> list[dict[str, Any]]:
    facts = []
    for path in sorted(annotation_dir.glob("*.toml")):
        with path.open("rb") as handle:
            document = tomllib.load(handle)
        for index, fact in enumerate(document.get("fact", [])):
            facts.append({"symbol": document["symbol"], "index": index, **fact})
    return facts


class SourceTree:
    def __init__(self, root: Path):
        self.root = root
        self._lines: dict[str, list[bytes] | None] = {}
        self._bytes: dict[str, bytes | None] = {}
        self._headers: dict[str, set[int]] = {}

    def data(self, name: str) -> bytes | None:
        if name not in self._bytes:
            path = self.root / name
            self._bytes[name] = path.read_bytes() if path.is_file() else None
        return self._bytes[name]

    def lines(self, name: str) -> list[bytes] | None:
        if name not in self._lines:
            data = self.data(name)
            self._lines[name] = None if data is None else split_lines(data)
        return self._lines[name]

    def header_lines(self, name: str) -> set[int]:
        """1-based lines holding a function definition header (declarator,
        K&R parameter declarations, and the line of the opening brace)."""

        if name not in self._headers:
            data = self.data(name)
            self._headers[name] = set() if data is None else function_header_lines(data.decode("latin-1"))
        return self._headers[name]


def function_header_lines(text: str) -> set[int]:
    lines: set[int] = set()
    for keep in BRANCH_STRATEGIES:
        for definitions in find_function_definitions(text, keep).values():
            for start, body_open, _close in definitions:
                first = text.count("\n", 0, start) + 1
                last = text.count("\n", 0, body_open) + 1
                lines.update(range(first, last + 1))
    return lines


def _segments(numbers: Sequence[int]) -> list[tuple[int, int]]:
    """Contiguous inclusive runs of sorted line numbers."""

    runs: list[tuple[int, int]] = []
    for number in numbers:
        if runs and number == runs[-1][1] + 1:
            runs[-1] = (runs[-1][0], number)
        else:
            runs.append((number, number))
    return runs


def recite_evidence(
    evidence: Mapping[str, Any], new_tree: SourceTree, old_tree: SourceTree
) -> dict[str, Any]:
    """Locate one cited NEW-version line range verbatim in the OLD version.

    A range that is not found verbatim is diagnosed: when it overlaps a
    function definition header, the header lines are dropped and the remaining
    contiguous segments are searched again (``body_segments_found``). This
    measures how much a body-anchored citation would survive a header rewrite;
    it is a diagnostic, not an automatic re-citation.
    """

    name = evidence["file"]
    new_data = new_tree.data(name)
    if new_data is None:
        raise ValueError(f"cited file {name} missing from the new source tree")
    start, end = evidence["line_start"], evidence["line_end"]
    if line_range_sha256(new_data, start, end) != evidence["sha256"]:
        raise ValueError(f"{name}:{start}-{end}: citation hash does not match the new source tree")
    old_lines = old_tree.lines(name)
    if old_lines is None:
        return {"status": "file_missing", "matches": []}
    new_lines = new_tree.lines(name)
    block = new_lines[start - 1 : end]
    matches = find_line_block(old_lines, block)
    if matches:
        return {
            "status": "unique" if len(matches) == 1 else "ambiguous",
            "matches": matches,
            "same_lines": start in matches,
        }
    headers = new_tree.header_lines(name) & set(range(start, end + 1))
    result: dict[str, Any] = {"status": "not_found", "matches": [], "spans_function_header": bool(headers)}
    if headers:
        remaining = [line for line in range(start, end + 1) if line not in headers]
        segments = _segments(remaining)
        result["body_segments_found"] = bool(segments) and all(
            find_line_block(old_lines, new_lines[first - 1 : last]) for first, last in segments
        )
    return result


def classify_fact(results: Sequence[Mapping[str, Any]]) -> str:
    """Fact-level re-citation class from its evidence results."""

    if not results:
        return "no_evidence"
    if any(item["status"] in ("not_found", "file_missing") for item in results):
        return "manual_review"
    if any(item["status"] == "ambiguous" for item in results):
        return "recitable_ambiguous"
    return "recitable_unique"


def body_anchored(results: Sequence[Mapping[str, Any]]) -> bool:
    """Would every citation survive if header lines were not part of it?"""

    return bool(results) and all(
        item["status"] in ("unique", "ambiguous") or item.get("body_segments_found") for item in results
    )


def measure_semantics(
    annotation_dir: Path, new_tree: SourceTree, old_tree: SourceTree
) -> dict[str, Any]:
    facts = load_facts(annotation_dir)
    cache: dict[tuple[str, int, int, str], dict[str, Any]] = {}
    fact_classes: Counter[str] = Counter()
    evidence_status: Counter[str] = Counter()
    evidence_by_file: dict[str, Counter[str]] = {}
    not_found_causes: Counter[str] = Counter()
    same_lines = 0
    body_anchored_facts = 0
    per_symbol: dict[str, Counter[str]] = {}
    for fact in facts:
        results = []
        for evidence in fact.get("evidence", []):
            key = (evidence["file"], evidence["line_start"], evidence["line_end"], evidence["sha256"])
            if key not in cache:
                cache[key] = recite_evidence(evidence, new_tree, old_tree)
            results.append(cache[key])
        fact_class = classify_fact(results)
        fact_classes[fact_class] += 1
        body_anchored_facts += body_anchored(results)
        per_symbol.setdefault(fact["symbol"], Counter())[fact_class] += 1
    for key, result in sorted(cache.items()):
        evidence_status[result["status"]] += 1
        evidence_by_file.setdefault(key[0], Counter())[result["status"]] += 1
        if result.get("same_lines"):
            same_lines += 1
        if result["status"] == "not_found":
            if not result["spans_function_header"]:
                cause = "text_changed"
            elif result["body_segments_found"]:
                cause = "function_header_only"
            else:
                cause = "function_header_and_text_changed"
            not_found_causes[cause] += 1
    total = len(facts)
    recitable = fact_classes["recitable_unique"] + fact_classes["recitable_ambiguous"]
    all_recitable_symbols = sorted(
        symbol for symbol, counter in per_symbol.items() if set(counter) <= {"recitable_unique", "recitable_ambiguous"}
    )
    return {
        "annotation_files": len(list(annotation_dir.glob("*.toml"))),
        "facts_total": total,
        "facts_by_class": dict(sorted(fact_classes.items())),
        "facts_recitable": recitable,
        "facts_recitable_pct": percent(recitable, total),
        "facts_manual_review": fact_classes["manual_review"],
        "facts_manual_review_pct": percent(fact_classes["manual_review"], total),
        "facts_recitable_if_body_anchored": body_anchored_facts,
        "facts_recitable_if_body_anchored_pct": percent(body_anchored_facts, total),
        "distinct_evidence_ranges": len(cache),
        "evidence_by_status": dict(sorted(evidence_status.items())),
        "evidence_not_found_by_cause": dict(sorted(not_found_causes.items())),
        "evidence_found_at_same_lines": same_lines,
        "evidence_by_file": {
            name: dict(sorted(counter.items())) for name, counter in sorted(evidence_by_file.items())
        },
        "symbols_with_all_facts_recitable": all_recitable_symbols,
        "facts_by_symbol": {
            symbol: dict(sorted(counter.items())) for symbol, counter in sorted(per_symbol.items())
        },
    }


# ---------------------------------------------------------------------------
# Domain measurements


def measure_types(old: VersionData, new: VersionData) -> dict[str, Any]:
    def structural(data: VersionData) -> dict[tuple[str, str], set[str]]:
        result: dict[tuple[str, str], set[str]] = {}
        for _opt, row in data.type_rows():
            result.setdefault((row["kind"], row["qualified_name"]), set()).add(row["structural_sha256"])
        return result

    old_s, new_s = structural(old), structural(new)
    old_keys = {(kind, name, digest) for (kind, name), digests in old_s.items() for digest in digests}
    new_keys = {(kind, name, digest) for (kind, name), digests in new_s.items() for digest in digests}
    by_kind = {}
    for kind in sorted({key[0] for key in old_keys | new_keys}):
        by_kind[kind] = overlap(
            (key for key in old_keys if key[0] == kind), (key for key in new_keys if key[0] == kind)
        )
    changed = sorted(
        f"{kind}:{name}"
        for (kind, name) in set(old_s) & set(new_s)
        if old_s[(kind, name)] != new_s[(kind, name)]
    )
    # Same structure but different member names (names are excluded from
    # structural_sha256 by design).
    renamed_members = []
    for kind_name in sorted(set(old_s) & set(new_s)):
        if old_s[kind_name] != new_s[kind_name]:
            continue
        old_names = {
            tuple(field["name"] for field in row.get("fields", []))
            + tuple(item["name"] for item in row.get("enumerators", []))
            for _opt, row in old.type_rows()
            if (row["kind"], row["qualified_name"]) == kind_name
        }
        new_names = {
            tuple(field["name"] for field in row.get("fields", []))
            + tuple(item["name"] for item in row.get("enumerators", []))
            for _opt, row in new.type_rows()
            if (row["kind"], row["qualified_name"]) == kind_name
        }
        if old_names != new_names:
            renamed_members.append(f"{kind_name[0]}:{kind_name[1]}")
    layouts = {}
    for opt in new.opts:
        layouts[opt] = overlap(
            ((r["kind"], r["qualified_name"], r["structural_sha256"], r["layout_sha256"]) for r in old.types[opt]),
            ((r["kind"], r["qualified_name"], r["structural_sha256"], r["layout_sha256"]) for r in new.types[opt]),
        )
    struct_changes = {}
    for label in changed:
        kind, name = label.split(":", 1)
        if kind not in ("struct", "union", "enum"):
            continue
        struct_changes[label] = describe_aggregate_change(old, new, kind, name)
    # Layout payloads are build-scoped entities today; count how many distinct
    # (type, layout) pairs the records of all variants of both versions hold.
    layout_pairs = {
        (r["kind"], r["qualified_name"], r["structural_sha256"], r["layout_sha256"])
        for data in (old, new)
        for _opt, r in data.type_rows()
    }
    # Version-free entities must not carry per-version payload such as the
    # declaration's source location; count how often it moved.
    old_src = {(r["kind"], r["qualified_name"]): canonical_json(r.get("source")) for _o, r in old.type_rows()}
    new_src = {(r["kind"], r["qualified_name"]): canonical_json(r.get("source")) for _o, r in new.type_rows()}
    both_names = set(old_src) & set(new_src)
    return {
        "source_location_changed": {
            "both_present": len(both_names),
            "changed": sum(1 for key in both_names if old_src[key] != new_src[key]),
        },
        "layout_records_total": sum(len(rows) for data in (old, new) for rows in data.types.values()),
        "distinct_type_layout_pairs": len(layout_pairs),
        "structural": overlap(old_keys, new_keys),
        "structural_by_kind": by_kind,
        "names": overlap(old_s, new_s),
        "changed_same_name": changed,
        "aggregate_changes": struct_changes,
        "same_structure_renamed_members": renamed_members,
        "layouts_by_opt": layouts,
    }


def _aggregate_fields(data: VersionData, kind: str, name: str) -> list[tuple[str, str]]:
    for opt in data.opts:
        for row in data.types[opt]:
            if row["kind"] == kind and row["qualified_name"] == name:
                if kind == "enum":
                    return [(item["name"], str(item["value"])) for item in row.get("enumerators", [])]
                return [(field["name"], field["canonical_type"]) for field in row.get("fields", [])]
    return []


def describe_aggregate_change(old: VersionData, new: VersionData, kind: str, name: str) -> dict[str, Any]:
    old_fields = _aggregate_fields(old, kind, name)
    new_fields = _aggregate_fields(new, kind, name)
    old_set, new_set = set(old_fields), set(new_fields)
    return {
        "old_members": len(old_fields),
        "new_members": len(new_fields),
        "removed": [f"{a} {b}" for a, b in old_fields if (a, b) not in new_set],
        "added": [f"{a} {b}" for a, b in new_fields if (a, b) not in old_set],
    }


def source_status(old_text: str | None, new_text: str | None, name: str) -> str:
    """Compare one function's definition text between two source files."""

    old_def = definition_texts(old_text, name) if old_text is not None else None
    new_def = definition_texts(new_text, name) if new_text is not None else None
    if old_def is None or new_def is None:
        return "definition_not_found"
    if old_def[0] == new_def[0]:
        return "identical_definition"
    if old_def[1] == new_def[1]:
        return "identical_body_header_changed"
    return "body_changed"


def function_class(row: Mapping[str, Any], api: set[str]) -> str:
    """`api` (declared in the public header), `internal_extern` or `static`."""

    if row["binding"] == "local":
        return "static"
    return "api" if row["symbol"] in api else "internal_extern"


def measure_functions(
    old: VersionData,
    new: VersionData,
    old_h: str,
    new_h: str,
    old_tree: SourceTree,
    new_tree: SourceTree,
) -> dict[str, Any]:
    old_keys = version_free_function_keys(old)
    new_keys = version_free_function_keys(new)
    old_api, new_api = set(public_api(old_h)), set(public_api(new_h))
    api = old_api | new_api
    old_class = {function_key(r): function_class(r, api) for _o, r in old.function_rows()}
    new_class = {function_key(r): function_class(r, api) for _o, r in new.function_rows()}
    result: dict[str, Any] = {"declarations_by_class": {}}
    for label in ("api", "internal_extern", "static"):
        old_sel = {k: v for k, v in old_keys["fndef"].items() if old_class[k] == label}
        new_sel = {k: v for k, v in new_keys["fndef"].items() if new_class[k] == label}
        names_both = set(old_sel) & set(new_sel)
        result["declarations_by_class"][label] = {
            "declarations": overlap(old_sel.values(), new_sel.values()),
            "same_name_changed_declaration": sorted(
                f"{obj}:{sym}" for obj, sym in names_both if old_sel[(obj, sym)] != new_sel[(obj, sym)]
            ),
            "added": sorted(f"{obj}:{sym}" for obj, sym in set(new_sel) - set(old_sel)),
            "removed": sorted(f"{obj}:{sym}" for obj, sym in set(old_sel) - set(new_sel)),
        }
    result["all_declarations"] = overlap(old_keys["fndef"].values(), new_keys["fndef"].values())
    result["all_instances_version_free"] = overlap(old_keys["fninst"].values(), new_keys["fninst"].values())

    # Public header API set and prototype changes for API functions.
    old_proto = {name: sig for (_obj, name), sig in old.signatures.items()}
    new_proto = {name: sig for (_obj, name), sig in new.signatures.items()}
    result["header_api"] = {
        **overlap(old_api, new_api),
        "added": sorted(new_api - old_api),
        "removed": sorted(old_api - new_api),
        "prototype_changed": sorted(
            name
            for name in old_api & new_api
            if name in old_proto and name in new_proto and old_proto[name] != new_proto[name]
        ),
        "without_prototype_record": sorted(
            name for name in old_api & new_api if name not in old_proto or name not in new_proto
        ),
    }

    implementations = {}
    source_cache: dict[tuple[str, str], str] = {}
    for opt in new.opts:
        old_rows = {function_key(r): r for r in old.functions[opt]}
        new_rows = {function_key(r): r for r in new.functions[opt]}
        both = sorted(set(old_rows) & set(new_rows))
        same_code = {k for k in both if old_rows[k]["code_sha256"] == new_rows[k]["code_sha256"]}
        same_norm = {
            k for k in both if old_rows[k]["normalized_code_sha256"] == new_rows[k]["normalized_code_sha256"]
        }
        crosstab: Counter[str] = Counter()
        for key in both:
            file_name = new_rows[key]["source"]["file"]
            cache_key = (file_name, key[1])
            if cache_key not in source_cache:
                old_data, new_data = old_tree.data(file_name), new_tree.data(file_name)
                source_cache[cache_key] = source_status(
                    None if old_data is None else old_data.decode("latin-1"),
                    None if new_data is None else new_data.decode("latin-1"),
                    key[1],
                )
            code = "same_normalized_code" if key in same_norm else "different_code"
            crosstab[f"{source_cache[cache_key]}/{code}"] += 1
        api_both = [k for k in both if new_class[k] == "api"]
        implementations[opt] = {
            "functions": overlap(old_rows, new_rows),
            "identical_code_sha256": len(same_code),
            "identical_code_sha256_pct_of_old": percent(len(same_code), len(old_rows)),
            "identical_code_sha256_pct_of_new": percent(len(same_code), len(new_rows)),
            "identical_normalized_code_sha256": len(same_norm),
            "identical_normalized_pct_of_old": percent(len(same_norm), len(old_rows)),
            "identical_normalized_pct_of_new": percent(len(same_norm), len(new_rows)),
            "api_both_present": len(api_both),
            "api_identical_normalized": sum(1 for k in api_both if k in same_norm),
            "source_vs_code": dict(sorted(crosstab.items())),
            "content_addressed_code": overlap(
                (r["code_sha256"] for r in old_rows.values()), (r["code_sha256"] for r in new_rows.values())
            ),
            "content_addressed_normalized": overlap(
                (r["normalized_code_sha256"] for r in old_rows.values()),
                (r["normalized_code_sha256"] for r in new_rows.values()),
            ),
        }
    result["implementations_by_opt"] = implementations
    old_src = {function_key(r): canonical_json(r["source"]) for _o, r in old.function_rows()}
    new_src = {function_key(r): canonical_json(r["source"]) for _o, r in new.function_rows()}
    both_keys = set(old_src) & set(new_src)
    result["source_location_changed"] = {
        "both_present": len(both_keys),
        "changed": sum(1 for key in both_keys if old_src[key] != new_src[key]),
    }
    result["implementation_records_total"] = sum(
        len(rows) for data in (old, new) for rows in data.functions.values()
    )
    result["distinct_normalized_code_bodies"] = len(
        {r["normalized_code_sha256"] for data in (old, new) for _opt, r in data.function_rows()}
    )
    return result


def measure_symbols(old: VersionData, new: VersionData) -> dict[str, Any]:
    old_keys = version_free_function_keys(old)["symbol"]
    new_keys = version_free_function_keys(new)["symbol"]
    old_bind = {function_key(r): r["binding"] for _o, r in old.function_rows()}
    new_bind = {function_key(r): r["binding"] for _o, r in new.function_rows()}
    return {
        "all": overlap(old_keys.values(), new_keys.values()),
        "exported": overlap(
            (v for k, v in old_keys.items() if old_bind[k] != "local"),
            (v for k, v in new_keys.items() if new_bind[k] != "local"),
        ),
        "local": overlap(
            (v for k, v in old_keys.items() if old_bind[k] == "local"),
            (v for k, v in new_keys.items() if new_bind[k] == "local"),
        ),
    }


def measure_bodies(
    symbols: Sequence[str], old: VersionData, new: VersionData, old_tree: SourceTree, new_tree: SourceTree
) -> dict[str, Any]:
    """Per annotated API: is the function body / full definition text identical?"""

    def source_file(data: VersionData, symbol: str) -> str | None:
        files = sorted({r["source"]["file"] for _o, r in data.function_rows() if r["symbol"] == symbol})
        return files[0] if files else None

    per_symbol: dict[str, str] = {}
    for symbol in sorted(set(symbols)):
        old_file, new_file = source_file(old, symbol), source_file(new, symbol)
        if new_file is None or old_file is None:
            per_symbol[symbol] = "no_function_record"
            continue
        old_data, new_data = old_tree.data(old_file), new_tree.data(new_file)
        per_symbol[symbol] = source_status(
            None if old_data is None else old_data.decode("latin-1"),
            None if new_data is None else new_data.decode("latin-1"),
            symbol,
        )
    counts = Counter(per_symbol.values())
    return {
        "symbols": len(per_symbol),
        "by_status": dict(sorted(counts.items())),
        "per_symbol": per_symbol,
    }


def generation_entities(generation_dir: Path) -> list[dict[str, Any]]:
    return read_jsonl(generation_dir / "generation-entities.jsonl")


def self_check(generation_dir: Path, new_ids: Mapping[str, set[str]]) -> dict[str, Any]:
    """Confirm the re-derived NEW-version IDs equal the committed generation's."""

    committed: dict[str, set[str]] = {}
    for row in generation_entities(generation_dir):
        committed.setdefault(row["entity_id"].split(":", 1)[0], set()).add(row["entity_id"])
    report = {}
    for namespace, ids in sorted(new_ids.items()):
        committed_ids = committed.get(namespace, set())
        if namespace == "build":
            # The generation also holds runtime-fixture builds; library builds must be a subset.
            ok = ids <= committed_ids
        else:
            ok = ids == committed_ids
        report[namespace] = {"derived": len(ids), "committed": len(committed_ids), "match": ok}
    return report


def storage_estimate(
    generation_dir: Path,
    old_ids: Mapping[str, set[str]],
    new_ids: Mapping[str, set[str]],
    functions: Mapping[str, Any],
    types: Mapping[str, Any],
    symbols: Mapping[str, Any],
    semantic_records_shared: int,
) -> dict[str, Any]:
    """Entity counts of a two-version generation under both schemes.

    Domains without OLD-version data (runtime, pattern, library, semantic
    records, fixture builds) are assumed to have the same count per version.
    """

    counts = Counter(
        (row["domain"], row["record_kind"]) for row in generation_entities(generation_dir)
    )
    new_total = sum(counts.values())
    library_builds = len(new_ids["build"])
    fixture_builds = counts[("compiler", "build")] - library_builds
    semantic_records = counts[("semantic", "record")]
    measured_old = {
        ("function", "definition"): len(old_ids["fndef"]),
        ("function", "instance"): len(old_ids["fninst"]),
        ("function", "implementation"): len(old_ids["fnimpl"]),
        ("symbol", "symbol"): len(old_ids["symbol"]),
        ("type", "structural"): len(old_ids["typedef"]),
        ("type", "layout"): len(old_ids["typelayout"]),
        ("compiler", "build"): len(old_ids["build"]) + fixture_builds,
    }
    old_counts = {key: measured_old.get(key, value) for key, value in counts.items()}
    # Already version-free under the current scheme: compiler descriptor and pattern rule.
    already_shared = counts[("compiler", "compiler")] + counts[("pattern", "rule")]
    current_total = new_total + sum(old_counts.values()) - already_shared
    shared_vf = {
        ("function", "definition"): functions["all_declarations"]["shared"],
        ("function", "instance"): functions["all_instances_version_free"]["shared"],
        ("symbol", "symbol"): symbols["all"]["shared"],
        ("type", "structural"): types["structural"]["shared"],
        ("semantic", "record"): semantic_records_shared,
    }
    version_free_total = current_total - sum(shared_vf.values())
    # Hybrid: layouts keyed by structural type + ABI/target + layout ruleset
    # instead of build, so identical layouts collapse across builds and versions.
    layout_records = old_counts[("type", "layout")] + counts[("type", "layout")]
    hybrid_total = version_free_total - layout_records + types["distinct_type_layout_pairs"]
    applicability_rows = sum(
        old_counts[key] + counts[key] for key in shared_vf
    )
    return {
        "new_generation_entities": new_total,
        "old_generation_entities_estimated": sum(old_counts.values()),
        "two_version_current_scheme": current_total,
        "already_version_free_under_current_scheme": already_shared,
        "two_version_version_free_scheme": version_free_total,
        "saved_entities": current_total - version_free_total,
        "saved_pct": percent(current_total - version_free_total, current_total),
        "two_version_hybrid_abi_keyed_layouts": hybrid_total,
        "hybrid_saved_entities": current_total - hybrid_total,
        "hybrid_saved_pct": percent(current_total - hybrid_total, current_total),
        "per_build_layout_observation_rows": layout_records,
        "shared_by_domain": {f"{d}/{k}": v for (d, k), v in sorted(shared_vf.items())},
        "per_version_applicability_rows": applicability_rows,
        "old_counts": {f"{d}/{k}": v for (d, k), v in sorted(old_counts.items())},
        "new_counts": {f"{d}/{k}": v for (d, k), v in sorted(counts.items())},
        "assumptions": [
            "runtime plans/observations, fixture builds, library package and semantic records "
            "of the old version are assumed equal in count to the new version",
            f"semantic records shared under the version-free scheme: {semantic_records_shared} of "
            f"{semantic_records} (annotated APIs present in both versions)",
        ],
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--catalog", type=Path, required=True, help="sources.toml listing both versions")
    parser.add_argument("--data-root", type=Path, required=True, help="root holding databases/{functions,types}")
    parser.add_argument("--library", required=True)
    parser.add_argument("--old", required=True, help="old library version")
    parser.add_argument("--new", required=True, help="new library version")
    parser.add_argument("--variant", required=True, help="e.g. linux-x86_64-gcc-13.3.0")
    parser.add_argument("--opts", default="O0,O2,Os")
    parser.add_argument("--old-source", type=Path, required=True)
    parser.add_argument("--new-source", type=Path, required=True)
    parser.add_argument("--annotations", type=Path, required=True, help="NEW-version annotation directory")
    parser.add_argument("--generation", type=Path, required=True, help="committed NEW-version generation dir")
    parser.add_argument("--json", type=Path, required=True, help="output JSON report")
    args = parser.parse_args(argv)

    with args.catalog.open("rb") as handle:
        catalog = tomllib.load(handle)
    opts = args.opts.split(",")

    def version_data(version: str) -> VersionData:
        source = next(s for s in catalog["source"] if s["id"] == f"{args.library}-{version}")
        builds = {
            b["optimization"]: b
            for b in catalog["function_build"]
            if b["library"] == args.library and b["library_version"] == version
        }
        return VersionData(args.data_root, args.library, version, args.variant, opts, source, builds)

    old, new = version_data(args.old), version_data(args.new)
    old_tree, new_tree = SourceTree(args.old_source), SourceTree(args.new_source)
    old_ids, new_ids = current_ids(old), current_ids(new)

    current = {ns: overlap(old_ids[ns], new_ids[ns]) for ns in sorted(new_ids)}
    current["library"] = overlap([f"library:native:{args.library}:{args.old}"], [f"library:native:{args.library}:{args.new}"])
    annotated_symbols = sorted(
        {
            tomllib.loads(path.read_text(encoding="utf-8"))["symbol"]
            for path in args.annotations.glob("*.toml")
        }
    )
    # Old-version semantic records are hypothetical: one per annotated symbol.
    current["semantic"] = overlap(
        (f"semantic:{args.library}:{args.old}:{symbol}" for symbol in annotated_symbols),
        (f"semantic:{args.library}:{args.new}:{symbol}" for symbol in annotated_symbols),
    )
    # Digest portion of the current IDs (prefix removed): shows which digests
    # are already version-free.
    digest_overlap = {ns: overlap(map(digest_of, old_ids[ns]), map(digest_of, new_ids[ns])) for ns in sorted(new_ids)}

    old_h = (old_tree.data("zlib.h") or b"").decode("latin-1")
    new_h = (new_tree.data("zlib.h") or b"").decode("latin-1")
    types = measure_types(old, new)
    functions = measure_functions(old, new, old_h, new_h, old_tree, new_tree)
    symbols = measure_symbols(old, new)
    semantics = measure_semantics(args.annotations, new_tree, old_tree)
    bodies = measure_bodies(annotated_symbols, old, new, old_tree, new_tree)
    old_subjects = set(public_api(old_h)) | {row["symbol"] for _opt, row in old.function_rows()}
    semantic_shared = sum(1 for symbol in annotated_symbols if symbol in old_subjects)
    report = {
        "inputs": {
            "library": args.library,
            "old": args.old,
            "new": args.new,
            "variant": args.variant,
            "opts": opts,
            "annotations_sha256": hashlib.sha256(
                b"".join(path.read_bytes() for path in sorted(args.annotations.glob("*.toml")))
            ).hexdigest(),
        },
        "self_check_new_vs_generation": self_check(args.generation, new_ids),
        "current_scheme_id_overlap": current,
        "current_scheme_digest_overlap": digest_overlap,
        "types": types,
        "functions": functions,
        "symbols": symbols,
        "semantics": semantics,
        "api_bodies": bodies,
        "storage": storage_estimate(args.generation, old_ids, new_ids, functions, types, symbols, semantic_shared),
    }
    if not all(item["match"] for item in report["self_check_new_vs_generation"].values()):
        print("warning: re-derived IDs do not match the committed generation", file=sys.stderr)
    args.json.parent.mkdir(parents=True, exist_ok=True)
    args.json.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(canonical_json({k: report[k] for k in ("self_check_new_vs_generation",)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
