#!/usr/bin/env python3
"""Build native FunctionDB JSONL and FPK datasets from a pinned C library.

This script is intended to run inside the pinned Linux x86_64 GCC toolchain
container recorded in catalog/sources.toml (or on an equivalent Linux x86_64
host with GCC, make, ar and addr2line). It:

1. verifies and extracts a pinned source archive from --inputs;
2. configures/builds each [[function_build]] variant with its exact flags;
3. parses ELF64 object symbols, .text bytes and .text relocations;
4. resolves DWARF source files/lines with addr2line;
5. writes deterministic functions.jsonl and functions.fpk for each variant.

Usage:
  python3 tools/build_functiondb.py --inputs upstream/inputs --out-root .
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from fpk_pack import pack_records  # noqa: E402

FUNCTION_FPK_KIND = 20
BUILD_BASE = Path("/tmp/functiondb-build")

ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
ET_REL = 1
EM_X86_64 = 62
SHT_SYMTAB = 2
SHT_RELA = 4
SHT_REL = 9
SHN_UNDEF = 0
STT_FUNC = 2

RELOC_WIDTH = {
    1: 8,  # R_X86_64_64
    2: 4,  # R_X86_64_PC32
    3: 4,  # R_X86_64_GOT32
    4: 4,  # R_X86_64_PLT32
    9: 4,  # R_X86_64_GOTPCREL
    10: 4,  # R_X86_64_32
    11: 4,  # R_X86_64_32S
    12: 2,  # R_X86_64_16
    13: 2,  # R_X86_64_PC16
    14: 1,  # R_X86_64_8
    15: 1,  # R_X86_64_PC8
    24: 8,  # R_X86_64_PC64
    41: 4,  # R_X86_64_GOTPCRELX
    42: 4,  # R_X86_64_REX_GOTPCRELX
}
BINDING_NAMES = {0: "local", 1: "global", 2: "weak"}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_toml(path: Path) -> dict:
    import tomllib

    with path.open("rb") as f:
        return tomllib.load(f)


def safe_extract(archive_path: Path, expected_root: str) -> Path:
    if BUILD_BASE.exists():
        shutil.rmtree(BUILD_BASE)
    BUILD_BASE.mkdir(parents=True)
    with tarfile.open(archive_path, "r:gz") as archive:
        members = archive.getmembers()
        for member in members:
            name = member.name
            if name.startswith("/") or ".." in Path(name).parts:
                raise ValueError(f"unsafe archive member {name!r}")
            if not (name == expected_root or name.startswith(expected_root + "/")):
                raise ValueError(
                    f"archive member {name!r} is outside {expected_root!r}"
                )
            if member.issym() or member.islnk():
                raise ValueError(f"archive link not allowed: {name!r}")
        archive.extractall(BUILD_BASE)
    source_root = BUILD_BASE / expected_root
    if not source_root.is_dir():
        raise ValueError(f"extracted archive has no root {expected_root!r}")
    return source_root


def run_quiet(command: list[str], cwd: Path, env: dict[str, str] | None = None) -> str:
    result = subprocess.run(
        command,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"command failed in {cwd}: {' '.join(command)}\n{result.stdout}"
        )
    return result.stdout


def compile_library(source_root: Path, flags: list[str], spec: dict) -> None:
    compiler = spec["compiler"]
    version_out = run_quiet([compiler, "--version"], cwd=source_root)
    match = re.search(r"\b(\d+\.\d+\.\d+)\b", version_out.splitlines()[0])
    if not match or match.group(1) != spec["compiler_version"]:
        raise RuntimeError(
            f"compiler version mismatch: expected {spec['compiler_version']}, got {version_out.splitlines()[0]}"
        )
    env = dict(os.environ)
    env.update({"CC": compiler, "AR": "ar", "RANLIB": "ranlib"})
    run_quiet(["./configure", "--static"], cwd=source_root, env=env)
    run_quiet(
        ["make", "-j1", "libz.a", "CFLAGS=" + " ".join(flags)],
        cwd=source_root,
        env=env,
    )


def normalized_code_sample(code: bytes, relocated: list[tuple[int, int]]) -> str:
    """Eight bytes of `code` outside the `(start, end)` ranges, as hex.

    They are evenly spaced over the bytes that no relocation covers, so a
    linked copy of the function has the same ones. A lookup compares them
    before it hashes the whole function (docs/FPK3_SPEC.md, section 10.2).
    """

    kept = bytearray()
    position = 0
    for start, end in sorted(relocated):
        kept += code[position : max(start, position)]
        position = max(position, end)
    kept += code[position:]
    if len(kept) > 8:
        kept = bytearray(kept[(2 * index + 1) * len(kept) // 16] for index in range(8))
    return bytes(kept).ljust(8, b"\0").hex()


def _cstr(data: bytes, section: dict, offset: int) -> str:
    start = section["offset"] + offset
    end = data.find(b"\0", start, section["offset"] + section["size"])
    if end < 0:
        raise ValueError("unterminated string in ELF string table")
    return data[start:end].decode("utf-8", "replace")


def parse_elf_with_stats(data: bytes, object_name: str) -> tuple[list[dict], dict]:
    if data[:4] != ELF_MAGIC or data[4] != ELFCLASS64 or data[5] != ELFDATA2LSB:
        raise ValueError(f"{object_name}: expected ELF64 little-endian")
    (
        _e_type,
        e_machine,
        _e_version,
        _e_entry,
        _e_phoff,
        e_shoff,
        _e_flags,
        _e_ehsize,
        _e_phentsize,
        _e_phnum,
        e_shentsize,
        e_shnum,
        e_shstrndx,
    ) = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)
    if e_machine != EM_X86_64:
        raise ValueError(f"{object_name}: not x86_64 (e_machine={e_machine})")
    if e_shentsize != 64:
        raise ValueError(f"{object_name}: unexpected section header size {e_shentsize}")

    sections: list[dict] = []
    for index in range(e_shnum):
        offset = e_shoff + index * e_shentsize
        (
            sh_name,
            sh_type,
            sh_flags,
            sh_addr,
            sh_offset,
            sh_size,
            sh_link,
            sh_info,
            sh_addralign,
            sh_entsize,
        ) = struct.unpack_from("<IIQQQQIIQQ", data, offset)
        sections.append(
            {
                "index": index,
                "name_offset": sh_name,
                "type": sh_type,
                "flags": sh_flags,
                "addr": sh_addr,
                "offset": sh_offset,
                "size": sh_size,
                "link": sh_link,
                "info": sh_info,
                "addralign": sh_addralign,
                "entsize": sh_entsize,
            }
        )
    shstr = sections[e_shstrndx]
    for section in sections:
        section["name"] = _cstr(data, shstr, section["name_offset"])

    by_name = {section["name"]: section for section in sections}
    if ".text" not in by_name:
        return [], {
            "object": object_name,
            "text_bytes": 0,
            "function_symbols_total": 0,
            "named_function_symbols": 0,
            "unnamed_function_symbols": 0,
            "functions_emitted": 0,
            "functions_global": 0,
            "functions_local": 0,
            "functions_weak": 0,
            "skipped_non_text": 0,
            "skipped_zero_size": 0,
            "covered_bytes": 0,
            "relocations_total": 0,
            "relocations_in_functions": 0,
            "omissions": [],
        }
    text = by_name[".text"]

    symtab = next(
        (section for section in sections if section["type"] == SHT_SYMTAB), None
    )
    if symtab is None:
        raise ValueError(f"{object_name}: missing .symtab")
    strtab = sections[symtab["link"]]

    symbols: list[dict] = []
    entry_size = symtab["entsize"] or 24
    count = symtab["size"] // entry_size
    for index in range(count):
        offset = symtab["offset"] + index * entry_size
        st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(
            "<IBBHQQ", data, offset
        )
        symbols.append(
            {
                "index": index,
                "name": _cstr(data, strtab, st_name) if st_name else "",
                "type": st_info & 0x0F,
                "bind": st_info >> 4,
                "visibility": st_other & 0x03,
                "shndx": st_shndx,
                "value": st_value,
                "size": st_size,
            }
        )

    relocations: list[dict] = []
    for section in sections:
        if section["type"] not in (SHT_RELA, SHT_REL):
            continue
        if section["info"] != text["index"]:
            continue
        rela = section["type"] == SHT_RELA
        rel_size = 24 if rela else 16
        for offset in range(
            section["offset"],
            section["offset"] + section["size"],
            rel_size,
        ):
            if rela:
                r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, offset)
            else:
                r_offset, r_info = struct.unpack_from("<QQ", data, offset)
                r_addend = 0
            sym_index = r_info >> 32
            r_type = r_info & 0xFFFFFFFF
            sym_name = (
                symbols[sym_index]["name"]
                if 0 < sym_index < len(symbols)
                else ""
            )
            if not sym_name:
                sym_name = f"<section:{r_type}>"
            relocations.append(
                {
                    "offset": r_offset,
                    "type": r_type,
                    "symbol": sym_name,
                    "addend": r_addend,
                }
            )

    text_bytes = data[text["offset"] : text["offset"] + text["size"]]
    functions: list[dict] = []
    stats = {
        "object": object_name,
        "text_bytes": len(text_bytes),
        "function_symbols_total": 0,
        "named_function_symbols": 0,
        "unnamed_function_symbols": 0,
        "functions_emitted": 0,
        "functions_global": 0,
        "functions_local": 0,
        "functions_weak": 0,
        "skipped_non_text": 0,
        "skipped_zero_size": 0,
        "covered_bytes": 0,
        "relocations_total": len(relocations),
        "relocations_in_functions": 0,
        "omissions": [],
    }
    for symbol in symbols:
        if symbol["type"] != STT_FUNC:
            continue
        stats["function_symbols_total"] += 1
        if not symbol["name"]:
            stats["unnamed_function_symbols"] += 1
            stats["omissions"].append(
                {"object": object_name, "symbol": "", "reason": "unnamed"}
            )
            continue
        stats["named_function_symbols"] += 1
        if symbol["shndx"] != text["index"]:
            stats["skipped_non_text"] += 1
            stats["omissions"].append(
                {
                    "object": object_name,
                    "symbol": symbol["name"],
                    "reason": "non_text",
                }
            )
            continue
        if symbol["size"] <= 0:
            stats["skipped_zero_size"] += 1
            stats["omissions"].append(
                {
                    "object": object_name,
                    "symbol": symbol["name"],
                    "reason": "zero_size",
                }
            )
            continue
        start = symbol["value"]
        end = start + symbol["size"]
        if start + symbol["size"] > len(text_bytes):
            raise ValueError(
                f"{object_name}:{symbol['name']} extends past .text"
            )
        code = bytearray(text_bytes[start:end])
        in_func = [
            reloc
            for reloc in relocations
            if start <= reloc["offset"] < end
        ]
        normalized = bytearray(code)
        function_relocations = []
        relocated = []
        for reloc in sorted(in_func, key=lambda item: item["offset"]):
            width = RELOC_WIDTH.get(reloc["type"], 4)
            rel_start = reloc["offset"] - start
            rel_end = min(rel_start + width, len(normalized))
            for position in range(rel_start, rel_end):
                normalized[position] = 0
            relocated.append((rel_start, rel_end))
            function_relocations.append(
                {
                    "offset": rel_start,
                    "type": reloc["type"],
                    "width": width,
                }
            )
        binding = BINDING_NAMES.get(symbol["bind"], f"unknown-{symbol['bind']}")
        functions.append(
            {
                "name": symbol["name"],
                "binding": binding,
                "address": start,
                "size": symbol["size"],
                "code_sha256": hashlib.sha256(bytes(code)).hexdigest(),
                "normalized_code_sha256": hashlib.sha256(bytes(normalized)).hexdigest(),
                "normalized_code_sample": normalized_code_sample(bytes(code), relocated),
                "relocation_count": len(in_func),
                "relocations": function_relocations,
            }
        )
        stats["functions_emitted"] += 1
        if binding in ("global", "local", "weak"):
            stats[f"functions_{binding}"] += 1
        stats["covered_bytes"] += symbol["size"]
        stats["relocations_in_functions"] += len(in_func)
    stats["omissions"].sort(
        key=lambda item: (item["object"], item["symbol"], item["reason"])
    )
    return functions, stats


def parse_elf(data: bytes, object_name: str) -> list[dict]:
    return parse_elf_with_stats(data, object_name)[0]


def resolve_sources(
    obj_path: Path, functions: list[dict], source_root: Path
) -> dict[int, tuple[str, int]]:
    if not functions:
        return {}
    addresses = [f"0x{function['address']:x}" for function in functions]
    output = run_quiet(
        ["addr2line", "-f", "-e", str(obj_path), *addresses],
        cwd=source_root,
    )
    lines = output.splitlines()
    if len(lines) != 2 * len(functions):
        raise RuntimeError(
            f"addr2line returned {len(lines)} lines for {len(functions)} functions"
        )
    resolved: dict[int, tuple[str, int]] = {}
    root_prefix = str(source_root.resolve()) + os.sep
    for index, function in enumerate(functions):
        location = lines[2 * index + 1]
        match = re.match(r"^(.*):(\d+)(?:\s+\(discriminator\s+\d+\))?$", location)
        if not match:
            raise RuntimeError(
                f"{obj_path}:{function['name']}: cannot parse addr2line output {location!r}"
            )
        source_path, line_text = match.group(1), match.group(2)
        if source_path.startswith(root_prefix):
            source_path = source_path[len(root_prefix) :]
        else:
            source_path = Path(source_path).name
        resolved[function["address"]] = (source_path, int(line_text))
    return resolved


def build_record(
    spec: dict,
    library_license: str,
    object_name: str,
    function: dict,
    source: tuple[str, int],
) -> dict:
    platform = spec["platform"]
    if platform != "linux-x86_64":
        raise ValueError(f"unsupported platform {platform!r}")
    return {
        "schema_version": 1,
        "dataset": spec["id"],
        "function_id": (
            f"function:{spec['library']}:{spec['library_version']}:"
            f"{spec['platform']}:{object_name}:{function['name']}"
        ),
        "library": {
            "name": spec["library"],
            "version": spec["library_version"],
            "license": library_license,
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
        "object": object_name,
        "symbol": function["name"],
        "binding": function["binding"],
        "address": function["address"],
        "size": function["size"],
        "source": {"file": source[0], "line": source[1]},
        "code_sha256": function["code_sha256"],
        "normalized_code_sha256": function["normalized_code_sha256"],
        "normalized_code_sample": function["normalized_code_sample"],
        "relocation_count": function["relocation_count"],
        "relocations": function["relocations"],
    }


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

    object_names = sorted(run_quiet(["ar", "t", "libz.a"], cwd=source_root).split())
    records: list[dict] = []
    object_stats: list[dict] = []
    for object_name in object_names:
        obj_path = source_root / object_name
        data = obj_path.read_bytes()
        functions, stats_for_object = parse_elf_with_stats(data, object_name)
        object_stats.append(stats_for_object)
        sources = resolve_sources(obj_path, functions, source_root)
        for function in functions:
            records.append(
                build_record(
                    spec,
                    provenance["license"],
                    object_name,
                    function,
                    sources[function["address"]],
                )
            )

    records.sort(key=lambda record: (record["symbol"], record["object"], record["address"]))
    seen: set[tuple[str, str]] = set()
    for record in records:
        identity = (record["object"], record["symbol"])
        if identity in seen:
            raise ValueError(f"{spec['id']}: duplicate function {identity!r}")
        seen.add(identity)

    text_bytes = sum(item["text_bytes"] for item in object_stats)
    covered_bytes = sum(item["covered_bytes"] for item in object_stats)
    stats = {
        "schema_version": 1,
        "dataset": spec["id"],
        "objects_total": len(object_names),
        "objects_with_functions": sum(
            1 for item in object_stats if item["functions_emitted"] > 0
        ),
        "text_bytes": text_bytes,
        "covered_bytes": covered_bytes,
        "function_symbols_total": sum(
            item["function_symbols_total"] for item in object_stats
        ),
        "named_function_symbols": sum(
            item["named_function_symbols"] for item in object_stats
        ),
        "unnamed_function_symbols": sum(
            item["unnamed_function_symbols"] for item in object_stats
        ),
        "functions_emitted": len(records),
        "functions_global": sum(
            item["functions_global"] for item in object_stats
        ),
        "functions_local": sum(item["functions_local"] for item in object_stats),
        "functions_weak": sum(item["functions_weak"] for item in object_stats),
        "skipped_non_text": sum(item["skipped_non_text"] for item in object_stats),
        "skipped_zero_size": sum(
            item["skipped_zero_size"] for item in object_stats
        ),
        "relocations_total": sum(item["relocations_total"] for item in object_stats),
        "relocations_in_functions": sum(
            item["relocations_in_functions"] for item in object_stats
        ),
        "omissions": sorted(
            (omission for item in object_stats for omission in item["omissions"]),
            key=lambda item: (item["object"], item["symbol"], item["reason"]),
        ),
        "by_object": [
            {
                "object": item["object"],
                "text_bytes": item["text_bytes"],
                "covered_bytes": item["covered_bytes"],
                "function_symbols_total": item["function_symbols_total"],
                "functions_emitted": item["functions_emitted"],
                "skipped_non_text": item["skipped_non_text"],
                "skipped_zero_size": item["skipped_zero_size"],
                "relocations_total": item["relocations_total"],
                "relocations_in_functions": item["relocations_in_functions"],
            }
            for item in sorted(object_stats, key=lambda item: item["object"])
        ],
    }

    jsonl_lines = [
        json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        for record in records
    ]
    jsonl_data = ("\n".join(jsonl_lines) + "\n").encode("utf-8") if jsonl_lines else b""
    jsonl_path = out_root / spec["jsonl"]
    jsonl_path.parent.mkdir(parents=True, exist_ok=True)
    jsonl_path.write_bytes(jsonl_data)

    fpk_records = [
        f"{record['symbol']}|{line}"
        for record, line in zip(records, jsonl_lines)
    ]
    fpk_data = pack_records(fpk_records, FUNCTION_FPK_KIND)
    fpk_path = out_root / spec["fpk"]
    fpk_path.parent.mkdir(parents=True, exist_ok=True)
    fpk_path.write_bytes(fpk_data)

    stats_data = (
        json.dumps(stats, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
    ).encode("utf-8")
    stats_path = jsonl_path.with_name("functions.stats.json")
    stats_path.write_bytes(stats_data)
    print(
        f"{spec['id']}: {len(records)} functions, "
        f"jsonl={len(jsonl_data)} bytes, fpk={len(fpk_data)} bytes, "
        f"skipped_non_text={stats['skipped_non_text']}, "
        f"skipped_zero_size={stats['skipped_zero_size']}"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="repository root (default: parent of tools/)",
    )
    parser.add_argument(
        "--inputs",
        type=Path,
        required=True,
        help="directory containing fetched source archives",
    )
    parser.add_argument(
        "--out-root",
        type=Path,
        default=None,
        help="base directory for generated files (default: --root)",
    )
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
    builds = sources_doc.get("function_build", [])
    if not builds:
        print("no [[function_build]] entries in catalog/sources.toml")
        return 0
    for spec in builds:
        source = source_by_id[spec["source"]]
        provenance = provenance_by_id[spec["source"]]
        build_variant(root, out_root, inputs, spec, source, provenance)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
