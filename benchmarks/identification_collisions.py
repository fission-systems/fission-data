#!/usr/bin/env python3
"""Count functions of unrelated code that the implementations of a knowledge
base match by bytes, under different limits on how little code may identify a
function (FPK3 spec, section 10.2).

The archives must hold none of the knowledge base's own libraries: a match with
another symbol name counts as false. The script applies the matching rules of
section 10.2 itself, so that it can try limits the resolver does not have.

    python3 benchmarks/identification_collisions.py \
      --generation datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0 \
      --archives DIR_WITH_ARCHIVES --exclude libz.a
"""

from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import struct
import sys
from collections import defaultdict
from pathlib import Path
from typing import Iterator

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

from build_functiondb import RELOC_WIDTH  # noqa: E402
from relocation_masks import members, merged  # noqa: E402

SHT_SYMTAB = 2
SHT_RELA = 4
SHF_EXECINSTR = 4
STT_FUNC = 2
# (bytes without relocations, bytes outside them), 0 for no limit.
LIMITS = [(0, 0), (8, 8), (8, 24), (8, 32), (32, 32)]


def functions(data: bytes) -> Iterator[tuple[str, bytes]]:
    """`(name, code)` of every function in an x86-64 object."""
    if data[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<HH", data, 16) != (1, 62):
        return
    table = struct.unpack_from("<Q", data, 40)[0]
    count = struct.unpack_from("<H", data, 60)[0]
    # name, type, flags, address, offset, size, link, info, align, entry size
    sections = [struct.unpack_from("<IIQQQQIIQQ", data, table + 64 * i) for i in range(count)]
    seen = set()
    for section in sections:
        if section[1] != SHT_SYMTAB:
            continue
        strings = sections[section[6]][4]
        for at in range(section[4], section[4] + section[5], 24):
            name, info, _, index, start, size = struct.unpack_from("<IBBHQQ", data, at)
            if info & 15 != STT_FUNC or size == 0 or not 0 < index < len(sections):
                continue
            home = sections[index]
            # Aliases name the same code.
            if not home[2] & SHF_EXECINSTR or (index, start, size) in seen:
                continue
            seen.add((index, start, size))
            end = data.index(b"\0", strings + name)
            code = data[home[4] + start : home[4] + start + size]
            yield data[strings + name : end].decode("utf-8", "replace"), code


def implementations(generation: Path) -> list[dict]:
    symbols, found = {}, []
    with (generation / "generation-entities.jsonl").open(encoding="utf-8") as lines:
        for line in lines:
            entity = json.loads(line)
            if entity.get("domain") == "symbol":
                symbols[entity["entity_id"]] = entity["payload"]
            elif entity["entity_id"].startswith("fnimpl:"):
                found.append(entity)
    result = []
    for entity in found:
        payload = entity["payload"]
        symbol = symbols[payload["symbol_ref"]]
        mask = merged(
            [(r["offset"], r["offset"] + r["width"]) for r in payload["relocations"]]
        )
        masked = sum(end - start for start, end in mask)
        result.append(
            {
                "name": symbol.get("canonical_name") or symbol["mangled"],
                "size": payload["size"],
                "mask": mask,
                "masked": masked,
                "fixed": payload["size"] - masked,
                "raw": payload["code_sha256"],
                "normalized": payload["normalized_code_sha256"],
                "levels": sorted({d.rsplit("/", 1)[1] for d in entity["dataset_ids"]}),
            }
        )
    return result


def allowed(implementation: dict, limit: tuple[int, int]) -> bool:
    return implementation["fixed"] >= limit[1 if implementation["masked"] else 0]


def matches(code: bytes, candidates: list[dict]) -> Iterator[dict]:
    raw = hashlib.sha256(code).hexdigest()
    for candidate in candidates:
        masked = bytearray(code)
        for start, end in candidate["mask"]:
            masked[start:end] = bytes(end - start)
        if raw == candidate["raw"] or hashlib.sha256(masked).hexdigest() == candidate["normalized"]:
            yield candidate


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--generation", type=Path, required=True)
    parser.add_argument(
        "--archives", type=Path, action="append", required=True, help="searched for *.a files"
    )
    parser.add_argument("--exclude", action="append", default=[], help="archive name to skip")
    args = parser.parse_args()

    known = implementations(args.generation)
    by_size = defaultdict(list)
    for implementation in known:
        by_size[implementation["size"]].append(implementation)
    paths = sorted(
        path
        for directory in args.archives
        for path in directory.rglob("*.a")
        if path.name not in args.exclude
    )
    if not paths:
        parser.error("no *.a files")

    # Equal code under one name counts once.
    corpus = {
        (name, code)
        for path in paths
        for member in members(path.read_bytes())
        for name, code in functions(member)
    }
    hits = []
    for name, code in sorted(corpus):
        candidates = by_size.get(len(code))
        if candidates:
            found = list(matches(code, candidates))
            if found:
                hits.append((name, found))

    print(f"{len(paths)} archives, {len(corpus)} functions, {len(known)} implementations")
    print("limits | false matches | one wrong name | names lost | implementations dropped")
    levels = sorted({level for implementation in known for level in implementation["levels"]})
    every_name = {implementation["name"] for implementation in known}
    for limit in LIMITS:
        kept = [i for i in known if allowed(i, limit)]
        false = wrong = 0
        for name, found in hits:
            names = {i["name"] for i in found if allowed(i, limit)}
            false += bool(names - {name})
            wrong += len(names) == 1 and name not in names
        dropped = ", ".join(
            f"{level} {sum(1 for i in known if level in i['levels'] and not allowed(i, limit))}"
            for level in levels
        )
        print(
            f"{limit} | {false} | {wrong} | {len(every_name - {i['name'] for i in kept})} | {dropped}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
