#!/usr/bin/env python3
"""Measure the relocation mask distribution of real static libraries.

Identifying a function by its bytes costs `1 + M_n` hashes, where `M_n` is the
number of distinct non-empty relocation masks among the known functions of size
`n` (docs/FPK3_SPEC.md, section 10.2). The committed data covers one library,
and synthetic generations copy its masks, so neither shows how `M_n` grows
with a corpus of many libraries. This script reads ELF x86-64 `.a` archives and
reports it directly, for growing subsets of the archives.

Functions with the same bytes and mask are counted once, because one build of
a library often ships in several archives.

Usage:
  python3 benchmarks/relocation_masks.py --directory DIR_WITH_ARCHIVES
"""

from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import random
import struct
import sys
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Iterator

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from build_functiondb import RELOC_WIDTH  # noqa: E402

SHF_EXECINSTR = 4
STT_FUNC = 2
Mask = tuple[tuple[int, int], ...]
Function = tuple[int, Mask, bytes]


def members(data: bytes) -> Iterator[bytes]:
    """The objects of an `ar` archive, without its symbol and name tables."""
    if data[:8] != b"!<arch>\n":
        return
    at = 8
    while at + 60 <= len(data):
        name = data[at : at + 16].rstrip()
        size = int(data[at + 48 : at + 58])
        if name not in (b"/", b"//", b"/SYM64/"):
            yield data[at + 60 : at + 60 + size]
        at += 60 + size + size % 2


def merged(ranges: list[tuple[int, int]]) -> Mask:
    result: list[tuple[int, int]] = []
    for start, end in sorted(ranges):
        if result and start <= result[-1][1]:
            result[-1] = (result[-1][0], max(result[-1][1], end))
        else:
            result.append((start, end))
    return tuple(result)


def functions(data: bytes) -> list[Function]:
    """`(size, mask, digest of the masked code)` of every function in an
    object, in symbol order. Other files have none."""
    if data[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<HH", data, 16) != (1, 62):
        return []
    table = struct.unpack_from("<Q", data, 40)[0]
    count = struct.unpack_from("<H", data, 60)[0]
    # name, type, flags, address, offset, size, link, info, align, entry size
    sections = [struct.unpack_from("<IIQQQQIIQQ", data, table + 64 * i) for i in range(count)]
    relocations: dict[int, list[tuple[int, int]]] = defaultdict(list)
    for section in sections:
        if section[1] == 4:
            for at in range(section[4], section[4] + section[5], 24):
                offset, info = struct.unpack_from("<QQ", data, at)
                relocations[section[7]].append((offset, RELOC_WIDTH.get(info & 0xFFFFFFFF, 4)))
    for entries in relocations.values():
        entries.sort()
    found = []
    seen = set()
    for section in sections:
        if section[1] != 2:
            continue
        for at in range(section[4], section[4] + section[5], 24):
            _, info, _, index, start, size = struct.unpack_from("<IBBHQQ", data, at)
            if info & 15 != STT_FUNC or size == 0 or not 0 < index < len(sections):
                continue
            home = sections[index]
            # Aliases name the same code.
            if not home[2] & SHF_EXECINSTR or (index, start, size) in seen:
                continue
            seen.add((index, start, size))
            code = bytearray(data[home[4] + start : home[4] + start + size])
            entries = relocations.get(index, [])
            first = bisect.bisect_left(entries, (start, 0))
            last = bisect.bisect_left(entries, (start + size, 0))
            mask = merged(
                [(at - start, min(at - start + width, size)) for at, width in entries[first:last]]
            )
            for begin, end in mask:
                code[begin:end] = bytes(end - begin)
            found.append((size, mask, hashlib.sha256(code).digest()))
    return found


def read_archive(path: Path) -> list[Function]:
    return [function for member in members(path.read_bytes()) for function in functions(member)]


def distribution(found: list[Function]) -> dict:
    """`C_n` and `M_n` as a lookup sees them: weighted by function."""
    candidates = Counter(size for size, _, _ in found)
    masks = defaultdict(set)
    for size, mask, _ in found:
        if mask:
            masks[size].add(mask)
    seen = sorted(len(masks[size]) for size, _, _ in found)
    total = max(len(found), 1)
    # What the hashes of one lookup read: every one covers the whole input.
    hashed = sum((1 + len(masks[size])) * size for size, _, _ in found)
    quantile = lambda q: seen[round((len(seen) - 1) * q)] if seen else 0  # noqa: E731
    return {
        "implementations": len(found),
        "sizes": len(candidates),
        "candidates_mean": sum(count * count for count in candidates.values()) / total,
        "candidates_max": max(candidates.values(), default=0),
        "masks_mean": sum(seen) / total,
        "masks_p50": quantile(0.5),
        "masks_p90": quantile(0.9),
        "masks_p99": quantile(0.99),
        "masks_max": quantile(1.0),
        "hashed_bytes_mean": hashed / total,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--directory", type=Path, required=True, help="searched for *.a files")
    parser.add_argument("--seed", type=int, default=1, help="order in which archives are added")
    parser.add_argument(
        "--steps", type=int, nargs="*", default=[10_000, 20_000, 50_000, 100_000, 200_000]
    )
    args = parser.parse_args()

    paths = sorted(path for path in args.directory.rglob("*.a") if path.is_file())
    random.Random(args.seed).shuffle(paths)
    with ProcessPoolExecutor(max_workers=4) as pool:
        archives = list(pool.map(read_archive, paths))
    corpus: dict[Function, None] = {}
    steps = sorted(args.steps, reverse=True)
    report = {"archives": len(paths), "corpora": []}
    for number, found in enumerate(archives, 1):
        corpus.update(dict.fromkeys(found))
        last = number == len(archives)
        if last or (steps and len(corpus) >= steps[-1]):
            while steps and len(corpus) >= steps[-1]:
                steps.pop()
            report["corpora"].append({"archives": number, **distribution(list(corpus))})
    json.dump(report, sys.stdout, indent=2)
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
