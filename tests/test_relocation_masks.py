"""Tests for benchmarks/relocation_masks.py on hand-built objects."""

from __future__ import annotations

import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "benchmarks"))

import relocation_masks as masks  # noqa: E402

PC32, ABS64, PLT32 = 2, 1, 4


def elf_object(functions: list[tuple[int, int]], relocations: list[tuple[int, int]]) -> bytes:
    """An x86-64 object: `(start, size)` functions, `(offset, type)` relocations."""
    text = b"\x90" * max(start + size for start, size in functions)
    symtab = bytes(24) + b"".join(
        struct.pack("<IBBHQQ", 1, 0x12, 0, 1, start, size) for start, size in functions
    )
    rela = b"".join(struct.pack("<QQq", offset, kind, 0) for offset, kind in relocations)
    strings = b"\0f\0"
    # Null, .text, .rela.text, .symtab, .strtab.
    bodies = [(1, 6, text, 0, 0), (4, 0, rela, 3, 1), (2, 0, symtab, 4, 1), (3, 0, strings, 0, 0)]
    data, headers = bytearray(64), [bytes(64)]
    for kind, flags, body, link, info in bodies:
        entry = {4: 24, 2: 24}.get(kind, 0)
        headers.append(
            struct.pack("<IIQQQQIIQQ", 0, kind, flags, 0, len(data), len(body), link, info, 1, entry)
        )
        data += body
    table = len(data)
    data += b"".join(headers)
    data[:64] = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack(
        "<HHIQQQIHHHHHH", 1, 62, 1, 0, 0, table, 0, 64, 0, 0, 64, len(headers), 4
    )
    return bytes(data)


def archive(members: list[bytes]) -> bytes:
    data = b"!<arch>\n"
    for body in [b"index", *members]:
        name = b"/" if body == b"index" else b"m.o/"
        data += name.ljust(48) + str(len(body)).encode().ljust(10) + b"`\n" + body
        data += b"\n" * (len(body) % 2)
    return data


class RelocationMaskTests(unittest.TestCase):
    def test_masks_are_relative_to_the_function_and_merged(self) -> None:
        data = elf_object([(0, 16), (16, 16)], [(1, PC32), (17, PLT32), (21, PC32), (26, PC32)])
        found = [(size, mask) for size, mask, _ in masks.functions(data)]
        self.assertEqual(list(masks.functions(data).values()), [b"\x90" * 16] * 2)
        self.assertEqual(found, [(16, ((1, 5),)), (16, ((1, 9), (10, 14)))])

    def test_the_width_follows_the_relocation_type(self) -> None:
        data = elf_object([(0, 16)], [(2, ABS64)])
        self.assertEqual([mask for _, mask, _ in masks.functions(data)], [((2, 10),)])

    def test_archive_members_skip_the_symbol_index(self) -> None:
        objects = [elf_object([(0, 3)], []), elf_object([(0, 8)], [])]
        self.assertEqual(list(masks.members(archive(objects))), objects)

    def test_the_report_weighs_by_function_and_ignores_empty_masks(self) -> None:
        a, b = ((1, 5),), ((2, 6),)
        functions = dict.fromkeys(
            [(8, a, b"1"), (8, b, b"2"), (8, (), b"3"), (9, (), b"4")], b""
        )
        report = masks.distribution(functions)
        self.assertEqual(report["implementations"], 4)
        self.assertEqual(report["masks_max"], 2)
        self.assertEqual(report["masks_mean"], (2 * 3 + 0) / 4)
        self.assertEqual(report["candidates_mean"], (3 * 3 + 1) / 4)

    def test_a_sample_saves_the_hash_of_unlike_members(self) -> None:
        code = [bytes(range(first, first + 16)) for first in (0, 16, 32)]
        relocated = ((4, 8),)
        corpus = {
            (16, relocated, b"1"): code[0],
            (16, ((8, 12),), b"2"): code[1],
            (16, (), b"3"): code[2],
        }
        # Both groups have a mask. A function matches its own member only.
        self.assertEqual(masks.hashes(corpus, 3), {"without_samples": 3.0, "with_samples": 5 / 3})


if __name__ == "__main__":
    unittest.main()
