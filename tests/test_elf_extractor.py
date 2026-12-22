from __future__ import annotations

import hashlib
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import build_functiondb  # noqa: E402

SECTION_NAMES = (".text", ".strtab", ".symtab", ".rela.text", ".shstrtab")
SH_TYPE = {
    ".text": 1,  # SHT_PROGBITS
    ".strtab": 3,  # SHT_STRTAB
    ".symtab": 2,  # SHT_SYMTAB
    ".rela.text": 4,  # SHT_RELA
    ".shstrtab": 3,  # SHT_STRTAB
}
SH_FLAGS = {".text": 0x6, ".strtab": 0, ".symtab": 0, ".rela.text": 0x40, ".shstrtab": 0}
SH_ALIGN = {".text": 16, ".strtab": 1, ".symtab": 8, ".rela.text": 8, ".shstrtab": 1}


def make_elf(
    *,
    text: bytes,
    symbols: list[tuple[str, int, int, int, int, int]],
    relocations: list[tuple[int, int, str, int]] | None = None,
    machine: int = 62,
    include_symtab: bool = True,
    include_text: bool = True,
    elf_class: int = 2,
    elf_data: int = 1,
) -> bytes:
    relocations = relocations or []
    names = [".text", ".strtab", ".symtab", ".shstrtab"]
    if relocations:
        names.insert(3, ".rela.text")
    if not include_symtab:
        names = [name for name in names if name != ".symtab"]
        relocations = []
    if not include_text:
        names = [name for name in names if name != ".text"]
    name_to_index = {name: index + 1 for index, name in enumerate(names)}

    strtab = bytearray(b"\0")
    name_offsets: dict[str, int] = {}
    for name, *_ in symbols:
        if name not in name_offsets:
            name_offsets[name] = len(strtab)
            strtab.extend(name.encode("utf-8") + b"\0")
    symbol_indices = {name: index + 1 for index, (name, *_) in enumerate(symbols)}
    symtab = bytearray(b"\0" * 24)
    for name, sym_type, bind, shndx, value, size in symbols:
        symtab.extend(
            struct.pack(
                "<IBBHQQ",
                name_offsets[name],
                (bind << 4) | sym_type,
                0,
                shndx,
                value,
                size,
            )
        )
    rela = bytearray()
    for offset, rel_type, sym_name, addend in relocations:
        sym_index = symbol_indices[sym_name]
        rela.extend(
            struct.pack("<QQq", offset, (sym_index << 32) | rel_type, addend)
        )

    shstrtab = bytearray(b"\0")
    sh_name_offsets: dict[str, int] = {}
    for name in names:
        sh_name_offsets[name] = len(shstrtab)
        shstrtab.extend(name.encode("utf-8") + b"\0")

    contents = {
        ".text": text if include_text else b"",
        ".strtab": bytes(strtab) if include_symtab else b"",
        ".symtab": bytes(symtab) if include_symtab else b"",
        ".rela.text": bytes(rela) if relocations else b"",
        ".shstrtab": bytes(shstrtab),
    }

    header = bytearray(64)
    header[0:4] = b"\x7fELF"
    header[4] = elf_class
    header[5] = elf_data
    header[6] = 1

    body = bytearray(header)
    section_offsets: dict[str, int] = {}
    for name in names:
        while len(body) % SH_ALIGN[name]:
            body.append(0)
        section_offsets[name] = len(body)
        body.extend(contents[name])
    while len(body) % 8:
        body.append(0)
    shoff = len(body)

    sections = [{"name": "", "type": 0, "flags": 0, "offset": 0, "size": 0, "link": 0, "info": 0, "align": 0, "entsize": 0}]
    for name in names:
        link = 0
        info = 0
        entsize = 0
        if name == ".symtab":
            link = name_to_index[".strtab"]
            info = 1
            entsize = 24
        elif name == ".rela.text":
            link = name_to_index[".symtab"]
            info = name_to_index[".text"]
            entsize = 24
        sections.append(
            {
                "name": name,
                "type": SH_TYPE[name],
                "flags": SH_FLAGS[name],
                "offset": section_offsets[name],
                "size": len(contents[name]),
                "link": link,
                "info": info,
                "align": SH_ALIGN[name],
                "entsize": entsize,
            }
        )
    for section in sections:
        body.extend(
            struct.pack(
                "<IIQQQQIIQQ",
                sh_name_offsets.get(section["name"], 0),
                section["type"],
                section["flags"],
                0,
                section["offset"],
                section["size"],
                section["link"],
                section["info"],
                section["align"],
                section["entsize"],
            )
        )
    shstrndx = name_to_index[".shstrtab"]
    struct.pack_into(
        "<HHIQQQIHHHHHH",
        body,
        16,
        1,  # ET_REL
        machine,
        1,
        0,
        0,
        shoff,
        0,
        64,
        0,
        0,
        64,
        len(sections),
        shstrndx,
    )
    return bytes(body)


class ElfExtractorTests(unittest.TestCase):
    def test_extracts_functions_relocations_and_omission_stats(self) -> None:
        text = bytes(range(1, 25))
        symbols = [
            ("func_a", 2, 1, 1, 0, 8),
            ("zero_fn", 2, 0, 1, 8, 0),
            ("data_sym", 1, 1, 1, 8, 4),
            ("undef_fn", 2, 1, 0, 0, 4),
            ("", 2, 0, 1, 8, 0),
            ("func_b", 2, 2, 1, 16, 4),
        ]
        relocations = [
            (2, 4, "func_b", -4),
            (18, 2, "func_a", -4),
            (100, 4, "func_a", -4),
        ]
        data = make_elf(text=text, symbols=symbols, relocations=relocations)
        functions, stats = build_functiondb.parse_elf_with_stats(data, "sample.o")
        self.assertEqual([item["name"] for item in functions], ["func_a", "func_b"])
        self.assertEqual(functions[0]["binding"], "global")
        self.assertEqual(functions[1]["binding"], "weak")
        self.assertEqual(functions[0]["address"], 0)
        self.assertEqual(functions[0]["size"], 8)
        self.assertEqual(functions[0]["relocation_count"], 1)
        self.assertEqual(functions[1]["relocation_count"], 1)
        self.assertEqual(
            functions[0]["relocations"], [{"offset": 2, "type": 4, "width": 4}]
        )
        self.assertEqual(
            functions[1]["relocations"], [{"offset": 2, "type": 2, "width": 4}]
        )
        self.assertEqual(
            functions[0]["code_sha256"], hashlib.sha256(text[0:8]).hexdigest()
        )
        normalized = bytearray(text[0:8])
        normalized[2:6] = b"\0\0\0\0"
        self.assertEqual(
            functions[0]["normalized_code_sha256"],
            hashlib.sha256(bytes(normalized)).hexdigest(),
        )
        self.assertNotEqual(
            functions[0]["code_sha256"], functions[0]["normalized_code_sha256"]
        )
        self.assertEqual(stats["function_symbols_total"], 5)
        self.assertEqual(stats["named_function_symbols"], 4)
        self.assertEqual(stats["unnamed_function_symbols"], 1)
        self.assertEqual(stats["functions_emitted"], 2)
        self.assertEqual(stats["functions_global"], 1)
        self.assertEqual(stats["functions_weak"], 1)
        self.assertEqual(stats["skipped_non_text"], 1)
        self.assertEqual(stats["skipped_zero_size"], 1)
        self.assertEqual(stats["relocations_total"], 3)
        self.assertEqual(stats["relocations_in_functions"], 2)
        self.assertEqual(stats["covered_bytes"], 12)
        self.assertEqual(stats["text_bytes"], len(text))
        self.assertEqual(len(stats["omissions"]), 3)
        self.assertEqual(
            {item["reason"] for item in stats["omissions"]},
            {"unnamed", "non_text", "zero_size"},
        )
        self.assertEqual(build_functiondb.parse_elf(data, "sample.o"), functions)

    def test_masks_relocation_by_type_width(self) -> None:
        text = b"\xaa" * 16
        symbols = [("f", 2, 1, 1, 0, 16)]
        data = make_elf(
            text=text,
            symbols=symbols,
            relocations=[(3, 1, "f", 0), (12, 14, "f", 0)],
        )
        functions, stats = build_functiondb.parse_elf_with_stats(data, "mask.o")
        self.assertEqual(len(functions), 1)
        normalized = bytearray(text)
        normalized[3:11] = b"\0" * 8
        normalized[12:13] = b"\0"
        self.assertEqual(
            functions[0]["normalized_code_sha256"],
            hashlib.sha256(bytes(normalized)).hexdigest(),
        )
        self.assertEqual(stats["relocations_total"], 2)

    def test_code_sample_skips_relocated_bytes(self) -> None:
        code = bytes(range(16))
        # Twelve bytes are left: 0-3 and 8-15. Eight evenly spaced ones.
        self.assertEqual(
            build_functiondb.normalized_code_sample(code, [(4, 8)]),
            bytes([0, 2, 3, 9, 10, 12, 13, 15]).hex(),
        )
        # Overlapping and touching ranges are one.
        self.assertEqual(
            build_functiondb.normalized_code_sample(code, [(6, 8), (4, 7), (4, 6)]),
            build_functiondb.normalized_code_sample(code, [(4, 8)]),
        )

    def test_code_sample_of_a_short_function_ends_in_zeros(self) -> None:
        code = bytes([0xE9, 1, 2, 3, 4])
        self.assertEqual(
            build_functiondb.normalized_code_sample(code, [(1, 5)]), "e9" + "00" * 7
        )
        self.assertEqual(
            build_functiondb.normalized_code_sample(code, []), "e901020304" + "00" * 3
        )

    def test_code_sample_does_not_depend_on_the_linker(self) -> None:
        text = bytes(range(1, 33))
        linked = text[:8] + b"\xff" * 4 + text[12:]
        samples = []
        for body in (text, linked):
            elf = make_elf(
                text=body,
                symbols=[("f", 2, 1, 1, 0, 32), ("g", 0, 1, 0, 0, 0)],
                relocations=[(8, 4, "g", -4)],
            )
            samples.append(build_functiondb.parse_elf(elf, "x.o")[0]["normalized_code_sample"])
        self.assertEqual(samples[0], samples[1])
        self.assertEqual(
            samples[0], build_functiondb.normalized_code_sample(text, [(8, 12)])
        )

    def test_missing_text_section_returns_empty_stats(self) -> None:
        data = make_elf(
            text=b"",
            symbols=[],
            include_text=False,
        )
        functions, stats = build_functiondb.parse_elf_with_stats(data, "empty.o")
        self.assertEqual(functions, [])
        self.assertEqual(stats["functions_emitted"], 0)
        self.assertEqual(stats["text_bytes"], 0)

    def test_rejects_non_elf_non_little_endian_and_non_x86_64(self) -> None:
        with self.assertRaisesRegex(ValueError, "expected ELF64 little-endian"):
            build_functiondb.parse_elf_with_stats(b"not an elf", "bad.o")
        with self.assertRaisesRegex(ValueError, "expected ELF64 little-endian"):
            build_functiondb.parse_elf_with_stats(
                make_elf(text=b"\x90", symbols=[], elf_class=1), "bad.o"
            )
        with self.assertRaisesRegex(ValueError, "expected ELF64 little-endian"):
            build_functiondb.parse_elf_with_stats(
                make_elf(text=b"\x90", symbols=[], elf_data=2), "bad.o"
            )
        with self.assertRaisesRegex(ValueError, "not x86_64"):
            build_functiondb.parse_elf_with_stats(
                make_elf(text=b"\x90", symbols=[], machine=183), "bad.o"
            )

    def test_rejects_missing_symtab(self) -> None:
        data = make_elf(text=b"\x90", symbols=[], include_symtab=False)
        with self.assertRaisesRegex(ValueError, "missing .symtab"):
            build_functiondb.parse_elf_with_stats(data, "bad.o")

    def test_rejects_function_extending_past_text(self) -> None:
        data = make_elf(
            text=b"\x90" * 8,
            symbols=[("too_big", 2, 1, 1, 4, 8)],
        )
        with self.assertRaisesRegex(ValueError, "extends past .text"):
            build_functiondb.parse_elf_with_stats(data, "bad.o")

    def test_resolve_sources_normalizes_paths_and_parses_discriminator(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            functions = [{"address": 0x10}, {"address": 0x20}]
            fake_output = (
                "fn_a\n"
                f"{root}/foo.c:12\n"
                "fn_b\n"
                "/outside/bar.h:99 (discriminator 2)\n"
            )
            with mock.patch.object(
                build_functiondb, "run_quiet", return_value=fake_output
            ):
                resolved = build_functiondb.resolve_sources(
                    root / "obj.o", functions, root
                )
        self.assertEqual(resolved[0x10], ("foo.c", 12))
        self.assertEqual(resolved[0x20], ("bar.h", 99))


if __name__ == "__main__":
    unittest.main()
