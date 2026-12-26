# Detection rules

How `fission-kb` names the toolchain, and libraries, of a binary from facts a
caller has already parsed. The design and its reasons are in
[`superpowers/specs/2026-12-25-patterndb-detection-design.md`](superpowers/specs/2026-12-25-patterndb-detection-design.md)
([issue #45](https://github.com/fission-systems/fission-data/issues/45)).

This describes the rules that ship with the crate, the rule file, the API and
the matcher, and how the rules are tested and built.

## Rules that ship with `fission-kb`

`KnowledgeResolver::embedded_detection()` opens the rules from an image that is
compiled into the crate. It needs no file and no environment variable, and it
answers detection queries only.

```rust
let resolver = KnowledgeResolver::embedded_detection()?;
let candidates = resolver.detect_binary(&facts)?;
```

The rules are in `catalog/detection-rules.json`, for x86_64 ELF and PE.

| Rule | Format | Reports | Evidence | Version |
|---|---|---|---|---|
| `go-elf` | ELF | `go` | ` Go buildinf:` and `go1.` in `.go.buildinfo` | yes |
| `rust-elf` | ELF | `rustc` | `rustc version ` in `.comment` | yes |
| `clang-elf` | ELF | `clang` | `clang version ` in `.comment` | yes |
| `gcc-elf` | ELF | `gcc` | `GCC: (` in `.comment` | yes |
| `glibc-elf` | ELF | the library `glibc` | a required `GLIBC_` symbol version | the newest one required |
| `go-pe` | PE | `go` | ` Go buildinf:` and `go1.` in `.data` | yes |
| `rust-pe` | PE | `rustc` | `/rustc/<40 hex digits>/` in `.rdata` | no |
| `mingw-pe` | PE | `mingw-w64` | `Mingw-w64 runtime failure:` and `GCC: (` in `.rdata` | no |

One toolchain is reported for a binary. A Clang, Rust or Go binary also
carries marks of the C runtime it is linked with, so each rule excludes the
markers of the rules that take precedence: Go, then Rust, then Clang, then GCC
for ELF; Go, then Rust, then MinGW for PE. rustc writes its version into
`.comment` from 1.73 on only. What an older release leaves in an ELF file is
the source paths of the Rust standard library, so the Clang and GCC rules also
stop at `library/core/src/` in `.rodata`, and no toolchain is named. A GCC
version is left out when the strings state different ones.

`mingw-w64` names the environment a Windows program was built for, whichever
compiler was used: a Clang build carries the GCC strings of the runtime
objects, so no version is read from them. There is no MSVC rule.

The library is independent of the toolchain. Its version is the newest
`GLIBC_` symbol version the binary requires: the oldest glibc it can run with,
not the one it was built against.

### Where the answer is wrong or missing

[`DETECTION_REPORT.md`](DETECTION_REPORT.md) lists every false positive and
false negative on the fixtures and what no fixture measures;
`cargo xtask build-detection` writes it. The tests require exactly those
answers (`limit` in `fixtures/detection/cases.toml`). In short:

| Configuration | Answer |
|---|---|
| `.comment` removed (GCC, Clang, Rust on Linux) | no toolchain |
| Clang with `-fno-ident` | `gcc`, wrongly: only the string of the startup files is left |
| an object of GCC linked by Clang, or of Clang linked by GCC | `clang` only |
| Rust built with rustc 1.72 or older | no toolchain |
| a C program that holds a path with `library/core/src/` as data | no toolchain |
| statically linked glibc | no `glibc` |
| MinGW linked with `--gc-sections` | nothing: the linker drops the GCC identification strings |
| a Windows C program that holds a Rust source path as data | `rustc`, wrongly |
| a Windows C program that keeps Go's build information marks in writable data | `go`, wrongly |
| MinGW without the runtime of mingw-w64 | nothing |

A compiler that none of the rules knows, and that links the C startup files of
GCC, would be reported as `gcc` or `mingw-w64`, and on Linux as `clang` when
the program also holds objects that Clang compiled. The release programs of LDC
1.41.0, a compiler for D, are reported as `gcc` or `clang`. LDC is not pinned,
so no fixture measures that.

## Rule file

A rule file is JSON: a `schema` of `fission-kb/detection-rules/1` and a list of
`rules`. It is read by `fission_kb::detection::RuleSet::from_json`. An unknown
or repeated field is an error.

```json
{
  "schema": "fission-kb/detection-rules/1",
  "rules": [
    {
      "id": "gcc-elf",
      "target": { "compiler": "gcc" },
      "binary_format": "elf",
      "requires": [
        { "section_string": { "section": ".comment", "contains": "GCC: (" } }
      ],
      "excludes": [
        { "section_string": { "section": ".comment", "contains": "clang version " } }
      ],
      "version": { "in_string_after": ") " }
    }
  ]
}
```

| Field | Meaning |
|---|---|
| `id` | Lowercase identifier (`a-z`, `0-9`, `.`, `_`, `-`), unique in the file. |
| `target` | `{"compiler": "<family>"}` or `{"library": "<name>"}`. |
| `binary_format` | `elf` or `pe`. |
| `requires` | Conditions that must all hold. At least one. |
| `excludes` | Conditions of which none may hold. Optional. |
| `version` | Where to read a version. Optional. |

A file has at most 1 MiB and 128 rules, a rule at most 16 conditions, a text
at most 256 bytes, and an id, target name or section name at most 64 bytes.

A rule reports on its own; the matcher does not rank rules. That one toolchain
is reported per binary comes from each rule excluding the markers of the
toolchains that take precedence over it.

### Conditions

| Condition | Holds when |
|---|---|
| `{"section_string": {"section": S, "contains": T}}` | a printable string of a section named `S` contains `T` |
| `{"section_string": {"section": S, "equals": T}}` | such a string is exactly `T` |
| `{"required_version": {"starts_with": T}}` | a required symbol version starts with `T` (ELF) |
| `"rich_header"` | the file has a Rich header (PE) |

A printable string is a longest run of bytes `0x20` to `0x7E` and tab. Texts
in conditions must be made of those characters.

`contains` may also require a run of hex digits after the text:
`"followed_by": {"hex_digits": 40, "then": "/"}` asks for exactly 40 lowercase
hex digits, then `then`. `then` may be left out.

### Version

| `version` | Value |
|---|---|
| `{"in_string_after": T}` | the dotted number that follows `T` in the strings the required `section_string` conditions matched; none if they state different ones |
| `{"newest_required_after": T}` | the numerically highest dotted number that follows `T` in the required versions the required `required_version` conditions matched |
| `"linker"` | the linker version (PE) |

A dotted number has at least one dot and at most 32 characters. A rule that
holds but finds no version reports the target without one.

## Facts

The caller fills a `BinaryFacts`: the format, the architecture, the sections
with their bytes, the required symbol version names of an ELF file, and for a
PE file whether it has a Rich header and its linker version.

- Pass every section that has bytes, or at least those in
  `RuleSet::section_names`. A section that is left out is taken to be absent
  from the binary, so it cannot exclude a rule.
- A rule that needs a fact the caller did not give does not match. That holds
  for exclusions too: with `rich_header` unset, a rule that excludes a Rich
  header does not match.
- Only x86_64 ELF and PE are supported; for anything else the answer is empty.
  Each pairs with one target: Linux, System V, LP64 for ELF, and Windows,
  LLP64 for PE. Records apply to those targets only.

The facts come from an untrusted file, so their sizes are limited
(`MAX_SECTIONS`, `MAX_SECTION_BYTES`, `MAX_SCANNED_BYTES`,
`MAX_REQUIRED_VERSIONS`, `MAX_VERSION_NAME`). Larger facts are an error rather
than being cut short, because an exclusion past the cut would be missed. Only
sections that a rule looks at count towards the byte limits.

## Fixtures and the build

`fixtures/detection/cases.toml` lists the binaries: the pinned toolchain that
builds each one (`toolchains/toolchains.toml`), the sources, the commands and
what is true of the result. A fixture in `fixtures/detection/facts/` is what
detection reads from one such binary, not the binary: its format and
architecture, the required symbol versions, and of the sections that a rule
looks at only the strings that a condition can match. It records the image, the
archives, the commands, the digests of the sources and of the binary, and a
digest of the conditions of its format that the strings were kept for.

```sh
cargo xtask capture-detection          # build the binaries again (Docker, downloads)
cargo xtask capture-detection --check  # ... and compare with the committed fixtures
cargo xtask build-detection            # rules and fixtures to records and image
cargo xtask build-detection --check    # ... and compare with the committed files
```

`build-detection` needs no container. It refuses a fixture that does not match
the case list, the pins, the sources or the rules; it runs every rule against
every fixture and fails on a missed positive or a matched negative that is not
a listed limit; and it checks that the image answers for every fixture as the
rules do. It writes:

| File | Content |
|---|---|
| `datasets/fkb/detection/1.0.0/` | CompilerDB family records, the LibraryDB record of glibc, PatternDB rule records and their provenance, as JSONL and FPK2 |
| `docs/DETECTION_REPORT.md` | the false positives and false negatives on the fixtures, and what no fixture measures |
| `rust/fission-kb/data/detection.fpk3` | the image that `fission-kb` embeds |
| `rust/fission-kb/data/detection.root` | its root digest, which `fission-kb` pins |

A compiler family record names no version, and the record of glibc has the
fixed version `any`; the version of a binary belongs to the answer. The records
are attested by the tool authority
`fkb-detection-builder` with the role `test`: they are tested against the
fixtures, and nobody has reviewed them. `cargo xtask validate` and the Rust
tests rebuild the files and compare the bytes.

## Records and candidates

In a generation or image a rule is a PatternDB `rule` record with
`pattern_kind` `binary-detection`, whose `targets` name exactly one CompilerDB
`compiler` descriptor or LibraryDB `package`. `Rule::record_payload` writes the
payload. `detect_toolchain` does not read these records.

`KnowledgeResolver::detect_binary` returns a list of candidates: kind
(toolchain or library), name, version if read, rule id, the evidence (which
fact, which string, at most four strings for each condition and 256 bytes of
each), trust and provenance. The list may be empty, and a candidate is never an
identity. Trust is decided for the fixed target and, since the caller does not
know the language of a binary, for each language the record applies to; the
weakest of these decisions is reported. A record of this kind that applies to
the target but does not parse, or does not point at one compiler or library
record, makes the query fail for every binary.
