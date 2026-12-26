# PatternDB toolchain and glibc detection

Design for [issue #45](https://github.com/fission-systems/fission-data/issues/45), first step.

**Status:** draft, awaiting approval.

## Intent

Fission removed Detect It Easy (fission-systems/Fission#2891). Toolchain and
library detection now rests on a few hand-written checks. This work gives
Fission detection rules that it gets from fission-data, built from binaries we
build ourselves and tested against them.

It has to work without any setup, as Detect It Easy did. Fission opens a
knowledge image only when `FISSION_FKB_GENERATION` is set, so rules that live
only in such an image would reach almost nobody.

## Goals

- Name the toolchain of a binary: GCC, Clang, MSVC, MinGW, Go, Rust, with the
  version when the binary states it.
- Name glibc as a library of a binary, with the newest `GLIBC_x.y` it requires.
- Each rule matches its positive fixtures and none of the negatives, which
  include binaries of every other toolchain.
- Every answer is a candidate with the evidence that produced it.

## Non-goals

- Packers and protectors.
- Changes to Fission. It passes facts in and prints the result; that work is
  tracked there.
- Libraries other than glibc.
- Architectures other than x86_64, and Mach-O. For these the answer is empty.
- Telling compiler patch releases apart where the binary does not say.

## Anti-goals

- A false positive of the kind Detect It Easy produced (for example MinGW on a
  Linux GCC binary). When the evidence is not there, report nothing.
- Rules copied from Detect It Easy or any other signature corpus.

## Constraints

- Everything is Rust; automation is `cargo xtask` (ADR 0004).
- `fission-kb` gains no dependency in its default features, and keeps building
  for Rust 1.85, `wasm32-unknown-unknown` and `x86_64-pc-windows-msvc`.
- The committed zlib generation stays byte-identical, and the existing
  `detect_toolchain` keeps its behaviour.
- Microsoft CRT code is not committed to the repository.

## Approaches

1. **Embed the rules in `fission-kb`** (chosen). Detection works with no
   installation or configuration. Changing a rule needs Fission to move its
   pinned revision.
2. **Ship a separate small image.** Rules update on their own, but the user has
   to fetch it and point Fission at it, and Fission no longer has a resource
   installer.

## Design

### Rules and the embedded image

- The rules are a hand-written source file in the repository. A rule has an id,
  a target (a CompilerDB compiler descriptor, or a LibraryDB library for
  glibc), a binary format, conditions, and optionally where to read a version.
- Targets are one record per family. A compiler descriptor names no version,
  and the glibc library record uses the fixed version `any`: the version is read
  from the binary and belongs to the answer, not to an identity.
  `docs/KNOWLEDGE_BASE_DESIGN.md` says detection rules target a family and
  version line; it is updated to say this.
- `cargo xtask build-detection` turns the rules and their fixtures into
  PatternDB, CompilerDB and LibraryDB records with provenance and writes a small
  FPK3 image inside the `fission-kb` crate. It runs every rule against every
  fixture first and fails if a positive is missed or a negative matches.
- The image is committed. A test rebuilds it and compares the bytes.
- `fission-kb` embeds it and opens it from memory
  (`Fpk3Reader::from_bytes`). The container, trust and provenance are the
  reader's own.
- The matcher is new. The rules use a new `pattern_kind`, so that
  `detect_toolchain`, which reads one string condition and knows nothing about
  exclusions, never sees them.
- A user's own knowledge image is not merged with the embedded one in this
  step.

### What the caller passes

`fission-kb` does not parse binaries. The caller passes what it has already
parsed:

- format and architecture;
- named sections with their bytes;
- for ELF, the required symbol version names;
- for PE, whether there is a Rich header, and the linker version.

A missing fact means the rules that need it do not match. The caller does not
have to know the OS, ABI or language. Each supported format and architecture
maps to one fixed target (x86_64 ELF: Linux, System V, LP64; x86_64 PE:
Windows, LLP64), and records apply to those targets only.

### What it gets back

A list of candidates: kind (toolchain or library), name, version if read,
the rule id, the evidence (which fact, which string), trust and provenance.
The list may be empty. A candidate is never an identity.

### Conditions

A rule holds when all of its required conditions hold and none of its
excluding ones does. Condition kinds:

- a printable string in a named section contains or equals a text;
- a required symbol version starts with a text;
- the PE has a Rich header.

The version, when a rule reads one, is the dotted number that follows a given
text in the matched string, or, for MSVC, the linker version.

### One toolchain per binary

A Clang, Rust or Go binary on Linux also carries GCC's identification string,
from the C startup objects. Exactly one toolchain is reported: the one that
built the program. Each rule excludes the markers of the rules before it, in
this order: Go, Rust, Clang, then GCC for ELF; Go, Rust, then MinGW or MSVC for
PE. A library candidate (glibc) is independent of the toolchain.

### Meaning of the two PE names

- **MinGW** is the mingw-w64 environment, whichever compiler was used. A Clang
  MinGW binary carries the GCC string of the runtime objects, so the GCC version
  appears in the evidence only and is not reported as the version.
- **MSVC** means linked by Microsoft's `link.exe`, which writes the Rich header.
  The version is the linker's.

### Evidence expected per rule

To be confirmed by the fixtures; a marker that the fixtures do not bear out is
not used.

| Rule | Format | Evidence | Version |
|---|---|---|---|
| GCC | ELF | `GCC: (` in `.comment` | yes |
| Clang | ELF | `clang version ` in `.comment` | yes |
| MinGW | PE | `Mingw-w64 runtime failure` and `GCC: (` | no |
| MSVC | PE | Rich header | linker's |
| Go | ELF, PE | Go build information | yes |
| Rust | ELF | `rustc version ` in `.comment` | yes |
| Rust | PE | `/rustc/<commit>/` source paths | no |
| glibc | ELF | required `GLIBC_x.y` versions | newest required |

Verified so far: a stripped Go binary (Linux and Windows) keeps its version
string, and a stripped MinGW executable keeps the GCC string and the runtime
message.

### Fixtures

- A fixture is the facts above, extracted from a binary, not the binary. It
  records the build recipe, the toolchain version and the binary's SHA-256.
  Only the strings and headers the rules can look at are kept.
- Linux and MinGW fixtures are built in container images pinned by digest.
  Go and Rust use pinned versions.
- MSVC fixtures are built by a workflow on a GitHub Windows runner. The runner
  image changes over time, so these are recorded, not reproducible byte for
  byte.
- Each family has at least an unstripped and a stripped positive. Negatives are
  the other families' positives, run as a matrix, plus GCC, Clang and MinGW
  builds of the same C source.

### Known limits of this step

- A statically linked glibc binary requires no symbol versions. It is detected
  only if the fixtures show a marker that is reliably there; otherwise it is
  reported as not covered.
- A binary whose `.comment` section was removed yields no GCC or Clang
  candidate.
- In a mixed link the order above decides: a C program that links a Rust or Go
  static library is reported as Rust or Go.
- `clang-cl` output linked by `link.exe` is reported as MSVC, and so is a Rust
  MSVC binary whose source paths were remapped.

## Done when

- Every rule passes its fixture matrix.
- `fission-kb` returns candidates with evidence from the embedded rules with no
  file or environment variable.
- The issue for the consumer side is filed or updated in Fission.

## Left to the builder

The rule file's syntax, the names of the public types and functions, the module
layout, and the fixtures' file format.
