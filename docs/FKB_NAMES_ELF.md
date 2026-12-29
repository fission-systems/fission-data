# Names-only images from ELF libraries

`fpk3 names` builds an image from ELF relocatable objects and static archives
for x86-64 and AArch64 Linux, as it does from x86-64 COFF libraries for
Windows:

```sh
cargo run --release -p fission-kb --features writer --bin fpk3 -- names \
  --output musl.fpk3 musl@1.2.5=libc.a
```

The target comes from the inputs: `linux` and `elf`, with the ABI
`abi:sysv-amd64` on x86-64 and `abi:aapcs64` on AArch64. One image has one
target, so a build with libraries of two targets fails. The image is made, self-tested and trusted the
same way as one from COFF libraries: names and digests of function bytes only,
origin `identified`, at most `hint`
([ADR 0003](adr/0003-identified-origin-reaches-hint.md)).

## What is read

A function is an address in an executable section that has an `STT_FUNC`
symbol, local, weak or global. Every code section of every object is read,
including those of section groups (COMDAT). Copies of one function in several
objects keep their name.

- **Aliases.** The other names at the address are kept in the record. The name
  is, in this order of preference: a typed function symbol before an untyped
  label; a global symbol before a local one before a weak one; fewer leading
  underscores; the shorter; the first by bytes.
- **Size.** The symbol's size. A symbol without one (hand-written assembly)
  ends at the next function symbol of its section, at the end of a sized
  function around it, or at the end of the section. Padding at the end is then
  dropped, never into a relocation window: on AArch64 `nop` and zero words; on
  x86-64 the usual `nop` forms and `int3`, only if what is left ends in `ret`,
  `hlt`, `jmp` or `ud2`. A symbol at the end of its section has no code (a
  function that cannot be reached) and is left out.

What is not read is counted in the report under `skipped`:

| Reason | Meaning |
|---|---|
| `thin_archive_member` | A thin archive holds no member bytes |
| `llvm_bitcode` | LLVM bitcode, such as a Rust rlib built for linker-plugin LTO |
| `gcc_lto` | A GCC object with LTO code only |
| `not_elf`, `not_relocatable` | Another format, or a linked file |
| `other_machine`, `other_os` | Not x86-64 or AArch64, little-endian, Linux |
| `ifunc` | The code chooses an implementation; it is not the function |
| `untyped_symbol` | A global label that no function symbol shares |
| `section_fragment` | Part of `.init` or `.fini` |
| `conflicting_sizes` | Function symbols at one address disagree |
| `unknown_relocation` | A relocation type that the reader does not know |
| `relocation_past_end`, `misaligned_relocation` | A relocation that does not fit the function |
| `unreadable` | A damaged object or symbol |

A library whose archive members, relocations or symbols point at the same bytes
over and over is refused as a whole, so that reading it cannot take unbounded
memory: reading copies at most 8 bytes for each byte of input, plus 64 KB. The
real libraries tried read within 2.

## Relocation masks

A record's relocations are the bytes that a linker may rewrite, not only the
relocated field, so that the existing normalization (zero those bytes) holds
for linked code. The format is unchanged: offset, width and type, as in
[FPK3 section 10](FPK3_SPEC.md). Windows may overlap; a lookup zeroes their
union. A window starts no earlier than its function, and a function that ends
inside one is rejected.

A type that the tables below do not list rejects its function. Among those are
the dynamic relocations, the deprecated x86-64 types and, on AArch64, the
pointer authentication types (580 and up) and `PATCHINST` and `FUNCINIT64`
(316 and 317).

**x86-64**, after the relocation table, linker optimization and thread-local
storage sections of the x86-64 psABI:

| Types | Masked |
|---|---|
| `64`, `PC64`, `DTPOFF64`, `TPOFF64`, `GOTOFF64`, `GOT64`, `GOTPCREL64`, `GOTPC64`, `PLTOFF64`, `SIZE64` | 8 bytes |
| `PC32`, `GOT32`, `PLT32`, `32`, `32S`, `DTPOFF32`, `TPOFF32`, `GOTPC32`, `SIZE32` | 4 bytes |
| `16`, `PC16`; `8`, `PC8` | 2 bytes; 1 byte |
| `GOTPCREL`, `REX_GOTPCRELX`, `GOTTPOFF`, `GOTPC32_TLSDESC` | 3 bytes before the field and the field |
| `GOTPCRELX` | 2 bytes before the field and the field |
| `CODE_4_*`, `CODE_5_*`, `CODE_6_*` (APX) | 4, 5 or 6 bytes before the field and the field |
| `TLSGD` | the 16 bytes of its sequence |
| `TLSLD` | the 12 bytes of its sequence |
| `TLSDESC_CALL` | the 2 bytes of `call *(%rax)` |
| `NONE` | nothing |

The thread-local storage sequences are those of the code built through the PLT.
With `-fno-plt` the local-dynamic one is a byte longer, and the window of the
call's own relocation covers that byte.

**AArch64**, after the static relocation tables of the AArch64 ELF ABI:

| Types | Masked |
|---|---|
| `ABS64`, `PREL64`, `GOTREL64` | 8 bytes |
| `ABS32`, `PREL32`, `GOTREL32`, `PLT32`, `GOTPCREL32`; `ABS16`, `PREL16` | 4 bytes; 2 bytes |
| Every relocation of an instruction: `MOVW_*`, `LD_PREL_LO19`, `ADR_*`, `ADD_*`, `LDST*`, branches, GOT and thread-local types | the whole instruction |
| `TLSGD_ADR_PREL21`, `TLSGD_ADD_LO12_NC`, `TLSLD_ADR_PREL21`, `TLSLD_ADD_LO12_NC` | the instruction and the `bl __tls_get_addr; nop` after it |
| `NONE` | nothing |

The bit fields of an AArch64 relocation are spread over bytes that also hold
the opcode and registers, and a linker may replace the whole instruction
(`adrp; add` with `nop; adr`, a call of an undefined weak function with `nop`,
thread-local accesses). Masking instructions needs no new format, and gives up
telling apart two functions that differ only in the registers or opcodes of
relocated instructions; the self-identification test blocks those.

## Names that name nothing

LLVM calls the code that it moves out of functions `OUTLINED_FUNCTION_<n>`, or
`OUTLINED_FUNCTION_<round>_<n>`, and counts the numbers anew in each object. The
image holds such a function, so it still blocks others that have its bytes, but
its name is never usable.

## Too little code

The reader's limit applies: at least 8 bytes without relocations, or 32 bytes
outside them ([measurements](FKB_IDENTIFICATION_LIMITS.md), made on x86-64).
An AArch64 function needs 12 bytes: a stub such as `mov w0, #7; ret` is two
instructions, 8 bytes. A function that only loads a system call number, makes
the call and returns is left out on both architectures: a C library, Go and a
freestanding program hold the same bytes, each under its own name (musl's
`thrd_yield` is Go's `runtime.osyield`). The reader itself is unchanged.

## Languages

A symbol is tagged `rust` (`rust-v0`, or `rust-legacy` with its hash), `cpp`
(Itanium) or `c`. The code of any language is offered to C, C++ and Rust
programs.

## Measurement

`cargo xtask names-eval` needs Docker. For each architecture,
`scripts/musl-names-build.sh` builds, in the pinned GCC 13.3.0 container
(`catalog/sources.toml`):

- musl 1.2.5 (MIT), from the archive with SHA-256
  `a9a118bbe84d8764da0ea0d28b3ab3fae8477fc7e4085d90102b8596fc7c75e4`, at its
  default optimization (`-Os`, parts `-O3`) and at `-O2`;
- `librelax.a` (`fixtures/names-elf/relax*.c`), whose GOT and thread-local
  accesses GNU ld 2.40 relaxes;
- `fixtures/names-elf/program.c` linked statically against each musl, and
  against glibc as a control, and stripped.

The image is built from the default `libc.a` and `librelax.a`. Each function of
a stripped program is looked up with the bounds that the unstripped program and
its linker map give. A name is correct if the program has it at that address.
The run fails on a wrong name in a program that links musl, or if a linked
function differs from its library's outside the mask.

### Results (2026-12-26)

Precision is correct names among all names given. Recall is over the C library
functions in the program; "identifiable" are those with enough code.

| Program | Precision | Recall | Recall of identifiable | `librelax.a` named |
|---|---|---|---|---|
| x86-64, same musl | 560/560 (100%) | 549/840 (65.4%) | 549/615 (89.3%) | 11/15 |
| x86-64, musl at `-O2` | 140/140 (100%) | 129/840 (15.4%) | 129/626 (20.6%) | 11/15 |
| x86-64, glibc (control) | 1/2 | - | - | - |
| AArch64, same musl | 581/581 (100%) | 566/827 (68.4%) | 566/639 (88.6%) | 15/15 |
| AArch64, musl at `-O2` | 190/190 (100%) | 175/827 (21.2%) | 175/637 (27.5%) | 15/15 |
| AArch64, glibc (control) | 1/1 (100%) | - | - | - |

- **Same library.** Every identifiable function that was not named is blocked:
  its code, relocated bytes aside, does not tell its name from that of another
  function (66 on x86-64, 73 on AArch64). The rest are too short or only make a
  system call; the 4 unnamed functions of `librelax.a` are too short.
- **Other optimization.** Recall is low: most functions are different code. No
  name was wrong.
- **Masks.** No linked function differed from its library's outside the mask.
- **Control.** The one name that the glibc program does not have is `wcsnlen`
  for `__wcsnlen_generic`: glibc's plain implementation of `wcsnlen` compiles
  to the same 52 bytes as musl's. Identical code cannot be told apart by
  bytes, and the self-identification test sees only the libraries of the
  image. Before AArch64 needed 12 bytes, its control named `__ieee754_sqrt`
  and `__ieee754_sqrtf`, two instructions each, `sqrt` and `sqrtf`; the limit
  removed those two and 7 correct names of the same musl.

| Image | Functions | Identifiable | Usable | Bytes | Root SHA-256 |
|---|---:|---:|---:|---:|---|
| x86-64 | 1,879 | 1,265 | 1,130 | 2,670,592 | `f3d1ec7890396b9bd052fe06dba37777a08c37f963b2c051c7c4087bf6b3c2a4` |
| AArch64 | 1,872 | 1,316 | 1,170 | 2,850,816 | `32308fb54bd78a18a2d94460daa4868fa6e8eae87dd1b6510a75b71ea5d2e3dc` |

The builds are at fixed paths. A second run from scratch gave the same hashes
and counts:

| SHA-256 | x86-64 | AArch64 |
|---|---|---|
| `default/libc.a` | `f727a2d050d641c9c423971fbc664e858cf47bd99545e57150f5ccd09f0ae08a` | `5bbb5b93dc78ebdfc80cad779fb76931427d3930bb4bf9903924481f4736ae1c` |
| `o2/libc.a` | `8d75603effa2eecbd9e909decdc8541508cb1fce1b046f22a80f89f951ead517` | `a38621a3d4f276c69dbdb2100930d9d781e347c116cc9d327ec51b7e4226d22c` |
| `librelax.a` | `b58ebef1319569b6b1942746ceb54848933a415a5bbf2cf3b84ad135343cae03` | `5e573747fa6b603fc0a3170e4ad63b5b4c00ccda451e704d20d41aac9fafc1c3` |
| `default/program.stripped` | `26fdbeeebb59317379c11aadd765f98c9f68a23adc42415dd4ff2e2c9cadadd1` | `7450db81e0fd023c0181c718b8a108cc01dda2e2f82dab3e78d93c9fd308af25` |
| `o2/program.stripped` | `7d288616eeb27dbc860e8a3e18c0775a58e1de26d1e6c47303b3de1c4dd53a3a` | `90f29ead469a11d93d701bb955850da360ca84d27308cd97202a5e2302dc46c1` |
| `glibc/program.stripped` | `d31f3de3a48c9be6a0c69de4846b7f2c70c262229ce96057ca56834be0431fdf` | `90b0f82eca1a5714031655bbf055168d687c91fbc919998af8797748d5a2e67c` |

No image and no third-party binary is committed.

## Rust standard library

`cargo xtask names-eval-rust` needs Docker. For each architecture,
`scripts/rust-std-names-build.sh` installs the pinned rustc 1.100.1 and its
standard library (`toolchains/toolchains.toml`, checked by SHA-256) in the
pinned GCC 14.4.0 container. It builds `fixtures/names-elf/program.rs` with
`-C opt-level=3`, once as that is and once with `-C lto=fat -C codegen-units=1`,
each with the linker that rustc uses by itself.

The image is built from the 27 rlibs of the standard library. Function bounds
come from the symbol table of the unstripped program. A name is right if the
program has it at that address, both demangled without hashes and without the
crate that instantiated a generic function. A function counts as one of the
standard library if the libraries have a function of its demangled name. The
run fails on any wrong name, **so it fails today**.

### Results (2026-12-29)

Precision is over every function that was given a name. Recall is over the
functions of the standard library; "identifiable" are those with enough code.

| Program | Precision | Recall | Recall of identifiable | Other functions |
|---|---|---|---|---|
| x86-64, release | 612/613 (99.8%) | 612/975 (62.8%) | 612/775 (79.0%) | 214 |
| x86-64, fat LTO | 55/59 (93.2%) | 55/740 (7.4%) | 55/621 (8.9%) | 136 |
| AArch64, release | 667/685 (97.4%) | 667/1088 (61.3%) | 667/836 (79.8%) | 215 |
| AArch64, fat LTO | 135/142 (95.1%) | 135/834 (16.2%) | 135/660 (20.5%) | 133 |

- **Wrong names of a release build are generic code.** A function that the
  program instantiates can have the same bytes as one that the standard library
  has under another name: `drop_glue` of two types, or
  `<Box<dyn Error> as Display>::fmt` and `<Formatter as Write>::write_char`. The
  self-identification test sees only the functions of the image, so it cannot
  know of the other name. This is the one wrong name on x86-64 and all 18 on
  AArch64.
- **AArch64 outlined fragments are not named** (see *Names that name nothing*).
  Given as names, they were five wrong names of the AArch64 LTO build. The price
  is in the AArch64 release build: a program that links the prebuilt standard
  library keeps the numbers of its objects, and 23 fragments whose name matched
  the program's are now missed.
- **Fat LTO.** The compiler generates the code of the standard library again, so
  most functions are other bytes than the image holds.
- **Other toolchains.** Only programs of the toolchain that built the image were
  measured.

| Image | Functions | Identifiable | Usable | Bytes | Root SHA-256 |
|---|---:|---:|---:|---:|---|
| x86-64 | 3,842 | 3,072 | 2,108 | 6,668,288 | `6b34bbded8c4c282e93a9cdbe498c42173d5cd9bb4106c0005704ac7e8ab0ba3` |
| AArch64 | 4,101 | 3,261 | 2,239 | 7,110,656 | `1ed4394ad8ffa6c3cc1f0dcb761e22b4657313fb1bec31824af4fd35087b731c` |

The builds are at fixed paths. A second AArch64 run from scratch wrote the same
report, byte for byte. The hashes of the archives, the rlibs and the programs of
a run are in its `report.json`.

## Limits

- **Consumer.** Fission looks names up for x86-64 programs only, and for C
  only in Linux programs. AArch64 images, and lookups for C++ or Rust Linux
  programs, are not used until it does. It also looks up an ELF program only
  if it can tell that it is for Linux, by an OS ABI of GNU, a GNU ABI note or
  glibc symbol versions. The static musl programs measured here have none of
  these, so Fission does not yet name anything in them; the numbers above come
  from this repository's resolver, given the target.
- **Boundaries.** The measurement takes function bounds from the unstripped
  program. A consumer that finds other bounds names less.
- **Other libraries.** Code that two libraries share under two names gets the
  name of the one in the image.
- **Short functions.** The self-identification test sees only the libraries of
  the image, so the small control programs above understate wrong names. A
  getter of one field or a comparison of two pointers has the same bytes in many
  libraries: in links of every member of glibc's `libc.a` or of `libstdc++.a`,
  some such functions get a musl name (a `pthread` attribute getter gets
  `posix_spawnattr_getpgroup`; on AArch64 a C++ `do_is_equal` gets
  `__pthread_equal`). Treat the name of a function of a few instructions as a
  hint.
- **Rewrites that are misses.** Large code model TLS sequences and the
  AArch64 erratum workarounds of a linker change bytes outside the mask, so
  such a function is not found. Compact relocations (`SHT_CREL`) are not read.
- **Tried only for reading.** `libstdc++.a` and glibc's `libc.a` of the GCC
  image, each for x86-64 and AArch64, read without skips. No program was
  measured against them, and LLVM libc and libc++ were not tried. An rlib built
  with `-C linker-plugin-lto` is reported as `llvm_bitcode`.
