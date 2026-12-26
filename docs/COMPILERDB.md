# CompilerDB

CompilerDB records what a pinned compiler does: who it is, how it lays out
types, where it puts arguments and return values, and which hardening and code
generation options it applies when nobody asks. Every value comes from
compiling and running probe programs with that compiler, inside its container.
Nothing is copied from documentation or written by hand.

The toolchains are the ones of [`toolchains/toolchains.toml`](../toolchains/README.md).

## Records

The dataset is `datasets/fkb/compilerdb/abi-probe/1.0.0/`, in the FKB v2
envelope with FPK2 tables:

| Table | Records |
|---|---|
| `libraries` | `library:native:fkb-abi-probe:1.0.0`, the probe programs and their digests |
| `compilers` | one `compiler` record per toolchain and platform, and one `build` record for each of `-O0` and `-O2` |
| `provenance` | source, license, toolchain and measurement evidence, and test attestations of `fkb-compilerdb-probe` |

A **compiler** record holds:

- the descriptor that its id is derived from: version, vendor, target triple,
  front end and back end (with assembler and linker), host platform, SHA-256
  of the compiler executables, and the image and archive digests;
- `abi`: the `abi_ref` of its target (`abi:sysv-amd64` or `abi:aapcs64`), the
  size and alignment of types and records, member offsets, properties of the
  implementation, the location of every argument and return value of the probed
  signatures, the registers a call preserves, and whether a leaf function uses
  a red zone;
- `target_options`: the CPU and ABI options that the driver passes to its
  front end when asked for nothing. `gcc -Q --help=target` is not used: GCC 11
  for AArch64 names the first CPU of its table there, not the one it compiles
  for.

A **build** record holds what the compiler does at one optimization level with
no other flag: `codegen` (stack protector, fortified calls, stack probing,
landing pad instruction, frame pointer, common symbols, unwind tables), `link`
(PIE, RELRO, immediate binding, stack permissions, build id, hash tables), the
`.comment` strings of the executable and the predefined macros.

## How the values are measured

- **Calling convention.** Both directions are measured from the side of the
  code that the probed compiler generates. An assembly routine puts a different
  marker in every argument register and stack word and calls a compiled
  function; another returns with a marker in every return register to compiled
  code. What that code reads from a parameter or a result names the place the
  compiler takes it from, whatever copies it leaves in other registers on the
  way. The measurement is taken at `-O0` and `-O2` and must be the same.
- **Preserved registers.** Sentinels are set in the general registers around a
  call of a function that keeps more values alive than there are registers.
- **Defaults.** `defaults.c` is compiled without flags and read with `objdump`
  and `readelf`. Each detector is first checked against builds that switch the
  feature on and off; if it does not see the difference, the probe fails.
- **Identity.** The version and the target triple that the compiler reports
  must be those of the pin, or the probe fails.

A measurement that cannot be made is an error, never a guess.

## Probing and rebuilding

A probe writes an observation below `fixtures/compilerdb/observations/`, a
JSON file with everything that was measured and the commands that measured it,
and rebuilds the dataset. It needs Docker, and for Clang a download of the
pinned release into `upstream/toolchains/`.

```sh
cargo xtask compilerdb probe --toolchain gcc-14.4.0
cargo xtask compilerdb probe --platform linux/arm64 --toolchain gcc-14.4.0
cargo xtask compilerdb probe --check          # measure again and compare
cargo xtask compilerdb build                  # dataset from the observations
```

The dataset is built from the observations alone, so it is rebuilt byte for
byte without Docker. `cargo xtask validate` and the tests compare the committed
files with that rebuild, and refuse an observation that was taken from other
probe sources, in another image, or that disagrees with the pins.

`probe --check` is the only test of the measurements themselves. CI does not
run it.

## What the records do not say

- The images are the Docker Official `gcc` images and the LLVM release
  archives. Their defaults are those of the upstream projects. A distribution
  compiler of the same version usually switches on more hardening (PIE, stack
  protector, `_FORTIFY_SOURCE`, landing pads), and these records say nothing
  about it.
- Clang runs in the pinned `gcc:14.4.0` image and uses the C library, linker,
  startup files and libgcc of its Debian base, not of the GCC 14.4.0 built in
  that image. `gcc_installation` records which it chose.
- The zlib datasets describe GCC 13.3.0 by family, version, vendor, target and
  front end only, so their compiler record has another id than the record of the
  same compiler here, whose descriptor also has the back end and the executable
  and package digests. Nothing links the two ids.
- An `abi_ref` has no record of its own. Its facts are the `abi` of the
  compiler records for that target: the FKB v2 and FPK3 record kinds of the
  compiler domain are only `compiler` and `build`.
- The x86_64 observations were measured with the programs running under
  emulation on an arm64 host. The emulator runs the same instructions, but
  `probe --check` on an x86_64 host has not been run.
- Only C is probed. C++ ABI facts (name mangling, class layout, exception
  handling) are not covered.
