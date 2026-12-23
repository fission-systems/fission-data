# FKB-PERF-09: FPK3 in Fission

Fission reads FPK3 images. With one instead of a generation directory it prints
the same answers, and the time that the knowledge base adds to decompiling one
function of a zlib binary falls from about 250 ms to 1 to 3 ms. A larger image
exposed a cost in Fission itself, which is fixed: with 100,141 functions in the
image, decompiling a whole binary took 29 s, and now takes 2.4 s.

## What changed

In Fission:

- **`FISSION_FKB_GENERATION` may name an FPK3 image** as well as a generation
  directory.
- **`FISSION_FKB_IMAGE_ROOT` pins its root digest.** An image with another root is
  refused, and so are an empty or malformed digest and a directory. Without a root
  the whole image is validated when it is opened.
- **A knowledge base that does not open is reported**, once. Before, Fission
  ignored it silently and tried again for every query.
- **Struct layouts are resolved once per run.** Fission asks for all structs of
  the knowledge base to report which ones a function used, and it did so for every
  function. It also searched the function's code once per struct name; now it
  splits the code into words once.

Here:

- **The reader compiles for WebAssembly.** Fission's browser build uses it. The
  reader had reads at an offset only for Unix and Windows.

## Results

`benchmarks/fission_fkb_ab.py` runs one `fission_cli` (`quick-release` profile)
with different knowledge bases on stripped zlib 1.3.1 binaries. These contain the
code that the knowledge base describes, so they test the reader, not how well the
knowledge generalizes.

**The answers are the same** with the generation, the image, and the pinned image:
code and `knowledge_provenance`, for 437 functions in three binaries, and in every
run. For example, 115 names and 113 prototypes are applied at `O2`.

Median wall time for one function, 12 runs:

| Binary | No knowledge | Generation | Image | Image, pinned |
|---|---:|---:|---:|---:|
| `O0` | 391 ms | 642 ms | 413 ms | **393 ms** |
| `O2` | 312 ms | 567 ms | 337 ms | **315 ms** |
| `Os` | 168 ms | 424 ms | 194 ms | **169 ms** |

Peak memory is about 100 MiB lower than with the generation.

Median wall time for all functions, 3 runs:

| Binary | No knowledge | Generation | Image | Image, pinned |
|---|---:|---:|---:|---:|
| `O0` | 3.42 s | 3.60 s | 3.42 s | 3.32 s |
| `O2` | 1.86 s | 2.31 s | 1.95 s | 1.96 s |
| `Os` | 2.46 s | 2.78 s | 2.51 s | 2.51 s |

### A larger knowledge base

The same `O2` binary with a synthetic image of 100,141 functions (239 copies of
zlib, 402 MB). The answers did not change with the fix.

| | No knowledge | Pinned, before | Pinned, now | Not pinned, now |
|---|---:|---:|---:|---:|
| All functions | 1.9 s | 29.2 s | **2.4 s** | 8.6 s |
| One function | 0.32 s | 0.77 s | 0.58 s | 6.8 s |

- **Large images need a pinned root.** Without one, each run validates the whole
  image, which takes about 6 s here.
- **The remaining 0.26 s is one read of all structs.** It grows with the
  knowledge base, so it would be seconds at a million functions.

### FreshBench

`freshbench sweep run` on a sample of FreshBench's M1 corpus: 48 binaries for four
architectures, 910 functions.

| | No knowledge | Generation | Image, pinned |
|---|---:|---:|---:|
| Rows whose output differs from "no knowledge" | - | 0 | 0 |
| CPU time | 180.0 s | 191.0 s | 179.5 s |

- **This shows that nothing breaks, not that knowledge helps.** The knowledge base
  has only zlib built by GCC 13.3, and nothing from it was applied. The scores are
  therefore those of Fission without knowledge.
- **There were ten false matches, and only luck kept them out of the output.** Ten
  functions of one binary match both `get_crc_table` and `zlibVersion`. Those return
  an address: `mov eax, imm32; ret`, 6 bytes, of which a relocation covers 4. So
  does every function that returns a constant, such as `return -1;`. Fission applies
  no name when there are two. With only one of the two in the knowledge base, it
  would have given ten functions a wrong name.
- **Most of the sample never asks.** Only x86-64 Linux programs do. Of the 12
  x86-64 binaries, the 8 shared libraries do not count as Linux: Fission looks for
  `.note.ABI-tag`, which linkers add to programs but not to shared libraries.
- CPU time varied by about 5% between equal runs, so the differences above are
  partly noise.

These are local diagnostics, not FreshBench results.

## What is left

1. **Do not identify functions by too few bytes.** This should come before the
   corpus grows. Of the 419 zlib implementations, 30 have fewer than 8 bytes that no
   relocation covers, and some have 2. `zcfree` at `O2` has 4 (`mov rdi, rsi; jmp`)
   and is the only name for its code, so any function that passes its second argument
   on gets that name.
2. **Recognize shared libraries as Linux** in Fission. Without this, no corpus
   helps them.
3. **Look up structs by name.** Fission needs only the structs that a function's
   types name. That takes a resolver query for the structs of one name, and it
   removes the cost that still grows with the knowledge base.
4. **Measure the effect on quality** once the corpus holds libraries and compilers
   that the evaluation binaries use.
5. **Install the image** through `resources.lock`, which then pins the root, as
   [ADR 0002](adr/0002-fpk3-distribution.md) describes.

## Reproduce

```sh
cargo run --release --features writer --bin fpk3 \
  --manifest-path rust/fission-kb/Cargo.toml -- \
  build datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0 zlib.fpk3
python3 benchmarks/fission_fkb_ab.py --cli FISSION_CLI \
  --generation datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0 \
  --image zlib.fpk3 --image-root ROOT_SHA256 BINARY...
```

`fpk3 build` prints the root digest. `benchmarks/functiondb_effectiveness.py`
builds the binaries. Omit `--generation` for an image of the `scale_image` example.
The measurements ran on a shared laptop, with the arms taking turns.
