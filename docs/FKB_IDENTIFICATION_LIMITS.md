# Which functions bytes can identify

A lookup by bytes compares the code outside the relocation fields. It used to
return every match, however little code that was. In
[FISSION integration](FKB_PERF_09_FISSION.md), ten functions of one binary
matched `zlibVersion` because both are `mov eax, imm32; ret`.

A resolver now returns a match only when the implementation has:

- **at least 8 bytes, if its mask covers none;** or
- **at least 32 bytes outside the mask**, if it covers any
  ([FPK3 spec, section 10.2](FPK3_SPEC.md)).

On the code below, a wrong name would be applied 4 times instead of 249. Of the
155 names in zlib, 4 can no longer be identified at any optimization level:
`get_crc_table`, `zlibVersion`, `zcfree` and `tr_static_init`. They return an
address, call `free`, or do nothing.

## Method

The 419 zlib 1.3.1 implementations (GCC 13.3.0, `O0`, `O2`, `Os`) are matched
against functions of code that holds no zlib. A match with another symbol name
is false. A function with exactly one matching name that is not its own would get
a wrong name, because Fission applies a name only when there is one.

The unrelated code, 142,750 functions counted once per name and code:

- every x86-64 static library of the `gcc:13.3.0` image except `libz.a`, 158
  archives, all optimized builds;
- SQLite, zstd, tree-sitter and AWS-LC compiled in the same image at `O0` and
  `O2`, and at `Os` except AWS-LC.

The second set matters: it has the compiler and the optimization levels of the
knowledge base, so the same idioms.

## Results

A limit is written as (bytes without relocations, bytes outside them). The last
columns count the zlib implementations that a limit drops, out of 152, 130 and
137.

| Limit | False matches | One wrong name | Names lost | Dropped `O0` | `O2` | `Os` |
|---|---:|---:|---:|---:|---:|---:|
| none | 1,116 | 249 | 0 | 0 | 0 | 0 |
| (8, 8) | 157 | 157 | 3 | 3 | 9 | 18 |
| (8, 24) | 6 | 6 | 3 | 5 | 11 | 20 |
| **(8, 32)** | **4** | **4** | **4** | **8** | **13** | **23** |
| (32, 32) | 4 | 4 | 5 | 10 | 19 | 32 |

- **Short code without relocations** collides below 8 bytes, and not above: no
  function without relocations and at least 8 bytes matched.
- **Calls through** need more. At `O0`, `int f(x) { return g(x); }` is 26 bytes,
  22 of them outside the relocation field, and identical for every `g`. Only the
  call target tells such functions apart, and that is what the mask hides. The
  optimized libraries alone showed no collision from 8 bytes on.

## AArch64

These numbers are of x86-64 code. On AArch64 a stub that loads a constant and
returns is two instructions, exactly 8 bytes, so the names-only builder
([names from ELF](FKB_NAMES_ELF.md)) takes a function only from 12 bytes on. It
also leaves out, on both Linux architectures, a function that only makes a
system call, which every runtime has byte for byte. The resolver is unchanged,
and no corpus of AArch64 code has been measured like the one above.

## What this does not solve

- **Long forwarders.** The 4 remaining matches are variadic functions that pass
  their arguments on, like `gzprintf`: over 100 equal bytes and one call. A
  forwarder with more parameters also has more bytes than the limit.
- **The callee is not compared.** Comparing it would need the referenced symbol
  of each relocation in FunctionDB, and the consumer's callees. That is the fix
  for both cases above.
- **One library.** With more libraries in the knowledge base, some of these
  matches get two names and are not applied. Measure again as the corpus grows.

## Reproduce

```sh
docker run --rm --platform linux/amd64 gcc:13.3.0 sh -c \
  'find /usr/lib /usr/local/lib /usr/local/lib64 -name "*.a" -type f -print0 |
   tar --null -T - -cf -' | tar -xf - -C ARCHIVES
cargo xtask measure identification-collisions \
  --generation datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0 \
  --archives ARCHIVES --exclude libz.a
```

For the second set, compile C projects with the same image, put their objects
in archives, and pass that directory as another `--archives`.

The versions of the projects of the second set and their build commands were not
recorded, so the table above cannot be repeated exactly. The archives of the
image alone are pinned: they give 158 archives and 120,402 functions, with 390
false matches and 46 wrong names without a limit and none from (8, 8) on. The
names lost and the implementations dropped depend only on the knowledge base and
equal those of the table.
