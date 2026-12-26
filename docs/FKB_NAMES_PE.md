# Names from the Microsoft runtime in Windows programs

`cargo xtask names-eval-pe` measures what a
[names-only image](../rust/fission-kb/README.md#names-only-images) of the
Microsoft C runtime, UCRT and STL libraries names in x86-64 Windows programs,
and whether it names any function wrong:

```sh
cargo xtask names-eval-pe --image msvc.fpk3 --programs <dir>
```

The image is one that `fpk3 names` built from your own libraries;
`msvc.fpk3.records.jsonl` is read from beside it. The directory holds
`<name>.exe` programs, each with the `<name>.map` of `link /MAP`. The programs
are read, never run. The report goes to `target/names-eval-pe/report.json`, or
to `--report`. A wrong name is a result: it does not fail the command. Neither
the libraries, the image nor a program is part of this repository.

## What is measured

- **Truth.** The public and static symbols of the linker map, with their
  addresses and their `Lib:Object`. All names at one address are right, as
  identical code folding leaves several. A function is an address with a symbol
  that the map marks `f`, and it is a library function if one of its symbols is
  of `libcmt`, `libvcruntime`, `libucrt`, `libcpmt`, `libconcrt` or another
  Microsoft runtime library.
- **Identifiable.** The image holds a function of the same library, object and
  name: of the program's toolset if the image has that library of it, else of
  any version. The image holds exactly the library functions with enough code to
  identify.
- **Controls.** A program whose name states a toolset (`crt-14.16.27023-O2`)
  that the image has no library of.
- **Lookup.** `KnowledgeResolver::open_fpk3` and `identify_function_bytes` with
  the x86-64 Windows target. A name is given if the usable matches have one.
- **Bounds.** Every function is looked up twice, without the `int3` that
  follows it:
  - *map*: from a function to the next one, the first symbol of another object,
    or the end of its contribution;
  - *`.pdata`*: the exception directory, with chained entries that follow their
    function joined to it. Leaf functions have no entry there.

## Results (2026-12-26)

The image was built from the `libcmt`, `libcpmt`, `libconcrt`, `libvcruntime`,
`msvcrt` and `vcruntime` of toolsets 14.29.30133, 14.36.32532, 14.38.33130,
14.40.33807 and 14.44.35207 and the `libucrt` of SDK 10.0.22621.0. Of their
105,178 functions, 58,351 have enough code to identify and are in the image,
and 31,539 of those are usable: the others are not told from another name.

The programs are a C program that uses files, time, strings, sorting and
`setjmp`, and a C++ program that uses containers, `regex`, threads, streams,
`filesystem` and exceptions, each linked statically (`/MT`) at `/O2` and `/Od`
by toolsets 14.29.30133, 14.44.35207 and, as controls, 14.16.27023. `/O2` and
`/Od` change the program's own code, not the libraries', so the two are not
independent measurements.

| Programs | Bounds | Library functions | Identifiable | Right | Wrong | Recall of identifiable | Precision | Other functions named right / wrong |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| 14.29 and 14.44 (8) | map | 6,423 | 4,892 | 4,178 | 0 | 85.4% | 100% | 19 / 4 |
| 14.29 and 14.44 (8) | `.pdata` | 6,423 | 4,892 | 3,732 | 0 | 76.3% | 100% | 7 / 4 |
| 14.16, control (4) | map | 5,317 | 3,814 | 2,582 | 4 | 67.7% | 99.8% | 7 / 2 |
| 14.16, control (4) | `.pdata` | 5,317 | 3,814 | 2,238 | 4 | 58.7% | 99.8% | 3 / 2 |

Right names of identifiable functions, and wrong names of library functions:

| Program | Library functions | Identifiable | map: right | `.pdata`: right | Wrong |
|---|---:|---:|---:|---:|---:|
| `crt-14.29.30133-O2` | 726 | 564 | 483 | 427 | 0 |
| `crt-14.29.30133-Od` | 727 | 565 | 484 | 428 | 0 |
| `crt-14.44.35207-O2` | 725 | 559 | 477 | 428 | 0 |
| `crt-14.44.35207-Od` | 725 | 559 | 477 | 428 | 0 |
| `stl-14.29.30133-O2` | 885 | 666 | 571 | 508 | 0 |
| `stl-14.29.30133-Od` | 889 | 669 | 573 | 509 | 0 |
| `stl-14.44.35207-O2` | 872 | 654 | 556 | 502 | 0 |
| `stl-14.44.35207-Od` | 874 | 656 | 557 | 502 | 0 |
| `crt-14.16.27023-O2` (control) | 734 | 560 | 440 | 388 | 0 |
| `crt-14.16.27023-Od` (control) | 735 | 561 | 441 | 389 | 0 |
| `stl-14.16.27023-O2` (control) | 1,923 | 1,346 | 850 | 730 | 2 |
| `stl-14.16.27023-Od` (control) | 1,925 | 1,347 | 851 | 731 | 2 |

- **Same toolset, map bounds.** Of the 714 identifiable functions that were not
  named, 694 are blocked: their code, relocated bytes aside, does not tell their
  name from another. 16 are bounded too long, by filler that mixes `int3` with
  long `nop`s. 4 are small `.text$di` stubs that the map lists under the name of
  the `??__F` function that they register.
- **`.pdata` bounds.** 1,291 of the 6,423 library functions have no entry. 20
  identifiable ones are assembly routines whose entry covers less than the
  function in the library.
- **Padding.** Only `int3` is taken off, as when the image is built. Taking the
  long `nop`s off too finds the over-long ones but loses more: some assembly
  functions of the libraries end in `nop`s. With map bounds, right names fell
  from 4,178 to 4,162 in the programs and from 2,582 to 2,564 in the controls.
- **Controls.** The UCRT of the controls is recalled like that of the others
  (1,600 of 1,865, 85.8%), so for UCRT they are no control. In the libraries of
  the toolset, map bounds recall 982 of 1,949 (50.4%), against 999 of 1,189
  (84.0%) in the same toolset.

### Wrong names

| Function, by the map | Named | Bytes | Where |
|---|---|---:|---|
| `??_G_Node_back@std@@UEAAPEAXI@Z` (folded with 7 more, below) | `??_GUMSSchedulingContext@details@Concurrency@@QEAAPEAXI@Z` | 43 | the program's object, `stl-*-O2` of all three toolsets |
| `??_G_Root_node@std@@UEAAPEAXI@Z` = `??_E_Root_node@std@@UEAAPEAXI@Z` | `??_GRealizedChore@details@Concurrency@@UEAAPEAXI@Z` | 43 | the program's object, `stl-*-O2` of all three toolsets |
| `?do_wait@@YAHPEAU_Cnd_internal_imp_t@@PEAU_Mtx_internal_imp_t@@PEBUxtime@@@Z` | `_Cnd_timedwait` | 232 | `libcpmt`, `stl-14.16` |
| `??_G?$shared_ptr@V__ExceptionPtr@@@std@@QEAAPEAXI@Z` | `??_G?$shared_ptr@$$CBU_EXCEPTION_RECORD@@@std@@QEAAPEAXI@Z` | 124 | `libcpmt`, `stl-14.16` |

The other 7 names of the first row are `??_E_Node_back`, `??_E_Node_capture`,
`??_G_Node_capture`, `??_E_Node_end_group`, `??_G_Node_end_group`,
`??_E_Node_end_rep` and `??_G_Node_end_rep`, all `@std@@UEAAPEAXI@Z`.

- The first two are deleting destructors that the compiler wrote into the
  program's object from the headers. Their 43 bytes are those of a destructor in
  `libconcrt`, which the 14.29 and 14.44 programs do not even link. The
  self-identification test sees only the libraries of the image.
- The last two are functions of the 14.16 libraries whose bytes a later toolset
  has under another name.

## Limits

- Two programs stand for all programs.
- Map bounds are the best case: a consumer knows each function's start.
- The image and the programs have one UCRT.
- The names that identical code folding leaves at one address all count as
  right, whichever of them the image gives.
