# zlib 1.2.13 vs 1.3.1: cross-version knowledge overlap

Measurement behind [ADR 0001](adr/0001-version-independent-knowledge-identity.md).
It answers one question: how much FKB knowledge produced for zlib 1.3.1 could
be shared with zlib 1.2.13 if canonical identities did not embed the library
version?

Nothing here is committed data. zlib 1.2.13 was built out of tree with a
scratch catalog. `catalog/`, `databases/` and `datasets/` are unchanged.

## Inputs

| Input | Value |
|---|---|
| Old version | zlib 1.2.13, `zlib-1.2.13.tar.gz`, 1,497,445 bytes, SHA-256 `b3a24de97a8fdbc835b9833169501030b8977031bcb54b3b3ac13740f846ab30` |
| 1.2.13 verification | Detached signature `zlib-1.2.13.tar.gz.asc` from the GitHub release verified with GnuPG: good signature by DSA key `5ED46A6721D365587791E2AA783FCD8E58BCAFBA` (Mark Adler), key fetched from keys.openpgp.org. The same key also verifies the release signature of the already-pinned 1.3.1 archive. The bytes are identical to `https://zlib.net/fossils/zlib-1.2.13.tar.gz`. Tag `v1.2.13` is tag object `f0def284228615ddee0bf462ef856fd426ceb7e1`. |
| New version | zlib 1.3.1, as pinned in `catalog/sources.toml` |
| Toolchain | `catalog/sources.toml` `[toolchain] function_toolchain_image` (gcc:13.3.0, linux/amd64). Flags are the same for both versions: `-g -O{0,2,s} -fno-ident`. |
| Extractors | Unmodified `tools/build_functiondb.py` and `tools/build_typedb.py`, run with `--root` pointing at a scratch catalog |
| Generation | `datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0/` at commit `a86605f` (1,763 entities: 767 `shared`, 996 `build_scoped`) |
| SemanticDB facts | 1,406 facts in 94 annotation files (88 with facts). It was measured before it was committed and is byte-identical to the set merged in #27 (SHA-256 of the sorted files concatenated: `e508d1b71e41e1160844a2a63592b9f9b14a71460c58b75042365066c08a5431`). The committed set at `a86605f` has 146 facts; its results are listed separately. |

Rebuilding 1.3.1 with the scratch catalog reproduced all six committed
FunctionDB/TypeDB JSONL files byte for byte. The 1.2.13 builds are
deterministic too: two independent runs produced identical files. The tool
re-derives the 1.3.1 canonical IDs and checks them against the committed
generation. `fndef` (156), `fninst` (156), `fnimpl` (419), `symbol` (156),
`typedef` (202) and `typelayout` (565) match exactly, and the 3 library
`build` IDs are a subset of the committed 6 (the other 3 are runtime-fixture
builds).

1.2.13 dataset digests (SHA-256 of `functions.jsonl` / `types.jsonl`):

| Opt | functions.jsonl | types.jsonl |
|---|---|---|
| O0 | `05543af872b9fad323587a12605feb0bf96483001c09954efed1803a5a24e6c2` (151) | `ceef432acae33bec5aff455784436294f89f76cf8ee52b438a19292860dc1000` (201) |
| O2 | `e41bcce64bb39ac5f40a605ee7f7b02c27a625d09b2367b874d255c7ba0484c4` (129) | `5a3ec4b1776012e94615389cd22e7ecca0230085f5e60d39a50e1f97dd7b3416` (177) |
| Os | `bbf95c6eab1d0845a592126551b38c0850bbe2ecaa212b97a301a7b639d141d4` (136) | `6f716c0533373f05efdd3d3b8a301e621fa0c3846f3088621b3516291c9472d6` (184) |

No extractor workaround was needed: neither builder contains anything specific
to 1.3.1. One header-parsing difference matters only for the measurement:
zlib 1.2.13 declares the variadic `gzprintf` and `gzvprintf` with
`Z_ARG((...))` rather than `OF((...))`. The public-API regex in
`tools/build_semanticdb.py` does not match that form, so it would miss these
two functions on 1.2.x headers. The measuring tool,
`tools/measure_version_overlap.py`, accepted both forms.

## Results

Percentages are relative to each side (old = 1.2.13, new = 1.3.1).
"Shared" means the same key on both sides.

### Summary

| Domain | 1.2.13 | 1.3.1 | Shared, current IDs | Shared, version-free key | % of old | % of new |
|---|---:|---:|---:|---:|---:|---:|
| TypeDB structural (`typedef`) | 201 | 202 | 0 | 201 | 100.0 | 99.5 |
| TypeDB layout, O0 | 201 | 202 | 0 | 201 | 100.0 | 99.5 |
| TypeDB layout, O2 | 177 | 178 | 0 | 177 | 100.0 | 99.4 |
| TypeDB layout, Os | 184 | 185 | 0 | 184 | 100.0 | 99.5 |
| Function declarations (`fndef`), all | 155 | 156 | 0 | 155 | 100.0 | 99.4 |
| `fndef`, public API (zlib.h) | 88 | 88 | 0 | 88 | 100.0 | 100.0 |
| `fndef`, other external (`ZLIB_INTERNAL`) | 11 | 12 | 0 | 11 | 100.0 | 91.7 |
| `fndef`, static | 56 | 56 | 0 | 56 | 100.0 | 100.0 |
| `fninst` | 155 | 156 | 0 | 155 | 100.0 | 99.4 |
| Symbols, all | 155 | 156 | 0 | 155 | 100.0 | 99.4 |
| Symbols, exported (non-local) | 99 | 100 | 0 | 99 | 100.0 | 99.0 |
| Symbols, local | 56 | 56 | 0 | 56 | 100.0 | 100.0 |
| Public API names in zlib.h | 94 | 94 | n/a | 94 | 100.0 | 100.0 |
| Implementations O0, same `normalized_code_sha256` | 151 | 152 | 0 | 107 | 70.9 | 70.4 |
| Implementations O2, same `normalized_code_sha256` | 129 | 130 | 0 | 113 | 87.6 | 86.9 |
| Implementations Os, same `normalized_code_sha256` | 136 | 137 | 0 | 106 | 77.9 | 77.4 |
| SemanticDB facts re-citable verbatim | n/a | 1,406 | 0 | 210 | n/a | 14.9 |
| SemanticDB records (one per annotated API) | 94 | 94 | 0 | 94 | 100.0 | 100.0 |

### 1. Current scheme: entity-ID overlap

Every library-scoped namespace has an overlap of **0**: `fndef`, `fninst`,
`fnimpl`, `symbol`, `typedef`, `typelayout`, library `build`,
`library:native:zlib:<version>` and `semantic:zlib:<version>:<symbol>`. Two
entities of a two-version generation would be shared already, because their
IDs never contained the library version: the `compiler:gcc:sha256:…`
descriptor and the `pattern:c:function-start:…` rule.

The digest after `:sha256:` is already version-free for three namespaces. The
key preimage contains the declaration, not the library version, so only the ID
prefix differs:

| Namespace | Digest-only overlap |
|---|---|
| `fndef` | 155 (100.0% of old, 99.4% of new) |
| `symbol` | 155 (100.0% / 99.4%) |
| `typedef` | 201 (100.0% / 99.5%) |
| `fninst`, `fnimpl`, `typelayout`, `build` | 0 |

The version enters those last four by chaining. `fninst` hashes the full
`fndef:zlib:<version>:…` string. `fnimpl` and `typelayout` hash a `build:` ID,
and the build key contains the library version and the source archive digest.

### 2. TypeDB

- Structural: all 201 types of 1.2.13 are identical in 1.3.1, measured as
  (kind, qualified name, `structural_sha256`). By kind:
  - struct: 9/9 (100%);
  - typedef: 42/42 (100%);
  - prototype: 150 of 150 old / 151 new (100% / 99.3%).

  There are no named enum or union records on either side: zlib's enums are
  anonymous and reached through `typedef`s such as `inflate_mode` and
  `block_state`. The only new type is the prototype of
  `gz_intmax(void)`. In 1.2.13 that function is compiled only when `INT_MAX`
  is undefined; in 1.3.1 it is compiled unconditionally.
- Notable public and internal types are unchanged, including member names and
  source spellings, which `structural_sha256` does not cover: `z_stream_s`,
  `gz_header_s`, `gzFile_s`, `internal_state` (`deflate_state`),
  `inflate_state`, `config_s`, `ct_data_s`, `tree_desc_s` and
  `static_tree_desc_s`. No parameter name or parameter type spelling changed
  in any prototype either.
- Layouts per optimization level match the structural result exactly (table
  above).
- Layout payloads collapse much further than per-version sharing alone:
  across 3 builds × 2 versions there are 1,127 layout records, but only **202**
  distinct (type, `layout_sha256`) pairs. Every type has one layout per ABI,
  whatever the version or optimization level.
- Source locations differ for 176 of the 201 shared types (87.6%).

### 3. Function declarations and symbols

- `fndef`-equivalent (normalized name, scope, canonical parameter and return
  types; parameter names are excluded by identity ruleset 1.1.0): 155 of
  155 / 156. No same-name declaration changed. The only addition is
  `gzlib.o:gz_intmax`; nothing was removed.
- The public API set in zlib.h is identical (94 names). After DWARF
  normalization no API prototype changed, even though 1.3 rewrote every
  definition from K&R to ANSI and removed the `OF()` wrappers. Six API names
  have no FunctionDB record in this build: the macros `deflateInit`,
  `deflateInit2`, `inflateInit`, `inflateInit2` and `inflateBackInit`, and the
  Windows-only `gzopen_w`.
- Symbols (`c-plain`, linkage scope, object scope for locals) give the same
  numbers: 155 shared, of which 99 are exported and 56 local.
- Source locations differ for all 155 shared functions (100%).

### 4. Implementations

Raw `code_sha256` and relocation-normalized `normalized_code_sha256` give
identical counts at every optimization level.

| Opt | Present in both | Same code | % old | % new | API functions same / both | Distinct normalized bodies shared |
|---|---:|---:|---:|---:|---:|---:|
| O0 | 151 | 107 | 70.9 | 70.4 | 57 / 88 | 104 of 148 / 149 |
| O2 | 129 | 113 | 87.6 | 86.9 | 74 / 88 | 107 of 123 / 124 |
| Os | 136 | 106 | 77.9 | 77.4 | 62 / 88 | 105 of 135 / 136 |

Across both versions and all three builds, 835 implementation records hold 490
distinct normalized code bodies.

Source text against code, for functions present in both versions:

| Opt | Same body, same code | Same body, different code | Body changed, same code | Body changed, different code |
|---|---:|---:|---:|---:|
| O0 | 103 | 36 | 4 | 8 |
| O2 | 109 | 8 | 4 | 8 |
| Os | 102 | 22 | 4 | 8 |

"Same body, different code" is not a codegen change. GCC resolves calls to a
`static` function in the same `.text` section at assembly time, without a
relocation. The call displacement therefore changes when neighbouring code
moves, and relocation normalization cannot mask it. Example from O2
`gzread.o`: `gzdirect` has an identical body in both versions, but its
`call gz_look` encodes `e8 ad f5 ff ff` in 1.2.13 and `e8 6d f5 ff ff` in
1.3.1. Implementation identity across versions is therefore noisier than
source identity.

At O2, the functions whose code changed are `_tr_flush_block`,
`_tr_stored_block`, `deflate`, `deflateBound`, `deflateCopy`, `deflateEnd`,
`deflateInit2_`, `deflateParams`, `gzbuffer`, `gzdirect`, `gzgets`,
`gzsetparams`, `gzungetc`, `inflatePrime`, `inflateSync` and `zError`. They
are the only code-level discriminators between the two versions: 17 bodies
occur only in 1.3.1 and 16 only in 1.2.13.

### 5. SemanticDB: evidence re-citation

For each 1.3.1 fact, the tool checks whether every cited line range's exact
text occurs verbatim in the same 1.2.13 file, at any line offset. Each
citation's SHA-256 is first re-verified against the 1.3.1 source.

| Annotation set | Facts | Re-citable, unique match | Re-citable, some range ambiguous | Manual review | Re-citable if body-anchored (diagnostic) |
|---|---:|---:|---:|---:|---:|
| Current main (1,406-fact set) | 1,406 | 156 (11.1%) | 54 (3.8%) | **1,196 (85.1%)** | 1,165 (82.9%) |
| Earlier main (`a86605f`) | 146 | 3 (2.1%) | 2 (1.4%) | 141 (96.6%) | 120 (82.2%) |

Evidence ranges (1,406-fact set, 396 distinct):

| Range status | Count |
|---|---:|
| Found once | 189 |
| Found more than once | 43 |
| Not found | 164 |

Of the 232 ranges found, only 8 are at the same line numbers, so
line-number-based carry-over would fail almost everywhere. The 164 ranges not
found break down by cause:

| Cause of "not found" | Ranges |
|---|---:|
| Range includes a function definition header; the body lines alone are found (K&R → ANSI rewrite only) | 117 |
| Range includes a function header and the body text also changed | 11 |
| Text changed, no header involved | 36 (23 in zlib.h, mostly prototype declarations that lost `OF()`; others in `deflate.c`, `inflate.c`, `gzread.c`, `gzwrite.c`, `crc32.c`, `zconf.h`, `zutil.h`) |

The "body-anchored" column is a diagnostic. It counts a fact as re-citable if
every range is found once the function-header lines are dropped. It is not an
automatic re-citation rule.

No annotated API has every one of its facts re-citable (0 of 88 APIs with
facts).

Per API (94 annotated symbols), comparing the full function definition text
and the body text between braces:

| Status | APIs |
|---|---:|
| Identical definition text | 0 |
| Identical body, header changed (K&R → ANSI) | 79 |
| Body changed (`deflateBound`, `deflateCopy`, `deflateInit2_`, `deflatePrime`, `gzbuffer`, `gzsetparams`, `gzungetc`, `inflatePrime`, `inflateSync`) | 9 |
| No function record (macros, `gzopen_w`) | 6 |

The 79 APIs with identical bodies carry 1,224 facts, of which only 168 are
re-citable verbatim. Their evidence also cites signatures, zlib.h prototype
text, callees and macros. An identical body text is not enough to carry a
fact; an identical caller body can sit on top of a changed callee.

### 6. Storage effect

Entity counts for a generation holding both versions, each with O0/O2/Os.
1.2.13 domains without measured data are assumed to have the same counts as
1.3.1: runtime plans and observations (6), runtime-fixture builds (3), the
library package (1) and semantic records (94).

| Scheme | Entities | Saved | Extra rows |
|---|---:|---:|---|
| Current (version in every ID) | 3,514 (1,763 + 1,753 − 2 already shared) | n/a | n/a |
| Version-free structural/declaration identity (ADR option B) | 2,754 | 760 (21.6%) | 1,524 per-version applicability rows |
| B plus ABI-keyed, content-addressed layouts (ADR option C) | 1,829 | 1,685 (48.0%) | 1,524 applicability rows plus 1,127 per-build layout observation rows |

The entities that become shared under B are:

| Entity | Shared |
|---|---:|
| `fndef` | 155 |
| `fninst` | 155 |
| `symbol` | 155 |
| `typedef` | 201 |
| Semantic records | 94 |

Implementations (835) stay per build in every scheme. A content-addressed
payload store would hold 490 distinct code bodies for them.

## Caveats

- One target (linux-x86_64, GCC 13.3.0) and one version pair. 1.3 lies between
  the two versions and was not measured. Nothing here supports assuming
  compatibility for unmeasured versions.
- TypeDB sees only the types of the configured build. Fields behind
  alternative preprocessor branches, such as `LIT_MEM` in 1.3.1's
  `deflate_state`, are not compared.
- The re-citation check is textual. A verbatim match is necessary for
  carrying a fact, not sufficient. Code the fact does not cite (configuration
  macros, callees) can still differ.
- The C definition locator in the tool is a heuristic parser: comments,
  strings and preprocessor lines are masked, and `#if` branch strategies are
  tried in turn. It locates every FunctionDB function in both trees; the
  unit tests cover the K&R and ANSI forms.
- The FunctionDB, TypeDB and entity-count numbers use the generation
  committed at `a86605f` (1,763 entities). #27 adds one PatternDB record
  (1,764 entities) and touches none of the measured domains.

## Reproduction

Run the following from the repository root, with Docker and GnuPG available.
The sequence uses the Python builders and the measuring tool that produced these
numbers. They were removed afterwards (ADR 0004), so run it in a checkout of
commit `a044ade`, which has all of them. The 1.3.1 archive must be in
`upstream/inputs/` (`python3 tools/fetch_sources.py --dest upstream/inputs` in
that checkout). `SCRATCH` must be an empty directory outside the repository.

```sh
set -eu
SCRATCH=${SCRATCH:?set SCRATCH to an empty directory outside the repository}
mkdir -p "$SCRATCH"/inputs "$SCRATCH"/root/catalog "$SCRATCH"/out "$SCRATCH"/sig

# 1. Fetch and verify zlib 1.2.13 (tarball and detached signature).
base=https://github.com/madler/zlib/releases/download/v1.2.13
curl -fsSL -o "$SCRATCH/inputs/zlib-1.2.13.tar.gz" "$base/zlib-1.2.13.tar.gz"
curl -fsSL -o "$SCRATCH/sig/zlib-1.2.13.tar.gz.asc" "$base/zlib-1.2.13.tar.gz.asc"
echo "b3a24de97a8fdbc835b9833169501030b8977031bcb54b3b3ac13740f846ab30  $SCRATCH/inputs/zlib-1.2.13.tar.gz" | shasum -a 256 -c -
export GNUPGHOME=$(mktemp -d)  # short path: gpg-agent sockets have a length limit
curl -fsSL https://keys.openpgp.org/vks/v1/by-fingerprint/5ED46A6721D365587791E2AA783FCD8E58BCAFBA | gpg --import
gpg --verify "$SCRATCH/sig/zlib-1.2.13.tar.gz.asc" "$SCRATCH/inputs/zlib-1.2.13.tar.gz"
cp upstream/inputs/zlib-1.3.1.tar.gz "$SCRATCH/inputs/"

# 2. Scratch catalog: the committed 1.3.1 source/builds plus 1.2.13 copies
#    with identical toolchain and flags. Nothing is written to catalog/.
python3 - "$SCRATCH" <<'PY'
import pathlib, sys, tomllib
scratch = pathlib.Path(sys.argv[1])
text = pathlib.Path("catalog/sources.toml").read_text()
head, rest = text.split("[[source]]", 1)
body = ("[[source]]" + rest).split("[[semantic_build]]")[0]
old = (body.replace("1.3.1", "1.2.13")
       .replace("925af44f3cde53c6b076611c297850091b5dc7bb", "f0def284228615ddee0bf462ef856fd426ceb7e1")
       .replace("9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23",
                "b3a24de97a8fdbc835b9833169501030b8977031bcb54b3b3ac13740f846ab30")
       .replace("archive_bytes = 1512791", "archive_bytes = 1497445"))
(scratch / "root/catalog/sources.toml").write_text(head + body + "\n" + old)
prov = pathlib.Path("catalog/provenance.toml").read_text()
block = "[[provenance]]" + prov.split("[[provenance]]", 1)[1]
(scratch / "root/catalog/provenance.toml").write_text(prov + "\n" + block.replace("1.3.1", "1.2.13"))
tomllib.loads((scratch / "root/catalog/sources.toml").read_text())
PY

# 3. FunctionDB and TypeDB for both versions in the pinned container.
image=$(python3 -c 'import tomllib; print(tomllib.load(open("catalog/sources.toml","rb"))["toolchain"]["function_toolchain_image"])')
for tool in build_functiondb.py build_typedb.py; do
  docker run --rm --platform linux/amd64 --user "$(id -u):$(id -g)" -e HOME=/tmp \
    -v "$PWD":/work:ro -v "$SCRATCH/root":/sroot:ro -v "$SCRATCH/inputs":/inputs:ro \
    -v "$SCRATCH/out":/out -w /tmp "$image" \
    python3 /work/tools/$tool --root /sroot --inputs /inputs --out-root /out
done
# The rebuilt 1.3.1 tables must equal the committed ones byte for byte.
for opt in O0 O2 Os; do for kind in functions types; do
  cmp "$SCRATCH/out/databases/$kind/zlib/1.3.1/linux-x86_64-gcc-13.3.0/$opt/$kind.jsonl" \
      "databases/$kind/zlib/1.3.1/linux-x86_64-gcc-13.3.0/$opt/$kind.jsonl"
done; done

# 4. Extract both source trees (untrusted data, own directories).
for v in 1.2.13 1.3.1; do
  mkdir -p "$SCRATCH/src-$v"
  python3 -I -c 'import sys, tarfile; tarfile.open(sys.argv[1]).extractall(sys.argv[2], filter="data")' \
    "$SCRATCH/inputs/zlib-$v.tar.gz" "$SCRATCH/src-$v"
done

# 5. Measure. ANNOTATIONS defaults to the committed 1.3.1 set.
python3 tools/measure_version_overlap.py \
  --catalog "$SCRATCH/root/catalog/sources.toml" --data-root "$SCRATCH/out" \
  --library zlib --old 1.2.13 --new 1.3.1 --variant linux-x86_64-gcc-13.3.0 \
  --old-source "$SCRATCH/src-1.2.13/zlib-1.2.13" --new-source "$SCRATCH/src-1.3.1/zlib-1.3.1" \
  --annotations "${ANNOTATIONS:-source/semantics/annotations/zlib/1.3.1}" \
  --generation datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0 \
  --json "$SCRATCH/overlap.json"
```

The tool prints the ID self-check and writes every number in this document to
`overlap.json`. The output is deterministic: the full sequence above, run in a
fresh directory, reproduced the JSON byte for byte.
