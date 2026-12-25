# ADR 0005: Release, runtime format and installation contract of FKB 1.0.0

**Status:** Proposed
**Date:** 2026-12-25
**Deciders:** fission-data maintainers, with sign-off from the Fission consumer
owner for everything that Fission has to implement

## Context

The [design](../KNOWLEDGE_BASE_DESIGN.md) (sections 8, 9, 12 and 13) describes
one public release, `fkb-X.Y.Z`. It was written before the FPK3 runtime image,
before [ADR 0002](0002-fpk3-distribution.md) and before Fission removed its
resource installer. The facts today:

- **Release workflow.** `.github/workflows/release.yml` runs on `functiondb-*`
  tags and publishes gzip archives of the FPK1 tables. `functiondb-1` and
  `fid-1` are published. Nothing builds an FKB release.
- **Runtime format.** [FPK3](../FPK3_SPEC.md) revision 7 is accepted and the
  writer, the `Deep` validator and the reader are implemented. No image has
  been released.
- **One archive or one per target.** Design section 12 lists one runtime
  archive. ADR 0002 decides one generation, image and runtime archive per
  target.
- **What a consumer can open.** Design section 7 keeps JSONL out of the runtime
  archive, but the generation-directory backend of `fission-kb` needs the JSONL
  files next to the FPK2 tables. A runtime archive with FPK2 tables and no
  JSONL cannot be opened. The FPK3 image is the only form that opens alone.
- **Consumer.** Fission's ADR 0040 (accepted 2026-12-24) removed the FID
  engine together with `resources.lock` and the install scripts. Its ADR 0022
  ships one binary with no network client. Fission's main branch opens the
  FPK3 image or generation directory named by `FISSION_FKB_GENERATION` and
  takes the expected image root digest from `FISSION_FKB_IMAGE_ROOT`. No
  Fission release contains that consumer: `v1.2.0` predates it.

So the installer that the design built on does not exist any more, and somebody
has to own installation again.

## Decision

Points marked **Maintainer choice** have a recommended default and at least one
alternative. Accepting this ADR also accepts the unmarked points. Most follow
from the design, ADR 0002 or Fission's accepted ADRs, but some are new here,
such as what the runtime archive holds and the installation order.

### 1. Release unit and assets

One tag `fkb-X.Y.Z`, one GitHub release and one version for all targets, with
the SemVer rules of design section 12. A target is named
`<os>-<architecture>`, such as `linux-x86_64`.

```text
fission-kb-X.Y.Z-<target>-runtime.tar.zst    one per target
fission-kb-X.Y.Z-<target>-metadata.tar.zst   one per target
fission-kb-X.Y.Z-distribution.json
fission-kb-X.Y.Z.spdx.json
fission-kb-X.Y.Z.intoto.jsonl
SHA256SUMS
```

The runtime archive holds exactly:

```text
fission-kb.json               internal generation manifest
signatures/generation.fpk3    the image of the generation
NOTICE
SHA256SUMS                    covers signatures/generation.fpk3 and NOTICE
```

The image holds the legacy aliases and the entities of eight of the nine
domains. It holds no provenance records, only the references that claims make
to evidence and attestations. The metadata archive holds the complete
generation directory (manifest, entity and alias indexes, shard manifests,
JSONL and FPK2 tables, including the provenance records and the kind 29
compatibility table), the catalogs, evidence, schemas, reports and licence
texts.

**Maintainer choice: provenance records.** Default: as above. An installed
release names the evidence behind a claim but cannot show it, so it does not
meet consumer operation 6 of design section 9, which resolves the evidence and
attestations that a record references. With this default that requirement has
to change. Alternative: the image holds the records too, which makes it larger
and needs them in the generation's entity index.

**Maintainer choice: legacy FPK1 tables.** Default: the FKB archives carry no
`signatures/functions`, `types` or `semantics` tree. `functiondb-1`, with the
FunctionDB and TypeDB tables, stays published unchanged; the SemanticDB FPK1
table has never been released and stays in the repository. Alternative: ship the
trees in every runtime archive, as design section 10 point 2 describes. Its
reason, an old installation that reads both, is gone: the old installer rejects
an archive with `fission-kb.json`. A use for the trees remains: `identify` on
Fission's main branch reads FunctionDB tables and does not consult FKB (Fission
ADR 0040). With the default, an installed release adds nothing to `identify`,
which keeps reading the FunctionDB tables that the user supplies.

**Maintainer choice: version source.** Default: the release version is written
in one place in this repository, and the tag, the asset names,
`fission-kb.json` and the distribution manifest are generated from it. It is
separate from the crate versions. Alternative: use the version of the
`fission-kb` crate. That is one number less, but it ties the public API of the
reader to the releases of the data.

**Maintainer choice: compression.** Default: `tar.zst` only; the installer
decodes zstd itself, so no system tool is needed. Alternative: also publish
gzip variants as design section 12 allows.

### 2. Manifests and the image root digest

`fission-kb.json` follows design section 12 and adds the target and the image
entry that FPK3 specification section 9 requires:

```json
"target": "linux-x86_64",
"image": {
  "path": "signatures/generation.fpk3",
  "bytes": 0,
  "file_sha256": "<SHA-256 of the whole file>",
  "root_sha256": "<SHA-256 of the 128-byte header>",
  "format_version": 1
}
```

It lists every other archive member with size and digest, and gives a record
count for each domain. For eight domains the count is the number of entities in
the image, which installation checks. For `provenance` it is the number of
records in the generation, which nothing in the runtime archive can confirm.
The distribution manifest records, for each target, the archive names, sizes
and SHA-256 digests, `manifest_sha256` and a copy of `root_sha256`.

Digests stay one-way: image, then `fission-kb.json`, then archive, then
distribution manifest, then `SHA256SUMS` and attestation. The image commits to
`generation.json`, so neither of them contains the image digest.

The two manifests have the schemas `fission-kb/release-manifest/1` and
`fission-kb/distribution-manifest/1`. Parsing is strict: no duplicate keys or
floating-point numbers, and exactly the fields of the schema, in their shapes.
A new field needs a new schema version.

**Maintainer choice: coverage and packs.** Design section 12 names both without
a shape. Default: `packs` maps a language to a version string, and `coverage`
gives for each domain and language `supported`, `in_progress` or
`not_supported`. Alternative: a fuller summary of the readiness ledger, defined
before the first release.

### 3. Where the consumer pins the release

**Maintainer choice.** Default: a lock file in the Fission repository, compiled
into `fission_cli`, with one entry per target: KB version, URL, runtime archive
SHA-256 and image root SHA-256. Installing anything else requires the user to
give the expected archive digest on the command line.

The pin cannot live in the `fission-kb` revision that a release is built from:
the manifest records the source commit of the release, so a release built from
a commit cannot be pinned inside that commit. Only a later revision could carry
it, and Fission would have to take a new one for every release.

Alternatives: no compiled pin, the user always gives the digest; or trust
`SHA256SUMS` and the attestation found at download time. The second trusts
whoever can edit the release.

**Pinned and user-supplied digests.** Fission gives the installer the pinned
digest, version and image root, and the installer refuses a release that
differs. With a digest from the user it verifies in the same way and cannot
tell the two apart, so an installed release is not by itself a pinned one. The
store records the archive digest but cannot compute it again, because it does
not keep the archive; the image that it keeps is checked against the root.

**Maintainer choice: what counts as pinned.** Default: the image root and the
archive digest of the installed release both equal the pin's, and the image is
opened with that root. Alternative: the root alone, which also accepts the same
image from a recompressed archive.

### 4. Install, verify, activate and roll back

**Maintainer choice.** Default:

- `fission-kb` gets an opt-in `install` feature with the archive reader, the
  verification, the generation store, activation, rollback and status. It
  takes a local file and an expected digest and never uses the network.
- Fission exposes it as `resources install` and `resources rollback`, extends
  `resources status --json`, and owns the pin.

The format knowledge then lives with the format writer and is tested against
the release artifacts in this repository.

| Alternative | Result |
|---|---|
| Fission implements all of it, as the design first assumed | Works, but the manifest rules are implemented twice |
| No installer; users set the two environment variables | Cannot meet completion gates 6 to 8 |
| Embed the image in the binary | Only at today's size. ADR 0002 projects 3.0 GB for x86-64 at the size of the FID databases |

**Maintainer choice: decoder.** Default: libzstd, the reference
implementation, compiled into the `install` feature through the `zstd` crate,
which Fission already depends on. The feature then needs a C compiler; the
default features do not. Alternative: a pure-Rust decoder. `ruzstd` below 0.9.1
is open to memory exhaustion (RUSTSEC-2026-0344), and 0.9.1 needs Rust 1.87,
above the minimum of 1.85 that this workspace declares.

Installation order. A failure at any step leaves the active generation as it
is, with one exception: after the rename of step 7 the directory is flushed,
and if that fails an error is reported although the switch has happened.

1. The SHA-256 of the archive equals the expected digest. The installer copies
   the archive into a staging directory, checks the digest of the copy and
   decodes only the copy.
2. Extract into that directory. The archive has to be as "What the installer
   accepts" below describes.
3. Parse `fission-kb.json` and check schema, target, format version and any
   pinned version and image root.
4. Check size and digest of every member, and that `SHA256SUMS` agrees. Reject
   unlisted members.
5. Open the image with `root_sha256` as the expected root and verify every
   page. Check that it was compiled from the manifest's generation, and run a
   smoke query: each domain but `provenance` has the listed number of entities,
   and an entity of each kind present can be read.
6. Write `installed.json` and move the directory to
   `<data root>/<target>/releases/fkb-X.Y.Z/`, which is never modified
   afterwards.
7. Replace `<data root>/<target>/current.json` atomically.

Installation does not run `Deep` validation: the release pipeline runs it, and
the equivalence check, before publication. At one million functions `Deep` took
66 s and 6.8 GB of memory ([FKB-PERF-08](../FKB_PERF_08_SIZE.md)).

**Checks that are not defined.** Design section 9 asks for a
reference-integrity quick check and a pack version check before activation.
Nothing says what the first reads in an image opened with a pinned root, or
which pack versions an installer accepts; the installer checks only that each
pack is of a known language and that its version is not empty. Gate 7 (design
section 13) names both, so it cannot be passed yet.
**Maintainer choice.** Default: define both before 1.0.0. Alternative: take
them out of gate 7, which is a gate change and needs explicit approval.

**What the store records.**

| File | Schema | Content |
|---|---|---|
| `releases/fkb-X.Y.Z/installed.json` | `fission-kb/installed/1` | `version`, `manifest_sha256`, `root_sha256` and `archive_sha256` of the install that wrote the directory |
| `current.json` | `fission-kb/current/1` | The same four for the active release, and `previous`: the four for the release of another version that was active before it, or `null` |

For a release that `current.json` does not name, the digests come from its
`installed.json`.

Installing the archive of the active release again verifies the release and
writes nothing. Any other archive whose version is installed with the same
manifest, such as that of an older release or a recompressed one, is verified
and activated, and `current.json` records its digest. Other content for an
installed version is refused. Activation and rollback verify a release in full
before they switch to it.

**Locking.** Install, activate and rollback hold an advisory lock on
`<data root>/<target>/lock` and fail at once when it is held. Status,
verification and opening an image take no lock: release directories never
change, and `current.json` is replaced as a whole.

**Repair and removal.** A release that no longer passes verification is
reported and never replaced. Verification accepts a member only as a regular
file, reached from the release directory on without links, and does not look
for files added to the directory. A `current.json` that cannot be read stops
install, verification, activation and rollback. Nothing removes old releases,
and an install needs room for a copy of the archive and the unpacked release
besides them.

**Maintainer choice.** Default for 1.0.0: repair and removal are manual. To
repair, delete the damaged release directory, or the unreadable `current.json`,
and install the archive again. To free space, delete release directories other
than the active one and the one that rollback would return to. Alternative:
`resources repair` and `resources prune` commands.

**What the installer accepts,** and so what the release builder has to produce:

- One zstd frame of the standard format with nothing before or after it, not
  even a skippable frame.
- A zstd window of at most 64 MiB. Compression levels up to 21 stay within it;
  level 22 and `--long` can exceed it.
- A tar file of regular files only: no directory, link or device entries, and
  no PAX or GNU long-name headers. Only zeros follow its end.
- Member paths of ASCII letters, digits, `.`, `_`, `-` and `/`, without empty,
  `.` or `..` components, Windows device names or a trailing dot, and no two
  that differ only in case.
- Exactly the members of section 1, within the size limits.

The workflow of section 6 has to install every runtime archive with this
installer before publication.

**Maintainer choice: window limit.** Default: 64 MiB, which bounds what
decoding holds whatever an archive says. Alternative: 128 MiB, which admits
level 22 and the default window of `--long`, and doubles that bound.

**Maintainer choice: size limits.** Default: archive 8 GiB, unpacked 32 GiB,
one member 16 GiB, manifest 16 MiB, 16 members. Alternative: limits close to
the sizes of the first release, which a much larger release would have to
raise.

The consumer picks, in this order: the path in `FISSION_FKB_GENERATION`, the
active installed generation for the target of the analysed binary, nothing. It
opens an installed image with the recorded root. An image named by the user
without a root is `Deep`-validated and is at best `StructurallyValid`; naming it
is the opt-in that FPK3 specification section 8.4 requires.

**Trust anchor.** The reader reports `ReleaseAuthenticated` for whatever
expected root it is given. That state means something only if the consumer
takes the root from a release it has pinned. A release installed with a digest
from the user, and a root that the user sets in `FISSION_FKB_IMAGE_ROOT`, are
the user's statement, not a pinned release. **Maintainer choice.** Default:
`resources status` and provenance output say which of the three the root came
from: a pinned release, a release installed with a user's digest, or the user's
root. Alternative: the reader gets a separate state for a root that does not
come from a pinned release.

**Ablation masks.** Design section 9 lets an ablation leave out the tables of
masked domains. A single image has no tables to leave out. The installation
therefore stays complete and is verified completely, and the resolver applies
the mask: it is bound to `manifest_sha256`, names domains and packs, and
queries that reach them report `unavailable_domain` or `unavailable_pack`.
Masks are not implemented. **Maintainer choice.** The alternative is to publish
masked images, which have other root digests and so are not the release that is
evaluated.

### 5. What the 1.0.0 gate binds

**Maintainer choice.** Default:

- The 36 cells of the capability matrix (design section 13) are bound to
  `linux-x86_64`, the only target that design section 5 names for 1.0.0.
- Another target may ship in the same release only if it passes the integrity,
  reference, reproducibility, licence and consumer end-to-end gates. It has its
  own rows in the readiness ledger, which gains a target dimension, and counts
  toward no cell.

Alternatives: ship `linux-x86_64` only; or require every shipped target to fill
all 36 cells.

Images that users build from their own libraries, such as names-only images
from Microsoft's static runtime, are not release artifacts. No gate covers
them.

The performance budgets of design section 9 bind the FPK3 backend with a pinned
root. The generation directory is the build and verification path and has no
budget. The FPK2 index storage budgets keep applying to the FPK2 tables.

The gate changes that need explicit approval are this binding of the budgets to
FPK3 and two definitions:

- "Cold generation verification + index open" becomes two measurements: full
  verification at install time and pinned open. A pinned open verifies pages as
  they are read, not the whole file.
- Gate 10 asks for old releases with new Fission. New Fission has no FID
  reader, so `fid-1` with new Fission is recorded as not applicable. It is not
  counted as a pass.

No other gate changes.

### 6. Release workflow

- A new workflow builds and tests the artifacts from a candidate commit on
  manual dispatch. After approval in a protected environment it creates the tag
  on that commit and publishes the tested files without rebuilding, as design
  section 12 requires.
- **Maintainer choice.** Default: the `functiondb-*` stream ends with FKB
  1.0.0 and `functiondb-1` stays published. Alternative: keep publishing both.
- A repository owner has to add a ruleset that protects `fkb-*` tags.

## Consequences

- Design sections 7 to 10 and 12 to 14 no longer assume the removed installer
  and `resources.lock`. Where they point here, their requirements stay as they
  are until this ADR is accepted.
- Fission needs: the lock file, the two commands, discovery of the installed
  generation, the comparison of an installed release with its pin and a newer
  `fission-kb` revision.
- `fission-kb` would gain optional dependencies for tar, zstd and file locking.
  The zstd one compiles C.
- A runtime installation has no provenance records, so it cannot follow an
  evidence or attestation reference.
- A Fission without these changes cannot install an FKB release. That it
  rejects one cleanly has not been tested.
- Only C on `linux-x86_64` with zlib has data today, so this ADR would settle
  the packaging and bring the 1.0.0 gate no closer by itself.

## Not decided

- Version-independent identity ([ADR 0001](0001-version-independent-knowledge-identity.md)).
- Which libraries and further targets ship.
- How to split the metadata archive. On the figures of zlib it reaches the 2 GiB
  release file limit at about 160,000 functions per target, far earlier than the
  runtime archive ([ADR 0002](0002-fpk3-distribution.md)).
- How a released image and a locally built image are used together. Fission
  opens one at a time.
- What the reference-integrity quick check reads in an image that is opened
  with a pinned root.
- Which pack versions an installer accepts.
- Signing and attestation tooling.
