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
signatures/generation.fpk3    all nine domains and the legacy aliases
NOTICE
SHA256SUMS                    covers signatures/generation.fpk3 and NOTICE
```

The metadata archive holds the complete generation directory (manifest, entity
and alias indexes, shard manifests, JSONL and FPK2 tables, including the kind
29 compatibility table), the catalogs, evidence, schemas, reports and licence
texts.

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

It lists every other archive member with size and digest. The distribution
manifest records, for each target, the archive names, sizes and SHA-256
digests, `manifest_sha256` and a copy of `root_sha256`.

Digests stay one-way: image, then `fission-kb.json`, then archive, then
distribution manifest, then `SHA256SUMS` and attestation. The image commits to
`generation.json`, so neither of them contains the image digest.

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

Installation order. A failure at any step leaves the active generation as it
is.

1. The SHA-256 of the archive equals the expected digest.
2. Extract into a staging directory: regular files only, relative paths
   without `..`, no links, bounded sizes.
3. Parse `fission-kb.json` and check schema, pack versions, target and format
   version.
4. Check size and digest of every member. Reject unlisted members.
5. Open the image with `root_sha256` as the expected root, then run the
   reference-integrity quick check of design section 9 and a smoke query.
6. Move the directory to `<data root>/<target>/releases/fkb-X.Y.Z/`, which is
   never modified afterwards.
7. Replace `<data root>/<target>/current.json` atomically. It records the
   version, `manifest_sha256`, the root digest and the previous version.

Reinstalling the active pin does nothing. Rollback activates the previous
directory again. Installation does not run `Deep` validation: the release
pipeline runs it, and the equivalence check, before publication. At one million
functions `Deep` took 66 s and 6.8 GB of memory
([FKB-PERF-08](../FKB_PERF_08_SIZE.md)).

The consumer picks, in this order: the path in `FISSION_FKB_GENERATION`, the
active installed generation for the target of the analysed binary, nothing. It
opens an installed image with the recorded root. An image named by the user
without a root is `Deep`-validated and is at best `StructurallyValid`; naming it
is the opt-in that FPK3 specification section 8.4 requires.

**Trust anchor.** The reader reports `ReleaseAuthenticated` for whatever
expected root it is given. That state means something only if the consumer
takes the root from a release it has pinned. A root that the user sets in
`FISSION_FKB_IMAGE_ROOT` is the user's statement, not a release. **Maintainer
choice.** Default: `resources status` and provenance output say where the root
came from, an installed release or the user. Alternative: the reader gets a
separate state for a root that does not come from an installed release.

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
  generation and a newer `fission-kb` revision.
- `fission-kb` would gain optional dependencies for tar and zstd.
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
- Signing and attestation tooling.
