# ADR 0002: How FPK3 images are shipped

**Status:** Accepted (2026-12-23)
**Date:** 2026-12-22
**Deciders:** fission-data maintainers, with sign-off from the Fission consumer
owner for the installer
**Measurement:** [FKB_PERF_08_SIZE.md](../FKB_PERF_08_SIZE.md)

## Context

FKB is to cover at least what the FID databases of Fission cover: 1.83 million
function records, about 746,000 of them for x86-64. FID needs 64 MiB for that,
because it stores little more than hashes and names. An FPK3 image also holds
types, prototypes, provenance and trust.

| | Image | Download (`zstd -19`) |
|---|---:|---:|
| Per function | 4.0 KB | 2.1 to 2.4 KB |
| x86-64 at the size of FID | 3.0 GB | 1.6 to 1.8 GB |
| Everything at the size of FID | 7.4 GB | 3.9 to 4.5 GB |

These are extrapolations from zlib and from copies of zlib. Three facts limit the
choice:
- A file in a GitHub release [must be under
  2 GiB](https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases).
  At the sizes above that is 0.9 to 1.0 million functions.
- The resolver opens one image.
- A binary has one target, and only functions built for that target can match it.

## Decision

1. **An image holds no raw records.** They ship as JSONL in the metadata archive,
   as [design](../KNOWLEDGE_BASE_DESIGN.md) section 7 already requires. This is
   implemented (format revision 7) and saves 42%.
2. **One generation, image and runtime archive per target**, such as
   `linux-x86_64`. Each archive is complete: it has all domains and needs no other
   archive. The consumer opens the image for the target of the binary.
3. **Split a target by library only when its archive nears 2 GiB.** That needs a
   resolver that queries several images and merges the results.

Only point 1 needs work now. There is one target today, and its image is 2 MB.
Point 2 takes effect with the second target.

## Options considered

| Option | For | Against |
|---|---|---|
| One image for everything | One file to pin | 7.4 GB, of which any binary can use only a part. Over the GitHub limit |
| **One image per target** | Users download what they need. No change to the resolver or the format | Entities that do not depend on the target are stored once per target |
| One image per library | The smallest updates | Every query asks every image, so its cost grows with their number. Aggregates and types must be merged across images. Shared strings and digests are stored again |
| Raw records in an optional segment | One file has everything | Two kinds of images with different root digests for the same generation, for data that no query reads |

## Consequences

- Fission's installer and `resources.lock` pin one archive per target instead of
  one in total. This belongs to the installer work that design section 8 lists.
- Every archive has its own generation manifest and root digest. Releases of
  different targets carry the same version.
- A binary for a target without an image gets no matches, as today.
- The sizes must be measured again on the first corpus of several real libraries.
  If a target is likely to pass 1.5 GB compressed, point 3 has to start then.

## Not decided

Which targets and libraries to ship, and whether to install some of them only on
demand.
