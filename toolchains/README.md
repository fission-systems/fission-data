# Toolchain pins

`toolchains.toml` pins the compilers that Fission Knowledge Base data may be
built with, names the versions that no dataset may be built with, and records
the toolchains that cannot be pinned. `cargo xtask validate` checks it.

## What is pinned

| Family | Pinned as | Resolved from |
|---|---|---|
| GCC | Docker Official Image, multi-platform index digest and the manifest digest of each platform | `registry-1.docker.io` |
| Clang | LLVM release archive, SHA-256 and byte length | GitHub releases of `llvm/llvm-project` |
| rustc | `rustc` and `rust-std` archives | signed channel manifest on `static.rust-lang.org` |
| Go | release archive | `go.dev/dl` |
| mingw-w64 | Debian trixie packages | the signed package index of one `snapshot.debian.org` timestamp |

An archive or package toolchain has no system of its own. Its `environment` is
the container image toolchain that it runs in, which supplies the C library, the
linker and libgcc. In the GCC images the C library and the linker are those of
the Debian base. libgcc and the startup files depend on the driver that links:
`cc` and `gcc` are the GCC built in the image, while Clang picks the GCC of the
Debian base.

`cargo xtask compilerdb probe` measures what a pinned GCC or Clang does and
records it in CompilerDB ([`docs/COMPILERDB.md`](../docs/COMPILERDB.md)).

`cargo xtask capture-detection` builds the fixture programs of the detection
rules with the pinned GCC, Clang, rustc, Go and MinGW toolchains
([`docs/DETECTION_RULES.md`](../docs/DETECTION_RULES.md)). The rustc pins that
build Windows fixtures also carry the standard library of
`x86_64-pc-windows-gnu`, which needs a MinGW toolchain beside it to link. rustc 1.72.1 is pinned for them alone: it is
the last release that writes no version into `.comment`.

`checksum_origin` says who states the SHA-256:

| Value | Statement |
|---|---|
| `publisher-manifest` | the publisher's release manifest or signed package index |
| `publisher-attestation` | the build provenance attestation published with the release asset |
| `github-asset-digest` | the digest GitHub records for the release asset |

## Held-out versions

Cross-version evaluation needs compiler versions that the knowledge base has
never seen (design section 11). The `[[held_out]]` lines were chosen before
knowledge base development. They are not pinned, `validate` rejects a pin or a
dataset that uses one, and a test keeps them declared. Each is a release line
between two pinned ones, so that the evaluation measures a version that is
missing rather than one that is older or newer than everything known.

Removing a held-out line, or building data with it, makes results measured on it
no longer a measure of generalization.

## What a dataset may name

`validate` reads the source catalog, the manifest of every dataset and its
compiler records, in whatever file the manifest names for them. It rejects:

- a compiler family and version that is held out or not pinned;
- a target that the pin does not cover. A GCC is built for one target, and a
  compiler inside another toolchain, such as the GCC of mingw-w64, counts only
  for the targets of that toolchain, so it has to be named with one of them: a
  compiler record states it in its descriptor, a manifest in `compiler.target`;
- an image or a compiler package that is not that of the pin;
- a build that names a compiler no record describes.

## Toolchains that cannot be pinned

MSVC is distributed through the Visual Studio installer, whose bootstrapper
resolves component versions from a mutable channel. No pin is recorded for it,
and nothing in the knowledge base may claim to be built with it.

## Adding or changing a pin

Resolve the digest or checksum from the distribution itself; never copy one from
a third party. For an image, request the manifest of the tag from the registry
and record the digest of the bytes it returns. For an archive, take the checksum
from the publisher's manifest where there is one, and verify the download against
it. `license` names the principal licences of the toolchain; they govern the
build tool, not the knowledge derived with it.
