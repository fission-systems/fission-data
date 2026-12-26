# Collecting names from published packages

`cargo xtask collect` turns published library packages into the names-only
images of [`FKB_NAMES_ELF.md`](FKB_NAMES_ELF.md): one image per platform, built
from the static libraries of the packages that a manifest lists.

```sh
cargo xtask collect fetch --manifest packages.toml --data <data>
cargo xtask collect build --manifest packages.toml --data <data> --out <out>
```

`fetch` is the only step that uses the network. Downloads and images are local:
neither belongs in this repository.

## Manifest

A TOML file with one `[[package]]` per downloaded file. All keys are required,
and any other key is an error, as is a manifest with any invalid value.

```toml
[[package]]
id = "debian-bookworm-musl-dev-amd64"
source = "debian"
url = "https://snapshot.debian.org/archive/debian/<timestamp>/pool/main/m/musl/musl-dev_1.2.3-1_amd64.deb"
sha256 = "<64 lowercase hexadecimal digits>"
size = 587336
library = "musl"
version = "1.2.3-1"
platform = "linux-x86_64"
license = "MIT"
license_source = "usr/share/doc/musl/copyright"
redistribution = "unconfirmed"
members = ["usr/lib/x86_64-linux-musl/libc.a"]
```

| Key | Meaning |
|---|---|
| `id` | Unique name of the entry: letters, digits and `._+-`. |
| `source` | `debian` (a `.deb`) or `rust-dist` (a `.tar.xz` or `.tar.gz` of a Rust distribution). |
| `url` | An immutable address: `https://snapshot.debian.org/archive/<archive>/<timestamp>/...` or `https://static.rust-lang.org/dist/<date>/...`. |
| `sha256`, `size` | Digest and length of the file. Two entries may not name one file. |
| `library` | Library name, as it appears in identifiers. |
| `version` | Package version as published. |
| `platform` | `linux-x86_64`, `linux-aarch64` or `windows-x86_64`. |
| `license` | SPDX expression, read from the package's own copyright or licence files. `NOASSERTION` and `NONE` are refused. |
| `license_source` | The member that the licence was read from. |
| `redistribution` | `unconfirmed`; only a maintainer may write `confirmed`. |
| `members` | Static libraries and objects to read. A path is exact, or has `*` in its file name only, which stands for any characters of it. Every entry has to match. A package that only holds a licence has an empty list. |

Debian links the documentation of some packages to the directory of another one
(`usr/share/doc/libstdc++-14-dev` to `gcc-14-base`). `license_source` then names
a file of that other package. The tool accepts this only if the package links
there. List the other package too, with `members = []` and the same `version`
and `platform`, to have the text read: without it the report says
`license_read: false`. The same directory name exists in other releases and for
other architectures, so no other package is read.

The tool checks that a licence is stated and where its text is, and records the
digest of each text that it read. It does not interpret the text, and does not
check that the expression says what the text says.

## Data directory

`fetch` stores each file as `<data>/inputs/<sha256>/<file name>`. A file is
there only after its length and SHA-256 matched; an unfinished download has the
suffix `.part`. A file that is already there and matches is not downloaded
again. Links in place of a file are removed, not followed, and a link in place
of a directory is an error. Requests name the tool (`fkb-collect/1`) and go over
https only.

## Reading packages

Packages are untrusted input, whatever their digest says.

- Everything is read in memory. Nothing from a package is written to disk or
  run.
- A member with an absolute path or `..` refuses the whole package.
- What an archive expands to is bounded (500,000 members, 4 GiB).
- A library is never read through a link. A listed path that is a link is an
  error, so list the file it leads to; a link that a pattern matches is skipped.
- `build` reads only bytes that have the pinned length and SHA-256.

Debian packages with `data.tar`, `data.tar.gz` and `data.tar.xz` are read;
other compressions are refused.

A selected member is read if it is an `ar` archive or an ELF object. Anything
else is skipped and counted: `empty_archive`, `thin_archive`, `llvm_bitcode`,
`coff_object` (COFF objects are read from archives only), `not_a_library`
(such as a linker script), `link`, and `duplicate_of_another_input` (the same
bytes under the same library and version). A library with code for another
platform than its package is an error.

## Output

`<out>/<platform>.fpk3` is the image of each platform that has libraries. The
same manifest and files give the same bytes. Packages are read in the order of
their ids, so the order of the manifest does not matter; only the digest of the
manifest in the report changes with it. Identifiers cannot contain `:`, so a
Debian epoch `1:` appears in the image as `1!`.

`<out>/report.json` has:

- `manifest_sha256`;
- for each package: what the manifest says of it, the digest of its licence
  text (`license_sha256`, with `license_read`, `license_member` and, if another listed
  package holds it, `license_package`), the number of `archives` and `objects`, the
  `functions` read, the `identifiable` ones, the `named` and `confusable` ones,
  what was `skipped` and why, the `compilers` strings read from the objects
  (`.comment` in ELF, `.rdata$zzz` in COFF) with the number of objects that hold
  each, and the same for each library in `inputs`;
- for each image: its file, length, SHA-256, FPK3 root digest, totals,
  packages and `redistribution` (`unconfirmed` if any package is).

`named` counts functions that passed the self-identification test in the
combined image, so it depends on the other packages of the manifest: code that
two of them have under different names is named by neither. It is not a
measurement of precision or recall in linked programs.

Two limits show in real packages:

- Versions of the Rust standard library block each other. v0 symbol names carry
  a hash of the build of the crate, so the same code has two names. With the
  x86-64 Linux `rust-std`, 1.98.1 alone named 1,328 of 1,946 identifiable
  functions and 1.100.1 alone 1,291 of 1,998, but both together named 1,019 of
  3,944.
- Debian removes `.comment` from most of its static libraries, so compiler
  strings come mostly from MinGW and Rust libraries.

Images of earlier runs in `<out>` for platforms that the manifest no longer has
are left in place; the report does not list them.
