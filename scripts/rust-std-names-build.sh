#!/bin/sh
# Builds what `cargo xtask names-eval-rust` measures. Runs inside the pinned GCC
# container, which links for the pinned rustc: the rlibs of its standard library
# (MIT OR Apache-2.0) and stripped programs that link them.
#
# Usage, in the container:
#   rust-std-names-build.sh <fixtures directory> <output directory> \
#       <rustc URL> <rustc SHA-256> <rust-std URL> <rust-std SHA-256>
#
# An archive already in the output directory is used instead of a download.
# Everything is built at fixed paths, so a run repeats the last.
set -eu

fixtures=$1
out=$2
export LC_ALL=C SOURCE_DATE_EPOCH=0
work=/tmp/rust-build
prefix="$work/toolchain"
rm -rf "$work"
mkdir -p "$work"

# $1: URL, $2: SHA-256. Downloads and installs one component.
install_component() {
  archive="$out/${1##*/}"
  if [ ! -f "$archive" ]; then
    curl -fsSL --retry 2 --connect-timeout 20 -o "$archive.part" "$1"
    mv "$archive.part" "$archive"
  fi
  echo "$2  $archive" | sha256sum -c - >/dev/null
  mkdir -p "$work/component"
  tar -xJf "$archive" -C "$work/component" --strip-components=1
  "$work/component/install.sh" --prefix="$prefix" --disable-ldconfig >/dev/null
  rm -rf "$work/component"
}

install_component "$3" "$4"
install_component "$5" "$6"

host=$("$prefix/bin/rustc" -vV | sed -n 's/^host: //p')
rm -rf "${out:?}/lib"
mkdir -p "$out/lib"
cp "$prefix/lib/rustlib/$host/lib/"*.rlib "$out/lib/"

# $1: variant, the rest: what rustc is given for it. No linker is chosen: each
# build uses the one that this rustc uses for a release build.
build_program() {
  variant=$1
  shift
  mkdir -p "$out/$variant"
  cp "$fixtures/program.rs" "$work/program.rs"
  (cd "$work" && "$prefix/bin/rustc" --edition 2021 -C opt-level=3 "$@" \
    -o "$out/$variant/program" program.rs)
  strip --strip-all -o "$out/$variant/program.stripped" "$out/$variant/program"
}

build_program release
build_program lto -C lto=fat -C codegen-units=1

(cd "$out" && sha256sum -- ./*.tar.xz lib/*.rlib */program */program.stripped) \
  >"$out/SHA256SUMS"
"$prefix/bin/rustc" -vV >"$out/toolchain.txt"
gcc -dumpfullversion | sed 's/^/gcc /' >>"$out/toolchain.txt"
