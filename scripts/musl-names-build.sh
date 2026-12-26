#!/bin/sh
# Builds what `cargo xtask names-eval` measures. Runs inside the pinned GCC
# container: musl 1.2.5 (MIT) from its checksum-pinned source archive, at its
# default optimization and at -O2, and static programs that link it.
#
# Usage, in the container:
#   musl-names-build.sh <fixtures directory> <output directory>
#
# A musl-1.2.5.tar.gz already in the output directory is used instead of a
# download. Everything is built at fixed paths, so a run repeats the last.
set -eu

fixtures=$1
out=$2
version=1.2.5
sha256=a9a118bbe84d8764da0ea0d28b3ab3fae8477fc7e4085d90102b8596fc7c75e4
archive="$out/musl-$version.tar.gz"

if [ ! -f "$archive" ]; then
  curl -fsSL --connect-timeout 20 -o "$archive" \
    "https://musl.libc.org/releases/musl-$version.tar.gz" ||
    curl -fsSL --retry 2 --connect-timeout 20 -o "$archive" \
      "https://deb.debian.org/debian/pool/main/m/musl/musl_$version.orig.tar.gz"
fi
echo "$sha256  $archive" | sha256sum -c - >/dev/null

case "$(uname -m)" in
x86_64) dialects="gnu gnu2" ;;
aarch64) dialects="desc trad" ;;
*)
  echo "unsupported machine: $(uname -m)" >&2
  exit 1
  ;;
esac

export LC_ALL=C SOURCE_DATE_EPOCH=0
work=/tmp/musl
prefix="$work/install"

# $1: variant, $2: CFLAGS, empty for musl's own defaults.
build_libc() {
  rm -rf "$work"
  mkdir -p "$work/src" "$out/$1"
  tar -xzf "$archive" -C "$work/src"
  (
    cd "$work/src/musl-$version"
    if [ -n "$2" ]; then
      CFLAGS=$2 ./configure --prefix="$prefix" --disable-shared >"$out/$1/configure.log"
    else
      ./configure --prefix="$prefix" --disable-shared >"$out/$1/configure.log"
    fi
    make -j"$(nproc)" >"$out/$1/make.log" 2>&1
    make install >"$out/$1/install.log" 2>&1
  )
  cp "$prefix/lib/libc.a" "$out/$1/libc.a"
}

# The accesses that a linker rewrites, compiled once per TLS dialect.
build_relax() {
  seed=3
  objects=
  for dialect in $dialects; do
    case $seed in
    3) prefix_name=relax_one ;;
    *) prefix_name=relax_two ;;
    esac
    "$prefix/bin/musl-gcc" -O2 -fno-ident -fPIC -fno-plt -mtls-dialect="$dialect" \
      -DPREFIX="$prefix_name" -DPREFIX_SEED="$seed" \
      -c "$fixtures/relax.c" -o "$work/$prefix_name.o"
    objects="$objects $work/$prefix_name.o"
    seed=5
  done
  "$prefix/bin/musl-gcc" -O2 -fno-ident -fno-pic -c "$fixtures/relax_data.c" \
    -o "$work/relax_data.o"
  rm -f "$work/librelax.a"
  # shellcheck disable=SC2086
  ar rcsD "$work/librelax.a" $objects "$work/relax_data.o"
  cp "$work/librelax.a" "$out/librelax.a"
}

# $1: variant. Links the program against the libc just built.
link_program() {
  "$prefix/bin/musl-gcc" -static -O2 -fno-ident -pthread \
    "$fixtures/program.c" "$out/librelax.a" -lm \
    -Wl,-Map="$out/$1/program.map" -o "$out/$1/program"
  strip --strip-all -o "$out/$1/program.stripped" "$out/$1/program"
}

build_libc default ""
build_relax
link_program default
build_libc o2 -O2
link_program o2

# The same program against glibc, which holds none of musl's code.
mkdir -p "$out/glibc"
gcc -static -O2 -fno-ident -pthread -DNO_RELAX "$fixtures/program.c" -lm \
  -Wl,-Map="$out/glibc/program.map" -o "$out/glibc/program" 2>"$out/glibc/link.log"
strip --strip-all -o "$out/glibc/program.stripped" "$out/glibc/program"

(cd "$out" && sha256sum -- musl-"$version".tar.gz librelax.a */libc.a */program */program.stripped) \
  >"$out/SHA256SUMS"
gcc -dumpfullversion >"$out/toolchain.txt"
ld --version | sed -n 1p >>"$out/toolchain.txt"
