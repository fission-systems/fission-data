#!/bin/sh
# Re-capture the real Phase 1 fixture artifacts in the pinned gcc:13.3.0
# container: one executable that links pinned zlib 1.3.1 and runs compress2/
# uncompress/crc32, and one object file exposing positive/negative function
# byte fixtures for PatternDB. Writes deterministic JSON files under
# fixtures/phase1/. Requires Docker and upstream/inputs/zlib-1.3.1.tar.gz.
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$root"

image=$(python3 - <<'PY'
import tomllib
with open("catalog/sources.toml", "rb") as f:
    print(tomllib.load(f)["toolchain"]["function_toolchain_image"])
PY
)
platform=$(python3 - <<'PY'
import tomllib
with open("catalog/sources.toml", "rb") as f:
    print(tomllib.load(f)["toolchain"]["function_toolchain_platform"])
PY
)

expected_archive=$(python3 -c 'import tomllib; d=tomllib.load(open("catalog/sources.toml","rb")); print(next(x for x in d["source"] if x["id"]=="zlib-1.3.1")["archive_sha256"])')
actual_archive=$(python3 -c 'import hashlib; print(hashlib.sha256(open("upstream/inputs/zlib-1.3.1.tar.gz","rb").read()).hexdigest())')
if [ "$actual_archive" != "$expected_archive" ]; then
  echo "zlib source archive digest mismatch: $actual_archive != $expected_archive" >&2
  exit 1
fi

mkdir -p fixtures/phase1/observations fixtures/phase1/pattern

docker run --rm --platform "$platform" -v "$root":/work -w /work "$image" bash -lc '
set -eu
rm -rf /tmp/phase1 && mkdir -p /tmp/phase1/src
tar -xzf /work/upstream/inputs/zlib-1.3.1.tar.gz -C /tmp/phase1/src
cd /tmp/phase1/src/zlib-1.3.1
CC=gcc AR=ar RANLIB=ranlib ./configure --static >/dev/null
make -s -j1 libz.a CFLAGS="-O2 -fno-ident" >/dev/null
gcc -O2 -fno-ident -I. /work/fixtures/phase1/zlib_fixture.c libz.a -o /tmp/phase1/zlib_fixture
/tmp/phase1/zlib_fixture > /tmp/phase1/stdout.txt
gcc -O2 -fno-ident -c /work/fixtures/phase1/pattern_fixture.c -o /tmp/phase1/pattern_fixture.o
python3 - <<"PY"
import json, subprocess, hashlib, pathlib
stdout = pathlib.Path("/tmp/phase1/stdout.txt").read_text()
gcc_version = subprocess.check_output(["gcc", "--version"], text=True).splitlines()[0]
raw_dump = subprocess.check_output(["objdump", "-d", "/tmp/phase1/pattern_fixture.o"], text=True)
funcs = {}
cur = None
for line in raw_dump.splitlines():
    if line.endswith(">:") and "<" in line:
        name = line.split("<", 1)[1].split(">", 1)[0]
        if name in ("phase1_pattern_target", "phase1_pattern_negative"):
            cur = name
            funcs[cur] = bytearray()
        else:
            cur = None
    elif cur and "\t" in line:
        parts = line.split("\t")
        if len(parts) >= 2:
            try:
                funcs[cur].extend(bytes.fromhex("".join(parts[1].strip().split())))
            except ValueError:
                pass
obs = {
    "scenario": "zlib-compress-roundtrip",
    "fixture": "fixtures/phase1/zlib_fixture.c",
    "fixture_sha256": hashlib.sha256(pathlib.Path("/work/fixtures/phase1/zlib_fixture.c").read_bytes()).hexdigest(),
    "command": ["/tmp/phase1/zlib_fixture"],
    "argv": [],
    "exit_code": 0,
    "stdout": stdout,
    "stderr": "",
    "toolchain": {"family": "gcc", "version": gcc_version, "target": "x86_64-linux-gnu"},
    "environment": {"os": "linux", "architecture": "x86_64", "abi": "sysv", "pointer_bits": 64},
    "zlib": {"version": "1.3.1", "flags": ["-O2", "-fno-ident"]},
    "fixture_compile": {"compiler": "gcc", "flags": ["-O2", "-fno-ident"]},
}
pathlib.Path("/work/fixtures/phase1/observations/zlib_compress_roundtrip.raw.json").write_text(
    json.dumps(obs, indent=2, sort_keys=True) + "\n"
)
pat = {
    "fixture": "fixtures/phase1/pattern_fixture.c",
    "fixture_sha256": hashlib.sha256(pathlib.Path("/work/fixtures/phase1/pattern_fixture.c").read_bytes()).hexdigest(),
    "compiler": {"family": "gcc", "version": gcc_version, "flags": ["-O2", "-fno-ident"]},
    "architecture": "x86_64",
    "functions": {
        name: {"bytes_hex": bytes(data).hex(), "sha256": hashlib.sha256(bytes(data)).hexdigest()}
        for name, data in funcs.items()
    },
}
pathlib.Path("/work/fixtures/phase1/pattern/pattern_fixture.raw.json").write_text(
    json.dumps(pat, indent=2, sort_keys=True) + "\n"
)
PY
'
