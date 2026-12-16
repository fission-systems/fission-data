#!/bin/sh
# Rebuild native TypeDB JSONL/FPK outputs in the pinned Linux x86_64 GCC
# container recorded in catalog/sources.toml.
#
# Usage:
#   python3 tools/fetch_sources.py --dest upstream/inputs
#   scripts/functiondb-build.sh
#   scripts/typedb-build.sh
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$root"

image=$(python3 - <<'PY'
import tomllib
with open("catalog/sources.toml", "rb") as f:
    toolchain = tomllib.load(f)["toolchain"]
print(toolchain["function_toolchain_image"])
PY
)
platform=$(python3 - <<'PY'
import tomllib
with open("catalog/sources.toml", "rb") as f:
    toolchain = tomllib.load(f)["toolchain"]
print(toolchain["function_toolchain_platform"])
PY
)

exec docker run --rm \
  --platform "$platform" \
  --user "$(id -u):$(id -g)" \
  -e HOME=/tmp \
  -v "$root":/work \
  -w /work \
  "$image" \
  python3 tools/build_typedb.py \
    --inputs upstream/inputs \
    --out-root .
