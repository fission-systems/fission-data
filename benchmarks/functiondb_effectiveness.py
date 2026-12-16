#!/usr/bin/env python3
"""Measure FunctionDB identification effectiveness in the Fission CLI.

Builds a zlib 1.3.1 O2 binary with the pinned GCC container, then runs
`fission_cli --resource-root <repo> identify <binary> --json` and compares the
reported FunctionDB matches with ELF symbol-table ground truth.

FreshBench evaluation corpora are not used; this is a data-quality benchmark
for the FunctionDB integration path.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

MAIN_C = r"""
#include <stdio.h>
#include <string.h>
#include "zlib.h"
int main(void) {
    const char *msg = "hello functiondb hello functiondb hello functiondb";
    unsigned char compressed[256];
    uLongf clen = sizeof(compressed);
    if (compress2(compressed, &clen, (const Bytef *)msg, strlen(msg), 6) != Z_OK) return 1;
    unsigned char out[256];
    uLongf olen = sizeof(out);
    if (uncompress(out, &olen, compressed, clen) != Z_OK) return 2;
    printf("%s %lu %lu %p\n", out,
           adler32(0, (const Bytef *)msg, strlen(msg)),
           crc32(0, (const Bytef *)msg, strlen(msg)),
           (void *)gzopen);
    return 0;
}
"""


def load_toml(path: Path) -> dict:
    import tomllib

    with path.open("rb") as f:
        return tomllib.load(f)


def sha256_file(path: Path) -> str:
    import hashlib

    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_zlib_binary(root: Path, archive: Path) -> Path:
    sources = load_toml(root / "catalog" / "sources.toml")
    toolchain = sources["toolchain"]
    source = next(
        item for item in sources["source"] if item["id"] == "zlib-1.3.1"
    )
    store_sha = sha256_file(archive)
    if store_sha != source["archive_sha256"]:
        raise ValueError(
            f"{archive}: sha256 {store_sha}, expected {source['archive_sha256']}"
        )
    work = Path(tempfile.mkdtemp(prefix="functiondb-effectiveness."))
    shutil.copyfile(archive, work / archive.name)
    (work / "main.c").write_text(MAIN_C, encoding="utf-8")
    script = f"""
set -eu
tar -xzf {archive.name}
cd zlib-1.3.1
./configure --static >/dev/null
make -j1 libz.a CFLAGS="-g -O2 -fno-ident" >/dev/null
cd ..
objs=$(cd zlib-1.3.1 && ar t libz.a | sed 's#^#zlib-1.3.1/#')
gcc -g -O2 -fno-ident -I zlib-1.3.1 main.c $objs -o zlib-functiondb-test
"""
    image = toolchain["function_toolchain_image"]
    platform = toolchain["function_toolchain_platform"]
    command = [
        "docker",
        "run",
        "--rm",
        "--platform",
        platform,
        "--user",
        f"{os.getuid()}:{os.getgid()}",
        "-e",
        "HOME=/tmp",
        "-v",
        f"{work}:/work",
        "-w",
        "/work",
        image,
        "sh",
        "-c",
        script,
    ]
    result = subprocess.run(command, text=True, capture_output=True)
    if result.returncode != 0:
        raise RuntimeError(
            f"fixture build failed ({result.returncode}):\n{result.stdout}\n{result.stderr}"
        )
    binary = work / "zlib-functiondb-test"
    if not binary.is_file():
        raise RuntimeError(f"fixture build produced no binary in {work}")
    return binary


def parse_elf_functions(binary: Path) -> dict[str, set[int]]:
    output = subprocess.check_output(["readelf", "-sW", str(binary)], text=True)
    by_name: dict[str, set[int]] = defaultdict(set)
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 8 or not parts[0].endswith(":"):
            continue
        if parts[3] != "FUNC" or parts[6] == "UND":
            continue
        try:
            value = int(parts[1], 16)
            size = int(parts[2], 0)
        except ValueError:
            continue
        if size <= 0:
            continue
        name = parts[7].split("@", 1)[0]
        by_name[name].add(value)
    return by_name


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--fission-cli",
        type=Path,
        required=True,
        help="path to a built fission_cli binary with FunctionDB consumer support",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="fission-data repository root (default: parent of benchmarks/)",
    )
    parser.add_argument(
        "--archive",
        type=Path,
        default=None,
        help="pinned zlib-1.3.1.tar.gz (default: ROOT/upstream/inputs/...)",
    )
    parser.add_argument("--binary", type=Path, default=None, help="use an existing test binary")
    parser.add_argument("--report", type=Path, default=None, help="write JSON report here")
    args = parser.parse_args()
    root = args.root.resolve()
    archive = args.archive or (root / "upstream" / "inputs" / "zlib-1.3.1.tar.gz")

    temp_dir: str | None = None
    if args.binary:
        binary = args.binary.resolve()
    else:
        binary = build_zlib_binary(root, archive)
        temp_dir = str(binary.parent)
    try:
        functions = load_toml(root / "catalog" / "functions.toml")
        o2 = next(
            dataset
            for dataset in functions["dataset"]
            if dataset["id"].endswith("/O2")
        )
        jsonl = root / o2["jsonl_path"]
        dataset_names = {
            json.loads(line)["symbol"]
            for line in jsonl.read_text(encoding="utf-8").splitlines()
        }
        elf_functions = parse_elf_functions(binary)
        gt_by_name = {
            name: next(iter(addresses))
            for name, addresses in elf_functions.items()
            if name in dataset_names
        }
        gt_addresses = set(gt_by_name.values())

        command = [
            str(args.fission_cli),
            "--resource-root",
            str(root),
            "--no-db",
            "identify",
            str(binary),
            "--json",
        ]
        result = subprocess.run(command, text=True, capture_output=True)
        if result.returncode != 0:
            raise RuntimeError(
                f"fission_cli identify failed ({result.returncode}):\n{result.stdout}\n{result.stderr}"
            )
        payload = json.loads(result.stdout)
        matches = payload.get("functiondb_matches", [])
        candidates_by_address: dict[int, set[str]] = defaultdict(set)
        for match in matches:
            candidates_by_address[int(match["address"], 16)].add(match["name"])

        matched_names = 0
        unmatched_names = []
        for name, address in sorted(gt_by_name.items()):
            if name in candidates_by_address.get(address, set()):
                matched_names += 1
            else:
                unmatched_names.append(name)
        matched_addresses = set(candidates_by_address)
        address_hits = matched_addresses & gt_addresses
        ambiguous_addresses = sum(
            1
            for address in matched_addresses
            if len(candidates_by_address[address]) > 1
        )
        wrong_addresses = [
            address
            for address in sorted(address_hits)
            if not (candidates_by_address[address] & {
                name for name, addr in gt_by_name.items() if addr == address
            })
        ]
        report = {
            "schema_version": 1,
            "binary": {
                "bytes": binary.stat().st_size,
                "zlib_o2_ground_truth_names": len(gt_by_name),
                "zlib_o2_ground_truth_addresses": len(gt_addresses),
            },
            "functiondb": {
                "databases_loaded": payload.get("functiondb_databases", 0),
                "functions_loaded": payload.get("functiondb_functions", 0),
                "functions_considered": payload.get("functiondb_considered", 0),
                "matches_reported": len(matches),
                "matched_unique_addresses": len(matched_addresses),
                "matched_zlib_names": matched_names,
                "name_recall": round(matched_names / max(1, len(gt_by_name)), 6),
                "address_recall": round(
                    len(address_hits) / max(1, len(gt_addresses)), 6
                ),
                "ambiguous_addresses": ambiguous_addresses,
                "wrong_addresses": len(wrong_addresses),
                "unmatched_names_sample": unmatched_names[:10],
                "matched_variants": dict(
                    Counter(m["dataset"].rsplit("/", 1)[-1] for m in matches)
                ),
            },
            "fid": {
                "functions_considered": payload.get("functions_considered", 0),
                "functions_matched": payload.get("functions_matched", 0),
            },
        }
        text = json.dumps(report, indent=2, sort_keys=True)
        print(text)
        if args.report:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(text + "\n", encoding="utf-8")
        return 0 if not wrong_addresses and matched_names == len(gt_by_name) else 1
    finally:
        if temp_dir:
            shutil.rmtree(temp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
