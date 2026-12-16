#!/usr/bin/env python3
"""Measure FunctionDB identification and decompiler naming effectiveness.

For each requested zlib 1.3.1 optimization variant, builds an unstripped and
stripped x86_64 Linux binary with the pinned GCC container, then runs the
Fission CLI with this repository as `--resource-root`:

- `identify --json` on the stripped binary: FunctionDB byte-fingerprint recall,
  wrong-name and ambiguity counts, and the FID baseline;
- `decomp --all --json` on the stripped binary: automatic function-name
  restoration by the decompiler, compared with ELF symbol-table ground truth.

FreshBench evaluation corpora are not used; this is a data-quality benchmark
for the FunctionDB integration path.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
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
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_zlib_binaries(root: Path, archive: Path, optimization: str) -> tuple[Path, Path]:
    sources = load_toml(root / "catalog" / "sources.toml")
    toolchain = sources["toolchain"]
    source = next(item for item in sources["source"] if item["id"] == "zlib-1.3.1")
    actual_sha = sha256_file(archive)
    if actual_sha != source["archive_sha256"]:
        raise ValueError(
            f"{archive}: sha256 {actual_sha}, expected {source['archive_sha256']}"
        )
    work = Path(tempfile.mkdtemp(prefix=f"functiondb-{optimization}."))
    shutil.copyfile(archive, work / archive.name)
    (work / "main.c").write_text(MAIN_C, encoding="utf-8")
    script = f"""
set -eu
tar -xzf {archive.name}
cd zlib-1.3.1
./configure --static >/dev/null
make -j1 libz.a CFLAGS="-g -{optimization} -fno-ident" >/dev/null
cd ..
objs=$(cd zlib-1.3.1 && ar t libz.a | sed 's#^#zlib-1.3.1/#')
gcc -g -{optimization} -fno-ident -I zlib-1.3.1 main.c $objs -o zlib-functiondb-{optimization}
cp zlib-functiondb-{optimization} zlib-functiondb-{optimization}-stripped
strip zlib-functiondb-{optimization}-stripped
"""
    command = [
        "docker",
        "run",
        "--rm",
        "--platform",
        toolchain["function_toolchain_platform"],
        "--user",
        f"{os.getuid()}:{os.getgid()}",
        "-e",
        "HOME=/tmp",
        "-v",
        f"{work}:/work",
        "-w",
        "/work",
        toolchain["function_toolchain_image"],
        "sh",
        "-c",
        script,
    ]
    result = subprocess.run(command, text=True, capture_output=True)
    if result.returncode != 0:
        raise RuntimeError(
            f"{optimization} fixture build failed ({result.returncode}):\n"
            f"{result.stdout}\n{result.stderr}"
        )
    unstripped = work / f"zlib-functiondb-{optimization}"
    stripped = work / f"zlib-functiondb-{optimization}-stripped"
    if not unstripped.is_file() or not stripped.is_file():
        raise RuntimeError(f"fixture build produced no binaries in {work}")
    return unstripped, stripped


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
        by_name[parts[7].split("@", 1)[0]].add(value)
    return by_name


def run_cli(cli: Path, root: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(cli), "--resource-root", str(root), "--no-db", *args],
        text=True,
        capture_output=True,
    )


def evaluate_variant(
    root: Path,
    cli: Path,
    optimization: str,
    unstripped: Path,
    stripped: Path,
    enable_decomp: bool,
) -> dict:
    functions = load_toml(root / "catalog" / "functions.toml")
    dataset = next(
        item
        for item in functions["dataset"]
        if item["optimization"] == optimization
    )
    jsonl = root / dataset["jsonl_path"]
    dataset_names = {
        json.loads(line)["symbol"]
        for line in jsonl.read_text(encoding="utf-8").splitlines()
    }
    elf_functions = parse_elf_functions(unstripped)
    gt_by_name = {
        name: next(iter(addresses))
        for name, addresses in elf_functions.items()
        if name in dataset_names
    }
    gt_names_by_address: dict[int, set[str]] = defaultdict(set)
    for name, address in gt_by_name.items():
        gt_names_by_address[address].add(name)
    gt_addresses = set(gt_names_by_address)

    identify = run_cli(
        cli, root, ["identify", str(stripped), "--json"]
    )
    if identify.returncode != 0:
        raise RuntimeError(
            f"identify failed ({identify.returncode}):\n{identify.stdout}\n{identify.stderr}"
        )
    payload = json.loads(identify.stdout)
    identify_matches = payload.get("functiondb_matches", [])
    candidates_by_address: dict[int, set[str]] = defaultdict(set)
    for match in identify_matches:
        candidates_by_address[int(match["address"], 16)].add(match["name"])
    matched_names = sum(
        1
        for name, address in gt_by_name.items()
        if name in candidates_by_address.get(address, set())
    )
    matched_addresses = set(candidates_by_address)
    address_hits = matched_addresses & gt_addresses
    ambiguous_addresses = sorted(
        address
        for address in matched_addresses
        if len(candidates_by_address[address]) > 1
    )
    wrong_identify = [
        address
        for address in sorted(address_hits)
        if not (candidates_by_address[address] & gt_names_by_address[address])
    ]
    report = {
        "optimization": optimization,
        "ground_truth": {
            "names": len(gt_by_name),
            "addresses": len(gt_addresses),
        },
        "identify": {
            "databases_loaded": payload.get("functiondb_databases", 0),
            "functions_loaded": payload.get("functiondb_functions", 0),
            "functions_considered": payload.get("functiondb_considered", 0),
            "matches_reported": len(identify_matches),
            "matched_unique_addresses": len(matched_addresses),
            "matched_names": matched_names,
            "name_recall": round(matched_names / max(1, len(gt_by_name)), 6),
            "address_recall": round(len(address_hits) / max(1, len(gt_addresses)), 6),
            "ambiguous_addresses": len(ambiguous_addresses),
            "wrong_addresses": len(wrong_identify),
            "matched_variants": dict(
                Counter(m["dataset"].rsplit("/", 1)[-1] for m in identify_matches)
            ),
            "fid_considered": payload.get("functions_considered", 0),
            "fid_matched": payload.get("functions_matched", 0),
        },
    }
    if enable_decomp:
        decomp = run_cli(
            cli, root, ["decomp", str(stripped), "--all", "--json"]
        )
        if decomp.returncode != 0:
            raise RuntimeError(
                f"decomp failed ({decomp.returncode}):\n{decomp.stdout[:2000]}\n{decomp.stderr[:2000]}"
            )
        records = json.loads(decomp.stdout)
        decomp_names = {int(record["address"], 16): record.get("name", "") for record in records}
        # A decompiler restored name is correct when it equals the ELF symbol
        # name. FunctionDB skips addresses with several distinct candidate names.
        restored = []
        wrong_decomp = []
        for address in sorted(gt_addresses):
            got = decomp_names.get(address, "")
            if not got or got.startswith("sub_"):
                continue
            if got in gt_names_by_address[address]:
                restored.append(address)
            else:
                wrong_decomp.append((address, got, sorted(gt_names_by_address[address])))
        expected_unique = sum(
            1
            for address in gt_addresses
            if len(candidates_by_address.get(address, set())) == 1
        )
        report["decompiler"] = {
            "functions_decompiled": len(records),
            "expected_restorable_addresses": expected_unique,
            "restored_names": len(restored),
            "name_recall": round(len(restored) / max(1, len(gt_by_name)), 6),
            "unique_name_recall": round(
                len(restored) / max(1, expected_unique), 6
            ),
            "wrong_names": len(wrong_decomp),
            "wrong_samples": [
                {
                    "address": hex(address),
                    "got": got,
                    "expected": expected,
                }
                for address, got, expected in wrong_decomp[:5]
            ],
        }
    return report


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
    parser.add_argument(
        "--variants",
        default="O0,O2,Os",
        help="comma-separated optimization variants (default: O0,O2,Os)",
    )
    parser.add_argument(
        "--skip-decomp",
        action="store_true",
        help="only run identify; skip decomp --all",
    )
    parser.add_argument("--report", type=Path, default=None, help="write JSON report here")
    args = parser.parse_args()
    root = args.root.resolve()
    archive = args.archive or (root / "upstream" / "inputs" / "zlib-1.3.1.tar.gz")
    variants = [item.strip() for item in args.variants.split(",") if item.strip()]
    reports = []
    work_dirs = []
    try:
        for optimization in variants:
            unstripped, stripped = build_zlib_binaries(root, archive, optimization)
            work_dirs.append(unstripped.parent)
            report = evaluate_variant(
                root,
                args.fission_cli.resolve(),
                optimization,
                unstripped,
                stripped,
                enable_decomp=not args.skip_decomp,
            )
            reports.append(report)
        output = {
            "schema_version": 1,
            "variants": reports,
            "all_identify_perfect": all(
                item["identify"]["name_recall"] == 1.0
                and item["identify"]["wrong_addresses"] == 0
                for item in reports
            ),
            "all_decompiler_perfect": all(
                item.get("decompiler", {}).get("wrong_names", 0) == 0
                and item.get("decompiler", {}).get("restored_names", 0)
                == item.get("decompiler", {}).get("expected_restorable_addresses", 0)
                for item in reports
            ),
        }
        text = json.dumps(output, indent=2, sort_keys=True)
        print(text)
        if args.report:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(text + "\n", encoding="utf-8")
        return (
            0
            if output["all_identify_perfect"]
            and (args.skip_decomp or output["all_decompiler_perfect"])
            else 1
        )
    finally:
        for directory in work_dirs:
            shutil.rmtree(directory, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
