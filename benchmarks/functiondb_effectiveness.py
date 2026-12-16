#!/usr/bin/env python3
"""Measure FunctionDB identification and decompiler naming effectiveness.

For each requested zlib 1.3.1 optimization variant, builds an unstripped and
stripped x86_64 Linux binary with the pinned GCC container, then runs the
Fission CLI with this repository as `--resource-root`:

- `identify --json` on the stripped binary: FunctionDB byte-fingerprint recall,
  wrong-name and ambiguity counts, and the FID matcher counts (zero: this
  repository no longer contains FID tables, so the run measures Fission
  without FID);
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


def build_zlib_binaries(
    root: Path, archive: Path, optimization: str, dataset: dict
) -> tuple[Path, Path, Path]:
    if dataset["library"] != "zlib":
        raise ValueError(f"unsupported zlib adapter for {dataset['library']}")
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
for o in $objs; do nm -P --defined-only "$o"; done \\
  | awk '$2 ~ /^[TtWw]$/ && $4 > 0 {{print $1}}' \\
  | LC_ALL=C sort -u > zlib-functiondb-{optimization}-symbols.txt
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
    symbols = work / f"zlib-functiondb-{optimization}-symbols.txt"
    if not unstripped.is_file() or not stripped.is_file() or not symbols.is_file():
        raise RuntimeError(f"fixture build produced no binaries in {work}")
    return unstripped, stripped, symbols


BUILD_ADAPTERS = {
    "zlib": build_zlib_binaries,
}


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
    dataset: dict,
    optimization: str,
    unstripped: Path,
    stripped: Path,
    symbol_names_path: Path,
    enable_decomp: bool,
) -> dict:
    jsonl = root / dataset["jsonl_path"]
    dataset_names = {
        json.loads(line)["symbol"]
        for line in jsonl.read_text(encoding="utf-8").splitlines()
    }
    # Ground truth comes from the compiled object files (nm), not from the
    # FunctionDB dataset being evaluated.
    object_names = {
        line.strip()
        for line in symbol_names_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    }
    elf_functions = parse_elf_functions(unstripped)
    gt_pairs = {
        (address, name)
        for name, addresses in elf_functions.items()
        if name in object_names
        for address in addresses
    }
    gt_by_name = {
        name: next(iter(addresses))
        for name, addresses in elf_functions.items()
        if name in object_names
    }
    gt_names_by_address: dict[int, set[str]] = defaultdict(set)
    for address, name in gt_pairs:
        gt_names_by_address[address].add(name)
    gt_addresses = set(gt_names_by_address)
    all_elf_names_by_address: dict[int, set[str]] = defaultdict(set)
    for name, addresses in elf_functions.items():
        for address in addresses:
            all_elf_names_by_address[address].add(name)

    identify = run_cli(cli, root, ["identify", str(stripped), "--json"])
    if identify.returncode != 0:
        raise RuntimeError(
            f"identify failed ({identify.returncode}):\n{identify.stdout}\n{identify.stderr}"
        )
    payload = json.loads(identify.stdout)
    identify_matches = payload.get("functiondb_matches", [])
    candidate_pairs = {
        (int(match["address"], 16), match["name"])
        for match in identify_matches
    }
    candidates_by_address: dict[int, set[str]] = defaultdict(set)
    for match in identify_matches:
        candidates_by_address[int(match["address"], 16)].add(match["name"])
    true_positive_pairs = candidate_pairs & gt_pairs
    false_positive_pairs = candidate_pairs - gt_pairs
    out_of_scope = sorted(
        address
        for address, name in false_positive_pairs
        if address not in gt_addresses
    )
    wrong_at_gt_address = sorted(
        (address, name)
        for address, name in false_positive_pairs
        if address in gt_addresses
    )
    ambiguous_extra_pairs = [
        (address, name)
        for address, name in wrong_at_gt_address
        if any(
            (address, expected) in true_positive_pairs
            for expected in gt_names_by_address[address]
        )
    ]
    unexpected_fp_pairs = [
        pair
        for pair in false_positive_pairs
        if not any(
            (pair[0], expected) in true_positive_pairs
            for expected in gt_names_by_address.get(pair[0], set())
        )
    ]
    unexpected_fp_addresses = {address for address, _ in unexpected_fp_pairs}
    matched_addresses = set(candidates_by_address)
    address_hits = matched_addresses & gt_addresses
    ambiguous_addresses = sorted(
        address
        for address in matched_addresses
        if len(candidates_by_address[address]) > 1
    )
    precision = (
        len(true_positive_pairs) / len(candidate_pairs) if candidate_pairs else 1.0
    )
    recall = (
        len(true_positive_pairs) / len(gt_pairs) if gt_pairs else 1.0
    )
    f1 = (
        2 * precision * recall / (precision + recall)
        if precision + recall > 0
        else 0.0
    )
    report = {
        "library": dataset["library"],
        "library_version": dataset["library_version"],
        "platform": dataset["platform"],
        "optimization": optimization,
        "ground_truth": {
            "object_symbol_names": len(object_names),
            "matched_names": len({name for _, name in gt_pairs}),
            "addresses": len(gt_addresses),
            "address_name_pairs": len(gt_pairs),
        },
        "identify": {
            "databases_loaded": payload.get("functiondb_databases", 0),
            "functions_loaded": payload.get("functiondb_functions", 0),
            "functions_considered": payload.get("functiondb_considered", 0),
            "candidate_records": len(identify_matches),
            "unique_candidates": len(candidate_pairs),
            "true_positive_candidates": len(true_positive_pairs),
            "false_positive_candidates": len(false_positive_pairs),
            "out_of_scope_candidate_addresses": len(set(out_of_scope)),
            "wrong_candidate_names_at_gt_addresses": len(wrong_at_gt_address),
            "ambiguous_extra_candidates": len(ambiguous_extra_pairs),
            "unexpected_false_positive_addresses": len(unexpected_fp_addresses),
            "unexpected_false_positive_candidates": len(unexpected_fp_pairs),
            "matched_unique_addresses": len(matched_addresses),
            "matched_gt_addresses": len(address_hits),
            "matched_gt_pairs": len(true_positive_pairs),
            "precision": round(precision, 6),
            "recall": round(recall, 6),
            "f1": round(f1, 6),
            "ambiguous_addresses": len(ambiguous_addresses),
            "unidentified_rate": round(
                1.0 - len(address_hits) / max(1, len(gt_addresses)), 6
            ),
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
        decomp_names = {
            int(record["address"], 16): record.get("name", "")
            for record in records
        }
        # A decompiler-restored name is correct when it equals an ELF symbol
        # name at that address; names outside the zlib set are checked too.
        restored = []
        wrong_decomp = []
        for address, got in sorted(decomp_names.items()):
            if not got or got.startswith("sub_"):
                continue
            if address in gt_names_by_address and got in gt_names_by_address[address]:
                restored.append(address)
            elif got not in all_elf_names_by_address.get(address, set()):
                wrong_decomp.append(
                    (address, got, sorted(all_elf_names_by_address.get(address, set())))
                )
        expected_unique_addresses = {
            address
            for address in gt_addresses
            if len(candidates_by_address.get(address, set())) == 1
        }
        expected_unique = len(expected_unique_addresses)
        restored_addresses = set(restored)
        unrestored_unique = sorted(expected_unique_addresses - restored_addresses)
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
            "unrestored_unique_samples": [
                {
                    "address": hex(address),
                    "expected": sorted(gt_names_by_address.get(address, set())),
                    "candidates": sorted(candidates_by_address.get(address, set())),
                    "got": decomp_names.get(address, ""),
                }
                for address in unrestored_unique[:5]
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
        "--datasets",
        default=None,
        help="comma-separated library/version selectors (default: all FunctionDB datasets with adapters)",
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
    parser.add_argument(
        "--require-strict-precision",
        action="store_true",
        help="fail unless strict candidate precision is 1.0 (ambiguous aliases lower it)",
    )
    parser.add_argument("--report", type=Path, default=None, help="write JSON report here")
    args = parser.parse_args()
    root = args.root.resolve()
    archive = args.archive or (root / "upstream" / "inputs" / "zlib-1.3.1.tar.gz")
    variants = [item.strip() for item in args.variants.split(",") if item.strip()]
    functions = load_toml(root / "catalog" / "functions.toml")
    dataset_groups: dict[tuple[str, str, str], list[dict]] = {}
    for dataset in functions["dataset"]:
        key = (dataset["library"], dataset["library_version"], dataset["platform"])
        dataset_groups.setdefault(key, []).append(dataset)
    selectors = (
        {item.strip() for item in args.datasets.split(",") if item.strip()}
        if args.datasets
        else None
    )
    selected_groups = [
        datasets
        for (library, version, _platform), datasets in sorted(dataset_groups.items())
        if selectors is None or f"{library}/{version}" in selectors
    ]
    if not selected_groups:
        raise SystemExit("no FunctionDB dataset matched --datasets")
    reports = []
    work_dirs = []
    try:
        for group in selected_groups:
            library = group[0]["library"]
            adapter = BUILD_ADAPTERS.get(library)
            if adapter is None:
                raise SystemExit(
                    f"no benchmark build adapter for library {library!r}; "
                    f"add one to BUILD_ADAPTERS"
                )
            for optimization in variants:
                dataset = next(
                    (item for item in group if item["optimization"] == optimization),
                    None,
                )
                if dataset is None:
                    raise SystemExit(
                        f"no FunctionDB dataset for {library} {optimization}"
                    )
                unstripped, stripped, symbols = adapter(
                    root, archive, optimization, dataset
                )
                work_dirs.append(unstripped.parent)
                report = evaluate_variant(
                    root,
                    args.fission_cli.resolve(),
                    dataset,
                    optimization,
                    unstripped,
                    stripped,
                    symbols,
                    enable_decomp=not args.skip_decomp,
                )
                reports.append(report)
        identify_recall_pass = all(
            item["identify"]["recall"] == 1.0
            and item["identify"]["unexpected_false_positive_addresses"] == 0
            for item in reports
        )
        identify_strict_precision_pass = all(
            item["identify"]["precision"] == 1.0 for item in reports
        )
        decompiler_naming_pass = all(
            item.get("decompiler", {}).get("wrong_names", 0) == 0
            and item.get("decompiler", {}).get("restored_names", 0)
            == item.get("decompiler", {}).get("expected_restorable_addresses", 0)
            for item in reports
        )
        output = {
            "schema_version": 1,
            "variants": reports,
            "checks": {
                "identify_recall_pass": identify_recall_pass,
                "identify_strict_precision_pass": identify_strict_precision_pass,
                "decompiler_naming_pass": (args.skip_decomp or decompiler_naming_pass),
                "strict_precision_required": args.require_strict_precision,
                "overall_pass": (
                    identify_recall_pass
                    and (args.skip_decomp or decompiler_naming_pass)
                    and (not args.require_strict_precision or identify_strict_precision_pass)
                ),
            },
        }
        text = json.dumps(output, indent=2, sort_keys=True)
        print(text)
        if args.report:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(text + "\n", encoding="utf-8")
        return 0 if output["checks"]["overall_pass"] else 1
    finally:
        for directory in work_dirs:
            shutil.rmtree(directory, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
