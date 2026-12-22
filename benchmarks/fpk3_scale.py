#!/usr/bin/env python3
"""Measure FPK3 images of increasing size (FKB-PERF-08).

For each image written by the `scale_image` example, this runs the
`read_path` bench binary:
- `cold`: every scenario in a fresh process, on a copy of the image that the
  operating system has not cached;
- `warm`: the same with the image in the operating system's cache;
- `queries`: latency of each query kind in one process, for the first call
  with every input and in steady state.

Peak RSS and page faults come from `/usr/bin/time`, so this needs macOS or
GNU time. The image reader reads with `pread`, so a page it fetches from disk
is a disk read in the report, not a page fault.

Usage:
  python3 benchmarks/fpk3_scale.py --bench BENCH_BINARY \\
    --image 10k=IMAGE:PROBES --image 1m=IMAGE:PROBES > report.json
"""

from __future__ import annotations

import argparse
import json
import re
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from fpk3_cold_start import SCENARIOS, uncached_copy

# macOS prints "123  page faults", GNU time "...page faults: 123".
COUNTERS = {
    "peak_rss_bytes": (r"(\d+)\s+maximum resident set size", 1),
    "peak_rss_kib": (r"Maximum resident set size \(kbytes\):\s*(\d+)", 1024),
    "major_faults": (r"(\d+)\s+page faults|Major \(requiring I/O\) page faults:\s*(\d+)", 1),
    "minor_faults": (r"(\d+)\s+page reclaims|Minor \(reclaiming a frame\) page faults:\s*(\d+)", 1),
}


def parse_time(stderr: str) -> dict[str, int]:
    """Peak memory in bytes and page faults from the output of `time`."""
    found = {}
    for name, (pattern, unit) in COUNTERS.items():
        if match := re.search(pattern, stderr):
            value = next(group for group in match.groups() if group is not None)
            found[name.replace("_kib", "_bytes")] = int(value) * unit
    return found


def timed(command: list[str]) -> dict[str, Any]:
    flag = "-l" if sys.platform == "darwin" else "-v"
    result = subprocess.run(["/usr/bin/time", flag, *command], text=True, capture_output=True)
    if result.returncode != 0:
        raise SystemExit(f"{' '.join(command)} failed:\n{result.stderr}")
    return {**json.loads(result.stdout), **parse_time(result.stderr)}


def clone(source: Path, target: Path) -> None:
    """A copy-on-write copy: a new file without cached pages, made without
    reading the image."""
    target.unlink(missing_ok=True)
    subprocess.run(["cp", "-c", str(source), str(target)], check=True)


def medians(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """The median of every number, at any depth."""
    result = {}
    for key, value in runs[0].items():
        if isinstance(value, dict):
            result[key] = medians([run[key] for run in runs])
        elif isinstance(value, (int, float)):
            result[key] = statistics.median(run[key] for run in runs)
        else:
            result[key] = value
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--bench", type=Path, required=True, help="built read_path binary")
    parser.add_argument("--image", action="append", required=True, metavar="NAME=IMAGE:PROBES")
    parser.add_argument("--repeat", type=int, default=5)
    parser.add_argument("--budget-ms", type=int, default=500, help="steady state, per query kind")
    parser.add_argument("--scenario", action="append", choices=SCENARIOS)
    parser.add_argument(
        "--clone",
        action="store_true",
        help="make cold copies as APFS clones instead of copying all bytes",
    )
    args = parser.parse_args()

    report: dict[str, Any] = {}
    for entry in args.image:
        name, paths = entry.split("=", 1)
        image, probes = (Path(path) for path in paths.rsplit(":", 1))
        row: dict[str, Any] = {"bytes": image.stat().st_size, "cold": {}, "warm": {}}
        scenarios = args.scenario or SCENARIOS
        with tempfile.TemporaryDirectory(dir=image.resolve().parent) as directory:
            copy = Path(directory) / "image.fpk3"
            for scenario in scenarios:
                runs = []
                for _ in range(args.repeat):
                    (clone if args.clone else uncached_copy)(image, copy)
                    runs.append(timed([str(args.bench), "cold", str(copy), str(probes), scenario]))
                row["cold"][scenario] = medians(runs)
                # The copy is cached now, as far as this scenario reads it.
                command = [str(args.bench), "cold", str(copy), str(probes), scenario]
                row["warm"][scenario] = medians([timed(command) for _ in range(args.repeat)])
            budget = ["--budget-ms", str(args.budget_ms)]
            row["queries"] = medians(
                [
                    timed([str(args.bench), "image-queries", str(copy), str(probes), *budget])
                    for _ in range(min(args.repeat, 3))
                ]
            )
        report[name] = row
    json.dump(report, sys.stdout, indent=2)
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
