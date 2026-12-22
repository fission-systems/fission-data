#!/usr/bin/env python3
"""Measure FPK3 queries from a cold start.

Every measurement runs in a fresh process. With a cold disk it also reads a
fresh copy of the image that the operating system has not cached:
- on macOS the copy is written with F_NOCACHE;
- on Linux its pages are dropped with POSIX_FADV_DONTNEED.

Neither needs root. The device's own cache is not flushed.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path

SCENARIOS = ["open", "functions", "misses", "types", "prototypes", "aggregates", "session"]
CHUNK = 1 << 20
# <sys/fcntl.h> on macOS; Python's fcntl does not name F_NOCACHE everywhere.
F_NOCACHE = 48
F_FULLFSYNC = 51


def uncached_copy(source: Path, target: Path) -> None:
    target.unlink(missing_ok=True)
    system = platform.system()
    with source.open("rb", buffering=0) as reader, target.open("wb", buffering=0) as writer:
        if system == "Darwin":
            import fcntl

            fcntl.fcntl(reader, F_NOCACHE, 1)
            fcntl.fcntl(writer, F_NOCACHE, 1)
        while chunk := reader.read(CHUNK):
            writer.write(chunk)
        os.fsync(writer.fileno())
        if system == "Darwin":
            # fsync leaves data in the drive's queue, and the first reads
            # would wait for those writes.
            fcntl.fcntl(writer, F_FULLFSYNC)
        if system == "Linux":
            os.posix_fadvise(writer.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
        elif system != "Darwin":
            raise SystemExit(f"no way to drop the page cache on {system}")


def run(bench: Path, image: Path, probes: Path, scenario: str, extra: list[str]) -> dict:
    command = [str(bench), "cold", str(image), str(probes), scenario, *extra]
    output = subprocess.run(command, check=True, capture_output=True, text=True).stdout
    return json.loads(output)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--bench", type=Path, required=True, help="built read_path binary")
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--probes", type=Path, required=True, help="output of cold-probes")
    parser.add_argument("--disk", choices=["cold", "warm"], default="cold")
    parser.add_argument("--repeat", type=int, default=5)
    parser.add_argument("--scenario", action="append", choices=SCENARIOS)
    parser.add_argument("--json", action="store_true", help="print medians as JSON")
    parser.add_argument("extra", nargs="*", help="passed to the bench binary, after --")
    args = parser.parse_args()

    report = {}
    with tempfile.TemporaryDirectory(dir=args.image.resolve().parent) as directory:
        copy = Path(directory) / "image.fpk3"
        if args.disk == "warm":
            copy.write_bytes(args.image.read_bytes())
        for scenario in args.scenario or SCENARIOS:
            runs = []
            for _ in range(args.repeat):
                if args.disk == "cold":
                    uncached_copy(args.image, copy)
                runs.append(run(args.bench, copy, args.probes, scenario, args.extra))
            median = lambda values: statistics.median(values)  # noqa: E731
            report[scenario] = {
                "open_ms": median(item["open_ms"] for item in runs),
                "elapsed_ms_after": {
                    key: median(item["elapsed_ms_after"][key] for item in runs)
                    for key in runs[0]["elapsed_ms_after"]
                },
                "total_ms": median(item["total_ms"] for item in runs),
                "page_verifications": median(item["page_verifications"] for item in runs),
                "disk_reads": median(item.get("disk_reads", 0) for item in runs),
                "rss_mib": median((item["rss_kib"] or 0) for item in runs) / 1024,
            }
    if args.json:
        json.dump(report, sys.stdout, indent=2)
        print()
        return 0
    for scenario, row in report.items():
        after = "  ".join(f"@{key} {value:.2f}" for key, value in row["elapsed_ms_after"].items())
        print(
            f"{scenario:11s} open {row['open_ms']:7.2f} ms  {after:52s} "
            f"pages {row['page_verifications']:5.0f}  reads {row['disk_reads']:5.0f}  rss {row['rss_mib']:5.1f} MiB"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
