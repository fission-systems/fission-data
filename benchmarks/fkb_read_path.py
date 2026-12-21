#!/usr/bin/env python3
"""FKB-PERF-00 driver: read-path baseline for FPK2 shards and generations.

Builds the ``read_path`` bench binary of ``rust/fission-kb`` once, then for
each generation directory:

- records on-disk bytes per domain (JSONL vs FPK2, summed over shards) and
  for the generation index files;
- runs every memory mode of the bench binary in a fresh process under
  ``/usr/bin/time`` (``-l`` on macOS, ``-v`` on Linux) and records wall time,
  peak RSS (and the macOS peak memory footprint), the RSS the binary samples
  with ``ps`` right after loading and, on macOS (in one extra run), the live
  malloc bytes read with ``heap <pid>`` at the same point;
- runs the in-process phase breakdown and the warm query benchmark.

Peak memory is measured from outside the process because the crate forbids
``unsafe`` code, which rules out a counting global allocator.

Usage:
  python3 benchmarks/fkb_read_path.py \\
    --dataset zlib=datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0 \\
    --dataset 10k=target/fkb-scale/impls-10000-seed-1-block-4096 \\
    --report target/fkb-scale/read-path-report.json
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import statistics
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
MEMORY_MODES = ("noop", "generation", "shards-jsonl-only", "shards", "verified", "open")


def check_query_outcomes(queries: dict[str, Any]) -> list[str]:
    """Return a problem for every query whose hit count contradicts its name.

    Queries named ``*_hit*`` must hit on every call and ``*_miss*`` must never
    hit; ``resolve_aggregates`` must hit. A matching regression would
    otherwise make a benchmark faster by returning nothing.
    """
    problems = []
    for name, stats in sorted(queries.get("queries", {}).items()):
        calls = stats.get("calls", 0)
        hits = stats.get("hit_calls", 0)
        if "_miss" in name:
            expected = 0
        elif "_hit" in name or name == "resolve_aggregates":
            expected = calls
        else:
            continue
        if hits != expected:
            problems.append(f"{name}: {hits} of {calls} calls hit, expected {expected}")
    return problems


def _run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, check=True, text=True, capture_output=True, **kwargs)


def machine_info() -> dict[str, Any]:
    info: dict[str, Any] = {
        "platform": platform.platform(),
        "machine": platform.machine(),
        "python": platform.python_version(),
    }
    info["rustc"] = _run(["rustc", "--version"], cwd=ROOT / "rust" / "fission-kb").stdout.strip()
    if sys.platform == "darwin":
        sysctl = lambda key: _run(["sysctl", "-n", key]).stdout.strip()  # noqa: E731
        info["cpu"] = sysctl("machdep.cpu.brand_string")
        info["logical_cpus"] = int(sysctl("hw.ncpu"))
        info["memory_bytes"] = int(sysctl("hw.memsize"))
        info["os"] = " ".join(
            _run(["sw_vers", flag]).stdout.strip() for flag in ("-productName", "-productVersion")
        )
    else:
        info["os"] = platform.platform()
        cpuinfo = Path("/proc/cpuinfo")
        if cpuinfo.exists():
            match = re.search(r"model name\s*:\s*(.+)", cpuinfo.read_text())
            info["cpu"] = match.group(1) if match else platform.processor()
    return info


def build_bench() -> Path:
    result = _run(
        [
            "cargo",
            "bench",
            "-p",
            "fission-kb",
            "--bench",
            "read_path",
            "--no-run",
            "--locked",
            "--message-format=json",
        ],
        cwd=ROOT,
    )
    executable = None
    for line in result.stdout.splitlines():
        message = json.loads(line)
        if (
            message.get("reason") == "compiler-artifact"
            and message.get("target", {}).get("name") == "read_path"
            and message.get("executable")
        ):
            executable = Path(message["executable"])
    if executable is None:
        raise SystemExit("could not locate the read_path bench executable")
    return executable


def timed(command: list[str]) -> dict[str, Any]:
    """Run a command under /usr/bin/time and return its JSON output + memory."""

    if sys.platform == "darwin":
        wrapped = ["/usr/bin/time", "-l", *command]
    else:
        wrapped = ["/usr/bin/time", "-v", *command]
    result = subprocess.run(wrapped, text=True, capture_output=True)
    if result.returncode != 0:
        raise RuntimeError(f"{' '.join(command)} failed:\n{result.stderr}")
    report = json.loads(result.stdout.strip().splitlines()[-1])
    stderr = result.stderr
    if sys.platform == "darwin":
        rss = re.search(r"(\d+)\s+maximum resident set size", stderr)
        footprint = re.search(r"(\d+)\s+peak memory footprint", stderr)
        report["peak_rss_bytes"] = int(rss.group(1)) if rss else None
        report["peak_footprint_bytes"] = int(footprint.group(1)) if footprint else None
    else:
        rss = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", stderr)
        report["peak_rss_bytes"] = int(rss.group(1)) * 1024 if rss else None
        report["peak_footprint_bytes"] = None
    return report


def disk_usage(directory: Path) -> dict[str, Any]:
    manifest = json.loads((directory / "generation.json").read_text(encoding="utf-8"))
    domains: dict[str, dict[str, int]] = {}
    records: dict[str, int] = {}
    for shard in manifest["shards"]:
        shard_dir = directory / shard["locator"]["path"]
        dataset = json.loads((shard_dir / "dataset.json").read_text(encoding="utf-8"))
        tables = dict(dataset["domains"])
        if dataset.get("compatibility"):
            tables["compatibility"] = dataset["compatibility"]
        for domain, info in tables.items():
            entry = domains.setdefault(domain, {"jsonl_bytes": 0, "fpk_bytes": 0})
            entry["jsonl_bytes"] += (shard_dir / info["jsonl"]).stat().st_size
            entry["fpk_bytes"] += (shard_dir / info["fpk"]).stat().st_size
            records[domain] = records.get(domain, 0) + info["record_count"]
    for domain, count in records.items():
        domains[domain]["records"] = count
    files = {
        name: (directory / manifest["files"][name]["path"]).stat().st_size
        for name in ("entities", "aliases")
    }
    files["manifest"] = (directory / "generation.json").stat().st_size
    shard_jsonl = sum(entry["jsonl_bytes"] for entry in domains.values())
    shard_fpk = sum(entry["fpk_bytes"] for entry in domains.values())
    return {
        "domains": dict(sorted(domains.items())),
        "generation_files": files,
        "shard_jsonl_bytes": shard_jsonl,
        "shard_fpk_bytes": shard_fpk,
        "bytes_read_by_open": shard_jsonl + shard_fpk + sum(files.values()),
        "counts": manifest["counts"],
    }


def memory_runs(executable: Path, directory: Path, runs: int) -> dict[str, Any]:
    results: dict[str, Any] = {}
    for mode in MEMORY_MODES:
        command = [str(executable), mode, str(directory)]
        samples = [timed(command) for _ in range(runs)]
        heap_sample: dict[str, Any] = {}
        if sys.platform == "darwin":
            # Live malloc bytes after the load, read with the macOS `heap`
            # tool in a separate run: attaching it maps memory into the
            # target and would inflate that run's peak RSS.
            heap_sample = timed([*command, "--heap"])
        results[mode] = {
            "elapsed_ms_median": statistics.median(item["elapsed_ms"] for item in samples),
            "elapsed_ms_min": min(item["elapsed_ms"] for item in samples),
            "elapsed_ms_max": max(item["elapsed_ms"] for item in samples),
            "peak_rss_bytes_max": max(item["peak_rss_bytes"] or 0 for item in samples),
            "peak_footprint_bytes_max": max(item["peak_footprint_bytes"] or 0 for item in samples),
            "retained_rss_kib_median": statistics.median(
                item["rss_after_kib"] or 0 for item in samples
            ),
            "live_heap_bytes": heap_sample.get("live_heap_bytes"),
            "live_heap_allocations": heap_sample.get("live_heap_allocations"),
            "runs": runs,
        }
        print(
            f"    {mode:<18} {results[mode]['elapsed_ms_median']:>10.1f} ms  "
            f"peak RSS {results[mode]['peak_rss_bytes_max'] / 2**20:>9.1f} MiB  "
            f"retained {results[mode]['retained_rss_kib_median'] / 1024:>9.1f} MiB  "
            f"live heap {(results[mode]['live_heap_bytes'] or 0) / 2**20:>9.1f} MiB",
            flush=True,
        )
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--dataset",
        action="append",
        required=True,
        help="label=generation-directory (repeatable)",
    )
    parser.add_argument(
        "--parts",
        default="memory,phases,queries",
        help="comma-separated subset of memory,phases,queries",
    )
    parser.add_argument("--memory-runs", type=int, default=3)
    parser.add_argument("--phase-repeats", type=int, default=5)
    parser.add_argument("--query-budget-ms", type=int, default=1000)
    parser.add_argument(
        "--report", type=Path, default=ROOT / "target" / "fkb-scale" / "read-path-report.json"
    )
    args = parser.parse_args()

    parts = set(args.parts.split(","))
    executable = build_bench()
    report: dict[str, Any] = {
        "schema": "fission-kb/read-path-baseline/1",
        "machine": machine_info(),
        "bench_executable": str(executable),
        "settings": {
            "memory_runs": args.memory_runs,
            "phase_repeats": args.phase_repeats,
            "query_budget_ms": args.query_budget_ms,
            "parts": sorted(parts),
        },
        "datasets": {},
    }
    print(json.dumps(report["machine"]), flush=True)
    for item in args.dataset:
        label, _, path = item.partition("=")
        directory = Path(path).resolve()
        print(f"== {label}: {directory}", flush=True)
        load_before = os.getloadavg()
        entry: dict[str, Any] = {"path": str(directory), "disk": disk_usage(directory)}
        if "memory" in parts:
            print("  memory/time modes", flush=True)
            entry["memory"] = memory_runs(executable, directory, args.memory_runs)
        if "phases" in parts:
            print("  phases", flush=True)
            entry["phases"] = json.loads(
                _run(
                    [str(executable), "phases", str(directory), "--repeat", str(args.phase_repeats)]
                ).stdout
            )
        if "queries" in parts:
            print("  queries", flush=True)
            entry["queries"] = json.loads(
                _run(
                    [
                        str(executable),
                        "queries",
                        str(directory),
                        "--budget-ms",
                        str(args.query_budget_ms),
                    ]
                ).stdout
            )
            problems = check_query_outcomes(entry["queries"])
            if problems:
                for problem in problems:
                    print(f"error: {label}: {problem}", file=sys.stderr)
                return 1
        entry["load_average_before_after"] = [list(load_before), list(os.getloadavg())]
        report["datasets"][label] = entry
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"report written to {args.report}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
