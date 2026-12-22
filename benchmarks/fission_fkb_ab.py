#!/usr/bin/env python3
"""Compare one Fission CLI with different knowledge bases (FKB-PERF-09).

Every binary is decompiled with no knowledge base (`none`), with a generation
directory (`generation`) and with its FPK3 image, opened without (`image`) and
with (`image-pinned`) a known root digest. The run checks that the arms with
knowledge give the same answers, and reports time and memory for a whole binary and for
one function, the case where opening the knowledge base matters most.

The arms take turns, so a change in machine load affects all of them.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

KNOWLEDGE_VARIABLES = (
    "FISSION_FKB_GENERATION",
    "FISSION_FKB_IMAGE_ROOT",
    "FISSION_KNOWLEDGE_PROVENANCE",
    "FISSION_KNOWLEDGE_PROVENANCE_LEGACY",
)
RSS_UNIT = 1 if platform.system() == "Darwin" else 1024


def run(command: list[str], environment: dict[str, str]) -> tuple[bytes, dict[str, float]]:
    """The standard output of `command`, with its wall time, CPU time and RSS."""
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
        started = time.perf_counter()
        process = subprocess.Popen(command, env=environment, stdout=output, stderr=errors)
        _, status, usage = os.wait4(process.pid, 0)
        wall = time.perf_counter() - started
        process.returncode = os.waitstatus_to_exitcode(status)
        output.seek(0)
        errors.seek(0)
        message = errors.read().decode(errors="replace")
        if process.returncode != 0 or "Ignoring the knowledge base" in message:
            raise SystemExit(f"{command}: status {process.returncode}\n{message}")
        return output.read(), {
            "wall_ms": wall * 1000,
            "cpu_ms": (usage.ru_utime + usage.ru_stime) * 1000,
            "rss_mib": usage.ru_maxrss * RSS_UNIT / 2**20,
        }


def without_timing(value: object) -> object:
    """`value` without the fields that differ between any two runs."""
    if isinstance(value, dict):
        return {
            key: without_timing(item)
            for key, item in value.items()
            if not key.endswith(("_ms", "_us", "_ns", "_sec", "_seconds"))
        }
    if isinstance(value, list):
        return [without_timing(item) for item in value]
    return value


def digest(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def functions(answer: object) -> list[dict]:
    records = answer if isinstance(answer, list) else answer.get("functions", [answer])
    return [record for record in records if isinstance(record, dict)]


def summary(answer: object) -> dict[str, object]:
    records = functions(answer)
    knowledge = [event for record in records for event in record.get("knowledge_provenance", [])]
    applied = [event for event in knowledge if event.get("status") == "applied"]
    kinds = sorted({event["kind"] for event in applied})
    return {
        "functions": len(records),
        "code_sha256": digest([record.get("code") for record in records]),
        "answer_sha256": digest(without_timing(answer)),
        "applied": {kind: sum(event["kind"] == kind for event in applied) for kind in kinds},
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--generation", type=Path, help="omit for a synthetic image")
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--image-root", required=True, help="root digest of the image")
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--single-runs", type=int, default=20)
    parser.add_argument("--report", type=Path)
    parser.add_argument("binaries", type=Path, nargs="+")
    arguments = parser.parse_args()

    base = {key: value for key, value in os.environ.items() if key not in KNOWLEDGE_VARIABLES}
    image = {"FISSION_FKB_GENERATION": str(arguments.image)}
    arms = {
        "none": base,
        "image": base | image,
        "image-pinned": base | image | {"FISSION_FKB_IMAGE_ROOT": arguments.image_root},
    }
    if arguments.generation:
        arms["generation"] = base | {"FISSION_FKB_GENERATION": str(arguments.generation)}
    report: dict[str, object] = {"load_before": os.getloadavg(), "binaries": {}}
    with tempfile.TemporaryDirectory() as resources:
        for binary in arguments.binaries:
            command = [str(arguments.cli), "--resource-root", resources, "--no-db"]
            whole = [*command, "decomp", str(binary), "--all", "--json"]
            first = json.loads(run(whole, arms["image-pinned"])[0])
            named = next(
                record
                for record in functions(first)
                if any(e.get("status") == "applied" for e in record.get("knowledge_provenance", []))
            )
            address = named.get("address") or named.get("addr")
            address = hex(address) if isinstance(address, int) else address
            single = [*command, "decomp", str(binary), "--addr", address, "--json"]
            entry: dict[str, object] = {"single_function": address}
            for name, arguments_, runs in (
                ("whole", whole, arguments.runs),
                ("single", single, arguments.single_runs),
            ):
                measured: dict[str, list[dict[str, float]]] = {arm: [] for arm in arms}
                answers: dict[str, set[str]] = {arm: set() for arm in arms}
                facts = {}
                for round_ in range(runs):
                    order = list(arms)
                    order = order[round_ % len(order) :] + order[: round_ % len(order)]
                    for arm in order:
                        output, cost = run(arguments_, arms[arm])
                        measured[arm].append(cost)
                        facts[arm] = summary(json.loads(output))
                        answers[arm].add(facts[arm]["answer_sha256"])
                known = set.union(*(answers[arm] for arm in arms if arm != "none"))
                entry[name] = {
                    arm: facts[arm]
                    | {
                        key: {
                            "median": statistics.median(cost[key] for cost in costs),
                            "min": min(cost[key] for cost in costs),
                        }
                        for key in costs[0]
                    }
                    for arm, costs in measured.items()
                } | {"same_answers": len(known) == 1}
            report["binaries"][binary.name] = entry
    report["load_after"] = os.getloadavg()
    text = json.dumps(report, indent=2)
    if arguments.report:
        arguments.report.write_text(text + "\n")
    print(text)


if __name__ == "__main__":
    main()
