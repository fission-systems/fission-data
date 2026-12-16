#!/usr/bin/env python3
"""Verify TypeDB struct layouts with the pinned C compiler.

Reads TypeDB records, generates C `_Static_assert` checks for sizeof,
`_Alignof` and field offsets, and compiles each check with the pinned GCC
container against the pinned zlib source headers. Header-defined structs are
checked; private `.c`-defined structs are reported as skipped.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

HEADERS = ("zlib.h", "deflate.h", "inftrees.h", "inflate.h")
HEADER_INCLUDES = "\n".join(f'#include "{header}"' for header in HEADERS)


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


def render_checks(records: list[dict]) -> tuple[dict[str, str], dict[str, dict], list[dict]]:
    checks: dict[str, str] = {}
    included: dict[str, dict] = {}
    skipped: list[dict] = []
    for record in records:
        if record.get("kind") != "struct":
            continue
        name = record["qualified_name"]
        source_file = record.get("source", {}).get("file", "")
        if source_file not in HEADERS:
            skipped.append(
                {
                    "type_id": record["type_id"],
                    "qualified_name": name,
                    "source": source_file,
                    "reason": "defined in a .c file not available to a header consumer",
                }
            )
            continue
        lines = [
            "#include <stddef.h>",
            HEADER_INCLUDES,
            "",
            f'_Static_assert(sizeof(struct {name}) == {record["layout"]["size"]}, "{name}: size");',
            f'_Static_assert(_Alignof(struct {name}) == {record["layout"]["alignment"]}, "{name}: alignment");',
        ]
        checked_fields = []
        for field in record.get("fields", []):
            field_name = field.get("name", "")
            if not field_name:
                continue
            lines.append(
                f'_Static_assert(offsetof(struct {name}, {field_name}) == {field["offset"]}, "{name}.{field_name}");'
            )
            checked_fields.append(field_name)
        lines.append("int main(void) { return 0; }")
        checks[name] = "\n".join(lines) + "\n"
        included[name] = {
            "type_id": record["type_id"],
            "qualified_name": name,
            "fields_checked": len(checked_fields),
        }
    return checks, included, skipped


def compile_checks(root: Path, archive: Path, checks: dict[str, str]) -> list[dict]:
    sources = load_toml(root / "catalog" / "sources.toml")
    toolchain = sources["toolchain"]
    source = next(item for item in sources["source"] if item["id"] == "zlib-1.3.1")
    actual = sha256_file(archive)
    if actual != source["archive_sha256"]:
        raise ValueError(f"{archive}: sha256 {actual}, expected {source['archive_sha256']}")
    work = Path(tempfile.mkdtemp(prefix="typedb-accuracy."))
    try:
        shutil.copyfile(archive, work / archive.name)
        (work / "checks").mkdir()
        for name, text in checks.items():
            (work / "checks" / f"{name}.c").write_text(text, encoding="utf-8")
        script = """
set -eu
tar -xzf ARCHIVE_NAME
cd zlib-1.3.1
for file in /work/checks/*.c; do
  name=$(basename "$file" .c)
  if gcc -I. -std=c11 -fsyntax-only "$file" >/tmp/check.log 2>&1; then
    echo "PASS $name"
  else
    echo "FAIL $name"
    sed 's/^/  /' /tmp/check.log
  fi
done
""".replace("ARCHIVE_NAME", archive.name)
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
                f"layout check container failed ({result.returncode}):\n"
                f"{result.stdout}\n{result.stderr}"
            )
        statuses: dict[str, bool] = {}
        current_name: str | None = None
        for line in result.stdout.splitlines():
            if line.startswith("PASS "):
                statuses[line[5:].strip()] = True
                current_name = None
            elif line.startswith("FAIL "):
                current_name = line[5:].strip()
                statuses[current_name] = False
        return [
            {"name": name, "passed": statuses.get(name, False)}
            for name in sorted(checks)
        ]
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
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
    parser.add_argument("--report", type=Path, default=None, help="write JSON report here")
    args = parser.parse_args()
    root = args.root.resolve()
    archive = args.archive or (root / "upstream" / "inputs" / "zlib-1.3.1.tar.gz")
    variants = [item.strip() for item in args.variants.split(",") if item.strip()]
    variants_report = {}
    all_passed = True
    for variant in variants:
        jsonl = (
            root
            / "databases"
            / "types"
            / "zlib"
            / "1.3.1"
            / "linux-x86_64-gcc-13.3.0"
            / variant
            / "types.jsonl"
        )
        records = [json.loads(line) for line in jsonl.read_text(encoding="utf-8").splitlines()]
        checks, included, skipped = render_checks(records)
        results = compile_checks(root, archive, checks)
        passed = [item["name"] for item in results if item["passed"]]
        failed = [item["name"] for item in results if not item["passed"]]
        checked_fields = sum(included[name]["fields_checked"] for name in included)
        variants_report[variant] = {
            "checked_structures": len(checks),
            "passed_structures": len(passed),
            "failed_structures": failed,
            "checked_fields": checked_fields,
            "skipped_structures": skipped,
        }
        if failed:
            all_passed = False
    report = {"schema_version": 1, "variants": variants_report, "all_passed": all_passed}
    text = json.dumps(report, indent=2, sort_keys=True)
    print(text)
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(text + "\n", encoding="utf-8")
    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
