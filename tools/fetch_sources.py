#!/usr/bin/env python3
"""Fetch and verify the pinned upstream inputs in catalog/sources.toml.

FID database inputs are written to <dest> as <stem>.fidbf, which is what
Fission's pack_fid expects. Source archives for native FunctionDB builds are
written to <dest> by their original archive filename. Network failures are
retried; every file is checked against its pinned size and SHA-256 before being
written.

Usage:
  python3 tools/fetch_sources.py --dest DIR
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import os
import shutil
import sys
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from catalog import load_toml  # noqa: E402

USER_AGENT = "fission-data-fetch/1"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download(url: str, destination: Path, retries: int = 4) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    part = destination.with_name(destination.name + ".part")
    last_error: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(request, timeout=120) as response:
                with part.open("wb") as out:
                    while True:
                        chunk = response.read(1024 * 1024)
                        if not chunk:
                            break
                        out.write(chunk)
            os.replace(part, destination)
            return
        except (OSError, urllib.error.URLError) as exc:
            last_error = exc
            if part.exists():
                part.unlink()
            if attempt < retries:
                time.sleep(2 ** attempt)
    raise RuntimeError(f"failed to download {url}: {last_error}")


def verify_file(path: Path, expected_bytes: int, expected_sha256: str, label: str) -> None:
    actual_bytes = path.stat().st_size
    if actual_bytes != expected_bytes:
        raise ValueError(
            f"{label}: {actual_bytes} bytes, expected {expected_bytes}"
        )
    actual_sha256 = sha256_file(path)
    if actual_sha256 != expected_sha256:
        raise ValueError(
            f"{label}: sha256 {actual_sha256}, expected {expected_sha256}"
        )


def write_verified(
    destination: Path, data: bytes, expected_bytes: int, expected_sha256: str, label: str
) -> None:
    actual_sha256 = sha256_bytes(data)
    if len(data) != expected_bytes or actual_sha256 != expected_sha256:
        raise ValueError(
            f"{label}: fetched {len(data)} bytes sha256 {actual_sha256}, "
            f"expected {expected_bytes} bytes sha256 {expected_sha256}"
        )
    destination.parent.mkdir(parents=True, exist_ok=True)
    part = destination.with_name(destination.name + ".part")
    part.write_bytes(data)
    os.replace(part, destination)


def fetch_raw(source: dict, inputs: list[dict], dest: Path) -> None:
    template = source["url_template"]
    commit = source["commit"]

    def fetch_one(item: dict) -> str:
        dataset_id = item["dataset"]
        label = item["path"]
        url = template.format(commit=commit, path=item["path"])
        target = dest / f"{dataset_id.split('/', 1)[1]}.fidbf"
        if target.is_file() and target.stat().st_size == item["bytes"]:
            if sha256_file(target) == item["sha256"]:
                return f"cached {label}"
        download(url, target)
        verify_file(target, item["bytes"], item["sha256"], label)
        return f"fetched {label}"

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
        results = list(executor.map(fetch_one, inputs))
    for line in results:
        print(line)


def fetch_archive(source: dict, inputs: list[dict], dest: Path, cache_dir: Path) -> None:
    archive_name = source["archive_url"].rsplit("/", 1)[-1]
    archive_path = cache_dir / archive_name
    if archive_path.is_file():
        try:
            verify_file(
                archive_path,
                source["archive_bytes"],
                source["archive_sha256"],
                archive_name,
            )
        except ValueError:
            archive_path.unlink()
    if not archive_path.is_file():
        print(f"downloading {archive_name} ({source['archive_bytes']} bytes)")
        download(source["archive_url"], archive_path)
        verify_file(
            archive_path,
            source["archive_bytes"],
            source["archive_sha256"],
            archive_name,
        )
    else:
        print(f"cached {archive_name}")

    root = source["archive_root"].strip("/")
    with zipfile.ZipFile(archive_path) as archive:
        for item in inputs:
            member = f"{root}/{item['path'].lstrip('/')}"
            data = archive.read(member)
            target = dest / f"{item['dataset'].split('/', 1)[1]}.fidbf"
            write_verified(target, data, item["bytes"], item["sha256"], item["path"])
            print(f"extracted {item['path']}")


def fetch_source_archive(source: dict, dest: Path, cache_dir: Path) -> None:
    archive_name = source["archive_url"].rsplit("/", 1)[-1]
    cached = cache_dir / archive_name
    if cached.is_file():
        try:
            verify_file(
                cached,
                source["archive_bytes"],
                source["archive_sha256"],
                archive_name,
            )
        except ValueError:
            cached.unlink()
    if not cached.is_file():
        print(f"downloading {archive_name} ({source['archive_bytes']} bytes)")
        download(source["archive_url"], cached)
        verify_file(
            cached,
            source["archive_bytes"],
            source["archive_sha256"],
            archive_name,
        )
    else:
        print(f"cached {archive_name}")
    target = dest / archive_name
    shutil.copyfile(cached, target)
    verify_file(
        target,
        source["archive_bytes"],
        source["archive_sha256"],
        archive_name,
    )
    print(f"fetched {archive_name}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="repository root (default: parent of tools/)",
    )
    parser.add_argument(
        "--dest",
        type=Path,
        required=True,
        help="directory for fetched .fidbf inputs (created if needed)",
    )
    parser.add_argument(
        "--archive-cache",
        type=Path,
        default=None,
        help="directory for downloaded upstream archives (default: DEST/.cache)",
    )
    parser.add_argument(
        "--source-kind",
        action="append",
        default=None,
        help="fetch only sources of this kind (repeatable), e.g. source-archive",
    )
    args = parser.parse_args()

    document = load_toml(args.root / "catalog" / "sources.toml")
    selected_sources = [
        source
        for source in document["source"]
        if args.source_kind is None or source["kind"] in args.source_kind
    ]
    selected_ids = {source["id"] for source in selected_sources}
    selected_inputs = [
        item for item in document["input"] if item["source"] in selected_ids
    ]
    dest = args.dest.resolve()
    cache_dir = (
        args.archive_cache.resolve()
        if args.archive_cache
        else dest / ".cache"
    )
    dest.mkdir(parents=True, exist_ok=True)
    cache_dir.mkdir(parents=True, exist_ok=True)

    inputs_by_source: dict[str, list[dict]] = {}
    for item in selected_inputs:
        inputs_by_source.setdefault(item["source"], []).append(item)

    for source in selected_sources:
        source_id = source["id"]
        inputs = inputs_by_source.get(source_id, [])
        if source["kind"] == "raw-files":
            fetch_raw(source, inputs, dest)
        elif source["kind"] == "release-zip":
            fetch_archive(source, inputs, dest, cache_dir)
        elif source["kind"] == "source-archive":
            fetch_source_archive(source, dest, cache_dir)
        else:
            raise ValueError(f"unknown source kind {source['kind']!r}")

    expected = len(selected_inputs)
    fetched = {p.stem for p in dest.glob("*.fidbf")}
    wanted = {item["dataset"].split("/", 1)[1] for item in selected_inputs}
    missing = sorted(wanted - fetched)
    if missing:
        raise RuntimeError(f"missing fetched inputs: {missing}")
    archives = [source for source in selected_sources if source["kind"] == "source-archive"]
    print(
        f"ok: {expected} inputs and {len(archives)} source archive(s) "
        f"fetched and verified in {dest}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
