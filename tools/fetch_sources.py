#!/usr/bin/env python3
"""Fetch and verify the pinned upstream inputs in catalog/sources.toml.

Source archives for the native FunctionDB, TypeDB and SemanticDB builds are
written to <dest> by their original archive filename. Network failures are
retried; every archive is checked against its pinned size and SHA-256.

Usage:
  python3 tools/fetch_sources.py --dest DIR
"""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from catalog import load_toml  # noqa: E402

USER_AGENT = "fission-data-fetch/1"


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


def select_sources(document: dict, source_ids: list[str] | None,
                   source_kinds: list[str] | None) -> list[dict]:
    rows = document["source"]
    by_id = {}
    for source in rows:
        source_id = source["id"]
        if source_id in by_id:
            raise ValueError(f"duplicate source id {source_id!r}")
        by_id[source_id] = source
    if source_ids is not None:
        if len(source_ids) != len(set(source_ids)):
            raise ValueError("duplicate source selector")
        missing = set(source_ids) - by_id.keys()
        if missing:
            raise ValueError(f"unknown source ids: {sorted(missing)}")
    selected = [
        source for source in rows
        if (source_ids is None or source["id"] in source_ids)
        and (source_kinds is None or source["kind"] in source_kinds)
    ]
    if source_ids is not None and set(source_ids) != {s["id"] for s in selected}:
        raise ValueError("source kind filter excludes a requested source")
    names = set()
    for source in selected:
        if source["kind"] != "source-archive":
            raise ValueError(f"unknown source kind {source['kind']!r}")
        name = source["archive_url"].rsplit("/", 1)[-1]
        if not name or name in {".", ".."} or "\\" in name:
            raise ValueError("invalid source archive filename")
        if name in names:
            raise ValueError(f"duplicate selected archive filename {name!r}")
        names.add(name)
    return selected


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
        help="directory for fetched source archives (created if needed)",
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
    parser.add_argument(
        "--source-id",
        action="append",
        help="fetch only the explicitly selected source id (repeatable)",
    )
    args = parser.parse_args()

    document = load_toml(args.root / "catalog" / "sources.toml")
    try:
        selected_sources = select_sources(document, args.source_id, args.source_kind)
    except ValueError as error:
        parser.error(str(error))
    dest = args.dest.resolve()
    cache_dir = (
        args.archive_cache.resolve()
        if args.archive_cache
        else dest / ".cache"
    )
    dest.mkdir(parents=True, exist_ok=True)
    cache_dir.mkdir(parents=True, exist_ok=True)

    for source in selected_sources:
        if source["kind"] != "source-archive":
            raise ValueError(f"unknown source kind {source['kind']!r}")
        fetch_source_archive(source, dest, cache_dir)

    print(f"ok: {len(selected_sources)} source archive(s) fetched and verified in {dest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
