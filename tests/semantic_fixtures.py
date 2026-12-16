"""Temporary-repository fixtures for SemanticDB builder and validator tests."""

from __future__ import annotations

import hashlib
import io
import json
import shutil
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from semanticdb import line_range_sha256  # noqa: E402

PLATFORM_DIR = "linux-x86_64-gcc-13.3.0"
ZUTIL_C = b"/* zutil.c */\nconst char *zlibVersion(void) {\n    return ZLIB_VERSION;\n}\n"
ZLIB_H = (
    b"#define Z_OK            0\n"
    b"#define Z_STREAM_END    1\n"
    b"#define Z_NEED_DICT     2\n"
    b"#define Z_ERRNO        (-1)\n"
    b"#define Z_STREAM_ERROR (-2)\n"
    b"#define Z_DATA_ERROR   (-3)\n"
    b"#define Z_MEM_ERROR    (-4)\n"
    b"#define Z_BUF_ERROR    (-5)\n"
    b"#define Z_VERSION_ERROR (-6)\n"
    b"#define Z_NO_COMPRESSION         0\n"
    b"#define Z_BEST_SPEED             1\n"
    b"#define Z_BEST_COMPRESSION       9\n"
    b"#define Z_DEFAULT_COMPRESSION  (-1)\n"
    b"#define Z_DEFLATED   8\n"
    b"#define Z_NULL  0\n"
    b"ZEXTERN const char * ZEXPORT zlibVersion(void);\n"
    b"ZEXTERN int ZEXPORT deflateInit_(z_streamp strm, int level,\n"
    b"                                 const char *version, int stream_size);\n"
    b"/*\nZEXTERN int ZEXPORT deflateInit(z_streamp strm, int level);\n*/\n"
)

FUNCTIONS = {
    "zlibVersion": "zutil.o",
    "deflateInit_": "deflate.o",
}
PROTOTYPES = {
    "zlibVersion": [],
    "deflateInit_": ["strm", "level", "version", "stream_size"],
}


def _toml_inline(value: object) -> str:
    return json.dumps(value)


def make_archive(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, data in sorted(files.items()):
            info = tarfile.TarInfo(f"zlib-1.3.1/{name}")
            info.size = len(data)
            info.mtime = 0
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def write_archive(inputs: Path, files: dict[str, bytes] | None = None) -> tuple[str, int]:
    data = make_archive(files if files is not None else {"zlib.h": ZLIB_H, "zutil.c": ZUTIL_C})
    inputs.mkdir(parents=True, exist_ok=True)
    (inputs / "zlib-1.3.1.tar.gz").write_bytes(data)
    return hashlib.sha256(data).hexdigest(), len(data)


def zlib_version_fact() -> str:
    sha = line_range_sha256(ZUTIL_C, 2, 4)
    return f"""
[[fact]]
predicate = "return.kind"
certainty = "must"
value = "static_string"
scope = {{ inputs = "all", platforms = ["linux-x86_64"], build_conditions = [] }}
author = {{ name = "Claude (Anthropic)", kind = "ai-assisted" }}
evidence = [
  {{ kind = "source", source = "zlib-1.3.1", file = "zutil.c", line_start = 2, line_end = 4, sha256 = "{sha}" }},
]
"""


def annotation(symbol: str, category: str = "uncategorized", extra: str = "", resolved: bool = True) -> str:
    platforms = '["linux-x86_64"]' if resolved else "[]"
    arches = '["x86_64"]' if resolved else "[]"
    return (
        f'schema_version = 1\nsymbol = "{symbol}"\ncategory = "{category}"\n\n'
        f"[applicability]\nplatforms = {platforms}\narchitectures = {arches}\nbuild_conditions = []\n"
        + extra
    )


def make_repo(root: Path, archive_sha256: str = "0" * 64, archive_bytes: int = 1) -> dict:
    (root / "catalog").mkdir(parents=True)
    shutil.copytree(ROOT / "schemas", root / "schemas")
    function_builds = []
    type_builds = []
    for opt in ("O0", "O2"):
        fdir = root / "databases" / "functions" / "zlib" / "1.3.1" / PLATFORM_DIR / opt
        tdir = root / "databases" / "types" / "zlib" / "1.3.1" / PLATFORM_DIR / opt
        fdir.mkdir(parents=True)
        tdir.mkdir(parents=True)
        with (fdir / "functions.jsonl").open("w") as handle:
            for symbol, obj in sorted(FUNCTIONS.items()):
                handle.write(json.dumps({
                    "symbol": symbol,
                    "function_id": f"function:zlib:1.3.1:linux-x86_64:{obj}:{symbol}",
                }) + "\n")
        with (tdir / "types.jsonl").open("w") as handle:
            for symbol, params in sorted(PROTOTYPES.items()):
                handle.write(json.dumps({
                    "kind": "prototype",
                    "qualified_name": symbol,
                    "type_id": f"type:zlib:1.3.1:linux-x86_64:prototype:{symbol}",
                    "parameters": [{"name": name} for name in params],
                }) + "\n")
        function_builds.append(
            f'[[function_build]]\nid = "functions/zlib/1.3.1/{PLATFORM_DIR}/{opt}"\n'
            f'jsonl = "{(fdir / "functions.jsonl").relative_to(root).as_posix()}"\n'
        )
        type_builds.append(
            f'[[type_build]]\nid = "types/zlib/1.3.1/{PLATFORM_DIR}/{opt}"\n'
            f'jsonl = "{(tdir / "types.jsonl").relative_to(root).as_posix()}"\n'
        )
    fids = [f"functions/zlib/1.3.1/{PLATFORM_DIR}/{opt}" for opt in ("O0", "O2")]
    tids = [f"types/zlib/1.3.1/{PLATFORM_DIR}/{opt}" for opt in ("O0", "O2")]
    sources = (
        "schema_version = 1\n\n"
        '[[source]]\nid = "zlib-1.3.1"\nkind = "source-archive"\n'
        'archive_url = "https://example.invalid/zlib-1.3.1.tar.gz"\n'
        f'archive_sha256 = "{archive_sha256}"\narchive_bytes = {archive_bytes}\n'
        'archive_root = "zlib-1.3.1"\n\n'
        + "\n".join(function_builds) + "\n" + "\n".join(type_builds) + "\n"
        '[[semantic_build]]\nid = "semantics/zlib/1.3.1"\nsource = "zlib-1.3.1"\n'
        'library = "zlib"\nlibrary_version = "1.3.1"\n'
        'annotations = "source/semantics/annotations/zlib/1.3.1"\n'
        'reviews = "source/semantics/reviews/zlib/1.3.1"\n'
        f"function_datasets = {_toml_inline(fids)}\ntype_datasets = {_toml_inline(tids)}\n"
        'out_dir = "databases/semantics/zlib/1.3.1"\n'
    )
    (root / "catalog" / "sources.toml").write_text(sources)
    (root / "catalog" / "provenance.toml").write_text(
        'schema_version = 1\n\n[[provenance]]\nid = "zlib-1.3.1"\nlicense = "Zlib"\n'
    )
    annotations = root / "source" / "semantics" / "annotations" / "zlib" / "1.3.1"
    annotations.mkdir(parents=True)
    (annotations / "zlibVersion.toml").write_text(
        annotation("zlibVersion", "library.version", zlib_version_fact())
    )
    (annotations / "deflateInit_.toml").write_text(annotation("deflateInit_", "compression.configure"))
    (annotations / "deflateInit.toml").write_text(
        annotation(
            "deflateInit",
            "compression.configure",
            '\n[unresolved]\nreason = "macro"\nmacro_target = "deflateInit_"\n',
            resolved=False,
        )
    )
    spec = {
        "id": "semantics/zlib/1.3.1",
        "source": "zlib-1.3.1",
        "library": "zlib",
        "library_version": "1.3.1",
        "annotations": "source/semantics/annotations/zlib/1.3.1",
        "reviews": "source/semantics/reviews/zlib/1.3.1",
        "function_datasets": fids,
        "type_datasets": tids,
        "out_dir": "databases/semantics/zlib/1.3.1",
    }
    return spec
