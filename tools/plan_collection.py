#!/usr/bin/env python3
"""Plan reproducible FKB collection without downloading or executing builds.

The existing source, license and provenance catalogs are authoritative. A plan
is not a dataset, a verification result or permission to promote a claim.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

from catalog import load_toml
from kb_common import LANGUAGES, canonical_json, jcs_sha256, validate_target_context

ROOT = Path(__file__).resolve().parent.parent
DOMAINS = ("functions", "types", "semantics", "symbols", "libraries",
           "compilers", "provenance", "runtime", "patterns")
SAFE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*")
HASH = re.compile(r"[0-9a-f]{64}")
IMAGE = re.compile(r"[^@\s]+@sha256:[0-9a-f]{64}")
RECIPE_KEYS = {
    "id", "adapter", "language", "library", "version", "source", "platform",
    "compiler", "compiler_version", "optimizations", "semantic_build", "target",
}


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def indexed(rows: list[dict], kind: str) -> dict[str, dict]:
    require(isinstance(rows, list), f"{kind}: expected an array")
    result = {}
    for row in rows:
        require(isinstance(row, dict), f"{kind}: expected a table")
        key = row.get("id")
        require(isinstance(key, str) and bool(key), f"{kind}: missing id")
        require(key not in result, f"{kind}: duplicate id {key}")
        result[key] = row
    return result


def safe_segment(value: object) -> bool:
    return isinstance(value, str) and SAFE.fullmatch(value) is not None


def lookup(rows: dict[str, dict], key: str, kind: str) -> dict:
    require(key in rows, f"{kind}: unknown id {key}")
    return rows[key]


def source_pin(source: dict, provenance: dict, license_record: dict) -> dict:
    require(source.get("kind") == "source-archive", "unsupported source kind")
    require(safe_segment(source.get("archive_root")), "invalid archive root")
    for field in ("repository", "archive_url"):
        value = source.get(field)
        require(isinstance(value, str), f"source: missing {field}")
        url = urlsplit(value)
        require(url.scheme == "https" and bool(url.hostname) and not url.username
                and not url.password and not url.fragment,
                f"source: {field} must be an HTTPS URL")
    require(isinstance(source.get("archive_sha256"), str)
            and HASH.fullmatch(source["archive_sha256"]) is not None,
            "source: invalid SHA-256 pin")
    require(type(source.get("archive_bytes")) is int and source["archive_bytes"] > 0,
            "source: invalid archive size")
    require(isinstance(source.get("commit"), str)
            and re.fullmatch(r"[0-9a-f]{40}", source["commit"]) is not None,
            "source: missing immutable commit pin")
    require(isinstance(source.get("revision"), str) and bool(source["revision"]),
            "source: missing revision")
    require(provenance.get("upstream") == source["repository"],
            "source and provenance upstream differ")
    require(provenance.get("status") == "verified"
            and license_record.get("status") == "verified"
            and license_record.get("spdx") not in (None, "", "NOASSERTION")
            and bool(license_record.get("text")),
            "source: verified provenance and resolved license required")
    return {
        "source_id": source["id"],
        "repository": source["repository"],
        "revision": source["revision"],
        "commit": source["commit"],
        "archive_url": source["archive_url"],
        "archive_bytes": source["archive_bytes"],
        "archive_sha256": source["archive_sha256"],
        "archive_root": source["archive_root"],
        "provenance_id": provenance["id"],
        "license_id": license_record["id"],
        "license_spdx": license_record["spdx"],
    }


def matched_build(row: dict, recipe: dict, opt: str) -> dict:
    expected = {
        "source": recipe["source"], "library": recipe["library"],
        "library_version": recipe["version"], "platform": recipe["platform"],
        "compiler": recipe["compiler"], "compiler_version": recipe["compiler_version"],
        "optimization": opt,
    }
    require(all(row.get(key) == value for key, value in expected.items()),
            f"build {row['id']}: recipe identity mismatch")
    flags = row.get("flags")
    require(isinstance(flags, list) and all(isinstance(f, str) for f in flags)
            and f"-{opt}" in flags, f"build {row['id']}: missing optimization flag")
    image = row.get("toolchain_image")
    require(isinstance(image, str) and IMAGE.fullmatch(image) is not None,
            f"build {row['id']}: unpinned toolchain image")
    return row


def plan_collection(collection: dict, sources: dict, provenance: dict,
                    licenses: dict, recipe_ids: list[str] | None = None) -> dict:
    require(set(collection) <= {"schema_version", "recipe", "candidate"}
            and type(collection.get("schema_version")) is int
            and collection["schema_version"] == 1, "invalid collection schema")
    recipes = indexed(collection.get("recipe", []), "recipe")
    source_rows = indexed(sources.get("source", []), "source")
    provenance_rows = indexed(provenance.get("provenance", []), "provenance")
    license_rows = indexed(licenses.get("license", []), "license")
    functions = indexed(sources.get("function_build", []), "function build")
    types = indexed(sources.get("type_build", []), "type build")
    semantics = indexed(sources.get("semantic_build", []), "semantic build")
    if recipe_ids is not None:
        require(len(set(recipe_ids)) == len(recipe_ids), "duplicate recipe selector")
        require(set(recipe_ids) <= recipes.keys(), "unknown recipe selector")
    candidates = []
    seen_candidates = set()
    for row in collection.get("candidate", []):
        require(isinstance(row, dict) and set(row) == {"language", "library"},
                "invalid candidate fields")
        require(row["language"] in LANGUAGES and safe_segment(row["library"]),
                "invalid candidate language or library")
        key = (row["language"], row["library"])
        require(key not in seen_candidates, "duplicate collection candidate")
        seen_candidates.add(key)
        candidates.append({**row, "state": "unqualified"})
    planned = []
    outputs = set()
    for key, recipe in sorted(recipes.items()):
        # Validate all recipes, even when the caller selects only one.
        require(set(recipe) == RECIPE_KEYS, f"recipe {key}: invalid fields")
        require(all(safe_segment(recipe[field]) for field in
                    ("id", "library", "version", "platform", "compiler", "compiler_version")),
                f"recipe {key}: invalid identifier")
        require(recipe["language"] in LANGUAGES, f"recipe {key}: unsupported language")
        target = validate_target_context(recipe["target"])
        require(recipe["platform"] == f"{target['os']}-{target['architecture']}",
                f"recipe {key}: platform and target disagree")
        opts = recipe["optimizations"]
        require(isinstance(opts, list) and bool(opts)
                and all(safe_segment(opt) for opt in opts)
                and len(set(opts)) == len(opts),
                f"recipe {key}: invalid optimization matrix")
        # Only the already implemented zlib adapter is qualified. A new recipe
        # must not turn a nomination into an executable arbitrary command.
        require(recipe["adapter"] == "zlib-v2"
                and (recipe["library"], recipe["version"], recipe["language"],
                     recipe["platform"], recipe["compiler"], recipe["compiler_version"])
                == ("zlib", "1.3.1", "c", "linux-x86_64", "gcc", "13.3.0")
                and target == {"architecture": "x86_64", "os": "linux",
                               "binary_format": "elf", "endianness": "little",
                               "pointer_width": 64, "data_model": "LP64",
                               "abi_ref": "abi:sysv-amd64"}
                and set(opts) == {"O0", "O2", "Os"},
                f"recipe {key}: no qualified adapter for this matrix")
        source = lookup(source_rows, recipe["source"], "source")
        prov = lookup(provenance_rows, recipe["source"], "provenance")
        pin = source_pin(source, prov, lookup(license_rows, prov["license"], "license"))
        suffix = (f"{recipe['library']}/{recipe['version']}/"
                  f"{recipe['platform']}-{recipe['compiler']}-{recipe['compiler_version']}")
        generation_root = f"datasets/fkb/{suffix}"
        require(generation_root not in outputs, "duplicate generation output")
        outputs.add(generation_root)
        variants = []
        for opt in sorted(opts):
            fn = matched_build(lookup(functions, f"functions/{suffix}/{opt}", "function build"),
                               recipe, opt)
            ty = matched_build(lookup(types, f"types/{suffix}/{opt}", "type build"),
                               recipe, opt)
            require(ty.get("function_dataset") == fn["id"]
                    and ty["flags"] == fn["flags"] and ty["toolchain_image"] == fn["toolchain_image"],
                    f"recipe {key}: FunctionDB/TypeDB build mismatch")
            toolchain = sources.get("toolchain", {})
            require(fn["toolchain_image"] == toolchain.get("function_toolchain_image")
                    and toolchain.get("function_toolchain_platform") == "linux/amd64",
                    f"recipe {key}: toolchain differs from existing build runner")
            variant = {
                "optimization": opt, "flags": fn["flags"],
                "toolchain_image": fn["toolchain_image"],
                "toolchain_platform": toolchain["function_toolchain_platform"],
                "function_build": fn["id"], "type_build": ty["id"],
                "output": f"{generation_root}/{opt}",
            }
            variants.append({**variant, "input_identity_sha256": jcs_sha256(
                {"source": pin, "target": target, "variant": variant})})
        semantic = lookup(semantics, recipe["semantic_build"], "semantic build")
        require(semantic.get("source") == recipe["source"]
                and semantic.get("library") == recipe["library"]
                and semantic.get("library_version") == recipe["version"]
                and sorted(semantic.get("function_datasets", [])) == sorted(v["function_build"] for v in variants)
                and sorted(semantic.get("type_datasets", [])) == sorted(v["type_build"] for v in variants),
                f"recipe {key}: SemanticDB build mismatch")
        item = {
            "recipe_id": key, "adapter": recipe["adapter"], "language": recipe["language"],
            "source": pin, "target": target, "generation_root": generation_root,
            "domains": list(DOMAINS), "compatibility_table": True,
            "semantic_build": semantic["id"], "variants": variants,
            "stages": [
                "fetch-pinned-source", "build-native-function-type",
                "build-semantic-candidates", "capture-fixtures", "build-v2-shards",
                "validate-shards", "assemble-generation", "qualify-consumer",
            ],
            "state": "planned",
        }
        if recipe_ids is None or key in recipe_ids:
            planned.append(item)
    require(bool(planned), "no selected collection recipes")
    document = {
        "schema": "fission-kb/collection-plan/1",
        "recipes": planned,
        "candidates": sorted(candidates, key=lambda x: (x["language"], x["library"])),
        "execution": "not_run",
    }
    return {**document, "plan_sha256": jcs_sha256(document)}


def load_plan(root: Path, recipe_ids: list[str] | None = None) -> dict:
    catalog = root / "catalog"
    return plan_collection(*(load_toml(catalog / name) for name in
                             ("collection.toml", "sources.toml", "provenance.toml", "licenses.toml")),
                           recipe_ids=recipe_ids)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--recipe", action="append", help="select recipe by id (repeatable)")
    args = parser.parse_args()
    try:
        print(canonical_json(load_plan(args.root, args.recipe)))
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"collection plan rejected: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
