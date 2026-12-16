#!/usr/bin/env python3
"""Build SemanticDB datasets from annotations and human review records.

Inputs (per `[[semantic_build]]` entry in catalog/sources.toml):
  source/semantics/annotations/<library>/<version>/<symbol>.toml
  source/semantics/reviews/<library>/<version>/<review_id>.toml (optional)
  FunctionDB and TypeDB JSONL datasets named by the entry

Outputs (deterministic, byte-identical on every host):
  databases/semantics/<library>/<version>/semantics.jsonl
  databases/semantics/<library>/<version>/semantics.fpk   (FPK kind 22)
  databases/semantics/<library>/<version>/semantics.stats.json

Pure Python; no compiler or container. Verification status and analysis use
are derived here and never authored. See docs/SEMANTICDB.md.

Usage:
  python3 tools/build_semanticdb.py build [--root DIR]
  python3 tools/build_semanticdb.py cite --inputs upstream/inputs --source zlib-1.3.1 \\
      [--documentation] FILE START END
  python3 tools/build_semanticdb.py review-request --functions a,b,c --round r1 \\
      [--inputs upstream/inputs]
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import sys
import tarfile
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from catalog import load_toml  # noqa: E402
from fpk_pack import pack_records  # noqa: E402
from schema_check import validate as validate_schema  # noqa: E402
from semantic_policy import check_review, derive_verification  # noqa: E402
from semanticdb import (  # noqa: E402
    ANALYSIS_USES,
    CERTAINTIES,
    CORE_PREDICATES,
    SCHEMA_VERSION,
    SEMANTIC_FPK_KIND,
    STATUSES,
    check_fact,
    fact_id,
    fact_sha256,
    line_range_sha256,
    semantic_id,
)
from typedb import canonical_json  # noqa: E402

SCHEMA_DIR = Path(__file__).resolve().parent.parent / "schemas"
UNRESOLVED_REASONS = ("macro", "platform_specific", "not_in_functiondb")
PUBLIC_API_RE = re.compile(rb"ZEXTERN\s+[^;]*?\bZEXPORT[A-Z]*\s+(\w+)\s*(?:OF\s*)?\(")


def _schema(name: str) -> dict:
    return json.loads((SCHEMA_DIR / name).read_text(encoding="utf-8"))


def load_pinned_sources(inputs: Path, source: dict) -> dict[str, bytes]:
    archive_name = source["archive_url"].rsplit("/", 1)[-1]
    archive_path = inputs / archive_name
    if not archive_path.is_file():
        raise ValueError(f"missing {archive_path}; run tools/fetch_sources.py first")
    data = archive_path.read_bytes()
    if len(data) != source["archive_bytes"] or hashlib.sha256(data).hexdigest() != source["archive_sha256"]:
        raise ValueError(f"{archive_path}: does not match pinned archive digest")
    root = source["archive_root"].rstrip("/") + "/"
    files: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for member in archive.getmembers():
            name = member.name
            if name.startswith("/") or ".." in Path(name).parts:
                raise ValueError(f"unsafe archive member {name!r}")
            if not member.isfile() or not name.startswith(root):
                continue
            extracted = archive.extractfile(member)
            assert extracted is not None
            files[name[len(root):]] = extracted.read()
    return files


def extract_public_api(zlib_h: bytes) -> list[str]:
    return sorted({match.decode("ascii") for match in PUBLIC_API_RE.findall(zlib_h)})


def _dataset_jsonl(sources: dict, table: str) -> dict[str, str]:
    return {entry["id"]: entry["jsonl"] for entry in sources.get(table, [])}


def _read_jsonl(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def load_reference_index(root: Path, spec: dict) -> tuple[dict[str, list[str]], dict[str, dict]]:
    sources = load_toml(root / "catalog" / "sources.toml")
    function_paths = _dataset_jsonl(sources, "function_build")
    type_paths = _dataset_jsonl(sources, "type_build")
    function_ids: dict[str, set[str]] = {}
    for dataset in spec["function_datasets"]:
        for record in _read_jsonl(root / function_paths[dataset]):
            function_ids.setdefault(record["symbol"], set()).add(record["function_id"])
    prototypes: dict[str, dict] = {}
    for dataset in spec["type_datasets"]:
        for record in _read_jsonl(root / type_paths[dataset]):
            if record.get("kind") != "prototype":
                continue
            existing = prototypes.get(record["qualified_name"])
            if existing is None:
                prototypes[record["qualified_name"]] = record
            elif existing["type_id"] != record["type_id"]:
                raise ValueError(
                    f"prototype {record['qualified_name']} has differing type ids across TypeDB variants"
                )
    return {symbol: sorted(ids) for symbol, ids in function_ids.items()}, prototypes


def _load_reviews(root: Path, spec: dict, errors: list[str]) -> list[dict]:
    directory = root / spec["reviews"]
    if not directory.is_dir():
        return []
    schema = _schema("semantic-review.schema.json")
    reviews = []
    for path in sorted(directory.glob("*.toml")):
        review = load_toml(path)
        schema_errors = validate_schema(review, schema)
        if schema_errors:
            errors.extend(f"{path.name}: schema: {error}" for error in schema_errors)
            continue
        if path.stem != review["review_id"]:
            errors.append(f"{path.name}: file name must equal review_id {review['review_id']!r}")
            continue
        if review["source"] != spec["source"]:
            errors.append(f"{path.name}: source must be {spec['source']!r}")
            continue
        reviews.append(review)
    return reviews


def _build_record(
    path: Path,
    document: dict,
    spec: dict,
    license_name: str,
    function_ids: dict[str, list[str]],
    prototypes: dict[str, dict],
    errors: list[str],
) -> dict | None:
    symbol = document["symbol"]
    where = f"{path.name}"
    if path.stem != symbol:
        errors.append(f"{where}: file name must equal symbol {symbol!r}")
        return None
    library = spec["library"]
    sid = semantic_id(library, spec["library_version"], symbol)
    applicability = document["applicability"]
    authored_facts = document.get("fact", [])
    unresolved = document.get("unresolved")
    matches = function_ids.get(symbol, [])
    if matches:
        if unresolved is not None:
            errors.append(
                f"{where}: {symbol} declared unresolved but FunctionDB has {len(matches)} function ids"
            )
            return None
        prototype = prototypes.get(symbol)
        if prototype is None:
            errors.append(f"{where}: {symbol} has no TypeDB prototype")
            return None
        references = {
            "resolution": "resolved",
            "function_ids": matches,
            "prototype_ids": [prototype["type_id"]],
        }
        param_names = {param["name"] for param in prototype.get("parameters", []) if param.get("name")}
    else:
        if unresolved is None:
            errors.append(f"{where}: {symbol} has no FunctionDB match and no unresolved reason")
            return None
        references = {
            "resolution": "unresolved",
            "function_ids": [],
            "prototype_ids": [],
            "unresolved_reason": unresolved["reason"],
        }
        if unresolved["reason"] == "macro":
            target = unresolved.get("macro_target")
            if target not in function_ids:
                errors.append(f"{where}: macro_target {target!r} is not in FunctionDB")
                return None
            references["macro_target"] = target
        elif "macro_target" in unresolved:
            errors.append(f"{where}: macro_target only allowed for reason 'macro'")
        if unresolved["reason"] == "platform_specific":
            if not unresolved.get("platforms"):
                errors.append(f"{where}: platform_specific needs platforms")
                return None
            references["platforms"] = list(unresolved["platforms"])
        if authored_facts:
            errors.append(f"{where}: unresolved records must not carry facts")
            return None
        if any(applicability[key] for key in ("platforms", "architectures", "build_conditions")):
            errors.append(f"{where}: unresolved records must have empty applicability")
            return None
        param_names = set()

    facts = []
    seen: set[str] = set()
    for index, authored in enumerate(authored_facts):
        fact = dict(authored)
        fact.setdefault("value", None)
        fact.setdefault("condition", None)
        fact_errors = check_fact(fact, param_names, library, applicability)
        if fact_errors:
            errors.extend(f"{where}: fact[{index}]: {error}" for error in fact_errors)
            continue
        fact["fact_id"] = fact_id(sid, fact)
        if fact["fact_id"] in seen:
            errors.append(f"{where}: duplicate fact id {fact['fact_id']}")
            continue
        seen.add(fact["fact_id"])
        fact["fact_sha256"] = fact_sha256(fact)
        facts.append(fact)
    facts.sort(key=lambda item: item["fact_id"])
    return {
        "schema_version": SCHEMA_VERSION,
        "dataset": spec["id"],
        "semantic_id": sid,
        "library": {"name": library, "version": spec["library_version"], "license": license_name},
        "symbol": symbol,
        "applicability": applicability,
        "references": references,
        "category": document["category"],
        "facts": facts,
        "provenance": spec["source"],
    }


def _stats(spec: dict, records: list[dict], counters: dict, reviews_total: int) -> dict:
    facts = [fact for record in records for fact in record["facts"]]
    with_facts = [record for record in records if record["facts"]]
    unknown = 0
    for record in with_facts:
        known = {fact["predicate"] for fact in record["facts"] if fact["certainty"] != "unknown"}
        unknown += sum(1 for predicate in CORE_PREDICATES if predicate not in known)
    unresolved = Counter(
        record["references"]["unresolved_reason"]
        for record in records
        if record["references"]["resolution"] == "unresolved"
    )
    statuses = Counter(fact["verification"]["status"] for fact in facts)
    return {
        "schema_version": SCHEMA_VERSION,
        "dataset": spec["id"],
        "api_entries": len(records),
        "resolved": sum(1 for record in records if record["references"]["resolution"] == "resolved"),
        "unresolved": {reason: unresolved.get(reason, 0) for reason in UNRESOLVED_REASONS},
        "records_with_facts": len(with_facts),
        "facts_total": len(facts),
        "facts_by_domain": dict(sorted(Counter(fact["predicate"].split(".", 1)[0] for fact in facts).items())),
        "facts_by_certainty": {c: sum(1 for f in facts if f["certainty"] == c) for c in CERTAINTIES},
        "facts_by_status": {status: statuses.get(status, 0) for status in STATUSES},
        "facts_by_analysis_use": {u: sum(1 for f in facts if f["analysis_use"] == u) for u in ANALYSIS_USES},
        "unknown_rate": round(unknown / (len(with_facts) * len(CORE_PREDICATES)), 6) if with_facts else 0.0,
        "conflict_rate": round(statuses.get("conflicting", 0) / len(facts), 6) if facts else 0.0,
        "stale_reviews": counters["stale_reviews"],
        "needs_change": counters["needs_change"],
        "reviews_total": reviews_total,
        "cross_reference": {
            "function_ids": sum(len(r["references"]["function_ids"]) for r in records),
            "prototype_ids": sum(len(r["references"]["prototype_ids"]) for r in records),
        },
        "coverage": _coverage(records, facts),
    }


VERIFIED_STATUSES = ("reviewed", "tested", "proven")


def _rate(part: int, whole: int) -> float:
    return round(part / whole, 6) if whole else 0.0


def _coverage(records: list[dict], facts: list[dict]) -> dict:
    """API, reference, authoring and verification coverage as separate rates."""
    resolved = sum(1 for r in records if r["references"]["resolution"] == "resolved")
    reviewed_records = sum(
        1
        for r in records
        if any(f["verification"]["status"] in VERIFIED_STATUSES for f in r["facts"])
    )
    return {
        "reference_resolution_rate": _rate(resolved, len(records)),
        "fact_authoring_rate": _rate(sum(1 for r in records if r["facts"]), len(records)),
        "reviewed_record_rate": _rate(reviewed_records, len(records)),
        "verified_fact_rate": _rate(
            sum(1 for f in facts if f["verification"]["status"] in VERIFIED_STATUSES), len(facts)
        ),
        "usable_fact_rate": _rate(sum(1 for f in facts if f["analysis_use"] != "blocked"), len(facts)),
    }


def build_dataset(root: Path, spec: dict) -> tuple[list[dict], dict, list[str]]:
    errors: list[str] = []
    provenance = {
        record["id"]: record for record in load_toml(root / "catalog" / "provenance.toml")["provenance"]
    }
    license_name = provenance[spec["source"]]["license"]
    function_ids, prototypes = load_reference_index(root, spec)
    annotation_schema = _schema("semantic-annotation.schema.json")
    records = []
    for path in sorted((root / spec["annotations"]).glob("*.toml")):
        document = load_toml(path)
        schema_errors = validate_schema(document, annotation_schema)
        if schema_errors:
            errors.extend(f"{path.name}: schema: {error}" for error in schema_errors)
            continue
        record = _build_record(path, document, spec, license_name, function_ids, prototypes, errors)
        if record is not None:
            records.append(record)
    records.sort(key=lambda record: record["semantic_id"])
    symbols = [record["symbol"] for record in records]
    for symbol in sorted({s for s in symbols if symbols.count(s) > 1}):
        errors.append(f"duplicate annotation for {symbol}")

    reviews = _load_reviews(root, spec, errors)
    all_facts = {fact["fact_id"]: fact for record in records for fact in record["facts"]}
    for review in reviews:
        review_errors, _ = check_review(review, all_facts)
        errors.extend(review_errors)
    counters = {"stale_reviews": 0, "needs_change": 0}
    for record in records:
        resolved = record["references"]["resolution"] == "resolved"
        result = derive_verification(record["facts"], reviews, resolved, all_facts_by_id=all_facts)
        for key in counters:
            counters[key] += result[key]
    return records, _stats(spec, records, counters, len(reviews)), errors


def render_outputs(records: list[dict], stats: dict) -> dict[str, bytes]:
    lines = [canonical_json(record) for record in records]
    jsonl = "".join(line + "\n" for line in lines).encode("utf-8")
    fpk = pack_records(
        [f"{record['semantic_id']}|{line}" for record, line in zip(records, lines)],
        SEMANTIC_FPK_KIND,
    )
    stats_bytes = (json.dumps(stats, indent=2, sort_keys=True) + "\n").encode("utf-8")
    return {"semantics.jsonl": jsonl, "semantics.fpk": fpk, "semantics.stats.json": stats_bytes}


def semantic_builds(root: Path) -> list[dict]:
    return load_toml(root / "catalog" / "sources.toml").get("semantic_build", [])


def _cmd_build(args: argparse.Namespace) -> int:
    root = args.root.resolve()
    status = 0
    for spec in semantic_builds(root):
        records, stats, errors = build_dataset(root, spec)
        if errors:
            for error in errors:
                print(f"error: {spec['id']}: {error}", file=sys.stderr)
            status = 1
            continue
        out_dir = root / spec["out_dir"]
        out_dir.mkdir(parents=True, exist_ok=True)
        for name, data in render_outputs(records, stats).items():
            (out_dir / name).write_bytes(data)
        print(
            f"wrote {spec['out_dir']}: {stats['api_entries']} records, "
            f"{stats['facts_total']} facts"
        )
    return status


REVIEW_REQUEST_DIR = "docs/reviews"
FUNCTIONS_MARKER = re.compile(r"^<!-- functions: ([A-Za-z0-9_,]+) -->$", re.MULTILINE)


def review_request_path(spec: dict, review_round: str) -> str:
    return f"{REVIEW_REQUEST_DIR}/semanticdb-{spec['library']}-{spec['library_version']}-{review_round}.md"


def parse_review_request_functions(text: str) -> list[str] | None:
    match = FUNCTIONS_MARKER.search(text)
    return match.group(1).split(",") if match else None


def _cell(value: object) -> str:
    if value is None:
        return "–"
    return "`" + canonical_json(value).replace("|", "\\|") + "`"


def render_review_request(records: list[dict], functions: list[str], review_round: str) -> str:
    by_symbol = {record["symbol"]: record for record in records}
    missing = [name for name in functions if name not in by_symbol]
    if missing:
        raise ValueError(f"unknown functions {missing}")
    first = by_symbol[functions[0]]
    library = first["library"]["name"]
    version = first["library"]["version"]
    source = first["provenance"]
    lines = [
        f"# SemanticDB independent review request: {library} {version} ({review_round})",
        "",
        f"<!-- functions: {','.join(functions)} -->",
        "",
        "Generated by `tools/build_semanticdb.py review-request`. Do not edit by hand;",
        "the validator rejects this file when it no longer matches the annotations.",
        "",
        "## Instructions",
        "",
        f"- Review every fact below against the `{source}` sources pinned in",
        "  `catalog/sources.toml`. Print the cited lines with",
        "  `python3 tools/build_semanticdb.py review-request ... --inputs upstream/inputs`",
        "  or `python3 tools/build_semanticdb.py cite`.",
        "- The reviewer must be a human who did not author these facts. AI tools may assist",
        "  with technical checks, but their output never counts as approval.",
        "- Record one decision per fact: `approve`, `reject` or `needs_change`, with a comment.",
        "  A decision binds to `fact_sha256`; if a fact changes later, the decision becomes",
        "  stale and the fact returns to `unverified`. Any `needs_change` on the current",
        "  content keeps the fact `unverified` even if another review approves it.",
        f"- Save the completed record as `source/semantics/reviews/{library}/{version}/<review_id>.toml`.",
        "",
        "## Checklist for each fact",
        "",
        "- [ ] The claim follows from the cited lines alone.",
        "- [ ] The scope (inputs, platforms, build configuration) is not broader than the evidence.",
        "      `inputs = all` means every call within the baseline input domain of",
        "      `docs/SEMANTIC_MODEL.md` (NULL pointers and out-of-range values included).",
        "- [ ] A documented value precondition the claim relies on is stated as a condition.",
        "- [ ] No condition under which the claim fails is missing.",
        "- [ ] The certainty is justified (`never` only if impossible on every path in scope;",
        "      `must` only if it happens on every path in scope).",
        "",
    ]
    entries: list[str] = []
    for name in functions:
        record = by_symbol[name]
        lines += [f"## `{name}`", "", f"Semantic id: `{record['semantic_id']}`", ""]
        if not record["facts"]:
            lines += ["No facts to review.", ""]
            continue
        lines += [
            "| Fact id | fact_sha256 | Certainty | Value | Condition | Scope | Evidence |",
            "|---|---|---|---|---|---|---|",
        ]
        for fact in record["facts"]:
            evidence = "<br>".join(
                f"{item['kind']} `{item['file']}:{item['line_start']}-{item['line_end']}` `{item['sha256'][:12]}`"
                for item in fact["evidence"]
            )
            lines.append(
                f"| `{fact['fact_id'].split('#', 1)[1]}` | `{fact['fact_sha256']}` | {fact['certainty']} | "
                f"{_cell(fact['value'])} | {_cell(fact['condition'])} | {_cell(fact['scope'])} | {evidence} |"
            )
            entries += [
                "[[entry]]",
                f'fact_id = "{fact["fact_id"]}"',
                f'fact_sha256 = "{fact["fact_sha256"]}"',
                'decision = ""',
                'comment = ""',
                "",
            ]
        lines.append("")
    lines += [
        "## Review record skeleton",
        "",
        "```toml",
        "schema_version = 1",
        f'review_id = "{library}-{version}-{review_round}-<reviewer-slug>"',
        'reviewer = { name = "", kind = "human", affiliation = "" }',
        'independence = { authored_reviewed_facts = false, statement = "" }',
        'date = ""',
        'method = "source_review"',
        f'source = "{source}"',
        'annotation_commit = ""',
        "",
    ]
    lines += entries
    lines += ["```", ""]
    return "\n".join(lines)


def _cmd_review_request(args: argparse.Namespace) -> int:
    root = args.root.resolve()
    functions = [name for name in args.functions.split(",") if name]
    status = 0
    for spec in semantic_builds(root):
        records, _, errors = build_dataset(root, spec)
        if errors:
            for error in errors:
                print(f"error: {spec['id']}: {error}", file=sys.stderr)
            return 1
        try:
            text = render_review_request(records, functions, args.round)
        except ValueError as exc:
            print(f"error: {spec['id']}: {exc}", file=sys.stderr)
            status = 1
            continue
        path = root / review_request_path(spec, args.round)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        print(f"wrote {path.relative_to(root).as_posix()}")
        if args.inputs is not None:
            source = next(s for s in load_toml(root / "catalog" / "sources.toml")["source"] if s["id"] == spec["source"])
            files = load_pinned_sources(args.inputs.resolve(), source)
            by_symbol = {record["symbol"]: record for record in records}
            for name in functions:
                for fact in by_symbol[name]["facts"]:
                    print(f"\n== {fact['fact_id']}")
                    for item in fact["evidence"]:
                        where = f"{item['file']}:{item['line_start']}-{item['line_end']}"
                        data = files[item["file"]].split(b"\n") if item["file"] in files else []
                        if not 1 <= item["line_start"] <= item["line_end"] <= len(data):
                            print(f"error: {fact['fact_id']}: evidence {where} is outside the pinned source", file=sys.stderr)
                            status = 1
                            continue
                        print(f"-- {item['kind']} {where}")
                        for number in range(item["line_start"], item["line_end"] + 1):
                            print(f"{number:6d}  {data[number - 1].decode('utf-8', 'replace')}")
    return status


def _cmd_cite(args: argparse.Namespace) -> int:
    root = args.root.resolve()
    sources = load_toml(root / "catalog" / "sources.toml")
    source = next((item for item in sources.get("source", []) if item["id"] == args.source), None)
    if source is None:
        print(f"error: unknown source {args.source!r}", file=sys.stderr)
        return 1
    try:
        files = load_pinned_sources(args.inputs.resolve(), source)
        data = files[args.file]
        digest = line_range_sha256(data, args.start, args.end)
    except KeyError:
        print(f"error: {args.file} is not in the {args.source} archive", file=sys.stderr)
        return 1
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    lines = data.split(b"\n")
    for number in range(args.start, args.end + 1):
        print(f"{number:6d}  {lines[number - 1].decode('utf-8', 'replace')}", file=sys.stderr)
    kind = "documentation" if args.documentation else "source"
    print(
        f'{{ kind = "{kind}", source = "{args.source}", file = "{args.file}", '
        f'line_start = {args.start}, line_end = {args.end}, sha256 = "{digest}" }}'
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("build", help="build every [[semantic_build]] dataset")
    build.add_argument("--root", type=Path, default=argparse.SUPPRESS)
    build.set_defaults(func=_cmd_build)
    cite = commands.add_parser("cite", help="print an evidence entry for a pinned source line range")
    cite.add_argument("--root", type=Path, default=argparse.SUPPRESS)
    cite.add_argument("--inputs", type=Path, required=True)
    cite.add_argument("--source", required=True)
    cite.add_argument("--documentation", action="store_true")
    cite.add_argument("file")
    cite.add_argument("start", type=int)
    cite.add_argument("end", type=int)
    cite.set_defaults(func=_cmd_cite)
    request = commands.add_parser("review-request", help="write docs/reviews/semanticdb-<library>-<version>-<round>.md")
    request.add_argument("--root", type=Path, default=argparse.SUPPRESS)
    request.add_argument("--functions", required=True)
    request.add_argument("--round", required=True)
    request.add_argument("--inputs", type=Path)
    request.set_defaults(func=_cmd_review_request)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
