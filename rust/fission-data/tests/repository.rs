//! The repository must validate, and broken copies of it must not.
//!
//! Every expected message belongs to one rule, so removing that rule makes its
//! case fail.

mod common;

use common::{assert_clean, assert_rejected, repository_root, set, Repo};
use fission_data::value::Value;
use fission_data::{schema, validate, Options, Report};

const FUNCTIONS: &str = "databases/functions/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2";
const TYPES: &str = "databases/types/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2";
const SEMANTICS: &str = "databases/semantics/zlib/1.3.1";
const LICENSES: &str = "catalog/licenses.toml";
const PROVENANCE: &str = "catalog/provenance.toml";
const SOURCES: &str = "catalog/sources.toml";
const ZLIB: &str = "datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2";

/// A way to break a copy of the repository and the errors it must cause.
type Case = (fn(&Repo), &'static [&'static str]);

fn check(repo: &Repo) -> Report {
    validate(repo.root(), &Options::default())
}

fn release(repo: &Repo) -> Report {
    let options = Options {
        release: true,
        ..Options::default()
    };
    validate(repo.root(), &options)
}

#[track_caller]
fn check_cases(cases: &[Case]) {
    for (break_it, expected) in cases {
        let repo = Repo::copy();
        break_it(&repo);
        assert_rejected(&check(&repo), expected);
    }
}

fn file(directory: &str, name: &str) -> String {
    format!("{directory}/{name}")
}

/// The line of a JSONL file that contains `needle`.
fn line_of(repo: &Repo, path: &str, needle: &str) -> usize {
    repo.read(path)
        .lines()
        .position(|line| line.contains(needle))
        .unwrap_or_else(|| panic!("{path}: no line with {needle}"))
}

fn edit_function(repo: &Repo, key: &str, value: Value) {
    repo.edit_record(&file(FUNCTIONS, "functions.jsonl"), 0, |record| {
        set(record, key, value);
    });
}

fn edit_type(repo: &Repo, needle: &str, key: &str, value: Value) {
    let path = file(TYPES, "types.jsonl");
    let index = line_of(repo, &path, needle);
    repo.edit_record(&path, index, |record| set(record, key, value));
}

fn text_list(items: &[&str]) -> Value {
    Value::List(items.iter().copied().map(Value::str).collect())
}

#[test]
fn repository_is_consistent() {
    let report = validate(&repository_root(), &Options::default());
    assert_clean(&report);
    assert!(report.warnings.is_empty(), "{:#?}", report.warnings);
    assert!(report
        .summary
        .iter()
        .any(|line| line.contains("FunctionDB")));
}

#[test]
fn release_gate_accepts_verified_data() {
    let options = Options {
        release: true,
        ..Options::default()
    };
    let report = validate(&repository_root(), &options);
    assert_clean(&report);
    assert_eq!(
        report.summary.last().map(String::as_str),
        Some("ok: all datasets cleared for redistribution")
    );
}

#[test]
fn an_untouched_copy_is_accepted() {
    assert_clean(&release(&Repo::copy()));
}

#[test]
fn release_gate_blocks_unverified_provenance() {
    let repo = Repo::copy();
    repo.replace_after(
        PROVENANCE,
        "id = \"zlib-1.3.1\"",
        "status = \"verified\"",
        "status = \"identified\"",
    );
    assert_rejected(
        &check(&repo),
        &["the provenance of source zlib-1.3.1 is not verified"],
    );
    let report = release(&repo);
    // Matrix rejects unverified provenance early (1 matrix + 3 zlib slices +
    // 1 SemanticDB build), and the release gate adds the 2 policy errors.
    assert_rejected(
        &report,
        &[
            "catalog/matrix.toml: the provenance of source zlib-1.3.1 is not verified",
            "release policy: 7 dataset(s)",
            "release policy: library zlib 1.3.1: provenance zlib-1.3.1 is identified, not verified",
        ],
    );
}

#[test]
fn release_gate_requires_verified_licenses_and_their_texts() {
    let repo = Repo::copy();
    repo.replace_after(LICENSES, "id = \"Zlib\"", "\"verified\"", "\"unverified\"");
    assert_rejected(&release(&repo), &["release policy: 7 dataset(s)"]);

    let repo = Repo::copy();
    let license = repo.read("licenses/zlib.LICENSE");
    repo.replace("NOTICE", license.trim(), "Zlib license text removed");
    assert_clean(&check(&repo));
    assert_rejected(&release(&repo), &["full text of license Zlib"]);

    let repo = Repo::copy();
    repo.remove("NOTICE");
    assert_rejected(
        &release(&repo),
        &["release policy: missing NOTICE (license-bearing archive member)"],
    );

    let repo = Repo::copy();
    repo.replace(LICENSES, "text = \"licenses/zlib.LICENSE\"\n", "");
    assert_rejected(
        &release(&repo),
        &["release policy: license Zlib has no text path for archive distribution"],
    );
}

#[test]
fn license_records_are_checked() {
    check_cases(&[
        (
            |repo| {
                repo.replace(
                    LICENSES,
                    "schema_version = 1",
                    "schema_version = 1\nbogus = true",
                )
            },
            &["catalog/licenses.toml: schema: ", "bogus"],
        ),
        (
            |repo| repo.replace(LICENSES, "schema_version = 1", "schema_version = 2"),
            &["catalog/licenses.toml: unsupported schema_version"],
        ),
        (
            |repo| {
                repo.append(
                    LICENSES,
                    "\n[[license]]\nid = \"Zlib\"\nspdx = \"Zlib\"\nname = \"Again\"\n\
                     status = \"verified\"\n",
                );
            },
            &["catalog/licenses.toml: duplicate id Zlib"],
        ),
        (
            |repo| repo.replace(LICENSES, "spdx = \"Zlib\"", "spdx = \"MIT\""),
            &["catalog/licenses.toml: Zlib: spdx 'MIT' does not match id"],
        ),
        (
            |repo| repo.replace(LICENSES, "\"unverified\"", "\"maybe\""),
            &["catalog/licenses.toml: NOASSERTION: invalid status 'maybe'"],
        ),
        (
            |repo| repo.replace(LICENSES, "licenses/zlib.LICENSE\"", "licenses/none\""),
            &["catalog/licenses.toml: Zlib: missing license text licenses/none"],
        ),
        (
            |repo| repo.remove(LICENSES),
            &["missing catalog/licenses.toml"],
        ),
    ]);
}

#[test]
fn provenance_records_are_checked() {
    check_cases(&[
        (
            |repo| repo.replace(PROVENANCE, "status = \"verified\"", "status = \"guessed\""),
            &["catalog/provenance.toml: zlib-1.3.1: invalid status 'guessed'"],
        ),
        (
            |repo| repo.replace(PROVENANCE, "\"active\"", "\"dormant\""),
            &["catalog/provenance.toml: zlib-1.3.1: invalid maintenance 'dormant'"],
        ),
        (
            |repo| repo.replace(PROVENANCE, "license = \"Zlib\"", "license = \"MIT\""),
            &["catalog/provenance.toml: zlib-1.3.1: unknown license 'MIT'"],
        ),
        (
            |repo| {
                repo.replace(
                    PROVENANCE,
                    "[\"licenses/zlib.LICENSE\"]",
                    "[\"licenses/gone\"]",
                )
            },
            &["catalog/provenance.toml: zlib-1.3.1: missing source file licenses/gone"],
        ),
    ]);
}

#[test]
fn pinned_sources_and_toolchains_are_checked() {
    check_cases(&[
        (
            |repo| repo.replace(SOURCES, "rust_version = \"1.100.1\"", "rust_version = \"\""),
            &["catalog/sources.toml: missing toolchain.rust_version"],
        ),
        (
            |repo| {
                repo.replace(
                    SOURCES,
                    "function_consumer_fission_commit = \"",
                    "function_consumer_fission_commit = \"x",
                );
            },
            &["toolchain.function_consumer_fission_commit is not 40-hex"],
        ),
        (
            |repo| repo.replace(SOURCES, "@sha256:", "@sha1:"),
            &["toolchain.function_toolchain_image is not digest-pinned"],
        ),
        (
            |repo| repo.replace(SOURCES, "linux/amd64", "linux/arm64"),
            &["toolchain.function_toolchain_platform must be linux/amd64"],
        ),
        (
            |repo| repo.replace(SOURCES, "\ncommit = \"", "\ncommit = \"x"),
            &["catalog/sources.toml: zlib-1.3.1: commit is not 40-hex"],
        ),
        (
            |repo| repo.replace(SOURCES, "\nrepository = ", "\nrepository_was = "),
            &["catalog/sources.toml: zlib-1.3.1: missing repository"],
        ),
        (
            |repo| repo.replace(SOURCES, "\"source-archive\"", "\"git\""),
            &["catalog/sources.toml: zlib-1.3.1: unsupported kind 'git'"],
        ),
        (
            |repo| repo.replace(SOURCES, "archive_sha256 = \"", "archive_sha256 = \"0"),
            &["catalog/sources.toml: zlib-1.3.1: archive_sha256 is not 64-hex"],
        ),
        (
            |repo| repo.replace(SOURCES, "archive_bytes = ", "archive_bytes = -"),
            &["catalog/sources.toml: zlib-1.3.1: invalid archive_bytes"],
        ),
        (
            |repo| repo.replace(SOURCES, "id = \"zlib-1.3.1\"", "id = \"zlib-other\""),
            &[
                "catalog/sources.toml: zlib-other: no matching provenance record",
                "catalog/sources.toml: missing source for provenance zlib-1.3.1",
            ],
        ),
    ]);
}

#[test]
fn function_catalog_entries_are_checked() {
    const CATALOG: &str = "catalog/functions.toml";
    check_cases(&[
        (
            |repo| repo.replace(CATALOG, "license = \"Zlib\"", "license = \"MIT\""),
            &[
                "license 'MIT' does not match provenance 'Zlib'",
                "catalog/functions.toml is out of date with FunctionDB outputs; \
                 run `cargo xtask generate-catalog`",
            ],
        ),
        (
            |repo| repo.replace(CATALOG, "provenance = \"zlib-1.3.1\"", "provenance = \"x\""),
            &["provenance 'x' != 'zlib-1.3.1'"],
        ),
        (
            |repo| repo.replace(CATALOG, "compiler = \"gcc\"", "compiler = \"clang\""),
            &["compiler does not match catalog/sources.toml"],
        ),
        (
            |repo| repo.replace(CATALOG, "/O2\"", "/O0\""),
            &[
                "duplicate dataset id functions/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O0",
                "missing dataset for [[function_build]] functions/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2",
            ],
        ),
        (
            |repo| repo.replace(CATALOG, "/O2\"", "/O9\""),
            &["no matching [[function_build]] in catalog/sources.toml"],
        ),
        (
            |repo| repo.replace(CATALOG, "jsonl_records = ", "jsonl_records = 1"),
            &["jsonl_records is 1"],
        ),
        (
            |repo| repo.replace(CATALOG, "jsonl_bytes = ", "jsonl_bytes = 1"),
            &["jsonl_bytes mismatch"],
        ),
        (
            |repo| repo.replace(CATALOG, "jsonl_sha256 = \"", "jsonl_sha256 = \"0"),
            &["jsonl_sha256 mismatch"],
        ),
        (
            |repo| repo.replace(CATALOG, "stats_bytes = ", "stats_bytes = 1"),
            &["stats_bytes mismatch"],
        ),
        (
            |repo| repo.replace(CATALOG, "stats_sha256 = \"", "stats_sha256 = \"0"),
            &["stats_sha256 mismatch"],
        ),
        (
            |repo| repo.replace(CATALOG, "fpk_records = ", "fpk_records = 1"),
            &["fpk_records is 1"],
        ),
    ]);
}

#[test]
fn function_outputs_must_exist_and_decode() {
    check_cases(&[
        (
            |repo| repo.remove(&file(FUNCTIONS, "functions.jsonl")),
            &["functions/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2: missing FunctionDB JSONL"],
        ),
        (
            |repo| repo.remove(&file(FUNCTIONS, "functions.fpk")),
            &["functions/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2: missing FunctionDB FPK"],
        ),
        (
            |repo| repo.remove(&file(FUNCTIONS, "functions.stats.json")),
            &["functions/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2: missing FunctionDB stats"],
        ),
        (
            |repo| repo.write(&file(FUNCTIONS, "functions.fpk"), b"FPK0"),
            &["invalid FunctionDB FPK: "],
        ),
        (
            |repo| {
                let path = file(FUNCTIONS, "functions.fpk");
                let mut data = std::fs::read(repo.path(&path)).unwrap();
                data[72] ^= 1;
                repo.write(&path, data);
            },
            &["invalid FunctionDB FPK: payload does not match its sha256"],
        ),
        (
            |repo| repo.write(&file(FUNCTIONS, "functions.stats.json"), "{"),
            &["invalid functions.stats.json: "],
        ),
    ]);
}

#[test]
fn function_records_are_checked() {
    check_cases(&[
        (
            |repo| {
                let path = file(FUNCTIONS, "functions.jsonl");
                for index in 0..repo.read(&path).lines().count() {
                    repo.edit_record(&path, index, |record| {
                        set(record, "binding", Value::str("local"));
                    });
                }
            },
            &["no global functions found"],
        ),
        (
            |repo| repo.replace(&file(FUNCTIONS, "functions.jsonl"), "adler32", "adler00"),
            &[
                "jsonl_sha256 mismatch",
                "FPK records do not match functions.jsonl",
            ],
        ),
        (
            |repo| edit_function(repo, "dataset", Value::str("x")),
            &[":1: record dataset 'x' does not match"],
        ),
        (
            |repo| edit_function(repo, "function_id", Value::str("bogus")),
            &["function_id 'bogus' does not match 'function:zlib:1.3.1:linux-x86_64:"],
        ),
        (
            |repo| edit_function(repo, "library", Value::table([])),
            &["library metadata does not match catalog"],
        ),
        (
            |repo| edit_function(repo, "build", Value::table([])),
            &["build metadata does not match catalog"],
        ),
        (
            |repo| {
                edit_function(
                    repo,
                    "source",
                    Value::table([("file", Value::str("/abs.c")), ("line", Value::Int(1))]),
                );
            },
            &["source file must be relative, got '/abs.c'"],
        ),
        (
            |repo| edit_function(repo, "relocation_count", Value::Int(5)),
            &["relocation_count does not match relocations length"],
        ),
        (
            |repo| {
                let path = file(FUNCTIONS, "functions.jsonl");
                let content = repo.read(&path);
                let first = content.lines().next().unwrap();
                repo.write(&path, format!("{content}{first}\n"));
            },
            &[
                "duplicate function_id ",
                "duplicate function ",
                "not strictly sorted by (symbol, object, address)",
            ],
        ),
        (
            |repo| repo.replace(&file(FUNCTIONS, "functions.jsonl"), "{", "{ "),
            &["record is not canonical compact sorted-key JSON"],
        ),
        (
            |repo| repo.replace(&file(FUNCTIONS, "functions.jsonl"), "{", "["),
            &[":1: invalid JSON: "],
        ),
        (
            |repo| {
                let path = file(FUNCTIONS, "functions.jsonl");
                let content = repo.read(&path);
                repo.write(&path, content.trim_end());
            },
            &["functions.jsonl must end with a newline"],
        ),
    ]);
}

#[test]
fn function_statistics_are_checked() {
    check_cases(&[
        (
            |repo| {
                repo.edit_json(&file(FUNCTIONS, "functions.stats.json"), |stats| {
                    set(stats, "functions_emitted", Value::Int(1));
                });
            },
            &[
                "stats_sha256 mismatch",
                "stats functions_emitted 1 != JSONL",
            ],
        ),
        (
            |repo| {
                repo.edit_json(&file(FUNCTIONS, "functions.stats.json"), |stats| {
                    set(stats, "dataset", Value::str("x"));
                });
            },
            &["stats dataset 'x' does not match"],
        ),
        (
            |repo| {
                repo.edit_json(&file(FUNCTIONS, "functions.stats.json"), |stats| {
                    set(stats, "objects_total", Value::Int(0));
                });
            },
            &["stats objects_total does not match by_object"],
        ),
    ]);
}

#[test]
fn type_catalog_entries_are_checked() {
    const CATALOG: &str = "catalog/types.toml";
    check_cases(&[
        (
            |repo| repo.replace(CATALOG, "provenance = \"zlib-1.3.1\"", "provenance = \"x\""),
            &["provenance mismatch"],
        ),
        (
            |repo| repo.replace(CATALOG, "license = \"Zlib\"", "license = \"MIT\""),
            &[
                "license mismatch",
                "catalog/types.toml is out of date with TypeDB outputs; \
                 run `cargo xtask generate-catalog`",
            ],
        ),
        (
            |repo| repo.replace(CATALOG, "compiler = \"gcc\"", "compiler = \"clang\""),
            &["compiler does not match sources.toml"],
        ),
        (
            |repo| repo.replace(CATALOG, "jsonl_records = ", "jsonl_records = 1"),
            &["jsonl_records mismatch"],
        ),
        (
            |repo| repo.remove(&file(FUNCTIONS, "functions.jsonl")),
            &["catalog/types.toml: types/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2: missing FunctionDB dataset"],
        ),
        (
            |repo| repo.remove(&file(TYPES, "types.fpk")),
            &["types/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2: missing TypeDB FPK"],
        ),
    ]);
}

#[test]
fn type_records_are_checked() {
    check_cases(&[
        (
            |repo| repo.replace(&file(TYPES, "types.jsonl"), "z_stream_s", "z_stream_x"),
            &[
                "jsonl_sha256 mismatch",
                "FPK records do not match types.jsonl",
            ],
        ),
        (
            |repo| {
                let path = file(TYPES, "types.jsonl");
                let index = line_of(repo, &path, "struct:config_s\"");
                repo.edit_record(&path, index, |record| {
                    let Some(Value::List(fields)) = record.get_mut("fields") else {
                        panic!("config_s has no fields");
                    };
                    let field = fields[0].as_map_mut().unwrap();
                    set(field, "canonical_type", Value::str("u32"));
                });
            },
            &["structural_sha256 mismatch"],
        ),
        (
            |repo| {
                edit_type(
                    repo,
                    "struct:config_s\"",
                    "layout",
                    Value::table([
                        ("alignment", Value::Int(8)),
                        ("alignment_source", Value::str("inferred")),
                        ("size", Value::Int(1)),
                    ]),
                );
            },
            &[
                "field 'good_length' exceeds layout size",
                "layout_sha256 mismatch",
            ],
        ),
        (
            |repo| {
                edit_type(
                    repo,
                    "prototype:_tr_align\"",
                    "associated_function_ids",
                    text_list(&["function:nope"]),
                );
            },
            &["unknown FunctionDB ids ['function:nope']"],
        ),
        (
            |repo| {
                edit_type(
                    repo,
                    "prototype:_tr_align\"",
                    "associated_function_ids",
                    text_list(&[]),
                );
            },
            &["prototype has no associated_function_ids"],
        ),
        (
            |repo| edit_type(repo, "prototype:_tr_align\"", "return_type", Value::None),
            &["prototype has no return_type"],
        ),
        (
            |repo| edit_type(repo, "struct:config_s\"", "type_id", Value::str("x")),
            &["type_id 'x' != "],
        ),
        (
            |repo| {
                edit_type(
                    repo,
                    "struct:config_s\"",
                    "objects",
                    text_list(&["b.o", "a.o"]),
                );
            },
            &["objects must be sorted unique"],
        ),
        (
            |repo| {
                let path = file(TYPES, "types.jsonl");
                let content = repo.read(&path);
                let first = content.lines().next().unwrap();
                repo.write(&path, format!("{content}{first}\n"));
            },
            &[
                "duplicate type_id ",
                "JSONL is not strictly sorted by type_id",
            ],
        ),
        (
            |repo| repo.replace(&file(TYPES, "types.jsonl"), "{", "{ "),
            &["record is not canonical compact JSON"],
        ),
    ]);
}

#[test]
fn type_statistics_are_checked() {
    check_cases(&[
        (
            |repo| {
                repo.edit_json(&file(TYPES, "types.stats.json"), |stats| {
                    set(stats, "types_emitted", Value::Int(1));
                });
            },
            &["stats types_emitted mismatch"],
        ),
        (
            |repo| {
                repo.edit_json(&file(TYPES, "types.stats.json"), |stats| {
                    set(stats, "by_kind", Value::table([]));
                });
            },
            &["stats by_kind mismatch"],
        ),
        (
            |repo| {
                repo.edit_json(&file(TYPES, "types.stats.json"), |stats| {
                    set(stats, "objects_total", Value::Int(0));
                });
            },
            &["stats objects_total mismatch"],
        ),
    ]);
}

#[test]
fn semantic_outputs_and_reviews_are_checked() {
    const CATALOG: &str = "catalog/semantics.toml";
    check_cases(&[
        (
            |repo| repo.remove(CATALOG),
            &["missing catalog/semantics.toml"],
        ),
        (
            |repo| repo.replace(SOURCES, "[[semantic_build]]", "[[other_build]]"),
            &["catalog/semantics.toml exists but catalog/sources.toml has no semantic_build"],
        ),
        (
            |repo| repo.replace(CATALOG, "jsonl_records = ", "jsonl_records = 1"),
            &["catalog/semantics.toml: differs from regenerated catalog; \
                 run cargo xtask generate-catalog"],
        ),
        (
            |repo| {
                repo.replace(&file(SEMANTICS, "semantics.jsonl"), "adler32", "adler00");
            },
            &["semantics.jsonl: differs from rebuild; run cargo xtask semantics build"],
        ),
        (
            |repo| repo.remove(&file(SEMANTICS, "semantics.fpk")),
            &["semantics.fpk: missing; run cargo xtask semantics build"],
        ),
        (
            |repo| repo.write(&file(SEMANTICS, "semantics.fpk"), b"FPK0"),
            &["semantics/zlib/1.3.1: semantics.fpk: "],
        ),
        (
            |repo| {
                repo.replace(
                    "docs/reviews/semanticdb-zlib-1.3.1-r1.md",
                    "## Instructions",
                    "## Guidance",
                );
            },
            &[
                "docs/reviews/semanticdb-zlib-1.3.1-r1.md: stale review request; \
                 regenerate with cargo xtask semantics review-request",
            ],
        ),
    ]);
}

/// The FID corpus that FunctionDB replaced must stay gone.
#[test]
fn the_legacy_fid_corpus_is_gone() {
    let root = repository_root();
    for path in [
        "signatures",
        "SHA256SUMS.fid",
        "catalog/manifest.toml",
        "catalog/frozen-fid.lock",
        "schemas/manifest.schema.json",
        "source/fid",
        "tools/rebuild.py",
        "licenses/threatrack-fidb-repo.LICENSE",
    ] {
        assert!(!root.join(path).exists(), "{path}");
    }
    assert!(schema::SCHEMA_TARGETS
        .iter()
        .all(|(document, _)| *document != "catalog/manifest.toml"));
}

#[test]
fn every_catalog_matches_its_schema() {
    for (document, _) in schema::SCHEMA_TARGETS {
        assert_eq!(
            schema::validate_document(&repository_root(), document).unwrap(),
            Vec::<String>::new(),
            "{document}"
        );
    }
}

#[test]
fn the_files_that_records_name_exist_with_their_digests() {
    check_cases(&[
        (
            |repo| {
                repo.replace(
                    &file(ZLIB, "provenance.jsonl"),
                    "\"text_file\":\"licenses/zlib.LICENSE\"",
                    "\"text_file\":\"licenses/missing.LICENSE\"",
                );
            },
            &["names licenses/missing.LICENSE, which does not exist"],
        ),
        (
            |repo| repo.append("fixtures/phase1/pattern/toolchain_comment.raw.json", "\n"),
            &["fixtures/phase1/pattern/toolchain_comment.raw.json has digest"],
        ),
        (
            |repo| repo.append("fixtures/phase1/zlib_fixture.c", "\n"),
            &["fixtures/phase1/zlib_fixture.c has digest"],
        ),
        (
            |repo| {
                repo.replace(
                    &file(ZLIB, "provenance.jsonl"),
                    "\"text_file\":\"licenses/zlib.LICENSE\"",
                    "\"text_file\":\"../zlib.LICENSE\"",
                );
            },
            &["names ../zlib.LICENSE, which is not a path inside the repository"],
        ),
    ]);
}
