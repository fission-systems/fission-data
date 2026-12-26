//! `catalog/matrix.toml`: the builds that follow from it and what it may not
//! say.

mod common;

use common::{assert_rejected, repository_root, set, Repo};
use fission_data::matrix::{expand, load, Matrix};
use fission_data::schema::validate_document;
use fission_data::value::Value;
use fission_data::{validate, Options};

const MATRIX: &str = "catalog/matrix.toml";
const SOURCES: &str = "catalog/sources.toml";
const PROVENANCE: &str = "catalog/provenance.toml";
const LICENSES: &str = "catalog/licenses.toml";
const PINS: &str = "toolchains/toolchains.toml";
const IMAGE: &str = "docker.io/library/gcc:13.3.0@sha256:\
                     1d71f0f3450214bef38fe09e6f610fb6cca90cf97b43f4ce845bfc32a4168818";

/// Everything that is wrong with the matrix of `repo`.
fn errors(repo: &Repo) -> Vec<String> {
    expand(repo.root()).unwrap().1
}

#[track_caller]
fn rejected(repo: &Repo, expected: &str) {
    let errors = errors(repo);
    assert!(
        errors.iter().any(|error| error.contains(expected)),
        "no error contains {expected:?}: {errors:#?}"
    );
    // Nothing is built from a matrix with an error.
    let message = load(repo.root()).unwrap_err().message;
    assert!(message.contains(expected), "{message}");
}

fn names(matrix: &Matrix) -> Vec<String> {
    matrix
        .cells
        .iter()
        .map(|cell| cell.build_name().to_owned())
        .collect()
}

#[track_caller]
fn text<'a>(table: &'a Value, key: &str) -> &'a str {
    table.at(key).unwrap().as_str().unwrap()
}

#[track_caller]
fn texts(table: &Value, key: &str) -> Vec<String> {
    table
        .at(key)
        .unwrap()
        .items()
        .unwrap()
        .iter()
        .map(|item| item.as_str().unwrap().to_owned())
        .collect()
}

/// The entries that `catalog/sources.toml` held for zlib before the matrix.
/// The native datasets, their catalogs and the knowledge base are built from
/// these fields, so they are what keeps every output the same.
#[test]
fn zlib_is_three_builds_with_the_fields_its_datasets_were_built_from() {
    let matrix = load(&repository_root()).unwrap();

    assert_eq!(
        names(&matrix),
        ["O0", "O2", "Os"].map(|level| format!("zlib/1.3.1/linux-x86_64-gcc-13.3.0/{level}"))
    );
    assert!(matrix.excluded.is_empty());
    for (cell, level) in matrix.cells.iter().zip(["O0", "O2", "Os"]) {
        let build = format!("zlib/1.3.1/linux-x86_64-gcc-13.3.0/{level}");
        let functions = cell.function_build().unwrap();
        let types = cell.type_build().unwrap();
        for (table, kind) in [(&functions, "functions"), (&types, "types")] {
            assert_eq!(text(table, "id"), format!("{kind}/{build}"));
            for (key, value) in [
                ("source", "zlib-1.3.1"),
                ("library", "zlib"),
                ("library_version", "1.3.1"),
                ("platform", "linux-x86_64"),
                ("compiler", "gcc"),
                ("compiler_version", "13.3.0"),
                ("optimization", level),
                ("toolchain_image", IMAGE),
                ("toolchain_platform", "linux/amd64"),
                ("archive", "libz.a"),
            ] {
                assert_eq!(text(table, key), value, "{kind}: {key}");
            }
            assert_eq!(
                texts(table, "flags"),
                ["-g", &format!("-{level}"), "-fno-ident"]
            );
            assert_eq!(texts(table, "configure"), ["./configure", "--static"]);
            assert_eq!(
                texts(table, "make"),
                [
                    "make",
                    "-j1",
                    "libz.a",
                    &format!("CFLAGS=-g -{level} -fno-ident")
                ]
            );
            assert_eq!(
                text(table, "jsonl"),
                format!("databases/{kind}/{build}/{kind}.jsonl")
            );
            assert_eq!(
                text(table, "fpk"),
                format!("databases/{kind}/{build}/{kind}.fpk")
            );
            let target = table.at("target").unwrap();
            assert_eq!(text(target, "architecture"), "x86_64");
            assert_eq!(text(target, "os"), "linux");
            assert_eq!(text(target, "abi"), "sysv");
            assert_eq!(text(target, "endianness"), "little");
            assert_eq!(*target.at("pointer_bits").unwrap(), Value::Int(64));
        }
        assert!(functions.entry("function_dataset").unwrap().is_none());
        assert_eq!(
            text(&types, "function_dataset"),
            format!("functions/{build}")
        );
    }
}

#[test]
fn unknown_keys_are_rejected() {
    type Case = (&'static str, &'static str);
    let cases: [Case; 4] = [
        (
            "schema_version = 1\n",
            "schema_version = 1\ncolour = \"red\"\n",
        ),
        (
            "pointer_bits = 64\n",
            "pointer_bits = 64\ncolour = \"red\"\n",
        ),
        ("language = \"c\"\n", "language = \"c\"\ncolour = \"red\"\n"),
        (
            "archive = \"libz.a\"\n",
            "archive = \"libz.a\"\n\n[[exclude]]\nlibrary = \"zlib\"\noptimization = \"O0\"\n\
             reason = \"r\"\ncolour = \"red\"\n",
        ),
    ];
    for (old, new) in cases {
        let repo = Repo::copy();
        repo.replace(MATRIX, old, new);
        rejected(&repo, "unexpected field 'colour'");
        assert_rejected(
            &validate(repo.root(), &Options::default()),
            &["catalog/matrix.toml: schema:", "unexpected field 'colour'"],
        );
    }
}

#[test]
fn a_repository_without_a_matrix_is_rejected() {
    let repo = Repo::copy();
    repo.remove(MATRIX);
    rejected(&repo, "missing catalog/matrix.toml");
}

#[test]
fn an_unpinned_toolchain_is_rejected() {
    let repo = Repo::copy();
    repo.replace(MATRIX, "[\"gcc-13.3.0\"]", "[\"gcc-9.9.9\"]");
    rejected(&repo, "gcc-9.9.9 is not a pinned toolchain");

    let repo = Repo::copy();
    repo.replace(
        PINS,
        "docker.io/library/gcc:13.3.0@sha256:",
        "docker.io/library/gcc:13.3.0-sha256-",
    );
    rejected(&repo, "gcc-13.3.0: image is not digest-pinned");

    let repo = Repo::copy();
    repo.replace(
        PINS,
        "id = \"gcc-13.3.0\"\nfamily = \"gcc\"\nversion = \"13.3.0\"",
        "id = \"gcc-13.3.0\"\nfamily = \"gcc\"\nversion = \"12.2.0\"",
    );
    rejected(&repo, "gcc 12.2.0 is pinned but held out");
}

#[test]
fn an_unpinned_source_is_rejected() {
    let repo = Repo::copy();
    repo.replace(MATRIX, "source = \"zlib-1.3.1\"", "source = \"nope\"");
    rejected(
        &repo,
        "source 'nope' is not a [[source]] of catalog/sources.toml",
    );

    for (old, new) in [
        ("archive_sha256 = \"", "archive_sha256_was = \""),
        ("archive_sha256 = \"", "archive_sha256 = \"x"),
        ("archive_bytes = 1512791", "archive_bytes = 0"),
        ("\ncommit = \"", "\ncommit = \"x"),
    ] {
        let repo = Repo::copy();
        repo.replace(SOURCES, old, new);
        rejected(&repo, "source zlib-1.3.1 is not pinned");
    }
}

#[test]
fn an_unlicensed_source_is_rejected() {
    type Case = (fn(&Repo), &'static str);
    let cases: [Case; 6] = [
        (
            |repo| repo.replace(PROVENANCE, "id = \"zlib-1.3.1\"", "id = \"other\""),
            "source zlib-1.3.1 has no provenance record",
        ),
        (
            |repo| {
                repo.replace(
                    PROVENANCE,
                    "status = \"verified\"",
                    "status = \"identified\"",
                )
            },
            "the provenance of source zlib-1.3.1 is not verified",
        ),
        (
            |repo| repo.replace(PROVENANCE, "license = \"Zlib\"", "license = \"MIT\""),
            "licence 'MIT' of source zlib-1.3.1 is not a record of catalog/licenses.toml",
        ),
        (
            |repo| {
                repo.replace(
                    PROVENANCE,
                    "license = \"Zlib\"",
                    "license = \"NOASSERTION\"",
                )
            },
            "licence 'NOASSERTION' of source zlib-1.3.1 is not verified",
        ),
        (
            |repo| repo.replace_after(LICENSES, "id = \"Zlib\"", "\"verified\"", "\"unverified\""),
            "licence 'Zlib' of source zlib-1.3.1 is not verified",
        ),
        (
            |repo| repo.remove("licenses/zlib.LICENSE"),
            "licence 'Zlib' of source zlib-1.3.1 has no licence text",
        ),
    ];
    for (damage, message) in cases {
        let repo = Repo::copy();
        damage(&repo);
        rejected(&repo, message);
    }
}

#[test]
fn a_toolchain_has_to_build_for_the_target_and_compile_the_language() {
    let repo = Repo::copy();
    repo.replace(
        MATRIX,
        "[\"x86_64-linux-gnu\", \"x86_64-unknown-linux-gnu\"]",
        "[\"aarch64-linux-gnu\"]",
    );
    rejected(
        &repo,
        "gcc-13.3.0 does not build for target x86_64-linux on linux/amd64",
    );

    let repo = Repo::copy();
    repo.replace(MATRIX, "\"linux/amd64\"", "\"linux/arm64\"");
    rejected(
        &repo,
        "gcc-13.3.0 does not build for target x86_64-linux on linux/arm64",
    );

    let repo = Repo::copy();
    repo.replace(MATRIX, "language = \"c\"", "language = \"rust\"");
    rejected(&repo, "gcc-13.3.0 cannot compile rust");

    let repo = Repo::copy();
    repo.replace(
        MATRIX,
        "targets = [\"x86_64-linux\"]",
        "targets = [\"nope\"]",
    );
    rejected(&repo, "target 'nope' is not a [[target]]");
}

#[test]
fn exclusions_remove_builds_and_say_why() {
    let repo = Repo::copy();
    repo.append(
        MATRIX,
        "\n[[exclude]]\nlibrary = \"zlib\"\noptimization = \"O0\"\nreason = \"not measured\"\n",
    );
    let matrix = load(repo.root()).unwrap();
    assert_eq!(
        names(&matrix),
        ["O2", "Os"].map(|level| format!("zlib/1.3.1/linux-x86_64-gcc-13.3.0/{level}"))
    );
    assert_eq!(matrix.excluded.len(), 1);
    assert_eq!(
        matrix.excluded[0].build,
        "zlib/1.3.1/linux-x86_64-gcc-13.3.0/O0"
    );
    assert_eq!(matrix.excluded[0].reason, "not measured");

    for selector in [
        "library = \"zlibb\"",
        "library = \"zlib\"\nversion = \"9\"",
        "library = \"zlib\"\ntoolchain = \"gcc-14.4.0\"",
        "library = \"zlib\"\ntarget = \"aarch64-linux\"",
        "library = \"zlib\"\noptimization = \"O3\"",
    ] {
        let repo = Repo::copy();
        repo.append(
            MATRIX,
            &format!("\n[[exclude]]\n{selector}\nreason = \"r\"\n"),
        );
        rejected(&repo, "excludes no build");
    }

    let repo = Repo::copy();
    repo.append(MATRIX, "\n[[exclude]]\nlibrary = \"zlib\"\n");
    rejected(&repo, "missing required field 'reason'");
}

#[test]
fn a_build_is_declared_once() {
    let repo = Repo::copy();
    repo.replace(MATRIX, "[\"O0\", \"O2\", \"Os\"]", "[\"O0\", \"O0\"]");
    rejected(
        &repo,
        "zlib/1.3.1/linux-x86_64-gcc-13.3.0/O0 is declared twice",
    );

    let repo = Repo::copy();
    let matrix = repo.read(MATRIX);
    let library = &matrix[matrix.find("[[library]]").unwrap()..];
    repo.append(MATRIX, &format!("\n{library}"));
    rejected(
        &repo,
        "zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2 is declared twice",
    );

    let repo = Repo::copy();
    repo.replace(
        MATRIX,
        "[[library]]",
        "[[target]]\nid = \"x86_64-linux\"\n\
                 platform = \"linux-x86_64\"\ncontainer_platform = \"linux/amd64\"\n\
                 triples = [\"x86_64-linux-gnu\"]\narchitecture = \"x86_64\"\nos = \"linux\"\n\
                 abi = \"sysv\"\nendianness = \"little\"\npointer_bits = 64\n\n[[library]]",
    );
    rejected(&repo, "target 'x86_64-linux' is declared twice");
}

#[test]
fn a_recipe_has_to_pass_the_flags_on_and_stay_inside_the_tree() {
    for (old, new, message) in [
        (
            "\"CFLAGS={flags}\"",
            "\"CFLAGS=-O2\"",
            "neither configure nor make takes {flags}",
        ),
        (
            "\"CFLAGS={flags}\"",
            "\"CFLAGS={flags} {jobs}\"",
            "unknown placeholder in 'CFLAGS={flags} {jobs}'",
        ),
        (
            "\"-{optimization}\"",
            "\"-{level}\"",
            "unknown placeholder in '-{level}'",
        ),
        (
            "archive = \"libz.a\"",
            "archive = \"../libz.a\"",
            "'../libz.a' is not a path inside the source tree",
        ),
        (
            "archive = \"libz.a\"",
            "archive = \"/libz.a\"",
            "'/libz.a' is not a path inside the source tree",
        ),
        (
            "archive = \"libz.a\"",
            "archive = \"libz.a\"\nunpack_exclude = [\"tests/../..\"]",
            "'tests/../..' is not a path inside the source tree",
        ),
        (
            "datasets = [\"functions\", \"types\"]",
            "datasets = [\"types\"]",
            "types need functions",
        ),
    ] {
        let repo = Repo::copy();
        repo.replace(MATRIX, old, new);
        rejected(&repo, message);
    }
}

#[test]
fn a_library_can_have_functions_only() {
    let repo = Repo::copy();
    repo.replace(
        MATRIX,
        "datasets = [\"functions\", \"types\"]",
        "datasets = [\"functions\"]",
    );
    let matrix = load(repo.root()).unwrap();
    assert!(matrix.cells.iter().all(|cell| cell.type_build().is_none()));
    assert!(matrix
        .cells
        .iter()
        .all(|cell| cell.function_build().is_some()));
}

/// A pinned source and verified records for a library of a test. The archive,
/// its digest and the licence text stand for nothing.
fn declare_source(repo: &Repo, id: &str, licence: &str) {
    repo.append(
        SOURCES,
        &format!(
            "\n[[source]]\nid = \"{id}\"\nkind = \"source-archive\"\n\
             repository = \"https://example.invalid/{id}\"\nrevision = \"test\"\n\
             commit = \"{commit}\"\n\
             archive_url = \"https://example.invalid/{id}.tar.gz\"\n\
             archive_sha256 = \"{digest}\"\narchive_bytes = 1\narchive_root = \"{id}\"\n",
            commit = "0".repeat(40),
            digest = "0".repeat(64),
        ),
    );
    repo.append(
        PROVENANCE,
        &format!(
            "\n[[provenance]]\nid = \"{id}\"\ntitle = \"test\"\nstatus = \"verified\"\n\
             license = \"{licence}\"\nupstream = \"https://example.invalid/{id}\"\n\
             upstream_version = \"test\"\ngenerator = \"test\"\nsource_files = []\n\
             notes = \"test\"\n"
        ),
    );
    repo.append(
        LICENSES,
        &format!(
            "\n[[license]]\nid = \"{licence}\"\nspdx = \"{licence}\"\nname = \"test\"\n\
             text = \"licenses/{id}.test\"\nstatus = \"verified\"\nnotes = \"test\"\n"
        ),
    );
    repo.write(&format!("licenses/{id}.test"), "not a licence\n");
}

/// The first libraries to follow zlib, each as its build system needs it:
/// `musl` has a `configure` script and `zstd` only a Makefile in `lib/`, whose
/// release archive holds links below `tests/`.
#[test]
fn musl_and_zstd_builds_can_be_written_as_data() {
    let repo = Repo::copy();
    declare_source(&repo, "musl-1.2.5", "MIT");
    declare_source(&repo, "zstd-1.5.7", "BSD-3-Clause");
    repo.append(
        MATRIX,
        r#"
[[library]]
name = "musl"
version = "1.2.5"
language = "c"
source = "musl-1.2.5"
datasets = ["functions"]
toolchains = ["gcc-13.3.0", "clang-20.1.8"]
targets = ["x86_64-linux"]
optimizations = ["O2", "Os"]
flags = ["-g", "-{optimization}", "-fno-ident", "-fno-function-sections"]
configure = ["./configure", "--disable-shared"]
make = ["make", "-j1", "lib/libc.a", "CFLAGS={flags}"]
archive = "lib/libc.a"

[[library]]
name = "zstd"
version = "1.5.7"
language = "c"
source = "zstd-1.5.7"
datasets = ["functions"]
toolchains = ["gcc-13.3.0"]
targets = ["x86_64-linux"]
optimizations = ["O3"]
flags = ["-g", "-{optimization}", "-fno-ident"]
make = ["make", "-j1", "-C", "lib", "libzstd.a", "CFLAGS={flags}"]
archive = "lib/libzstd.a"
unpack_exclude = ["tests"]

[[exclude]]
library = "musl"
toolchain = "clang-20.1.8"
optimization = "Os"
reason = "test"
"#,
    );

    let matrix = load(repo.root()).unwrap();

    assert_eq!(
        &names(&matrix)[3..],
        [
            "musl/1.2.5/linux-x86_64-gcc-13.3.0/O2",
            "musl/1.2.5/linux-x86_64-gcc-13.3.0/Os",
            "musl/1.2.5/linux-x86_64-clang-20.1.8/O2",
            "zstd/1.5.7/linux-x86_64-gcc-13.3.0/O3",
        ]
    );
    let musl = matrix.cells[5].function_build().unwrap();
    assert_eq!(text(&musl, "compiler"), "clang");
    // Clang is a release archive, which runs in the image of its environment.
    assert!(text(&musl, "toolchain_image").starts_with("docker.io/library/gcc:14.4.0@sha256:"));
    assert_eq!(*musl.at("archive_toolchain").unwrap(), Value::Bool(true));
    let zstd = matrix.cells[6].function_build().unwrap();
    assert!(texts(&zstd, "configure").is_empty());
    assert_eq!(texts(&zstd, "unpack_exclude"), ["tests"]);
    assert_eq!(
        texts(&zstd, "make"),
        [
            "make",
            "-j1",
            "-C",
            "lib",
            "libzstd.a",
            "CFLAGS=-g -O3 -fno-ident"
        ]
    );
    assert_eq!(*zstd.at("archive_toolchain").unwrap(), Value::Bool(false));
}

/// Datasets of another platform are not refused by the catalog schemas; what
/// holds them to the matrix is the check against their build.
#[test]
fn the_catalogs_are_not_limited_to_one_platform() {
    for catalog in ["catalog/functions.toml", "catalog/types.toml"] {
        let repo = Repo::copy();
        repo.replace(
            catalog,
            "platform = \"linux-x86_64\"",
            "platform = \"linux-aarch64\"",
        );
        assert_eq!(
            validate_document(repo.root(), catalog).unwrap(),
            Vec::<String>::new()
        );
        assert_rejected(
            &validate(repo.root(), &Options::default()),
            &["platform does not match catalog/matrix.toml"],
        );
    }
}

#[test]
fn a_record_has_to_describe_the_target_of_its_build() {
    let build = "zlib/1.3.1/linux-x86_64-gcc-13.3.0/O0";
    for kind in ["functions", "types"] {
        let repo = Repo::copy();
        repo.edit_record(
            &format!("databases/{kind}/{build}/{kind}.jsonl"),
            0,
            |record| {
                let target = record.get_mut("target").unwrap().as_map_mut().unwrap();
                set(target, "endianness", Value::str("big"));
            },
        );
        assert_rejected(
            &validate(repo.root(), &Options::default()),
            &["target does not match catalog/matrix.toml"],
        );
    }
}
