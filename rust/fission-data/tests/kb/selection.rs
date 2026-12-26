//! Which catalog entries the zlib builder reads: the ones of its library,
//! version, platform and compiler, whatever else the catalog holds.

use fission_data::kb::generation::build_generation;
use fission_data::kb::zlib::{build_zlib, VARIANTS};
use fission_data::matrix;
use fission_data::value::Value;

use crate::common::{repository_root, Repo};
use crate::support::{assert_same_files, rejects, version_root, GENERATION_ID};

const CATALOG: &str = "catalog/sources.toml";

/// A `[[function_build]]` or `[[type_build]]` that differs from the zlib ones
/// in the keys given, with its rows below `databases/other`.
fn build_entry(
    table: &str,
    [library, version, platform, compiler, compiler_version]: [&str; 5],
    variant: &str,
    jsonl: &str,
) -> String {
    let build = format!("{library}/{version}/{platform}-{compiler}-{compiler_version}/{variant}");
    let function_dataset = if table == "type_build" {
        format!("function_dataset = \"functions/{build}\"\n")
    } else {
        String::new()
    };
    let kind = if table == "type_build" {
        "types"
    } else {
        "functions"
    };
    format!(
        "[[{table}]]\nid = \"{kind}/{build}\"\nsource = \"dummylib-9.9.9\"\n{function_dataset}\
         library = \"{library}\"\nlibrary_version = \"{version}\"\nplatform = \"{platform}\"\n\
         compiler = \"{compiler}\"\ncompiler_version = \"{compiler_version}\"\n\
         optimization = \"{variant}\"\nflags = [\"-{variant}\"]\n\
         toolchain_image = \"example.invalid/{compiler}@sha256:{zero}\"\n\
         jsonl = \"{jsonl}\"\nfpk = \"{jsonl}.fpk\"\n\n",
        zero = "0".repeat(64),
    )
}

fn toml_value(value: &Value) -> String {
    match value {
        Value::Str(text) => format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\"")),
        Value::Int(number) => number.to_string(),
        Value::Bool(flag) => flag.to_string(),
        Value::List(items) => {
            let items: Vec<String> = items.iter().map(toml_value).collect();
            format!("[{}]", items.join(", "))
        }
        Value::Dict(map) => {
            let entries: Vec<String> = map
                .iter()
                .map(|(key, value)| format!("{key} = {}", toml_value(value)))
                .collect();
            format!("{{ {} }}", entries.join(", "))
        }
        other => panic!("unsupported value {}", other.repr()),
    }
}

/// The zlib build entries of the matrix in the form of `catalog/sources.toml`.
fn zlib_builds() -> String {
    let matrix = matrix::load(&repository_root()).unwrap();
    let mut out = String::new();
    for (table, builds) in [
        ("function_build", matrix.function_builds()),
        ("type_build", matrix.type_builds()),
    ] {
        for build in builds {
            out += &format!("[[{table}]]\n");
            for (key, value) in build.as_map().unwrap() {
                out += &format!("{key} = {}\n", toml_value(value));
            }
            out.push('\n');
        }
    }
    out
}

/// Puts the inputs of a second library, and of other builds of zlib, before
/// the zlib ones. Each would change the output if the builder read it.
fn add_other_libraries(repo: &Repo) {
    let functions = "databases/other/functions.jsonl";
    let types = "databases/other/types.jsonl";
    let zlib = "linux-x86_64-gcc-13.3.0/O0";
    // Valid rows of a library that is not zlib.
    let rows = repo.read(&format!(
        "databases/functions/zlib/1.3.1/{zlib}/functions.jsonl"
    ));
    repo.write(functions, rows.replace("zlib", "dummylib"));
    // Prototypes that disagree with zlib's about zlib's own function ids.
    let rows = repo.read(&format!("databases/types/zlib/1.3.1/{zlib}/types.jsonl"));
    assert!(rows.contains("\"int\""));
    repo.write(types, rows.replace("\"int\"", "\"long\""));
    repo.write("databases/other/semantics/semantics.jsonl", "");

    let mut entries = format!(
        "[[source]]\nid = \"dummylib-9.9.9\"\nkind = \"source-archive\"\n\
         repository = \"https://example.invalid/dummylib\"\nrevision = \"v9.9.9\"\n\
         commit = \"{commit}\"\n\
         archive_url = \"https://example.invalid/dummylib-9.9.9.tar.gz\"\n\
         archive_sha256 = \"{digest}\"\narchive_bytes = 1\n\
         archive_root = \"dummylib-9.9.9\"\n\n",
        commit = "0".repeat(40),
        digest = "0".repeat(64),
    );
    let others = [
        ["dummylib", "9.9.9", "linux-x86_64", "gcc", "13.3.0"],
        ["dummylib", "1.3.1", "linux-x86_64", "gcc", "13.3.0"],
        ["zlib", "9.9.9", "linux-x86_64", "gcc", "13.3.0"],
        ["zlib", "1.3.1", "windows-x86_64", "gcc", "13.3.0"],
        ["zlib", "1.3.1", "linux-x86_64", "clang", "13.3.0"],
        ["zlib", "1.3.1", "linux-x86_64", "gcc", "9.9.9"],
    ];
    for other in others {
        for variant in VARIANTS {
            entries += &build_entry("function_build", other, variant, functions);
            entries += &build_entry("type_build", other, variant, types);
        }
    }
    entries += "[[semantic_build]]\nid = \"semantics/dummylib/9.9.9\"\n\
                source = \"dummylib-9.9.9\"\nlibrary = \"dummylib\"\n\
                library_version = \"9.9.9\"\nfunction_datasets = []\ntype_datasets = []\n\
                out_dir = \"databases/other/semantics\"\n\n";
    entries += &zlib_builds();
    repo.replace(CATALOG, "[[source]]", &format!("{entries}[[source]]"));
}

#[test]
fn the_inputs_of_another_library_or_build_change_nothing() {
    let repo = Repo::copy();
    add_other_libraries(&repo);
    let out = tempfile::tempdir().unwrap();
    for variant in VARIANTS {
        build_zlib(repo.root(), &out.path().join(variant), variant).unwrap();
        assert_same_files(&version_root().join(variant), &out.path().join(variant));
    }
    build_generation(repo.root(), out.path(), GENERATION_ID).unwrap();
    assert_same_files(&version_root(), out.path());
}

/// The result of building the O2 variant from inputs that `change` edited.
fn build_after(change: impl FnOnce(&Repo)) -> fission_data::error::Result<()> {
    let repo = Repo::copy();
    add_other_libraries(&repo);
    change(&repo);
    let out = tempfile::tempdir().unwrap();
    build_zlib(repo.root(), &out.path().join("O2"), "O2").map(drop)
}

const O2_FUNCTIONS: &str = "id = \"functions/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2\"";
const O2_TYPES: &str = "id = \"types/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2\"";

#[test]
fn a_missing_input_is_not_replaced_by_another_one() {
    for (anchor, table) in [(O2_FUNCTIONS, "function_build"), (O2_TYPES, "type_build")] {
        let result = build_after(|repo| {
            repo.replace_after(CATALOG, anchor, "library = \"zlib\"", "library = \"gone\"");
        });
        rejects(result, &format!("0 [[{table}]] entries"));
    }
    let result = build_after(|repo| {
        repo.replace_after(
            CATALOG,
            "id = \"semantics/zlib/1.3.1\"",
            "library = \"zlib\"",
            "library = \"gone\"",
        );
    });
    rejects(result, "0 [[semantic_build]] entries");
}

#[test]
fn two_entries_for_one_input_are_refused() {
    let result = build_after(|repo| {
        let again = build_entry(
            "function_build",
            ["zlib", "1.3.1", "linux-x86_64", "gcc", "13.3.0"],
            "O2",
            "databases/other/functions.jsonl",
        );
        repo.append(CATALOG, &format!("\n{again}"));
    });
    rejects(result, "2 [[function_build]] entries");
}

#[test]
fn a_type_build_of_another_function_dataset_is_refused() {
    let result = build_after(|repo| {
        repo.replace_after(
            CATALOG,
            O2_TYPES,
            "function_dataset = \"functions/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2\"",
            "function_dataset = \"functions/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O0\"",
        );
    });
    rejects(result, "is not a type build of");
}

#[test]
fn a_semantic_build_of_other_datasets_is_refused() {
    let result = build_after(|repo| {
        repo.replace_after(
            CATALOG,
            "function_datasets = [",
            ", \"functions/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2\"",
            "",
        );
    });
    rejects(result, "does not cover");
}

/// Puts before the others a zlib type build of `level` whose parameter names
/// sort before the committed ones, so that a builder that shares its
/// prototypes picks them.
fn add_renamed_type_build(repo: &Repo, level: &str) {
    let types = "databases/other/renamed.jsonl";
    let rows = repo.read("databases/types/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2/types.jsonl");
    assert!(rows.contains("\"name\":\"s\""));
    repo.write(types, rows.replace("\"name\":\"", "\"name\":\"A_"));
    let entry = build_entry(
        "type_build",
        ["zlib", "1.3.1", "linux-x86_64", "gcc", "13.3.0"],
        level,
        types,
    );
    let entries = if repo.read(CATALOG).contains(O2_FUNCTIONS) {
        entry
    } else {
        format!("{entry}{}", zlib_builds())
    };
    repo.replace(CATALOG, "[[source]]", &format!("{entries}[[source]]"));
}

/// Prototypes are shared between the optimization levels of the slice. A zlib
/// build at another level is not one of them.
#[test]
fn a_type_build_of_another_optimization_level_changes_nothing() {
    let repo = Repo::copy();
    add_renamed_type_build(&repo, "O3");
    let out = tempfile::tempdir().unwrap();
    build_zlib(repo.root(), &out.path().join("O2"), "O2").unwrap();
    assert_same_files(&version_root().join("O2"), &out.path().join("O2"));
}

/// The O2 dataset reads the O0 type build too, for the shared prototypes.
#[test]
fn two_type_builds_of_a_shared_level_are_refused() {
    let result = build_after(|repo| add_renamed_type_build(repo, "O0"));
    rejects(result, "2 [[type_build]] entries");
}
