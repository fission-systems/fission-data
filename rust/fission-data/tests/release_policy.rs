//! `validate --release` must reject FKB data that may not be redistributed
//! (design sections 4, 7 and 11).
//!
//! Most changes are made to an input, so that the datasets are still what the
//! builders write and `validate` without `--release` accepts the repository:
//! only the release gate can reject it. The forged cases add to a dataset what
//! a builder could write and recompute every digest. Every expected message
//! belongs to one rule, so removing that rule makes its case fail.

mod common;

use common::forge::{add_provenance, at_mut, list_mut, put, reclaim, rehash, reseal, text};
use common::{assert_clean, assert_rejected, repository_root, Repo};
use fission_data::kb::generation::build_generation;
use fission_data::kb::provenance::make_evidence;
use fission_data::kb::zlib::{build_zlib, GENERATION_ID, VARIANTS, VERSION_ROOT};
use fission_data::value::Value;
use fission_data::{validate, Options, Report};

const O2: &str = "datasets/fkb/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2";
const LICENSES: &str = "catalog/licenses.toml";
const PROVENANCE: &str = "catalog/provenance.toml";
const PINS: &str = "toolchains/toolchains.toml";
const ZLIB_LINE: &str = "zlib 1.3.1: Zlib (https://github.com/madler/zlib)\n";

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

/// A change that only the release gate rejects.
#[track_caller]
fn rejected_by_the_release_gate(break_it: impl FnOnce(&Repo), expected: &[&str]) {
    let repo = Repo::copy();
    break_it(&repo);
    assert_clean(&check(&repo));
    assert_rejected(&release(&repo), expected);
}

/// A change that other checks may reject too.
#[track_caller]
fn rejected(break_it: impl FnOnce(&Repo), expected: &[&str]) {
    let repo = Repo::copy();
    break_it(&repo);
    assert_rejected(&release(&repo), expected);
}

/// Rewrites the only library record of the O2 dataset.
fn edit_library(repo: &Repo, edit: impl FnOnce(&mut Value)) {
    reseal(repo, O2, "library", |records| {
        edit(&mut records[0]);
        reclaim(&mut records[0]);
    });
}

fn evidence(kind: &str, members: &[(&'static str, Value)]) -> Value {
    let payload = members
        .iter()
        .map(|(key, value)| ((*key).to_owned(), value.clone()))
        .collect();
    make_evidence(kind, &Value::Dict(payload)).unwrap()
}

const ZEROS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Builds the zlib datasets and their generation again from the inputs of the
/// copy, so that they are what the builders write.
fn rebuild_zlib(repo: &Repo) {
    for variant in VARIANTS {
        let out = repo.path(&format!("{VERSION_ROOT}/{variant}"));
        build_zlib(repo.root(), &out, variant).unwrap();
    }
    build_generation(repo.root(), &repo.path(VERSION_ROOT), GENERATION_ID).unwrap();
}

#[test]
fn a_licence_with_an_empty_text_is_rejected() {
    // An empty text is found in every NOTICE. The datasets are built from it
    // again, so that only the release gate can reject them.
    rejected_by_the_release_gate(
        |repo| {
            repo.write("licenses/zlib.LICENSE", "\n  \n");
            rebuild_zlib(repo);
        },
        &["license Zlib has an empty text (licenses/zlib.LICENSE)"],
    );
}

#[cfg(unix)]
#[test]
fn a_release_directory_or_file_that_is_a_link_is_rejected() {
    // The content behind each link is the committed one, but the archives of a
    // release would hold the link.
    for name in ["licenses", "NOTICE"] {
        rejected_by_the_release_gate(
            |repo| {
                let elsewhere = repo.path(&format!("elsewhere-{name}"));
                std::fs::rename(repo.path(name), &elsewhere).unwrap();
                std::os::unix::fs::symlink(&elsewhere, repo.path(name)).unwrap();
            },
            &[&format!("release policy: {name} is a symbolic link")],
        );
    }
}

#[test]
fn the_committed_data_passes_the_release_policy() {
    let report = validate(
        &repository_root(),
        &Options {
            release: true,
            ..Options::default()
        },
    );
    assert_clean(&report);
    assert!(
        report
            .summary
            .iter()
            .any(|line| line.starts_with("ok: FKB release policy")),
        "{:#?}",
        report.summary
    );
    // A defect of the committed data that the gate reports and does not hide:
    // the runtime evidence of each zlib slice names a file that does not exist.
    assert_eq!(report.warnings.len(), 3, "{:#?}", report.warnings);
    for warning in &report.warnings {
        assert!(
            warning.contains(
                "fixtures/phase1/observations/zlib_compress_roundtrip.raw.json does not name \
                 the file it pins"
            ),
            "{warning}"
        );
    }
}

#[test]
fn a_licence_that_is_not_verified_is_rejected() {
    rejected_by_the_release_gate(
        |repo| {
            repo.replace_after(
                LICENSES,
                "id = \"Apache-2.0\"",
                "\"verified\"",
                "\"unverified\"",
            );
        },
        &["library fkb-abi-probe 1.0.0: licence Apache-2.0 is not verified"],
    );
}

#[test]
fn a_licence_without_its_text_is_rejected() {
    rejected_by_the_release_gate(
        |repo| repo.replace(LICENSES, "text = \"LICENSE\"\n", ""),
        &["library fkb-abi-probe 1.0.0: licence Apache-2.0 has no licence text"],
    );
    rejected_by_the_release_gate(
        |repo| {
            let license = repo.read("LICENSE");
            repo.replace("NOTICE", license.trim(), "Apache text removed");
        },
        &["full text of license Apache-2.0"],
    );
}

#[test]
fn a_licence_outside_the_catalog_is_rejected() {
    rejected_by_the_release_gate(
        |repo| {
            repo.replace(
                LICENSES,
                "id = \"Apache-2.0\"\nspdx = \"Apache-2.0\"",
                "id = \"Apache-1.1\"\nspdx = \"Apache-1.1\"",
            );
        },
        &["library fkb-abi-probe 1.0.0: licence Apache-2.0 is not in catalog/licenses.toml"],
    );
}

#[test]
fn a_licence_that_asserts_nothing_is_rejected() {
    // A toolchain that no dataset records, so that the rebuild is unchanged.
    rejected_by_the_release_gate(
        |repo| {
            repo.replace(
                PINS,
                "license = \"BSD-3-Clause\"",
                "license = \"NOASSERTION\"",
            );
        },
        &["toolchain go-1.23.12: NOASSERTION asserts no licence"],
    );
    // SPDX identifiers are matched in any case.
    rejected_by_the_release_gate(
        |repo| {
            repo.replace(
                PINS,
                "license = \"BSD-3-Clause\"",
                "license = \"NoAssertion\"",
            );
        },
        &["toolchain go-1.23.12: NOASSERTION asserts no licence"],
    );
    rejected(
        |repo| {
            edit_library(repo, |record| {
                put(
                    at_mut(record, "payload"),
                    "license",
                    Value::str("NOASSERTION"),
                );
            });
        },
        &["library zlib 1.3.1: NOASSERTION asserts no licence"],
    );
}

#[test]
fn a_licence_that_is_not_an_spdx_expression_is_rejected() {
    rejected_by_the_release_gate(
        |repo| {
            repo.replace(
                PINS,
                "license = \"MIT OR Apache-2.0\"",
                "license = \"MIT/Apache-2.0\"",
            );
        },
        &["\"MIT/Apache-2.0\" is not an SPDX expression"],
    );
    rejected_by_the_release_gate(
        |repo| {
            repo.append(
                LICENSES,
                "\n[[license]]\nid = \"GPL v3\"\nspdx = \"GPL v3\"\nname = \"GPL\"\n\
                 status = \"unverified\"\nnotes = \"\"\n",
            );
        },
        &["catalog/licenses.toml: \"GPL v3\" is not an SPDX identifier"],
    );
}

#[test]
fn a_library_without_a_licence_binding_is_rejected() {
    rejected(
        |repo| {
            edit_library(repo, |record| {
                at_mut(record, "payload")
                    .as_map_mut()
                    .unwrap()
                    .shift_remove("license");
            });
        },
        &["library zlib 1.3.1: no licence is bound"],
    );
    rejected(
        |repo| {
            edit_library(repo, |record| {
                list_mut(at_mut(record, "evidence_refs")).retain(|reference| {
                    !reference.as_str().unwrap().starts_with("evidence:license:")
                });
            });
        },
        &["library zlib 1.3.1: no licence evidence for Zlib"],
    );
    rejected(
        |repo| {
            repo.edit_json(&format!("{O2}/dataset.json"), |manifest| {
                put(
                    manifest.get_mut("library").unwrap(),
                    "license",
                    Value::str("MIT"),
                );
            });
        },
        &["dataset.json names zlib 1.3.1 (MIT), which no library record binds"],
    );
}

#[test]
fn a_library_of_unverified_provenance_is_rejected() {
    rejected_by_the_release_gate(
        |repo| {
            repo.replace_after(
                PROVENANCE,
                "id = \"zlib-1.3.1\"",
                "status = \"verified\"",
                "status = \"identified\"",
            );
        },
        &["library zlib 1.3.1: provenance zlib-1.3.1 is identified, not verified"],
    );
    rejected_by_the_release_gate(
        |repo| {
            repo.replace(
                PROVENANCE,
                "upstream = \"https://github.com/madler/zlib\"",
                "upstream = \"https://example.org/zlib\"",
            );
        },
        &["library zlib 1.3.1: no record of catalog/provenance.toml has the upstream"],
    );
    // The v1 catalogs name the licence too, so other checks reject it as well.
    rejected(
        |repo| repo.replace(PROVENANCE, "license = \"Zlib\"", "license = \"Apache-2.0\""),
        &["library zlib 1.3.1: provenance zlib-1.3.1 binds Apache-2.0, not Zlib"],
    );
}

#[test]
fn a_record_without_verified_origin_is_rejected() {
    rejected(
        |repo| {
            reseal(repo, O2, "function", |records| {
                let trust = at_mut(&mut records[0], "trust");
                put(trust, "origin", Value::str("identified"));
                rehash(&mut records[0]);
            });
        },
        &["origin is identified, not source_verified"],
    );
}

#[test]
fn a_dangling_reference_is_rejected() {
    rejected(
        |repo| {
            reseal(repo, O2, "compiler", |records| {
                records.retain(|record| text(record, "record_kind") != "compiler");
            });
        },
        &["payload.compiler_ref -> dangling compiler:gcc:"],
    );
}

#[test]
fn a_source_that_is_not_allowlisted_is_rejected() {
    let repo = Repo::copy();
    let rows = [
        evidence(
            "source-archive",
            &[
                ("id", Value::str("zlib-1.3.1")),
                ("repository", Value::str("https://github.com/madler/zlib")),
                (
                    "commit",
                    Value::str("925af44f3cde53c6b076611c297850091b5dc7bb"),
                ),
                ("archive_sha256", Value::str(ZEROS)),
                ("archive_bytes", Value::Int(1_512_791)),
            ],
        ),
        evidence(
            "source-citation",
            &[("source", Value::str("elsewhere-1.0"))],
        ),
        evidence(
            "license",
            &[
                ("spdx", Value::str("Zlib")),
                ("text_file", Value::str("licenses/zlib.LICENSE")),
                ("sha256", Value::str(ZEROS)),
            ],
        ),
        evidence(
            "license",
            &[
                ("spdx", Value::str("Zlib")),
                ("text_file", Value::str("LICENSE")),
                ("sha256", Value::str(ZEROS)),
            ],
        ),
        evidence(
            "source",
            &[
                ("repository", Value::str("https://example.org/probes")),
                ("files", Value::table([("callconv.c", Value::str(ZEROS))])),
            ],
        ),
        evidence(
            "source",
            &[
                (
                    "repository",
                    Value::str("https://github.com/fission-systems/fission-data"),
                ),
                ("files", Value::Dict(Default::default())),
            ],
        ),
        evidence(
            "measurement",
            &[
                ("observation", Value::str("fixtures/elsewhere.json")),
                ("sha256", Value::str(ZEROS)),
            ],
        ),
        evidence(
            "toolchain",
            &[
                (
                    "image",
                    Value::str(format!("docker.io/library/gcc@sha256:{ZEROS}")),
                ),
                (
                    "archives",
                    Value::List(vec![Value::table([("sha256", Value::str(ZEROS))])]),
                ),
                ("license", Value::str("NOASSERTION")),
            ],
        ),
        evidence("prebuilt-database", &[("name", Value::str("someone's"))]),
    ];
    for row in rows {
        add_provenance(&repo, O2, row);
    }
    assert_rejected(
        &release(&repo),
        &[
            "source archive zlib-1.3.1 is not a [[source]] of catalog/sources.toml",
            "cites elsewhere-1.0, which is not a [[source]] of catalog/sources.toml",
            "licenses/zlib.LICENSE no longer has the digest",
            "LICENSE is not the text of licence Zlib",
            "https://example.org/probes is not a pinned source",
            "no file under fixtures/ is callconv.c with the digest",
            "a source of this repository names no file",
            "no file under fixtures/ has the digest",
            "image docker.io/library/gcc@sha256:\
             0000000000000000000000000000000000000000000000000000000000000000 is not pinned",
            "archive 0000000000000000000000000000000000000000000000000000000000000000 is not \
             pinned",
            "NOASSERTION asserts no licence",
            "evidence of kind prebuilt-database has no pinned-source rule",
        ],
    );
}

#[test]
fn a_path_that_does_not_name_the_pinned_file_is_reported() {
    let repo = Repo::copy();
    let digest =
        fission_data::fpk::sha256_hex(repo.read("fixtures/phase1/pattern_fixture.c").as_bytes());
    add_provenance(
        &repo,
        O2,
        evidence(
            "measurement",
            &[
                ("observation", Value::str("fixtures/renamed.c")),
                ("sha256", Value::str(&digest)),
            ],
        ),
    );
    let report = release(&repo);
    assert!(
        report.warnings.iter().any(|warning| warning.contains(
            "fixtures/renamed.c does not name the file it pins, fixtures/phase1/pattern_fixture.c"
        )),
        "{:#?}",
        report.warnings
    );
}

#[test]
fn a_notice_that_drifts_from_the_datasets_is_rejected() {
    let drifted = "NOTICE does not list the FKB libraries as the datasets hold them";
    rejected_by_the_release_gate(|repo| repo.replace("NOTICE", ZLIB_LINE, ""), &[drifted]);
    rejected_by_the_release_gate(
        |repo| {
            let extra = format!("{ZLIB_LINE}zstd 1.5.7: BSD-3-Clause (https://example.org)\n");
            repo.replace("NOTICE", ZLIB_LINE, &extra);
        },
        &[drifted],
    );
    rejected_by_the_release_gate(
        |repo| repo.replace("NOTICE", "FKB libraries (datasets/fkb/)\n", ""),
        &[drifted, ZLIB_LINE],
    );
}

#[test]
fn a_freshbench_identifier_is_rejected() {
    // In a release member, in any case, and in the name of an input.
    rejected_by_the_release_gate(
        |repo| {
            repo.replace(
                LICENSES,
                "notes = \"\"\"\n",
                "notes = \"\"\"\nFreshBench.\n",
            )
        },
        &["catalog/licenses.toml: holds the FreshBench identifier \"FreshBench\""],
    );
    rejected_by_the_release_gate(
        |repo| repo.append("NOTICE", "\nBuilt for FRESHBENCH.\n"),
        &["NOTICE: holds the FreshBench identifier \"FRESHBENCH\""],
    );
    rejected_by_the_release_gate(
        |repo| repo.write("fixtures/FreshBench/sample.txt", "sample\n"),
        &["fixtures/FreshBench/sample.txt: the path holds the FreshBench identifier"],
    );
    // The corpus path and the pins of the corpus.
    rejected_by_the_release_gate(
        |repo| repo.write("source/notes.txt", "see corpus/m1/manifest.jsonl.gz\n"),
        &["source/notes.txt: holds the FreshBench identifier \"corpus/m1/\""],
    );
    // The directory without a separator after it, and with those of Windows.
    for path in ["corpus/m1", "corpus\\m1\\x", "corpus\\\\m1"] {
        rejected_by_the_release_gate(
            |repo| repo.write("source/notes.txt", format!("see {path} for it\n")),
            &["source/notes.txt: holds the FreshBench identifier \"corpus"],
        );
    }
    // Another directory whose name begins with it.
    let repo = Repo::copy();
    repo.write("source/notes.txt", "see corpus/m10 and mycorpus/m1x\n");
    assert_clean(&release(&repo));
    for pin in [
        "31f3358c4d0de8a4c53162bc4546b4d8e0b63c78",
        "15b6f2c52c379cf9361f22edaa75886602e5e1ff",
        "d64f8af35369769b0fe0b49a3b15f7165bf800c2f1997d2f1e0eca7671318318",
    ] {
        rejected_by_the_release_gate(
            |repo| repo.write("fixtures/pins.txt", format!("revision {pin}\n")),
            &["fixtures/pins.txt: holds the FreshBench identifier"],
        );
    }
}

#[test]
fn a_freshbench_identifier_in_a_record_is_rejected() {
    rejected(
        |repo| {
            reseal(repo, O2, "semantic", |records| {
                let id = text(&records[0], "record_id").to_owned();
                put(
                    at_mut(&mut records[0], "payload"),
                    "note",
                    Value::str(format!("{id} from freshbench")),
                );
                reclaim(&mut records[0]);
            });
        },
        &["O2/semantics.jsonl: holds the FreshBench identifier \"freshbench\""],
    );
}

#[cfg(unix)]
#[test]
fn a_symbolic_link_among_the_inputs_is_rejected() {
    rejected_by_the_release_gate(
        |repo| {
            std::os::unix::fs::symlink("zlib_fixture.c", repo.path("fixtures/phase1/link.c"))
                .unwrap();
        },
        &["fixtures/phase1/link.c is a symbolic link"],
    );
}

#[test]
fn a_toolchain_licence_is_checked_without_a_catalog_record() {
    // Toolchain licences govern the build tools, not the data (design section
    // 7): their expressions are checked, and their texts are not shipped.
    let repo = Repo::copy();
    repo.replace(
        PINS,
        "license = \"MIT OR Apache-2.0\"",
        "license = \"(MIT OR Apache-2.0) AND LicenseRef-build-tool\"",
    );
    assert_clean(&release(&repo));
}

const COMPILERDB: &str = "datasets/fkb/compilerdb/abi-probe/1.0.0";

#[test]
fn a_library_of_this_repository_binds_its_licence() {
    rejected(
        |repo| {
            reseal(repo, COMPILERDB, "library", |records| {
                put(
                    at_mut(&mut records[0], "payload"),
                    "license",
                    Value::str("Zlib"),
                );
                reclaim(&mut records[0]);
            });
        },
        &["library fkb-abi-probe 1.0.0: a library of this repository binds Apache-2.0, not Zlib"],
    );
}

#[test]
fn a_library_without_a_source_is_rejected() {
    rejected(
        |repo| {
            edit_library(repo, |record| {
                list_mut(at_mut(record, "evidence_refs")).retain(|reference| {
                    !reference
                        .as_str()
                        .unwrap()
                        .starts_with("evidence:source-archive:")
                });
            });
        },
        &["library zlib 1.3.1: cites no source of https://github.com/madler/zlib"],
    );
    rejected(
        |repo| {
            edit_library(repo, |record| {
                at_mut(record, "payload")
                    .as_map_mut()
                    .unwrap()
                    .shift_remove("upstream");
            });
        },
        &["library zlib 1.3.1: names no upstream"],
    );
}

#[test]
fn a_fact_without_verified_origin_is_rejected() {
    rejected(
        |repo| {
            reseal(repo, O2, "semantic", |records| {
                let facts = list_mut(at_mut(at_mut(&mut records[0], "payload"), "facts"));
                put(
                    at_mut(&mut facts[0], "trust"),
                    "origin",
                    Value::str("unverified"),
                );
                rehash(&mut records[0]);
            });
        },
        &["origin is unverified, not source_verified"],
    );
}

#[test]
fn a_dataset_without_a_library_or_that_cannot_be_read_is_rejected() {
    rejected(
        |repo| {
            repo.edit_json(&format!("{O2}/dataset.json"), |manifest| {
                manifest.shift_remove("library");
            });
        },
        &["O2: dataset.json names no library"],
    );
    rejected(
        |repo| repo.append(&format!("{O2}/functions.jsonl"), "\n"),
        &["O2: not examined: "],
    );
}

#[test]
fn documentation_may_name_freshbench_but_not_its_data() {
    let repo = Repo::copy();
    repo.write(
        "docs/NOTES.md",
        "FreshBench stays outside this repository.\n",
    );
    assert_clean(&release(&repo));
    repo.write("docs/NOTES.md", "See corpus/m1/ for the binaries.\n");
    assert_rejected(
        &release(&repo),
        &["docs/NOTES.md: holds the FreshBench identifier \"corpus/m1/\""],
    );
}
