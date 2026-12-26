//! A cell that is only written in `catalog/matrix.toml` is built, cataloged
//! and validated.

use fission_data::compile::plan;
use fission_data::fpk::sha256_hex;
use fission_data::value::Value;
use fission_data::{catalog, functiondb, validate, Options};

use crate::common::{assert_clean, Repo};
use crate::support::{self, Elf, Entry, Fake};

const DATASET: &str = "functions/pkg/1.0/linux-x86_64-gcc-13.3.0/O3";

#[test]
fn a_new_cell_needs_only_data() {
    let repo = Repo::copy();
    let archive = support::archive(&[
        Entry::Directory("pkg-1.0/"),
        Entry::File("pkg-1.0/configure", b"#!/bin/sh\n"),
    ]);
    repo.append(
        "catalog/sources.toml",
        &format!(
            "\n[[source]]\nid = \"pkg-1.0\"\nkind = \"source-archive\"\n\
             repository = \"https://example.invalid/pkg\"\nrevision = \"v1.0\"\n\
             commit = \"{}\"\n\
             archive_url = \"https://example.invalid/releases/pkg-1.0.tar.gz\"\n\
             archive_sha256 = \"{}\"\narchive_bytes = {}\narchive_root = \"pkg-1.0\"\n",
            "0".repeat(40),
            sha256_hex(&archive),
            archive.len()
        ),
    );
    repo.append(
        "catalog/provenance.toml",
        "\n[[provenance]]\nid = \"pkg-1.0\"\ntitle = \"test\"\nstatus = \"verified\"\n\
         license = \"Zlib\"\nupstream = \"https://example.invalid/pkg\"\n\
         upstream_version = \"v1.0\"\ngenerator = \"test\"\nsource_files = []\nnotes = \"test\"\n",
    );
    repo.append(
        "catalog/matrix.toml",
        "\n[[library]]\nname = \"pkg\"\nversion = \"1.0\"\nlanguage = \"c\"\n\
         source = \"pkg-1.0\"\ndatasets = [\"functions\"]\ntoolchains = [\"gcc-13.3.0\"]\n\
         targets = [\"x86_64-linux\"]\noptimizations = [\"O3\"]\n\
         flags = [\"-g\", \"-{optimization}\"]\n\
         make = [\"make\", \"-C\", \"lib\", \"libpkg.a\", \"CFLAGS={flags}\"]\n\
         archive = \"lib/libpkg.a\"\n",
    );

    let mut plan = plan(repo.root()).unwrap();
    plan.builds
        .retain(|(spec, _)| *spec.at("library").unwrap() == Value::str("pkg"));
    let [(spec, _)] = &plan.builds[..] else {
        panic!("one build of pkg: {:?}", plan.builds);
    };

    let text = [0x90_u8; 16];
    let object = Elf {
        text: &text,
        symbols: &[("alpha", 2, 1, 1, 0, 16)],
        ..Elf::default()
    }
    .build();
    let mut tools = Fake::new(&[("alpha.o", object)]);
    tools.image = spec
        .at("toolchain_image")
        .unwrap()
        .as_str()
        .unwrap()
        .to_owned();
    tools.archive = "lib/libpkg.a".to_owned();
    tools.lines.insert(
        "alpha.o".to_owned(),
        "alpha\n/tmp/functiondb-build/pkg-1.0/lib/alpha.c:3\n".to_owned(),
    );
    let inputs = support::inputs(&archive);

    functiondb::build(
        repo.root(),
        &plan,
        inputs.path(),
        repo.root(),
        &tools,
        &mut |_| {},
    )
    .unwrap();
    catalog::generate(repo.root(), &mut |_| {}).unwrap();

    assert!(repo.read("catalog/functions.toml").contains(DATASET));
    assert_clean(&validate(repo.root(), &Options::default()));
}
