//! The compile stage: the checks of the pinned archive and the commands run
//! in the toolchain.

use std::fs;
use std::path::Path;

use fission_data::compile::{build_id, compile, plan, Compiled, ObjectFile};
use fission_data::error::Result;
use fission_data::fpk::sha256_hex;
use fission_data::json::parse;
use fission_data::value::Value;

use crate::support::{self, Entry, Fake};

fn source_entries() -> Vec<Entry<'static>> {
    vec![
        Entry::Directory("pkg-1.0/"),
        Entry::File("pkg-1.0/configure", b"#!/bin/sh\n"),
    ]
}

fn two_objects() -> Fake {
    Fake::new(&[("b.o", b"second".to_vec()), ("a.o", b"first".to_vec())])
}

fn compile_archive(data: &[u8], tools: &Fake, work: &Path) -> Result<Compiled> {
    let inputs = support::inputs(data);
    compile(
        &support::spec(),
        &support::source(data),
        inputs.path(),
        work,
        tools,
    )
}

fn failure(entries: &[Entry<'_>]) -> (String, Vec<String>) {
    let tools = two_objects();
    let work = tempfile::tempdir().unwrap();
    let error = compile_archive(&support::archive(entries), &tools, work.path()).unwrap_err();
    (error.to_string(), tools.programs())
}

#[test]
fn a_missing_archive_is_reported() {
    let data = support::archive(&source_entries());
    let inputs = tempfile::tempdir().unwrap();
    let work = tempfile::tempdir().unwrap();
    let error = compile(
        &support::spec(),
        &support::source(&data),
        inputs.path(),
        work.path(),
        &two_objects(),
    )
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        format!(
            "missing {}; run cargo xtask fetch-sources first",
            inputs.path().join("pkg-1.0.tar.gz").display()
        )
    );
}

#[test]
fn an_archive_that_is_not_the_pinned_one_is_rejected() {
    let data = support::archive(&source_entries());
    let inputs = support::inputs(&data);
    let work = tempfile::tempdir().unwrap();
    for (key, value) in [
        ("archive_bytes", Value::Int(data.len() as i128 + 1)),
        ("archive_sha256", Value::Str(sha256_hex(b"other"))),
    ] {
        let mut source = support::source(&data);
        source.as_map_mut().unwrap().insert(key.to_owned(), value);
        let tools = two_objects();
        let error = compile(
            &support::spec(),
            &source,
            inputs.path(),
            work.path(),
            &tools,
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "{}: does not match pinned archive digest",
                inputs.path().join("pkg-1.0.tar.gz").display()
            )
        );
        assert!(tools.programs().is_empty());
    }
}

#[test]
fn unsafe_members_are_rejected_before_anything_runs() {
    for (entry, message) in [
        (
            Entry::File("/etc/passwd", b""),
            "unsafe archive member '/etc/passwd'",
        ),
        (
            Entry::File("pkg-1.0/../x", b""),
            "unsafe archive member 'pkg-1.0/../x'",
        ),
        (
            Entry::File("other/x", b""),
            "archive member 'other/x' is outside 'pkg-1.0'",
        ),
        (
            Entry::Directory("other/"),
            "archive member 'other' is outside 'pkg-1.0'",
        ),
        (
            Entry::File("pkg-1.0x", b""),
            "archive member 'pkg-1.0x' is outside 'pkg-1.0'",
        ),
        (
            Entry::Symlink("pkg-1.0/link", "/etc/passwd"),
            "archive link not allowed: 'pkg-1.0/link'",
        ),
        (
            Entry::HardLink("pkg-1.0/link", "pkg-1.0/configure"),
            "archive link not allowed: 'pkg-1.0/link'",
        ),
    ] {
        let mut entries = source_entries();
        entries.push(entry);
        let (error, programs) = failure(&entries);
        assert_eq!(error, message);
        assert!(programs.is_empty(), "{message}: {programs:?}");
    }
}

/// `tarfile` drops trailing slashes from the name of a directory, which an
/// old header without a type marks by ending in one, and from a PAX path. A
/// message shows every other name as it is.
#[test]
fn a_member_name_keeps_the_trailing_slash_that_python_keeps() {
    for (entry, message) in [
        (
            Entry::Symlink("pkg-1.0/link/", "x"),
            "archive link not allowed: 'pkg-1.0/link/'",
        ),
        (Entry::File("/", b""), "unsafe archive member '/'"),
        (
            Entry::File("other/", b""),
            "archive member 'other/' is outside 'pkg-1.0'",
        ),
        (
            Entry::Directory("other//"),
            "archive member 'other' is outside 'pkg-1.0'",
        ),
    ] {
        assert_eq!(failure(&[entry]).0, message);
    }

    let outside = "archive member 'other' is outside 'pkg-1.0'";
    let mut old = tar::Header::new_old();
    old.as_old_mut().name[..6].copy_from_slice(b"other/");
    let mut extended = tar::Header::new_ustar();
    extended.set_entry_type(tar::EntryType::XHeader);
    extended.set_path("pax").unwrap();
    let mut named = tar::Header::new_ustar();
    named.set_path("pkg-1.0/short").unwrap();
    let pax: &[u8] = b"15 path=other/\n";
    for members in [vec![(old, &b""[..])], vec![(extended, pax), (named, b"")]] {
        let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::default(),
        ));
        for (mut header, content) in members {
            header.set_size(content.len() as u64);
            header.set_cksum();
            builder.append(&header, content).unwrap();
        }
        let data = builder.into_inner().unwrap().finish().unwrap();
        let work = tempfile::tempdir().unwrap();
        let error = compile_archive(&data, &two_objects(), work.path()).unwrap_err();
        assert_eq!(error.to_string(), outside);
    }
}

#[test]
fn a_file_that_is_not_an_archive_is_rejected() {
    let tools = two_objects();
    let work = tempfile::tempdir().unwrap();
    let error = compile_archive(b"not gzip", &tools, work.path()).unwrap_err();
    assert!(
        error.to_string().starts_with("broken source archive: "),
        "{error}"
    );
    assert!(tools.programs().is_empty());
}

/// A global PAX header, as `git archive` writes, is not a member.
#[test]
fn a_pax_global_header_is_not_a_member() {
    let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
        Vec::new(),
        flate2::Compression::default(),
    ));
    let mut header = tar::Header::new_ustar();
    header.set_entry_type(tar::EntryType::XGlobalHeader);
    header.set_path("pax_global_header").unwrap();
    let record = b"12 comment=x\n";
    header.set_size(record.len() as u64);
    header.set_cksum();
    builder.append(&header, &record[..]).unwrap();
    let mut header = tar::Header::new_ustar();
    header.set_size(0);
    header.set_mode(0o755);
    builder
        .append_data(&mut header, "pkg-1.0/configure", &b""[..])
        .unwrap();
    let data = builder.into_inner().unwrap().finish().unwrap();
    let work = tempfile::tempdir().unwrap();
    compile_archive(&data, &two_objects(), work.path()).unwrap();
}

/// The unpacking tool leaves the build directory empty here.
#[test]
fn an_archive_without_its_root_is_rejected() {
    struct NothingUnpacked(Fake);
    impl fission_data::container::Toolchain for NothingUnpacked {
        fn image(&self) -> &str {
            self.0.image()
        }
        fn platform(&self) -> &str {
            self.0.platform()
        }
        fn run(&self, _: &fission_data::container::Invocation<'_>) -> Result<String> {
            Ok(String::new())
        }
    }
    let data = support::archive(&[]);
    let inputs = support::inputs(&data);
    let work = tempfile::tempdir().unwrap();
    let error = compile(
        &support::spec(),
        &support::source(&data),
        inputs.path(),
        work.path(),
        &NothingUnpacked(two_objects()),
    )
    .unwrap_err();
    assert_eq!(error.to_string(), "extracted archive has no root 'pkg-1.0'");
}

#[test]
fn another_compiler_version_is_rejected_before_configuring() {
    let mut tools = two_objects();
    tools.version_line = "gcc (Debian 12.2.0-14) 12.2.0".to_owned();
    let work = tempfile::tempdir().unwrap();
    let error =
        compile_archive(&support::archive(&source_entries()), &tools, work.path()).unwrap_err();
    assert_eq!(
        error.to_string(),
        "compiler version mismatch: expected 13.3.0, got gcc (Debian 12.2.0-14) 12.2.0"
    );
    assert_eq!(tools.programs(), ["tar", "gcc"]);
}

#[test]
fn a_failing_command_stops_the_build() {
    let mut tools = two_objects();
    tools.failing = Some("./configure".to_owned());
    let work = tempfile::tempdir().unwrap();
    let error =
        compile_archive(&support::archive(&source_entries()), &tools, work.path()).unwrap_err();
    assert_eq!(error.to_string(), "./configure failed");
    assert_eq!(tools.programs(), ["tar", "gcc", "./configure"]);
}

#[test]
fn the_commands_of_the_python_builder_are_run() {
    let tools = two_objects();
    let work = tempfile::tempdir().unwrap();
    compile_archive(&support::archive(&source_entries()), &tools, work.path()).unwrap();
    let source = "/tmp/functiondb-build/pkg-1.0";
    let calls: Vec<(String, String)> = tools
        .calls
        .borrow()
        .iter()
        .map(|call| (call.cwd.clone(), call.command.join(" ")))
        .collect();
    let expected = [
        (
            "/tmp/functiondb-build",
            "tar -xzpf /inputs/source.tar.gz --no-same-owner -C /tmp/functiondb-build",
        ),
        (source, "gcc --version"),
        (source, "./configure --static"),
        (source, "make -j1 libz.a CFLAGS=-g -O2 -fno-ident"),
        (source, "ar t libz.a"),
    ]
    .map(|(cwd, command)| (cwd.to_owned(), command.to_owned()));
    assert_eq!(calls, expected);
    let env = |index: usize| tools.calls.borrow()[index].env.clone();
    let tool_env = [("CC", "gcc"), ("AR", "ar"), ("RANLIB", "ranlib")]
        .map(|(key, value)| (key.to_owned(), value.to_owned()));
    assert_eq!(env(2), tool_env);
    assert_eq!(env(3), tool_env);
    assert!(env(1).is_empty());
}

#[test]
fn duplicate_long_and_case_colliding_members_are_written_separately() {
    let tools = Fake::new(&[
        ("free.o", b"one".to_vec()),
        ("an_object_with_a_long_name.o", b"long".to_vec()),
        ("free.o", b"second".to_vec()),
        ("_Exit.o", b"upper".to_vec()),
        ("_exit.o", b"lower".to_vec()),
    ]);
    let data = support::archive(&source_entries());
    let work = tempfile::tempdir().unwrap();
    let compiled = compile_archive(&data, &tools, work.path()).unwrap();
    assert_eq!(
        compiled
            .objects
            .iter()
            .map(|object| object.name.as_str())
            .collect::<Vec<_>>(),
        [
            "_Exit.o",
            "_exit+2.o",
            "an_object_with_a_long_name.o",
            "free+2.o",
            "free.o",
        ]
    );
    for (name, expected) in [
        ("_Exit.o", &b"upper"[..]),
        ("_exit+2.o", b"lower"),
        ("an_object_with_a_long_name.o", b"long"),
        ("free+2.o", b"second"),
        ("free.o", b"one"),
    ] {
        assert_eq!(
            fs::read(compiled.host_directory.join(name)).unwrap(),
            expected
        );
    }
}

#[test]
fn the_objects_are_exported_with_a_digest_manifest() {
    let data = support::archive(&source_entries());
    let work = tempfile::tempdir().unwrap();
    let compiled = compile_archive(&data, &two_objects(), work.path()).unwrap();
    assert_eq!(compiled.source_directory, "/tmp/functiondb-build/pkg-1.0");
    assert_eq!(compiled.host_directory, work.path().join("pkg-1.0"));
    let object = |name: &str, content: &[u8]| ObjectFile {
        name: name.to_owned(),
        bytes: content.len() as u64,
        sha256: sha256_hex(content),
    };
    assert_eq!(
        compiled.objects,
        [object("a.o", b"first"), object("b.o", b"second")]
    );
    let manifest = parse(&fs::read_to_string(work.path().join("compile.json")).unwrap()).unwrap();
    let listed = |name: &str, content: &[u8]| {
        Value::table([
            ("name", Value::str(name)),
            ("bytes", Value::Int(content.len() as i128)),
            ("sha256", Value::Str(sha256_hex(content))),
        ])
    };
    assert_eq!(
        manifest,
        Value::table([
            ("schema_version", Value::Int(1)),
            (
                "build",
                Value::str("functions/pkg/1.0/linux-x86_64-gcc-13.3.0/O2")
            ),
            ("source_archive_sha256", Value::Str(sha256_hex(&data))),
            (
                "toolchain_image",
                Value::str("example.invalid/gcc@sha256:0000")
            ),
            ("toolchain_platform", Value::str("linux/amd64")),
            ("compiler", Value::str("gcc")),
            ("compiler_version", Value::str("13.3.0")),
            (
                "flags",
                Value::List(["-g", "-O2", "-fno-ident"].map(Value::str).to_vec())
            ),
            (
                "source_directory",
                Value::str("/tmp/functiondb-build/pkg-1.0")
            ),
            (
                "objects",
                Value::List(vec![listed("a.o", b"first"), listed("b.o", b"second")])
            ),
        ])
    );
}

/// Member names become host paths, so they must stay in the source tree.
#[test]
fn an_object_outside_the_source_tree_is_rejected() {
    for name in ["../a.o", "..", "/etc/passwd"] {
        let mut tools = two_objects();
        tools.objects = vec![("a.o".to_owned(), b"x".to_vec())];
        struct Listing<'a>(&'a Fake, &'a str);
        impl fission_data::container::Toolchain for Listing<'_> {
            fn image(&self) -> &str {
                self.0.image()
            }
            fn platform(&self) -> &str {
                self.0.platform()
            }
            fn run(&self, call: &fission_data::container::Invocation<'_>) -> Result<String> {
                let output = self.0.run(call)?;
                Ok(if call.command[0] == "ar" {
                    format!("{}\n", self.1)
                } else {
                    output
                })
            }
        }
        let data = support::archive(&source_entries());
        let inputs = support::inputs(&data);
        let work = tempfile::tempdir().unwrap();
        let error = compile(
            &support::spec(),
            &support::source(&data),
            inputs.path(),
            work.path(),
            &Listing(&tools, name),
        )
        .unwrap_err();
        assert!(
            error.to_string().starts_with("unsafe object name "),
            "{error}"
        );
    }
}

#[test]
fn the_work_directory_must_be_empty() {
    let work = tempfile::tempdir().unwrap();
    fs::write(work.path().join("left-over"), b"").unwrap();
    let tools = two_objects();
    let error =
        compile_archive(&support::archive(&source_entries()), &tools, work.path()).unwrap_err();
    assert_eq!(
        error.to_string(),
        format!("{}: is not an empty directory", work.path().display())
    );
    assert!(tools.programs().is_empty());
}

#[test]
fn the_builds_of_the_catalog_are_planned_with_their_sources() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let plan = plan(&root).unwrap();
    assert_eq!(
        plan.image,
        "docker.io/library/gcc:13.3.0@sha256:\
         1d71f0f3450214bef38fe09e6f610fb6cca90cf97b43f4ce845bfc32a4168818"
    );
    assert_eq!(plan.platform, "linux/amd64");
    let planned: Vec<(&str, &str)> = plan
        .builds
        .iter()
        .map(|(spec, source)| {
            (
                build_id(spec).unwrap(),
                source.at("id").unwrap().as_str().unwrap(),
            )
        })
        .collect();
    let expected = [
        "functions/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O0",
        "functions/zlib/1.3.1/linux-x86_64-gcc-13.3.0/O2",
        "functions/zlib/1.3.1/linux-x86_64-gcc-13.3.0/Os",
    ]
    .map(|id| (id, "zlib-1.3.1"));
    assert_eq!(planned, expected);
}

#[test]
fn a_build_id_that_leaves_the_output_directory_is_rejected() {
    for id in ["", "../x", "/x", "a/../../x", "a/./b", "a//b"] {
        let spec = Value::table([("id", Value::str(id))]);
        let error = build_id(&spec).unwrap_err();
        assert!(
            error.to_string().starts_with("unsafe build id "),
            "{id:?}: {error}"
        );
    }
}
