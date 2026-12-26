//! `cargo xtask collect`: manifests, verified fetching and names images from
//! packages. Every package here is made by the test: tiny ELF and COFF
//! objects, in archives, in `.deb` files and Rust distribution archives.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{self, Read, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use fission_data::archive::Limits;
use fission_data::collect::{build, fetch, Manifest, Platform, Source};
use fission_data::error::Result;
use fission_data::fpk::sha256_hex;
use fission_data::sources::Transport;
use fission_kb::fpk3::reader::{Fpk3Reader, OpenOptions};
use fission_kb::names::{linux_x64_target, windows_x64_target};
use fission_kb::resolver::KnowledgeResolver;
use fission_kb::target::{ConsumerContext, TargetContext};
use object::write::{Object, StandardSection, Symbol, SymbolSection};
use object::{Architecture, BinaryFormat, Endianness, SectionKind, SymbolFlags, SymbolKind};
use serde_json::{json, Value};

// ---------------------------------------------------------------- objects

/// `len` bytes of code that no other seed gives, ending in `ret`.
fn code(seed: u8, len: usize) -> Vec<u8> {
    let mut state = u32::from(seed).wrapping_mul(2_654_435_761).wrapping_add(1);
    let mut code: Vec<u8> = (0..len)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 16) as u8
        })
        .collect();
    code[len - 1] = 0xc3;
    code
}

/// A relocatable object with one section per function and the compiler string
/// in the section that GCC writes it to.
fn object(
    format: BinaryFormat,
    architecture: Architecture,
    functions: &[(&str, Vec<u8>)],
    compiler: &str,
) -> Vec<u8> {
    let mut object = Object::new(format, architecture, Endianness::Little);
    for (name, code) in functions {
        let section = object.add_subsection(StandardSection::Text, name.as_bytes());
        let value = object.append_section_data(section, code, 16);
        object.add_symbol(Symbol {
            name: name.as_bytes().to_vec(),
            value,
            size: code.len() as u64,
            kind: SymbolKind::Text,
            scope: object::SymbolScope::Linkage,
            weak: false,
            section: SymbolSection::Section(section),
            flags: SymbolFlags::None,
        });
    }
    let (name, kind): (&[u8], _) = match format {
        BinaryFormat::Coff => (b".rdata$zzz", SectionKind::ReadOnlyData),
        _ => (b".comment", SectionKind::OtherString),
    };
    let section = object.add_section(Vec::new(), name.to_vec(), kind);
    object.append_section_data(section, format!("{compiler}\0").as_bytes(), 1);
    object.write().unwrap()
}

fn elf(functions: &[(&str, Vec<u8>)], compiler: &str) -> Vec<u8> {
    object(BinaryFormat::Elf, Architecture::X86_64, functions, compiler)
}

fn coff(functions: &[(&str, Vec<u8>)], compiler: &str) -> Vec<u8> {
    object(
        BinaryFormat::Coff,
        Architecture::X86_64,
        functions,
        compiler,
    )
}

// --------------------------------------------------------------- archives

/// A System V `ar` archive. Members of `.deb` files have no `/` after their
/// name, members of static libraries do.
fn ar_with(members: &[(&str, &[u8])], terminator: &str) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    for (name, data) in members {
        let name = format!("{name}{terminator}");
        assert!(name.len() <= 16, "{name}: long names are not written here");
        writeln!(
            out,
            "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`",
            0,
            0,
            0,
            "100644",
            data.len()
        )
        .unwrap();
        out.extend_from_slice(data);
        if data.len() % 2 == 1 {
            out.push(b'\n');
        }
    }
    out
}

fn ar(members: &[(&str, &[u8])]) -> Vec<u8> {
    ar_with(members, "/")
}

enum Entry<'a> {
    File(&'a str, &'a [u8]),
    Link(&'a str, &'a str),
    /// A member under a name that `tar` itself refuses to write.
    Unsafe(&'a str, &'a [u8]),
}

fn tar(entries: &[Entry]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for entry in entries {
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o644);
        header.set_mtime(0);
        match entry {
            Entry::File(name, data) => {
                header.set_size(data.len() as u64);
                builder.append_data(&mut header, name, *data).unwrap();
            }
            Entry::Link(name, target) => {
                header.set_entry_type(tar::EntryType::Symlink);
                header.set_size(0);
                builder.append_link(&mut header, name, target).unwrap();
            }
            Entry::Unsafe(name, data) => {
                header.set_size(data.len() as u64);
                header.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
                header.set_cksum();
                builder.append(&header, *data).unwrap();
            }
        }
    }
    builder.into_inner().unwrap()
}

fn xz(data: &[u8]) -> Vec<u8> {
    let options = lzma_rust2::XzOptions::with_preset(1);
    let mut writer = lzma_rust2::XzWriter::new(Vec::new(), options).unwrap();
    writer.write_all(data).unwrap();
    writer.finish().unwrap()
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn deb(data_tar: (&str, &[u8])) -> Vec<u8> {
    ar_with(
        &[
            ("debian-binary", b"2.0\n"),
            ("control.tar.xz", &xz(&tar(&[]))),
            (data_tar.0, data_tar.1),
        ],
        "",
    )
}

fn deb_of(entries: &[Entry]) -> Vec<u8> {
    deb(("data.tar.xz", &xz(&tar(entries))))
}

// --------------------------------------------------------------- manifest

#[derive(Clone)]
struct Package {
    fields: BTreeMap<&'static str, String>,
    data: Vec<u8>,
}

impl Package {
    fn new(id: &str, file: &str, data: Vec<u8>, members: &[&str]) -> Self {
        let rust = file.ends_with(".tar.xz");
        let url = if rust {
            format!("https://static.rust-lang.org/dist/2026-11-27/{file}")
        } else {
            format!("https://snapshot.debian.org/archive/debian/20261220T000000Z/pool/main/{file}")
        };
        let quoted = |text: &str| format!("{text:?}");
        let fields = BTreeMap::from([
            ("id", quoted(id)),
            ("source", quoted(if rust { "rust-dist" } else { "debian" })),
            ("url", quoted(&url)),
            ("sha256", quoted(&sha256_hex(&data))),
            ("size", data.len().to_string()),
            ("library", quoted("demo")),
            ("version", quoted("1.2.3-1")),
            ("platform", quoted("linux-x86_64")),
            ("license", quoted("MIT")),
            ("license_source", quoted("usr/share/doc/demo/copyright")),
            ("redistribution", quoted("unconfirmed")),
            ("members", format!("{:?}", members.to_vec())),
        ]);
        Self { fields, data }
    }

    fn set(mut self, key: &'static str, value: &str) -> Self {
        self.fields.insert(key, format!("{value:?}"));
        self
    }

    /// Stored the way `fetch` stores it.
    fn place(&self, data: &Path) -> PathBuf {
        let url = self.fields["url"].trim_matches('"');
        let directory = data.join("inputs").join(sha256_hex(&self.data));
        fs::create_dir_all(&directory).unwrap();
        let file = directory.join(url.rsplit('/').next().unwrap());
        fs::write(&file, &self.data).unwrap();
        file
    }

    fn toml(&self) -> String {
        let mut text = "[[package]]\n".to_owned();
        for (key, value) in &self.fields {
            text.push_str(&format!("{key} = {value}\n"));
        }
        text
    }
}

fn manifest_text(packages: &[Package]) -> String {
    packages
        .iter()
        .map(Package::toml)
        .collect::<Vec<_>>()
        .join("\n")
}

fn manifest(packages: &[Package]) -> Manifest {
    Manifest::parse(manifest_text(packages).as_bytes()).unwrap()
}

#[track_caller]
fn refused<T>(result: Result<T>, expected: &[&str]) {
    let Err(error) = result else {
        panic!("not refused: {expected:?}");
    };
    let message = error.to_string();
    for part in expected {
        assert!(message.contains(part), "{message:?} has no {part:?}");
    }
}

fn simple() -> Package {
    Package::new(
        "demo-dev-amd64",
        "demo-dev_1.2.3-1_amd64.deb",
        deb_of(&[
            Entry::File("./usr/share/doc/demo/copyright", b"License: MIT\n"),
            Entry::File(
                "./usr/lib/x86_64-linux-gnu/libdemo.a",
                &ar(&[(
                    "one.o",
                    &elf(&[("demo_one", code(1, 48))], "GCC: (Debian) 12.2.0"),
                )]),
            ),
        ]),
        &["usr/lib/x86_64-linux-gnu/libdemo.a"],
    )
}

#[test]
fn a_manifest_of_both_sources_is_read() {
    let rust = Package::new(
        "rust-std-1.100.1-x86_64",
        "rust-std-1.100.1-x86_64-unknown-linux-gnu.tar.xz",
        b"an archive".to_vec(),
        &["top/lib/*.rlib"],
    );
    let parsed = manifest(&[simple(), rust]);

    assert_eq!(parsed.packages.len(), 2);
    let first = &parsed.packages[0];
    assert_eq!(first.id, "demo-dev-amd64");
    assert_eq!(first.source, Source::Debian);
    assert_eq!(first.platform, Platform::LinuxX64);
    assert_eq!(first.file_name(), "demo-dev_1.2.3-1_amd64.deb");
    assert_eq!(first.license, "MIT");
    assert_eq!(parsed.packages[1].source, Source::RustDist);
    assert_eq!(parsed.packages[1].members, ["top/lib/*.rlib"]);
}

#[test]
fn unknown_keys_are_refused() {
    let top = format!("maintainer = \"someone\"\n{}", simple().toml());
    refused(
        Manifest::parse(top.as_bytes()),
        &["unknown key", "maintainer"],
    );

    let package = simple().set("licence", "MIT");
    refused(
        Manifest::parse(manifest_text(&[package]).as_bytes()),
        &["unknown key", "licence", "demo-dev-amd64"],
    );
}

#[test]
fn a_package_without_a_licence_is_refused() {
    for key in ["license", "license_source"] {
        let mut package = simple();
        package.fields.remove(key);
        refused(
            Manifest::parse(manifest_text(&[package]).as_bytes()),
            &["demo-dev-amd64", key],
        );
    }
    for license in ["", " ", "NOASSERTION", "NONE", "MIT AND", "see the file"] {
        let package = simple().set("license", license);
        refused(
            Manifest::parse(manifest_text(&[package]).as_bytes()),
            &["demo-dev-amd64", "license"],
        );
    }
    for license in [
        "Apache-2.0 OR MIT",
        "GPL-3.0-or-later WITH GCC-exception-3.1",
        "(MIT OR BSD-2-Clause) AND LicenseRef-demo",
    ] {
        manifest(&[simple().set("license", license)]);
    }
}

#[test]
fn values_that_are_not_pinned_or_safe_are_refused() {
    for (key, value) in [
        ("id", "a/b"),
        ("id", ""),
        ("source", "ubuntu"),
        (
            "url",
            "http://snapshot.debian.org/archive/debian/20261220T000000Z/x.deb",
        ),
        ("url", "https://deb.debian.org/debian/pool/main/demo.deb"),
        (
            "url",
            "https://snapshot.debian.org/archive/debian/latest/x.deb",
        ),
        (
            "url",
            "https://snapshot.debian.org/archive/debian/20261220T000000Z/..",
        ),
        ("sha256", "abc"),
        (
            "sha256",
            "A000000000000000000000000000000000000000000000000000000000000000",
        ),
        ("library", "a:b"),
        ("version", "1/2"),
        ("platform", "macos-aarch64"),
        ("redistribution", "yes"),
    ] {
        let package = simple().set(key, value);
        refused(
            Manifest::parse(manifest_text(&[package]).as_bytes()),
            &[key],
        );
    }
    let mut package = simple();
    package.fields.insert("size", "0".to_owned());
    refused(
        Manifest::parse(manifest_text(&[package]).as_bytes()),
        &["size"],
    );

    for member in [
        "../etc/passwd",
        "/usr/lib/libc.a",
        "./usr/lib/libc.a",
        "usr/*/libc.a",
        "usr/lib/**",
        "usr/lib/lib?.a",
        "usr/lib/",
        "",
    ] {
        let mut package = simple();
        package.fields.insert("members", format!("{:?}", [member]));
        refused(
            Manifest::parse(manifest_text(&[package]).as_bytes()),
            &["members"],
        );
    }

    let rust = Package::new("r", "r.tar.xz", b"x".to_vec(), &[])
        .set("url", "https://static.rust-lang.org/dist/r.tar.xz");
    refused(Manifest::parse(manifest_text(&[rust]).as_bytes()), &["url"]);
}

#[test]
fn a_package_is_listed_once() {
    let twice = manifest_text(&[simple(), simple().set("id", "other")]);
    refused(Manifest::parse(twice.as_bytes()), &["sha256", "other"]);

    let other = Package::new("demo-dev-amd64", "x.deb", b"x".to_vec(), &[]);
    let same_id = manifest_text(&[simple(), other]);
    refused(
        Manifest::parse(same_id.as_bytes()),
        &["demo-dev-amd64", "twice"],
    );

    refused(Manifest::parse(b""), &["package"]);
}

// ----------------------------------------------------------------- fetch

/// Serves the bodies in order and records what was asked for.
#[derive(Default)]
struct Script {
    bodies: VecDeque<Vec<u8>>,
    requests: Vec<String>,
}

impl Script {
    fn with(body: &[u8]) -> Self {
        Self {
            bodies: VecDeque::from([body.to_vec()]),
            requests: Vec::new(),
        }
    }
}

impl Transport for Script {
    fn open(&mut self, url: &str) -> io::Result<Box<dyn Read>> {
        self.requests.push(url.to_owned());
        let body = self
            .bodies
            .pop_front()
            .ok_or_else(|| io::Error::other("an unexpected request"))?;
        Ok(Box::new(io::Cursor::new(body)))
    }

    fn pause(&mut self, _: Duration) {}
}

fn run_fetch(manifest: &Manifest, data: &Path, script: &mut Script) -> Result<Vec<String>> {
    let mut lines = Vec::new();
    fetch(manifest, data, script, &mut |line| lines.push(line))?;
    Ok(lines)
}

/// The files below `directory`, by their path relative to it.
fn files(directory: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, directory: &Path, found: &mut BTreeMap<String, Vec<u8>>) {
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(root, &path, found);
            } else {
                let name = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                found.insert(name, fs::read(&path).unwrap());
            }
        }
    }
    let mut found = BTreeMap::new();
    walk(directory, directory, &mut found);
    found
}

#[test]
fn fetch_stores_each_file_under_its_digest_and_keeps_it() {
    let data = tempfile::tempdir().unwrap();
    let package = simple();
    let manifest = manifest(std::slice::from_ref(&package));
    let mut script = Script::with(&package.data);

    let lines = run_fetch(&manifest, data.path(), &mut script).unwrap();

    assert_eq!(
        script.requests,
        [manifest.packages[0].url.clone()],
        "{lines:?}"
    );
    let name = format!(
        "inputs/{}/demo-dev_1.2.3-1_amd64.deb",
        manifest.packages[0].sha256
    );
    assert_eq!(
        files(data.path()),
        BTreeMap::from([(name, package.data.clone())])
    );

    let mut script = Script::default();
    let lines = run_fetch(&manifest, data.path(), &mut script).unwrap();
    assert!(script.requests.is_empty());
    assert!(
        lines.iter().any(|line| line.contains("cached")),
        "{lines:?}"
    );
}

#[test]
fn fetch_leaves_nothing_behind_when_the_file_does_not_match() {
    let package = simple();
    let manifest = manifest(std::slice::from_ref(&package));
    let mut altered = package.data.clone();
    *altered.last_mut().unwrap() ^= 1;
    let mut longer = package.data.clone();
    longer.push(0);
    for (body, expected) in [(altered, "sha256"), (longer, "bytes")] {
        let data = tempfile::tempdir().unwrap();
        let mut script = Script::with(&body);

        refused(
            run_fetch(&manifest, data.path(), &mut script),
            &["demo-dev_1.2.3-1_amd64.deb", expected],
        );

        assert!(files(data.path()).is_empty());
    }
}

#[cfg(unix)]
#[test]
fn fetch_replaces_a_link_instead_of_following_it() {
    use std::os::unix::fs::symlink;

    let package = simple();
    let manifest = manifest(std::slice::from_ref(&package));
    // A link to other bytes, and one to the right bytes: neither is kept.
    for contents in [b"precious".to_vec(), package.data.clone()] {
        let data = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let precious = outside.path().join("precious");
        fs::write(&precious, &contents).unwrap();
        let target = package.place(data.path());
        fs::remove_file(&target).unwrap();
        symlink(&precious, &target).unwrap();
        let mut unfinished = target.clone().into_os_string();
        unfinished.push(".part");
        symlink(&precious, &unfinished).unwrap();
        let mut script = Script::with(&package.data);

        run_fetch(&manifest, data.path(), &mut script).unwrap();

        assert_eq!(fs::read(&precious).unwrap(), contents);
        assert!(fs::symlink_metadata(&target).unwrap().is_file());
        assert_eq!(fs::read(&target).unwrap(), package.data);
        assert_eq!(script.requests.len(), 1);
    }
}

#[cfg(unix)]
#[test]
fn fetch_refuses_a_linked_directory() {
    let package = simple();
    let manifest = manifest(std::slice::from_ref(&package));
    let data = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    fs::create_dir(data.path().join("inputs")).unwrap();
    let digest = &manifest.packages[0].sha256;
    std::os::unix::fs::symlink(outside.path(), data.path().join("inputs").join(digest)).unwrap();
    let mut script = Script::with(&package.data);

    refused(run_fetch(&manifest, data.path(), &mut script), &["link"]);

    assert!(files(outside.path()).is_empty());
}

// ----------------------------------------------------------------- build

struct Built {
    out: tempfile::TempDir,
    report: Value,
}

fn run_build(manifest: &Manifest, data: &Path, out: &Path) -> Result<()> {
    build(manifest, data, out, Limits::default(), &mut |_| {})
}

fn built(packages: &[Package]) -> Result<Built> {
    let data = tempfile::tempdir().unwrap();
    for package in packages {
        package.place(data.path());
    }
    let out = tempfile::tempdir().unwrap();
    run_build(&manifest(packages), data.path(), out.path())?;
    let report =
        serde_json::from_slice(&fs::read(out.path().join("report.json")).unwrap()).unwrap();
    Ok(Built { out, report })
}

impl Built {
    fn package(&self, id: &str) -> &Value {
        self.report["packages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|package| package["id"] == id)
            .unwrap()
    }

    /// The names that the image of `platform` gives `bytes`.
    fn names(&self, platform: &str, target: TargetContext, bytes: &[u8]) -> Vec<String> {
        let image = fs::read(self.out.path().join(format!("{platform}.fpk3"))).unwrap();
        let reader = Fpk3Reader::from_bytes(image, &OpenOptions::default()).unwrap();
        KnowledgeResolver::from_fpk3(reader)
            .identify_function_bytes(bytes, &ConsumerContext::new("c", target))
            .unwrap()
            .into_iter()
            .filter(|found| found.is_analysis_usable())
            .filter_map(|found| found.symbol_name)
            .collect()
    }
}

/// A Debian package, a Rust distribution and a Windows library.
fn mixed_packages() -> Vec<Package> {
    let same = code(9, 64);
    let libdemo = ar(&[
        (
            "one.o",
            &elf(&[("demo_one", code(1, 48))], "GCC: (Debian) 12.2.0"),
        ),
        (
            "two.o",
            &elf(
                &[("demo_two", code(2, 48)), ("twin_a", same.clone())],
                "GCC: (Debian) 12.2.0",
            ),
        ),
        ("three.o", &elf(&[("twin_b", same)], "clang version 19.1.7")),
        ("notes.txt", b"not an object\n"),
    ]);
    let debian = Package::new(
        "demo-dev-amd64",
        "demo-dev_1.2.3-1_amd64.deb",
        deb((
            "data.tar.gz",
            &gzip(&tar(&[
                Entry::File("./usr/share/doc/demo/copyright", b"License: MIT\n"),
                Entry::File("./usr/lib/x86_64-linux-gnu/libdemo.a", &libdemo),
                Entry::File("./usr/lib/x86_64-linux-gnu/ignored.a", b"never read"),
            ])),
        )),
        &["usr/lib/x86_64-linux-gnu/libdemo.a"],
    );

    let rlib = ar(&[
        (
            "lib.rmeta",
            &elf(&[], "rustc version 1.100.1 (20ddd0171 2026-11-25)"),
        ),
        (
            "std.o",
            &elf(
                &[("_RNvCs1234_3std4main", code(3, 40))],
                "rustc version 1.100.1 (20ddd0171 2026-11-25)",
            ),
        ),
    ]);
    let top = "rust-std-1.100.1-x86_64-unknown-linux-gnu";
    let lib = format!("{top}/rust-std/lib/rustlib/x86_64-unknown-linux-gnu/lib");
    let copyright = format!("{top}/COPYRIGHT");
    let rust = Package::new(
        "rust-std-1.100.1-x86_64-linux",
        "rust-std-1.100.1-x86_64-unknown-linux-gnu.tar.xz",
        xz(&tar(&[
            Entry::File(&copyright, b"MIT or Apache-2.0\n"),
            Entry::File(&format!("{lib}/libstd-0123.rlib"), &rlib),
            Entry::File(&format!("{lib}/libstd-0123.so"), b"never read"),
            Entry::File(
                &format!("{lib}/self-contained/libother.rlib"),
                b"never read",
            ),
        ])),
        &[&format!("{lib}/*.rlib")],
    )
    .set("library", "rust-std")
    .set("version", "1.100.1")
    .set("license", "MIT OR Apache-2.0")
    .set("license_source", &copyright);

    let winlib = ar(&[(
        "w.o",
        &coff(&[("win_one", code(4, 56))], "GCC: (GNU) 14.2.0"),
    )]);
    let windows = Package::new(
        "mingw-demo",
        "mingw-demo_2.0-1_all.deb",
        deb_of(&[
            Entry::File("./usr/share/doc/demo/copyright", b"License: MIT\n"),
            Entry::File("./usr/x86_64-w64-mingw32/lib/libwin.a", &winlib),
        ]),
        &["usr/x86_64-w64-mingw32/lib/*.a"],
    )
    .set("library", "mingw-demo")
    .set("version", "1:2.0-1")
    .set("platform", "windows-x86_64");
    vec![debian, rust, windows]
}

#[test]
fn build_writes_one_image_per_platform_and_a_report() {
    let built = built(&mixed_packages()).unwrap();

    assert_eq!(
        files(built.out.path()).keys().collect::<Vec<_>>(),
        ["linux-x86_64.fpk3", "report.json", "windows-x86_64.fpk3"]
    );
    let linux = |bytes: &[u8]| built.names("linux-x86_64", linux_x64_target(), bytes);
    assert_eq!(linux(&code(1, 48)), ["demo_one"]);
    assert_eq!(linux(&code(3, 40)), ["_RNvCs1234_3std4main"]);
    assert!(linux(&code(9, 64)).is_empty(), "two names, so none");
    assert_eq!(
        built.names("windows-x86_64", windows_x64_target(), &code(4, 56)),
        ["win_one"]
    );

    let demo = built.package("demo-dev-amd64");
    let counts = |package: &Value| {
        [
            "archives",
            "objects",
            "functions",
            "identifiable",
            "named",
            "confusable",
        ]
        .map(|key| package[key].as_u64().unwrap())
    };
    assert_eq!(counts(demo), [1, 3, 4, 4, 2, 2]);
    assert_eq!(demo["skipped"], json!({"not_elf": 1}));
    assert_eq!(
        demo["compilers"],
        json!([
            {"text": "GCC: (Debian) 12.2.0", "objects": 2},
            {"text": "clang version 19.1.7", "objects": 1},
        ])
    );
    assert_eq!(demo["license"], "MIT");
    assert_eq!(demo["license_read"], true);
    assert_eq!(demo["license_sha256"], sha256_hex(b"License: MIT\n"));
    assert_eq!(demo["redistribution"], "unconfirmed");
    assert_eq!(
        demo["inputs"][0]["member"],
        "usr/lib/x86_64-linux-gnu/libdemo.a"
    );

    let rust = built.package("rust-std-1.100.1-x86_64-linux");
    assert_eq!(counts(rust), [1, 2, 1, 1, 1, 0]);
    assert_eq!(
        rust["compilers"],
        json!([{"text": "rustc version 1.100.1 (20ddd0171 2026-11-25)", "objects": 2}])
    );

    let windows = built.package("mingw-demo");
    assert_eq!(counts(windows), [1, 1, 1, 1, 1, 0]);
    assert_eq!(windows["version"], "1:2.0-1");
    assert_eq!(
        windows["compilers"],
        json!([{"text": "GCC: (GNU) 14.2.0", "objects": 1}])
    );

    let images = built.report["images"].as_array().unwrap();
    assert_eq!(images.len(), 2);
    for image in images {
        let name = image["file"].as_str().unwrap();
        let bytes = fs::read(built.out.path().join(name)).unwrap();
        assert_eq!(image["sha256"], sha256_hex(&bytes));
        assert_eq!(image["bytes"], bytes.len());
        assert_eq!(image["redistribution"], "unconfirmed");
    }
    assert_eq!(images[0]["platform"], "linux-x86_64");
    assert_eq!(
        images[0]["packages"],
        json!(["demo-dev-amd64", "rust-std-1.100.1-x86_64-linux"])
    );
    assert_eq!(images[0]["functions"], 5);
    assert_eq!(images[0]["named"], 3);
}

#[test]
fn two_builds_are_byte_identical() {
    let packages = mixed_packages();
    let first = built(&packages).unwrap();
    // Neither the data directory nor the order of the manifest shows.
    let reversed: Vec<Package> = packages.into_iter().rev().collect();
    let second = built(&reversed).unwrap();

    let mut one = files(first.out.path());
    let mut other = files(second.out.path());
    // The report names the manifest that it was built from.
    let manifest_digest = |files: &mut BTreeMap<String, Vec<u8>>| {
        let mut report: Value = serde_json::from_slice(&files["report.json"]).unwrap();
        let digest = report["manifest_sha256"].take();
        files.insert("report.json".into(), serde_json::to_vec(&report).unwrap());
        digest
    };
    assert_ne!(manifest_digest(&mut one), manifest_digest(&mut other));
    assert_eq!(one, other);

    let packages = mixed_packages();
    assert_eq!(
        files(built(&packages).unwrap().out.path()),
        files(built(&packages).unwrap().out.path())
    );
}

#[test]
fn what_a_pattern_matches_that_is_no_library_is_skipped_with_its_reason() {
    let package = Package::new(
        "demo-dev-amd64",
        "demo.deb",
        deb_of(&[
            Entry::File("./usr/share/doc/demo/copyright", b"License: MIT\n"),
            Entry::File("./usr/lib/a/libempty.a", b"!<arch>\n"),
            Entry::File("./usr/lib/a/libmissing.a", b"!<arch>\n"),
            Entry::File(
                "./usr/lib/a/libscript.a",
                b"/* GNU ld script */\nGROUP ( x )\n",
            ),
            Entry::Link("./usr/lib/a/liblink.a", "libdemo.a"),
            Entry::File(
                "./usr/lib/a/libdemo.a",
                &ar(&[("one.o", &elf(&[("demo_one", code(1, 48))], "c"))]),
            ),
            Entry::File(
                "./usr/lib/a/libcopy.a",
                &ar(&[("one.o", &elf(&[("demo_one", code(1, 48))], "c"))]),
            ),
        ]),
        &["usr/lib/a/*.a"],
    );

    let built = built(std::slice::from_ref(&package)).unwrap();

    let demo = built.package("demo-dev-amd64");
    assert_eq!(
        demo["skipped"],
        json!({
            "duplicate_of_another_input": 1,
            "empty_archive": 2,
            "link": 1,
            "not_a_library": 1,
        })
    );
    assert_eq!(demo["archives"], 1);

    let mut exact = package.clone();
    exact
        .fields
        .insert("members", "[\"usr/lib/a/liblink.a\"]".to_owned());
    refused(
        self::built(std::slice::from_ref(&exact)).map(|built| built.report),
        &["demo-dev-amd64", "usr/lib/a/liblink.a", "link"],
    );
}

#[test]
fn a_member_that_matches_nothing_is_refused() {
    for member in ["usr/lib/x86_64-linux-gnu/libnone.a", "usr/lib/none/*.a"] {
        let mut package = simple();
        package.fields.insert("members", format!("{:?}", [member]));
        refused(
            built(std::slice::from_ref(&package)).map(|built| built.report),
            &["demo-dev-amd64", member],
        );
    }
}

#[test]
fn a_licence_of_another_package_is_read_from_that_package() {
    // Debian links the documentation of some packages to a shared one.
    let linked = Package::new(
        "demo-dev-amd64",
        "demo.deb",
        deb_of(&[
            Entry::Link("./usr/share/doc/demo-dev", "demo-base"),
            Entry::File(
                "./usr/lib/a/libdemo.a",
                &ar(&[("one.o", &elf(&[("demo_one", code(1, 48))], "c"))]),
            ),
        ]),
        &["usr/lib/a/libdemo.a"],
    )
    .set("license_source", "usr/share/doc/demo-base/copyright");
    let base = Package::new(
        "demo-base-amd64",
        "demo-base.deb",
        deb_of(&[Entry::File(
            "./usr/share/doc/demo-base/copyright",
            b"License: MIT\n",
        )]),
        &[],
    )
    .set("license_source", "usr/share/doc/demo-base/copyright");

    let built = built(&[linked.clone(), base.clone()]).unwrap();

    let demo = built.package("demo-dev-amd64");
    assert_eq!(demo["license_read"], true);
    assert_eq!(demo["license_package"], "demo-base-amd64");
    assert_eq!(demo["license_sha256"], sha256_hex(b"License: MIT\n"));
    assert_eq!(built.package("demo-base-amd64")["archives"], 0);

    // Without the package that holds it, the text is not read, and the report
    // says so.
    let alone = self::built(std::slice::from_ref(&linked)).unwrap();
    let demo = alone.package("demo-dev-amd64");
    assert_eq!(demo["license_read"], false);
    assert_eq!(demo["license_sha256"], Value::Null);
    assert_eq!(demo["license_package"], Value::Null);
    assert_eq!(demo["license_member"], "usr/share/doc/demo-base/copyright");
    // And a package that does not link there may not borrow it.
    let unlinked = simple().set("license_source", "usr/share/doc/demo-base/copyright");
    refused(
        self::built(&[unlinked, base]).map(|built| built.report),
        &["demo-dev-amd64", "usr/share/doc/demo-base/copyright"],
    );
}

/// Two releases of a compiler link to a directory of the same name, and so do
/// its packages for two architectures. A package borrows the text of the one
/// that has its version and platform, and of no other.
#[test]
fn a_licence_is_borrowed_from_the_package_of_the_same_release() {
    let linked = |id: &str, version: &str, platform: &str| {
        Package::new(
            id,
            &format!("{id}.deb"),
            deb_of(&[
                Entry::Link("./usr/share/doc/demo-dev", "demo-base"),
                Entry::File("./usr/share/demo/name", id.as_bytes()),
            ]),
            &[],
        )
        .set("version", version)
        .set("platform", platform)
        .set("license_source", "usr/share/doc/demo-base/copyright")
    };
    let text = |id: &str| format!("License: MIT\nFor: {id}\n");
    let base = |id: &str, version: &str, platform: &str| {
        Package::new(
            id,
            &format!("{id}.deb"),
            deb_of(&[Entry::File(
                "./usr/share/doc/demo-base/copyright",
                text(id).as_bytes(),
            )]),
            &[],
        )
        .set("version", version)
        .set("platform", platform)
        .set("license_source", "usr/share/doc/demo-base/copyright")
    };
    // The ids sort the wrong text first.
    let packages = [
        base("demo-base-a", "2-1", "linux-x86_64"),
        base("demo-base-b", "1-1", "linux-aarch64"),
        base("demo-base-c", "1-1", "linux-x86_64"),
        linked("demo-dev-old-x86", "1-1", "linux-x86_64"),
        linked("demo-dev-old-arm", "1-1", "linux-aarch64"),
        linked("demo-dev-new-x86", "2-1", "linux-x86_64"),
        // No package of its version and platform is listed.
        linked("demo-dev-new-arm", "2-1", "linux-aarch64"),
    ];

    let built = built(&packages).unwrap();

    for (borrower, lender) in [
        ("demo-dev-old-x86", "demo-base-c"),
        ("demo-dev-old-arm", "demo-base-b"),
        ("demo-dev-new-x86", "demo-base-a"),
    ] {
        let demo = built.package(borrower);
        assert_eq!(demo["license_package"], lender, "{borrower}");
        assert_eq!(
            demo["license_sha256"],
            sha256_hex(text(lender).as_bytes()),
            "{borrower}"
        );
    }
    let demo = built.package("demo-dev-new-arm");
    assert_eq!(demo["license_read"], false);
    assert_eq!(demo["license_package"], Value::Null);
}

#[test]
fn an_archive_that_leaves_its_directory_is_refused() {
    let package = Package::new(
        "demo-dev-amd64",
        "demo.deb",
        deb_of(&[
            Entry::File("./usr/share/doc/demo/copyright", b"License: MIT\n"),
            Entry::Unsafe("./usr/lib/../../etc/demo", b"x"),
        ]),
        &[],
    );
    refused(
        built(std::slice::from_ref(&package)).map(|built| built.report),
        &["demo-dev-amd64", "unsafe archive member"],
    );
}

#[test]
fn broken_and_unsupported_packages_are_refused() {
    for (data, expected) in [
        (b"not an archive".to_vec(), "not a .deb"),
        (ar_with(&[("debian-binary", b"2.0\n")], ""), "data.tar"),
        (deb(("data.tar.zst", b"x")), "data.tar.zst"),
        (deb(("data.tar.xz", b"not xz")), "broken"),
    ] {
        let package = Package::new("demo-dev-amd64", "demo.deb", data, &[]);
        refused(
            built(std::slice::from_ref(&package)).map(|built| built.report),
            &["demo-dev-amd64", expected],
        );
    }
}

#[test]
fn what_an_archive_expands_to_is_bounded() {
    let package = simple();
    let data = tempfile::tempdir().unwrap();
    package.place(data.path());
    let out = tempfile::tempdir().unwrap();
    for limits in [
        Limits {
            bytes: 1024,
            members: 100,
        },
        Limits {
            bytes: 1 << 20,
            members: 1,
        },
    ] {
        refused(
            build(
                &manifest(std::slice::from_ref(&package)),
                data.path(),
                out.path(),
                limits,
                &mut |_| {},
            ),
            &["demo-dev-amd64", "archive"],
        );
    }
}

#[test]
fn only_the_pinned_bytes_are_built() {
    let package = simple();
    let data = tempfile::tempdir().unwrap();
    let out = tempfile::tempdir().unwrap();
    let manifest = manifest(std::slice::from_ref(&package));

    refused(
        run_build(&manifest, data.path(), out.path()),
        &["demo-dev-amd64", "collect fetch"],
    );

    let file = package.place(data.path());
    let mut altered = package.data.clone();
    *altered.last_mut().unwrap() ^= 1;
    fs::write(&file, altered).unwrap();
    refused(
        run_build(&manifest, data.path(), out.path()),
        &["demo-dev-amd64", "sha256"],
    );
    assert!(files(out.path()).is_empty());
}

#[test]
fn a_library_of_another_platform_is_refused() {
    let package = Package::new(
        "demo-dev-amd64",
        "demo.deb",
        deb_of(&[
            Entry::File("./usr/share/doc/demo/copyright", b"License: MIT\n"),
            Entry::File(
                "./usr/lib/a/libarm.a",
                &ar(&[(
                    "a.o",
                    &object(
                        BinaryFormat::Elf,
                        Architecture::Aarch64,
                        &[("arm_one", code(5, 48))],
                        "c",
                    ),
                )]),
            ),
        ]),
        &["usr/lib/a/libarm.a"],
    );
    refused(
        built(std::slice::from_ref(&package)).map(|built| built.report),
        &["demo-dev-amd64", "usr/lib/a/libarm.a", "aarch64"],
    );
}
