//! Synthetic ELF64 objects, source archives and a toolchain that runs nothing.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use fission_data::container::{Invocation, Toolchain};
use fission_data::error::{Error, Result};
use fission_data::fpk::sha256_hex;
use fission_data::value::Value;

/// The image of the [`Fake`] toolchain.
pub const IMAGE: &str = "example.invalid/gcc@sha256:\
                         0000000000000000000000000000000000000000000000000000000000000000";

const SHT_PROGBITS: u32 = 1;
const SHT_SYMTAB: u32 = 2;
const SHT_STRTAB: u32 = 3;
const SHT_RELA: u32 = 4;

/// `(name, type, binding, section index, value, size)`.
pub type Sym<'a> = (&'a str, u8, u8, u16, u64, u64);
/// `(offset, type, symbol name, addend)`.
pub type Rela<'a> = (u64, u32, &'a str, i64);

/// A relocatable object as the extractor's cases need it. With a
/// `.text` section it is section 1.
pub struct Elf<'a> {
    pub text: &'a [u8],
    pub symbols: &'a [Sym<'a>],
    pub relocations: &'a [Rela<'a>],
    pub machine: u16,
    pub symtab: bool,
    pub text_section: bool,
    pub class: u8,
    pub data: u8,
    /// The contents of a `.comment` section; none is written without them.
    pub comment: &'a [u8],
    /// Whether a `.debug_line` section is written.
    pub debug_line: bool,
}

impl Default for Elf<'_> {
    fn default() -> Self {
        Self {
            text: b"",
            symbols: &[],
            relocations: &[],
            machine: 62,
            symtab: true,
            text_section: true,
            class: 2,
            data: 1,
            comment: b"",
            debug_line: false,
        }
    }
}

fn pad(body: &mut Vec<u8>, alignment: usize) {
    while body.len() % alignment != 0 {
        body.push(0);
    }
}

fn add_string(table: &mut Vec<u8>, text: &str) -> u32 {
    let offset = u32::try_from(table.len()).unwrap();
    table.extend(text.as_bytes());
    table.push(0);
    offset
}

impl Elf<'_> {
    pub fn build(&self) -> Vec<u8> {
        let relocations = if self.symtab { self.relocations } else { &[] };
        let mut names = vec![".text", ".strtab", ".symtab", ".shstrtab"];
        if !relocations.is_empty() {
            names.insert(3, ".rela.text");
        }
        names.retain(|name| {
            (self.symtab || *name != ".symtab") && (self.text_section || *name != ".text")
        });
        if !self.comment.is_empty() {
            names.push(".comment");
        }
        if self.debug_line {
            names.push(".debug_line");
        }
        let index_of: HashMap<&str, u32> = names.iter().copied().zip(1..).collect();

        let mut strtab = vec![0];
        let mut name_offsets: HashMap<&str, u32> = HashMap::new();
        for (name, ..) in self.symbols {
            name_offsets
                .entry(name)
                .or_insert_with(|| add_string(&mut strtab, name));
        }
        let symbol_indices: HashMap<&str, u64> = self
            .symbols
            .iter()
            .map(|symbol| symbol.0)
            .zip(1..)
            .collect();
        let mut symtab = vec![0; 24];
        for &(name, kind, binding, section, value, size) in self.symbols {
            symtab.extend(name_offsets[name].to_le_bytes());
            symtab.extend([(binding << 4) | kind, 0]);
            symtab.extend(section.to_le_bytes());
            symtab.extend(value.to_le_bytes());
            symtab.extend(size.to_le_bytes());
        }
        let mut rela = Vec::new();
        for &(offset, kind, symbol, addend) in relocations {
            rela.extend(offset.to_le_bytes());
            rela.extend(((symbol_indices[symbol] << 32) | u64::from(kind)).to_le_bytes());
            rela.extend(addend.to_le_bytes());
        }

        let mut shstrtab = vec![0];
        let section_names: HashMap<&str, u32> = names
            .iter()
            .map(|name| (*name, add_string(&mut shstrtab, name)))
            .collect();

        let mut body = vec![0; 64];
        body[..4].copy_from_slice(b"\x7fELF");
        body[4] = self.class;
        body[5] = self.data;
        body[6] = 1;

        // name, type, flags, offset, size, link, info, alignment, entry size
        let mut headers = vec![[0_u64; 9]];
        for &name in &names {
            let (content, kind, flags, alignment): (&[u8], u32, u64, usize) = match name {
                ".text" => (self.text, SHT_PROGBITS, 0x6, 16),
                ".strtab" if self.symtab => (&strtab, SHT_STRTAB, 0, 1),
                ".symtab" => (&symtab, SHT_SYMTAB, 0, 8),
                ".rela.text" => (&rela, SHT_RELA, 0x40, 8),
                ".shstrtab" => (&shstrtab, SHT_STRTAB, 0, 1),
                ".comment" => (self.comment, SHT_PROGBITS, 0, 1),
                ".debug_line" => (&[0], SHT_PROGBITS, 0, 1),
                _ => (b"", SHT_STRTAB, 0, 1),
            };
            pad(&mut body, alignment);
            let (link, info, entry) = match name {
                ".symtab" => (index_of[".strtab"], 1, 24),
                ".rela.text" => (
                    index_of[".symtab"],
                    index_of.get(".text").copied().unwrap_or(0),
                    24,
                ),
                _ => (0, 0, 0),
            };
            headers.push([
                u64::from(section_names[name]),
                u64::from(kind),
                flags,
                body.len() as u64,
                content.len() as u64,
                u64::from(link),
                u64::from(info),
                alignment as u64,
                entry,
            ]);
            body.extend(content);
        }
        pad(&mut body, 8);
        let table = body.len() as u64;
        for [name, kind, flags, offset, size, link, info, alignment, entry] in &headers {
            body.extend((*name as u32).to_le_bytes());
            body.extend((*kind as u32).to_le_bytes());
            body.extend(flags.to_le_bytes());
            body.extend(0_u64.to_le_bytes()); // address
            body.extend(offset.to_le_bytes());
            body.extend(size.to_le_bytes());
            body.extend((*link as u32).to_le_bytes());
            body.extend((*info as u32).to_le_bytes());
            body.extend(alignment.to_le_bytes());
            body.extend(entry.to_le_bytes());
        }

        body[16..18].copy_from_slice(&1_u16.to_le_bytes()); // ET_REL
        body[18..20].copy_from_slice(&self.machine.to_le_bytes());
        body[20..24].copy_from_slice(&1_u32.to_le_bytes());
        body[40..48].copy_from_slice(&table.to_le_bytes());
        body[52..54].copy_from_slice(&64_u16.to_le_bytes());
        body[58..60].copy_from_slice(&64_u16.to_le_bytes());
        body[60..62].copy_from_slice(&(headers.len() as u16).to_le_bytes());
        body[62..64].copy_from_slice(&(index_of[".shstrtab"] as u16).to_le_bytes());
        body
    }
}

/// A symbol of [`Sections`], by the name of its section; `""` is undefined.
pub struct NamedSym<'a> {
    pub name: &'a str,
    pub kind: u8,
    pub binding: u8,
    pub section: &'a str,
    pub value: u64,
    pub size: u64,
}

/// A section of [`Sections`] with its relocations.
pub struct SectionSpec<'a> {
    pub name: &'a str,
    pub kind: u32,
    pub flags: u64,
    pub data: &'a [u8],
    pub relocations: &'a [Rela<'a>],
}

/// A relocatable ELF64 object with arbitrary sections, for the cases that
/// need more than one executable section or non-executable sections.
pub struct Sections<'a> {
    pub sections: &'a [SectionSpec<'a>],
    pub symbols: &'a [NamedSym<'a>],
}

impl Sections<'_> {
    pub fn build(&self) -> Vec<u8> {
        let mut names: Vec<String> = self
            .sections
            .iter()
            .map(|section| section.name.to_owned())
            .collect();
        for name in [".strtab", ".symtab", ".shstrtab"] {
            names.push(name.to_owned());
        }
        let section_index: HashMap<&str, u32> = self
            .sections
            .iter()
            .map(|section| section.name)
            .zip(1..)
            .collect();
        for section in self.sections {
            if !section.relocations.is_empty() {
                names.push(format!(".rela{}", section.name));
            }
        }
        let index_of: HashMap<&str, u32> = names
            .iter()
            .enumerate()
            .map(|(index, name)| (name.as_str(), index as u32 + 1))
            .collect();

        let mut strtab = vec![0];
        let mut name_offsets: HashMap<&str, u32> = HashMap::new();
        for symbol in self.symbols {
            name_offsets
                .entry(symbol.name)
                .or_insert_with(|| add_string(&mut strtab, symbol.name));
        }
        let symbol_indices: HashMap<&str, u64> = self
            .symbols
            .iter()
            .map(|symbol| symbol.name)
            .zip(1..)
            .collect();
        let mut symtab = vec![0; 24];
        for symbol in self.symbols {
            let section = if symbol.section.is_empty() {
                0
            } else {
                u16::try_from(section_index[symbol.section]).unwrap()
            };
            symtab.extend(name_offsets[symbol.name].to_le_bytes());
            symtab.extend([(symbol.binding << 4) | symbol.kind, 0]);
            symtab.extend(section.to_le_bytes());
            symtab.extend(symbol.value.to_le_bytes());
            symtab.extend(symbol.size.to_le_bytes());
        }
        let mut rela: HashMap<&str, Vec<u8>> = HashMap::new();
        for section in self.sections {
            if section.relocations.is_empty() {
                continue;
            }
            let mut bytes = Vec::new();
            for &(offset, kind, symbol, addend) in section.relocations {
                bytes.extend(offset.to_le_bytes());
                bytes.extend(((symbol_indices[symbol] << 32) | u64::from(kind)).to_le_bytes());
                bytes.extend(addend.to_le_bytes());
            }
            rela.insert(section.name, bytes);
        }

        let mut shstrtab = vec![0];
        let section_names: HashMap<&str, u32> = names
            .iter()
            .map(|name| (name.as_str(), add_string(&mut shstrtab, name)))
            .collect();

        let mut body = vec![0; 64];
        body[..4].copy_from_slice(b"\x7fELF");
        body[4] = 2;
        body[5] = 1;
        body[6] = 1;

        let mut headers = vec![[0_u64; 9]];
        let emit = |body: &mut Vec<u8>,
                    headers: &mut Vec<[u64; 9]>,
                    name: &str,
                    kind: u32,
                    flags: u64,
                    content: &[u8],
                    link: u64,
                    info: u64,
                    entry: u64| {
            let alignment = if entry == 0 { 1 } else { 8 };
            pad(body, alignment);
            headers.push([
                u64::from(section_names[name]),
                u64::from(kind),
                flags,
                body.len() as u64,
                content.len() as u64,
                link,
                info,
                alignment as u64,
                entry,
            ]);
            if kind != 8 {
                body.extend(content);
            }
        };
        for section in self.sections {
            emit(
                &mut body,
                &mut headers,
                section.name,
                section.kind,
                section.flags,
                section.data,
                0,
                0,
                0,
            );
        }
        let symtab_index = u64::from(index_of[".symtab"]);
        let strtab_index = u64::from(index_of[".strtab"]);
        emit(
            &mut body,
            &mut headers,
            ".strtab",
            SHT_STRTAB,
            0,
            &strtab,
            0,
            0,
            0,
        );
        emit(
            &mut body,
            &mut headers,
            ".symtab",
            SHT_SYMTAB,
            0,
            &symtab,
            strtab_index,
            1,
            24,
        );
        emit(
            &mut body,
            &mut headers,
            ".shstrtab",
            SHT_STRTAB,
            0,
            &shstrtab,
            0,
            0,
            0,
        );
        for section in self.sections {
            if let Some(bytes) = rela.get(section.name) {
                let name = format!(".rela{}", section.name);
                emit(
                    &mut body,
                    &mut headers,
                    &name,
                    SHT_RELA,
                    0x40,
                    bytes,
                    symtab_index,
                    u64::from(section_index[section.name]),
                    24,
                );
            }
        }
        pad(&mut body, 8);
        let table = body.len() as u64;
        for [name, kind, flags, offset, size, link, info, alignment, entry] in &headers {
            body.extend((*name as u32).to_le_bytes());
            body.extend((*kind as u32).to_le_bytes());
            body.extend(flags.to_le_bytes());
            body.extend(0_u64.to_le_bytes());
            body.extend(offset.to_le_bytes());
            body.extend(size.to_le_bytes());
            body.extend((*link as u32).to_le_bytes());
            body.extend((*info as u32).to_le_bytes());
            body.extend(alignment.to_le_bytes());
            body.extend(entry.to_le_bytes());
        }

        body[16..18].copy_from_slice(&1_u16.to_le_bytes());
        body[18..20].copy_from_slice(&62_u16.to_le_bytes());
        body[20..24].copy_from_slice(&1_u32.to_le_bytes());
        body[40..48].copy_from_slice(&table.to_le_bytes());
        body[52..54].copy_from_slice(&64_u16.to_le_bytes());
        body[58..60].copy_from_slice(&64_u16.to_le_bytes());
        body[60..62].copy_from_slice(&(headers.len() as u16).to_le_bytes());
        body[62..64].copy_from_slice(&(index_of[".shstrtab"] as u16).to_le_bytes());
        body
    }
}

/// A GNU `ar` archive of `members`, with a long-name table when a member name
/// needs one. Member names need not be unique.
pub fn library_of(members: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut long = Vec::new();
    let mut fields = Vec::new();
    for (name, _) in members {
        let field = if name.len() <= 15 && !name.contains('/') {
            format!("{name}/")
        } else {
            let offset = long.len();
            long.extend(name.as_bytes());
            long.push(b'/');
            long.push(b'\n');
            format!("/{offset}")
        };
        fields.push(field);
    }
    let push = |out: &mut Vec<u8>, field: &str, data: &[u8]| {
        let header = format!(
            "{field:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            0,
            0,
            0,
            644,
            data.len()
        );
        assert_eq!(header.len(), 60);
        out.extend(header.as_bytes());
        out.extend(data);
        if data.len() % 2 == 1 {
            out.push(b'\n');
        }
    };
    let mut out = b"!<arch>\n".to_vec();
    if !long.is_empty() {
        push(&mut out, "//", &long);
    }
    for ((_, data), field) in members.iter().zip(fields) {
        push(&mut out, &field, data);
    }
    out
}

/// One entry of a source archive.
pub enum Entry<'a> {
    Directory(&'a str),
    File(&'a str, &'a [u8]),
    Symlink(&'a str, &'a str),
    HardLink(&'a str, &'a str),
}

/// A gzip-compressed tar archive with the names exactly as given, which the
/// `tar` crate would otherwise refuse when they are unsafe.
pub fn archive(entries: &[Entry<'_>]) -> Vec<u8> {
    let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut builder = tar::Builder::new(encoder);
    for entry in entries {
        let (kind, name, content, target): (_, _, &[u8], _) = match *entry {
            Entry::Directory(name) => (tar::EntryType::Directory, name, b"", ""),
            Entry::File(name, content) => (tar::EntryType::Regular, name, content, ""),
            Entry::Symlink(name, target) => (tar::EntryType::Symlink, name, b"", target),
            Entry::HardLink(name, target) => (tar::EntryType::Link, name, b"", target),
        };
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(kind);
        header.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
        header.as_old_mut().linkname[..target.len()].copy_from_slice(target.as_bytes());
        header.set_mode(0o755);
        header.set_size(content.len() as u64);
        header.set_cksum();
        builder.append(&header, content).unwrap();
    }
    let mut data = builder.into_inner().unwrap().finish().unwrap();
    data.flush().unwrap();
    data
}

/// The source record of `catalog/sources.toml` that pins `data`.
pub fn source(data: &[u8]) -> Value {
    Value::table([
        ("id", Value::str("pkg-1.0")),
        (
            "archive_url",
            Value::str("https://example.invalid/releases/pkg-1.0.tar.gz"),
        ),
        ("archive_sha256", Value::Str(sha256_hex(data))),
        ("archive_bytes", Value::Int(data.len() as i128)),
        ("archive_root", Value::str("pkg-1.0")),
    ])
}

/// A static library as GNU `ar` writes it: a symbol table, the names that do
/// not fit a header, and the members.
pub fn library_of(members: &[(String, Vec<u8>)]) -> Vec<u8> {
    fn member(library: &mut Vec<u8>, field: &str, data: &[u8]) {
        let header = format!(
            "{field:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            0,
            0,
            0,
            644,
            data.len()
        );
        assert_eq!(header.len(), 60);
        library.extend(header.as_bytes());
        library.extend(data);
        if data.len() % 2 == 1 {
            library.push(b'\n');
        }
    }
    let mut long_names = String::new();
    let fields: Vec<String> = members
        .iter()
        .map(|(name, _)| {
            if name.len() < 16 && !name.contains('/') {
                format!("{name}/")
            } else {
                let field = format!("/{}", long_names.len());
                long_names.push_str(name);
                long_names.push_str("/\n");
                field
            }
        })
        .collect();
    let mut library = b"!<arch>\n".to_vec();
    member(&mut library, "/", &[0; 4]);
    if !long_names.is_empty() {
        member(&mut library, "//", long_names.as_bytes());
    }
    for (field, (_, data)) in fields.iter().zip(members) {
        member(&mut library, field, data);
    }
    library
}

/// A build of that source as the matrix describes one.
pub fn spec() -> Value {
    Value::table([
        (
            "id",
            Value::str("functions/pkg/1.0/linux-x86_64-gcc-13.3.0/O2"),
        ),
        ("source", Value::str("pkg-1.0")),
        ("library", Value::str("pkg")),
        ("library_version", Value::str("1.0")),
        ("platform", Value::str("linux-x86_64")),
        ("compiler", Value::str("gcc")),
        ("compiler_version", Value::str("13.3.0")),
        ("optimization", Value::str("O2")),
        ("flags", list(&["-g", "-O2", "-fno-ident"])),
        ("language", Value::str("c")),
        ("toolchain", Value::str("gcc-13.3.0")),
        ("toolchain_image", Value::str(IMAGE)),
        ("toolchain_platform", Value::str("linux/amd64")),
        ("archive_toolchain", Value::Bool(false)),
        ("configure", list(&["./configure", "--static"])),
        (
            "make",
            list(&["make", "-j1", "libz.a", "CFLAGS=-g -O2 -fno-ident"]),
        ),
        ("archive", Value::str("libz.a")),
        ("unpack_exclude", list(&[])),
        (
            "target",
            Value::table([
                ("architecture", Value::str("x86_64")),
                ("os", Value::str("linux")),
                ("abi", Value::str("sysv")),
                ("endianness", Value::str("little")),
                ("pointer_bits", Value::Int(64)),
            ]),
        ),
    ])
}

/// A list of strings.
pub fn list(items: &[&str]) -> Value {
    Value::List(items.iter().copied().map(Value::str).collect())
}

/// A directory of inputs holding the archive of [`source`].
pub fn inputs(data: &[u8]) -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    fs::write(directory.path().join("pkg-1.0.tar.gz"), data).unwrap();
    directory
}

/// One command that was run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    pub cwd: String,
    pub command: Vec<String>,
    pub env: Vec<(String, String)>,
}

/// A toolchain that records its commands and imitates their effects in the
/// mounted build directory.
pub struct Fake {
    /// The image it says it runs.
    pub image: String,
    /// The members of the library with their contents.
    pub objects: Vec<(String, Vec<u8>)>,
    /// Where `make` leaves the library, relative to the source tree.
    pub archive: String,
    /// What the library holds instead of `objects`.
    pub library: Option<Vec<u8>>,
    /// What `ar t` answers instead of the names of `objects`.
    pub listing: Option<String>,
    /// Symbolic links `(name, target)` that unpacking leaves in the tree.
    pub unpacked_links: Vec<(String, String)>,
    /// Symbolic links `(name, target)` that `make` leaves in the tree.
    pub built_links: Vec<(String, String)>,
    pub version_line: String,
    /// The program that fails, if one does.
    pub failing: Option<String>,
    /// Outputs of `addr2line` by object name.
    pub lines: HashMap<String, String>,
    /// Outputs of `readelf --debug-dump=<kind>` by object name and kind.
    pub dumps: HashMap<(String, &'static str), String>,
    /// Empty files that unpacking the archive leaves in the source tree.
    pub files: Vec<String>,
    pub calls: RefCell<Vec<Call>>,
    build_directory: RefCell<Option<PathBuf>>,
}

impl Fake {
    pub fn new(objects: &[(&str, Vec<u8>)]) -> Self {
        Self {
            image: IMAGE.to_owned(),
            objects: objects
                .iter()
                .map(|(name, data)| ((*name).to_owned(), data.clone()))
                .collect(),
            archive: "libz.a".to_owned(),
            library: None,
            listing: None,
            unpacked_links: Vec::new(),
            built_links: Vec::new(),
            version_line: "gcc (GCC) 13.3.0".to_owned(),
            failing: None,
            lines: HashMap::new(),
            dumps: HashMap::new(),
            files: Vec::new(),
            calls: RefCell::default(),
            build_directory: RefCell::default(),
        }
    }

    pub fn programs(&self) -> Vec<String> {
        self.calls
            .borrow()
            .iter()
            .map(|call| call.command[0].clone())
            .collect()
    }

    fn link(&self, links: &[(String, String)]) {
        for (name, target) in links {
            std::os::unix::fs::symlink(target, self.source_directory().join(name)).unwrap();
        }
    }

    fn source_directory(&self) -> PathBuf {
        let build = self.build_directory.borrow();
        build.as_ref().expect("unpacked first").join("pkg-1.0")
    }
}

impl Toolchain for Fake {
    fn image(&self) -> &str {
        &self.image
    }

    fn platform(&self) -> &str {
        "linux/amd64"
    }

    fn run(&self, invocation: &Invocation<'_>) -> Result<String> {
        let command: Vec<String> = invocation.command.iter().map(|&a| a.to_owned()).collect();
        self.calls.borrow_mut().push(Call {
            cwd: invocation.cwd.to_owned(),
            command: command.clone(),
            env: invocation
                .env
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect(),
        });
        if matches!(command[0].as_str(), "addr2line" | "readelf") {
            // Extraction only reads the source tree.
            let [tree] = invocation.mounts else {
                panic!("one mount for addr2line: {:?}", invocation.mounts);
            };
            assert_eq!(tree.container, "/tmp/functiondb-build/pkg-1.0");
            assert!(tree.read_only);
            assert!(tree.host.is_dir());
        } else {
            let build = invocation
                .mounts
                .iter()
                .find(|mount| mount.container == "/tmp/functiondb-build")
                .expect("the build directory is mounted");
            *self.build_directory.borrow_mut() = Some(build.host.to_path_buf());
        }
        if self.failing.as_deref() == Some(command[0].as_str()) {
            return Err(Error::value(format!("{} failed", command[0])));
        }
        Ok(match command[0].as_str() {
            "tar" => {
                fs::create_dir_all(self.source_directory()).unwrap();
                for name in &self.files {
                    fs::write(self.source_directory().join(name), b"").unwrap();
                }
                self.link(&self.unpacked_links);
                String::new()
            }
            "gcc" => format!("{}\nCopyright (C) 2023\n", self.version_line),
            "./configure" => String::new(),
            "make" => {
                let library = self.source_directory().join(&self.archive);
                fs::create_dir_all(library.parent().unwrap()).unwrap();
                let content = self.library.clone();
                let content = content.unwrap_or_else(|| library_of(&self.objects));
                fs::write(library, content).unwrap();
                self.link(&self.built_links);
                String::new()
            }
            "ar" => self.listing.clone().unwrap_or_else(|| {
                self.objects
                    .iter()
                    .map(|(name, _)| format!("{name}\n"))
                    .collect()
            }),
            "readelf" => {
                let object = Path::new(&command[2])
                    .file_name()
                    .unwrap()
                    .to_str()
                    .unwrap();
                let kind = command[1].strip_prefix("--debug-dump=").unwrap();
                let found = self
                    .dumps
                    .iter()
                    .find(|((name, wanted), _)| name == object && *wanted == kind);
                found.expect("a dump for the object").1.clone()
            }
            "addr2line" => {
                let object = Path::new(&command[3])
                    .file_name()
                    .unwrap()
                    .to_str()
                    .unwrap();
                self.lines[object].clone()
            }
            other => panic!("unexpected command {other}"),
        })
    }
}
