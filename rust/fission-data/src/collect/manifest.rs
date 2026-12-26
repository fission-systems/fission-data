//! The manifest of a collection: one `[[package]]` per downloaded file. Every
//! key is known and checked, so that a misspelled one is not ignored.

use std::collections::BTreeMap;
use std::path::Path;

use fission_kb::identity::is_id_segment;
use fission_kb::names::{linux_aarch64_target, linux_x64_target, windows_x64_target};
use fission_kb::target::TargetContext;

use crate::error::{Error, Result};
use crate::fpk::sha256_hex;
use crate::text::{decode, parse_toml, read_bytes};
use crate::value::{Map, Value};

/// The keys of a package, all required.
const KEYS: [&str; 12] = [
    "id",
    "source",
    "url",
    "sha256",
    "size",
    "library",
    "version",
    "platform",
    "license",
    "license_source",
    "redistribution",
    "members",
];
/// The largest file that a package may be.
const MAX_SIZE: u64 = 4 << 30;

/// Where a package comes from, which fixes where it may be downloaded and how
/// it is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// A `.deb` of a timestamped Debian snapshot.
    Debian,
    /// An archive of a dated Rust distribution.
    RustDist,
}

impl Source {
    pub fn name(self) -> &'static str {
        match self {
            Self::Debian => "debian",
            Self::RustDist => "rust-dist",
        }
    }

    /// Whether `url` names a file that never changes.
    fn is_immutable(self, url: &str) -> bool {
        match self {
            // snapshot.debian.org/archive/<archive>/<timestamp>/...
            Self::Debian => url
                .strip_prefix("https://snapshot.debian.org/archive/")
                .is_some_and(|path| {
                    let mut parts = path.split('/');
                    let archive = parts.next().is_some_and(|name| !name.is_empty());
                    let timestamp = parts.next().is_some_and(|stamp| {
                        stamp.len() == 16
                            && stamp.bytes().enumerate().all(|(at, byte)| match at {
                                8 => byte == b'T',
                                15 => byte == b'Z',
                                _ => byte.is_ascii_digit(),
                            })
                    });
                    archive && timestamp && parts.next().is_some()
                }),
            // static.rust-lang.org/dist/<date>/...
            Self::RustDist => url
                .strip_prefix("https://static.rust-lang.org/dist/")
                .and_then(|path| path.split_once('/'))
                .is_some_and(|(date, _)| {
                    date.len() == 10
                        && date.bytes().enumerate().all(|(at, byte)| match at {
                            4 | 7 => byte == b'-',
                            _ => byte.is_ascii_digit(),
                        })
                }),
        }
    }
}

/// The programs that the libraries of a package are linked into.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Platform {
    LinuxX64,
    LinuxAarch64,
    WindowsX64,
}

impl Platform {
    pub const ALL: [Self; 3] = [Self::LinuxX64, Self::LinuxAarch64, Self::WindowsX64];

    pub fn name(self) -> &'static str {
        match self {
            Self::LinuxX64 => "linux-x86_64",
            Self::LinuxAarch64 => "linux-aarch64",
            Self::WindowsX64 => "windows-x86_64",
        }
    }

    pub(super) fn target(self) -> TargetContext {
        match self {
            Self::LinuxX64 => linux_x64_target(),
            Self::LinuxAarch64 => linux_aarch64_target(),
            Self::WindowsX64 => windows_x64_target(),
        }
    }
}

/// One downloaded file and what is read from it.
#[derive(Debug, Clone)]
pub struct Package {
    pub id: String,
    pub source: Source,
    pub url: String,
    pub sha256: String,
    pub size: u64,
    pub library: String,
    /// As the package publishes it.
    pub version: String,
    pub platform: Platform,
    /// An SPDX expression, read from `license_source`.
    pub license: String,
    pub license_source: String,
    /// `unconfirmed` until a maintainer says otherwise.
    pub redistribution: String,
    /// Static libraries and objects to read: paths in the package, or
    /// patterns whose `*` stands for any part of a file name.
    pub members: Vec<String>,
}

impl Package {
    /// The name of the downloaded file.
    #[must_use]
    pub fn file_name(&self) -> &str {
        self.url.rsplit('/').next().unwrap_or(&self.url)
    }

    /// The version as a segment of identifiers, which cannot hold `:`. A Debian
    /// epoch `1:` is written `1!`; no Debian version has a `!`.
    pub(super) fn identifier_version(&self) -> String {
        self.version.replace(':', "!")
    }
}

/// The packages of one collection.
#[derive(Debug, Clone)]
pub struct Manifest {
    /// Digest of the file.
    pub sha256: String,
    pub packages: Vec<Package>,
}

/// An SPDX licence expression: identifiers joined by `AND`, `OR` and `WITH`,
/// with balanced parentheses. It says nothing about which identifiers exist,
/// only that a licence is stated.
fn is_license_expression(text: &str) -> bool {
    let spaced = text.replace('(', " ( ").replace(')', " ) ");
    let mut depth = 0_u32;
    // Whether an identifier or `(` has to come next.
    let mut operand = true;
    for word in spaced.split_whitespace() {
        match word {
            "(" if operand => depth += 1,
            ")" if !operand && depth > 0 => depth -= 1,
            "AND" | "OR" | "WITH" if !operand => operand = true,
            _ if operand
                && !matches!(
                    word,
                    "AND" | "OR" | "WITH" | "NOASSERTION" | "NONE" | "(" | ")"
                )
                && word
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b".+-".contains(&byte)) =>
            {
                operand = false;
            }
            _ => return false,
        }
    }
    !operand && depth == 0
}

/// A path of a member as it is listed: relative, without `.` or `..` parts,
/// and with `*` in the file name only.
fn is_member_pattern(pattern: &str) -> bool {
    let (directory, name) = pattern.rsplit_once('/').unwrap_or(("", pattern));
    !pattern.starts_with('/')
        && !name.is_empty()
        && !pattern.contains(['?', '[', ']', '{', '}', '\\', '\0'])
        && !pattern.contains("**")
        && !directory.contains('*')
        && pattern
            .split('/')
            .all(|part| !matches!(part, "" | "." | ".."))
}

/// The value of a required key.
struct Fields<'a> {
    table: &'a Map,
    /// How messages name the package.
    name: String,
}

impl<'a> Fields<'a> {
    fn invalid(&self, key: &str, reason: &str) -> Error {
        Error::value(format!("manifest: {}: {key} {reason}", self.name))
    }

    fn value(&self, key: &str) -> Result<&'a Value> {
        self.table
            .get(key)
            .ok_or_else(|| self.invalid(key, "is missing"))
    }

    fn text(&self, key: &str) -> Result<&'a str> {
        match self.value(key)? {
            Value::Str(text) if !text.trim().is_empty() && !text.chars().any(char::is_control) => {
                Ok(text)
            }
            _ => Err(self.invalid(key, "must be a string that is not empty")),
        }
    }

    fn checked(&self, key: &str, accept: impl Fn(&str) -> bool, expected: &str) -> Result<String> {
        let text = self.text(key)?;
        if !accept(text) {
            return Err(self.invalid(key, &format!("{text:?} is not {expected}")));
        }
        Ok(text.to_owned())
    }

    fn members(&self) -> Result<Vec<String>> {
        let Value::List(items) = self.value("members")? else {
            return Err(self.invalid("members", "must be a list of paths"));
        };
        items
            .iter()
            .map(|item| match item {
                Value::Str(pattern) if is_member_pattern(pattern) => Ok(pattern.clone()),
                _ => Err(self.invalid(
                    "members",
                    &format!(
                        "{} is not a relative path with `*` in the file name only",
                        item.repr()
                    ),
                )),
            })
            .collect()
    }
}

fn package(table: &Map, index: usize) -> Result<Package> {
    let name = match table.get("id") {
        Some(Value::Str(id)) => id.clone(),
        _ => format!("package {index}"),
    };
    let fields = Fields { table, name };
    if let Some(key) = table.keys().find(|key| !KEYS.contains(&key.as_str())) {
        return Err(Error::value(format!(
            "manifest: {}: unknown key {key:?}",
            fields.name
        )));
    }
    let id = fields.checked(
        "id",
        |id| {
            id.bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._+-".contains(&byte))
        },
        "letters, digits and `._+-`",
    )?;
    let source = match fields.text("source")? {
        "debian" => Source::Debian,
        "rust-dist" => Source::RustDist,
        _ => return Err(fields.invalid("source", "must be \"debian\" or \"rust-dist\"")),
    };
    let url = fields.checked(
        "url",
        |url| {
            let file = url.rsplit('/').next().unwrap_or(url);
            source.is_immutable(url)
                && !matches!(file, "" | "." | "..")
                && !url.contains(['\\', '?', '#', ' '])
        },
        "an https URL of a snapshot.debian.org timestamp or a dated static.rust-lang.org dist",
    )?;
    let sha256 = fields.checked(
        "sha256",
        |text| {
            text.len() == 64
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        },
        "64 lowercase hexadecimal digits",
    )?;
    let size = match fields.value("size")? {
        Value::Int(size) => u64::try_from(*size).ok().filter(|size| *size > 0),
        _ => None,
    }
    .filter(|size| *size <= MAX_SIZE)
    .ok_or_else(|| fields.invalid("size", "must be the length of the file in bytes"))?;
    let library = fields.checked("library", is_id_segment, "a segment of an identifier")?;
    let version = fields.checked(
        "version",
        |version| is_id_segment(&version.replace(':', "!")),
        "a segment of an identifier",
    )?;
    let platform = match fields.text("platform")? {
        "linux-x86_64" => Platform::LinuxX64,
        "linux-aarch64" => Platform::LinuxAarch64,
        "windows-x86_64" => Platform::WindowsX64,
        _ => {
            return Err(fields.invalid(
                "platform",
                "must be \"linux-x86_64\", \"linux-aarch64\" or \"windows-x86_64\"",
            ))
        }
    };
    Ok(Package {
        id,
        source,
        url,
        sha256,
        size,
        library,
        version,
        platform,
        license: fields.checked("license", is_license_expression, "an SPDX expression")?,
        license_source: fields.checked(
            "license_source",
            |path| is_member_pattern(path) && !path.contains('*'),
            "the path of a member",
        )?,
        redistribution: fields.checked(
            "redistribution",
            |value| matches!(value, "unconfirmed" | "confirmed"),
            "\"unconfirmed\" or \"confirmed\"",
        )?,
        members: fields.members()?,
    })
}

impl Manifest {
    /// Reads a manifest, which is refused as a whole if anything in it is not
    /// understood.
    pub fn parse(content: &[u8]) -> Result<Self> {
        let document = parse_toml(decode(content)?)?;
        let Value::Dict(document) = document else {
            return Err(Error::value("manifest: not a table"));
        };
        if let Some(key) = document.keys().find(|key| *key != "package") {
            return Err(Error::value(format!("manifest: unknown key {key:?}")));
        }
        let Some(Value::List(entries)) = document.get("package") else {
            return Err(Error::value("manifest: it has no [[package]]"));
        };
        let mut packages = Vec::with_capacity(entries.len());
        let mut ids = BTreeMap::new();
        let mut files = BTreeMap::new();
        for (index, entry) in entries.iter().enumerate() {
            let Value::Dict(table) = entry else {
                return Err(Error::value("manifest: package must be a table"));
            };
            let package = package(table, index)?;
            if ids.insert(package.id.clone(), ()).is_some() {
                return Err(Error::value(format!(
                    "manifest: {}: id is listed twice",
                    package.id
                )));
            }
            if let Some(first) = files.insert(package.sha256.clone(), package.id.clone()) {
                return Err(Error::value(format!(
                    "manifest: {}: sha256 is that of {first} too: one package per file",
                    package.id
                )));
            }
            packages.push(package);
        }
        Ok(Self {
            sha256: sha256_hex(content),
            packages,
        })
    }

    /// Reads the manifest at `path`.
    pub fn load(path: &Path) -> Result<Self> {
        Self::parse(&read_bytes(path)?)
    }
}
