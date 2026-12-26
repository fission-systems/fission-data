//! Toolchain and library detection from facts a caller has read from a binary.
//!
//! This crate does not parse binaries. The caller fills [`BinaryFacts`], and
//! either [`RuleSet::matches`] (a rule file) or
//! [`KnowledgeResolver::detect_binary`](crate::resolver::KnowledgeResolver::detect_binary)
//! (PatternDB records) answers with what holds for them. The rule file format
//! is described in `docs/DETECTION_RULES.md`.

use serde::{Deserialize, Serialize};

use crate::provenance::KnowledgeProvenance;
use crate::target::TargetContext;
use crate::trust::TrustDecision;

mod matcher;
mod rules;

pub(crate) use matcher::{check_limits, evaluate};
pub(crate) use rules::RecordRule;
pub use rules::{Rule, RuleSet, RuleTarget};

/// `pattern_kind` of the PatternDB records that detection reads.
pub const PATTERN_KIND: &str = "binary-detection";
/// `schema` of a rule file.
pub const RULES_SCHEMA: &str = "fission-kb/detection-rules/1";

/// Largest rule file.
pub const MAX_RULE_FILE_BYTES: usize = 1 << 20;
/// Most rules in a rule file.
pub const MAX_RULES: usize = 128;
/// Most conditions, required and excluding together, of one rule.
pub const MAX_CONDITIONS: usize = 16;
/// Longest text a condition or version looks for.
pub const MAX_TEXT: usize = 256;
/// Longest rule id, target name and section name of a rule.
pub const MAX_NAME: usize = 64;
/// Longest run of hex digits a condition can ask for.
pub const MAX_HEX_DIGITS: usize = 128;

/// Most sections in [`BinaryFacts`].
pub const MAX_SECTIONS: usize = 1 << 16;
/// Largest section that a rule looks at.
pub const MAX_SECTION_BYTES: usize = 256 << 20;
/// Most bytes of all the sections that rules look at.
pub const MAX_SCANNED_BYTES: usize = 512 << 20;
/// Most required symbol versions in [`BinaryFacts`].
pub const MAX_REQUIRED_VERSIONS: usize = 4096;
/// Longest required symbol version name.
pub const MAX_VERSION_NAME: usize = 256;

/// Most strings of evidence one condition gives.
pub const MAX_EVIDENCE_STRINGS: usize = 4;
/// Longest string of evidence; a longer one is cut around the match.
pub const MAX_EVIDENCE_TEXT: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BinaryFormat {
    Elf,
    Pe,
    /// Not supported yet: nothing is detected.
    MachO,
}

/// A named section and its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Section<'a> {
    pub name: &'a str,
    pub bytes: &'a [u8],
}

/// The linker version in a PE optional header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct LinkerVersion {
    pub major: u8,
    pub minor: u8,
}

/// What a caller has parsed from one binary.
///
/// A rule that needs a fact which is not given does not match. Pass every
/// section that has bytes, or at least those in [`RuleSet::section_names`]: a
/// section that is left out is taken to be absent from the binary.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct BinaryFacts<'a> {
    pub format: BinaryFormat,
    /// As in a target context, for example `x86_64`.
    pub architecture: &'a str,
    pub sections: Vec<Section<'a>>,
    /// The symbol version names an ELF file requires, such as `GLIBC_2.34`.
    pub required_versions: Vec<&'a str>,
    /// Whether a PE file has a Rich header; `None` if nobody looked.
    pub rich_header: Option<bool>,
    pub linker_version: Option<LinkerVersion>,
}

impl<'a> BinaryFacts<'a> {
    #[must_use]
    pub fn new(format: BinaryFormat, architecture: &'a str) -> Self {
        Self {
            format,
            architecture,
            sections: Vec::new(),
            required_versions: Vec::new(),
            rich_header: None,
            linker_version: None,
        }
    }

    /// The one target a supported format and architecture stands for. Records
    /// apply to it only.
    pub(crate) fn target(&self) -> Option<TargetContext> {
        let (os, binary_format, data_model, abi_ref) = match self.format {
            BinaryFormat::Elf => ("linux", "elf", "LP64", "abi:sysv-amd64"),
            BinaryFormat::Pe => ("windows", "pe", "LLP64", "abi:ms-x64"),
            BinaryFormat::MachO => return None,
        };
        (self.architecture == "x86_64").then(|| TargetContext {
            architecture: self.architecture.to_owned(),
            os: os.to_owned(),
            binary_format: binary_format.to_owned(),
            endianness: "little".to_owned(),
            pointer_width: 64,
            data_model: data_model.to_owned(),
            abi_ref: abi_ref.to_owned(),
        })
    }
}

/// A fact that made a rule hold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Evidence {
    SectionString { section: String, text: String },
    RequiredVersion { name: String },
    RichHeader,
    LinkerVersion { major: u8, minor: u8 },
}

/// A rule of a rule file that holds for the facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleMatch {
    pub rule_id: String,
    pub target: RuleTarget,
    pub version: Option<String>,
    pub evidence: Vec<Evidence>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectionKind {
    Toolchain,
    Library,
}

/// What PatternDB records say a binary may be. A candidate is never an
/// identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DetectionCandidate {
    pub kind: DetectionKind,
    /// The compiler family or the library name.
    pub name: String,
    /// As the binary states it, if it does.
    pub version: Option<String>,
    pub rule_id: String,
    pub evidence: Vec<Evidence>,
    pub trust: TrustDecision,
    pub provenance: KnowledgeProvenance,
}

impl DetectionCandidate {
    #[must_use]
    pub fn is_analysis_usable(&self) -> bool {
        self.trust.is_analysis_usable()
    }
}
