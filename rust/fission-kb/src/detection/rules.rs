//! Rules: the hand-written rule file, the payload of a PatternDB record, and
//! the checks both must pass.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::{
    check_limits, evaluate, BinaryFacts, BinaryFormat, RuleMatch, MAX_CONDITIONS, MAX_HEX_DIGITS,
    MAX_NAME, MAX_RULES, MAX_RULE_FILE_BYTES, MAX_TEXT, PATTERN_KIND, RULES_SCHEMA,
};
use crate::error::{Error, Result};
use crate::target::is_lowercase_identifier;

/// What a rule names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleTarget {
    /// A compiler family, a CompilerDB descriptor.
    Compiler(String),
    /// A library, a LibraryDB package.
    Library(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Condition {
    SectionString(SectionString),
    RequiredVersion(RequiredVersion),
    RichHeader,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SectionString {
    pub(super) section: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) contains: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) equals: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) followed_by: Option<HexRun>,
}

/// Exactly `hex_digits` lowercase hex digits, then `then`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HexRun {
    pub(super) hex_digits: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) then: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RequiredVersion {
    pub(super) starts_with: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum VersionSource {
    InStringAfter(String),
    NewestRequiredAfter(String),
    Linker,
}

/// What a rule looks for. The same in a rule file and in a record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Conditions {
    pub(super) binary_format: BinaryFormat,
    pub(super) requires: Vec<Condition>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) excludes: Vec<Condition>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) version: Option<VersionSource>,
}

impl Conditions {
    /// The names of the sections the conditions look at.
    pub(super) fn section_names(&self) -> impl Iterator<Item = &str> {
        self.requires
            .iter()
            .chain(&self.excludes)
            .filter_map(|condition| match condition {
                Condition::SectionString(string) => Some(string.section.as_str()),
                _ => None,
            })
    }

    fn check(&self) -> Checked {
        let format = self.binary_format;
        if format == BinaryFormat::MachO {
            return Err("macho is not a supported format".into());
        }
        if self.requires.is_empty() {
            return Err("requires nothing, so it would match every binary".into());
        }
        if self.requires.len() + self.excludes.len() > MAX_CONDITIONS {
            return Err(format!("more than {MAX_CONDITIONS} conditions"));
        }
        for condition in self.requires.iter().chain(&self.excludes) {
            match condition {
                Condition::SectionString(string) => string.check()?,
                Condition::RequiredVersion(version) => {
                    if format != BinaryFormat::Elf {
                        return Err("required_version needs an ELF rule".into());
                    }
                    check_text("required version", &version.starts_with)?;
                }
                Condition::RichHeader => {
                    if format != BinaryFormat::Pe {
                        return Err("rich_header needs a PE rule".into());
                    }
                }
            }
        }
        match &self.version {
            Some(VersionSource::Linker) if format != BinaryFormat::Pe => {
                return Err("the linker version needs a PE rule".into());
            }
            None | Some(VersionSource::Linker) => {}
            Some(VersionSource::InStringAfter(after)) => {
                check_text("version text", after)?;
                if !self
                    .requires
                    .iter()
                    .any(|condition| matches!(condition, Condition::SectionString(_)))
                {
                    return Err("in_string_after needs a required section_string".into());
                }
            }
            Some(VersionSource::NewestRequiredAfter(after)) => {
                check_text("version text", after)?;
                if !self
                    .requires
                    .iter()
                    .any(|condition| matches!(condition, Condition::RequiredVersion(_)))
                {
                    return Err("newest_required_after needs a required required_version".into());
                }
            }
        }
        Ok(())
    }
}

/// Why a rule is not valid.
type Checked = std::result::Result<(), String>;

impl SectionString {
    fn check(&self) -> Checked {
        let section = &self.section;
        check_length("section name", section, MAX_NAME)?;
        if !section.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(format!(
                "section name {section:?} must be printable ASCII without spaces"
            ));
        }
        match (&self.contains, &self.equals) {
            (Some(text), None) | (None, Some(text)) => check_text("text", text)?,
            _ => return Err("a section_string takes exactly one of contains and equals".into()),
        }
        if let Some(run) = &self.followed_by {
            if self.contains.is_none() {
                return Err("followed_by needs contains".into());
            }
            if !(1..=MAX_HEX_DIGITS).contains(&run.hex_digits) {
                return Err(format!("hex_digits must be 1 to {MAX_HEX_DIGITS}"));
            }
            if let Some(then) = &run.then {
                check_text("text", then)?;
            }
        }
        Ok(())
    }
}

fn check_length(what: &str, text: &str, limit: usize) -> Checked {
    if text.is_empty() {
        return Err(format!("empty {what}"));
    }
    if text.len() > limit {
        return Err(format!("{what} is longer than {limit} bytes"));
    }
    Ok(())
}

/// A text that a printable string could hold.
fn check_text(what: &str, text: &str) -> Checked {
    check_length(what, text, MAX_TEXT)?;
    if !text.bytes().all(super::matcher::is_printable) {
        return Err(format!("{what} {text:?} must be printable ASCII"));
    }
    Ok(())
}

fn check_identifier(what: &str, name: &str) -> Checked {
    if name.len() > MAX_NAME || !is_lowercase_identifier(name) {
        return Err(format!(
            "{what} {name:?} must be a lowercase identifier of at most {MAX_NAME} bytes"
        ));
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFile {
    schema: String,
    rules: Vec<RuleDocument>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleDocument {
    id: String,
    target: RuleTarget,
    binary_format: BinaryFormat,
    requires: Vec<Condition>,
    #[serde(default)]
    excludes: Vec<Condition>,
    #[serde(default)]
    version: Option<VersionSource>,
}

/// One rule of a rule file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    id: String,
    target: RuleTarget,
    conditions: Conditions,
}

impl Rule {
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    #[must_use]
    pub fn target(&self) -> &RuleTarget {
        &self.target
    }

    #[must_use]
    pub fn binary_format(&self) -> BinaryFormat {
        self.conditions.binary_format
    }

    /// The payload of the PatternDB record of this rule, where `target_ref` is
    /// the entity id of the record of [`Rule::target`].
    #[must_use]
    pub fn record_payload(&self, target_ref: &str) -> Value {
        let mut payload = json!(self.conditions);
        payload["pattern_kind"] = json!(PATTERN_KIND);
        payload["pattern_name"] = json!(self.id);
        payload["tier"] = json!("metadata");
        payload["targets"] = json!([target_ref]);
        payload
    }
}

/// The rules of one rule file, all checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSet {
    rules: Vec<Rule>,
}

impl RuleSet {
    /// Read and check a rule file.
    ///
    /// # Errors
    ///
    /// [`Error::Detection`] if the file is not a valid rule file.
    pub fn from_json(input: &[u8]) -> Result<Self> {
        let invalid = |message: String| Error::Detection(format!("rule file: {message}"));
        if input.len() > MAX_RULE_FILE_BYTES {
            return Err(invalid(format!("larger than {MAX_RULE_FILE_BYTES} bytes")));
        }
        let file: RuleFile =
            serde_json::from_slice(input).map_err(|error| invalid(error.to_string()))?;
        if file.schema != RULES_SCHEMA {
            return Err(invalid(format!("unsupported schema {:?}", file.schema)));
        }
        if file.rules.is_empty() {
            return Err(invalid("no rules".into()));
        }
        if file.rules.len() > MAX_RULES {
            return Err(invalid(format!("more than {MAX_RULES} rules")));
        }
        let mut ids = BTreeSet::new();
        let mut rules = Vec::with_capacity(file.rules.len());
        for document in file.rules {
            let rule = Rule {
                id: document.id,
                target: document.target,
                conditions: Conditions {
                    binary_format: document.binary_format,
                    requires: document.requires,
                    excludes: document.excludes,
                    version: document.version,
                },
            };
            let (RuleTarget::Compiler(name) | RuleTarget::Library(name)) = &rule.target;
            check_identifier("rule id", &rule.id)
                .and_then(|()| check_identifier("target name", name))
                .and_then(|()| rule.conditions.check())
                .map_err(|message| invalid(format!("rule {:?}: {message}", rule.id)))?;
            if !ids.insert(rule.id.clone()) {
                return Err(invalid(format!("duplicate rule id {:?}", rule.id)));
            }
            rules.push(rule);
        }
        Ok(Self { rules })
    }

    /// The rules, in the order of the file.
    #[must_use]
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// The names of the sections that any rule looks at.
    #[must_use]
    pub fn section_names(&self) -> BTreeSet<&str> {
        self.rules
            .iter()
            .flat_map(|rule| rule.conditions.section_names())
            .collect()
    }

    /// Every rule that holds for `facts`, in the order of the file.
    ///
    /// # Errors
    ///
    /// [`Error::Detection`] if the facts exceed a size limit.
    pub fn matches(&self, facts: &BinaryFacts<'_>) -> Result<Vec<RuleMatch>> {
        if facts.target().is_none() {
            return Ok(Vec::new());
        }
        check_limits(facts, self.rules.iter().map(|rule| &rule.conditions))?;
        Ok(self
            .rules
            .iter()
            .filter_map(|rule| {
                evaluate(&rule.conditions, facts).map(|found| RuleMatch {
                    rule_id: rule.id.clone(),
                    target: rule.target.clone(),
                    version: found.version,
                    evidence: found.evidence,
                })
            })
            .collect())
    }
}

/// The rule in the payload of a PatternDB record. Other payload fields, such
/// as fixture references, are not read.
#[derive(Deserialize)]
struct RecordDocument {
    pattern_name: String,
    binary_format: BinaryFormat,
    requires: Vec<Condition>,
    #[serde(default)]
    excludes: Vec<Condition>,
    #[serde(default)]
    version: Option<VersionSource>,
    targets: Vec<String>,
}

pub(crate) struct RecordRule {
    pub(crate) id: String,
    pub(crate) conditions: Conditions,
    /// Entity id of the compiler or library record.
    pub(crate) target: String,
}

impl RecordRule {
    /// Read and check a record payload, or say what is wrong with it.
    pub(crate) fn from_payload(payload: &Value) -> std::result::Result<Self, String> {
        let document = RecordDocument::deserialize(payload).map_err(|error| error.to_string())?;
        // A rule has one target, as in a rule file.
        let [target] = <[String; 1]>::try_from(document.targets)
            .map_err(|targets| format!("must name exactly one target, not {}", targets.len()))?;
        let rule = Self {
            id: document.pattern_name,
            conditions: Conditions {
                binary_format: document.binary_format,
                requires: document.requires,
                excludes: document.excludes,
                version: document.version,
            },
            target,
        };
        check_identifier("rule id", &rule.id)?;
        rule.conditions.check()?;
        Ok(rule)
    }
}
