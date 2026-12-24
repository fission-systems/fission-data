//! FKB Target Context validation and consumer applicability context.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{Error, Result};

/// The keys of a target context object, in the order they are checked.
pub const TARGET_KEYS: [&str; 7] = [
    "architecture",
    "os",
    "binary_format",
    "endianness",
    "pointer_width",
    "data_model",
    "abi_ref",
];
pub const ARCHITECTURES: [&str; 5] = ["x86_64", "aarch64", "arm", "riscv64", "x86"];
pub const BINARY_FORMATS: [&str; 3] = ["elf", "pe", "macho"];
pub const ENDIANNESS: [&str; 2] = ["little", "big"];
pub const POINTER_WIDTHS: [u64; 3] = [16, 32, 64];
pub const DATA_MODELS: [&str; 4] = ["LP64", "ILP32", "LLP64", "LP32"];

/// `[a-z0-9][a-z0-9._-]*`: the form of an OS name and of the name in an
/// `abi_ref`.
#[must_use]
pub fn is_lowercase_identifier(text: &str) -> bool {
    let head = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    let mut chars = text.chars();
    chars.next().is_some_and(head) && chars.all(|c| head(c) || matches!(c, '.' | '_' | '-'))
}

/// Why a data model cannot go with a pointer width, if it cannot.
#[must_use]
pub fn data_model_conflict(pointer_width: u64, data_model: &str) -> Option<&'static str> {
    match (pointer_width, data_model) {
        (64, "ILP32") => Some("64-bit pointer width cannot use ILP32 data model"),
        (32, "LP64" | "LLP64") => Some("32-bit pointer width cannot use a 64-bit data model"),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TargetContext {
    pub architecture: String,
    pub os: String,
    pub binary_format: String,
    pub endianness: String,
    pub pointer_width: u64,
    pub data_model: String,
    pub abi_ref: String,
}

impl TargetContext {
    pub fn from_value(value: &Value) -> Result<Self> {
        let object = value
            .as_object()
            .ok_or_else(|| Error::Target("target context must be an object".into()))?;
        if object.len() != TARGET_KEYS.len()
            || TARGET_KEYS.iter().any(|key| !object.contains_key(*key))
        {
            return Err(Error::Target(
                "target context must contain exactly the seven required keys".into(),
            ));
        }
        let string = |key: &str| -> Result<String> {
            object
                .get(key)
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| Error::Target(format!("target context {key} must be a string")))
        };
        let pointer_width = object
            .get("pointer_width")
            .and_then(Value::as_u64)
            .ok_or_else(|| {
                Error::Target("target context pointer_width must be an integer".into())
            })?;
        let context = Self {
            architecture: string("architecture")?,
            os: string("os")?,
            binary_format: string("binary_format")?,
            endianness: string("endianness")?,
            pointer_width,
            data_model: string("data_model")?,
            abi_ref: string("abi_ref")?,
        };
        context.validate()?;
        Ok(context)
    }

    pub fn validate(&self) -> Result<()> {
        if !ARCHITECTURES.contains(&self.architecture.as_str()) {
            return Err(Error::Target(format!(
                "unsupported architecture {:?}",
                self.architecture
            )));
        }
        if self.os.is_empty() {
            return Err(Error::Target("os must be a non-empty identifier".into()));
        }
        if !is_lowercase_identifier(&self.os) {
            return Err(Error::Target("os must be a lowercase identifier".into()));
        }
        if !BINARY_FORMATS.contains(&self.binary_format.as_str()) {
            return Err(Error::Target(format!(
                "unsupported binary_format {:?}",
                self.binary_format
            )));
        }
        if !ENDIANNESS.contains(&self.endianness.as_str()) {
            return Err(Error::Target(format!(
                "unsupported endianness {:?}",
                self.endianness
            )));
        }
        if !POINTER_WIDTHS.contains(&self.pointer_width) {
            return Err(Error::Target(format!(
                "unsupported pointer_width {}",
                self.pointer_width
            )));
        }
        if !DATA_MODELS.contains(&self.data_model.as_str()) {
            return Err(Error::Target(format!(
                "unsupported data_model {:?}",
                self.data_model
            )));
        }
        if let Some(conflict) = data_model_conflict(self.pointer_width, &self.data_model) {
            return Err(Error::Target(conflict.into()));
        }
        let Some(abi_name) = self.abi_ref.strip_prefix("abi:") else {
            return Err(Error::Target("abi_ref must start with abi:".into()));
        };
        if !is_lowercase_identifier(abi_name) {
            return Err(Error::Target("abi_ref has invalid characters".into()));
        }
        Ok(())
    }

    /// Canonical JSON key used to compare target tuples in applicability sets.
    pub fn canonical_key(&self) -> Result<String> {
        let value = serde_json::json!({
            "architecture": self.architecture,
            "os": self.os,
            "binary_format": self.binary_format,
            "endianness": self.endianness,
            "pointer_width": self.pointer_width,
            "data_model": self.data_model,
            "abi_ref": self.abi_ref,
        });
        crate::canonical::canonical_json(&value).map_err(Into::into)
    }
}

/// Explicit consumer resolution context used to select trust scopes.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConsumerContext {
    pub languages: BTreeSet<String>,
    pub targets: Vec<TargetContext>,
    pub build_refs: BTreeSet<String>,
    pub conditions: BTreeSet<String>,
}

impl ConsumerContext {
    #[must_use]
    pub fn new(language: &str, target: TargetContext) -> Self {
        let mut languages = BTreeSet::new();
        languages.insert(language.to_owned());
        Self {
            languages,
            targets: vec![target],
            build_refs: BTreeSet::new(),
            conditions: BTreeSet::new(),
        }
    }

    /// The canonical keys of the targets.
    pub(crate) fn target_keys(&self) -> Result<BTreeSet<String>> {
        self.targets
            .iter()
            .map(TargetContext::canonical_key)
            .collect()
    }

    #[must_use]
    pub fn with_build_ref(mut self, build_ref: &str) -> Self {
        self.build_refs.insert(build_ref.to_owned());
        self
    }
}

/// Parse target contexts from an applicability `targets` array.
pub fn parse_targets(value: &Value) -> Result<Vec<TargetContext>> {
    let array = value
        .as_array()
        .ok_or_else(|| Error::Target("targets must be an array".into()))?;
    if array.is_empty() {
        return Err(Error::Target("targets must not be empty".into()));
    }
    array.iter().map(TargetContext::from_value).collect()
}
