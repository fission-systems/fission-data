//! The executed checks that a `test` attestation has to rest on, and the
//! evidence of their results.
//!
//! A function implementation, a pattern rule and a runtime record are tested
//! only if the check of their kind ran on them and passed. The result is a
//! [`EVIDENCE_KIND`] evidence record that names the claim it was run for, and
//! the attestation cites it. A failed or unrun check leaves no attestation,
//! and the verification of a record refuses one that has no passing result of
//! its check.

use crate::kb::common::is_hex64;
use crate::value::Value;

/// The evidence kind of a check result.
pub const EVIDENCE_KIND: &str = "test-result";

/// Whether a result names the files it comes from, each with its digest. One
/// that names none rests on nothing that can be checked.
#[must_use]
pub fn names_inputs(result: &Value) -> bool {
    let stated = |input: &Value, key: &str| {
        let value = input.entry(key).ok().flatten()?;
        value.as_str().ok().map(str::to_owned)
    };
    match result.entry("inputs") {
        Ok(Some(Value::List(inputs))) => {
            !inputs.is_empty()
                && inputs.iter().all(|input| {
                    stated(input, "path").is_some_and(|path| !path.is_empty())
                        && stated(input, "sha256").is_some_and(|sha256| is_hex64(&sha256))
                })
        }
        _ => false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    /// The bytes of a function give that function and no other name.
    FunctionSelfIdentification,
    /// A rule matches what it describes, built apart from what it was taken
    /// from, and nothing that another toolchain built.
    PatternMatch,
    /// A second run of a runtime fixture satisfies the contract as the first
    /// one did.
    RuntimeContractReplay,
    /// Compiler probes of a TypeDB layout or prototype agree with the record.
    TypeLayoutProbe,
    /// Compiler or build metadata agrees with pinned toolchain and source
    /// catalogs (and captured observation raw metadata for runtime builds).
    CompilerPinCheck,
    /// Library package metadata agrees with pinned source and license catalogs.
    LibrarySourceCheck,
    /// Symbol extraction metadata agrees with the v1 ELF function dataset.
    SymbolExtractionCheck,
    /// Function definition or instance metadata agrees with v1 function and
    /// prototype datasets.
    FunctionSignatureCheck,
    /// Structural type identity agrees with v1 type records whose layouts
    /// passed compiler layout probes.
    TypeStructuralCheck,
}

impl Check {
    /// The name that a result states.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::FunctionSelfIdentification => "function-self-identification",
            Self::PatternMatch => "pattern-match",
            Self::RuntimeContractReplay => "runtime-contract-replay",
            Self::TypeLayoutProbe => "type-layout-probe",
            Self::CompilerPinCheck => "compiler-pin-check",
            Self::LibrarySourceCheck => "library-source-check",
            Self::SymbolExtractionCheck => "symbol-extraction-check",
            Self::FunctionSignatureCheck => "function-signature-check",
            Self::TypeStructuralCheck => "type-structural-check",
        }
    }

    /// The check that records of this kind need, if they need one.
    #[must_use]
    pub fn of(domain: &str, record_kind: &str) -> Option<Self> {
        match (domain, record_kind) {
            ("function", "implementation") => Some(Self::FunctionSelfIdentification),
            ("function", "definition" | "instance") => Some(Self::FunctionSignatureCheck),
            ("pattern", "rule") => Some(Self::PatternMatch),
            ("runtime", "plan" | "observation") => Some(Self::RuntimeContractReplay),
            ("type", "layout") => Some(Self::TypeLayoutProbe),
            ("type", "structural") => Some(Self::TypeStructuralCheck),
            ("compiler", "compiler" | "build") => Some(Self::CompilerPinCheck),
            ("library", "package") => Some(Self::LibrarySourceCheck),
            ("symbol", "symbol") => Some(Self::SymbolExtractionCheck),
            _ => None,
        }
    }
}

/// What running a check showed.
#[derive(Debug, Clone, PartialEq)]
pub struct Executed {
    pub passed: bool,
    /// The files of the repository that the result comes from, each with its
    /// digest.
    pub inputs: Vec<(String, String)>,
    /// What was observed.
    pub detail: Value,
}

impl Executed {
    /// The payload of the evidence of this result of `check` on the claim
    /// `claim_sha256` of `subject`.
    #[must_use]
    pub fn payload(&self, check: Check, claim_sha256: &str, subject: &str) -> Value {
        let inputs = self
            .inputs
            .iter()
            .map(|(path, sha256)| {
                Value::table([("path", Value::str(path)), ("sha256", Value::str(sha256))])
            })
            .collect();
        Value::table([
            ("check", Value::str(check.name())),
            ("claim_sha256", Value::str(claim_sha256)),
            ("subject", Value::str(subject)),
            (
                "result",
                Value::str(if self.passed { "pass" } else { "fail" }),
            ),
            ("inputs", Value::List(inputs)),
            ("detail", self.detail.clone()),
        ])
    }
}
