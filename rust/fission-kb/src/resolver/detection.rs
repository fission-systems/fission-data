//! Detection candidates from PatternDB `binary-detection` records.

use std::borrow::Cow;
use std::collections::BTreeSet;

use serde_json::Value;

use super::entity::{Entity, Query, Text};
use super::{string_field, KnowledgeResolver};
use crate::detection::{
    check_limits, evaluate, BinaryFacts, DetectionCandidate, DetectionKind, RecordRule,
};
use crate::error::{Error, Result};
use crate::fpk3::reader::{Fpk3Reader, OpenOptions};
use crate::provenance::KnowledgeProvenance;
use crate::target::ConsumerContext;
use crate::trust::{policy_rank, TrustDecision};

/// The image of the detection rules that ship with this crate, and the root
/// digest it must have. `cargo xtask build-detection` writes both.
const EMBEDDED_IMAGE: &[u8] = include_bytes!("../../data/detection.fpk3");
const EMBEDDED_ROOT: &str = include_str!("../../data/detection.root");

/// A detection record that applies to the target, with its target resolved.
struct Applicable<'a> {
    entity: Entity<'a>,
    /// The languages of each applicability that covers the target.
    languages: BTreeSet<BTreeSet<String>>,
    rule: RecordRule,
    /// The kind and name of the compiler or library record it points at.
    kind: DetectionKind,
    name: String,
}

impl KnowledgeResolver {
    /// A resolver over the detection rules that ship with this crate
    /// (`docs/DETECTION_RULES.md`). It needs no file and no environment
    /// variable. Each call copies and opens the image, so a caller with many
    /// binaries keeps the resolver.
    ///
    /// # Errors
    ///
    /// [`Error::Fpk3`] if the image is not the one its root digest was
    /// written for.
    pub fn embedded_detection() -> Result<Self> {
        let options = OpenOptions::with_expected_root_hex(EMBEDDED_ROOT.trim())?;
        let reader = Fpk3Reader::from_bytes(EMBEDDED_IMAGE.to_vec(), &options)?;
        Ok(Self::from_fpk3(reader))
    }

    /// What the toolchain of a binary, and its libraries, may be.
    ///
    /// The rules are the PatternDB `binary-detection` records that apply to
    /// the target of the facts' format and architecture; a rule names a
    /// CompilerDB compiler descriptor or a LibraryDB package. The candidates
    /// are sorted by kind, name and rule id, and there may be none. Unlike
    /// [`KnowledgeResolver::detect_toolchain`] this needs no consumer context.
    ///
    /// # Errors
    ///
    /// [`Error::Detection`] if the facts exceed a size limit, or an applicable
    /// record of this kind is not a rule or does not point at a compiler or
    /// library record that says what it is called.
    pub fn detect_binary(&self, facts: &BinaryFacts<'_>) -> Result<Vec<DetectionCandidate>> {
        let Some(target) = facts.target() else {
            return Ok(Vec::new());
        };
        let context = ConsumerContext {
            targets: vec![target],
            ..ConsumerContext::default()
        };
        let records = self.detection_records(&Query::new(&context)?)?;
        check_limits(facts, records.iter().map(|record| &record.rule.conditions))?;

        let mut detected = Vec::new();
        for record in &records {
            let Some(found) = evaluate(&record.rule.conditions, facts) else {
                continue;
            };
            let Some((trust, provenance)) = self.weakest_trust(record, &context)? else {
                continue;
            };
            detected.push(DetectionCandidate {
                kind: record.kind,
                name: record.name.clone(),
                version: found.version,
                rule_id: record.rule.id.clone(),
                evidence: found.evidence,
                trust,
                provenance,
            });
        }
        detected.sort_by(|left, right| {
            (
                left.kind,
                &left.name,
                &left.rule_id,
                &left.provenance.entity_id,
            )
                .cmp(&(
                    right.kind,
                    &right.name,
                    &right.rule_id,
                    &right.provenance.entity_id,
                ))
        });
        Ok(detected)
    }

    /// The caller does not know the language of a binary, so the decision is
    /// the weakest of those for each language the record applies to: a
    /// conflict recorded for one of them is not hidden by another.
    fn weakest_trust(
        &self,
        record: &Applicable<'_>,
        context: &ConsumerContext,
    ) -> Result<Option<(TrustDecision, KnowledgeProvenance)>> {
        let mut weakest: Option<(TrustDecision, KnowledgeProvenance)> = None;
        for languages in &record.languages {
            let context = ConsumerContext {
                languages: languages.clone(),
                ..context.clone()
            };
            let (trust, provenance) =
                self.trust_and_provenance(&record.entity, &Query::new(&context)?)?;
            let weaker = weakest.as_ref().is_none_or(|(kept, _)| {
                policy_rank(&trust.consumer_policy) < policy_rank(&kept.consumer_policy)
            });
            if weaker {
                weakest = Some((trust, provenance));
            }
        }
        Ok(weakest)
    }

    /// Every detection record that applies to the targets of `query`, all of
    /// them checked, so that a broken one fails whatever the binary is.
    fn detection_records(&self, query: &Query<'_>) -> Result<Vec<Applicable<'_>>> {
        let mut records = Vec::new();
        let candidates = self.backend.detection_patterns()?;
        for index in 0..candidates.len() {
            let Some(entity) = self.backend.candidate(&candidates, index)? else {
                continue;
            };
            let languages = entity.languages_for_targets(query)?;
            if languages.is_empty() {
                continue;
            }
            let payload = entity.payload()?.unwrap_or(Cow::Owned(Value::Null));
            let rule = match RecordRule::from_payload(&payload) {
                Ok(rule) => rule,
                Err(message) => return Err(broken(&entity, &message)?),
            };
            let target_ref = &rule.target;
            let Some(target) = self.backend.entity(target_ref)? else {
                let message = format!("target {target_ref} does not exist");
                return Err(broken(&entity, &message)?);
            };
            let Some((kind, name)) = described(&target)? else {
                let message = format!("target {target_ref} is no compiler or library");
                return Err(broken(&entity, &message)?);
            };
            records.push(Applicable {
                entity,
                languages,
                rule,
                kind,
                name,
            });
        }
        Ok(records)
    }
}

/// The error for a detection record that cannot be used.
fn broken(entity: &Entity<'_>, message: &str) -> Result<Error> {
    Ok(Error::Detection(format!(
        "{}: {message}",
        entity.entity_id()?
    )))
}

/// What a rule's target record is and what it is called.
fn described(target: &Entity<'_>) -> Result<Option<(DetectionKind, String)>> {
    let domain = target.text(Text::Domain)?;
    let record_kind = target.text(Text::RecordKind)?;
    let (kind, field) = match (domain.as_deref(), record_kind.as_deref()) {
        (Some("compiler"), Some("compiler")) => (DetectionKind::Toolchain, "family"),
        (Some("library"), Some("package")) => (DetectionKind::Library, "name"),
        _ => return Ok(None),
    };
    let payload = target.payload()?.unwrap_or(Cow::Owned(Value::Null));
    Ok(string_field(&payload, field).map(|name| (kind, name)))
}
