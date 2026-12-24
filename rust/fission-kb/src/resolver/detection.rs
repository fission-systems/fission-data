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
use crate::target::ConsumerContext;

/// A detection record that applies to the target, with its targets resolved.
struct Applicable<'a> {
    entity: Entity<'a>,
    languages: BTreeSet<String>,
    rule: RecordRule,
    /// The kind and name of each compiler or library record it points at.
    targets: Vec<(DetectionKind, String)>,
}

impl KnowledgeResolver {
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
            // The caller does not know the language of a binary, so trust is
            // decided for the languages of the record.
            let record_context = ConsumerContext {
                languages: record.languages.clone(),
                ..context.clone()
            };
            let record_query = Query::new(&record_context)?;
            for (kind, name) in &record.targets {
                let (trust, provenance) =
                    self.trust_and_provenance(&record.entity, &record_query)?;
                detected.push(DetectionCandidate {
                    kind: *kind,
                    name: name.clone(),
                    version: found.version.clone(),
                    rule_id: record.rule.id.clone(),
                    evidence: found.evidence.clone(),
                    trust,
                    provenance,
                });
            }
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

    /// Every detection record that applies to the targets of `query`, all of
    /// them checked, so that a broken one fails whatever the binary is.
    fn detection_records(&self, query: &Query<'_>) -> Result<Vec<Applicable<'_>>> {
        let mut records = Vec::new();
        let candidates = self.backend.detection_patterns()?;
        for index in 0..candidates.len() {
            let Some(entity) = self.backend.candidate(&candidates, index)? else {
                continue;
            };
            let Some(languages) = entity.languages_for_targets(query)? else {
                continue;
            };
            let payload = entity.payload()?.unwrap_or(Cow::Owned(Value::Null));
            let rule = match RecordRule::from_payload(&payload) {
                Ok(rule) => rule,
                Err(message) => return Err(broken(&entity, &message)?),
            };
            let mut targets = Vec::with_capacity(rule.targets.len());
            for target_ref in &rule.targets {
                let Some(target) = self.backend.entity(target_ref)? else {
                    let message = format!("target {target_ref} does not exist");
                    return Err(broken(&entity, &message)?);
                };
                let Some(described) = described(&target)? else {
                    let message = format!("target {target_ref} is no compiler or library");
                    return Err(broken(&entity, &message)?);
                };
                targets.push(described);
            }
            records.push(Applicable {
                entity,
                languages,
                rule,
                targets,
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
