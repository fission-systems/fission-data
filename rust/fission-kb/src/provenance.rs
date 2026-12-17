//! Traceable provenance attached to resolved Fission knowledge.

use serde::{Deserialize, Serialize};

use crate::target::TargetContext;
use crate::trust::TrustDecision;

/// One original shard claim backing a resolved generation entity.
///
/// Shared generation entities are projections over these member claims and
/// never invent a new claim of their own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnowledgeClaimProvenance {
    pub dataset_id: String,
    pub record_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_sha256: Option<String>,
    #[serde(default)]
    pub attestation_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shard_manifest_sha256: Option<String>,
}

/// Provenance chain for one resolved generation entity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnowledgeProvenance {
    pub generation_id: String,
    pub generation_manifest_sha256: String,
    pub entity_id: String,
    pub record_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sharing: Option<String>,
    pub claims: Vec<KnowledgeClaimProvenance>,
    #[serde(default)]
    pub dataset_ids: Vec<String>,
    #[serde(default)]
    pub build_refs: Vec<String>,
    #[serde(default)]
    pub target_context: Vec<TargetContext>,
    #[serde(default)]
    pub evidence_refs: Vec<String>,
    #[serde(default)]
    pub attestation_refs: Vec<String>,
    pub trust: TrustDecision,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub library_ref: Option<String>,
}
