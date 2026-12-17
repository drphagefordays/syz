use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::ApiError;

pub const CIPHER_SUITE_V1: &str = "v1-p256-aes256gcm-hkdf";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "member_role", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum MemberRole {
    Steward,
    Coordinator,
    Member,
    Observer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "membership_status", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum MembershipStatus {
    PendingApproval,
    Active,
    Revoked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "scope_type", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum ScopeType {
    Space,
    Circle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "steward_action_type", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum StewardActionType {
    ProceedUnderDissent,
    DeleteSpace,
    ShredCircle,
    RemoveSteward,
    DemoteSteward,
    PromoteSteward,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "visibility_tier", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum VisibilityTier {
    Space,
    Circle,
    Restricted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "goal_status", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum GoalStatus {
    Draft,
    Active,
    Paused,
    Completed,
    Hibernated,
    Archived,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "derived_readiness", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum DerivedReadiness {
    Ready,
    NeedsInputs,
    BlockedUpstream,
    ObjectionHeld,
    Paused,
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "urgency_level", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum UrgencyLevel {
    Normal,
    TimeSensitive,
    Urgent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "method_status", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum MethodStatus {
    ProposedAlt,
    ActiveRequired,
    Completed,
    Superseded,
    Dropped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "resource_kind", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    ReusableTool,
    Consumable,
    Artifact,
    Space,
    PermissionRef,
    General,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "resource_status", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum ResourceStatus {
    Available,
    Needed,
    InUse,
    Depleted,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "requirement_role", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum RequirementRole {
    Uses,
    Consumes,
    RequiresAccess,
}

#[derive(Debug, Clone, Copy, PartialEq, Hash, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "goal_edge_type", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum GoalEdgeType {
    Feeds,
    DependsOn,
    RelatesTo,
    ConflictsWith,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "contribution_status", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum ContributionStatus {
    Interested,
    Committed,
    Completed,
    SteppedBack,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "circle_kind", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum CircleKind {
    ProjectCrew,
    CommunityOfPractice,
    StrategicCircle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "objection_target_type", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum ObjectionTargetType {
    Goal,
    Method,
    Resource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "objection_severity", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum ObjectionSeverity {
    Question,
    Concern,
    ParamountBlocking,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "objection_category", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum ObjectionCategory {
    Local,
    Technical,
    Strategic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[sqlx(type_name = "objection_status", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum ObjectionStatus {
    Open,
    InDiscussion,
    Overdue,
    Escalated,
    Resolved,
    Withdrawn,
    ProceededUnderDissent,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyEnvelopeInput {
    pub scope_type: ScopeType,
    pub scope_id: Uuid,
    pub key_epoch: i32,
    pub cipher_suite: String,
    pub recipient_membership_id: Uuid,
    pub wrapped_key_b64: String,
    pub signature_b64: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct KeyEnvelopeDto {
    pub id: Uuid,
    pub space_id: Uuid,
    pub scope_type: ScopeType,
    pub scope_id: Uuid,
    pub key_epoch: i32,
    pub cipher_suite: String,
    pub recipient_membership_id: Uuid,
    pub wrapped_by_membership_id: Uuid,
    /// Signer's identity signing key as the SERVER reports it. Clients must not trust
    /// it blindly: pin it (TOFU) or compare with their own key (crypto C-1).
    pub wrapped_by_sig_pub_b64: String,
    /// Signer's membership status; 'revoked' signers' historical envelopes stay readable (C4).
    pub wrapped_by_status: MembershipStatus,
    pub wrapped_key_b64: String,
    pub signature_b64: String,
}

pub fn decode_b64(input: &str, field: &str) -> Result<Vec<u8>, ApiError> {
    B64.decode(input.trim())
        .map_err(|_| ApiError::BadRequest(format!("Invalid base64 in field '{field}'")))
}

/// M4: decode with an upper bound on the decoded size, checked on the encoded
/// length first so oversized input is rejected before allocation.
pub fn decode_b64_bounded(input: &str, field: &str, max_bytes: usize) -> Result<Vec<u8>, ApiError> {
    let trimmed = input.trim();
    if trimmed.len() > max_bytes.div_ceil(3) * 4 + 4 {
        return Err(ApiError::BadRequest(format!(
            "Field '{field}' is too large"
        )));
    }
    let out = decode_b64(trimmed, field)?;
    if out.len() > max_bytes || out.is_empty() {
        return Err(ApiError::BadRequest(format!(
            "Field '{field}' must be between 1 and {max_bytes} bytes"
        )));
    }
    Ok(out)
}

pub fn encode_b64(bytes: &[u8]) -> String {
    B64.encode(bytes)
}
