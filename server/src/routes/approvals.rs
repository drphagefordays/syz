use axum::{
    extract::{Path, State},
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    db::{
        begin_space_tx, begin_space_write_tx, ensure_current_epoch, record_activity,
        required_steward_quorum, AppState,
    },
    domain::graph::lock_space_graph,
    error::{ApiError, ApiResult},
    middleware::auth::AuthSession,
    models::{decode_b64, encode_b64, MemberRole, StewardActionType},
    rbac::{require_permission, Permission},
    routes::{
        circles::perform_shred_circle, memberships::perform_revoke,
        objections::perform_proceed_under_dissent,
    },
};

#[derive(Deserialize)]
pub struct CastApprovalRequest {
    pub action_type: StewardActionType,
    pub target_id: Uuid,
    pub key_epoch: i32,
    pub reason_ct_b64: String,
    /// Optional target role when action_type == demote_steward (defaults to member).
    pub new_role: Option<MemberRole>,
}

#[derive(Serialize)]
pub struct CastApprovalResponse {
    pub action_type: StewardActionType,
    pub target_id: Uuid,
    pub approvals_count: i64,
    pub required_count: i64,
    pub executed: bool,
    pub orphaned_paramount_objections: Option<i64>,
}

#[derive(Serialize)]
pub struct StewardApprovalDto {
    pub id: Uuid,
    pub action_type: StewardActionType,
    pub target_id: Uuid,
    pub steward_membership_id: Uuid,
    pub key_epoch: i32,
    pub reason_ct_b64: String,
    /// Role the vote binds to (promote_steward / demote_steward); null otherwise.
    pub new_role: Option<MemberRole>,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

pub async fn list_approvals(
    State(state): State<AppState>,
    session: AuthSession,
    Path(space_id): Path<Uuid>,
) -> ApiResult<Json<Vec<StewardApprovalDto>>> {
    let (mut tx, me) = begin_space_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::ViewSpace)?;

    #[allow(clippy::type_complexity)]
    let rows: Vec<(
        Uuid,
        StewardActionType,
        Uuid,
        Uuid,
        i32,
        Vec<u8>,
        Option<MemberRole>,
        DateTime<Utc>,
        DateTime<Utc>,
    )> = sqlx::query_as(
        r#"
        SELECT sa.id, sa.action_type, sa.target_id, sa.steward_membership_id, sa.key_epoch,
               sa.reason_ct, sa.new_role, sa.expires_at, sa.created_at
        FROM steward_approvals sa
        JOIN space_memberships sm
          ON sm.id = sa.steward_membership_id AND sm.status = 'active' AND sm.role = 'steward'
        WHERE sa.space_id = $1 AND sa.expires_at > now()
        ORDER BY sa.created_at DESC
        "#,
    )
    .bind(space_id)
    .fetch_all(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(Json(
        rows.into_iter()
            .map(
                |(
                    id,
                    action_type,
                    target_id,
                    steward_membership_id,
                    key_epoch,
                    reason_ct,
                    new_role,
                    expires_at,
                    created_at,
                )| {
                    StewardApprovalDto {
                        id,
                        action_type,
                        target_id,
                        steward_membership_id,
                        key_epoch,
                        reason_ct_b64: encode_b64(&reason_ct),
                        new_role,
                        expires_at,
                        created_at,
                    }
                },
            )
            .collect(),
    ))
}

pub async fn cast_approval(
    State(state): State<AppState>,
    session: AuthSession,
    Path(space_id): Path<Uuid>,
    Json(req): Json<CastApprovalRequest>,
) -> ApiResult<Json<CastApprovalResponse>> {
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::CastStewardQuorum)?;
    ensure_current_epoch(me.current_space_epoch, req.key_epoch)?;
    let reason_ct = decode_b64(&req.reason_ct_b64, "reason_ct_b64")?;

    // Serialize all governance decisions in this space so two concurrent votes
    // cannot both observe "quorum not yet reached" (or both execute).
    lock_space_graph(&mut tx, space_id).await?;

    sqlx::query("DELETE FROM steward_approvals WHERE space_id = $1 AND expires_at <= now()")
        .bind(space_id)
        .execute(&mut *tx)
        .await?;

    let (required, steward_count) = required_steward_quorum(&mut tx, space_id).await?;
    let new_role = validate_target(&mut tx, space_id, &req, steward_count).await?;

    sqlx::query(
        r#"
        INSERT INTO steward_approvals (
          space_id, action_type, target_id, steward_membership_id, key_epoch, reason_ct, new_role
        ) VALUES ($1, $2, $3, $4, $5, $6, $7)
        ON CONFLICT (action_type, target_id, steward_membership_id)
        DO UPDATE SET reason_ct = EXCLUDED.reason_ct,
                      key_epoch = EXCLUDED.key_epoch,
                      new_role = EXCLUDED.new_role,
                      expires_at = now() + interval '7 days'
        "#,
    )
    .bind(space_id)
    .bind(req.action_type)
    .bind(req.target_id)
    .bind(me.id)
    .bind(req.key_epoch)
    .bind(&reason_ct)
    .bind(new_role)
    .execute(&mut *tx)
    .await?;

    // Only votes from CURRENTLY active stewards that agree on the exact outcome count.
    let count: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(*) FROM steward_approvals sa
        JOIN space_memberships sm
          ON sm.id = sa.steward_membership_id
         AND sm.space_id = sa.space_id
         AND sm.status = 'active'
         AND sm.role = 'steward'
        WHERE sa.space_id = $1 AND sa.action_type = $2 AND sa.target_id = $3
          AND sa.expires_at > now()
          AND sa.new_role IS NOT DISTINCT FROM $4
        "#,
    )
    .bind(space_id)
    .bind(req.action_type)
    .bind(req.target_id)
    .bind(new_role)
    .fetch_one(&mut *tx)
    .await?;

    let mut executed = false;
    let mut orphaned = None;

    if count >= required {
        match req.action_type {
            StewardActionType::DeleteSpace => {
                sqlx::query("DELETE FROM spaces WHERE id = $1")
                    .bind(space_id)
                    .execute(&mut *tx)
                    .await?;
                tx.commit().await?;
                return Ok(Json(CastApprovalResponse {
                    action_type: req.action_type,
                    target_id: req.target_id,
                    approvals_count: count,
                    required_count: required,
                    executed: true,
                    orphaned_paramount_objections: None,
                }));
            }
            StewardActionType::RemoveSteward => {
                orphaned = Some(perform_revoke(&mut tx, space_id, me.id, req.target_id).await?);
            }
            StewardActionType::DemoteSteward | StewardActionType::PromoteSteward => {
                let role = new_role.ok_or_else(|| {
                    ApiError::Internal("role change approval without new_role".to_string())
                })?;
                let updated = sqlx::query(
                    "UPDATE space_memberships SET role = $1, updated_at = now() WHERE id = $2 AND space_id = $3 AND status = 'active'",
                )
                .bind(role)
                .bind(req.target_id)
                .bind(space_id)
                .execute(&mut *tx)
                .await?
                .rows_affected();
                if updated == 0 {
                    return Err(ApiError::NotFound(
                        "Active membership not found".to_string(),
                    ));
                }
                let event = if req.action_type == StewardActionType::PromoteSteward {
                    "membership.steward_promoted"
                } else {
                    "membership.steward_demoted"
                };
                record_activity(
                    &mut tx,
                    space_id,
                    me.id,
                    event,
                    "membership",
                    req.target_id,
                    serde_json::json!({ "role": role }),
                )
                .await?;
            }
            StewardActionType::ShredCircle => {
                perform_shred_circle(&mut tx, space_id, req.target_id).await?;
            }
            StewardActionType::ProceedUnderDissent => {
                perform_proceed_under_dissent(&mut tx, space_id, me.id, req.target_id).await?;
            }
        }
        executed = true;
        // A decision is consumed by its execution; stale votes must not re-trigger it.
        sqlx::query(
            "DELETE FROM steward_approvals WHERE space_id = $1 AND action_type = $2 AND target_id = $3",
        )
        .bind(space_id)
        .bind(req.action_type)
        .bind(req.target_id)
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;

    Ok(Json(CastApprovalResponse {
        action_type: req.action_type,
        target_id: req.target_id,
        approvals_count: count,
        required_count: required,
        executed,
        orphaned_paramount_objections: orphaned,
    }))
}

/// Checks that the approval's target exists in this space and is a valid subject
/// for the action, and returns the role the action binds to (role changes only).
async fn validate_target(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    space_id: Uuid,
    req: &CastApprovalRequest,
    steward_count: i64,
) -> ApiResult<Option<MemberRole>> {
    match req.action_type {
        StewardActionType::DeleteSpace => {
            if req.target_id != space_id {
                return Err(ApiError::BadRequest(
                    "delete_space target_id must equal space_id".to_string(),
                ));
            }
            Ok(None)
        }
        StewardActionType::RemoveSteward | StewardActionType::DemoteSteward => {
            let role: Option<MemberRole> = sqlx::query_scalar(
                "SELECT role FROM space_memberships WHERE id = $1 AND space_id = $2 AND status = 'active'",
            )
            .bind(req.target_id)
            .bind(space_id)
            .fetch_optional(&mut **tx)
            .await?;
            if role != Some(MemberRole::Steward) {
                return Err(ApiError::NotFound(
                    "Target is not an active steward of this space".to_string(),
                ));
            }
            if steward_count <= 1 {
                return Err(ApiError::conflict(
                    "SOLE_STEWARD_LOCKOUT",
                    "Cannot remove or demote the sole active steward",
                ));
            }
            if req.action_type == StewardActionType::RemoveSteward {
                if req.new_role.is_some() {
                    return Err(ApiError::BadRequest(
                        "new_role is only valid for demote_steward".to_string(),
                    ));
                }
                return Ok(None);
            }
            match req.new_role.unwrap_or(MemberRole::Member) {
                MemberRole::Steward => Err(ApiError::BadRequest(
                    "demote_steward new_role must be coordinator, member or observer".to_string(),
                )),
                r => Ok(Some(r)),
            }
        }
        StewardActionType::PromoteSteward => {
            let role: Option<MemberRole> = sqlx::query_scalar(
                "SELECT role FROM space_memberships WHERE id = $1 AND space_id = $2 AND status = 'active'",
            )
            .bind(req.target_id)
            .bind(space_id)
            .fetch_optional(&mut **tx)
            .await?;
            match role {
                None => Err(ApiError::NotFound(
                    "Target is not an active member of this space".to_string(),
                )),
                Some(MemberRole::Steward) => Err(ApiError::conflict(
                    "ALREADY_STEWARD",
                    "Target is already a steward",
                )),
                Some(_) => {
                    if matches!(req.new_role, Some(r) if r != MemberRole::Steward) {
                        return Err(ApiError::BadRequest(
                            "promote_steward always grants the steward role".to_string(),
                        ));
                    }
                    Ok(Some(MemberRole::Steward))
                }
            }
        }
        StewardActionType::ShredCircle => {
            let exists: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM circles WHERE id = $1 AND space_id = $2)",
            )
            .bind(req.target_id)
            .bind(space_id)
            .fetch_one(&mut **tx)
            .await?;
            if !exists {
                return Err(ApiError::NotFound("Circle not found".to_string()));
            }
            Ok(None)
        }
        StewardActionType::ProceedUnderDissent => {
            let exists: bool = sqlx::query_scalar(
                r#"
                SELECT EXISTS (
                  SELECT 1 FROM objections WHERE id = $1 AND space_id = $2
                    AND status IN ('open', 'in_discussion', 'overdue', 'escalated')
                )
                "#,
            )
            .bind(req.target_id)
            .bind(space_id)
            .fetch_one(&mut **tx)
            .await?;
            if !exists {
                return Err(ApiError::NotFound("Open objection not found".to_string()));
            }
            Ok(None)
        }
    }
}
