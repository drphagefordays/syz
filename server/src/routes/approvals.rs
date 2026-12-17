use axum::{
    extract::{Path, State},
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    db::{
        begin_space_tx, ensure_current_epoch, record_activity, required_steward_quorum, AppState,
    },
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

    let rows: Vec<(
        Uuid,
        StewardActionType,
        Uuid,
        Uuid,
        i32,
        Vec<u8>,
        DateTime<Utc>,
        DateTime<Utc>,
    )> = sqlx::query_as(
        r#"
        SELECT id, action_type, target_id, steward_membership_id, key_epoch,
               reason_ct, expires_at, created_at
        FROM steward_approvals
        WHERE space_id = $1 AND expires_at > now()
        ORDER BY created_at DESC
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
    let (mut tx, me) = begin_space_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::CastStewardQuorum)?;
    ensure_current_epoch(me.current_space_epoch, req.key_epoch)?;
    let reason_ct = decode_b64(&req.reason_ct_b64, "reason_ct_b64")?;

    if req.action_type == StewardActionType::DeleteSpace && req.target_id != space_id {
        return Err(ApiError::BadRequest(
            "delete_space target_id must equal space_id".to_string(),
        ));
    }

    let (required, steward_count) = required_steward_quorum(&mut tx, space_id).await?;
    if matches!(
        req.action_type,
        StewardActionType::RemoveSteward | StewardActionType::DemoteSteward
    ) && steward_count <= 1
    {
        return Err(ApiError::conflict(
            "SOLE_STEWARD_LOCKOUT",
            "Cannot remove or demote the sole active steward",
        ));
    }

    sqlx::query(
        r#"
        INSERT INTO steward_approvals (
          space_id, action_type, target_id, steward_membership_id, key_epoch, reason_ct
        ) VALUES ($1, $2, $3, $4, $5, $6)
        ON CONFLICT (action_type, target_id, steward_membership_id)
        DO UPDATE SET reason_ct = EXCLUDED.reason_ct,
                      key_epoch = EXCLUDED.key_epoch,
                      expires_at = now() + interval '7 days'
        "#,
    )
    .bind(space_id)
    .bind(req.action_type)
    .bind(req.target_id)
    .bind(me.id)
    .bind(req.key_epoch)
    .bind(&reason_ct)
    .execute(&mut *tx)
    .await?;

    let count: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(*) FROM steward_approvals
        WHERE space_id = $1 AND action_type = $2 AND target_id = $3 AND expires_at > now()
        "#,
    )
    .bind(space_id)
    .bind(req.action_type)
    .bind(req.target_id)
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
                executed = true;
            }
            StewardActionType::RemoveSteward => {
                orphaned = Some(perform_revoke(&mut tx, space_id, me.id, req.target_id).await?);
                sqlx::query(
                    "DELETE FROM steward_approvals WHERE space_id = $1 AND action_type = $2 AND target_id = $3",
                )
                .bind(space_id)
                .bind(req.action_type)
                .bind(req.target_id)
                .execute(&mut *tx)
                .await?;
                executed = true;
            }
            StewardActionType::DemoteSteward => {
                let next_role = match req.new_role {
                    Some(MemberRole::Steward) => MemberRole::Member,
                    Some(r) => r,
                    None => MemberRole::Member,
                };
                sqlx::query(
                    "UPDATE space_memberships SET role = $1, updated_at = now() WHERE id = $2 AND space_id = $3",
                )
                .bind(next_role)
                .bind(req.target_id)
                .bind(space_id)
                .execute(&mut *tx)
                .await?;
                record_activity(
                    &mut tx,
                    space_id,
                    me.id,
                    "membership.steward_demoted",
                    "membership",
                    req.target_id,
                    serde_json::json!({ "role": next_role }),
                )
                .await?;
                executed = true;
            }
            StewardActionType::ShredCircle => {
                perform_shred_circle(&mut tx, space_id, req.target_id).await?;
                executed = true;
            }
            StewardActionType::ProceedUnderDissent => {
                perform_proceed_under_dissent(&mut tx, space_id, me.id, req.target_id).await?;
                executed = true;
            }
        }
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
