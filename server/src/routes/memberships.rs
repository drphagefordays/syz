use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    db::{
        begin_space_tx, begin_space_write_tx, ensure_current_epoch, record_activity,
        required_steward_quorum, AppState,
    },
    domain::{
        graph::lock_space_graph,
        validate::{
            check_envelope_shape, circle_current_epoch, ensure_circles_visible,
            ensure_no_duplicate_envelopes, insert_envelopes,
        },
    },
    error::{ApiError, ApiResult},
    middleware::auth::AuthSession,
    models::{decode_b64, encode_b64, KeyEnvelopeInput, MemberRole, MembershipStatus, ScopeType},
    rbac::{require_permission, Permission},
};

#[derive(Serialize)]
pub struct MembershipDto {
    pub id: Uuid,
    pub user_id: Uuid,
    pub role: MemberRole,
    pub status: MembershipStatus,
    pub key_epoch: Option<i32>,
    pub alias_ct_b64: Option<String>,
    pub invite_id: Option<Uuid>,
    pub invite_label_ct_b64: Option<String>,
    pub invite_label_epoch: Option<i32>,
    pub identity_enc_pub_b64: String,
    pub identity_sig_pub_b64: String,
    pub last_seen_day: NaiveDate,
    pub approved_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Deserialize)]
pub struct ApproveMembershipRequest {
    pub envelopes: Vec<KeyEnvelopeInput>,
    #[serde(default)]
    pub target_circle_ids: Vec<Uuid>,
}

#[derive(Deserialize)]
pub struct UpdateMyAliasRequest {
    pub key_epoch: i32,
    pub alias_ct_b64: String,
}

#[derive(Deserialize)]
pub struct UpdateRoleRequest {
    pub role: MemberRole,
}

#[derive(Serialize)]
pub struct RevokeMembershipResponse {
    pub revoked_membership_id: Uuid,
    pub orphaned_paramount_objections: i64,
    pub rotate_epoch_recommended: bool,
}

pub async fn list_memberships(
    State(state): State<AppState>,
    session: AuthSession,
    Path(space_id): Path<Uuid>,
) -> ApiResult<Json<Vec<MembershipDto>>> {
    let (mut tx, me) = begin_space_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::ViewSpace)?;

    let include_invite_labels = me.role == MemberRole::Steward;
    let rows: Vec<(
        Uuid,
        Uuid,
        MemberRole,
        MembershipStatus,
        Option<i32>,
        Option<Vec<u8>>,
        Option<Uuid>,
        Option<Vec<u8>>,
        Option<i32>,
        Vec<u8>,
        Vec<u8>,
        NaiveDate,
        Option<DateTime<Utc>>,
        DateTime<Utc>,
    )> = sqlx::query_as(
        r#"
        SELECT sm.id, sm.user_id, sm.role, sm.status, sm.key_epoch, sm.alias_ct,
               CASE WHEN $2 THEN sm.invite_id ELSE NULL END,
               CASE WHEN $2 THEN i.label_ct ELSE NULL END,
               CASE WHEN $2 THEN i.key_epoch ELSE NULL END,
               u.identity_enc_pub, u.identity_sig_pub,
               sm.last_seen_day, sm.approved_at, sm.created_at
        FROM space_memberships sm
        JOIN users u ON u.id = sm.user_id
        LEFT JOIN invites i ON i.id = sm.invite_id
        WHERE sm.space_id = $1 AND sm.status IN ('active', 'pending_approval')
        ORDER BY sm.status ASC, sm.created_at ASC
        "#,
    )
    .bind(space_id)
    .bind(include_invite_labels)
    .fetch_all(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(Json(
        rows.into_iter()
            .map(
                |(
                    id,
                    user_id,
                    role,
                    status,
                    key_epoch,
                    alias_ct,
                    invite_id,
                    invite_label_ct,
                    invite_label_epoch,
                    enc_pub,
                    sig_pub,
                    last_seen_day,
                    approved_at,
                    created_at,
                )| MembershipDto {
                    id,
                    user_id,
                    role,
                    status,
                    key_epoch,
                    alias_ct_b64: alias_ct.as_deref().map(encode_b64),
                    invite_id,
                    invite_label_ct_b64: invite_label_ct.as_deref().map(encode_b64),
                    invite_label_epoch,
                    identity_enc_pub_b64: encode_b64(&enc_pub),
                    identity_sig_pub_b64: encode_b64(&sig_pub),
                    last_seen_day,
                    approved_at,
                    created_at,
                },
            )
            .collect(),
    ))
}

pub async fn approve_membership(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, membership_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<ApproveMembershipRequest>,
) -> ApiResult<StatusCode> {
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::ApproveMembers)?;

    lock_space_graph(&mut tx, space_id).await?;

    let pending_role: Option<MemberRole> = sqlx::query_scalar(
        "SELECT role FROM space_memberships WHERE id = $1 AND space_id = $2 AND status = 'pending_approval' FOR UPDATE",
    )
    .bind(membership_id)
    .bind(space_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(pending_role) = pending_role else {
        return Err(ApiError::NotFound(
            "Pending membership not found".to_string(),
        ));
    };

    // H5: a steward-role invite must not bypass the 2-steward quorum.
    if pending_role == MemberRole::Steward {
        let (_, steward_count) = required_steward_quorum(&mut tx, space_id).await?;
        if steward_count >= 2 {
            return Err(ApiError::conflict(
                "QUORUM_REQUIRED",
                "Approve this person with a non-steward role, then propose promote_steward via /approvals",
            ));
        }
    }

    ensure_circles_visible(&mut tx, space_id, &req.target_circle_ids).await?;

    // H13: every envelope must be for this recipient, a scope they will hold,
    // and an epoch that exists. A current space-epoch envelope is mandatory, and
    // every target circle needs its current-epoch envelope.
    let mut checked = Vec::with_capacity(req.envelopes.len());
    let mut circle_epochs = std::collections::HashMap::new();
    for cid in &req.target_circle_ids {
        circle_epochs.insert(*cid, circle_current_epoch(&mut tx, space_id, *cid).await?);
    }
    for env in &req.envelopes {
        let c = check_envelope_shape(env)?;
        if c.recipient_membership_id != membership_id {
            return Err(ApiError::BadRequest(
                "Envelope recipient does not match target membership".to_string(),
            ));
        }
        match c.scope_type {
            ScopeType::Space => {
                if c.scope_id != space_id || c.key_epoch > me.current_space_epoch {
                    return Err(ApiError::BadRequest(
                        "Space envelope has wrong scope or a future epoch".to_string(),
                    ));
                }
            }
            ScopeType::Circle => {
                match circle_epochs.get(&c.scope_id) {
                    Some(cur) if c.key_epoch <= *cur => {}
                    _ => return Err(ApiError::BadRequest(
                        "Circle envelope must target one of target_circle_ids at an existing epoch"
                            .to_string(),
                    )),
                }
            }
        }
        checked.push(c);
    }
    ensure_no_duplicate_envelopes(&checked)?;

    let has_current_space_env = checked
        .iter()
        .any(|e| e.scope_type == ScopeType::Space && e.key_epoch == me.current_space_epoch);
    if !has_current_space_env {
        return Err(ApiError::key_epoch_stale(me.current_space_epoch, 0));
    }
    for (cid, cur) in &circle_epochs {
        let ok = checked.iter().any(|e| {
            e.scope_type == ScopeType::Circle && e.scope_id == *cid && e.key_epoch == *cur
        });
        if !ok {
            return Err(ApiError::conflict(
                "CIRCLE_ENVELOPE_MISSING",
                "Each target circle needs an envelope for its current key epoch",
            ));
        }
    }

    sqlx::query(
        r#"
        UPDATE space_memberships
        SET status = 'active', approved_by = $1, approved_at = now(), updated_at = now()
        WHERE id = $2 AND space_id = $3 AND status = 'pending_approval'
        "#,
    )
    .bind(me.id)
    .bind(membership_id)
    .bind(space_id)
    .execute(&mut *tx)
    .await?;

    insert_envelopes(&mut tx, space_id, me.id, &checked).await?;

    for circle_id in &req.target_circle_ids {
        sqlx::query(
            "INSERT INTO circle_memberships (space_id, circle_id, membership_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
        )
        .bind(space_id)
        .bind(circle_id)
        .bind(membership_id)
        .execute(&mut *tx)
        .await?;
    }

    record_activity(
        &mut tx,
        space_id,
        me.id,
        "membership.approved",
        "membership",
        membership_id,
        serde_json::json!({ "envelope_count": req.envelopes.len() }),
    )
    .await?;

    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn update_my_alias(
    State(state): State<AppState>,
    session: AuthSession,
    Path(space_id): Path<Uuid>,
    Json(req): Json<UpdateMyAliasRequest>,
) -> ApiResult<StatusCode> {
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    ensure_current_epoch(me.current_space_epoch, req.key_epoch)?;
    let alias_ct = decode_b64(&req.alias_ct_b64, "alias_ct_b64")?;

    sqlx::query(
        "UPDATE space_memberships SET key_epoch = $1, alias_ct = $2, updated_at = now() WHERE id = $3",
    )
    .bind(req.key_epoch)
    .bind(&alias_ct)
    .bind(me.id)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn update_role(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, membership_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<UpdateRoleRequest>,
) -> ApiResult<StatusCode> {
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::ApproveMembers)?;

    lock_space_graph(&mut tx, space_id).await?;
    let current_role: Option<MemberRole> = sqlx::query_scalar(
        "SELECT role FROM space_memberships WHERE id = $1 AND space_id = $2 AND status = 'active' FOR UPDATE",
    )
    .bind(membership_id)
    .bind(space_id)
    .fetch_optional(&mut *tx)
    .await?;

    let Some(current_role) = current_role else {
        return Err(ApiError::NotFound(
            "Active membership not found".to_string(),
        ));
    };

    if current_role == MemberRole::Steward && req.role != MemberRole::Steward {
        return Err(ApiError::conflict(
            "QUORUM_REQUIRED",
            "Demoting a steward requires submitting a demote_steward approval via /approvals",
        ));
    }
    if current_role == req.role {
        tx.commit().await?;
        return Ok(StatusCode::NO_CONTENT);
    }
    // H5: promotion to steward is governed by the same quorum as demotion.
    if req.role == MemberRole::Steward {
        let (_, steward_count) = required_steward_quorum(&mut tx, space_id).await?;
        if steward_count >= 2 {
            return Err(ApiError::conflict(
                "QUORUM_REQUIRED",
                "Promoting to steward requires a promote_steward approval via /approvals",
            ));
        }
    }

    sqlx::query(
        "UPDATE space_memberships SET role = $1, updated_at = now() WHERE id = $2 AND space_id = $3",
    )
        .bind(req.role)
        .bind(membership_id)
        .bind(space_id)
        .execute(&mut *tx)
        .await?;

    record_activity(
        &mut tx,
        space_id,
        me.id,
        "membership.role_changed",
        "membership",
        membership_id,
        serde_json::json!({ "role": req.role }),
    )
    .await?;

    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn revoke_membership(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, membership_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<RevokeMembershipResponse>> {
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::RemoveMembers)?;
    lock_space_graph(&mut tx, space_id).await?;

    let target_role: Option<(MemberRole, MembershipStatus)> = sqlx::query_as(
        "SELECT role, status FROM space_memberships WHERE id = $1 AND space_id = $2",
    )
    .bind(membership_id)
    .bind(space_id)
    .fetch_optional(&mut *tx)
    .await?;

    let Some((role, status)) = target_role else {
        return Err(ApiError::NotFound("Membership not found".to_string()));
    };
    if status == MembershipStatus::Revoked {
        return Err(ApiError::NotFound("Membership already revoked".to_string()));
    }

    if role == MemberRole::Steward && status == MembershipStatus::Active {
        let (_, steward_count) = required_steward_quorum(&mut tx, space_id).await?;
        if steward_count <= 1 {
            return Err(ApiError::conflict(
                "SOLE_STEWARD_LOCKOUT",
                "Cannot remove the last active steward. Appoint a co-steward first.",
            ));
        }
        return Err(ApiError::conflict(
            "QUORUM_REQUIRED",
            "Removing a steward requires a 2-steward cosign via /approvals (remove_steward)",
        ));
    }

    let orphaned = perform_revoke(&mut tx, space_id, me.id, membership_id).await?;
    tx.commit().await?;

    Ok(Json(RevokeMembershipResponse {
        revoked_membership_id: membership_id,
        orphaned_paramount_objections: orphaned,
        rotate_epoch_recommended: status == MembershipStatus::Active,
    }))
}

pub async fn perform_revoke(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    space_id: Uuid,
    actor_id: Uuid,
    membership_id: Uuid,
) -> ApiResult<i64> {
    // C3: envelope/circle-membership removal goes through a SECURITY DEFINER helper;
    // plain DELETEs were filtered to zero rows by the SELECT policies. Must run
    // before the status change (the actor may be the revoked steward themself).
    sqlx::query("SELECT syz_remove_member_access($1, $2, NULL)")
        .bind(space_id)
        .bind(membership_id)
        .execute(&mut **tx)
        .await?;

    sqlx::query(
        "UPDATE space_memberships SET status = 'revoked', updated_at = now() WHERE id = $1 AND space_id = $2",
    )
    .bind(membership_id)
    .bind(space_id)
    .execute(&mut **tx)
    .await?;

    sqlx::query("DELETE FROM steward_approvals WHERE space_id = $1 AND steward_membership_id = $2")
        .bind(space_id)
        .bind(membership_id)
        .execute(&mut **tx)
        .await?;

    let orphaned: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(*) FROM objections
        WHERE space_id = $1
          AND raised_by_membership_id = $2
          AND deleted_at IS NULL
          AND severity = 'paramount_blocking'
          AND status IN ('open', 'in_discussion', 'overdue', 'escalated')
        "#,
    )
    .bind(space_id)
    .bind(membership_id)
    .fetch_one(&mut **tx)
    .await?;

    record_activity(
        tx,
        space_id,
        actor_id,
        "membership.revoked",
        "membership",
        membership_id,
        serde_json::json!({ "orphaned_paramount_objections": orphaned }),
    )
    .await?;

    Ok(orphaned)
}
