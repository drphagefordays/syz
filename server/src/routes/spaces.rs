use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    db::{begin_space_tx, begin_user_tx, record_activity, required_steward_quorum, AppState},
    error::{ApiError, ApiResult},
    middleware::auth::AuthSession,
    models::{
        decode_b64, encode_b64, KeyEnvelopeInput, MemberRole, MembershipStatus, CIPHER_SUITE_V1,
    },
    rbac::{require_permission, Permission},
};

#[derive(Deserialize)]
pub struct CreateSpaceRequest {
    pub space_id: Uuid,
    pub membership_id: Uuid,
    pub cipher_suite: String,
    pub payload_ct_b64: String,
    pub alias_ct_b64: String,
    pub founder_envelope: KeyEnvelopeInput,
}

#[derive(Serialize)]
pub struct SpaceSummaryDto {
    pub space_id: Uuid,
    pub membership_id: Uuid,
    pub role: MemberRole,
    pub membership_status: MembershipStatus,
    pub current_key_epoch: Option<i32>,
    pub key_epoch: Option<i32>,
    pub cipher_suite: Option<String>,
    pub payload_ct_b64: Option<String>,
    pub alias_ct_b64: Option<String>,
    pub pending_approval_count: i64,
    pub active_steward_count: i64,
    /// M-6: set when someone who held the space key lost access; cleared by rotation.
    pub rotation_required_since: Option<DateTime<Utc>>,
}

#[derive(Serialize)]
pub struct CreateSpaceResponse {
    pub space_id: Uuid,
    pub membership_id: Uuid,
    pub current_key_epoch: i32,
}

pub async fn create_space(
    State(state): State<AppState>,
    session: AuthSession,
    Json(req): Json<CreateSpaceRequest>,
) -> ApiResult<(StatusCode, Json<CreateSpaceResponse>)> {
    if req.cipher_suite != CIPHER_SUITE_V1 {
        return Err(ApiError::BadRequest(format!(
            "Unsupported cipher_suite '{}'",
            req.cipher_suite
        )));
    }
    if req.founder_envelope.recipient_membership_id != req.membership_id
        || req.founder_envelope.scope_id != req.space_id
        || req.founder_envelope.key_epoch != 1
    {
        return Err(ApiError::BadRequest(
            "founder_envelope must target the founding membership and space epoch 1".to_string(),
        ));
    }

    let payload_ct = decode_b64(&req.payload_ct_b64, "payload_ct_b64")?;
    let alias_ct = decode_b64(&req.alias_ct_b64, "alias_ct_b64")?;
    let wrapped_key = decode_b64(&req.founder_envelope.wrapped_key_b64, "wrapped_key_b64")?;
    let signature = decode_b64(&req.founder_envelope.signature_b64, "signature_b64")?;

    let mut tx = begin_user_tx(&state.pool, session.user_id).await?;
    sqlx::query("SELECT set_config('app.current_space_id', $1, true)")
        .bind(req.space_id.to_string())
        .execute(&mut *tx)
        .await?;

    sqlx::query("SELECT syz_create_space_with_founder($1, $2, $3, $4, $5, $6)")
        .bind(req.space_id)
        .bind(req.membership_id)
        .bind(session.user_id)
        .bind(&req.cipher_suite)
        .bind(&payload_ct)
        .bind(&alias_ct)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            if let sqlx::Error::Database(db_err) = &e {
                if db_err.code().as_deref() == Some("23505") {
                    return ApiError::conflict("DUPLICATE_ID", "Space or membership ID exists");
                }
            }
            ApiError::Database(e)
        })?;

    sqlx::query(
        r#"
        INSERT INTO key_envelopes (
          space_id, scope_type, scope_id, key_epoch, cipher_suite,
          recipient_membership_id, wrapped_key, wrapped_by_membership_id, signature
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
        "#,
    )
    .bind(req.space_id)
    .bind(req.founder_envelope.scope_type)
    .bind(req.founder_envelope.scope_id)
    .bind(req.founder_envelope.key_epoch)
    .bind(&req.founder_envelope.cipher_suite)
    .bind(req.membership_id)
    .bind(&wrapped_key)
    .bind(req.membership_id)
    .bind(&signature)
    .execute(&mut *tx)
    .await?;

    record_activity(
        &mut tx,
        req.space_id,
        req.membership_id,
        "space.created",
        "space",
        req.space_id,
        serde_json::json!({}),
    )
    .await?;

    tx.commit().await?;

    Ok((
        StatusCode::CREATED,
        Json(CreateSpaceResponse {
            space_id: req.space_id,
            membership_id: req.membership_id,
            current_key_epoch: 1,
        }),
    ))
}

pub async fn list_my_spaces(
    State(state): State<AppState>,
    session: AuthSession,
) -> ApiResult<Json<Vec<SpaceSummaryDto>>> {
    let mut tx = begin_user_tx(&state.pool, session.user_id).await?;

    // Active memberships join `spaces` (RLS permits active members);
    // pending_approval memberships return NULL space payload so nothing leaks pre-approval.
    let rows: Vec<(
        Uuid,
        Uuid,
        MemberRole,
        MembershipStatus,
        Option<i32>,
        Option<i32>,
        Option<String>,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        Option<DateTime<Utc>>,
    )> = sqlx::query_as(
        r#"
        SELECT sm.space_id, sm.id, sm.role, sm.status,
               s.current_key_epoch, s.key_epoch, s.cipher_suite, s.payload_ct, sm.alias_ct,
               s.rotation_required_since
        FROM space_memberships sm
        LEFT JOIN spaces s ON s.id = sm.space_id AND sm.status = 'active'
        WHERE sm.user_id = $1 AND sm.status IN ('active', 'pending_approval')
        ORDER BY sm.created_at DESC
        "#,
    )
    .bind(session.user_id)
    .fetch_all(&mut *tx)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for (space_id, membership_id, role, status, cur_ep, ep, suite, payload, alias, rot) in rows {
        let mut pending_count = 0i64;
        let mut steward_count = 0i64;
        if status == MembershipStatus::Active {
            sqlx::query("SELECT set_config('app.current_space_id', $1, true)")
                .bind(space_id.to_string())
                .execute(&mut *tx)
                .await?;
            let (_, sc) = required_steward_quorum(&mut tx, space_id).await?;
            steward_count = sc;
            if role == MemberRole::Steward {
                pending_count = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM space_memberships WHERE space_id = $1 AND status = 'pending_approval'",
                )
                .bind(space_id)
                .fetch_one(&mut *tx)
                .await?;
            }
        }
        out.push(SpaceSummaryDto {
            space_id,
            membership_id,
            role,
            membership_status: status,
            current_key_epoch: cur_ep,
            key_epoch: ep,
            cipher_suite: suite,
            payload_ct_b64: payload.as_deref().map(encode_b64),
            alias_ct_b64: alias.as_deref().map(encode_b64),
            pending_approval_count: pending_count,
            active_steward_count: steward_count,
            rotation_required_since: rot,
        });
    }

    tx.commit().await?;
    Ok(Json(out))
}

pub async fn get_space(
    State(state): State<AppState>,
    session: AuthSession,
    Path(space_id): Path<Uuid>,
) -> ApiResult<Json<SpaceSummaryDto>> {
    let (mut tx, me) = begin_space_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::ViewSpace)?;

    let (cur_ep, ep, suite, payload, rot): (i32, i32, String, Vec<u8>, Option<DateTime<Utc>>) =
        sqlx::query_as(
        "SELECT current_key_epoch, key_epoch, cipher_suite, payload_ct, rotation_required_since FROM spaces WHERE id = $1",
    )
    .bind(space_id)
    .fetch_one(&mut *tx)
    .await?;

    let alias: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT alias_ct FROM space_memberships WHERE id = $1")
            .bind(me.id)
            .fetch_one(&mut *tx)
            .await?;

    let (_, steward_count) = required_steward_quorum(&mut tx, space_id).await?;
    let pending_count = if me.role == MemberRole::Steward {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM space_memberships WHERE space_id = $1 AND status = 'pending_approval'",
        )
        .bind(space_id)
        .fetch_one(&mut *tx)
        .await?
    } else {
        0
    };

    tx.commit().await?;

    Ok(Json(SpaceSummaryDto {
        space_id,
        membership_id: me.id,
        role: me.role,
        membership_status: MembershipStatus::Active,
        current_key_epoch: Some(cur_ep),
        key_epoch: Some(ep),
        cipher_suite: Some(suite),
        payload_ct_b64: Some(encode_b64(&payload)),
        alias_ct_b64: alias.as_deref().map(encode_b64),
        pending_approval_count: pending_count,
        active_steward_count: steward_count,
        rotation_required_since: rot,
    }))
}
