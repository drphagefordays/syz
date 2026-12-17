use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Duration, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    db::{
        begin_space_tx, begin_space_write_tx, begin_user_tx, ensure_writable_epoch,
        record_activity, required_steward_quorum, AppState,
    },
    domain::validate::ensure_circles_visible,
    error::{ApiError, ApiResult},
    middleware::auth::{hash_token, AuthSession},
    models::{decode_b64, encode_b64, MemberRole, MembershipStatus},
    rbac::{require_permission, Permission},
};

#[derive(Deserialize)]
pub struct CreateInviteRequest {
    pub invite_id: Uuid,
    pub role: MemberRole,
    #[serde(default)]
    pub target_circle_ids: Vec<Uuid>,
    pub key_epoch: i32,
    pub label_ct_b64: String,
    #[serde(default = "default_ttl_hours")]
    pub ttl_hours: i64,
}

fn default_ttl_hours() -> i64 {
    168 // 7 days
}

#[derive(Serialize)]
pub struct CreateInviteResponse {
    pub id: Uuid,
    /// Raw opaque token returned ONCE to the creating steward (never stored plaintext).
    pub token: String,
    pub invite_path: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Serialize)]
pub struct InviteDto {
    pub id: Uuid,
    pub role: MemberRole,
    pub target_circle_ids: Vec<Uuid>,
    pub key_epoch: i32,
    pub label_ct_b64: String,
    pub expires_at: DateTime<Utc>,
    pub claimed_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Deserialize)]
pub struct ClaimInviteRequest {
    pub token: String,
}

#[derive(Serialize)]
pub struct ClaimInviteResponse {
    pub space_id: Uuid,
    pub membership_id: Uuid,
    pub role: MemberRole,
    pub status: MembershipStatus,
}

pub async fn create_invite(
    State(state): State<AppState>,
    session: AuthSession,
    Path(space_id): Path<Uuid>,
    Json(req): Json<CreateInviteRequest>,
) -> ApiResult<(StatusCode, Json<CreateInviteResponse>)> {
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::ManageInvites)?;
    ensure_writable_epoch(
        &mut tx,
        space_id,
        crate::models::ScopeType::Space,
        space_id,
        me.current_space_epoch,
        req.key_epoch,
        1,
    )
    .await?;

    let ttl = req.ttl_hours.clamp(1, 24 * 30);
    let label_ct = decode_b64(&req.label_ct_b64, "label_ct_b64")?;

    // C2: target circles must be real, visible circles of THIS space.
    ensure_circles_visible(&mut tx, space_id, &req.target_circle_ids).await?;

    // H5: once two stewards exist, new stewards are only created via promote_steward quorum.
    if req.role == MemberRole::Steward {
        let (_, steward_count) = required_steward_quorum(&mut tx, space_id).await?;
        if steward_count >= 2 {
            return Err(ApiError::conflict(
                "QUORUM_REQUIRED",
                "Invite as coordinator/member, then propose promote_steward via /approvals",
            ));
        }
    }

    let mut raw = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut raw);
    let token = URL_SAFE_NO_PAD.encode(raw);
    let token_sha = hash_token(&token);
    let expires_at = Utc::now() + Duration::hours(ttl);

    let invite_id: Uuid = sqlx::query_scalar(
        r#"
        INSERT INTO invites (
          id, space_id, token_sha256, role, target_circle_ids, created_by,
          key_epoch, label_ct, expires_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
        RETURNING id
        "#,
    )
    .bind(req.invite_id)
    .bind(space_id)
    .bind(&token_sha)
    .bind(req.role)
    .bind(&req.target_circle_ids)
    .bind(me.id)
    .bind(req.key_epoch)
    .bind(&label_ct)
    .bind(expires_at)
    .fetch_one(&mut *tx)
    .await?;

    record_activity(
        &mut tx,
        space_id,
        me.id,
        "invite.created",
        "invite",
        invite_id,
        serde_json::json!({ "role": req.role }),
    )
    .await?;

    tx.commit().await?;

    // M-8: the token travels in the URL fragment, which browsers never send to the
    // server (no access logs, proxies or Referer headers see it).
    let invite_path = format!("/join/#{token}");
    Ok((
        StatusCode::CREATED,
        Json(CreateInviteResponse {
            id: invite_id,
            token,
            invite_path,
            expires_at,
        }),
    ))
}

pub async fn list_invites(
    State(state): State<AppState>,
    session: AuthSession,
    Path(space_id): Path<Uuid>,
) -> ApiResult<Json<Vec<InviteDto>>> {
    let (mut tx, me) = begin_space_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::ManageInvites)?;

    let rows: Vec<(
        Uuid,
        MemberRole,
        Vec<Uuid>,
        i32,
        Vec<u8>,
        DateTime<Utc>,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
        DateTime<Utc>,
    )> = sqlx::query_as(
        r#"
        SELECT id, role, target_circle_ids, key_epoch, label_ct,
               expires_at, claimed_at, revoked_at, created_at
        FROM invites
        WHERE space_id = $1
        ORDER BY created_at DESC
        LIMIT 100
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
                    role,
                    target_circle_ids,
                    key_epoch,
                    label_ct,
                    expires_at,
                    claimed_at,
                    revoked_at,
                    created_at,
                )| {
                    InviteDto {
                        id,
                        role,
                        target_circle_ids,
                        key_epoch,
                        label_ct_b64: encode_b64(&label_ct),
                        expires_at,
                        claimed_at,
                        revoked_at,
                        created_at,
                    }
                },
            )
            .collect(),
    ))
}

pub async fn revoke_invite(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, invite_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::ManageInvites)?;

    let updated = sqlx::query(
        "UPDATE invites SET revoked_at = now() WHERE id = $1 AND space_id = $2 AND revoked_at IS NULL",
    )
    .bind(invite_id)
    .bind(space_id)
    .execute(&mut *tx)
    .await?
    .rows_affected();

    if updated == 0 {
        return Err(ApiError::NotFound(
            "Invite not found or already revoked".to_string(),
        ));
    }

    record_activity(
        &mut tx,
        space_id,
        me.id,
        "invite.revoked",
        "invite",
        invite_id,
        serde_json::json!({}),
    )
    .await?;

    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn claim_invite(
    State(state): State<AppState>,
    session: AuthSession,
    Json(req): Json<ClaimInviteRequest>,
) -> ApiResult<Json<ClaimInviteResponse>> {
    let token_sha = hash_token(req.token.trim());
    let mut tx = begin_user_tx(&state.pool, session.user_id).await?;

    let row: Option<(Uuid, Uuid, MemberRole, MembershipStatus)> = sqlx::query_as(
        "SELECT space_id, membership_id, role, status FROM syz_claim_invite($1, $2)",
    )
    .bind(&token_sha)
    .bind(session.user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| {
        if let sqlx::Error::Database(db_err) = &e {
            if db_err.code().as_deref() == Some("23505") {
                return ApiError::conflict(
                    "ALREADY_MEMBER",
                    "You already belong to or have a pending request for this space",
                );
            }
        }
        ApiError::Database(e)
    })?;

    let Some((space_id, membership_id, role, status)) = row else {
        return Err(ApiError::NotFound(
            "Invite is invalid, expired, revoked, or already claimed".to_string(),
        ));
    };

    tx.commit().await?;
    Ok(Json(ClaimInviteResponse {
        space_id,
        membership_id,
        role,
        status,
    }))
}
