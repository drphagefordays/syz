use axum::{
    extract::{Path, State},
    Json,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    db::{begin_space_tx, begin_space_write_tx, record_activity, AppState},
    domain::validate::{
        check_envelope_shape, circle_current_epoch, ensure_no_duplicate_envelopes, insert_envelopes,
    },
    error::{ApiError, ApiResult},
    middleware::auth::AuthSession,
    models::{
        decode_b64, encode_b64, KeyEnvelopeDto, KeyEnvelopeInput, MembershipStatus, ScopeType,
    },
    rbac::{require_permission, Permission},
};

#[derive(Deserialize)]
pub struct RotateEpochRequest {
    pub scope_type: ScopeType,
    pub scope_id: Uuid,
    pub expected_current_epoch: i32,
    pub envelopes: Vec<KeyEnvelopeInput>,
}

#[derive(Serialize)]
pub struct RotateEpochResponse {
    pub scope_type: ScopeType,
    pub scope_id: Uuid,
    pub new_key_epoch: i32,
}

#[derive(Deserialize)]
pub struct ReencryptSpacePayloadRequest {
    pub key_epoch: i32,
    pub payload_ct_b64: String,
    pub prune_unused_epochs: Option<bool>,
}

#[derive(Serialize)]
pub struct ReencryptResponse {
    pub pruned_envelopes: u64,
}

pub async fn list_my_envelopes(
    State(state): State<AppState>,
    session: AuthSession,
    Path(space_id): Path<Uuid>,
) -> ApiResult<Json<Vec<KeyEnvelopeDto>>> {
    let (mut tx, _me) = begin_space_tx(&state.pool, session.user_id, space_id).await?;

    // C4: SECURITY DEFINER projection that still resolves the signer's public key when
    // the signer was revoked (RLS hides revoked memberships from non-stewards), and
    // C3: only returns circle envelopes while the caller is in that circle.
    #[allow(clippy::type_complexity)]
    let rows: Vec<(
        Uuid,
        ScopeType,
        Uuid,
        i32,
        String,
        Uuid,
        Uuid,
        Vec<u8>,
        MembershipStatus,
        Vec<u8>,
        Vec<u8>,
    )> = sqlx::query_as("SELECT * FROM syz_list_my_envelopes($1)")
        .bind(space_id)
        .fetch_all(&mut *tx)
        .await?;

    tx.commit().await?;

    Ok(Json(
        rows.into_iter()
            .map(
                |(
                    id,
                    scope_type,
                    scope_id,
                    key_epoch,
                    cipher_suite,
                    recipient_membership_id,
                    wrapped_by_membership_id,
                    signer_sig_pub,
                    signer_status,
                    wrapped_key,
                    signature,
                )| KeyEnvelopeDto {
                    id,
                    space_id,
                    scope_type,
                    scope_id,
                    key_epoch,
                    cipher_suite,
                    recipient_membership_id,
                    wrapped_by_membership_id,
                    wrapped_by_sig_pub_b64: encode_b64(&signer_sig_pub),
                    wrapped_by_status: signer_status,
                    wrapped_key_b64: encode_b64(&wrapped_key),
                    signature_b64: encode_b64(&signature),
                },
            )
            .collect(),
    ))
}

pub async fn rotate_epoch(
    State(state): State<AppState>,
    session: AuthSession,
    Path(space_id): Path<Uuid>,
    Json(req): Json<RotateEpochRequest>,
) -> ApiResult<Json<RotateEpochResponse>> {
    // Write tx = per-space lock held before any read (serializes rotations and writes).
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::RotateKeys)?;

    let (current_epoch, expected_recipients): (i32, Vec<Uuid>) = match req.scope_type {
        ScopeType::Space => {
            if req.scope_id != space_id {
                return Err(ApiError::BadRequest(
                    "scope_id must match space_id".to_string(),
                ));
            }
            let ep: i32 = sqlx::query_scalar("SELECT current_key_epoch FROM spaces WHERE id = $1")
                .bind(space_id)
                .fetch_one(&mut *tx)
                .await?;
            let members: Vec<Uuid> = sqlx::query_scalar(
                "SELECT id FROM space_memberships WHERE space_id = $1 AND status = 'active'",
            )
            .bind(space_id)
            .fetch_all(&mut *tx)
            .await?;
            (ep, members)
        }
        ScopeType::Circle => {
            let ep = circle_current_epoch(&mut tx, space_id, req.scope_id).await?;
            // H2: whoever generates the new circle key learns it, so only a member of
            // the circle may rotate it.
            let is_member: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM circle_memberships WHERE circle_id = $1 AND membership_id = $2)",
            )
            .bind(req.scope_id)
            .bind(me.id)
            .fetch_one(&mut *tx)
            .await?;
            if !is_member {
                return Err(ApiError::Forbidden(
                    "Only a member of the circle can rotate its key".to_string(),
                ));
            }
            let members: Vec<Uuid> = sqlx::query_scalar(
                r#"
                SELECT cm.membership_id FROM circle_memberships cm
                JOIN space_memberships sm ON sm.id = cm.membership_id AND sm.status = 'active'
                WHERE cm.space_id = $1 AND cm.circle_id = $2
                "#,
            )
            .bind(space_id)
            .bind(req.scope_id)
            .fetch_all(&mut *tx)
            .await?;
            (ep, members)
        }
    };

    if current_epoch != req.expected_current_epoch {
        return Err(ApiError::key_epoch_stale(
            current_epoch,
            req.expected_current_epoch,
        ));
    }
    let next_epoch = current_epoch + 1;

    let mut checked = Vec::with_capacity(req.envelopes.len());
    for env in &req.envelopes {
        let c = check_envelope_shape(env)?;
        if c.scope_type != req.scope_type || c.scope_id != req.scope_id || c.key_epoch != next_epoch
        {
            return Err(ApiError::BadRequest(
                "Every envelope must target the rotated scope and next key_epoch".to_string(),
            ));
        }
        checked.push(c);
    }
    ensure_no_duplicate_envelopes(&checked)?;

    // H2: the new key must reach exactly the current members — no one missing
    // (they would be locked out), no one extra (revoked/foreign/pending recipients).
    let sent: std::collections::HashSet<Uuid> =
        checked.iter().map(|c| c.recipient_membership_id).collect();
    let expected: std::collections::HashSet<Uuid> = expected_recipients.into_iter().collect();
    if sent != expected {
        let missing = expected.difference(&sent).count();
        let extra = sent.difference(&expected).count();
        return Err(ApiError::conflict(
            "RECIPIENTS_INCOMPLETE",
            format!(
                "Rotation must wrap the new key for exactly the current members ({missing} missing, {extra} not eligible). Reload the member list and retry."
            ),
        ));
    }

    insert_envelopes(&mut tx, space_id, me.id, &checked).await?;

    match req.scope_type {
        ScopeType::Space => {
            sqlx::query(
                "UPDATE spaces SET current_key_epoch = $1, rotation_required_since = NULL, payload_write_count = 0, updated_at = now() WHERE id = $2",
            )
            .bind(next_epoch)
            .bind(space_id)
            .execute(&mut *tx)
            .await?;
            // M11: rotating the space key also rotates the anonymous-stub salt, so
            // stub ids cannot be correlated across a membership change.
            sqlx::query("SELECT syz_rotate_stub_salt($1)")
                .bind(space_id)
                .execute(&mut *tx)
                .await?;
        }
        ScopeType::Circle => {
            sqlx::query(
                "UPDATE circles SET current_key_epoch = $1, rotation_required_since = NULL, payload_write_count = 0, updated_at = now() WHERE id = $2 AND space_id = $3",
            )
            .bind(next_epoch)
            .bind(req.scope_id)
            .bind(space_id)
            .execute(&mut *tx)
            .await?;
        }
    }

    record_activity(
        &mut tx,
        space_id,
        me.id,
        "keys.epoch_rotated",
        "key_epoch",
        req.scope_id,
        serde_json::json!({ "scope_type": req.scope_type, "new_key_epoch": next_epoch }),
    )
    .await?;

    tx.commit().await?;
    Ok(Json(RotateEpochResponse {
        scope_type: req.scope_type,
        scope_id: req.scope_id,
        new_key_epoch: next_epoch,
    }))
}

pub async fn reencrypt_space_and_prune(
    State(state): State<AppState>,
    session: AuthSession,
    Path(space_id): Path<Uuid>,
    Json(req): Json<ReencryptSpacePayloadRequest>,
) -> ApiResult<Json<ReencryptResponse>> {
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::RotateKeys)?;
    if req.key_epoch != me.current_space_epoch {
        return Err(ApiError::key_epoch_stale(
            me.current_space_epoch,
            req.key_epoch,
        ));
    }
    let payload_ct = decode_b64(&req.payload_ct_b64, "payload_ct_b64")?;
    sqlx::query(
        "UPDATE spaces SET key_epoch = $1, payload_ct = $2, updated_at = now() WHERE id = $3",
    )
    .bind(req.key_epoch)
    .bind(&payload_ct)
    .bind(space_id)
    .execute(&mut *tx)
    .await?;

    let mut pruned = 0u64;
    if req.prune_unused_epochs.unwrap_or(false) {
        // H1: computed without RLS over every table that stores ciphertext (including
        // soft-deleted rows and rows the steward cannot see), conservatively.
        let n: i64 = sqlx::query_scalar("SELECT syz_prune_space_epochs($1, $2)")
            .bind(space_id)
            .bind(req.key_epoch)
            .fetch_one(&mut *tx)
            .await?;
        pruned = n as u64;
    }

    tx.commit().await?;
    Ok(Json(ReencryptResponse {
        pruned_envelopes: pruned,
    }))
}

#[derive(Deserialize)]
pub struct ReencryptItem {
    pub entity_type: String,
    pub id: Uuid,
    pub key_epoch: i32,
    pub payload_ct_b64: String,
}

#[derive(Deserialize)]
pub struct ReencryptBatchRequest {
    pub items: Vec<ReencryptItem>,
}

#[derive(Serialize)]
pub struct ReencryptBatchResponse {
    pub updated: usize,
}

const MAX_REENCRYPT_BATCH: usize = 500;

/// H1: bulk re-encryption after a rotation, so old epochs can actually be retired.
/// Steward-only. Each row must be re-encrypted under the CURRENT epoch of its own key
/// scope (space key, or the goal's/resource's/circle's circle key). Objections and
/// contribution notes are excluded: only their authors may rewrite them (H4).
pub async fn reencrypt_batch(
    State(state): State<AppState>,
    session: AuthSession,
    Path(space_id): Path<Uuid>,
    Json(req): Json<ReencryptBatchRequest>,
) -> ApiResult<Json<ReencryptBatchResponse>> {
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::RotateKeys)?;
    if req.items.len() > MAX_REENCRYPT_BATCH {
        return Err(ApiError::BadRequest(format!(
            "At most {MAX_REENCRYPT_BATCH} items per batch"
        )));
    }
    let ids: Vec<Uuid> = req.items.iter().map(|i| i.id).collect();
    crate::domain::validate::ensure_unique_ids(&ids, "items")?;

    for item in &req.items {
        let ct = decode_b64(&item.payload_ct_b64, "items[].payload_ct_b64")?;
        // (scope, scope circle) of the row as the server sees it, via RLS.
        let scope: Option<(ScopeType, Option<Uuid>)> = match item.entity_type.as_str() {
            "goal" => sqlx::query_as(
                "SELECT CASE WHEN visibility = 'space' THEN 'space'::scope_type ELSE 'circle'::scope_type END, circle_id FROM goals WHERE id = $1 AND space_id = $2",
            ),
            "method" => sqlx::query_as(
                "SELECT CASE WHEN g.visibility = 'space' THEN 'space'::scope_type ELSE 'circle'::scope_type END, g.circle_id FROM methods m JOIN goals g ON g.id = m.goal_id WHERE m.id = $1 AND m.space_id = $2",
            ),
            "resource" => sqlx::query_as(
                "SELECT payload_scope, CASE WHEN payload_scope = 'circle' THEN payload_scope_id END FROM resources WHERE id = $1 AND space_id = $2",
            ),
            "circle" => sqlx::query_as(
                "SELECT payload_scope, CASE WHEN payload_scope = 'circle' THEN id END FROM circles WHERE id = $1 AND space_id = $2",
            ),
            "invite" => sqlx::query_as(
                "SELECT 'space'::scope_type, NULL::uuid FROM invites WHERE id = $1 AND space_id = $2",
            ),
            _ => return Err(ApiError::BadRequest("Unsupported entity_type".to_string())),
        }
        .bind(item.id)
        .bind(space_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((scope_type, circle)) = scope else {
            return Err(ApiError::NotFound(format!(
                "{} {} not found",
                item.entity_type, item.id
            )));
        };
        let expected = match (scope_type, circle) {
            (ScopeType::Circle, Some(cid)) => circle_current_epoch(&mut tx, space_id, cid).await?,
            (ScopeType::Circle, None) => {
                return Err(ApiError::Internal(
                    "circle-scoped row without circle".to_string(),
                ))
            }
            (ScopeType::Space, _) => me.current_space_epoch,
        };
        crate::db::ensure_current_epoch(expected, item.key_epoch)?;

        let sql = match item.entity_type.as_str() {
            "goal" => "UPDATE goals SET key_epoch = $1, payload_ct = $2, version = version + 1, updated_at = now() WHERE id = $3 AND space_id = $4",
            "method" => "UPDATE methods SET key_epoch = $1, payload_ct = $2, version = version + 1, updated_at = now() WHERE id = $3 AND space_id = $4",
            "resource" => "UPDATE resources SET key_epoch = $1, payload_ct = $2, version = version + 1, updated_at = now() WHERE id = $3 AND space_id = $4",
            "circle" => "UPDATE circles SET key_epoch = $1, payload_ct = $2, updated_at = now() WHERE id = $3 AND space_id = $4",
            _ => "UPDATE invites SET key_epoch = $1, label_ct = $2 WHERE id = $3 AND space_id = $4",
        };
        let n = sqlx::query(sql)
            .bind(item.key_epoch)
            .bind(&ct)
            .bind(item.id)
            .bind(space_id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if n == 0 {
            return Err(ApiError::NotFound(format!(
                "{} {} not found",
                item.entity_type, item.id
            )));
        }
    }

    tx.commit().await?;
    Ok(Json(ReencryptBatchResponse {
        updated: req.items.len(),
    }))
}
