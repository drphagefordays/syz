use axum::{
    extract::{Path, State},
    Json,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    db::{begin_space_tx, begin_space_write_tx, record_activity, AppState},
    error::{ApiError, ApiResult},
    middleware::auth::AuthSession,
    models::{
        decode_b64, encode_b64, KeyEnvelopeDto, KeyEnvelopeInput, ScopeType, CIPHER_SUITE_V1,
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
    let (mut tx, me) = begin_space_tx(&state.pool, session.user_id, space_id).await?;

    let rows: Vec<(
        Uuid,
        ScopeType,
        Uuid,
        i32,
        String,
        Uuid,
        Uuid,
        Vec<u8>,
        Vec<u8>,
        Vec<u8>,
    )> = sqlx::query_as(
        r#"
        SELECT ke.id, ke.scope_type, ke.scope_id, ke.key_epoch, ke.cipher_suite,
               ke.recipient_membership_id, ke.wrapped_by_membership_id,
               u.identity_sig_pub, ke.wrapped_key, ke.signature
        FROM key_envelopes ke
        JOIN space_memberships signer_sm ON signer_sm.id = ke.wrapped_by_membership_id
        JOIN users u ON u.id = signer_sm.user_id
        WHERE ke.space_id = $1 AND ke.recipient_membership_id = $2
        ORDER BY ke.scope_type, ke.scope_id, ke.key_epoch ASC
        "#,
    )
    .bind(space_id)
    .bind(me.id)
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
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::RotateKeys)?;

    // Serialize epoch rotations per space
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1::text))")
        .bind(space_id.to_string())
        .execute(&mut *tx)
        .await?;

    let current_epoch: i32 = match req.scope_type {
        ScopeType::Space => {
            if req.scope_id != space_id {
                return Err(ApiError::BadRequest(
                    "scope_id must match space_id".to_string(),
                ));
            }
            sqlx::query_scalar("SELECT current_key_epoch FROM spaces WHERE id = $1")
                .bind(space_id)
                .fetch_one(&mut *tx)
                .await?
        }
        ScopeType::Circle => sqlx::query_scalar(
            "SELECT current_key_epoch FROM circles WHERE id = $1 AND space_id = $2",
        )
        .bind(req.scope_id)
        .bind(space_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::NotFound("Circle not found".to_string()))?,
    };

    if current_epoch != req.expected_current_epoch {
        return Err(ApiError::key_epoch_stale(
            current_epoch,
            req.expected_current_epoch,
        ));
    }

    let next_epoch = current_epoch + 1;
    if req.envelopes.is_empty() {
        return Err(ApiError::BadRequest(
            "Rotation must include wrapped envelopes for active members".to_string(),
        ));
    }

    for env in &req.envelopes {
        if env.scope_type != req.scope_type
            || env.scope_id != req.scope_id
            || env.key_epoch != next_epoch
            || env.cipher_suite != CIPHER_SUITE_V1
        {
            return Err(ApiError::BadRequest(
                "Every envelope must target the rotated scope and next key_epoch".to_string(),
            ));
        }
        let wrapped = decode_b64(&env.wrapped_key_b64, "wrapped_key_b64")?;
        let sig = decode_b64(&env.signature_b64, "signature_b64")?;
        sqlx::query(
            r#"
            INSERT INTO key_envelopes (
              space_id, scope_type, scope_id, key_epoch, cipher_suite,
              recipient_membership_id, wrapped_key, wrapped_by_membership_id, signature
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            "#,
        )
        .bind(space_id)
        .bind(env.scope_type)
        .bind(env.scope_id)
        .bind(next_epoch)
        .bind(&env.cipher_suite)
        .bind(env.recipient_membership_id)
        .bind(&wrapped)
        .bind(me.id)
        .bind(&sig)
        .execute(&mut *tx)
        .await?;
    }

    match req.scope_type {
        ScopeType::Space => {
            sqlx::query(
                "UPDATE spaces SET current_key_epoch = $1, updated_at = now() WHERE id = $2",
            )
            .bind(next_epoch)
            .bind(space_id)
            .execute(&mut *tx)
            .await?;
        }
        ScopeType::Circle => {
            sqlx::query(
                "UPDATE circles SET current_key_epoch = $1, updated_at = now() WHERE id = $2",
            )
            .bind(next_epoch)
            .bind(req.scope_id)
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
        // Delete older space epoch envelopes only if zero active records still reference that epoch.
        pruned = sqlx::query(
            r#"
            DELETE FROM key_envelopes ke
            WHERE ke.space_id = $1
              AND ke.scope_type = 'space'
              AND ke.scope_id = $1
              AND ke.key_epoch < $2
              AND NOT EXISTS (SELECT 1 FROM spaces s WHERE s.id = $1 AND s.key_epoch = ke.key_epoch)
              AND NOT EXISTS (SELECT 1 FROM space_memberships sm WHERE sm.space_id = $1 AND sm.key_epoch = ke.key_epoch)
              AND NOT EXISTS (SELECT 1 FROM invites i WHERE i.space_id = $1 AND i.key_epoch = ke.key_epoch)
              AND NOT EXISTS (SELECT 1 FROM goals g WHERE g.space_id = $1 AND g.key_epoch = ke.key_epoch)
              AND NOT EXISTS (SELECT 1 FROM methods m WHERE m.space_id = $1 AND m.key_epoch = ke.key_epoch)
              AND NOT EXISTS (SELECT 1 FROM resources r WHERE r.space_id = $1 AND r.key_epoch = ke.key_epoch)
              AND NOT EXISTS (SELECT 1 FROM objections o WHERE o.space_id = $1 AND o.key_epoch = ke.key_epoch)
            "#,
        )
        .bind(space_id)
        .bind(req.key_epoch)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    }

    tx.commit().await?;
    Ok(Json(ReencryptResponse {
        pruned_envelopes: pruned,
    }))
}
