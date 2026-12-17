use std::sync::Arc;

use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;
use webauthn_rs::Webauthn;

use crate::{
    config::Config,
    error::{ApiError, ApiResult},
    models::MemberRole,
};

/// Per-transaction statement timeout; bounds the cost of any single request query.
const STATEMENT_TIMEOUT: &str = "15s";

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub webauthn: Arc<Webauthn>,
    pub config: Arc<Config>,
    pub rate_limiter: Arc<crate::middleware::rate_limit::RateLimiter>,
}

#[derive(Debug, Clone)]
pub struct ActiveMembership {
    pub id: Uuid,
    pub role: MemberRole,
    pub current_space_epoch: i32,
}

/// Begins a transaction scoped to the authenticated user (no space context).
pub async fn begin_user_tx(pool: &PgPool, user_id: Uuid) -> ApiResult<Transaction<'_, Postgres>> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "SELECT set_config('app.current_user_id', $1, true), set_config('statement_timeout', $2, true)",
    )
    .bind(user_id.to_string())
    .bind(STATEMENT_TIMEOUT)
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

/// Begins a transaction scoped to both user and space, activating Postgres FORCE RLS,
/// updates day-rounded `last_seen_day`, and verifies the caller is an active member.
pub async fn begin_space_tx(
    pool: &PgPool,
    user_id: Uuid,
    space_id: Uuid,
) -> ApiResult<(Transaction<'_, Postgres>, ActiveMembership)> {
    begin_space_tx_inner(pool, user_id, space_id, false).await
}

/// Like [`begin_space_tx`] but takes the per-space write lock BEFORE reading the
/// membership and key epoch. Every key rotation holds the same lock, so all epoch
/// checks in a write transaction see a stable epoch (M8: no TOCTOU between the epoch
/// check and the write).
pub async fn begin_space_write_tx(
    pool: &PgPool,
    user_id: Uuid,
    space_id: Uuid,
) -> ApiResult<(Transaction<'_, Postgres>, ActiveMembership)> {
    begin_space_tx_inner(pool, user_id, space_id, true).await
}

async fn begin_space_tx_inner(
    pool: &PgPool,
    user_id: Uuid,
    space_id: Uuid,
    write_lock: bool,
) -> ApiResult<(Transaction<'_, Postgres>, ActiveMembership)> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "SELECT set_config('app.current_user_id', $1, true), set_config('app.current_space_id', $2, true), set_config('statement_timeout', $3, true)",
    )
    .bind(user_id.to_string())
    .bind(space_id.to_string())
    .bind(STATEMENT_TIMEOUT)
    .execute(&mut *tx)
    .await?;

    if write_lock {
        crate::domain::graph::lock_space_graph(&mut tx, space_id).await?;
    }

    let row: Option<(Uuid, MemberRole, i32)> = sqlx::query_as(
        r#"
        SELECT sm.id, sm.role, s.current_key_epoch
        FROM space_memberships sm
        JOIN spaces s ON s.id = sm.space_id
        WHERE sm.space_id = $1
          AND sm.user_id = $2
          AND sm.status = 'active'
        "#,
    )
    .bind(space_id)
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await?;

    let Some((id, role, current_space_epoch)) = row else {
        return Err(ApiError::Forbidden(
            "You are not an active member of this space".to_string(),
        ));
    };

    sqlx::query(
        "UPDATE space_memberships SET last_seen_day = CURRENT_DATE WHERE id = $1 AND last_seen_day < CURRENT_DATE",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?;

    Ok((
        tx,
        ActiveMembership {
            id,
            role,
            current_space_epoch,
        },
    ))
}

/// Rejects stale-epoch ciphertext writes so an offline tab cannot encrypt under a revoked key.
pub fn ensure_current_epoch(expected: i32, provided: i32) -> ApiResult<()> {
    if provided != expected {
        return Err(ApiError::key_epoch_stale(expected, provided));
    }
    Ok(())
}

/// Checks `key_epoch`, refuses writes while `rotation_required_since` is set (M-6, HTTP 409
/// `KEY_ROTATION_REQUIRED`), and increments the scope/epoch write counter (I-1, setting
/// `rotation_required_since` at 2^24 writes).
pub async fn ensure_writable_epoch(
    tx: &mut Transaction<'_, Postgres>,
    space_id: Uuid,
    scope_type: crate::models::ScopeType,
    scope_id: Uuid,
    expected: i32,
    provided: i32,
    delta: i64,
) -> ApiResult<()> {
    ensure_current_epoch(expected, provided)?;
    let ok: bool = sqlx::query_scalar("SELECT syz_record_payload_write($1, $2, $3, $4)")
        .bind(space_id)
        .bind(scope_type)
        .bind(scope_id)
        .bind(delta.max(1))
        .fetch_one(&mut **tx)
        .await?;
    if !ok {
        return Err(ApiError::conflict(
            "KEY_ROTATION_REQUIRED",
            "A key rotation is required for this scope before new encrypted changes can be saved.",
        ));
    }
    Ok(())
}

/// Returns LEAST(2, active_steward_count) for unified 2-steward quorum checks.
pub async fn required_steward_quorum(
    tx: &mut Transaction<'_, Postgres>,
    space_id: Uuid,
) -> ApiResult<(i64, i64)> {
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM space_memberships WHERE space_id = $1 AND status = 'active' AND role = 'steward'",
    )
    .bind(space_id)
    .fetch_one(&mut **tx)
    .await?;
    Ok((count.clamp(1, 2), count))
}

/// Records a skeleton activity event. Visibility and circle scope are derived inside
/// Postgres from the entity (`syz_record_activity`), so a restricted goal, method,
/// resource, edge, objection or circle never appears in the space-wide feed.
/// `meta` must not contain entity ids other than `entity_id`.
pub async fn record_activity(
    tx: &mut Transaction<'_, Postgres>,
    space_id: Uuid,
    actor_id: Uuid,
    event_type: &str,
    entity_type: &str,
    entity_id: Uuid,
    meta: serde_json::Value,
) -> ApiResult<()> {
    sqlx::query("SELECT syz_record_activity($1, $2, $3, $4, $5, $6)")
        .bind(space_id)
        .bind(actor_id)
        .bind(event_type)
        .bind(entity_type)
        .bind(entity_id)
        .bind(meta)
        .execute(&mut **tx)
        .await?;
    Ok(())
}
