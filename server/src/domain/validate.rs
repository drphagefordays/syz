//! Server-side validation of client-supplied identifiers and key envelopes.
//!
//! RLS guarantees rows are only *read* within the caller's space, but INSERTs of
//! foreign keys (circle ids, membership ids, envelope scopes) are only checked
//! against the referenced table's primary key. These helpers make every
//! client-supplied reference provably belong to the current space and be visible
//! to the caller before it is written (audit findings C2, H2, H13).

use std::collections::HashSet;

use serde::{Deserialize, Deserializer};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::{
    error::{ApiError, ApiResult},
    models::{decode_b64, KeyEnvelopeInput, ScopeType, CIPHER_SUITE_V1},
};

/// Upper bound on any client-supplied id list (circle ids, envelope batches).
pub const MAX_ID_LIST: usize = 1000;

/// Rejects duplicate ids and over-long lists.
pub fn ensure_unique_ids(ids: &[Uuid], field: &str) -> ApiResult<()> {
    if ids.len() > MAX_ID_LIST {
        return Err(ApiError::BadRequest(format!(
            "Too many entries in '{field}'"
        )));
    }
    let mut seen = HashSet::with_capacity(ids.len());
    for id in ids {
        if !seen.insert(*id) {
            return Err(ApiError::BadRequest(format!("Duplicate id in '{field}'")));
        }
    }
    Ok(())
}

/// Every id must be a non-deleted circle of `space_id` that the caller can see
/// (restricted circles are only visible to their members under RLS).
pub async fn ensure_circles_visible(
    tx: &mut Transaction<'_, Postgres>,
    space_id: Uuid,
    circle_ids: &[Uuid],
) -> ApiResult<()> {
    if circle_ids.is_empty() {
        return Ok(());
    }
    ensure_unique_ids(circle_ids, "circle_ids")?;
    let found: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM circles WHERE space_id = $1 AND id = ANY($2) AND deleted_at IS NULL",
    )
    .bind(space_id)
    .bind(circle_ids)
    .fetch_one(&mut **tx)
    .await?;
    if found != circle_ids.len() as i64 {
        return Err(ApiError::NotFound(
            "One or more circles were not found in this space".to_string(),
        ));
    }
    Ok(())
}

/// Every id must be an ACTIVE membership of `space_id`.
pub async fn ensure_active_memberships(
    tx: &mut Transaction<'_, Postgres>,
    space_id: Uuid,
    membership_ids: &[Uuid],
) -> ApiResult<()> {
    if membership_ids.is_empty() {
        return Ok(());
    }
    ensure_unique_ids(membership_ids, "membership_ids")?;
    let found: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM space_memberships WHERE space_id = $1 AND id = ANY($2) AND status = 'active'",
    )
    .bind(space_id)
    .bind(membership_ids)
    .fetch_one(&mut **tx)
    .await?;
    if found != membership_ids.len() as i64 {
        return Err(ApiError::NotFound(
            "One or more members are not active in this space".to_string(),
        ));
    }
    Ok(())
}

/// Current key epoch of a visible, non-deleted circle in this space.
pub async fn circle_current_epoch(
    tx: &mut Transaction<'_, Postgres>,
    space_id: Uuid,
    circle_id: Uuid,
) -> ApiResult<i32> {
    let ep: Option<i32> = sqlx::query_scalar(
        "SELECT current_key_epoch FROM circles WHERE id = $1 AND space_id = $2 AND deleted_at IS NULL",
    )
    .bind(circle_id)
    .bind(space_id)
    .fetch_optional(&mut **tx)
    .await?;
    ep.ok_or_else(|| ApiError::NotFound("Circle not found or inaccessible".to_string()))
}

/// A decoded, structurally validated envelope ready for INSERT.
#[derive(Debug, Clone)]
pub struct CheckedEnvelope {
    pub scope_type: ScopeType,
    pub scope_id: Uuid,
    pub key_epoch: i32,
    pub recipient_membership_id: Uuid,
    pub wrapped_key: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Size bounds for a P-256 ECIES-style wrapped 32-byte key and an ECDSA P-256
/// signature (raw r||s = 64 bytes; DER <= 72). Generous upper bounds stop
/// arbitrary blobs from being stored as "envelopes".
const MAX_WRAPPED_KEY_BYTES: usize = 512;
const MAX_SIGNATURE_BYTES: usize = 128;

/// Validates shape and encoding of a single envelope (suite, sizes, epoch >= 1).
pub fn check_envelope_shape(env: &KeyEnvelopeInput) -> ApiResult<CheckedEnvelope> {
    if env.cipher_suite != CIPHER_SUITE_V1 {
        return Err(ApiError::BadRequest("Unsupported cipher suite".to_string()));
    }
    if env.key_epoch < 1 {
        return Err(ApiError::BadRequest("key_epoch must be >= 1".to_string()));
    }
    let wrapped_key = decode_b64(&env.wrapped_key_b64, "wrapped_key_b64")?;
    let signature = decode_b64(&env.signature_b64, "signature_b64")?;
    if wrapped_key.is_empty() || wrapped_key.len() > MAX_WRAPPED_KEY_BYTES {
        return Err(ApiError::BadRequest(
            "wrapped_key has invalid length".to_string(),
        ));
    }
    if signature.is_empty() || signature.len() > MAX_SIGNATURE_BYTES {
        return Err(ApiError::BadRequest(
            "signature has invalid length".to_string(),
        ));
    }
    Ok(CheckedEnvelope {
        scope_type: env.scope_type,
        scope_id: env.scope_id,
        key_epoch: env.key_epoch,
        recipient_membership_id: env.recipient_membership_id,
        wrapped_key,
        signature,
    })
}

/// Rejects two envelopes for the same (scope, epoch, recipient).
pub fn ensure_no_duplicate_envelopes(envs: &[CheckedEnvelope]) -> ApiResult<()> {
    if envs.len() > MAX_ID_LIST {
        return Err(ApiError::BadRequest("Too many envelopes".to_string()));
    }
    let mut seen = HashSet::with_capacity(envs.len());
    for e in envs {
        if !seen.insert((
            e.scope_type as u8,
            e.scope_id,
            e.key_epoch,
            e.recipient_membership_id,
        )) {
            return Err(ApiError::BadRequest(
                "Duplicate envelope for the same scope, epoch and recipient".to_string(),
            ));
        }
    }
    Ok(())
}

/// Inserts envelopes signed by `wrapped_by`. Duplicates (23505) are rejected rather
/// than silently skipped so a client can never believe a key was delivered when an
/// older envelope is what the recipient will actually read.
pub async fn insert_envelopes(
    tx: &mut Transaction<'_, Postgres>,
    space_id: Uuid,
    wrapped_by: Uuid,
    envs: &[CheckedEnvelope],
) -> ApiResult<()> {
    for env in envs {
        insert_one_envelope(tx, space_id, wrapped_by, env).await?;
    }
    Ok(())
}

/// Like [`insert_envelopes`] but keeps an existing envelope for the same
/// (scope, epoch, recipient) instead of failing (idempotent retries, re-adds).
/// Plain INSERT inside a savepoint: an `ON CONFLICT` arbiter would make Postgres
/// apply the SELECT policy to the conflicting row, which a steward cannot see.
pub async fn insert_envelopes_skip_existing(
    tx: &mut Transaction<'_, Postgres>,
    space_id: Uuid,
    wrapped_by: Uuid,
    envs: &[CheckedEnvelope],
) -> ApiResult<()> {
    for env in envs {
        sqlx::query("SAVEPOINT syz_ke_ins")
            .execute(&mut **tx)
            .await?;
        match insert_one_envelope(tx, space_id, wrapped_by, env).await {
            Ok(()) => {
                sqlx::query("RELEASE SAVEPOINT syz_ke_ins")
                    .execute(&mut **tx)
                    .await?;
            }
            Err(ApiError::Conflict {
                code: "ENVELOPE_EXISTS",
                ..
            }) => {
                sqlx::query("ROLLBACK TO SAVEPOINT syz_ke_ins")
                    .execute(&mut **tx)
                    .await?;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

async fn insert_one_envelope(
    tx: &mut Transaction<'_, Postgres>,
    space_id: Uuid,
    wrapped_by: Uuid,
    env: &CheckedEnvelope,
) -> ApiResult<()> {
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
    .bind(env.key_epoch)
    .bind(CIPHER_SUITE_V1)
    .bind(env.recipient_membership_id)
    .bind(&env.wrapped_key)
    .bind(wrapped_by)
    .bind(&env.signature)
    .execute(&mut **tx)
    .await
    .map_err(|e| match e.as_database_error().and_then(|d| d.code()) {
        Some(c) if c == "23505" => ApiError::conflict(
            "ENVELOPE_EXISTS",
            "A key envelope for this scope, epoch and recipient already exists",
        ),
        _ => ApiError::from(e),
    })?;
    Ok(())
}

/// Deserializes a field that distinguishes "absent" (None), "null" (Some(None))
/// and "value" (Some(Some(v))) so PATCH-style updates can clear a column (H10).
/// Use with `#[serde(default, deserialize_with = "double_option")]`.
pub fn double_option<'de, T, D>(de: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    Option::<T>::deserialize(de).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Deserialize)]
    struct Patch {
        #[serde(default, deserialize_with = "double_option")]
        due: Option<Option<i32>>,
    }

    #[test]
    fn double_option_distinguishes_absent_null_and_value() {
        let absent: Patch = serde_json::from_str("{}").unwrap();
        assert_eq!(absent.due, None);
        let null: Patch = serde_json::from_str(r#"{"due":null}"#).unwrap();
        assert_eq!(null.due, Some(None));
        let val: Patch = serde_json::from_str(r#"{"due":5}"#).unwrap();
        assert_eq!(val.due, Some(Some(5)));
    }

    #[test]
    fn unique_ids_rejects_duplicates() {
        let a = Uuid::new_v4();
        assert!(ensure_unique_ids(&[a, Uuid::new_v4()], "x").is_ok());
        assert!(ensure_unique_ids(&[a, a], "x").is_err());
    }
}
