use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    db::{begin_space_tx, ensure_current_epoch, record_activity, AppState},
    domain::graph::{lock_space_graph, recompute_space_readiness},
    error::{ApiError, ApiResult},
    middleware::auth::AuthSession,
    models::{
        decode_b64, encode_b64, CircleKind, KeyEnvelopeInput, ScopeType, VisibilityTier,
        CIPHER_SUITE_V1,
    },
    rbac::{require_permission, Permission},
    routes::goals::{expected_scope_epoch, fetch_goal_dto},
};

#[derive(Debug, Serialize)]
pub struct CircleDto {
    pub id: Uuid,
    pub space_id: Uuid,
    pub parent_circle_id: Option<Uuid>,
    pub kind: CircleKind,
    pub is_restricted: bool,
    pub current_key_epoch: i32,
    pub payload_scope: ScopeType,
    pub key_epoch: i32,
    pub payload_ct_b64: String,
    pub member_count: i64,
    pub is_member: bool,
    pub is_steward: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct CircleMemberDto {
    pub membership_id: Uuid,
    pub is_steward: bool,
    pub identity_enc_pub_b64: String,
    pub identity_sig_pub_b64: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Deserialize)]
pub struct CreateCircleRequest {
    pub circle_id: Uuid,
    pub parent_circle_id: Option<Uuid>,
    pub kind: CircleKind,
    #[serde(default)]
    pub is_restricted: bool,
    pub key_epoch: i32,
    pub payload_ct_b64: String,
    /// Signed circle epoch-1 key envelopes (must include the creating steward).
    pub envelopes: Vec<KeyEnvelopeInput>,
    #[serde(default)]
    pub initial_member_ids: Vec<Uuid>,
}

#[derive(Deserialize)]
pub struct AddCircleMemberRequest {
    pub membership_id: Uuid,
    #[serde(default)]
    pub is_steward: bool,
    pub envelopes: Vec<KeyEnvelopeInput>,
}

#[derive(Deserialize)]
pub struct ReencryptedEntityInput {
    pub id: Uuid,
    pub payload_ct_b64: String,
}

#[derive(Deserialize)]
pub struct ChangeGoalVisibilityRequest {
    pub visibility: VisibilityTier,
    pub circle_id: Option<Uuid>,
    pub key_epoch: i32,
    pub goal_payload_ct_b64: String,
    #[serde(default)]
    pub methods: Vec<ReencryptedEntityInput>,
    #[serde(default)]
    pub local_resources: Vec<ReencryptedEntityInput>,
}

pub async fn list_circles(
    State(state): State<AppState>,
    session: AuthSession,
    Path(space_id): Path<Uuid>,
) -> ApiResult<Json<Vec<CircleDto>>> {
    let (mut tx, me) = begin_space_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::ViewSpace)?;

    let rows: Vec<(
        Uuid,
        Option<Uuid>,
        CircleKind,
        bool,
        i32,
        ScopeType,
        i32,
        Vec<u8>,
        i64,
        bool,
        bool,
        DateTime<Utc>,
    )> = sqlx::query_as(
        r#"
        SELECT c.id, c.parent_circle_id, c.kind, c.is_restricted, c.current_key_epoch,
               c.payload_scope, c.key_epoch, c.payload_ct,
               (SELECT COUNT(*) FROM circle_memberships cm WHERE cm.circle_id = c.id),
               EXISTS (SELECT 1 FROM circle_memberships cm WHERE cm.circle_id = c.id AND cm.membership_id = $2),
               EXISTS (SELECT 1 FROM circle_memberships cm WHERE cm.circle_id = c.id AND cm.membership_id = $2 AND cm.is_steward = true),
               c.created_at
        FROM circles c
        WHERE c.space_id = $1
        ORDER BY c.kind ASC, c.created_at ASC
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
                    parent_circle_id,
                    kind,
                    is_restricted,
                    current_key_epoch,
                    payload_scope,
                    key_epoch,
                    payload_ct,
                    member_count,
                    is_member,
                    is_steward,
                    created_at,
                )| CircleDto {
                    id,
                    space_id,
                    parent_circle_id,
                    kind,
                    is_restricted,
                    current_key_epoch,
                    payload_scope,
                    key_epoch,
                    payload_ct_b64: encode_b64(&payload_ct),
                    member_count,
                    is_member,
                    is_steward,
                    created_at,
                },
            )
            .collect(),
    ))
}

pub async fn create_circle(
    State(state): State<AppState>,
    session: AuthSession,
    Path(space_id): Path<Uuid>,
    Json(req): Json<CreateCircleRequest>,
) -> ApiResult<(StatusCode, Json<CircleDto>)> {
    let (mut tx, me) = begin_space_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::ApproveMembers)?;

    let payload_scope = if req.is_restricted {
        if req.key_epoch != 1 {
            return Err(ApiError::BadRequest(
                "Restricted circle payload must be encrypted at circle key_epoch 1".to_string(),
            ));
        }
        ScopeType::Circle
    } else {
        ensure_current_epoch(me.current_space_epoch, req.key_epoch)?;
        ScopeType::Space
    };

    let has_founder_env = req.envelopes.iter().any(|e| {
        e.scope_type == ScopeType::Circle
            && e.scope_id == req.circle_id
            && e.key_epoch == 1
            && e.recipient_membership_id == me.id
    });
    if !has_founder_env {
        return Err(ApiError::BadRequest(
            "Creating a circle requires a signed circle epoch-1 envelope for yourself".to_string(),
        ));
    }

    let payload_ct = decode_b64(&req.payload_ct_b64, "payload_ct_b64")?;

    sqlx::query(
        r#"
        INSERT INTO circles (
          id, space_id, parent_circle_id, kind, is_restricted,
          current_key_epoch, payload_scope, key_epoch, payload_ct
        ) VALUES ($1, $2, $3, $4, $5, 1, $6, $7, $8)
        "#,
    )
    .bind(req.circle_id)
    .bind(space_id)
    .bind(req.parent_circle_id)
    .bind(req.kind)
    .bind(req.is_restricted)
    .bind(payload_scope)
    .bind(req.key_epoch)
    .bind(&payload_ct)
    .execute(&mut *tx)
    .await?;

    // Founder joins as circle steward.
    sqlx::query(
        "INSERT INTO circle_memberships (space_id, circle_id, membership_id, is_steward) VALUES ($1, $2, $3, true)",
    )
    .bind(space_id)
    .bind(req.circle_id)
    .bind(me.id)
    .execute(&mut *tx)
    .await?;

    let mut member_count = 1i64;
    for mid in &req.initial_member_ids {
        if *mid == me.id {
            continue;
        }
        let inserted = sqlx::query(
            "INSERT INTO circle_memberships (space_id, circle_id, membership_id, is_steward) VALUES ($1, $2, $3, false) ON CONFLICT DO NOTHING",
        )
        .bind(space_id)
        .bind(req.circle_id)
        .bind(mid)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        member_count += inserted as i64;
    }

    for env in &req.envelopes {
        if env.scope_type != ScopeType::Circle
            || env.scope_id != req.circle_id
            || env.key_epoch != 1
            || env.cipher_suite != CIPHER_SUITE_V1
        {
            return Err(ApiError::BadRequest(
                "Invalid circle envelope metadata".to_string(),
            ));
        }
        let wrapped = decode_b64(&env.wrapped_key_b64, "wrapped_key_b64")?;
        let sig = decode_b64(&env.signature_b64, "signature_b64")?;
        // Plain INSERT avoids PG's FOR SELECT RLS check on ON CONFLICT arbiters for other users.
        sqlx::query(
            r#"
            INSERT INTO key_envelopes (
              space_id, scope_type, scope_id, key_epoch, cipher_suite,
              recipient_membership_id, wrapped_key, wrapped_by_membership_id, signature
            ) VALUES ($1, 'circle', $2, 1, $3, $4, $5, $6, $7)
            "#,
        )
        .bind(space_id)
        .bind(req.circle_id)
        .bind(&env.cipher_suite)
        .bind(env.recipient_membership_id)
        .bind(&wrapped)
        .bind(me.id)
        .bind(&sig)
        .execute(&mut *tx)
        .await?;
    }

    if !req.is_restricted {
        record_activity(
            &mut tx,
            space_id,
            me.id,
            "circle.created",
            "circle",
            req.circle_id,
            serde_json::json!({ "kind": req.kind }),
        )
        .await?;
    }

    let created_at: DateTime<Utc> =
        sqlx::query_scalar("SELECT created_at FROM circles WHERE id = $1")
            .bind(req.circle_id)
            .fetch_one(&mut *tx)
            .await?;

    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(CircleDto {
            id: req.circle_id,
            space_id,
            parent_circle_id: req.parent_circle_id,
            kind: req.kind,
            is_restricted: req.is_restricted,
            current_key_epoch: 1,
            payload_scope,
            key_epoch: req.key_epoch,
            payload_ct_b64: req.payload_ct_b64,
            member_count,
            is_member: true,
            is_steward: true,
            created_at,
        }),
    ))
}

pub async fn list_circle_members(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, circle_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<Vec<CircleMemberDto>>> {
    let (mut tx, me) = begin_space_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::ViewSpace)?;

    let rows: Vec<(Uuid, bool, Vec<u8>, Vec<u8>, DateTime<Utc>)> = sqlx::query_as(
        r#"
        SELECT cm.membership_id, cm.is_steward, u.identity_enc_pub, u.identity_sig_pub, cm.created_at
        FROM circle_memberships cm
        JOIN space_memberships sm ON sm.id = cm.membership_id
        JOIN users u ON u.id = sm.user_id
        WHERE cm.space_id = $1 AND cm.circle_id = $2 AND sm.status = 'active'
        ORDER BY cm.created_at ASC
        "#,
    )
    .bind(space_id)
    .bind(circle_id)
    .fetch_all(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(Json(
        rows.into_iter()
            .map(
                |(membership_id, is_steward, enc_pub, sig_pub, created_at)| CircleMemberDto {
                    membership_id,
                    is_steward,
                    identity_enc_pub_b64: encode_b64(&enc_pub),
                    identity_sig_pub_b64: encode_b64(&sig_pub),
                    created_at,
                },
            )
            .collect(),
    ))
}

pub async fn add_circle_member(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, circle_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<AddCircleMemberRequest>,
) -> ApiResult<StatusCode> {
    let (mut tx, me) = begin_space_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::ApproveMembers)?;

    let exists: Option<i32> =
        sqlx::query_scalar("SELECT current_key_epoch FROM circles WHERE id = $1 AND space_id = $2")
            .bind(circle_id)
            .bind(space_id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(cur_ep) = exists else {
        return Err(ApiError::NotFound("Circle not found".to_string()));
    };

    let has_cur = req.envelopes.iter().any(|e| {
        e.scope_type == ScopeType::Circle
            && e.scope_id == circle_id
            && e.key_epoch == cur_ep
            && e.recipient_membership_id == req.membership_id
    });
    if !has_cur {
        return Err(ApiError::key_epoch_stale(cur_ep, 0));
    }

    sqlx::query(
        r#"
        INSERT INTO circle_memberships (space_id, circle_id, membership_id, is_steward)
        VALUES ($1, $2, $3, $4)
        ON CONFLICT (circle_id, membership_id) DO UPDATE SET is_steward = EXCLUDED.is_steward
        "#,
    )
    .bind(space_id)
    .bind(circle_id)
    .bind(req.membership_id)
    .bind(req.is_steward)
    .execute(&mut *tx)
    .await?;

    for env in &req.envelopes {
        let wrapped = decode_b64(&env.wrapped_key_b64, "wrapped_key_b64")?;
        let sig = decode_b64(&env.signature_b64, "signature_b64")?;
        sqlx::query("SAVEPOINT syz_ke_ins")
            .execute(&mut *tx)
            .await?;
        let ins_res = sqlx::query(
            r#"
            INSERT INTO key_envelopes (
              space_id, scope_type, scope_id, key_epoch, cipher_suite,
              recipient_membership_id, wrapped_key, wrapped_by_membership_id, signature
            ) VALUES ($1, 'circle', $2, $3, $4, $5, $6, $7, $8)
            "#,
        )
        .bind(space_id)
        .bind(circle_id)
        .bind(env.key_epoch)
        .bind(&env.cipher_suite)
        .bind(req.membership_id)
        .bind(&wrapped)
        .bind(me.id)
        .bind(&sig)
        .execute(&mut *tx)
        .await;
        match ins_res {
            Ok(_) => {
                sqlx::query("RELEASE SAVEPOINT syz_ke_ins")
                    .execute(&mut *tx)
                    .await?;
            }
            Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("23505") => {
                sqlx::query("ROLLBACK TO SAVEPOINT syz_ke_ins")
                    .execute(&mut *tx)
                    .await?;
            }
            Err(e) => return Err(e.into()),
        }
    }

    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn remove_circle_member(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, circle_id, membership_id)): Path<(Uuid, Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (mut tx, me) = begin_space_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::RemoveMembers)?;

    sqlx::query(
        "DELETE FROM circle_memberships WHERE space_id = $1 AND circle_id = $2 AND membership_id = $3",
    )
    .bind(space_id)
    .bind(circle_id)
    .bind(membership_id)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "DELETE FROM key_envelopes WHERE space_id = $1 AND scope_type = 'circle' AND scope_id = $2 AND recipient_membership_id = $3",
    )
    .bind(space_id)
    .bind(circle_id)
    .bind(membership_id)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Atomic visibility change (space <-> circle <-> restricted) with client re-encryption.
pub async fn change_goal_visibility(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, goal_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<ChangeGoalVisibilityRequest>,
) -> ApiResult<StatusCode> {
    let (mut tx, me) = begin_space_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::EditGraph)?;

    let _ = fetch_goal_dto(&mut tx, space_id, goal_id).await?;
    let expected_ep = expected_scope_epoch(
        &mut tx,
        space_id,
        me.current_space_epoch,
        req.visibility,
        req.circle_id,
    )
    .await?;
    ensure_current_epoch(expected_ep, req.key_epoch)?;

    let (p_scope, p_scope_id) = if req.visibility == VisibilityTier::Space {
        (ScopeType::Space, space_id)
    } else {
        (ScopeType::Circle, req.circle_id.unwrap())
    };

    let goal_ct = decode_b64(&req.goal_payload_ct_b64, "goal_payload_ct_b64")?;
    lock_space_graph(&mut tx, space_id).await?;

    sqlx::query(
        r#"
        UPDATE goals
        SET visibility = $1, circle_id = $2, key_epoch = $3, payload_ct = $4,
            version = version + 1, updated_at = now()
        WHERE id = $5 AND space_id = $6
        "#,
    )
    .bind(req.visibility)
    .bind(req.circle_id)
    .bind(req.key_epoch)
    .bind(&goal_ct)
    .bind(goal_id)
    .bind(space_id)
    .execute(&mut *tx)
    .await?;

    for m in &req.methods {
        let ct = decode_b64(&m.payload_ct_b64, "methods[].payload_ct_b64")?;
        sqlx::query(
            "UPDATE methods SET key_epoch = $1, payload_ct = $2, version = version + 1, updated_at = now() WHERE id = $3 AND goal_id = $4 AND space_id = $5",
        )
        .bind(req.key_epoch)
        .bind(&ct)
        .bind(m.id)
        .bind(goal_id)
        .bind(space_id)
        .execute(&mut *tx)
        .await?;
    }

    for r in &req.local_resources {
        let ct = decode_b64(&r.payload_ct_b64, "local_resources[].payload_ct_b64")?;
        sqlx::query(
            "UPDATE resources SET payload_scope = $1, payload_scope_id = $2, key_epoch = $3, payload_ct = $4, version = version + 1, updated_at = now() WHERE id = $5 AND scope_goal_id = $6 AND is_shared = false AND space_id = $7",
        )
        .bind(p_scope)
        .bind(p_scope_id)
        .bind(req.key_epoch)
        .bind(&ct)
        .bind(r.id)
        .bind(goal_id)
        .bind(space_id)
        .execute(&mut *tx)
        .await?;
    }

    recompute_space_readiness(&mut tx, space_id).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn perform_shred_circle(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    space_id: Uuid,
    circle_id: Uuid,
) -> ApiResult<()> {
    lock_space_graph(tx, space_id).await?;
    sqlx::query(
        "DELETE FROM key_envelopes WHERE space_id = $1 AND scope_type = 'circle' AND scope_id = $2",
    )
    .bind(space_id)
    .bind(circle_id)
    .execute(&mut **tx)
    .await?;
    // Delete goals strictly restricted to this circle so they don't become orphaned.
    sqlx::query(
        "DELETE FROM goals WHERE space_id = $1 AND circle_id = $2 AND visibility <> 'space'",
    )
    .bind(space_id)
    .bind(circle_id)
    .execute(&mut **tx)
    .await?;
    sqlx::query("DELETE FROM circles WHERE space_id = $1 AND id = $2")
        .bind(space_id)
        .bind(circle_id)
        .execute(&mut **tx)
        .await?;
    recompute_space_readiness(tx, space_id).await?;
    Ok(())
}
