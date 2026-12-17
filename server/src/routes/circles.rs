use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    db::{begin_space_tx, begin_space_write_tx, ensure_writable_epoch, record_activity, AppState},
    domain::{
        graph::{lock_space_graph, recompute_space_readiness},
        validate::{
            check_envelope_shape, circle_current_epoch, ensure_active_memberships,
            ensure_circles_visible, ensure_no_duplicate_envelopes, ensure_unique_ids,
            insert_envelopes, insert_envelopes_skip_existing,
        },
    },
    error::{ApiError, ApiResult},
    middleware::auth::AuthSession,
    models::{decode_b64, encode_b64, CircleKind, KeyEnvelopeInput, ScopeType, VisibilityTier},
    rbac::{require_permission, Permission},
    routes::goals::{ensure_writable_scope, fetch_goal_dto},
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
    /// M-6: set when someone who held this circle's key lost access; cleared by rotation.
    pub rotation_required_since: Option<DateTime<Utc>>,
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
    /// M14: encrypted contribution notes on this goal's methods (contribution ids).
    #[serde(default)]
    pub contribution_notes: Vec<ReencryptedEntityInput>,
    /// M14: optimistic concurrency on the goal (recommended; optional for old clients).
    pub expected_version: Option<i32>,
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
        Option<DateTime<Utc>>,
    )> = sqlx::query_as(
        r#"
        SELECT c.id, c.parent_circle_id, c.kind, c.is_restricted, c.current_key_epoch,
               c.payload_scope, c.key_epoch, c.payload_ct,
               (SELECT COUNT(*) FROM circle_memberships cm WHERE cm.circle_id = c.id),
               EXISTS (SELECT 1 FROM circle_memberships cm WHERE cm.circle_id = c.id AND cm.membership_id = $2),
               EXISTS (SELECT 1 FROM circle_memberships cm WHERE cm.circle_id = c.id AND cm.membership_id = $2 AND cm.is_steward = true),
               c.created_at, c.rotation_required_since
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
                    rotation_required_since,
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
                    rotation_required_since,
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
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::ApproveMembers)?;

    let payload_scope = if req.is_restricted {
        if req.key_epoch != 1 {
            return Err(ApiError::BadRequest(
                "Restricted circle payload must be encrypted at circle key_epoch 1".to_string(),
            ));
        }
        ScopeType::Circle
    } else {
        ensure_writable_epoch(
            &mut tx,
            space_id,
            ScopeType::Space,
            space_id,
            me.current_space_epoch,
            req.key_epoch,
            1,
        )
        .await?;
        ScopeType::Space
    };

    // C2/H13: parent circle and initial members must belong to this space, and the
    // envelope set must be exactly one epoch-1 envelope per member (founder included).
    if let Some(parent) = req.parent_circle_id {
        ensure_circles_visible(&mut tx, space_id, &[parent]).await?;
    }
    let mut members: Vec<Uuid> = vec![me.id];
    members.extend(
        req.initial_member_ids
            .iter()
            .copied()
            .filter(|m| *m != me.id),
    );
    ensure_active_memberships(&mut tx, space_id, &members).await?;

    let mut checked = Vec::with_capacity(req.envelopes.len());
    for env in &req.envelopes {
        let c = check_envelope_shape(env)?;
        if c.scope_type != ScopeType::Circle || c.scope_id != req.circle_id || c.key_epoch != 1 {
            return Err(ApiError::BadRequest(
                "Invalid circle envelope metadata".to_string(),
            ));
        }
        if !members.contains(&c.recipient_membership_id) {
            return Err(ApiError::BadRequest(
                "Circle envelope recipient is not a member of the new circle".to_string(),
            ));
        }
        checked.push(c);
    }
    ensure_no_duplicate_envelopes(&checked)?;
    for m in &members {
        if !checked.iter().any(|c| c.recipient_membership_id == *m) {
            return Err(ApiError::BadRequest(
                "Creating a circle requires a signed epoch-1 envelope for every initial member, including yourself"
                    .to_string(),
            ));
        }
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

    for mid in &members {
        sqlx::query(
            "INSERT INTO circle_memberships (space_id, circle_id, membership_id, is_steward) VALUES ($1, $2, $3, $4)",
        )
        .bind(space_id)
        .bind(req.circle_id)
        .bind(mid)
        .bind(*mid == me.id)
        .execute(&mut *tx)
        .await?;
    }
    let member_count = members.len() as i64;

    insert_envelopes(&mut tx, space_id, me.id, &checked).await?;

    // Scope (space-wide vs. restricted to this circle) is derived in Postgres.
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
            rotation_required_since: None,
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
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::ApproveMembers)?;

    lock_space_graph(&mut tx, space_id).await?;
    let cur_ep = circle_current_epoch(&mut tx, space_id, circle_id).await?;
    ensure_active_memberships(&mut tx, space_id, &[req.membership_id]).await?;

    let mut checked = Vec::with_capacity(req.envelopes.len());
    for env in &req.envelopes {
        let c = check_envelope_shape(env)?;
        if c.scope_type != ScopeType::Circle
            || c.scope_id != circle_id
            || c.key_epoch > cur_ep
            || c.recipient_membership_id != req.membership_id
        {
            return Err(ApiError::BadRequest(
                "Envelope must be for this circle, this member and an existing epoch".to_string(),
            ));
        }
        checked.push(c);
    }
    ensure_no_duplicate_envelopes(&checked)?;
    if !checked.iter().any(|c| c.key_epoch == cur_ep) {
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

    insert_envelopes_skip_existing(&mut tx, space_id, me.id, &checked).await?;

    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn remove_circle_member(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, circle_id, membership_id)): Path<(Uuid, Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::RemoveMembers)?;

    lock_space_graph(&mut tx, space_id).await?;
    // C3: SECURITY DEFINER removal (RLS SELECT policies hid other members' envelopes,
    // turning the previous DELETE into a silent no-op). Checks steward + circle access.
    sqlx::query("SELECT syz_remove_member_access($1, $2, $3)")
        .bind(space_id)
        .bind(membership_id)
        .bind(circle_id)
        .execute(&mut *tx)
        .await?;
    record_activity(
        &mut tx,
        space_id,
        me.id,
        "circle.member_removed",
        "circle",
        circle_id,
        serde_json::json!({}),
    )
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
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::EditGraph)?;

    let _ = fetch_goal_dto(&mut tx, space_id, goal_id).await?;
    if let (VisibilityTier::Space, Some(cid)) = (req.visibility, req.circle_id) {
        ensure_circles_visible(&mut tx, space_id, &[cid]).await?;
    }
    ensure_writable_scope(
        &mut tx,
        space_id,
        me.current_space_epoch,
        req.visibility,
        req.circle_id,
        req.key_epoch,
        1 + req.methods.len() as i64 + req.local_resources.len() as i64,
    )
    .await?;

    let (p_scope, p_scope_id) = if req.visibility == VisibilityTier::Space {
        (ScopeType::Space, space_id)
    } else {
        (ScopeType::Circle, req.circle_id.unwrap())
    };

    let goal_ct = decode_b64(&req.goal_payload_ct_b64, "goal_payload_ct_b64")?;
    lock_space_graph(&mut tx, space_id).await?;

    if let Some(v) = req.expected_version {
        let current: i32 =
            sqlx::query_scalar("SELECT version FROM goals WHERE id = $1 AND space_id = $2")
                .bind(goal_id)
                .bind(space_id)
                .fetch_one(&mut *tx)
                .await?;
        if current != v {
            return Err(ApiError::version_conflict());
        }
    }

    // M14: every method and local resource — trashed ones included — and every
    // contribution note must be re-encrypted under the new scope; anything left
    // behind would stay readable with the old key (or become unreadable).
    sqlx::query("SELECT set_config('app.include_deleted', 'true', true)")
        .execute(&mut *tx)
        .await?;
    let all_methods: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM methods WHERE goal_id = $1 AND space_id = $2")
            .bind(goal_id)
            .bind(space_id)
            .fetch_all(&mut *tx)
            .await?;
    let all_resources: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM resources WHERE scope_goal_id = $1 AND space_id = $2 AND is_shared = false",
    )
    .bind(goal_id)
    .bind(space_id)
    .fetch_all(&mut *tx)
    .await?;
    let noted_contributions: Vec<Uuid> = sqlx::query_scalar(
        r#"
        SELECT c.id FROM contributions c JOIN methods m ON m.id = c.method_id
        WHERE m.goal_id = $1 AND c.space_id = $2 AND c.note_ct IS NOT NULL
        "#,
    )
    .bind(goal_id)
    .bind(space_id)
    .fetch_all(&mut *tx)
    .await?;
    let sent_methods: Vec<Uuid> = req.methods.iter().map(|m| m.id).collect();
    let sent_resources: Vec<Uuid> = req.local_resources.iter().map(|r| r.id).collect();
    let sent_notes: Vec<Uuid> = req.contribution_notes.iter().map(|n| n.id).collect();
    ensure_unique_ids(&sent_methods, "methods")?;
    ensure_unique_ids(&sent_resources, "local_resources")?;
    ensure_unique_ids(&sent_notes, "contribution_notes")?;
    let same = |a: &[Uuid], b: &[Uuid]| a.len() == b.len() && a.iter().all(|x| b.contains(x));
    if !same(&all_methods, &sent_methods)
        || !same(&all_resources, &sent_resources)
        || !same(&noted_contributions, &sent_notes)
    {
        return Err(ApiError::conflict(
            "REENCRYPT_INCOMPLETE",
            "Re-encrypt every method, local resource (including trashed ones) and note of this goal (reload and retry)",
        ));
    }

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

    // Every row must actually be rewritten (RLS could otherwise skip one silently,
    // e.g. when the caller cannot see the new scope).
    let mut updated: u64 = 0;
    for m in &req.methods {
        let ct = decode_b64(&m.payload_ct_b64, "methods[].payload_ct_b64")?;
        updated += sqlx::query(
            "UPDATE methods SET key_epoch = $1, payload_ct = $2, version = version + 1, updated_at = now() WHERE id = $3 AND goal_id = $4 AND space_id = $5",
        )
        .bind(req.key_epoch)
        .bind(&ct)
        .bind(m.id)
        .bind(goal_id)
        .bind(space_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    }

    for r in &req.local_resources {
        let ct = decode_b64(&r.payload_ct_b64, "local_resources[].payload_ct_b64")?;
        updated += sqlx::query(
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
        .await?
        .rows_affected();
    }

    for n in &req.contribution_notes {
        let ct = decode_b64(&n.payload_ct_b64, "contribution_notes[].payload_ct_b64")?;
        updated += sqlx::query(
            r#"
            UPDATE contributions c SET key_epoch = $1, note_ct = $2, updated_at = now()
            FROM methods m
            WHERE c.id = $3 AND c.space_id = $4 AND m.id = c.method_id AND m.goal_id = $5
            "#,
        )
        .bind(req.key_epoch)
        .bind(&ct)
        .bind(n.id)
        .bind(space_id)
        .bind(goal_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    }
    let expected =
        (req.methods.len() + req.local_resources.len() + req.contribution_notes.len()) as u64;
    if updated != expected {
        return Err(ApiError::conflict(
            "REENCRYPT_INCOMPLETE",
            "Some items could not be re-encrypted under the new scope",
        ));
    }
    sqlx::query("SELECT set_config('app.include_deleted', 'false', true)")
        .execute(&mut *tx)
        .await?;

    sqlx::query("SELECT syz_after_goal_scope_change($1, $2)")
        .bind(space_id)
        .bind(goal_id)
        .execute(&mut *tx)
        .await?;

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
    // H7: dependents (local resources, objections, activity) are removed first inside
    // a SECURITY DEFINER function so the CHECK constraints on goals/resources hold.
    let shredded: bool = sqlx::query_scalar("SELECT syz_shred_circle($1, $2)")
        .bind(space_id)
        .bind(circle_id)
        .fetch_one(&mut **tx)
        .await?;
    if !shredded {
        return Err(ApiError::NotFound("Circle not found".to_string()));
    }
    recompute_space_readiness(tx, space_id).await?;
    Ok(())
}
