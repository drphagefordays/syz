use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    db::{begin_space_tx, begin_space_write_tx, ensure_writable_epoch, record_activity, AppState},
    domain::{
        graph::{ensure_no_cycle, lock_space_graph, recompute_space_readiness},
        validate::{double_option, ensure_active_memberships},
    },
    error::{ApiError, ApiResult},
    middleware::auth::AuthSession,
    models::{
        decode_b64, encode_b64, ResourceKind, ResourceStatus, ScopeType, UrgencyLevel,
        VisibilityTier, CIPHER_SUITE_V1,
    },
    rbac::{require_permission, Permission},
    routes::goals::{expected_scope_epoch, fetch_goal_dto},
};

#[derive(Debug, Serialize)]
pub struct ResourceDto {
    pub id: Uuid,
    pub space_id: Uuid,
    pub scope_goal_id: Option<Uuid>,
    pub is_shared: bool,
    pub payload_scope: ScopeType,
    pub payload_scope_id: Uuid,
    pub kind: ResourceKind,
    pub status: ResourceStatus,
    pub custodian_membership_id: Option<Uuid>,
    pub produced_by_goal_id: Option<Uuid>,
    pub key_epoch: i32,
    pub payload_ct_b64: String,
    pub version: i32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Deserialize)]
pub struct ListResourcesQuery {
    /// If provided, includes both shared space resources AND resources scoped to this goal.
    pub goal_id: Option<Uuid>,
}

#[derive(Deserialize)]
pub struct CreateResourceRequest {
    pub resource_id: Uuid,
    pub scope_goal_id: Uuid,
    #[serde(default = "default_kind")]
    pub kind: ResourceKind,
    #[serde(default = "default_status")]
    pub status: ResourceStatus,
    pub custodian_membership_id: Option<Uuid>,
    pub key_epoch: i32,
    pub payload_ct_b64: String,
}

fn default_kind() -> ResourceKind {
    ResourceKind::ReusableTool
}
fn default_status() -> ResourceStatus {
    ResourceStatus::Needed
}

#[derive(Deserialize)]
pub struct UpdateResourceRequest {
    pub expected_version: i32,
    pub kind: Option<ResourceKind>,
    pub status: Option<ResourceStatus>,
    /// absent = keep, null = clear, value = set (H10).
    #[serde(default, deserialize_with = "double_option")]
    pub custodian_membership_id: Option<Option<Uuid>>,
    pub key_epoch: Option<i32>,
    pub payload_ct_b64: Option<String>,
}

/// Promotes a local resource to `is_shared = true`, requiring the client to
/// re-encrypt its payload under the Space Key at `current_space_epoch`.
#[derive(Deserialize)]
pub struct ShareResourceRequest {
    pub expected_version: i32,
    pub key_epoch: i32,
    pub payload_ct_b64: String,
}

#[derive(Deserialize)]
pub struct PromoteResourceRequest {
    pub new_goal_id: Uuid,
    #[serde(default = "default_urgency")]
    pub urgency: UrgencyLevel,
    pub key_epoch: i32,
    pub goal_payload_ct_b64: String,
}

fn default_urgency() -> UrgencyLevel {
    UrgencyLevel::Normal
}

#[derive(Serialize)]
pub struct PromoteResourceResponse {
    pub resource_id: Uuid,
    pub produced_by_goal_id: Uuid,
}

pub async fn list_resources(
    State(state): State<AppState>,
    session: AuthSession,
    Path(space_id): Path<Uuid>,
    Query(q): Query<ListResourcesQuery>,
) -> ApiResult<Json<Vec<ResourceDto>>> {
    let (mut tx, me) = begin_space_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::ViewSpace)?;

    let rows: Vec<(
        Uuid,
        Uuid,
        Option<Uuid>,
        bool,
        ScopeType,
        Uuid,
        ResourceKind,
        ResourceStatus,
        Option<Uuid>,
        Option<Uuid>,
        i32,
        Vec<u8>,
        i32,
        DateTime<Utc>,
        DateTime<Utc>,
    )> = sqlx::query_as(
        r#"
        SELECT r.id, r.space_id,
               -- H3: never reveal ids of goals the caller cannot see (goals RLS applies).
               CASE WHEN EXISTS (SELECT 1 FROM goals g WHERE g.id = r.scope_goal_id)
                    THEN r.scope_goal_id END,
               r.is_shared, r.payload_scope, r.payload_scope_id,
               r.kind, r.status, r.custodian_membership_id,
               CASE WHEN EXISTS (SELECT 1 FROM goals g WHERE g.id = r.produced_by_goal_id)
                    THEN r.produced_by_goal_id END,
               r.key_epoch, r.payload_ct, r.version, r.created_at, r.updated_at
        FROM resources r
        WHERE r.space_id = $1
          AND (r.is_shared = true OR ($2::uuid IS NOT NULL AND r.scope_goal_id = $2))
        ORDER BY r.updated_at DESC
        LIMIT 500
        "#,
    )
    .bind(space_id)
    .bind(q.goal_id)
    .fetch_all(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(Json(
        rows.into_iter()
            .map(
                |(
                    id,
                    space_id,
                    scope_goal_id,
                    is_shared,
                    payload_scope,
                    payload_scope_id,
                    kind,
                    status,
                    custodian_membership_id,
                    produced_by_goal_id,
                    key_epoch,
                    payload_ct,
                    version,
                    created_at,
                    updated_at,
                )| ResourceDto {
                    id,
                    space_id,
                    scope_goal_id,
                    is_shared,
                    payload_scope,
                    payload_scope_id,
                    kind,
                    status,
                    custodian_membership_id,
                    produced_by_goal_id,
                    key_epoch,
                    payload_ct_b64: encode_b64(&payload_ct),
                    version,
                    created_at,
                    updated_at,
                },
            )
            .collect(),
    ))
}

pub async fn create_resource(
    State(state): State<AppState>,
    session: AuthSession,
    Path(space_id): Path<Uuid>,
    Json(req): Json<CreateResourceRequest>,
) -> ApiResult<(StatusCode, Json<ResourceDto>)> {
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::EditGraph)?;

    if let Some(c) = req.custodian_membership_id {
        ensure_active_memberships(&mut tx, space_id, &[c]).await?;
    }
    // Explicit sharing: every new resource starts local (is_shared = false) encrypted under its goal's scope.
    let goal = fetch_goal_dto(&mut tx, space_id, req.scope_goal_id).await?;
    let (payload_scope, payload_scope_id, expected_ep) = if goal.visibility == VisibilityTier::Space
    {
        (ScopeType::Space, space_id, me.current_space_epoch)
    } else {
        let cid = goal
            .circle_id
            .ok_or_else(|| ApiError::Internal("Non-space goal missing circle_id".to_string()))?;
        let ep = expected_scope_epoch(
            &mut tx,
            space_id,
            me.current_space_epoch,
            goal.visibility,
            Some(cid),
        )
        .await?;
        (ScopeType::Circle, cid, ep)
    };
    ensure_writable_epoch(
        &mut tx,
        space_id,
        payload_scope,
        payload_scope_id,
        expected_ep,
        req.key_epoch,
        1,
    )
    .await?;
    let payload_ct = decode_b64(&req.payload_ct_b64, "payload_ct_b64")?;

    sqlx::query(
        r#"
        INSERT INTO resources (
          id, space_id, scope_goal_id, is_shared, payload_scope, payload_scope_id,
          kind, status, custodian_membership_id, key_epoch, payload_ct
        ) VALUES ($1, $2, $3, false, $4, $5, $6, $7, $8, $9, $10)
        "#,
    )
    .bind(req.resource_id)
    .bind(space_id)
    .bind(req.scope_goal_id)
    .bind(payload_scope)
    .bind(payload_scope_id)
    .bind(req.kind)
    .bind(req.status)
    .bind(req.custodian_membership_id)
    .bind(req.key_epoch)
    .bind(&payload_ct)
    .execute(&mut *tx)
    .await?;

    let (created_at, updated_at): (DateTime<Utc>, DateTime<Utc>) =
        sqlx::query_as("SELECT created_at, updated_at FROM resources WHERE id = $1")
            .bind(req.resource_id)
            .fetch_one(&mut *tx)
            .await?;

    record_activity(
        &mut tx,
        space_id,
        me.id,
        "resource.created",
        "resource",
        req.resource_id,
        serde_json::json!({ "kind": req.kind, "status": req.status }),
    )
    .await?;

    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(ResourceDto {
            id: req.resource_id,
            space_id,
            scope_goal_id: Some(req.scope_goal_id),
            is_shared: false,
            payload_scope,
            payload_scope_id,
            kind: req.kind,
            status: req.status,
            custodian_membership_id: req.custodian_membership_id,
            produced_by_goal_id: None,
            key_epoch: req.key_epoch,
            payload_ct_b64: req.payload_ct_b64,
            version: 1,
            created_at,
            updated_at,
        }),
    ))
}

pub async fn update_resource(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, resource_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<UpdateResourceRequest>,
) -> ApiResult<StatusCode> {
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::EditGraph)?;

    let row: Option<(ScopeType, Uuid, i32)> = sqlx::query_as(
        "SELECT payload_scope, payload_scope_id, version FROM resources WHERE id = $1 AND space_id = $2",
    )
    .bind(resource_id)
    .bind(space_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((p_scope, p_scope_id, cur_ver)) = row else {
        return Err(ApiError::NotFound("Resource not found".to_string()));
    };
    if cur_ver != req.expected_version {
        return Err(ApiError::version_conflict());
    }

    lock_space_graph(&mut tx, space_id).await?;

    if let Some(ref ct_b64) = req.payload_ct_b64 {
        let ep = req.key_epoch.ok_or_else(|| {
            ApiError::BadRequest("key_epoch required for payload update".to_string())
        })?;
        let expected_ep = if p_scope == ScopeType::Space {
            me.current_space_epoch
        } else {
            expected_scope_epoch(
                &mut tx,
                space_id,
                me.current_space_epoch,
                VisibilityTier::Restricted,
                Some(p_scope_id),
            )
            .await?
        };
        ensure_writable_epoch(
            &mut tx,
            space_id,
            p_scope,
            p_scope_id,
            expected_ep,
            ep,
            1,
        )
        .await?;
        let ct = decode_b64(ct_b64, "payload_ct_b64")?;
        sqlx::query(
            "UPDATE resources SET payload_ct = $1, key_epoch = $2 WHERE id = $3 AND space_id = $4",
        )
        .bind(&ct)
        .bind(ep)
        .bind(resource_id)
        .bind(space_id)
        .execute(&mut *tx)
        .await?;
    }

    if let Some(Some(c)) = req.custodian_membership_id {
        ensure_active_memberships(&mut tx, space_id, &[c]).await?;
    }

    let affected = sqlx::query(
        r#"
        UPDATE resources
        SET kind = COALESCE($1, kind),
            status = COALESCE($2, status),
            custodian_membership_id = CASE WHEN $6 THEN $7 ELSE custodian_membership_id END,
            version = version + 1,
            updated_at = now()
        WHERE id = $3 AND space_id = $4 AND version = $5
        "#,
    )
    .bind(req.kind)
    .bind(req.status)
    .bind(resource_id)
    .bind(space_id)
    .bind(req.expected_version)
    .bind(req.custodian_membership_id.is_some())
    .bind(req.custodian_membership_id.flatten())
    .execute(&mut *tx)
    .await?
    .rows_affected();

    if affected == 0 {
        return Err(ApiError::version_conflict());
    }

    recompute_space_readiness(&mut tx, space_id).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn share_resource(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, resource_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<ShareResourceRequest>,
) -> ApiResult<StatusCode> {
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::EditGraph)?;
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
    let ct = decode_b64(&req.payload_ct_b64, "payload_ct_b64")?;

    // L5: a missing/invisible resource is 404, not a version conflict.
    let scope_goal: Option<Option<Uuid>> =
        sqlx::query_scalar("SELECT scope_goal_id FROM resources WHERE id = $1 AND space_id = $2")
            .bind(resource_id)
            .bind(space_id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(scope_goal) = scope_goal else {
        return Err(ApiError::NotFound("Resource not found".to_string()));
    };
    // H3: once shared space-wide, the resource must not keep pointing at a goal that
    // most members cannot see.
    let keep_scope_goal = match scope_goal {
        Some(gid) => {
            sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM goals WHERE id = $1 AND visibility = 'space')",
            )
            .bind(gid)
            .fetch_one(&mut *tx)
            .await?
        }
        None => false,
    };

    let affected = sqlx::query(
        r#"
        UPDATE resources
        SET is_shared = true,
            scope_goal_id = CASE WHEN $6 THEN scope_goal_id ELSE NULL END,
            payload_scope = 'space',
            payload_scope_id = $1,
            key_epoch = $2,
            payload_ct = $3,
            version = version + 1,
            updated_at = now()
        WHERE id = $4 AND space_id = $1 AND version = $5
        "#,
    )
    .bind(space_id)
    .bind(req.key_epoch)
    .bind(&ct)
    .bind(resource_id)
    .bind(req.expected_version)
    .bind(keep_scope_goal)
    .execute(&mut *tx)
    .await?
    .rows_affected();

    if affected == 0 {
        return Err(ApiError::version_conflict());
    }

    record_activity(
        &mut tx,
        space_id,
        me.id,
        "resource.shared",
        "resource",
        resource_id,
        serde_json::json!({}),
    )
    .await?;

    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Atomic "Turn USING into TO goal": creates an upstream `draft` (Exploring) goal
/// in the same scope as the resource and sets `produced_by_goal_id`.
pub async fn promote_to_goal(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, resource_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<PromoteResourceRequest>,
) -> ApiResult<(StatusCode, Json<PromoteResourceResponse>)> {
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::EditGraph)?;
    lock_space_graph(&mut tx, space_id).await?;

    let row: Option<(ScopeType, Uuid, Option<Uuid>, Option<VisibilityTier>)> = sqlx::query_as(
        r#"
        SELECT r.payload_scope, r.payload_scope_id, r.produced_by_goal_id,
               (SELECT g.visibility FROM goals g WHERE g.id = r.scope_goal_id)
        FROM resources r WHERE r.id = $1 AND r.space_id = $2
        "#,
    )
    .bind(resource_id)
    .bind(space_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((p_scope, p_scope_id, existing_producer, scope_goal_visibility)) = row else {
        return Err(ApiError::NotFound("Resource not found".to_string()));
    };
    if existing_producer.is_some() {
        return Err(ApiError::conflict(
            "ALREADY_PRODUCED",
            "This USING resource is already produced by an upstream goal",
        ));
    }

    let (visibility, circle_id, expected_ep) = if p_scope == ScopeType::Space {
        (VisibilityTier::Space, None, me.current_space_epoch)
    } else {
        let ep = expected_scope_epoch(
            &mut tx,
            space_id,
            me.current_space_epoch,
            VisibilityTier::Restricted,
            Some(p_scope_id),
        )
        .await?;
        // L4: mirror the owning goal's tier (circle vs restricted) instead of always
        // forcing Restricted.
        let tier = match scope_goal_visibility {
            Some(VisibilityTier::Circle) => VisibilityTier::Circle,
            _ => VisibilityTier::Restricted,
        };
        (tier, Some(p_scope_id), ep)
    };
    ensure_writable_epoch(
        &mut tx,
        space_id,
        p_scope,
        p_scope_id,
        expected_ep,
        req.key_epoch,
        1,
    )
    .await?;
    let goal_ct = decode_b64(&req.goal_payload_ct_b64, "goal_payload_ct_b64")?;

    sqlx::query(
        r#"
        INSERT INTO goals (
          id, space_id, circle_id, visibility, status, derived_readiness,
          urgency, key_epoch, cipher_suite, payload_ct, created_by
        ) VALUES ($1, $2, $3, $4, 'draft', 'ready', $5, $6, $7, $8, $9)
        "#,
    )
    .bind(req.new_goal_id)
    .bind(space_id)
    .bind(circle_id)
    .bind(visibility)
    .bind(req.urgency)
    .bind(req.key_epoch)
    .bind(CIPHER_SUITE_V1)
    .bind(&goal_ct)
    .bind(me.id)
    .execute(&mut *tx)
    .await?;

    // Check cycle against any goal that requires this resource (defensive; brand-new UUID cannot cycle).
    let consumers: Vec<Uuid> = sqlx::query_scalar(
        r#"
        SELECT DISTINCT m.goal_id
        FROM method_resource_requirements mrr
        JOIN methods m ON m.id = mrr.method_id
        WHERE mrr.resource_id = $1 AND mrr.is_required = true AND m.status = 'active_required'
        "#,
    )
    .bind(resource_id)
    .fetch_all(&mut *tx)
    .await?;
    for c_id in consumers {
        ensure_no_cycle(&mut tx, space_id, req.new_goal_id, c_id).await?;
    }

    sqlx::query(
        "UPDATE resources SET produced_by_goal_id = $1, version = version + 1, updated_at = now() WHERE id = $2 AND space_id = $3",
    )
    .bind(req.new_goal_id)
    .bind(resource_id)
    .bind(space_id)
    .execute(&mut *tx)
    .await?;

    recompute_space_readiness(&mut tx, space_id).await?;
    record_activity(
        &mut tx,
        space_id,
        me.id,
        "resource.promoted_to_goal",
        "resource",
        resource_id,
        serde_json::json!({}),
    )
    .await?;

    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(PromoteResourceResponse {
            resource_id,
            produced_by_goal_id: req.new_goal_id,
        }),
    ))
}

pub async fn soft_delete_resource(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, resource_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::EditGraph)?;
    lock_space_graph(&mut tx, space_id).await?;
    sqlx::query("SELECT set_config('app.include_deleted', 'true', true)")
        .execute(&mut *tx)
        .await?;

    let affected = sqlx::query(
        "UPDATE resources SET deleted_at = now(), updated_at = now() WHERE id = $1 AND space_id = $2 AND deleted_at IS NULL",
    )
    .bind(resource_id)
    .bind(space_id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if affected == 0 {
        return Err(ApiError::NotFound("Resource not found".to_string()));
    }
    recompute_space_readiness(&mut tx, space_id).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// L9/H7: shared resources are steward-only; local ones steward or the goal's creator.
pub async fn shred_resource(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, resource_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::EditGraph)?;
    let deleted: bool = sqlx::query_scalar("SELECT syz_hard_delete_resource($1, $2, false)")
        .bind(space_id)
        .bind(resource_id)
        .fetch_one(&mut *tx)
        .await?;
    if !deleted {
        return Err(ApiError::NotFound("Resource not found".to_string()));
    }
    recompute_space_readiness(&mut tx, space_id).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
