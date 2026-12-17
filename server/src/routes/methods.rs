use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    db::{begin_space_tx, begin_space_write_tx, ensure_current_epoch, record_activity, AppState},
    domain::{
        graph::{ensure_no_cycle, lock_space_graph, recompute_space_readiness},
        state_machine::validate_method_transition,
        validate::double_option,
    },
    error::{ApiError, ApiResult},
    middleware::auth::AuthSession,
    models::{decode_b64, encode_b64, MethodStatus, RequirementRole},
    rbac::{require_permission, Permission},
    routes::goals::{expected_scope_epoch, fetch_goal_dto},
};

#[derive(Debug, Serialize)]
pub struct MethodDto {
    pub id: Uuid,
    pub goal_id: Uuid,
    pub status: MethodStatus,
    pub no_resource_needed: bool,
    pub estimated_minutes: Option<i32>,
    pub capacity_min: i32,
    pub capacity_max: Option<i32>,
    pub sort_order: i32,
    pub key_epoch: i32,
    pub payload_ct_b64: String,
    pub version: i32,
    pub resource_links: Vec<MethodResourceLinkDto>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct MethodResourceLinkDto {
    pub id: Uuid,
    pub resource_id: Uuid,
    pub role: RequirementRole,
    pub is_required: bool,
}

#[derive(Deserialize)]
pub struct CreateMethodRequest {
    pub method_id: Uuid,
    #[serde(default = "default_method_status")]
    pub status: MethodStatus,
    #[serde(default)]
    pub no_resource_needed: bool,
    pub estimated_minutes: Option<i32>,
    #[serde(default = "default_cap_min")]
    pub capacity_min: i32,
    pub capacity_max: Option<i32>,
    #[serde(default)]
    pub sort_order: i32,
    pub key_epoch: i32,
    pub payload_ct_b64: String,
}

fn default_method_status() -> MethodStatus {
    MethodStatus::ActiveRequired
}
fn default_cap_min() -> i32 {
    1
}

#[derive(Deserialize)]
pub struct UpdateMethodRequest {
    pub expected_version: i32,
    pub status: Option<MethodStatus>,
    pub no_resource_needed: Option<bool>,
    /// absent = keep, null = clear, value = set (H10).
    #[serde(default, deserialize_with = "double_option")]
    pub estimated_minutes: Option<Option<i32>>,
    pub capacity_min: Option<i32>,
    #[serde(default, deserialize_with = "double_option")]
    pub capacity_max: Option<Option<i32>>,
    pub sort_order: Option<i32>,
    pub key_epoch: Option<i32>,
    pub payload_ct_b64: Option<String>,
}

#[derive(Deserialize)]
pub struct LinkResourceRequest {
    pub resource_id: Uuid,
    #[serde(default = "default_req_role")]
    pub role: RequirementRole,
    #[serde(default = "default_true")]
    pub is_required: bool,
}

fn default_req_role() -> RequirementRole {
    RequirementRole::Uses
}
fn default_true() -> bool {
    true
}

pub async fn list_methods_for_goal(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, goal_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<Vec<MethodDto>>> {
    let (mut tx, me) = begin_space_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::ViewSpace)?;
    let _ = fetch_goal_dto(&mut tx, space_id, goal_id).await?;

    let rows: Vec<(
        Uuid,
        Uuid,
        MethodStatus,
        bool,
        Option<i32>,
        i32,
        Option<i32>,
        i32,
        i32,
        Vec<u8>,
        i32,
        DateTime<Utc>,
        DateTime<Utc>,
    )> = sqlx::query_as(
        r#"
        SELECT id, goal_id, status, no_resource_needed, estimated_minutes,
               capacity_min, capacity_max, sort_order, key_epoch, payload_ct,
               version, created_at, updated_at
        FROM methods
        WHERE space_id = $1 AND goal_id = $2
        ORDER BY sort_order ASC, created_at ASC
        "#,
    )
    .bind(space_id)
    .bind(goal_id)
    .fetch_all(&mut *tx)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for (
        id,
        goal_id,
        status,
        no_resource_needed,
        estimated_minutes,
        capacity_min,
        capacity_max,
        sort_order,
        key_epoch,
        payload_ct,
        version,
        created_at,
        updated_at,
    ) in rows
    {
        let links = fetch_method_links(&mut tx, space_id, id).await?;
        out.push(MethodDto {
            id,
            goal_id,
            status,
            no_resource_needed,
            estimated_minutes,
            capacity_min,
            capacity_max,
            sort_order,
            key_epoch,
            payload_ct_b64: encode_b64(&payload_ct),
            version,
            resource_links: links,
            created_at,
            updated_at,
        });
    }

    tx.commit().await?;
    Ok(Json(out))
}

async fn fetch_method_links(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    space_id: Uuid,
    method_id: Uuid,
) -> ApiResult<Vec<MethodResourceLinkDto>> {
    let rows: Vec<(Uuid, Uuid, RequirementRole, bool)> = sqlx::query_as(
        r#"
        SELECT mrr.id, mrr.resource_id, mrr.role, mrr.is_required
        FROM method_resource_requirements mrr
        JOIN resources r ON r.id = mrr.resource_id
        WHERE mrr.space_id = $1 AND mrr.method_id = $2
        "#,
    )
    .bind(space_id)
    .bind(method_id)
    .fetch_all(&mut **tx)
    .await?;

    Ok(rows
        .into_iter()
        .map(
            |(id, resource_id, role, is_required)| MethodResourceLinkDto {
                id,
                resource_id,
                role,
                is_required,
            },
        )
        .collect())
}

pub async fn create_method(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, goal_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<CreateMethodRequest>,
) -> ApiResult<(StatusCode, Json<MethodDto>)> {
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::EditGraph)?;

    let goal = fetch_goal_dto(&mut tx, space_id, goal_id).await?;
    let expected_ep = expected_scope_epoch(
        &mut tx,
        space_id,
        me.current_space_epoch,
        goal.visibility,
        goal.circle_id,
    )
    .await?;
    ensure_current_epoch(expected_ep, req.key_epoch)?;
    let payload_ct = decode_b64(&req.payload_ct_b64, "payload_ct_b64")?;

    lock_space_graph(&mut tx, space_id).await?;

    sqlx::query(
        r#"
        INSERT INTO methods (
          id, space_id, goal_id, status, no_resource_needed, estimated_minutes,
          capacity_min, capacity_max, sort_order, key_epoch, payload_ct
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
        "#,
    )
    .bind(req.method_id)
    .bind(space_id)
    .bind(goal_id)
    .bind(req.status)
    .bind(req.no_resource_needed)
    .bind(req.estimated_minutes)
    .bind(req.capacity_min)
    .bind(req.capacity_max)
    .bind(req.sort_order)
    .bind(req.key_epoch)
    .bind(&payload_ct)
    .execute(&mut *tx)
    .await?;

    recompute_space_readiness(&mut tx, space_id).await?;
    record_activity(
        &mut tx,
        space_id,
        me.id,
        "method.created",
        "method",
        req.method_id,
        serde_json::json!({ "goal_id": goal_id, "status": req.status }),
    )
    .await?;

    let (created_at, updated_at): (DateTime<Utc>, DateTime<Utc>) =
        sqlx::query_as("SELECT created_at, updated_at FROM methods WHERE id = $1")
            .bind(req.method_id)
            .fetch_one(&mut *tx)
            .await?;

    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(MethodDto {
            id: req.method_id,
            goal_id,
            status: req.status,
            no_resource_needed: req.no_resource_needed,
            estimated_minutes: req.estimated_minutes,
            capacity_min: req.capacity_min,
            capacity_max: req.capacity_max,
            sort_order: req.sort_order,
            key_epoch: req.key_epoch,
            payload_ct_b64: req.payload_ct_b64,
            version: 1,
            resource_links: Vec::new(),
            created_at,
            updated_at,
        }),
    ))
}

pub async fn update_method(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, method_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<UpdateMethodRequest>,
) -> ApiResult<StatusCode> {
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::EditGraph)?;

    let row: Option<(Uuid, MethodStatus, i32)> = sqlx::query_as(
        "SELECT goal_id, status, version FROM methods WHERE id = $1 AND space_id = $2",
    )
    .bind(method_id)
    .bind(space_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((goal_id, cur_status, cur_ver)) = row else {
        return Err(ApiError::NotFound("Method not found".to_string()));
    };
    if cur_ver != req.expected_version {
        return Err(ApiError::version_conflict());
    }
    if let Some(next_status) = req.status {
        validate_method_transition(cur_status, next_status)?;
    }

    lock_space_graph(&mut tx, space_id).await?;

    // If flipping from proposed_alt -> active_required, verify no linked produced resource cycles.
    if cur_status != MethodStatus::ActiveRequired
        && req.status == Some(MethodStatus::ActiveRequired)
    {
        let producers: Vec<Uuid> = sqlx::query_scalar(
            r#"
            SELECT r.produced_by_goal_id
            FROM method_resource_requirements mrr
            JOIN resources r ON r.id = mrr.resource_id
            WHERE mrr.method_id = $1 AND mrr.is_required = true AND r.produced_by_goal_id IS NOT NULL
            "#,
        )
        .bind(method_id)
        .fetch_all(&mut *tx)
        .await?;
        for up_id in producers {
            ensure_no_cycle(&mut tx, space_id, up_id, goal_id).await?;
        }
    }

    if let Some(ref ct_b64) = req.payload_ct_b64 {
        let ep = req.key_epoch.ok_or_else(|| {
            ApiError::BadRequest("key_epoch required for payload update".to_string())
        })?;
        let goal = fetch_goal_dto(&mut tx, space_id, goal_id).await?;
        let expected_ep = expected_scope_epoch(
            &mut tx,
            space_id,
            me.current_space_epoch,
            goal.visibility,
            goal.circle_id,
        )
        .await?;
        ensure_current_epoch(expected_ep, ep)?;
        let ct = decode_b64(ct_b64, "payload_ct_b64")?;
        sqlx::query("UPDATE methods SET payload_ct = $1, key_epoch = $2 WHERE id = $3")
            .bind(&ct)
            .bind(ep)
            .bind(method_id)
            .execute(&mut *tx)
            .await?;
    }

    // H10: one statement, so swapping capacity_min/max never trips the CHECK midway,
    // and nullable fields can be cleared explicitly.
    let affected = sqlx::query(
        r#"
        UPDATE methods
        SET status = COALESCE($1, status),
            no_resource_needed = COALESCE($2, no_resource_needed),
            capacity_min = COALESCE($3, capacity_min),
            sort_order = COALESCE($4, sort_order),
            estimated_minutes = CASE WHEN $8 THEN $9 ELSE estimated_minutes END,
            capacity_max = CASE WHEN $10 THEN $11 ELSE capacity_max END,
            version = version + 1,
            updated_at = now()
        WHERE id = $5 AND space_id = $6 AND version = $7
        "#,
    )
    .bind(req.status)
    .bind(req.no_resource_needed)
    .bind(req.capacity_min)
    .bind(req.sort_order)
    .bind(method_id)
    .bind(space_id)
    .bind(req.expected_version)
    .bind(req.estimated_minutes.is_some())
    .bind(req.estimated_minutes.flatten())
    .bind(req.capacity_max.is_some())
    .bind(req.capacity_max.flatten())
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

pub async fn soft_delete_method(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, method_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::EditGraph)?;
    lock_space_graph(&mut tx, space_id).await?;
    sqlx::query("SELECT set_config('app.include_deleted', 'true', true)")
        .execute(&mut *tx)
        .await?;

    let affected = sqlx::query(
        "UPDATE methods SET deleted_at = now(), updated_at = now() WHERE id = $1 AND space_id = $2 AND deleted_at IS NULL",
    )
    .bind(method_id)
    .bind(space_id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if affected == 0 {
        return Err(ApiError::NotFound("Method not found".to_string()));
    }
    recompute_space_readiness(&mut tx, space_id).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// L9/H7: steward or the parent goal's creator; dependents removed in SQL.
pub async fn shred_method(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, method_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::EditGraph)?;
    let deleted: bool = sqlx::query_scalar("SELECT syz_hard_delete_method($1, $2, false)")
        .bind(space_id)
        .bind(method_id)
        .fetch_one(&mut *tx)
        .await?;
    if !deleted {
        return Err(ApiError::NotFound("Method not found".to_string()));
    }
    recompute_space_readiness(&mut tx, space_id).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn link_resource(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, method_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<LinkResourceRequest>,
) -> ApiResult<StatusCode> {
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::EditGraph)?;
    lock_space_graph(&mut tx, space_id).await?;

    let method_row: Option<(Uuid, MethodStatus)> =
        sqlx::query_as("SELECT goal_id, status FROM methods WHERE id = $1 AND space_id = $2")
            .bind(method_id)
            .bind(space_id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some((goal_id, m_status)) = method_row else {
        return Err(ApiError::NotFound("Method not found".to_string()));
    };

    let res_row: Option<(Option<Uuid>, bool, Option<Uuid>)> = sqlx::query_as(
        "SELECT produced_by_goal_id, is_shared, scope_goal_id FROM resources WHERE id = $1 AND space_id = $2",
    )
    .bind(req.resource_id)
    .bind(space_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((producer, is_shared, scope_goal_id)) = res_row else {
        return Err(ApiError::NotFound("Resource not found".to_string()));
    };

    if !is_shared && scope_goal_id != Some(goal_id) {
        return Err(ApiError::Forbidden(
            "Resource is local to another goal. Toggle 'Share with space' first.".to_string(),
        ));
    }

    if req.is_required && m_status == MethodStatus::ActiveRequired {
        if let Some(up_id) = producer {
            ensure_no_cycle(&mut tx, space_id, up_id, goal_id).await?;
        }
    }

    sqlx::query(
        r#"
        INSERT INTO method_resource_requirements (space_id, method_id, resource_id, role, is_required)
        VALUES ($1, $2, $3, $4, $5)
        ON CONFLICT (method_id, resource_id)
        DO UPDATE SET role = EXCLUDED.role, is_required = EXCLUDED.is_required
        "#,
    )
    .bind(space_id)
    .bind(method_id)
    .bind(req.resource_id)
    .bind(req.role)
    .bind(req.is_required)
    .execute(&mut *tx)
    .await?;

    recompute_space_readiness(&mut tx, space_id).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn unlink_resource(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, method_id, resource_id)): Path<(Uuid, Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::EditGraph)?;
    lock_space_graph(&mut tx, space_id).await?;

    let deleted = sqlx::query(
        "DELETE FROM method_resource_requirements WHERE space_id = $1 AND method_id = $2 AND resource_id = $3",
    )
    .bind(space_id)
    .bind(method_id)
    .bind(resource_id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    // L7
    if deleted == 0 {
        return Err(ApiError::NotFound("Link not found".to_string()));
    }

    recompute_space_readiness(&mut tx, space_id).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
