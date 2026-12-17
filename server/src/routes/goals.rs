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
        graph::{
            ensure_publish_rules, ensure_publish_strict, lock_space_graph,
            recompute_space_readiness,
        },
        state_machine::validate_goal_transition,
        validate::{double_option, ensure_circles_visible},
    },
    error::{ApiError, ApiResult},
    middleware::auth::AuthSession,
    models::{
        decode_b64, encode_b64, DerivedReadiness, GoalStatus, UrgencyLevel, VisibilityTier,
        CIPHER_SUITE_V1,
    },
    rbac::{require_permission, Permission},
};

#[derive(Debug, Serialize)]
pub struct GoalDto {
    pub id: Uuid,
    pub space_id: Uuid,
    pub circle_id: Option<Uuid>,
    pub visibility: VisibilityTier,
    pub status: GoalStatus,
    pub derived_readiness: DerivedReadiness,
    pub urgency: UrgencyLevel,
    pub due_at: Option<DateTime<Utc>>,
    pub downstream_impact: i32,
    pub key_epoch: i32,
    pub cipher_suite: String,
    pub payload_ct_b64: String,
    pub created_by: Uuid,
    pub version: i32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
    pub is_linked_upstream: bool,
}

#[derive(Deserialize)]
pub struct ListGoalsQuery {
    pub status: Option<GoalStatus>,
    pub readiness: Option<DerivedReadiness>,
    /// When true, returns only Exploring (draft) goals that block at least one active downstream goal.
    pub needs_scoping: Option<bool>,
}

#[derive(Deserialize)]
pub struct CreateGoalRequest {
    pub goal_id: Uuid,
    pub circle_id: Option<Uuid>,
    #[serde(default = "default_visibility")]
    pub visibility: VisibilityTier,
    #[serde(default = "default_urgency")]
    pub urgency: UrgencyLevel,
    pub due_at: Option<DateTime<Utc>>,
    pub key_epoch: i32,
    pub payload_ct_b64: String,
}

fn default_visibility() -> VisibilityTier {
    VisibilityTier::Space
}
fn default_urgency() -> UrgencyLevel {
    UrgencyLevel::Normal
}

#[derive(Deserialize)]
pub struct UpdateGoalRequest {
    pub expected_version: i32,
    pub key_epoch: Option<i32>,
    pub payload_ct_b64: Option<String>,
    pub urgency: Option<UrgencyLevel>,
    /// absent = keep, null = clear, value = set (H10).
    #[serde(default, deserialize_with = "double_option")]
    pub due_at: Option<Option<DateTime<Utc>>>,
}

#[derive(Deserialize)]
pub struct TransitionGoalStatusRequest {
    pub status: GoalStatus,
}

#[derive(Serialize)]
pub struct GoalDetailDto {
    pub goal: GoalDto,
    pub active_method_count: i64,
    pub completed_method_count: i64,
}

#[derive(Debug, sqlx::FromRow)]
struct GoalRow {
    id: Uuid,
    space_id: Uuid,
    circle_id: Option<Uuid>,
    visibility: VisibilityTier,
    status: GoalStatus,
    derived_readiness: DerivedReadiness,
    urgency: UrgencyLevel,
    due_at: Option<DateTime<Utc>>,
    downstream_impact: i32,
    key_epoch: i32,
    cipher_suite: String,
    payload_ct: Vec<u8>,
    created_by: Uuid,
    version: i32,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    completed_at: Option<DateTime<Utc>>,
}

impl From<GoalRow> for GoalDto {
    fn from(r: GoalRow) -> Self {
        let is_linked_upstream = r.downstream_impact > 0;
        Self {
            id: r.id,
            space_id: r.space_id,
            circle_id: r.circle_id,
            visibility: r.visibility,
            status: r.status,
            derived_readiness: r.derived_readiness,
            urgency: r.urgency,
            due_at: r.due_at,
            downstream_impact: r.downstream_impact,
            key_epoch: r.key_epoch,
            cipher_suite: r.cipher_suite,
            payload_ct_b64: encode_b64(&r.payload_ct),
            created_by: r.created_by,
            version: r.version,
            created_at: r.created_at,
            updated_at: r.updated_at,
            completed_at: r.completed_at,
            is_linked_upstream,
        }
    }
}

pub async fn fetch_goal_dto(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    space_id: Uuid,
    goal_id: Uuid,
) -> ApiResult<GoalDto> {
    let row: Option<GoalRow> = sqlx::query_as(
        r#"
        SELECT g.id, g.space_id, g.circle_id, g.visibility, g.status, g.derived_readiness,
               g.urgency, g.due_at, g.downstream_impact, g.key_epoch, g.cipher_suite,
               g.payload_ct, g.created_by, g.version, g.created_at, g.updated_at, g.completed_at
        FROM goals g
        WHERE g.space_id = $1 AND g.id = $2
        "#,
    )
    .bind(space_id)
    .bind(goal_id)
    .fetch_optional(&mut **tx)
    .await?;

    let Some(r) = row else {
        return Err(ApiError::NotFound("Goal not found".to_string()));
    };

    Ok(r.into())
}

pub async fn expected_scope_epoch(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    space_id: Uuid,
    space_epoch: i32,
    visibility: VisibilityTier,
    circle_id: Option<Uuid>,
) -> ApiResult<i32> {
    if visibility == VisibilityTier::Space {
        return Ok(space_epoch);
    }
    let cid = circle_id.ok_or_else(|| {
        ApiError::BadRequest(
            "circle_id is required when visibility is circle or restricted".to_string(),
        )
    })?;
    let ep: Option<i32> =
        sqlx::query_scalar("SELECT current_key_epoch FROM circles WHERE id = $1 AND space_id = $2")
            .bind(cid)
            .bind(space_id)
            .fetch_optional(&mut **tx)
            .await?;
    ep.ok_or_else(|| ApiError::NotFound("Circle not found or inaccessible".to_string()))
}

/// Checks the target scope's epoch, enforces `rotation_required_since` (M-6), and
/// increments its payload write counter (I-1).
pub async fn ensure_writable_scope(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    space_id: Uuid,
    space_epoch: i32,
    visibility: VisibilityTier,
    circle_id: Option<Uuid>,
    provided_epoch: i32,
    delta: i64,
) -> ApiResult<()> {
    let expected_ep =
        expected_scope_epoch(tx, space_id, space_epoch, visibility, circle_id).await?;
    let (scope_type, scope_id) = if visibility == VisibilityTier::Space {
        (crate::models::ScopeType::Space, space_id)
    } else {
        let cid = circle_id.ok_or_else(|| {
            ApiError::BadRequest(
                "circle_id is required when visibility is circle or restricted".to_string(),
            )
        })?;
        (crate::models::ScopeType::Circle, cid)
    };
    ensure_writable_epoch(
        tx,
        space_id,
        scope_type,
        scope_id,
        expected_ep,
        provided_epoch,
        delta,
    )
    .await
}

pub async fn list_goals(
    State(state): State<AppState>,
    session: AuthSession,
    Path(space_id): Path<Uuid>,
    Query(q): Query<ListGoalsQuery>,
) -> ApiResult<Json<Vec<GoalDto>>> {
    let (mut tx, me) = begin_space_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::ViewSpace)?;

    let needs_scoping = q.needs_scoping.unwrap_or(false);
    let rows: Vec<GoalRow> = sqlx::query_as(
        r#"
        SELECT g.id, g.space_id, g.circle_id, g.visibility, g.status, g.derived_readiness,
               g.urgency, g.due_at, g.downstream_impact, g.key_epoch, g.cipher_suite,
               g.payload_ct, g.created_by, g.version, g.created_at, g.updated_at, g.completed_at
        FROM goals g
        WHERE g.space_id = $1
          AND ($2::goal_status IS NULL OR g.status = $2)
          AND ($3::derived_readiness IS NULL OR g.derived_readiness = $3)
          AND (NOT $4 OR (g.status = 'draft' AND g.downstream_impact > 0))
        ORDER BY g.updated_at DESC
        LIMIT 500
        "#,
    )
    .bind(space_id)
    .bind(q.status)
    .bind(q.readiness)
    .bind(needs_scoping)
    .fetch_all(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(Json(rows.into_iter().map(Into::into).collect()))
}

pub async fn create_goal(
    State(state): State<AppState>,
    session: AuthSession,
    Path(space_id): Path<Uuid>,
    Json(req): Json<CreateGoalRequest>,
) -> ApiResult<(StatusCode, Json<GoalDto>)> {
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::EditGraph)?;

    // C2: a circle reference must be a visible circle of this space, also for
    // space-visible goals (it was previously stored unchecked).
    if let Some(cid) = req.circle_id {
        ensure_circles_visible(&mut tx, space_id, &[cid]).await?;
    }
    ensure_writable_scope(
        &mut tx,
        space_id,
        me.current_space_epoch,
        req.visibility,
        req.circle_id,
        req.key_epoch,
        1,
    )
    .await?;
    let payload_ct = decode_b64(&req.payload_ct_b64, "payload_ct_b64")?;

    lock_space_graph(&mut tx, space_id).await?;

    // All new goals begin in `draft` (Exploring) for draft-flexible, publish-strict flow.
    sqlx::query(
        r#"
        INSERT INTO goals (
          id, space_id, circle_id, visibility, status, derived_readiness,
          urgency, due_at, key_epoch, cipher_suite, payload_ct, created_by
        ) VALUES ($1, $2, $3, $4, 'draft', 'ready', $5, $6, $7, $8, $9, $10)
        "#,
    )
    .bind(req.goal_id)
    .bind(space_id)
    .bind(req.circle_id)
    .bind(req.visibility)
    .bind(req.urgency)
    .bind(req.due_at)
    .bind(req.key_epoch)
    .bind(CIPHER_SUITE_V1)
    .bind(&payload_ct)
    .bind(me.id)
    .execute(&mut *tx)
    .await?;

    record_activity(
        &mut tx,
        space_id,
        me.id,
        "goal.created",
        "goal",
        req.goal_id,
        serde_json::json!({ "status": "draft", "urgency": req.urgency }),
    )
    .await?;

    let dto = fetch_goal_dto(&mut tx, space_id, req.goal_id).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(dto)))
}

pub async fn get_goal(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, goal_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<GoalDetailDto>> {
    let (mut tx, me) = begin_space_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::ViewSpace)?;

    let goal = fetch_goal_dto(&mut tx, space_id, goal_id).await?;
    let (active_cnt, done_cnt): (i64, i64) = sqlx::query_as(
        r#"
        SELECT
          COUNT(*) FILTER (WHERE status = 'active_required'),
          COUNT(*) FILTER (WHERE status = 'completed')
        FROM methods
        WHERE space_id = $1 AND goal_id = $2
        "#,
    )
    .bind(space_id)
    .bind(goal_id)
    .fetch_one(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(Json(GoalDetailDto {
        goal,
        active_method_count: active_cnt,
        completed_method_count: done_cnt,
    }))
}

pub async fn update_goal(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, goal_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<UpdateGoalRequest>,
) -> ApiResult<Json<GoalDto>> {
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::EditGraph)?;

    let current = fetch_goal_dto(&mut tx, space_id, goal_id).await?;
    if current.version != req.expected_version {
        return Err(ApiError::version_conflict());
    }

    let next_epoch = if let Some(ref ct_b64) = req.payload_ct_b64 {
        let ep = req.key_epoch.ok_or_else(|| {
            ApiError::BadRequest("key_epoch required when updating payload".to_string())
        })?;
        ensure_writable_scope(
            &mut tx,
            space_id,
            me.current_space_epoch,
            current.visibility,
            current.circle_id,
            ep,
            1,
        )
        .await?;
        let ct = decode_b64(ct_b64, "payload_ct_b64")?;
        sqlx::query("UPDATE goals SET payload_ct = $1, key_epoch = $2 WHERE id = $3")
            .bind(&ct)
            .bind(ep)
            .bind(goal_id)
            .execute(&mut *tx)
            .await?;
        ep
    } else {
        current.key_epoch
    };

    let next_urgency = req.urgency.unwrap_or(current.urgency);
    let next_due = match req.due_at {
        Some(d) => d,
        None => current.due_at,
    };

    let updated = sqlx::query(
        r#"
        UPDATE goals
        SET urgency = $1, due_at = $2, key_epoch = $3,
            version = version + 1, updated_at = now()
        WHERE id = $4 AND space_id = $5 AND version = $6
        "#,
    )
    .bind(next_urgency)
    .bind(next_due)
    .bind(next_epoch)
    .bind(goal_id)
    .bind(space_id)
    .bind(req.expected_version)
    .execute(&mut *tx)
    .await?
    .rows_affected();

    if updated == 0 {
        return Err(ApiError::version_conflict());
    }

    let dto = fetch_goal_dto(&mut tx, space_id, goal_id).await?;
    tx.commit().await?;
    Ok(Json(dto))
}

pub async fn publish_goal(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, goal_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<GoalDto>> {
    transition_status_inner(state, session, space_id, goal_id, GoalStatus::Active).await
}

pub async fn transition_goal_status(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, goal_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<TransitionGoalStatusRequest>,
) -> ApiResult<Json<GoalDto>> {
    transition_status_inner(state, session, space_id, goal_id, req.status).await
}

async fn transition_status_inner(
    state: AppState,
    session: AuthSession,
    space_id: Uuid,
    goal_id: Uuid,
    target: GoalStatus,
) -> ApiResult<Json<GoalDto>> {
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::EditGraph)?;

    lock_space_graph(&mut tx, space_id).await?;
    let current = fetch_goal_dto(&mut tx, space_id, goal_id).await?;
    validate_goal_transition(current.status, target)?;

    // H14: every entry into Active passes publish-strict (Draft -> Archived -> Active
    // used to skip it). Re-activations may count completed methods.
    if target == GoalStatus::Active && current.status != GoalStatus::Active {
        if current.status == GoalStatus::Draft {
            ensure_publish_strict(&mut tx, space_id, goal_id).await?;
        } else {
            ensure_publish_rules(&mut tx, space_id, goal_id, true).await?;
        }
    }
    // H14: a goal held by a blocking objection or an unfinished upstream cannot complete.
    if target == GoalStatus::Completed
        && matches!(
            current.derived_readiness,
            DerivedReadiness::ObjectionHeld | DerivedReadiness::BlockedUpstream
        )
    {
        return Err(ApiError::conflict(
            "GOAL_BLOCKED",
            "Resolve blocking objections and finish upstream goals before completing this goal",
        ));
    }

    let completed_at = if target == GoalStatus::Completed {
        Some(Utc::now())
    } else if target == GoalStatus::Active {
        None
    } else {
        current.completed_at
    };

    sqlx::query(
        r#"
        UPDATE goals
        SET status = $1, completed_at = $2, version = version + 1, updated_at = now()
        WHERE id = $3 AND space_id = $4
        "#,
    )
    .bind(target)
    .bind(completed_at)
    .bind(goal_id)
    .bind(space_id)
    .execute(&mut *tx)
    .await?;

    // Sync produced USING resources on completion or reopen.
    if target == GoalStatus::Completed && current.status != GoalStatus::Completed {
        sqlx::query(
            "UPDATE resources SET status = 'available', updated_at = now() WHERE space_id = $1 AND produced_by_goal_id = $2",
        )
        .bind(space_id)
        .bind(goal_id)
        .execute(&mut *tx)
        .await?;
    } else if target == GoalStatus::Active && current.status == GoalStatus::Completed {
        sqlx::query(
            "UPDATE resources SET status = 'needed', updated_at = now() WHERE space_id = $1 AND produced_by_goal_id = $2",
        )
        .bind(space_id)
        .bind(goal_id)
        .execute(&mut *tx)
        .await?;
    }

    let needs_post_action_review = if target == GoalStatus::Completed
        && current.urgency == UrgencyLevel::Urgent
    {
        let dissent_cnt: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM objections WHERE space_id = $1 AND target_type = 'goal' AND target_id = $2 AND status = 'proceeded_under_dissent'",
        )
        .bind(space_id)
        .bind(goal_id)
        .fetch_one(&mut *tx)
        .await?;
        dissent_cnt > 0
    } else {
        false
    };

    recompute_space_readiness(&mut tx, space_id).await?;
    record_activity(
        &mut tx,
        space_id,
        me.id,
        "goal.status_changed",
        "goal",
        goal_id,
        serde_json::json!({
            "from": current.status,
            "to": target,
            "needs_post_action_review": needs_post_action_review,
        }),
    )
    .await?;

    let dto = fetch_goal_dto(&mut tx, space_id, goal_id).await?;
    tx.commit().await?;
    Ok(Json(dto))
}

pub async fn soft_delete_goal(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, goal_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::EditGraph)?;

    lock_space_graph(&mut tx, space_id).await?;
    // PostgreSQL evaluates the FOR SELECT RLS policy against the updated row;
    // allow this transaction to see the newly tombstoned row while guarding WHERE deleted_at IS NULL.
    sqlx::query("SELECT set_config('app.include_deleted', 'true', true)")
        .execute(&mut *tx)
        .await?;
    let affected = sqlx::query(
        "UPDATE goals SET deleted_at = now(), updated_at = now() WHERE id = $1 AND space_id = $2 AND deleted_at IS NULL",
    )
    .bind(goal_id)
    .bind(space_id)
    .execute(&mut *tx)
    .await?
    .rows_affected();

    if affected == 0 {
        return Err(ApiError::NotFound("Goal not found".to_string()));
    }

    recompute_space_readiness(&mut tx, space_id).await?;
    record_activity(
        &mut tx,
        space_id,
        me.id,
        "goal.soft_deleted",
        "goal",
        goal_id,
        serde_json::json!({}),
    )
    .await?;

    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Immediate permanent hard-delete ("Shred now" — Minimalist Trace).
/// Permitted for any steward or the goal's original creator.
pub async fn shred_goal(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, goal_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::EditGraph)?;

    lock_space_graph(&mut tx, space_id).await?;
    // H7/L9: authorization (steward or creator) and dependent cleanup (local resources,
    // objections, activity) happen atomically inside the SECURITY DEFINER helper.
    let deleted: bool = sqlx::query_scalar("SELECT syz_hard_delete_goal($1, $2, false)")
        .bind(space_id)
        .bind(goal_id)
        .fetch_one(&mut *tx)
        .await?;
    if !deleted {
        return Err(ApiError::NotFound("Goal not found".to_string()));
    }

    recompute_space_readiness(&mut tx, space_id).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
