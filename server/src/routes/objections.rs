use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    db::{
        begin_space_tx, ensure_current_epoch, record_activity, required_steward_quorum, AppState,
    },
    domain::graph::{lock_space_graph, recompute_space_readiness},
    error::{ApiError, ApiResult},
    middleware::auth::AuthSession,
    models::{
        decode_b64, encode_b64, CircleKind, MemberRole, MembershipStatus, ObjectionCategory,
        ObjectionSeverity, ObjectionStatus, ObjectionTargetType, StewardActionType, UrgencyLevel,
    },
    rbac::{require_permission, Permission},
};

pub const MAX_OPEN_PARAMOUNT_PER_MEMBER: i64 = 5;

#[derive(Debug, sqlx::FromRow)]
struct ObjectionRow {
    id: Uuid,
    space_id: Uuid,
    target_type: ObjectionTargetType,
    target_id: Uuid,
    raised_by_membership_id: Uuid,
    raised_by_status: MembershipStatus,
    severity: ObjectionSeverity,
    category: ObjectionCategory,
    status: ObjectionStatus,
    assigned_circle_id: Option<Uuid>,
    review_due_at: Option<DateTime<Utc>>,
    resolved_by: Option<Uuid>,
    key_epoch: i32,
    payload_ct: Vec<u8>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct ObjectionDto {
    pub id: Uuid,
    pub space_id: Uuid,
    pub target_type: ObjectionTargetType,
    pub target_id: Uuid,
    pub raised_by_membership_id: Uuid,
    pub raised_by_is_revoked: bool,
    pub severity: ObjectionSeverity,
    pub category: ObjectionCategory,
    pub status: ObjectionStatus,
    pub assigned_circle_id: Option<Uuid>,
    pub review_due_at: Option<DateTime<Utc>>,
    pub resolved_by: Option<Uuid>,
    pub key_epoch: i32,
    pub payload_ct_b64: String,
    pub target_urgency: UrgencyLevel,
    pub dissent_approvals_count: i64,
    pub required_dissent_approvals: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Deserialize)]
pub struct ListObjectionsQuery {
    pub target_type: Option<ObjectionTargetType>,
    pub target_id: Option<Uuid>,
    pub circle_id: Option<Uuid>,
    pub status: Option<ObjectionStatus>,
    pub escalated_only: Option<bool>,
}

#[derive(Deserialize)]
pub struct CreateObjectionRequest {
    pub objection_id: Uuid,
    pub target_type: ObjectionTargetType,
    pub target_id: Uuid,
    pub severity: ObjectionSeverity,
    #[serde(default = "default_category")]
    pub category: ObjectionCategory,
    pub assigned_circle_id: Option<Uuid>,
    /// Optional explicit deadline; defaults by target goal urgency (24h/48h/72h) for paramount.
    pub review_due_at: Option<DateTime<Utc>>,
    pub key_epoch: i32,
    pub payload_ct_b64: String,
}

fn default_category() -> ObjectionCategory {
    ObjectionCategory::Local
}

#[derive(Deserialize)]
pub struct UpdateObjectionRequest {
    pub status: Option<ObjectionStatus>,
    pub assigned_circle_id: Option<Option<Uuid>>,
    pub category: Option<ObjectionCategory>,
    pub key_epoch: Option<i32>,
    pub payload_ct_b64: Option<String>,
}

/// Promotes expired open/in_discussion paramount objections to `overdue` (stays blocking).
pub async fn refresh_overdue_objections(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    space_id: Uuid,
) -> ApiResult<u64> {
    let rows = sqlx::query(
        r#"
        UPDATE objections
        SET status = 'overdue', updated_at = now()
        WHERE space_id = $1
          AND severity = 'paramount_blocking'
          AND status IN ('open', 'in_discussion')
          AND review_due_at IS NOT NULL
          AND review_due_at <= now()
        "#,
    )
    .bind(space_id)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    Ok(rows)
}

async fn resolve_target_goal_info(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    space_id: Uuid,
    target_type: ObjectionTargetType,
    target_id: Uuid,
) -> ApiResult<(Option<Uuid>, UrgencyLevel, Option<Uuid>)> {
    let goal_id: Option<Uuid> = match target_type {
        ObjectionTargetType::Goal => Some(target_id),
        ObjectionTargetType::Method => {
            sqlx::query_scalar("SELECT goal_id FROM methods WHERE id = $1 AND space_id = $2")
                .bind(target_id)
                .bind(space_id)
                .fetch_optional(&mut **tx)
                .await?
        }
        ObjectionTargetType::Resource => sqlx::query_scalar(
            "SELECT scope_goal_id FROM resources WHERE id = $1 AND space_id = $2",
        )
        .bind(target_id)
        .bind(space_id)
        .fetch_optional(&mut **tx)
        .await?
        .flatten(),
    };

    if let Some(gid) = goal_id {
        let row: Option<(UrgencyLevel, Option<Uuid>)> =
            sqlx::query_as("SELECT urgency, circle_id FROM goals WHERE id = $1 AND space_id = $2")
                .bind(gid)
                .bind(space_id)
                .fetch_optional(&mut **tx)
                .await?;
        if let Some((urg, cid)) = row {
            return Ok((Some(gid), urg, cid));
        }
    }
    Ok((goal_id, UrgencyLevel::Normal, None))
}

async fn auto_route_circle(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    space_id: Uuid,
    category: ObjectionCategory,
    goal_circle_id: Option<Uuid>,
) -> ApiResult<Option<Uuid>> {
    if category == ObjectionCategory::Local {
        if let Some(cid) = goal_circle_id {
            return Ok(Some(cid));
        }
    }
    let preferred_kind = match category {
        ObjectionCategory::Local => CircleKind::ProjectCrew,
        ObjectionCategory::Technical => CircleKind::CommunityOfPractice,
        ObjectionCategory::Strategic => CircleKind::StrategicCircle,
    };
    let cid: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM circles WHERE space_id = $1 AND kind = $2 ORDER BY created_at ASC LIMIT 1",
    )
    .bind(space_id)
    .bind(preferred_kind)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(cid)
}

pub async fn list_objections(
    State(state): State<AppState>,
    session: AuthSession,
    Path(space_id): Path<Uuid>,
    Query(q): Query<ListObjectionsQuery>,
) -> ApiResult<Json<Vec<ObjectionDto>>> {
    let (mut tx, me) = begin_space_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::ViewSpace)?;

    let _ = refresh_overdue_objections(&mut tx, space_id).await?;
    let (required_quorum, _) = required_steward_quorum(&mut tx, space_id).await?;
    let escalated_only = q.escalated_only.unwrap_or(false);

    let rows: Vec<ObjectionRow> = sqlx::query_as(
        r#"
        SELECT o.id, o.space_id, o.target_type, o.target_id, o.raised_by_membership_id,
               sm.status AS raised_by_status, o.severity, o.category, o.status,
               o.assigned_circle_id, o.review_due_at, o.resolved_by, o.key_epoch,
               o.payload_ct, o.created_at, o.updated_at
        FROM objections o
        JOIN space_memberships sm ON sm.id = o.raised_by_membership_id
        WHERE o.space_id = $1
          AND ($2::objection_target_type IS NULL OR o.target_type = $2)
          AND ($3::uuid IS NULL OR o.target_id = $3)
          AND ($4::uuid IS NULL OR o.assigned_circle_id = $4)
          AND ($5::objection_status IS NULL OR o.status = $5)
          AND (NOT $6 OR o.status IN ('escalated', 'overdue'))
        ORDER BY o.created_at DESC
        LIMIT 300
        "#,
    )
    .bind(space_id)
    .bind(q.target_type)
    .bind(q.target_id)
    .bind(q.circle_id)
    .bind(q.status)
    .bind(escalated_only)
    .fetch_all(&mut *tx)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let (_, urgency, _) =
            resolve_target_goal_info(&mut tx, space_id, r.target_type, r.target_id).await?;
        let approvals_count: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*) FROM steward_approvals
            WHERE space_id = $1 AND action_type = $2 AND target_id = $3 AND expires_at > now()
            "#,
        )
        .bind(space_id)
        .bind(StewardActionType::ProceedUnderDissent)
        .bind(r.id)
        .fetch_one(&mut *tx)
        .await?;

        out.push(ObjectionDto {
            id: r.id,
            space_id: r.space_id,
            target_type: r.target_type,
            target_id: r.target_id,
            raised_by_membership_id: r.raised_by_membership_id,
            raised_by_is_revoked: r.raised_by_status == MembershipStatus::Revoked,
            severity: r.severity,
            category: r.category,
            status: r.status,
            assigned_circle_id: r.assigned_circle_id,
            review_due_at: r.review_due_at,
            resolved_by: r.resolved_by,
            key_epoch: r.key_epoch,
            payload_ct_b64: encode_b64(&r.payload_ct),
            target_urgency: urgency,
            dissent_approvals_count: approvals_count,
            required_dissent_approvals: required_quorum,
            created_at: r.created_at,
            updated_at: r.updated_at,
        });
    }

    tx.commit().await?;
    Ok(Json(out))
}

pub async fn create_objection(
    State(state): State<AppState>,
    session: AuthSession,
    Path(space_id): Path<Uuid>,
    Json(req): Json<CreateObjectionRequest>,
) -> ApiResult<(StatusCode, Json<ObjectionDto>)> {
    let (mut tx, me) = begin_space_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::RaiseObjection)?;
    ensure_current_epoch(me.current_space_epoch, req.key_epoch)?;
    let payload_ct = decode_b64(&req.payload_ct_b64, "payload_ct_b64")?;

    lock_space_graph(&mut tx, space_id).await?;

    // Anti-griefing cap: max 5 simultaneous open paramount objections per non-steward.
    if req.severity == ObjectionSeverity::ParamountBlocking && me.role != MemberRole::Steward {
        let open_count: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*) FROM objections
            WHERE space_id = $1
              AND raised_by_membership_id = $2
              AND severity = 'paramount_blocking'
              AND status IN ('open', 'in_discussion', 'overdue', 'escalated')
            "#,
        )
        .bind(space_id)
        .bind(me.id)
        .fetch_one(&mut *tx)
        .await?;
        if open_count >= MAX_OPEN_PARAMOUNT_PER_MEMBER {
            return Err(ApiError::conflict(
                "OBJECTION_CAP_REACHED",
                format!(
                    "You already have {MAX_OPEN_PARAMOUNT_PER_MEMBER} open Paramount Objections. Resolve or ask a steward to review before opening another."
                ),
            ));
        }
    }

    let (_, urgency, goal_circle_id) =
        resolve_target_goal_info(&mut tx, space_id, req.target_type, req.target_id).await?;

    let assigned_circle_id = match req.assigned_circle_id {
        Some(cid) => Some(cid),
        None => auto_route_circle(&mut tx, space_id, req.category, goal_circle_id).await?,
    };

    let review_due_at = if req.severity == ObjectionSeverity::ParamountBlocking {
        Some(req.review_due_at.unwrap_or_else(|| {
            let hours = match urgency {
                UrgencyLevel::Urgent => 24,
                UrgencyLevel::TimeSensitive => 48,
                UrgencyLevel::Normal => 72,
            };
            Utc::now() + Duration::hours(hours)
        }))
    } else {
        req.review_due_at
    };

    sqlx::query(
        r#"
        INSERT INTO objections (
          id, space_id, target_type, target_id, raised_by_membership_id,
          severity, category, status, assigned_circle_id, review_due_at,
          key_epoch, payload_ct
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, 'open', $8, $9, $10, $11)
        "#,
    )
    .bind(req.objection_id)
    .bind(space_id)
    .bind(req.target_type)
    .bind(req.target_id)
    .bind(me.id)
    .bind(req.severity)
    .bind(req.category)
    .bind(assigned_circle_id)
    .bind(review_due_at)
    .bind(req.key_epoch)
    .bind(&payload_ct)
    .execute(&mut *tx)
    .await?;

    if req.severity == ObjectionSeverity::ParamountBlocking {
        recompute_space_readiness(&mut tx, space_id).await?;
    }

    let (required_quorum, _) = required_steward_quorum(&mut tx, space_id).await?;
    record_activity(
        &mut tx,
        space_id,
        me.id,
        "objection.created",
        "objection",
        req.objection_id,
        serde_json::json!({
            "severity": req.severity,
            "category": req.category,
            "target_type": req.target_type,
            "target_id": req.target_id,
        }),
    )
    .await?;

    let (created_at, updated_at): (DateTime<Utc>, DateTime<Utc>) =
        sqlx::query_as("SELECT created_at, updated_at FROM objections WHERE id = $1")
            .bind(req.objection_id)
            .fetch_one(&mut *tx)
            .await?;

    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(ObjectionDto {
            id: req.objection_id,
            space_id,
            target_type: req.target_type,
            target_id: req.target_id,
            raised_by_membership_id: me.id,
            raised_by_is_revoked: false,
            severity: req.severity,
            category: req.category,
            status: ObjectionStatus::Open,
            assigned_circle_id,
            review_due_at,
            resolved_by: None,
            key_epoch: req.key_epoch,
            payload_ct_b64: req.payload_ct_b64,
            target_urgency: urgency,
            dissent_approvals_count: 0,
            required_dissent_approvals: required_quorum,
            created_at,
            updated_at,
        }),
    ))
}

pub async fn update_objection(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, objection_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<UpdateObjectionRequest>,
) -> ApiResult<StatusCode> {
    let (mut tx, me) = begin_space_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::RaiseObjection)?;
    lock_space_graph(&mut tx, space_id).await?;

    let row: Option<(Uuid, ObjectionCategory, ObjectionStatus, MembershipStatus)> = sqlx::query_as(
        r#"
        SELECT o.raised_by_membership_id, o.category, o.status, sm.status
        FROM objections o
        JOIN space_memberships sm ON sm.id = o.raised_by_membership_id
        WHERE o.id = $1 AND o.space_id = $2
        "#,
    )
    .bind(objection_id)
    .bind(space_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((raised_by, cur_cat, _cur_status, raiser_status)) = row else {
        return Err(ApiError::NotFound("Objection not found".to_string()));
    };

    if req.status == Some(ObjectionStatus::ProceededUnderDissent) {
        return Err(ApiError::conflict(
            "QUORUM_REQUIRED",
            "Proceeding under recorded dissent must go through /approvals (proceed_under_dissent)",
        ));
    }

    if let Some(next_status) = req.status {
        let is_author = raised_by == me.id;
        let is_steward = me.role == MemberRole::Steward;
        let is_coord = me.role == MemberRole::Coordinator;
        let author_departed = raiser_status == MembershipStatus::Revoked;

        if next_status == ObjectionStatus::Withdrawn
            && !is_author
            && !(is_steward && author_departed)
        {
            return Err(ApiError::Forbidden(
                "Only the author (or a steward if the author left) can withdraw an objection"
                    .to_string(),
            ));
        }
        if matches!(
            next_status,
            ObjectionStatus::Resolved | ObjectionStatus::Escalated
        ) && !is_author
            && !is_steward
            && !is_coord
        {
            return Err(ApiError::Forbidden(
                "Only the author, a coordinator, or a steward can resolve or escalate".to_string(),
            ));
        }
    }

    if let Some(ref ct_b64) = req.payload_ct_b64 {
        let ep = req.key_epoch.ok_or_else(|| {
            ApiError::BadRequest("key_epoch required for payload update".to_string())
        })?;
        ensure_current_epoch(me.current_space_epoch, ep)?;
        let ct = decode_b64(ct_b64, "payload_ct_b64")?;
        sqlx::query("UPDATE objections SET payload_ct = $1, key_epoch = $2 WHERE id = $3")
            .bind(&ct)
            .bind(ep)
            .bind(objection_id)
            .execute(&mut *tx)
            .await?;
    }

    let next_cat = req.category.unwrap_or(cur_cat);
    let mut next_circle_update: Option<Option<Uuid>> = req.assigned_circle_id;
    if req.status == Some(ObjectionStatus::Escalated) && next_circle_update.is_none() {
        let auto = auto_route_circle(&mut tx, space_id, next_cat, None).await?;
        next_circle_update = Some(auto);
    }

    let resolved_by = if req.status == Some(ObjectionStatus::Resolved) {
        Some(me.id)
    } else {
        None
    };

    sqlx::query(
        r#"
        UPDATE objections
        SET status = COALESCE($1, status),
            category = $2,
            resolved_by = COALESCE($3, resolved_by),
            updated_at = now()
        WHERE id = $4 AND space_id = $5
        "#,
    )
    .bind(req.status)
    .bind(next_cat)
    .bind(resolved_by)
    .bind(objection_id)
    .bind(space_id)
    .execute(&mut *tx)
    .await?;

    if let Some(cid_opt) = next_circle_update {
        sqlx::query("UPDATE objections SET assigned_circle_id = $1 WHERE id = $2")
            .bind(cid_opt)
            .bind(objection_id)
            .execute(&mut *tx)
            .await?;
    }

    recompute_space_readiness(&mut tx, space_id).await?;
    record_activity(
        &mut tx,
        space_id,
        me.id,
        "objection.updated",
        "objection",
        objection_id,
        serde_json::json!({ "status": req.status, "category": next_cat }),
    )
    .await?;

    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn soft_delete_objection(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, objection_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (mut tx, me) = begin_space_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::RaiseObjection)?;
    lock_space_graph(&mut tx, space_id).await?;
    sqlx::query("SELECT set_config('app.include_deleted', 'true', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE objections SET deleted_at = now() WHERE id = $1 AND space_id = $2 AND deleted_at IS NULL")
        .bind(objection_id)
        .bind(space_id)
        .execute(&mut *tx)
        .await?;
    recompute_space_readiness(&mut tx, space_id).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Executed when 2-steward quorum (or sole steward) is reached for `proceed_under_dissent`.
/// Permitted ONLY when the objection is `overdue` OR the target goal is `urgent`.
pub async fn perform_proceed_under_dissent(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    space_id: Uuid,
    actor_id: Uuid,
    objection_id: Uuid,
) -> ApiResult<()> {
    let _ = refresh_overdue_objections(tx, space_id).await?;
    let row: Option<(ObjectionTargetType, Uuid, ObjectionStatus)> = sqlx::query_as(
        "SELECT target_type, target_id, status FROM objections WHERE id = $1 AND space_id = $2",
    )
    .bind(objection_id)
    .bind(space_id)
    .fetch_optional(&mut **tx)
    .await?;
    let Some((target_type, target_id, status)) = row else {
        return Err(ApiError::NotFound("Objection not found".to_string()));
    };

    let (_, urgency, _) = resolve_target_goal_info(tx, space_id, target_type, target_id).await?;
    let allowed = status == ObjectionStatus::Overdue || urgency == UrgencyLevel::Urgent;
    if !allowed {
        return Err(ApiError::conflict(
            "TIMEBOX_NOT_ELAPSED",
            "Proceeding under recorded dissent is only allowed after the review timebox expires (overdue), or immediately on urgent goals",
        ));
    }

    lock_space_graph(tx, space_id).await?;
    sqlx::query(
        "UPDATE objections SET status = 'proceeded_under_dissent', resolved_by = $1, updated_at = now() WHERE id = $2 AND space_id = $3",
    )
    .bind(actor_id)
    .bind(objection_id)
    .bind(space_id)
    .execute(&mut **tx)
    .await?;

    recompute_space_readiness(tx, space_id).await?;
    record_activity(
        tx,
        space_id,
        actor_id,
        "objection.proceeded_under_dissent",
        "objection",
        objection_id,
        serde_json::json!({ "target_type": target_type, "target_id": target_id, "urgent": urgency == UrgencyLevel::Urgent }),
    )
    .await?;

    Ok(())
}
