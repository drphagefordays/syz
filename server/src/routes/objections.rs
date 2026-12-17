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
        begin_space_tx, begin_space_write_tx, ensure_writable_epoch, record_activity,
        required_steward_quorum, AppState,
    },
    domain::{
        graph::{lock_space_graph, recompute_space_readiness},
        validate::{circle_current_epoch, double_option, ensure_circles_visible},
    },
    error::{ApiError, ApiResult},
    middleware::auth::AuthSession,
    models::{
        decode_b64, encode_b64, CircleKind, MemberRole, MembershipStatus, ObjectionCategory,
        ObjectionSeverity, ObjectionStatus, ObjectionTargetType, ScopeType, UrgencyLevel,
        VisibilityTier,
    },
    rbac::{require_permission, Permission},
};

pub const MAX_OPEN_PARAMOUNT_PER_MEMBER: i64 = 5;
/// Longest review timebox a client may request (H4: no year-9999 deadlines).
pub const MAX_REVIEW_WINDOW_DAYS: i64 = 30;

#[derive(Debug, sqlx::FromRow)]
struct ObjectionRow {
    id: Uuid,
    space_id: Uuid,
    target_type: ObjectionTargetType,
    target_id: Uuid,
    raised_by_membership_id: Uuid,
    raised_by_status: Option<MembershipStatus>,
    severity: ObjectionSeverity,
    category: ObjectionCategory,
    status: ObjectionStatus,
    assigned_circle_id: Option<Uuid>,
    review_due_at: Option<DateTime<Utc>>,
    resolved_by: Option<Uuid>,
    key_epoch: i32,
    payload_scope: ScopeType,
    payload_scope_id: Option<Uuid>,
    payload_ct: Vec<u8>,
    target_urgency: Option<UrgencyLevel>,
    dissent_approvals_count: i64,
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
    /// Key scope the payload is encrypted under ('space' unless the client chose a circle key).
    pub payload_scope: ScopeType,
    pub payload_scope_id: Option<Uuid>,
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
    /// 'space' (default) or 'circle' when the payload is encrypted under the target goal's circle key.
    #[serde(default)]
    pub payload_scope: Option<ScopeType>,
}

fn default_category() -> ObjectionCategory {
    ObjectionCategory::Local
}

#[derive(Deserialize)]
pub struct UpdateObjectionRequest {
    pub status: Option<ObjectionStatus>,
    #[serde(default, deserialize_with = "double_option")]
    pub assigned_circle_id: Option<Option<Uuid>>,
    pub category: Option<ObjectionCategory>,
    pub key_epoch: Option<i32>,
    pub payload_ct_b64: Option<String>,
}

const OPEN_STATUSES: [ObjectionStatus; 4] = [
    ObjectionStatus::Open,
    ObjectionStatus::InDiscussion,
    ObjectionStatus::Overdue,
    ObjectionStatus::Escalated,
];

/// H4: allowed manual transitions. `open` and `overdue` are never set by clients
/// (`overdue` is derived from the timebox), and terminal states never change.
pub fn objection_transition_allowed(from: ObjectionStatus, to: ObjectionStatus) -> bool {
    use ObjectionStatus::*;
    matches!(
        (from, to),
        (Open, InDiscussion | Resolved | Withdrawn | Escalated)
            | (InDiscussion, Resolved | Withdrawn | Escalated)
            | (Overdue, InDiscussion | Resolved | Withdrawn | Escalated)
            | (Escalated, InDiscussion | Resolved | Withdrawn)
    )
}

/// Promotes expired open/in_discussion paramount objections to `overdue` (stays blocking).
/// Only called from write paths; reads derive the effective status instead (M3).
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

/// Target goal facts, resolved through RLS (so an invisible or trashed target is None).
struct TargetInfo {
    goal_id: Option<Uuid>,
    urgency: UrgencyLevel,
    goal_visibility: VisibilityTier,
    goal_circle_id: Option<Uuid>,
}

async fn resolve_target(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    space_id: Uuid,
    target_type: ObjectionTargetType,
    target_id: Uuid,
) -> ApiResult<Option<TargetInfo>> {
    let goal_id: Option<Uuid> = match target_type {
        ObjectionTargetType::Goal => {
            sqlx::query_scalar("SELECT id FROM goals WHERE id = $1 AND space_id = $2")
                .bind(target_id)
                .bind(space_id)
                .fetch_optional(&mut **tx)
                .await?
        }
        ObjectionTargetType::Method => {
            sqlx::query_scalar("SELECT goal_id FROM methods WHERE id = $1 AND space_id = $2")
                .bind(target_id)
                .bind(space_id)
                .fetch_optional(&mut **tx)
                .await?
        }
        ObjectionTargetType::Resource => {
            let row: Option<Option<Uuid>> = sqlx::query_scalar(
                "SELECT CASE WHEN is_shared THEN NULL ELSE scope_goal_id END FROM resources WHERE id = $1 AND space_id = $2",
            )
            .bind(target_id)
            .bind(space_id)
            .fetch_optional(&mut **tx)
            .await?;
            match row {
                None => return Ok(None),
                Some(None) => {
                    return Ok(Some(TargetInfo {
                        goal_id: None,
                        urgency: UrgencyLevel::Normal,
                        goal_visibility: VisibilityTier::Space,
                        goal_circle_id: None,
                    }))
                }
                Some(gid) => gid,
            }
        }
    };
    let Some(gid) = goal_id else {
        return Ok(None);
    };
    let row: Option<(UrgencyLevel, VisibilityTier, Option<Uuid>)> = sqlx::query_as(
        "SELECT urgency, visibility, circle_id FROM goals WHERE id = $1 AND space_id = $2",
    )
    .bind(gid)
    .bind(space_id)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(
        row.map(|(urgency, goal_visibility, goal_circle_id)| TargetInfo {
            goal_id: Some(gid),
            urgency,
            goal_visibility,
            goal_circle_id,
        }),
    )
}

/// Routes to a circle the raiser can still see: the target goal's own circle for
/// local objections (when visible), otherwise the oldest NON-restricted circle of
/// the preferred kind (C7: never a restricted circle the raiser is not in).
async fn auto_route_circle(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    space_id: Uuid,
    category: ObjectionCategory,
    goal_circle_id: Option<Uuid>,
) -> ApiResult<Option<Uuid>> {
    if category == ObjectionCategory::Local {
        if let Some(cid) = goal_circle_id {
            let visible: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM circles WHERE id = $1 AND space_id = $2 AND deleted_at IS NULL)",
            )
            .bind(cid)
            .bind(space_id)
            .fetch_one(&mut **tx)
            .await?;
            if visible {
                return Ok(Some(cid));
            }
        }
    }
    let preferred_kind = match category {
        ObjectionCategory::Local => CircleKind::ProjectCrew,
        ObjectionCategory::Technical => CircleKind::CommunityOfPractice,
        ObjectionCategory::Strategic => CircleKind::StrategicCircle,
    };
    let cid: Option<Uuid> = sqlx::query_scalar(
        r#"
        SELECT id FROM circles
        WHERE space_id = $1 AND kind = $2 AND is_restricted = false AND deleted_at IS NULL
        ORDER BY created_at ASC LIMIT 1
        "#,
    )
    .bind(space_id)
    .bind(preferred_kind)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(cid)
}

fn check_review_due(due: Option<DateTime<Utc>>) -> ApiResult<()> {
    if let Some(d) = due {
        let now = Utc::now();
        if d <= now || d > now + Duration::days(MAX_REVIEW_WINDOW_DAYS) {
            return Err(ApiError::BadRequest(format!(
                "review_due_at must be in the future and within {MAX_REVIEW_WINDOW_DAYS} days"
            )));
        }
    }
    Ok(())
}

/// Shared SELECT: LEFT JOIN on the raiser (C4: a revoked raiser's row is hidden from
/// non-stewards by RLS, which previously dropped the objection while it still
/// blocked readiness), effective overdue status without writing (M3), target urgency
/// and live dissent votes in one pass (M6, no N+1).
const OBJECTION_SELECT: &str = r#"
    SELECT o.id, o.space_id, o.target_type, o.target_id, o.raised_by_membership_id,
           sm.status AS raised_by_status, o.severity, o.category,
           CASE WHEN o.severity = 'paramount_blocking'
                     AND o.status IN ('open', 'in_discussion')
                     AND o.review_due_at IS NOT NULL AND o.review_due_at <= now()
                THEN 'overdue'::objection_status ELSE o.status END AS status,
           o.assigned_circle_id, o.review_due_at, o.resolved_by, o.key_epoch,
           o.payload_scope, o.payload_scope_id, o.payload_ct,
           (SELECT g.urgency FROM goals g WHERE g.id = CASE o.target_type
                WHEN 'goal' THEN o.target_id
                WHEN 'method' THEN (SELECT m.goal_id FROM methods m WHERE m.id = o.target_id)
                ELSE (SELECT r.scope_goal_id FROM resources r WHERE r.id = o.target_id AND NOT r.is_shared)
              END) AS target_urgency,
           (SELECT COUNT(*) FROM steward_approvals sa
              JOIN space_memberships st ON st.id = sa.steward_membership_id
                   AND st.status = 'active' AND st.role = 'steward'
             WHERE sa.space_id = o.space_id AND sa.action_type = 'proceed_under_dissent'
               AND sa.target_id = o.id AND sa.expires_at > now()) AS dissent_approvals_count,
           o.created_at, o.updated_at
    FROM objections o
    LEFT JOIN space_memberships sm ON sm.id = o.raised_by_membership_id
"#;

fn to_dto(r: ObjectionRow, required_quorum: i64) -> ObjectionDto {
    ObjectionDto {
        id: r.id,
        space_id: r.space_id,
        target_type: r.target_type,
        target_id: r.target_id,
        raised_by_membership_id: r.raised_by_membership_id,
        raised_by_is_revoked: r.raised_by_status != Some(MembershipStatus::Active),
        severity: r.severity,
        category: r.category,
        status: r.status,
        assigned_circle_id: r.assigned_circle_id,
        review_due_at: r.review_due_at,
        resolved_by: r.resolved_by,
        key_epoch: r.key_epoch,
        payload_scope: r.payload_scope,
        payload_scope_id: r.payload_scope_id,
        payload_ct_b64: encode_b64(&r.payload_ct),
        target_urgency: r.target_urgency.unwrap_or(UrgencyLevel::Normal),
        dissent_approvals_count: r.dissent_approvals_count,
        required_dissent_approvals: required_quorum,
        created_at: r.created_at,
        updated_at: r.updated_at,
    }
}

async fn fetch_objection(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    space_id: Uuid,
    objection_id: Uuid,
) -> ApiResult<Option<ObjectionRow>> {
    let sql = format!("{OBJECTION_SELECT} WHERE o.id = $1 AND o.space_id = $2");
    Ok(sqlx::query_as(&sql)
        .bind(objection_id)
        .bind(space_id)
        .fetch_optional(&mut **tx)
        .await?)
}

pub async fn list_objections(
    State(state): State<AppState>,
    session: AuthSession,
    Path(space_id): Path<Uuid>,
    Query(q): Query<ListObjectionsQuery>,
) -> ApiResult<Json<Vec<ObjectionDto>>> {
    let (mut tx, me) = begin_space_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::ViewSpace)?;

    let (required_quorum, _) = required_steward_quorum(&mut tx, space_id).await?;
    let escalated_only = q.escalated_only.unwrap_or(false);

    let sql = format!(
        r#"
        SELECT * FROM ({OBJECTION_SELECT}
          WHERE o.space_id = $1
            AND ($2::objection_target_type IS NULL OR o.target_type = $2)
            AND ($3::uuid IS NULL OR o.target_id = $3)
            AND ($4::uuid IS NULL OR o.assigned_circle_id = $4)
        ) x
        WHERE ($5::objection_status IS NULL OR x.status = $5)
          AND (NOT $6 OR x.status IN ('escalated', 'overdue'))
        ORDER BY x.created_at DESC
        LIMIT 300
        "#
    );
    let rows: Vec<ObjectionRow> = sqlx::query_as(&sql)
        .bind(space_id)
        .bind(q.target_type)
        .bind(q.target_id)
        .bind(q.circle_id)
        .bind(q.status)
        .bind(escalated_only)
        .fetch_all(&mut *tx)
        .await?;

    tx.commit().await?;
    Ok(Json(
        rows.into_iter()
            .map(|r| to_dto(r, required_quorum))
            .collect(),
    ))
}

pub async fn create_objection(
    State(state): State<AppState>,
    session: AuthSession,
    Path(space_id): Path<Uuid>,
    Json(req): Json<CreateObjectionRequest>,
) -> ApiResult<(StatusCode, Json<ObjectionDto>)> {
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::RaiseObjection)?;
    let payload_ct = decode_b64(&req.payload_ct_b64, "payload_ct_b64")?;
    check_review_due(req.review_due_at)?;

    lock_space_graph(&mut tx, space_id).await?;

    // C7: the target must exist and be visible to the raiser (RLS-filtered lookup).
    let Some(target) = resolve_target(&mut tx, space_id, req.target_type, req.target_id).await?
    else {
        return Err(ApiError::NotFound("Objection target not found".to_string()));
    };
    let target_is_scoped = target.goal_visibility != VisibilityTier::Space;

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

    // C7: objections on circle/restricted goals are pinned to that goal's circle;
    // a client-chosen circle must be a visible circle of this space.
    let assigned_circle_id = if target_is_scoped {
        target.goal_circle_id
    } else {
        match req.assigned_circle_id {
            Some(cid) => {
                ensure_circles_visible(&mut tx, space_id, &[cid]).await?;
                Some(cid)
            }
            None => {
                auto_route_circle(&mut tx, space_id, req.category, target.goal_circle_id).await?
            }
        }
    };

    // Payload key scope: the space key (default) or the target goal's circle key.
    let (payload_scope, payload_scope_id) = match req.payload_scope.unwrap_or(ScopeType::Space) {
        ScopeType::Space => {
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
            (ScopeType::Space, None)
        }
        ScopeType::Circle => {
            let Some(cid) = target.goal_circle_id.filter(|_| target_is_scoped) else {
                return Err(ApiError::BadRequest(
                    "payload_scope 'circle' is only valid for objections on circle/restricted goals"
                        .to_string(),
                ));
            };
            let ep = circle_current_epoch(&mut tx, space_id, cid).await?;
            ensure_writable_epoch(
                &mut tx,
                space_id,
                ScopeType::Circle,
                cid,
                ep,
                req.key_epoch,
                1,
            )
            .await?;
            (ScopeType::Circle, Some(cid))
        }
    };

    let review_due_at = if req.severity == ObjectionSeverity::ParamountBlocking {
        Some(req.review_due_at.unwrap_or_else(|| {
            let hours = match target.urgency {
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
          key_epoch, payload_ct, payload_scope, payload_scope_id
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, 'open', $8, $9, $10, $11, $12, $13)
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
    .bind(payload_scope)
    .bind(payload_scope_id)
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
        }),
    )
    .await?;

    let row = fetch_objection(&mut tx, space_id, req.objection_id)
        .await?
        .ok_or_else(|| ApiError::Internal("created objection not readable".to_string()))?;
    let _ = target.goal_id;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(to_dto(row, required_quorum))))
}

pub async fn update_objection(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, objection_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<UpdateObjectionRequest>,
) -> ApiResult<StatusCode> {
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::RaiseObjection)?;
    lock_space_graph(&mut tx, space_id).await?;
    let _ = refresh_overdue_objections(&mut tx, space_id).await?;

    let Some(cur) = fetch_objection(&mut tx, space_id, objection_id).await? else {
        return Err(ApiError::NotFound("Objection not found".to_string()));
    };

    let is_author = cur.raised_by_membership_id == me.id;
    let is_steward = me.role == MemberRole::Steward;
    let is_coord = me.role == MemberRole::Coordinator;
    let author_departed = cur.raised_by_status != Some(MembershipStatus::Active);
    let is_open = OPEN_STATUSES.contains(&cur.status);

    if req.status == Some(ObjectionStatus::ProceededUnderDissent) {
        return Err(ApiError::conflict(
            "QUORUM_REQUIRED",
            "Proceeding under recorded dissent must go through /approvals (proceed_under_dissent)",
        ));
    }

    if let Some(next_status) = req.status.filter(|s| *s != cur.status) {
        if !objection_transition_allowed(cur.status, next_status) {
            return Err(ApiError::conflict(
                "INVALID_TRANSITION",
                format!(
                    "Cannot change an objection from {:?} to {:?}",
                    cur.status, next_status
                ),
            ));
        }
        let allowed = match next_status {
            ObjectionStatus::Withdrawn => is_author || (is_steward && author_departed),
            ObjectionStatus::Resolved | ObjectionStatus::Escalated => {
                is_author || is_steward || is_coord
            }
            // Opening a discussion is benign; re-opening an overdue/escalated one is not.
            ObjectionStatus::InDiscussion => {
                cur.status == ObjectionStatus::Open || is_author || is_steward || is_coord
            }
            _ => false,
        };
        if !allowed {
            return Err(ApiError::Forbidden(
                "You are not allowed to make this objection status change".to_string(),
            ));
        }
    }

    if !is_open
        && (req.payload_ct_b64.is_some()
            || req.category.is_some()
            || req.assigned_circle_id.is_some())
    {
        return Err(ApiError::conflict(
            "OBJECTION_CLOSED",
            "Closed objections cannot be edited",
        ));
    }

    // H4: only the author edits the rationale ciphertext.
    if let Some(ref ct_b64) = req.payload_ct_b64 {
        if !is_author {
            return Err(ApiError::Forbidden(
                "Only the author can edit an objection's text".to_string(),
            ));
        }
        let ep = req.key_epoch.ok_or_else(|| {
            ApiError::BadRequest("key_epoch required for payload update".to_string())
        })?;
        let (s_type, s_id, expected) = match (cur.payload_scope, cur.payload_scope_id) {
            (ScopeType::Circle, Some(cid)) => (
                ScopeType::Circle,
                cid,
                circle_current_epoch(&mut tx, space_id, cid).await?,
            ),
            _ => (ScopeType::Space, space_id, me.current_space_epoch),
        };
        ensure_writable_epoch(&mut tx, space_id, s_type, s_id, expected, ep, 1).await?;
        let ct = decode_b64(ct_b64, "payload_ct_b64")?;
        sqlx::query(
            "UPDATE objections SET payload_ct = $1, key_epoch = $2, updated_at = now() WHERE id = $3 AND space_id = $4",
        )
        .bind(&ct)
        .bind(ep)
        .bind(objection_id)
        .bind(space_id)
        .execute(&mut *tx)
        .await?;
    }

    if (req.category.is_some() || req.assigned_circle_id.is_some())
        && !(is_author || is_steward || is_coord)
    {
        return Err(ApiError::Forbidden(
            "Only the author, a coordinator, or a steward can re-route an objection".to_string(),
        ));
    }

    let target = resolve_target(&mut tx, space_id, cur.target_type, cur.target_id).await?;
    let pinned_circle = target
        .as_ref()
        .filter(|t| t.goal_visibility != VisibilityTier::Space)
        .and_then(|t| t.goal_circle_id);

    let next_cat = req.category.unwrap_or(cur.category);
    let mut next_circle_update: Option<Option<Uuid>> = req.assigned_circle_id;
    if let Some(Some(cid)) = next_circle_update {
        ensure_circles_visible(&mut tx, space_id, &[cid]).await?;
    }
    if req.status == Some(ObjectionStatus::Escalated) && next_circle_update.is_none() {
        let auto = auto_route_circle(&mut tx, space_id, next_cat, None).await?;
        if auto.is_some() {
            next_circle_update = Some(auto);
        }
    }
    if let Some(pinned) = pinned_circle {
        // Objections on circle/restricted goals stay with that circle.
        if matches!(next_circle_update, Some(c) if c != Some(pinned)) {
            if req.assigned_circle_id.is_some() {
                return Err(ApiError::conflict(
                    "OBJECTION_PINNED",
                    "Objections on circle-only goals stay assigned to that goal's circle",
                ));
            }
            next_circle_update = None;
        }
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
        sqlx::query(
            "UPDATE objections SET assigned_circle_id = $1 WHERE id = $2 AND space_id = $3",
        )
        .bind(cid_opt)
        .bind(objection_id)
        .bind(space_id)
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

/// C5: only the author may delete their objection. A steward may remove it only when
/// the author is no longer an active member (otherwise use resolve / proceed-under-dissent).
pub async fn soft_delete_objection(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, objection_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::RaiseObjection)?;
    lock_space_graph(&mut tx, space_id).await?;

    let Some(cur) = fetch_objection(&mut tx, space_id, objection_id).await? else {
        return Err(ApiError::NotFound("Objection not found".to_string()));
    };
    let is_author = cur.raised_by_membership_id == me.id;
    let author_departed = cur.raised_by_status != Some(MembershipStatus::Active);
    if !(is_author || (me.role == MemberRole::Steward && author_departed)) {
        return Err(ApiError::Forbidden(
            "Only the author can delete an objection (stewards may remove those of departed members)"
                .to_string(),
        ));
    }

    sqlx::query("SELECT set_config('app.include_deleted', 'true', true)")
        .execute(&mut *tx)
        .await?;
    let deleted = sqlx::query(
        "UPDATE objections SET deleted_at = now(), updated_at = now() WHERE id = $1 AND space_id = $2 AND deleted_at IS NULL",
    )
    .bind(objection_id)
    .bind(space_id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if deleted == 0 {
        return Err(ApiError::NotFound("Objection not found".to_string()));
    }
    recompute_space_readiness(&mut tx, space_id).await?;
    record_activity(
        &mut tx,
        space_id,
        me.id,
        "objection.deleted",
        "objection",
        objection_id,
        serde_json::json!({ "severity": cur.severity }),
    )
    .await?;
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
    if !OPEN_STATUSES.contains(&status) {
        return Err(ApiError::conflict(
            "OBJECTION_CLOSED",
            "This objection is already closed",
        ));
    }

    let urgency = resolve_target(tx, space_id, target_type, target_id)
        .await?
        .map(|t| t.urgency)
        .unwrap_or(UrgencyLevel::Normal);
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
        serde_json::json!({ "target_type": target_type, "urgent": urgency == UrgencyLevel::Urgent }),
    )
    .await?;

    Ok(())
}
