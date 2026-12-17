use axum::{
    extract::{Path, State},
    Json,
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::Serialize;
use uuid::Uuid;

use crate::{
    db::{begin_space_tx, AppState},
    error::ApiResult,
    middleware::auth::AuthSession,
    models::{
        encode_b64, ContributionStatus, DerivedReadiness, GoalEdgeType, GoalStatus, MethodStatus,
        ObjectionStatus, RequirementRole, ResourceKind, ResourceStatus, ScopeType, UrgencyLevel,
        VisibilityTier,
    },
    rbac::{require_permission, Permission},
};

#[derive(Serialize)]
pub struct AnonymousStubDto {
    pub downstream_goal_id: Uuid,
    pub stub_id: String,
    pub is_done: bool,
}

#[derive(Debug, sqlx::FromRow)]
struct GraphGoalRow {
    id: Uuid,
    circle_id: Option<Uuid>,
    visibility: VisibilityTier,
    status: GoalStatus,
    derived_readiness: DerivedReadiness,
    urgency: UrgencyLevel,
    due_at: Option<DateTime<Utc>>,
    downstream_impact: i32,
    key_epoch: i32,
    payload_ct: Vec<u8>,
    created_by: Uuid,
    version: i32,
    updated_at: DateTime<Utc>,
}

#[derive(Serialize)]
pub struct GraphGoalDto {
    pub id: Uuid,
    pub circle_id: Option<Uuid>,
    pub visibility: VisibilityTier,
    pub status: GoalStatus,
    pub derived_readiness: DerivedReadiness,
    pub urgency: UrgencyLevel,
    pub due_at: Option<DateTime<Utc>>,
    pub downstream_impact: i32,
    pub key_epoch: i32,
    pub payload_ct_b64: String,
    pub created_by: Uuid,
    pub version: i32,
    pub updated_at: DateTime<Utc>,
    pub has_recorded_dissent: bool,
    pub open_objection_count: i64,
    pub open_question_count: i64,
}

#[derive(Serialize)]
pub struct GraphMethodDto {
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
}

#[derive(Serialize)]
pub struct GraphResourceDto {
    pub id: Uuid,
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
}

#[derive(Serialize)]
pub struct GraphLinkDto {
    pub method_id: Uuid,
    pub resource_id: Uuid,
    pub role: RequirementRole,
    pub is_required: bool,
}

#[derive(Serialize)]
pub struct GraphEdgeDto {
    pub id: Uuid,
    pub upstream_goal_id: Uuid,
    pub downstream_goal_id: Uuid,
    pub edge_type: GoalEdgeType,
}

#[derive(Serialize)]
pub struct GraphContributionDto {
    pub method_id: Uuid,
    pub membership_id: Uuid,
    pub status: ContributionStatus,
    pub last_seen_day: NaiveDate,
}

#[derive(Serialize)]
pub struct SpaceGraphSnapshotDto {
    pub current_space_epoch: i32,
    pub goals: Vec<GraphGoalDto>,
    pub methods: Vec<GraphMethodDto>,
    pub resources: Vec<GraphResourceDto>,
    pub links: Vec<GraphLinkDto>,
    pub edges: Vec<GraphEdgeDto>,
    pub contributions: Vec<GraphContributionDto>,
    pub anonymous_stubs: Vec<AnonymousStubDto>,
}

/// Single-round-trip encrypted snapshot powering Ready, Node, Syzygy, and Galaxy views
/// plus ciphertext-only offline PWA caching.
pub async fn get_space_graph(
    State(state): State<AppState>,
    session: AuthSession,
    Path(space_id): Path<Uuid>,
) -> ApiResult<Json<SpaceGraphSnapshotDto>> {
    let (mut tx, me) = begin_space_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::ViewSpace)?;

    let goal_rows: Vec<GraphGoalRow> = sqlx::query_as(
        r#"
        SELECT id, circle_id, visibility, status, derived_readiness, urgency, due_at,
               downstream_impact, key_epoch, payload_ct, created_by, version, updated_at
        FROM goals
        WHERE space_id = $1
        ORDER BY updated_at DESC
        LIMIT 1000
        "#,
    )
    .bind(space_id)
    .fetch_all(&mut *tx)
    .await?;

    let visible_ids: Vec<Uuid> = goal_rows.iter().map(|g| g.id).collect();

    // Anonymous HMAC-hashed upstream stubs for any hidden restricted blockers.
    let stub_rows: Vec<(Uuid, String, bool)> = sqlx::query_as(
        "SELECT downstream_goal_id, stub_id, is_done FROM syz_get_anonymous_upstream_stubs($1, $2)",
    )
    .bind(space_id)
    .bind(&visible_ids)
    .fetch_all(&mut *tx)
    .await?;

    // Objection counts & recorded-dissent flags per goal.
    let obj_rows: Vec<(Uuid, i64, i64, bool)> = sqlx::query_as(
        r#"
        SELECT target_id,
               COUNT(*) FILTER (WHERE severity = 'paramount_blocking' AND status IN ('open','in_discussion','overdue','escalated')),
               COUNT(*) FILTER (WHERE severity = 'question' AND status IN ('open','in_discussion')),
               COALESCE(BOOL_OR(status = $2), false)
        FROM objections
        WHERE space_id = $1 AND target_type = 'goal' AND target_id = ANY($3)
        GROUP BY target_id
        "#,
    )
    .bind(space_id)
    .bind(ObjectionStatus::ProceededUnderDissent)
    .bind(&visible_ids)
    .fetch_all(&mut *tx)
    .await?;

    let mut obj_map = std::collections::HashMap::new();
    for (tid, p_cnt, q_cnt, dissent) in obj_rows {
        obj_map.insert(tid, (p_cnt, q_cnt, dissent));
    }

    let goals: Vec<GraphGoalDto> = goal_rows
        .into_iter()
        .map(|g| {
            let (p_cnt, q_cnt, dissent) = obj_map.get(&g.id).copied().unwrap_or((0, 0, false));
            GraphGoalDto {
                id: g.id,
                circle_id: g.circle_id,
                visibility: g.visibility,
                status: g.status,
                derived_readiness: g.derived_readiness,
                urgency: g.urgency,
                due_at: g.due_at,
                downstream_impact: g.downstream_impact,
                key_epoch: g.key_epoch,
                payload_ct_b64: encode_b64(&g.payload_ct),
                created_by: g.created_by,
                version: g.version,
                updated_at: g.updated_at,
                has_recorded_dissent: dissent,
                open_objection_count: p_cnt,
                open_question_count: q_cnt,
            }
        })
        .collect();

    let method_rows: Vec<(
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
    )> = sqlx::query_as(
        r#"
        SELECT id, goal_id, status, no_resource_needed, estimated_minutes,
               capacity_min, capacity_max, sort_order, key_epoch, payload_ct, version
        FROM methods
        WHERE space_id = $1 AND goal_id = ANY($2)
        ORDER BY sort_order ASC, created_at ASC
        "#,
    )
    .bind(space_id)
    .bind(&visible_ids)
    .fetch_all(&mut *tx)
    .await?;

    let method_ids: Vec<Uuid> = method_rows.iter().map(|m| m.0).collect();

    let res_rows: Vec<(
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
    )> = sqlx::query_as(
        r#"
        SELECT r.id,
               -- H3: redact goal ids the caller cannot see (goals RLS applies).
               CASE WHEN EXISTS (SELECT 1 FROM goals g WHERE g.id = r.scope_goal_id)
                    THEN r.scope_goal_id END,
               r.is_shared, r.payload_scope, r.payload_scope_id,
               r.kind, r.status, r.custodian_membership_id,
               CASE WHEN EXISTS (SELECT 1 FROM goals g WHERE g.id = r.produced_by_goal_id)
                    THEN r.produced_by_goal_id END,
               r.key_epoch, r.payload_ct, r.version
        FROM resources r
        WHERE r.space_id = $1
        "#,
    )
    .bind(space_id)
    .fetch_all(&mut *tx)
    .await?;

    let link_rows: Vec<(Uuid, Uuid, RequirementRole, bool)> = sqlx::query_as(
        r#"
        SELECT method_id, resource_id, role, is_required
        FROM method_resource_requirements
        WHERE space_id = $1 AND method_id = ANY($2)
        "#,
    )
    .bind(space_id)
    .bind(&method_ids)
    .fetch_all(&mut *tx)
    .await?;

    let edge_rows: Vec<(Uuid, Uuid, Uuid, GoalEdgeType)> = sqlx::query_as(
        r#"
        SELECT id, upstream_goal_id, downstream_goal_id, edge_type
        FROM goal_edges
        WHERE space_id = $1
        "#,
    )
    .bind(space_id)
    .fetch_all(&mut *tx)
    .await?;

    let contrib_rows: Vec<(Uuid, Uuid, ContributionStatus, NaiveDate)> = sqlx::query_as(
        r#"
        SELECT c.method_id, c.membership_id, c.status, sm.last_seen_day
        FROM contributions c
        JOIN space_memberships sm ON sm.id = c.membership_id
        WHERE c.space_id = $1 AND c.method_id = ANY($2)
        "#,
    )
    .bind(space_id)
    .bind(&method_ids)
    .fetch_all(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(Json(SpaceGraphSnapshotDto {
        current_space_epoch: me.current_space_epoch,
        goals,
        methods: method_rows
            .into_iter()
            .map(
                |(
                    id,
                    goal_id,
                    status,
                    no_resource_needed,
                    estimated_minutes,
                    capacity_min,
                    capacity_max,
                    sort_order,
                    key_epoch,
                    ct,
                    version,
                )| {
                    GraphMethodDto {
                        id,
                        goal_id,
                        status,
                        no_resource_needed,
                        estimated_minutes,
                        capacity_min,
                        capacity_max,
                        sort_order,
                        key_epoch,
                        payload_ct_b64: encode_b64(&ct),
                        version,
                    }
                },
            )
            .collect(),
        resources: res_rows
            .into_iter()
            .map(
                |(
                    id,
                    scope_goal_id,
                    is_shared,
                    payload_scope,
                    payload_scope_id,
                    kind,
                    status,
                    custodian_membership_id,
                    produced_by_goal_id,
                    key_epoch,
                    ct,
                    version,
                )| {
                    GraphResourceDto {
                        id,
                        scope_goal_id,
                        is_shared,
                        payload_scope,
                        payload_scope_id,
                        kind,
                        status,
                        custodian_membership_id,
                        produced_by_goal_id,
                        key_epoch,
                        payload_ct_b64: encode_b64(&ct),
                        version,
                    }
                },
            )
            .collect(),
        links: link_rows
            .into_iter()
            .map(|(method_id, resource_id, role, is_required)| GraphLinkDto {
                method_id,
                resource_id,
                role,
                is_required,
            })
            .collect(),
        edges: edge_rows
            .into_iter()
            .map(
                |(id, upstream_goal_id, downstream_goal_id, edge_type)| GraphEdgeDto {
                    id,
                    upstream_goal_id,
                    downstream_goal_id,
                    edge_type,
                },
            )
            .collect(),
        contributions: contrib_rows
            .into_iter()
            .map(
                |(method_id, membership_id, status, last_seen_day)| GraphContributionDto {
                    method_id,
                    membership_id,
                    status,
                    last_seen_day,
                },
            )
            .collect(),
        anonymous_stubs: stub_rows
            .into_iter()
            .map(|(downstream_goal_id, stub_id, is_done)| AnonymousStubDto {
                downstream_goal_id,
                stub_id,
                is_done,
            })
            .collect(),
    }))
}
