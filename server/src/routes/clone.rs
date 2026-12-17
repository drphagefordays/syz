use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    db::{begin_space_tx, begin_space_write_tx, ensure_current_epoch, record_activity, AppState},
    domain::graph::{
        ensure_no_cycle, ensure_publish_strict, lock_space_graph, recompute_space_readiness,
    },
    error::{ApiError, ApiResult},
    middleware::auth::AuthSession,
    models::{
        decode_b64, encode_b64, GoalEdgeType, GoalStatus, MethodStatus, RequirementRole,
        ResourceKind, ResourceStatus, ScopeType, UrgencyLevel, VisibilityTier, CIPHER_SUITE_V1,
    },
    rbac::{require_permission, Permission},
    routes::goals::{expected_scope_epoch, fetch_goal_dto, GoalDto},
};

#[derive(Serialize)]
pub struct UpstreamSkeletonResponse {
    pub root_goal_id: Uuid,
    pub goals: Vec<GoalDto>,
    pub methods: Vec<SkeletonMethodDto>,
    pub resources: Vec<SkeletonResourceDto>,
    pub method_resource_links: Vec<SkeletonMrrDto>,
    pub edges: Vec<SkeletonEdgeDto>,
    /// True if any restricted upstream goal exists that the caller cannot read.
    /// Restricted nodes are NEVER included or cloned.
    pub has_unreadable_upstream: bool,
}

#[derive(Serialize)]
pub struct SkeletonMethodDto {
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
}

#[derive(Serialize)]
pub struct SkeletonResourceDto {
    pub id: Uuid,
    pub scope_goal_id: Option<Uuid>,
    pub is_shared: bool,
    pub payload_scope: ScopeType,
    pub payload_scope_id: Uuid,
    pub kind: ResourceKind,
    pub status: ResourceStatus,
    pub produced_by_goal_id: Option<Uuid>,
    pub key_epoch: i32,
    pub payload_ct_b64: String,
}

#[derive(Serialize)]
pub struct SkeletonMrrDto {
    pub method_id: Uuid,
    pub resource_id: Uuid,
    pub role: RequirementRole,
    pub is_required: bool,
}

#[derive(Serialize)]
pub struct SkeletonEdgeDto {
    pub upstream_goal_id: Uuid,
    pub downstream_goal_id: Uuid,
    pub edge_type: GoalEdgeType,
}

#[derive(Deserialize)]
pub struct CloneBatchRequest {
    pub goals: Vec<CloneGoalInput>,
    #[serde(default)]
    pub new_resources: Vec<CloneResourceInput>,
    #[serde(default)]
    pub methods: Vec<CloneMethodInput>,
    #[serde(default)]
    pub method_resource_links: Vec<CloneMrrInput>,
    #[serde(default)]
    pub edges: Vec<CloneEdgeInput>,
}

#[derive(Deserialize)]
pub struct CloneGoalInput {
    pub id: Uuid,
    pub circle_id: Option<Uuid>,
    pub visibility: VisibilityTier,
    pub requested_status: GoalStatus, // Draft or Active
    pub urgency: UrgencyLevel,
    pub key_epoch: i32,
    pub payload_ct_b64: String,
}

#[derive(Deserialize)]
pub struct CloneResourceInput {
    pub id: Uuid,
    pub scope_goal_id: Uuid,
    pub payload_scope: ScopeType,
    pub payload_scope_id: Uuid,
    pub kind: ResourceKind,
    pub status: ResourceStatus,
    pub produced_by_goal_id: Option<Uuid>,
    pub key_epoch: i32,
    pub payload_ct_b64: String,
}

#[derive(Deserialize)]
pub struct CloneMethodInput {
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
}

#[derive(Deserialize)]
pub struct CloneMrrInput {
    pub method_id: Uuid,
    pub resource_id: Uuid,
    pub role: RequirementRole,
    pub is_required: bool,
}

#[derive(Deserialize)]
pub struct CloneEdgeInput {
    pub upstream_goal_id: Uuid,
    pub downstream_goal_id: Uuid,
    pub edge_type: GoalEdgeType,
}

#[derive(Serialize)]
pub struct CloneBatchResponse {
    pub created_goal_ids: Vec<Uuid>,
}

pub async fn get_upstream_skeleton(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, root_goal_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<UpstreamSkeletonResponse>> {
    let (mut tx, me) = begin_space_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::ViewSpace)?;
    let _ = fetch_goal_dto(&mut tx, space_id, root_goal_id).await?;

    // Collect only caller-visible upstream goals (RLS enforced on every table read).
    let visible_ids: Vec<Uuid> = sqlx::query_scalar(
        r#"
        WITH RECURSIVE rev_edges AS (
          SELECT ge.downstream_goal_id AS dst, ge.upstream_goal_id AS src
          FROM goal_edges ge
          WHERE ge.space_id = $1 AND ge.edge_type IN ('feeds', 'depends_on')
          UNION
          SELECT m.goal_id AS dst, r.produced_by_goal_id AS src
          FROM resources r
          JOIN method_resource_requirements mrr ON mrr.resource_id = r.id
          JOIN methods m ON m.id = mrr.method_id
          WHERE r.space_id = $1 AND r.produced_by_goal_id IS NOT NULL
        ),
        visited(id) AS (
          SELECT $2::uuid
          UNION
          SELECT re.src FROM rev_edges re
          JOIN visited v ON re.dst = v.id
          JOIN goals g ON g.id = re.src
        )
        SELECT id FROM visited
        "#,
    )
    .bind(space_id)
    .bind(root_goal_id)
    .fetch_all(&mut *tx)
    .await?;

    let has_unreadable: bool = sqlx::query_scalar("SELECT syz_has_unreadable_upstream($1, $2, $3)")
        .bind(space_id)
        .bind(root_goal_id)
        .bind(&visible_ids)
        .fetch_one(&mut *tx)
        .await?;

    let mut goals = Vec::with_capacity(visible_ids.len());
    for gid in &visible_ids {
        goals.push(fetch_goal_dto(&mut tx, space_id, *gid).await?);
    }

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
    )> = sqlx::query_as(
        r#"
        SELECT id, goal_id, status, no_resource_needed, estimated_minutes,
               capacity_min, capacity_max, sort_order, key_epoch, payload_ct
        FROM methods
        WHERE space_id = $1 AND goal_id = ANY($2)
        ORDER BY sort_order ASC, created_at ASC
        "#,
    )
    .bind(space_id)
    .bind(&visible_ids)
    .fetch_all(&mut *tx)
    .await?;

    let method_ids: Vec<Uuid> = method_rows.iter().map(|r| r.0).collect();

    let mrr_rows: Vec<(Uuid, Uuid, RequirementRole, bool)> = sqlx::query_as(
        r#"
        SELECT mrr.method_id, mrr.resource_id, mrr.role, mrr.is_required
        FROM method_resource_requirements mrr
        JOIN resources r ON r.id = mrr.resource_id
        WHERE mrr.space_id = $1 AND mrr.method_id = ANY($2)
        "#,
    )
    .bind(space_id)
    .bind(&method_ids)
    .fetch_all(&mut *tx)
    .await?;

    let linked_res_ids: Vec<Uuid> = mrr_rows.iter().map(|r| r.1).collect();

    let res_rows: Vec<(
        Uuid,
        Option<Uuid>,
        bool,
        ScopeType,
        Uuid,
        ResourceKind,
        ResourceStatus,
        Option<Uuid>,
        i32,
        Vec<u8>,
    )> = sqlx::query_as(
        r#"
        SELECT id, scope_goal_id, is_shared, payload_scope, payload_scope_id,
               kind, status, produced_by_goal_id, key_epoch, payload_ct
        FROM resources
        WHERE space_id = $1
          AND (id = ANY($2) OR scope_goal_id = ANY($3) OR produced_by_goal_id = ANY($3))
        "#,
    )
    .bind(space_id)
    .bind(&linked_res_ids)
    .bind(&visible_ids)
    .fetch_all(&mut *tx)
    .await?;

    let edge_rows: Vec<(Uuid, Uuid, GoalEdgeType)> = sqlx::query_as(
        r#"
        SELECT upstream_goal_id, downstream_goal_id, edge_type
        FROM goal_edges
        WHERE space_id = $1
          AND upstream_goal_id = ANY($2)
          AND downstream_goal_id = ANY($2)
        "#,
    )
    .bind(space_id)
    .bind(&visible_ids)
    .fetch_all(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(Json(UpstreamSkeletonResponse {
        root_goal_id,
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
                )| {
                    SkeletonMethodDto {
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
                    produced_by_goal_id,
                    key_epoch,
                    ct,
                )| {
                    SkeletonResourceDto {
                        id,
                        scope_goal_id,
                        is_shared,
                        payload_scope,
                        payload_scope_id,
                        kind,
                        status,
                        produced_by_goal_id,
                        key_epoch,
                        payload_ct_b64: encode_b64(&ct),
                    }
                },
            )
            .collect(),
        method_resource_links: mrr_rows
            .into_iter()
            .map(
                |(method_id, resource_id, role, is_required)| SkeletonMrrDto {
                    method_id,
                    resource_id,
                    role,
                    is_required,
                },
            )
            .collect(),
        edges: edge_rows
            .into_iter()
            .map(
                |(upstream_goal_id, downstream_goal_id, edge_type)| SkeletonEdgeDto {
                    upstream_goal_id,
                    downstream_goal_id,
                    edge_type,
                },
            )
            .collect(),
        has_unreadable_upstream: has_unreadable,
    }))
}

/// Atomically inserts a client-side-encrypted cloned upstream subgraph.
pub async fn clone_batch(
    State(state): State<AppState>,
    session: AuthSession,
    Path(space_id): Path<Uuid>,
    Json(req): Json<CloneBatchRequest>,
) -> ApiResult<(StatusCode, Json<CloneBatchResponse>)> {
    if req.goals.is_empty() || req.goals.len() > 200 {
        return Err(ApiError::BadRequest(
            "clone-batch requires between 1 and 200 goals".to_string(),
        ));
    }

    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::EditGraph)?;
    lock_space_graph(&mut tx, space_id).await?;

    // 1. Insert goals initially as `draft` so methods/resources can attach before publish-strict check.
    let mut created_goal_ids = Vec::with_capacity(req.goals.len());
    for g in &req.goals {
        let expected_ep = expected_scope_epoch(
            &mut tx,
            space_id,
            me.current_space_epoch,
            g.visibility,
            g.circle_id,
        )
        .await?;
        ensure_current_epoch(expected_ep, g.key_epoch)?;
        let ct = decode_b64(&g.payload_ct_b64, "goals[].payload_ct_b64")?;

        sqlx::query(
            r#"
            INSERT INTO goals (
              id, space_id, circle_id, visibility, status, derived_readiness,
              urgency, key_epoch, cipher_suite, payload_ct, created_by
            ) VALUES ($1, $2, $3, $4, 'draft', 'ready', $5, $6, $7, $8, $9)
            "#,
        )
        .bind(g.id)
        .bind(space_id)
        .bind(g.circle_id)
        .bind(g.visibility)
        .bind(g.urgency)
        .bind(g.key_epoch)
        .bind(CIPHER_SUITE_V1)
        .bind(&ct)
        .bind(me.id)
        .execute(&mut *tx)
        .await?;
        created_goal_ids.push(g.id);
    }

    // 2. Insert new local/consumable cloned resources.
    for r in &req.new_resources {
        let expected_ep = if r.payload_scope == ScopeType::Space {
            me.current_space_epoch
        } else {
            expected_scope_epoch(
                &mut tx,
                space_id,
                me.current_space_epoch,
                VisibilityTier::Restricted,
                Some(r.payload_scope_id),
            )
            .await?
        };
        ensure_current_epoch(expected_ep, r.key_epoch)?;
        let ct = decode_b64(&r.payload_ct_b64, "new_resources[].payload_ct_b64")?;
        sqlx::query(
            r#"
            INSERT INTO resources (
              id, space_id, scope_goal_id, is_shared, payload_scope, payload_scope_id,
              kind, status, produced_by_goal_id, key_epoch, payload_ct
            ) VALUES ($1, $2, $3, false, $4, $5, $6, $7, $8, $9, $10)
            "#,
        )
        .bind(r.id)
        .bind(space_id)
        .bind(r.scope_goal_id)
        .bind(r.payload_scope)
        .bind(r.payload_scope_id)
        .bind(r.kind)
        .bind(r.status)
        .bind(r.produced_by_goal_id)
        .bind(r.key_epoch)
        .bind(&ct)
        .execute(&mut *tx)
        .await?;
    }

    // 3. Insert methods (verify each method's key_epoch matches its parent goal's epoch).
    for m in &req.methods {
        let parent_ep: i32 = sqlx::query_scalar("SELECT key_epoch FROM goals WHERE id = $1")
            .bind(m.goal_id)
            .fetch_one(&mut *tx)
            .await?;
        ensure_current_epoch(parent_ep, m.key_epoch)?;
        let ct = decode_b64(&m.payload_ct_b64, "methods[].payload_ct_b64")?;
        sqlx::query(
            r#"
            INSERT INTO methods (
              id, space_id, goal_id, status, no_resource_needed, estimated_minutes,
              capacity_min, capacity_max, sort_order, key_epoch, payload_ct
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
            "#,
        )
        .bind(m.id)
        .bind(space_id)
        .bind(m.goal_id)
        .bind(m.status)
        .bind(m.no_resource_needed)
        .bind(m.estimated_minutes)
        .bind(m.capacity_min)
        .bind(m.capacity_max)
        .bind(m.sort_order)
        .bind(m.key_epoch)
        .bind(&ct)
        .execute(&mut *tx)
        .await?;
    }

    // 4. Insert method-resource links (check cycles against produced_by_goal_id).
    for link in &req.method_resource_links {
        let producer: Option<Uuid> =
            sqlx::query_scalar("SELECT produced_by_goal_id FROM resources WHERE id = $1")
                .bind(link.resource_id)
                .fetch_optional(&mut *tx)
                .await?
                .flatten();
        if link.is_required {
            if let Some(up_id) = producer {
                let goal_id: Uuid = sqlx::query_scalar("SELECT goal_id FROM methods WHERE id = $1")
                    .bind(link.method_id)
                    .fetch_one(&mut *tx)
                    .await?;
                ensure_no_cycle(&mut tx, space_id, up_id, goal_id).await?;
            }
        }
        sqlx::query(
            r#"
            INSERT INTO method_resource_requirements (space_id, method_id, resource_id, role, is_required)
            VALUES ($1, $2, $3, $4, $5)
            ON CONFLICT (method_id, resource_id) DO NOTHING
            "#,
        )
        .bind(space_id)
        .bind(link.method_id)
        .bind(link.resource_id)
        .bind(link.role)
        .bind(link.is_required)
        .execute(&mut *tx)
        .await?;
    }

    // 5. Insert explicit goal edges (with unified cycle check).
    for e in &req.edges {
        if matches!(e.edge_type, GoalEdgeType::Feeds | GoalEdgeType::DependsOn) {
            ensure_no_cycle(&mut tx, space_id, e.upstream_goal_id, e.downstream_goal_id).await?;
        }
        sqlx::query(
            r#"
            INSERT INTO goal_edges (space_id, upstream_goal_id, downstream_goal_id, edge_type, created_by)
            VALUES ($1, $2, $3, $4, $5)
            ON CONFLICT (space_id, upstream_goal_id, downstream_goal_id, edge_type) DO NOTHING
            "#,
        )
        .bind(space_id)
        .bind(e.upstream_goal_id)
        .bind(e.downstream_goal_id)
        .bind(e.edge_type)
        .bind(me.id)
        .execute(&mut *tx)
        .await?;
    }

    // 6. Promote requested valid goals to `active` (Executing) under publish-strict validation.
    for g in &req.goals {
        if g.requested_status == GoalStatus::Active {
            ensure_publish_strict(&mut tx, space_id, g.id).await?;
            sqlx::query("UPDATE goals SET status = 'active' WHERE id = $1")
                .bind(g.id)
                .execute(&mut *tx)
                .await?;
        }
    }

    recompute_space_readiness(&mut tx, space_id).await?;
    record_activity(
        &mut tx,
        space_id,
        me.id,
        "goal.subgraph_cloned",
        "goal",
        created_goal_ids[0],
        serde_json::json!({ "count": created_goal_ids.len() }),
    )
    .await?;

    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(CloneBatchResponse { created_goal_ids }),
    ))
}
