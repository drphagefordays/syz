use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    db::{begin_space_tx, begin_space_write_tx, ensure_current_epoch, record_activity, AppState},
    domain::{
        graph::{ensure_publish_strict, lock_space_graph, recompute_space_readiness},
        validate::{ensure_circles_visible, ensure_unique_ids},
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
        -- L6: same dependency relation as syz_has_unreadable_upstream, so a goal is
        -- either returned here or counted as unreadable there, never neither.
        WITH RECURSIVE rev_edges AS (
          SELECT ge.downstream_goal_id AS dst, ge.upstream_goal_id AS src
          FROM goal_edges ge
          WHERE ge.space_id = $1 AND ge.edge_type IN ('feeds', 'depends_on')
          UNION
          SELECT m.goal_id AS dst, r.produced_by_goal_id AS src
          FROM resources r
          JOIN method_resource_requirements mrr ON mrr.resource_id = r.id AND mrr.is_required = true
          JOIN methods m ON m.id = mrr.method_id AND m.status = 'active_required' AND m.deleted_at IS NULL
          WHERE r.space_id = $1 AND r.deleted_at IS NULL AND r.produced_by_goal_id IS NOT NULL
        ),
        visited(id) AS (
          SELECT $2::uuid
          UNION
          SELECT re.src FROM rev_edges re
          JOIN visited v ON re.dst = v.id
          JOIN goals g ON g.id = re.src AND g.deleted_at IS NULL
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
        SELECT r.id,
               CASE WHEN r.scope_goal_id = ANY($3) THEN r.scope_goal_id END,
               r.is_shared, r.payload_scope, r.payload_scope_id,
               r.kind, r.status,
               CASE WHEN r.produced_by_goal_id = ANY($3) THEN r.produced_by_goal_id END,
               r.key_epoch, r.payload_ct
        FROM resources r
        WHERE r.space_id = $1 AND r.deleted_at IS NULL
          AND (r.id = ANY($2) OR r.scope_goal_id = ANY($3) OR r.produced_by_goal_id = ANY($3))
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

/// Batch size limits (M6).
const MAX_CLONE_GOALS: usize = 200;
const MAX_CLONE_RESOURCES: usize = 1000;
const MAX_CLONE_METHODS: usize = 1000;
const MAX_CLONE_LINKS: usize = 5000;
const MAX_CLONE_EDGES: usize = 2000;

fn invalid_reference(what: &str) -> ApiError {
    // One uniform error for "does not exist" and "exists but you cannot see it", so
    // the endpoint is not an existence/reachability oracle (C6).
    ApiError::NotFound(format!("Referenced {what} not found"))
}

/// Ids among `ids` that are live goals of this space visible to the caller (RLS).
async fn visible_live_goals(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    space_id: Uuid,
    ids: &[Uuid],
) -> ApiResult<HashSet<Uuid>> {
    if ids.is_empty() {
        return Ok(HashSet::new());
    }
    let rows: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM goals WHERE space_id = $1 AND id = ANY($2) AND deleted_at IS NULL",
    )
    .bind(space_id)
    .bind(ids)
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows.into_iter().collect())
}

/// Atomically inserts a client-side-encrypted cloned upstream subgraph.
///
/// C6: every reference must point either at a row created by this batch or at an
/// existing row the caller can see (shared resources only; goals for edges and
/// producers). Cycle checks run on the post-insert graph.
pub async fn clone_batch(
    State(state): State<AppState>,
    session: AuthSession,
    Path(space_id): Path<Uuid>,
    Json(req): Json<CloneBatchRequest>,
) -> ApiResult<(StatusCode, Json<CloneBatchResponse>)> {
    if req.goals.is_empty() || req.goals.len() > MAX_CLONE_GOALS {
        return Err(ApiError::BadRequest(format!(
            "clone-batch requires between 1 and {MAX_CLONE_GOALS} goals"
        )));
    }
    if req.new_resources.len() > MAX_CLONE_RESOURCES
        || req.methods.len() > MAX_CLONE_METHODS
        || req.method_resource_links.len() > MAX_CLONE_LINKS
        || req.edges.len() > MAX_CLONE_EDGES
    {
        return Err(ApiError::BadRequest("clone-batch is too large".to_string()));
    }

    let goal_ids: Vec<Uuid> = req.goals.iter().map(|g| g.id).collect();
    let res_ids: Vec<Uuid> = req.new_resources.iter().map(|r| r.id).collect();
    let method_ids: Vec<Uuid> = req.methods.iter().map(|m| m.id).collect();
    ensure_unique_ids(&goal_ids, "goals")?;
    ensure_unique_ids(&res_ids, "new_resources")?;
    ensure_unique_ids(&method_ids, "methods")?;

    let batch_goals: HashMap<Uuid, &CloneGoalInput> = req.goals.iter().map(|g| (g.id, g)).collect();
    let batch_resources: HashMap<Uuid, &CloneResourceInput> =
        req.new_resources.iter().map(|r| (r.id, r)).collect();
    let batch_methods: HashMap<Uuid, &CloneMethodInput> =
        req.methods.iter().map(|m| (m.id, m)).collect();

    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::EditGraph)?;
    lock_space_graph(&mut tx, space_id).await?;

    // ---- Validation (nothing is written until every reference checks out) ----

    // Goals: status, circle visibility, epoch.
    let mut circle_ids: Vec<Uuid> = req.goals.iter().filter_map(|g| g.circle_id).collect();
    circle_ids.sort();
    circle_ids.dedup();
    ensure_circles_visible(&mut tx, space_id, &circle_ids).await?;
    let mut goal_ct = Vec::with_capacity(req.goals.len());
    for g in &req.goals {
        if !matches!(g.requested_status, GoalStatus::Draft | GoalStatus::Active) {
            return Err(ApiError::BadRequest(
                "requested_status must be draft or active".to_string(),
            ));
        }
        let expected_ep = expected_scope_epoch(
            &mut tx,
            space_id,
            me.current_space_epoch,
            g.visibility,
            g.circle_id,
        )
        .await?;
        ensure_current_epoch(expected_ep, g.key_epoch)?;
        goal_ct.push(decode_b64(&g.payload_ct_b64, "goals[].payload_ct_b64")?);
    }

    // Existing goals referenced by producers and edges must be visible and live.
    let mut external_goal_refs: Vec<Uuid> = req
        .new_resources
        .iter()
        .filter_map(|r| r.produced_by_goal_id)
        .chain(
            req.edges
                .iter()
                .flat_map(|e| [e.upstream_goal_id, e.downstream_goal_id]),
        )
        .filter(|id| !batch_goals.contains_key(id))
        .collect();
    external_goal_refs.sort();
    external_goal_refs.dedup();
    let visible_external = visible_live_goals(&mut tx, space_id, &external_goal_refs).await?;
    let goal_ref_ok = |id: &Uuid| batch_goals.contains_key(id) || visible_external.contains(id);

    // New resources: scoped to a batch goal, encrypted under that goal's scope.
    let mut res_ct = Vec::with_capacity(req.new_resources.len());
    for r in &req.new_resources {
        let sg = batch_goals
            .get(&r.scope_goal_id)
            .ok_or_else(|| invalid_reference("scope goal"))?;
        let (want_scope, want_scope_id) = if sg.visibility == VisibilityTier::Space {
            (ScopeType::Space, space_id)
        } else {
            (
                ScopeType::Circle,
                sg.circle_id.ok_or_else(|| invalid_reference("circle"))?,
            )
        };
        if r.payload_scope != want_scope || r.payload_scope_id != want_scope_id {
            return Err(ApiError::BadRequest(
                "new_resources[] must be encrypted under its scope goal's key".to_string(),
            ));
        }
        ensure_current_epoch(sg.key_epoch, r.key_epoch)?;
        if let Some(p) = r.produced_by_goal_id {
            if !goal_ref_ok(&p) {
                return Err(invalid_reference("producer goal"));
            }
        }
        res_ct.push(decode_b64(
            &r.payload_ct_b64,
            "new_resources[].payload_ct_b64",
        )?);
    }

    // Methods: attached to a batch goal, same epoch as that goal.
    let mut method_ct = Vec::with_capacity(req.methods.len());
    for m in &req.methods {
        let g = batch_goals
            .get(&m.goal_id)
            .ok_or_else(|| invalid_reference("goal"))?;
        ensure_current_epoch(g.key_epoch, m.key_epoch)?;
        method_ct.push(decode_b64(&m.payload_ct_b64, "methods[].payload_ct_b64")?);
    }

    // Links: method from this batch; resource from this batch (same goal) or an
    // existing, live, *shared* resource visible to the caller.
    let mut external_res: Vec<Uuid> = req
        .method_resource_links
        .iter()
        .map(|l| l.resource_id)
        .filter(|id| !batch_resources.contains_key(id))
        .collect();
    external_res.sort();
    external_res.dedup();
    let visible_shared: HashSet<Uuid> = if external_res.is_empty() {
        HashSet::new()
    } else {
        sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM resources WHERE space_id = $1 AND id = ANY($2) AND is_shared AND deleted_at IS NULL",
        )
        .bind(space_id)
        .bind(&external_res)
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .collect()
    };
    let mut seen_links = HashSet::new();
    for l in &req.method_resource_links {
        let m = batch_methods
            .get(&l.method_id)
            .ok_or_else(|| invalid_reference("method"))?;
        match batch_resources.get(&l.resource_id) {
            // A cloned local resource may serve methods of another cloned goal only if
            // both are encrypted under the same key scope (e.g. a cloned consumable
            // produced upstream), so whoever reads the method can read the resource.
            Some(r) if r.scope_goal_id != m.goal_id => {
                let mg = batch_goals[&m.goal_id];
                let same_scope = if mg.visibility == VisibilityTier::Space {
                    r.payload_scope == ScopeType::Space
                } else {
                    r.payload_scope == ScopeType::Circle && Some(r.payload_scope_id) == mg.circle_id
                };
                if !same_scope {
                    return Err(ApiError::BadRequest(
                        "A cloned local resource can only serve methods under the same key scope"
                            .to_string(),
                    ));
                }
            }
            Some(_) => {}
            None if visible_shared.contains(&l.resource_id) => {}
            None => return Err(invalid_reference("resource")),
        }
        if !seen_links.insert((l.method_id, l.resource_id)) {
            return Err(ApiError::BadRequest(
                "Duplicate method_resource_links entry".to_string(),
            ));
        }
    }

    // Edges: no self-loops, at least one endpoint created by this batch (existing
    // goals are linked through the edges endpoint, not here), other endpoint visible.
    let mut seen_edges = HashSet::new();
    for e in &req.edges {
        if e.upstream_goal_id == e.downstream_goal_id {
            return Err(ApiError::BadRequest(
                "An edge cannot be a self-loop".to_string(),
            ));
        }
        if !batch_goals.contains_key(&e.upstream_goal_id)
            && !batch_goals.contains_key(&e.downstream_goal_id)
        {
            return Err(ApiError::BadRequest(
                "Each edge must touch a goal created by this batch".to_string(),
            ));
        }
        if !goal_ref_ok(&e.upstream_goal_id) || !goal_ref_ok(&e.downstream_goal_id) {
            return Err(invalid_reference("goal"));
        }
        if !seen_edges.insert((e.upstream_goal_id, e.downstream_goal_id, e.edge_type)) {
            return Err(ApiError::BadRequest("Duplicate edges entry".to_string()));
        }
    }

    // ---- Inserts ----

    // 1. Goals start as `draft` so methods/resources can attach before publish checks.
    let mut created_goal_ids = Vec::with_capacity(req.goals.len());
    for (g, ct) in req.goals.iter().zip(&goal_ct) {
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
        .bind(ct)
        .bind(me.id)
        .execute(&mut *tx)
        .await?;
        created_goal_ids.push(g.id);
    }

    // 2. Local cloned resources.
    for (r, ct) in req.new_resources.iter().zip(&res_ct) {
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
        .bind(ct)
        .execute(&mut *tx)
        .await?;
    }

    // 3. Methods.
    for (m, ct) in req.methods.iter().zip(&method_ct) {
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
        .bind(ct)
        .execute(&mut *tx)
        .await?;
    }

    // 4. Method-resource links.
    for link in &req.method_resource_links {
        sqlx::query(
            r#"
            INSERT INTO method_resource_requirements (space_id, method_id, resource_id, role, is_required)
            VALUES ($1, $2, $3, $4, $5)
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

    // 5. Goal edges.
    for e in &req.edges {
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

    // 6. Cycle check on the post-insert graph. Every inserted edge/link touches a
    //    batch goal, so any new cycle passes through one of them.
    for gid in &created_goal_ids {
        let on_cycle: bool = sqlx::query_scalar("SELECT syz_goal_on_cycle($1, $2)")
            .bind(space_id)
            .bind(gid)
            .fetch_one(&mut *tx)
            .await?;
        if on_cycle {
            return Err(ApiError::conflict(
                "CYCLIC_DEPENDENCY",
                "The cloned subgraph would form a circular dependency",
            ));
        }
    }

    // 7. Promote requested goals to `active` under publish-strict validation.
    for g in &req.goals {
        if g.requested_status == GoalStatus::Active {
            ensure_publish_strict(&mut tx, space_id, g.id).await?;
            sqlx::query("UPDATE goals SET status = 'active' WHERE id = $1 AND space_id = $2")
                .bind(g.id)
                .bind(space_id)
                .execute(&mut *tx)
                .await?;
        }
    }

    recompute_space_readiness(&mut tx, space_id).await?;
    // Activity scope is derived from the root goal by syz_record_activity (C1).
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
