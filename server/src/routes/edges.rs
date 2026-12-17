use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    db::{begin_space_tx, begin_space_write_tx, record_activity, AppState},
    domain::graph::{ensure_no_cycle, lock_space_graph, recompute_space_readiness},
    error::{ApiError, ApiResult},
    middleware::auth::AuthSession,
    models::GoalEdgeType,
    rbac::{require_permission, Permission},
    routes::goals::fetch_goal_dto,
};

#[derive(Debug, Serialize)]
pub struct GoalEdgeDto {
    pub id: Uuid,
    pub upstream_goal_id: Uuid,
    pub downstream_goal_id: Uuid,
    pub edge_type: GoalEdgeType,
    pub created_at: DateTime<Utc>,
}

#[derive(Deserialize)]
pub struct CreateEdgeRequest {
    pub upstream_goal_id: Uuid,
    pub downstream_goal_id: Uuid,
    #[serde(default = "default_edge_type")]
    pub edge_type: GoalEdgeType,
}

fn default_edge_type() -> GoalEdgeType {
    GoalEdgeType::Feeds
}

pub async fn list_edges(
    State(state): State<AppState>,
    session: AuthSession,
    Path(space_id): Path<Uuid>,
) -> ApiResult<Json<Vec<GoalEdgeDto>>> {
    let (mut tx, me) = begin_space_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::ViewSpace)?;

    let rows: Vec<(Uuid, Uuid, Uuid, GoalEdgeType, DateTime<Utc>)> = sqlx::query_as(
        "SELECT id, upstream_goal_id, downstream_goal_id, edge_type, created_at FROM goal_edges WHERE space_id = $1",
    )
    .bind(space_id)
    .fetch_all(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(Json(
        rows.into_iter()
            .map(
                |(id, upstream_goal_id, downstream_goal_id, edge_type, created_at)| GoalEdgeDto {
                    id,
                    upstream_goal_id,
                    downstream_goal_id,
                    edge_type,
                    created_at,
                },
            )
            .collect(),
    ))
}

pub async fn create_edge(
    State(state): State<AppState>,
    session: AuthSession,
    Path(space_id): Path<Uuid>,
    Json(req): Json<CreateEdgeRequest>,
) -> ApiResult<(StatusCode, Json<GoalEdgeDto>)> {
    if req.upstream_goal_id == req.downstream_goal_id {
        return Err(ApiError::conflict(
            "CYCLIC_DEPENDENCY",
            "Cannot add link because it would form a circular dependency",
        ));
    }

    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::EditGraph)?;
    lock_space_graph(&mut tx, space_id).await?;

    // Verify caller can see both endpoints (RLS enforced).
    let _ = fetch_goal_dto(&mut tx, space_id, req.upstream_goal_id).await?;
    let _ = fetch_goal_dto(&mut tx, space_id, req.downstream_goal_id).await?;

    if matches!(req.edge_type, GoalEdgeType::Feeds | GoalEdgeType::DependsOn) {
        ensure_no_cycle(
            &mut tx,
            space_id,
            req.upstream_goal_id,
            req.downstream_goal_id,
        )
        .await?;
    }

    let (id, created_at): (Uuid, DateTime<Utc>) = sqlx::query_as(
        r#"
        INSERT INTO goal_edges (space_id, upstream_goal_id, downstream_goal_id, edge_type, created_by)
        VALUES ($1, $2, $3, $4, $5)
        ON CONFLICT (space_id, upstream_goal_id, downstream_goal_id, edge_type)
        DO UPDATE SET edge_type = EXCLUDED.edge_type
        RETURNING id, created_at
        "#,
    )
    .bind(space_id)
    .bind(req.upstream_goal_id)
    .bind(req.downstream_goal_id)
    .bind(req.edge_type)
    .bind(me.id)
    .fetch_one(&mut *tx)
    .await?;

    recompute_space_readiness(&mut tx, space_id).await?;
    record_activity(
        &mut tx,
        space_id,
        me.id,
        "edge.created",
        "goal_edge",
        id,
        serde_json::json!({
            "upstream_goal_id": req.upstream_goal_id,
            "downstream_goal_id": req.downstream_goal_id,
            "edge_type": req.edge_type,
        }),
    )
    .await?;

    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(GoalEdgeDto {
            id,
            upstream_goal_id: req.upstream_goal_id,
            downstream_goal_id: req.downstream_goal_id,
            edge_type: req.edge_type,
            created_at,
        }),
    ))
}

pub async fn delete_edge(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, edge_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::EditGraph)?;
    lock_space_graph(&mut tx, space_id).await?;

    let deleted = sqlx::query("DELETE FROM goal_edges WHERE id = $1 AND space_id = $2")
        .bind(edge_id)
        .bind(space_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    // L7: deleting nothing is a 404, not a silent 204.
    if deleted == 0 {
        return Err(ApiError::NotFound("Edge not found".to_string()));
    }

    recompute_space_readiness(&mut tx, space_id).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
