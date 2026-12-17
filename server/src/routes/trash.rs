use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

use crate::{
    db::{begin_space_tx, record_activity, AppState},
    domain::graph::{ensure_no_cycle, lock_space_graph, recompute_space_readiness},
    error::{ApiError, ApiResult},
    middleware::auth::AuthSession,
    models::encode_b64,
    rbac::{require_permission, Permission},
};

#[derive(Serialize)]
pub struct TrashItemDto {
    pub entity_type: &'static str,
    pub id: Uuid,
    pub key_epoch: i32,
    pub payload_ct_b64: String,
    pub deleted_at: DateTime<Utc>,
}

pub async fn list_trash(
    State(state): State<AppState>,
    session: AuthSession,
    Path(space_id): Path<Uuid>,
) -> ApiResult<Json<Vec<TrashItemDto>>> {
    let (mut tx, me) = begin_space_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::ViewSpace)?;
    sqlx::query("SELECT set_config('app.include_deleted', 'true', true)")
        .execute(&mut *tx)
        .await?;

    let mut items = Vec::new();
    let goals: Vec<(Uuid, i32, Vec<u8>, DateTime<Utc>)> = sqlx::query_as(
        "SELECT id, key_epoch, payload_ct, deleted_at FROM goals WHERE space_id = $1 AND deleted_at IS NOT NULL ORDER BY deleted_at DESC LIMIT 100",
    )
    .bind(space_id)
    .fetch_all(&mut *tx)
    .await?;
    for (id, key_epoch, ct, deleted_at) in goals {
        items.push(TrashItemDto {
            entity_type: "goal",
            id,
            key_epoch,
            payload_ct_b64: encode_b64(&ct),
            deleted_at,
        });
    }

    let methods: Vec<(Uuid, i32, Vec<u8>, DateTime<Utc>)> = sqlx::query_as(
        "SELECT id, key_epoch, payload_ct, deleted_at FROM methods WHERE space_id = $1 AND deleted_at IS NOT NULL ORDER BY deleted_at DESC LIMIT 100",
    )
    .bind(space_id)
    .fetch_all(&mut *tx)
    .await?;
    for (id, key_epoch, ct, deleted_at) in methods {
        items.push(TrashItemDto {
            entity_type: "method",
            id,
            key_epoch,
            payload_ct_b64: encode_b64(&ct),
            deleted_at,
        });
    }

    let resources: Vec<(Uuid, i32, Vec<u8>, DateTime<Utc>)> = sqlx::query_as(
        "SELECT id, key_epoch, payload_ct, deleted_at FROM resources WHERE space_id = $1 AND deleted_at IS NOT NULL ORDER BY deleted_at DESC LIMIT 100",
    )
    .bind(space_id)
    .fetch_all(&mut *tx)
    .await?;
    for (id, key_epoch, ct, deleted_at) in resources {
        items.push(TrashItemDto {
            entity_type: "resource",
            id,
            key_epoch,
            payload_ct_b64: encode_b64(&ct),
            deleted_at,
        });
    }

    tx.commit().await?;
    Ok(Json(items))
}

pub async fn restore_item(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, entity_type, entity_id)): Path<(Uuid, String, Uuid)>,
) -> ApiResult<StatusCode> {
    let (mut tx, me) = begin_space_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::EditGraph)?;
    lock_space_graph(&mut tx, space_id).await?;
    sqlx::query("SELECT set_config('app.include_deleted', 'true', true)")
        .execute(&mut *tx)
        .await?;

    let affected = match entity_type.as_str() {
        "goal" => {
            // Clear deleted_at first inside the transaction so incoming edges are visible to the
            // cycle detector; returning Err rolls the entire transaction back cleanly.
            let rows = sqlx::query("UPDATE goals SET deleted_at = NULL, updated_at = now() WHERE id = $1 AND space_id = $2 AND deleted_at IS NOT NULL")
                .bind(entity_id)
                .bind(space_id)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            if rows > 0 {
                let out_edges: Vec<Uuid> = sqlx::query_scalar(
                    "SELECT downstream_goal_id FROM goal_edges WHERE space_id = $1 AND upstream_goal_id = $2 AND edge_type IN ('feeds', 'depends_on')",
                )
                .bind(space_id)
                .bind(entity_id)
                .fetch_all(&mut *tx)
                .await?;
                for dst in out_edges {
                    ensure_no_cycle(&mut tx, space_id, entity_id, dst).await?;
                }
            }
            rows
        }
        "method" => sqlx::query("UPDATE methods SET deleted_at = NULL, updated_at = now() WHERE id = $1 AND space_id = $2 AND deleted_at IS NOT NULL")
            .bind(entity_id)
            .bind(space_id)
            .execute(&mut *tx)
            .await?
            .rows_affected(),
        "resource" => sqlx::query("UPDATE resources SET deleted_at = NULL, updated_at = now() WHERE id = $1 AND space_id = $2 AND deleted_at IS NOT NULL")
            .bind(entity_id)
            .bind(space_id)
            .execute(&mut *tx)
            .await?
            .rows_affected(),
        _ => return Err(ApiError::BadRequest("Invalid entity_type".to_string())),
    };

    if affected == 0 {
        return Err(ApiError::NotFound("Deleted item not found".to_string()));
    }

    recompute_space_readiness(&mut tx, space_id).await?;
    record_activity(
        &mut tx,
        space_id,
        me.id,
        "trash.restored",
        &entity_type,
        entity_id,
        serde_json::json!({}),
    )
    .await?;

    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn purge_item(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, entity_type, entity_id)): Path<(Uuid, String, Uuid)>,
) -> ApiResult<StatusCode> {
    let (mut tx, me) = begin_space_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::EditGraph)?;
    lock_space_graph(&mut tx, space_id).await?;
    sqlx::query("SELECT set_config('app.include_deleted', 'true', true)")
        .execute(&mut *tx)
        .await?;

    let affected = match entity_type.as_str() {
        "goal" => sqlx::query("DELETE FROM goals WHERE id = $1 AND space_id = $2")
            .bind(entity_id)
            .bind(space_id)
            .execute(&mut *tx)
            .await?
            .rows_affected(),
        "method" => sqlx::query("DELETE FROM methods WHERE id = $1 AND space_id = $2")
            .bind(entity_id)
            .bind(space_id)
            .execute(&mut *tx)
            .await?
            .rows_affected(),
        "resource" => sqlx::query("DELETE FROM resources WHERE id = $1 AND space_id = $2")
            .bind(entity_id)
            .bind(space_id)
            .execute(&mut *tx)
            .await?
            .rows_affected(),
        _ => return Err(ApiError::BadRequest("Invalid entity_type".to_string())),
    };

    if affected == 0 {
        return Err(ApiError::NotFound("Item not found".to_string()));
    }

    recompute_space_readiness(&mut tx, space_id).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
