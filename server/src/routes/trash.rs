use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

use crate::{
    db::{begin_space_tx, begin_space_write_tx, record_activity, AppState},
    domain::graph::{lock_space_graph, recompute_space_readiness},
    error::{ApiError, ApiResult},
    middleware::auth::AuthSession,
    models::{encode_b64, ScopeType},
    rbac::{require_permission, Permission},
};

#[derive(Serialize)]
pub struct TrashItemDto {
    pub entity_type: &'static str,
    pub id: Uuid,
    pub key_epoch: i32,
    /// Key scope of the ciphertext (M13) so clients pick the right keyring.
    pub payload_scope: ScopeType,
    pub payload_scope_id: Uuid,
    pub payload_ct_b64: String,
    pub deleted_at: DateTime<Utc>,
    /// Owning goal of a trashed method / local resource (M14: lets a visibility
    /// change re-encrypt trashed children too). Null for goals and shared resources.
    pub parent_goal_id: Option<Uuid>,
}

type TrashRow = (
    Uuid,
    i32,
    ScopeType,
    Uuid,
    Vec<u8>,
    DateTime<Utc>,
    Option<Uuid>,
);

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

    // Goal/method ciphertext uses the space key for space-visible goals, otherwise the
    // goal's circle key; resources carry their own payload scope.
    let goals: Vec<TrashRow> = sqlx::query_as(
        r#"
        SELECT id, key_epoch,
               CASE WHEN visibility = 'space' THEN 'space'::scope_type ELSE 'circle'::scope_type END,
               CASE WHEN visibility = 'space' THEN space_id ELSE circle_id END,
               payload_ct, deleted_at, NULL::uuid
        FROM goals WHERE space_id = $1 AND deleted_at IS NOT NULL
        ORDER BY deleted_at DESC LIMIT 100
        "#,
    )
    .bind(space_id)
    .fetch_all(&mut *tx)
    .await?;
    let methods: Vec<TrashRow> = sqlx::query_as(
        r#"
        SELECT m.id, m.key_epoch,
               CASE WHEN g.visibility = 'space' THEN 'space'::scope_type ELSE 'circle'::scope_type END,
               CASE WHEN g.visibility = 'space' THEN g.space_id ELSE g.circle_id END,
               m.payload_ct, m.deleted_at, m.goal_id
        FROM methods m JOIN goals g ON g.id = m.goal_id
        WHERE m.space_id = $1 AND m.deleted_at IS NOT NULL
        ORDER BY m.deleted_at DESC LIMIT 100
        "#,
    )
    .bind(space_id)
    .fetch_all(&mut *tx)
    .await?;
    let resources: Vec<TrashRow> = sqlx::query_as(
        r#"
        SELECT r.id, r.key_epoch, r.payload_scope, r.payload_scope_id, r.payload_ct, r.deleted_at,
               CASE WHEN r.is_shared THEN NULL
                    WHEN EXISTS (SELECT 1 FROM goals g WHERE g.id = r.scope_goal_id)
                    THEN r.scope_goal_id END
        FROM resources r WHERE r.space_id = $1 AND r.deleted_at IS NOT NULL
        ORDER BY deleted_at DESC LIMIT 100
        "#,
    )
    .bind(space_id)
    .fetch_all(&mut *tx)
    .await?;

    let mut items = Vec::with_capacity(goals.len() + methods.len() + resources.len());
    for (kind, rows) in [
        ("goal", goals),
        ("method", methods),
        ("resource", resources),
    ] {
        for (id, key_epoch, payload_scope, payload_scope_id, ct, deleted_at, parent_goal_id) in rows
        {
            items.push(TrashItemDto {
                entity_type: kind,
                id,
                key_epoch,
                payload_scope,
                payload_scope_id,
                payload_ct_b64: encode_b64(&ct),
                deleted_at,
                parent_goal_id,
            });
        }
    }

    tx.commit().await?;
    Ok(Json(items))
}

pub async fn restore_item(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, entity_type, entity_id)): Path<(Uuid, String, Uuid)>,
) -> ApiResult<StatusCode> {
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::EditGraph)?;
    lock_space_graph(&mut tx, space_id).await?;
    sqlx::query("SELECT set_config('app.include_deleted', 'true', true)")
        .execute(&mut *tx)
        .await?;

    let affected = match entity_type.as_str() {
        "goal" => {
            let rows = sqlx::query("UPDATE goals SET deleted_at = NULL, updated_at = now() WHERE id = $1 AND space_id = $2 AND deleted_at IS NOT NULL")
                .bind(entity_id)
                .bind(space_id)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            if rows > 0 {
                // H6: the restored goal re-enters the DAG with all of its blocking links
                // (incoming, outgoing and produced-resource edges). The cycle helper
                // runs over the whole space (SECURITY DEFINER), so restricted links count.
                ensure_restored_goal_acyclic(&mut tx, space_id, entity_id).await?;
            }
            rows
        }
        "method" => {
            // H6: a method can only come back under a live parent goal.
            let rows = sqlx::query(
                r#"
                UPDATE methods m SET deleted_at = NULL, updated_at = now()
                WHERE m.id = $1 AND m.space_id = $2 AND m.deleted_at IS NOT NULL
                  AND EXISTS (SELECT 1 FROM goals g WHERE g.id = m.goal_id AND g.deleted_at IS NULL)
                "#,
            )
            .bind(entity_id)
            .bind(space_id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if rows > 0 {
                ensure_method_links_acyclic(&mut tx, space_id, entity_id).await?;
            }
            rows
        }
        "resource" => {
            let rows = sqlx::query(
                r#"
                UPDATE resources r SET deleted_at = NULL, updated_at = now()
                WHERE r.id = $1 AND r.space_id = $2 AND r.deleted_at IS NOT NULL
                  AND (r.is_shared OR EXISTS (
                        SELECT 1 FROM goals g WHERE g.id = r.scope_goal_id AND g.deleted_at IS NULL))
                "#,
            )
            .bind(entity_id)
            .bind(space_id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if rows > 0 {
                ensure_resource_links_acyclic(&mut tx, space_id, entity_id).await?;
            }
            rows
        }
        _ => return Err(ApiError::BadRequest("Invalid entity_type".to_string())),
    };

    if affected == 0 {
        // Distinguish "parent still in the trash" (actionable) from "not found".
        let in_trash: bool = match entity_type.as_str() {
            "method" => sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM methods WHERE id = $1 AND space_id = $2 AND deleted_at IS NOT NULL)",
            ),
            "resource" => sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM resources WHERE id = $1 AND space_id = $2 AND deleted_at IS NOT NULL)",
            ),
            _ => sqlx::query_scalar("SELECT false WHERE $1::uuid IS NOT NULL AND $2::uuid IS NOT NULL"),
        }
        .bind(entity_id)
        .bind(space_id)
        .fetch_optional(&mut *tx)
        .await?
        .unwrap_or(false);
        if in_trash {
            return Err(ApiError::conflict(
                "PARENT_IN_TRASH",
                "Restore the parent goal first",
            ));
        }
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

/// C8/H7: permanently deletes an item that is ALREADY in the trash. Steward, or
/// the creator of the goal (methods/local resources: the parent goal's creator);
/// shared resources are steward-only. Dependents (objections, activity, local
/// resources) are removed first inside `syz_hard_delete_*`.
pub async fn purge_item(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, entity_type, entity_id)): Path<(Uuid, String, Uuid)>,
) -> ApiResult<StatusCode> {
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::EditGraph)?;
    lock_space_graph(&mut tx, space_id).await?;

    let func = match entity_type.as_str() {
        "goal" => "syz_hard_delete_goal",
        "method" => "syz_hard_delete_method",
        "resource" => "syz_hard_delete_resource",
        _ => return Err(ApiError::BadRequest("Invalid entity_type".to_string())),
    };
    let deleted: bool = sqlx::query_scalar(&format!("SELECT {func}($1, $2, true)"))
        .bind(space_id)
        .bind(entity_id)
        .fetch_one(&mut *tx)
        .await?;
    if !deleted {
        return Err(ApiError::NotFound("Item not found in trash".to_string()));
    }

    recompute_space_readiness(&mut tx, space_id).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn ensure_restored_goal_acyclic(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    space_id: Uuid,
    goal_id: Uuid,
) -> ApiResult<()> {
    let on_cycle: bool = sqlx::query_scalar("SELECT syz_goal_on_cycle($1, $2)")
        .bind(space_id)
        .bind(goal_id)
        .fetch_one(&mut **tx)
        .await?;
    if on_cycle {
        return Err(ApiError::conflict(
            "CYCLIC_DEPENDENCY",
            "Restoring this item would create a circular dependency",
        ));
    }
    Ok(())
}

async fn ensure_method_links_acyclic(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    space_id: Uuid,
    method_id: Uuid,
) -> ApiResult<()> {
    let goal_id: Uuid = sqlx::query_scalar("SELECT goal_id FROM methods WHERE id = $1")
        .bind(method_id)
        .fetch_one(&mut **tx)
        .await?;
    ensure_restored_goal_acyclic(tx, space_id, goal_id).await
}

async fn ensure_resource_links_acyclic(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    space_id: Uuid,
    resource_id: Uuid,
) -> ApiResult<()> {
    let producer: Option<Uuid> =
        sqlx::query_scalar("SELECT produced_by_goal_id FROM resources WHERE id = $1")
            .bind(resource_id)
            .fetch_one(&mut **tx)
            .await?;
    if let Some(p) = producer {
        ensure_restored_goal_acyclic(tx, space_id, p).await?;
    }
    Ok(())
}
