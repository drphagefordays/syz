use axum::{
    extract::{Path, Query, State},
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    db::{begin_space_tx, AppState},
    error::ApiResult,
    middleware::auth::AuthSession,
    rbac::{require_permission, Permission},
};

#[derive(Deserialize)]
pub struct ActivityQuery {
    pub since: Option<DateTime<Utc>>,
    pub limit: Option<i64>,
}

#[derive(Serialize)]
pub struct ActivityEventDto {
    pub id: Uuid,
    pub actor_id: Option<Uuid>,
    pub event_type: String,
    pub entity_type: String,
    pub entity_id: Uuid,
    pub meta_json: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

pub async fn list_activity(
    State(state): State<AppState>,
    session: AuthSession,
    Path(space_id): Path<Uuid>,
    Query(q): Query<ActivityQuery>,
) -> ApiResult<Json<Vec<ActivityEventDto>>> {
    let (mut tx, me) = begin_space_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::ViewSpace)?;

    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let rows: Vec<(
        Uuid,
        Option<Uuid>,
        String,
        String,
        Uuid,
        serde_json::Value,
        DateTime<Utc>,
    )> = sqlx::query_as(
        r#"
        SELECT id, actor_id, event_type, entity_type, entity_id, meta_json, created_at
        FROM activity_events
        WHERE space_id = $1
          AND ($2::timestamptz IS NULL OR created_at > $2)
        ORDER BY created_at DESC
        LIMIT $3
        "#,
    )
    .bind(space_id)
    .bind(q.since)
    .bind(limit)
    .fetch_all(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(Json(
        rows.into_iter()
            .map(
                |(id, actor_id, event_type, entity_type, entity_id, meta_json, created_at)| {
                    ActivityEventDto {
                        id,
                        actor_id,
                        event_type,
                        entity_type,
                        entity_id,
                        meta_json,
                        created_at,
                    }
                },
            )
            .collect(),
    ))
}
