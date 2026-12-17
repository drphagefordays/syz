use axum::{
    extract::{Path, State},
    Json,
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    db::{begin_space_tx, begin_space_write_tx, ensure_current_epoch, record_activity, AppState},
    domain::validate::double_option,
    error::{ApiError, ApiResult},
    middleware::auth::AuthSession,
    models::{
        decode_b64, encode_b64, ContributionStatus, MethodStatus, ResourceKind, ResourceStatus,
    },
    rbac::{require_permission, Permission},
    routes::goals::{expected_scope_epoch, fetch_goal_dto},
};

#[derive(Serialize)]
pub struct ContributionDto {
    pub id: Uuid,
    pub method_id: Uuid,
    pub membership_id: Uuid,
    pub status: ContributionStatus,
    pub key_epoch: Option<i32>,
    pub note_ct_b64: Option<String>,
    pub last_seen_day: NaiveDate,
    pub updated_at: DateTime<Utc>,
}

#[derive(Deserialize)]
pub struct UpsertContributionRequest {
    pub status: ContributionStatus,
    pub key_epoch: Option<i32>,
    /// absent = keep the existing note, null = clear it, value = replace it (M15).
    #[serde(default, deserialize_with = "double_option")]
    pub note_ct_b64: Option<Option<String>>,
}

/// M15: contribution lifecycle. `None` is "no contribution yet".
fn contribution_transition_allowed(
    from: Option<ContributionStatus>,
    to: ContributionStatus,
) -> bool {
    use ContributionStatus::*;
    match (from, to) {
        (Some(a), b) if a == b => true,
        (None, Interested | Committed) => true,
        (Some(Interested), Committed | SteppedBack) => true,
        (Some(Committed), Completed | SteppedBack | Interested) => true,
        (Some(Completed), Committed) => true,
        (Some(SteppedBack), Interested | Committed) => true,
        _ => false,
    }
}

#[derive(Serialize)]
pub struct ConsumedResourceHint {
    pub resource_id: Uuid,
    pub is_shared: bool,
    pub status: ResourceStatus,
    pub version: i32,
}

#[derive(Serialize)]
pub struct UpsertContributionResponse {
    pub method_id: Uuid,
    pub status: ContributionStatus,
    pub committed_count: i64,
    pub is_gap: bool,
    pub is_overlap: bool,
    /// Populated when marking a contribution `completed` so the UI prompts
    /// "Still available or Depleted?" instead of silently flipping shared consumables.
    pub consumed_resources: Vec<ConsumedResourceHint>,
}

pub async fn list_contributions_for_method(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, method_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<Vec<ContributionDto>>> {
    let (mut tx, me) = begin_space_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::ViewSpace)?;

    let rows: Vec<(
        Uuid,
        Uuid,
        Uuid,
        ContributionStatus,
        Option<i32>,
        Option<Vec<u8>>,
        NaiveDate,
        DateTime<Utc>,
    )> = sqlx::query_as(
        r#"
        SELECT c.id, c.method_id, c.membership_id, c.status, c.key_epoch, c.note_ct,
               sm.last_seen_day, c.updated_at
        FROM contributions c
        JOIN space_memberships sm ON sm.id = c.membership_id
        WHERE c.space_id = $1 AND c.method_id = $2
        ORDER BY c.updated_at DESC
        "#,
    )
    .bind(space_id)
    .bind(method_id)
    .fetch_all(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(Json(
        rows.into_iter()
            .map(
                |(
                    id,
                    method_id,
                    membership_id,
                    status,
                    key_epoch,
                    note_ct,
                    last_seen_day,
                    updated_at,
                )| {
                    ContributionDto {
                        id,
                        method_id,
                        membership_id,
                        status,
                        key_epoch,
                        note_ct_b64: note_ct.as_deref().map(encode_b64),
                        last_seen_day,
                        updated_at,
                    }
                },
            )
            .collect(),
    ))
}

pub async fn upsert_contribution(
    State(state): State<AppState>,
    session: AuthSession,
    Path((space_id, method_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<UpsertContributionRequest>,
) -> ApiResult<Json<UpsertContributionResponse>> {
    let (mut tx, me) = begin_space_write_tx(&state.pool, session.user_id, space_id).await?;
    require_permission(me.role, Permission::ClaimContribution)?;

    // The space write lock already serializes writers; FOR UPDATE additionally pins
    // the method's status/capacity for the gap/overlap computation below (M15).
    let method_row: Option<(Uuid, i32, Option<i32>, MethodStatus)> = sqlx::query_as(
        r#"
        SELECT goal_id, capacity_min, capacity_max, status FROM methods
        WHERE id = $1 AND space_id = $2 AND deleted_at IS NULL
        FOR UPDATE
        "#,
    )
    .bind(method_id)
    .bind(space_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((goal_id, cap_min, cap_max, method_status)) = method_row else {
        return Err(ApiError::NotFound("Method not found".to_string()));
    };

    let current: Option<ContributionStatus> = sqlx::query_scalar(
        "SELECT status FROM contributions WHERE method_id = $1 AND membership_id = $2 AND space_id = $3",
    )
    .bind(method_id)
    .bind(me.id)
    .bind(space_id)
    .fetch_optional(&mut *tx)
    .await?;
    if !contribution_transition_allowed(current, req.status) {
        return Err(ApiError::conflict(
            "INVALID_STATE_TRANSITION",
            format!(
                "Cannot change contribution from '{current:?}' to '{:?}'",
                req.status
            ),
        ));
    }
    // Claiming work is only possible on open methods; stepping back is always allowed.
    let method_open = match method_status {
        MethodStatus::ActiveRequired | MethodStatus::ProposedAlt => true,
        MethodStatus::Completed => matches!(req.status, ContributionStatus::Completed),
        MethodStatus::Dropped | MethodStatus::Superseded => false,
    };
    if !method_open && req.status != ContributionStatus::SteppedBack && current != Some(req.status)
    {
        return Err(ApiError::conflict(
            "METHOD_NOT_OPEN",
            "This step is no longer open for contributions",
        ));
    }

    let (set_note, key_epoch, note_ct) = match &req.note_ct_b64 {
        Some(Some(ct_b64)) => {
            let ep = req.key_epoch.ok_or_else(|| {
                ApiError::BadRequest("key_epoch required for note_ct".to_string())
            })?;
            let goal = fetch_goal_dto(&mut tx, space_id, goal_id).await?;
            let expected_ep = expected_scope_epoch(
                &mut tx,
                space_id,
                me.current_space_epoch,
                goal.visibility,
                goal.circle_id,
            )
            .await?;
            ensure_current_epoch(expected_ep, ep)?;
            (true, Some(ep), Some(decode_b64(ct_b64, "note_ct_b64")?))
        }
        Some(None) => (true, None, None),
        None => (false, None, None),
    };

    sqlx::query(
        r#"
        INSERT INTO contributions (space_id, method_id, membership_id, status, key_epoch, note_ct)
        VALUES ($1, $2, $3, $4, $5, $6)
        ON CONFLICT (method_id, membership_id)
        DO UPDATE SET status = EXCLUDED.status,
                      key_epoch = CASE WHEN $7 THEN EXCLUDED.key_epoch ELSE contributions.key_epoch END,
                      note_ct = CASE WHEN $7 THEN EXCLUDED.note_ct ELSE contributions.note_ct END,
                      updated_at = now()
        "#,
    )
    .bind(space_id)
    .bind(method_id)
    .bind(me.id)
    .bind(req.status)
    .bind(key_epoch)
    .bind(&note_ct)
    .bind(set_note)
    .execute(&mut *tx)
    .await?;

    let committed_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM contributions WHERE space_id = $1 AND method_id = $2 AND status = 'committed'",
    )
    .bind(space_id)
    .bind(method_id)
    .fetch_one(&mut *tx)
    .await?;

    let consumed_resources = if req.status == ContributionStatus::Completed {
        let rows: Vec<(Uuid, bool, ResourceStatus, i32)> = sqlx::query_as(
            r#"
            SELECT r.id, r.is_shared, r.status, r.version
            FROM method_resource_requirements mrr
            JOIN resources r ON r.id = mrr.resource_id
            WHERE mrr.space_id = $1
              AND mrr.method_id = $2
              AND r.kind = $3
            "#,
        )
        .bind(space_id)
        .bind(method_id)
        .bind(ResourceKind::Consumable)
        .fetch_all(&mut *tx)
        .await?;
        rows.into_iter()
            .map(
                |(resource_id, is_shared, status, version)| ConsumedResourceHint {
                    resource_id,
                    is_shared,
                    status,
                    version,
                },
            )
            .collect()
    } else {
        Vec::new()
    };

    record_activity(
        &mut tx,
        space_id,
        me.id,
        "contribution.updated",
        "method",
        method_id,
        serde_json::json!({ "status": req.status }),
    )
    .await?;

    tx.commit().await?;

    Ok(Json(UpsertContributionResponse {
        method_id,
        status: req.status,
        committed_count,
        is_gap: committed_count < i64::from(cap_min),
        is_overlap: cap_max.is_some_and(|mx| committed_count > i64::from(mx)),
        consumed_resources,
    }))
}
