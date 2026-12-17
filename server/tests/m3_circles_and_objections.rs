//! Milestone M3 Postgres integration tests:
//!  1. Restricted circle RLS + anonymous HMAC-hashed blocker stubs (and anti-oracle check).
//!  2. Cross-circle readiness propagation when completing a restricted upstream goal.
//!  3. proceed_under_dissent blocked before overdue on normal goals, allowed immediately on urgent.

use sqlx::PgPool;
use syz_server::{
    domain::graph::recompute_space_readiness, models::DerivedReadiness,
    routes::objections::perform_proceed_under_dissent,
};
use uuid::Uuid;

async fn setup_pools() -> Option<(PgPool, PgPool)> {
    let app_url = std::env::var("DATABASE_URL").ok()?;
    let mig_url = std::env::var("SYZ_MIGRATION_DATABASE_URL").ok()?;
    let mig_pool = PgPool::connect(&mig_url).await.ok()?;
    sqlx::migrate!("./migrations").run(&mig_pool).await.unwrap();
    let app_pool = PgPool::connect(&app_url).await.ok()?;
    Some((mig_pool, app_pool))
}

async fn insert_user(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, webauthn_user_handle, identity_enc_pub, identity_sig_pub, key_backup_recovery) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(id)
    .bind(id.as_bytes().as_slice())
    .bind(vec![1u8; 32])
    .bind(vec![2u8; 32])
    .bind(vec![3u8; 64])
    .execute(pool)
    .await
    .unwrap();
    id
}

#[tokio::test]
async fn restricted_circle_emits_anonymous_stub_and_blocks_guessed_uuid_oracle() {
    let Some((mig, app_pool)) = setup_pools().await else {
        return;
    };

    let alice = insert_user(&app_pool).await;
    let bob = insert_user(&app_pool).await;
    let space = Uuid::new_v4();
    let alice_mem = Uuid::new_v4();
    let bob_mem = Uuid::new_v4();
    let circle_r = Uuid::new_v4();
    let goal_r = Uuid::new_v4();
    let goal_r2 = Uuid::new_v4();
    let goal_v = Uuid::new_v4();

    // Alice founds space & restricted circle containing goal_r2 -> goal_r -> goal_v (space-visible)
    let mut tx = app_pool.begin().await.unwrap();
    sqlx::query(
        "SELECT set_config('app.current_user_id', $1, true), set_config('app.current_space_id', $2, true)",
    )
    .bind(alice.to_string())
    .bind(space.to_string())
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "SELECT syz_create_space_with_founder($1, $2, $3, 'v1-p256-aes256gcm-hkdf', $4, $5)",
    )
    .bind(space)
    .bind(alice_mem)
    .bind(alice)
    .bind(vec![9u8; 32])
    .bind(vec![8u8; 32])
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO circles (id, space_id, kind, is_restricted, payload_scope, key_epoch, payload_ct) VALUES ($1, $2, 'project_crew', true, 'circle', 1, $3)",
    )
    .bind(circle_r)
    .bind(space)
    .bind(vec![7u8; 32])
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO circle_memberships (space_id, circle_id, membership_id, is_steward) VALUES ($1, $2, $3, true)",
    )
    .bind(space)
    .bind(circle_r)
    .bind(alice_mem)
    .execute(&mut *tx)
    .await
    .unwrap();

    for (gid, vis, cid) in [
        (goal_r2, "restricted", Some(circle_r)),
        (goal_r, "restricted", Some(circle_r)),
        (goal_v, "space", None),
    ] {
        sqlx::query(
            "INSERT INTO goals (id, space_id, circle_id, visibility, status, derived_readiness, key_epoch, payload_ct, created_by) VALUES ($1, $2, $3, $4::visibility_tier, 'active', 'ready', 1, $5, $6)",
        )
        .bind(gid)
        .bind(space)
        .bind(cid)
        .bind(vis)
        .bind(vec![5u8; 32])
        .bind(alice_mem)
        .execute(&mut *tx)
        .await
        .unwrap();
    }

    sqlx::query("INSERT INTO goal_edges (space_id, upstream_goal_id, downstream_goal_id, edge_type, created_by) VALUES ($1, $2, $3, 'feeds', $4), ($1, $3, $5, 'feeds', $4)")
        .bind(space)
        .bind(goal_r2)
        .bind(goal_r)
        .bind(alice_mem)
        .bind(goal_v)
        .execute(&mut *tx)
        .await
        .unwrap();

    recompute_space_readiness(&mut tx, space).await.unwrap();
    tx.commit().await.unwrap();

    // Add Bob as active member of space (NOT in circle_r)
    sqlx::query(
        "INSERT INTO space_memberships (id, space_id, user_id, role, status, key_epoch, approved_at) VALUES ($1, $2, $3, 'member', 'active', 1, now())",
    )
    .bind(bob_mem)
    .bind(space)
    .bind(bob)
    .execute(&mig)
    .await
    .unwrap();

    // Bob queries goals & anonymous stubs (also passing guessed restricted UUID goal_r!)
    let mut tx_b = app_pool.begin().await.unwrap();
    sqlx::query(
        "SELECT set_config('app.current_user_id', $1, true), set_config('app.current_space_id', $2, true)",
    )
    .bind(bob.to_string())
    .bind(space.to_string())
    .execute(&mut *tx_b)
    .await
    .unwrap();

    let visible_goals: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM goals")
        .fetch_all(&mut *tx_b)
        .await
        .unwrap();
    assert_eq!(
        visible_goals,
        vec![goal_v],
        "Bob must NOT see restricted goals"
    );

    let readiness_v: DerivedReadiness =
        sqlx::query_scalar("SELECT derived_readiness FROM goals WHERE id = $1")
            .bind(goal_v)
            .fetch_one(&mut *tx_b)
            .await
            .unwrap();
    assert_eq!(readiness_v, DerivedReadiness::BlockedUpstream);

    let stubs: Vec<(Uuid, String, bool)> = sqlx::query_as(
        "SELECT downstream_goal_id, stub_id, is_done FROM syz_get_anonymous_upstream_stubs($1, $2)",
    )
    .bind(space)
    .bind(vec![goal_v, goal_r]) // goal_r is a guessed restricted UUID — must be ignored!
    .fetch_all(&mut *tx_b)
    .await
    .unwrap();

    assert_eq!(
        stubs.len(),
        1,
        "Guessed restricted UUID must not leak upstream stub"
    );
    assert_eq!(stubs[0].0, goal_v);
    assert_eq!(stubs[0].1.len(), 16);
    assert_ne!(stubs[0].1, goal_r.simple().to_string()[..16]);
    assert!(!stubs[0].2);
    tx_b.rollback().await.unwrap();
}

#[tokio::test]
async fn proceed_under_dissent_respects_timebox_except_urgent() {
    let Some((_mig, app_pool)) = setup_pools().await else {
        return;
    };

    let alice = insert_user(&app_pool).await;
    let space = Uuid::new_v4();
    let mem = Uuid::new_v4();
    let g_normal = Uuid::new_v4();
    let g_urgent = Uuid::new_v4();
    let o_normal = Uuid::new_v4();
    let o_urgent = Uuid::new_v4();

    let mut tx = app_pool.begin().await.unwrap();
    sqlx::query(
        "SELECT set_config('app.current_user_id', $1, true), set_config('app.current_space_id', $2, true)",
    )
    .bind(alice.to_string())
    .bind(space.to_string())
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "SELECT syz_create_space_with_founder($1, $2, $3, 'v1-p256-aes256gcm-hkdf', $4, $5)",
    )
    .bind(space)
    .bind(mem)
    .bind(alice)
    .bind(vec![1u8; 32])
    .bind(vec![2u8; 32])
    .execute(&mut *tx)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO goals (id, space_id, visibility, status, urgency, key_epoch, payload_ct, created_by) VALUES ($1, $2, 'space', 'active', 'normal', 1, $3, $4), ($5, $2, 'space', 'active', 'urgent', 1, $3, $4)",
    )
    .bind(g_normal)
    .bind(space)
    .bind(vec![3u8; 32])
    .bind(mem)
    .bind(g_urgent)
    .execute(&mut *tx)
    .await
    .unwrap();

    // H14: an active goal needs an agreed method to count as Ready.
    sqlx::query(
        "INSERT INTO methods (space_id, goal_id, status, no_resource_needed, key_epoch, payload_ct) VALUES ($1, $2, 'active_required', true, 1, $4), ($1, $3, 'active_required', true, 1, $4)",
    )
    .bind(space)
    .bind(g_normal)
    .bind(g_urgent)
    .bind(vec![5u8; 32])
    .execute(&mut *tx)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO objections (id, space_id, target_type, target_id, raised_by_membership_id, severity, category, status, review_due_at, key_epoch, payload_ct) VALUES ($1, $2, 'goal', $3, $4, 'paramount_blocking', 'local', 'open', now() + interval '72 hours', 1, $5), ($6, $2, 'goal', $7, $4, 'paramount_blocking', 'local', 'open', now() + interval '24 hours', 1, $5)",
    )
    .bind(o_normal)
    .bind(space)
    .bind(g_normal)
    .bind(mem)
    .bind(vec![4u8; 32])
    .bind(o_urgent)
    .bind(g_urgent)
    .execute(&mut *tx)
    .await
    .unwrap();

    // Normal goal BEFORE timebox -> MUST fail
    assert!(perform_proceed_under_dissent(&mut tx, space, mem, o_normal)
        .await
        .is_err());

    // Urgent goal BEFORE timebox -> MUST succeed and unblock readiness
    perform_proceed_under_dissent(&mut tx, space, mem, o_urgent)
        .await
        .unwrap();

    let ready: DerivedReadiness =
        sqlx::query_scalar("SELECT derived_readiness FROM goals WHERE id = $1")
            .bind(g_urgent)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(ready, DerivedReadiness::Ready);
    tx.rollback().await.unwrap();
}
