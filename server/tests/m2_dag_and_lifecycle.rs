//! Milestone M2 Postgres integration tests: unified cross-layer cycle detection
//! (Goal -> Resource -> Method -> Goal), publish-strict (incl. no_resource_needed),
//! and cross-circle unreadable upstream detection.

use sqlx::PgPool;
use uuid::Uuid;

async fn setup_pools() -> Option<(PgPool, PgPool)> {
    let app_url = std::env::var("DATABASE_URL").ok()?;
    let mig_url = std::env::var("SYZ_MIGRATION_DATABASE_URL").ok()?;
    let mig_pool = PgPool::connect(&mig_url).await.ok()?;
    sqlx::migrate!("./migrations").run(&mig_pool).await.unwrap();
    let app_pool = PgPool::connect(&app_url).await.ok()?;
    Some((mig_pool, app_pool))
}

#[tokio::test]
async fn unified_cycle_check_catches_cross_layer_resource_cycle() {
    let Some((_mig, app_pool)) = setup_pools().await else {
        eprintln!("Skipping DB test: DATABASE_URL / SYZ_MIGRATION_DATABASE_URL not set");
        return;
    };

    let alice = Uuid::new_v4();
    let space = Uuid::new_v4();
    let mem = Uuid::new_v4();
    let goal_a = Uuid::new_v4();
    let goal_b = Uuid::new_v4();
    let method_b = Uuid::new_v4();
    let res_r = Uuid::new_v4();

    sqlx::query(
        "INSERT INTO users (id, webauthn_user_handle, identity_enc_pub, identity_sig_pub, key_backup_recovery) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(alice)
    .bind(alice.as_bytes().as_slice())
    .bind(vec![1u8; 32])
    .bind(vec![2u8; 32])
    .bind(vec![3u8; 64])
    .execute(&app_pool)
    .await
    .unwrap();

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
    .bind(vec![9u8; 32])
    .bind(vec![8u8; 32])
    .execute(&mut *tx)
    .await
    .unwrap();

    for gid in [goal_a, goal_b] {
        sqlx::query(
            "INSERT INTO goals (id, space_id, visibility, status, derived_readiness, key_epoch, payload_ct, created_by) VALUES ($1, $2, 'space', 'active', 'ready', 1, $3, $4)",
        )
        .bind(gid)
        .bind(space)
        .bind(vec![5u8; 32])
        .bind(mem)
        .execute(&mut *tx)
        .await
        .unwrap();
    }

    // Goal A produces Resource R -> required by Method B of Goal B
    sqlx::query(
        "INSERT INTO resources (id, space_id, scope_goal_id, is_shared, payload_scope, payload_scope_id, kind, status, produced_by_goal_id, key_epoch, payload_ct) VALUES ($1, $2, $3, true, 'space', $2, 'artifact', 'needed', $4, 1, $5)",
    )
    .bind(res_r)
    .bind(space)
    .bind(goal_b)
    .bind(goal_a)
    .bind(vec![6u8; 32])
    .execute(&mut *tx)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO methods (id, space_id, goal_id, status, key_epoch, payload_ct) VALUES ($1, $2, $3, 'active_required', 1, $4)",
    )
    .bind(method_b)
    .bind(space)
    .bind(goal_b)
    .bind(vec![7u8; 32])
    .execute(&mut *tx)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO method_resource_requirements (space_id, method_id, resource_id, role, is_required) VALUES ($1, $2, $3, 'uses', true)",
    )
    .bind(space)
    .bind(method_b)
    .bind(res_r)
    .execute(&mut *tx)
    .await
    .unwrap();

    // Adding edge Goal B -> Goal A would form a cross-layer cycle A -> R -> B -> A!
    let cycles: bool = sqlx::query_scalar("SELECT syz_would_create_cycle($1, $2, $3)")
        .bind(space)
        .bind(goal_b)
        .bind(goal_a)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert!(
        cycles,
        "Cross-layer cycle A -> R -> B -> A must be detected"
    );

    // Reverse direction A -> B does NOT create a cycle
    let no_cycle: bool = sqlx::query_scalar("SELECT syz_would_create_cycle($1, $2, $3)")
        .bind(space)
        .bind(goal_a)
        .bind(goal_b)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert!(!no_cycle);

    tx.rollback().await.unwrap();
}
