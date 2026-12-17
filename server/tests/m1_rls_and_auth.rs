//! Milestone M1 integration tests verifying PostgreSQL FORCE RLS isolation,
//! invite claiming via SECURITY DEFINER helper, and sole-steward safety.
//!
//! Requires DATABASE_URL (pointing to non-superuser `syz_app`) and
//! SYZ_MIGRATION_DATABASE_URL (pointing to owner `syz_admin`).

use sha2::{Digest, Sha256};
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

async fn insert_user(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO users (id, webauthn_user_handle, identity_enc_pub, identity_sig_pub, key_backup_recovery)
        VALUES ($1, $2, $3, $4, $5)
        "#,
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
async fn rls_blocks_cross_space_reads_without_where_clause() {
    let Some((_mig, app_pool)) = setup_pools().await else {
        eprintln!("Skipping DB test: DATABASE_URL / SYZ_MIGRATION_DATABASE_URL not set");
        return;
    };

    let alice = insert_user(&app_pool).await;
    let bob = insert_user(&app_pool).await;
    let space_a = Uuid::new_v4();
    let alice_mem = Uuid::new_v4();

    // Alice creates Space A
    let mut tx_a = app_pool.begin().await.unwrap();
    sqlx::query("SELECT set_config('app.current_user_id', $1, true)")
        .bind(alice.to_string())
        .execute(&mut *tx_a)
        .await
        .unwrap();
    sqlx::query(
        "SELECT syz_create_space_with_founder($1, $2, $3, 'v1-p256-aes256gcm-hkdf', $4, $5)",
    )
    .bind(space_a)
    .bind(alice_mem)
    .bind(alice)
    .bind(vec![9u8; 64])
    .bind(vec![8u8; 64])
    .execute(&mut *tx_a)
    .await
    .unwrap();
    tx_a.commit().await.unwrap();

    // Bob queries `spaces` with NO WHERE clause -> must see 0 rows for Space A
    let mut tx_b = app_pool.begin().await.unwrap();
    sqlx::query(
        "SELECT set_config('app.current_user_id', $1, true), set_config('app.current_space_id', $2, true)",
    )
    .bind(bob.to_string())
    .bind(space_a.to_string())
    .execute(&mut *tx_b)
    .await
    .unwrap();

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM spaces")
        .fetch_one(&mut *tx_b)
        .await
        .unwrap();
    assert_eq!(count, 0, "RLS failed: non-member Bob saw Space A");

    let env_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM key_envelopes")
        .fetch_one(&mut *tx_b)
        .await
        .unwrap();
    assert_eq!(env_count, 0);
    tx_b.rollback().await.unwrap();
}

#[tokio::test]
async fn invite_claim_puts_joiner_in_pending_approval_and_is_one_time() {
    let Some((_mig, app_pool)) = setup_pools().await else {
        return;
    };

    let alice = insert_user(&app_pool).await;
    let bob = insert_user(&app_pool).await;
    let carol = insert_user(&app_pool).await;
    let space_a = Uuid::new_v4();
    let alice_mem = Uuid::new_v4();

    let token = format!("tok-{}", Uuid::new_v4());
    let token_sha = Sha256::digest(token.as_bytes()).to_vec();

    let mut tx_a = app_pool.begin().await.unwrap();
    sqlx::query(
        "SELECT set_config('app.current_user_id', $1, true), set_config('app.current_space_id', $2, true)",
    )
    .bind(alice.to_string())
    .bind(space_a.to_string())
    .execute(&mut *tx_a)
    .await
    .unwrap();
    sqlx::query(
        "SELECT syz_create_space_with_founder($1, $2, $3, 'v1-p256-aes256gcm-hkdf', $4, $5)",
    )
    .bind(space_a)
    .bind(alice_mem)
    .bind(alice)
    .bind(vec![1u8; 32])
    .bind(vec![2u8; 32])
    .execute(&mut *tx_a)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO invites (space_id, token_sha256, role, created_by, key_epoch, label_ct, expires_at) VALUES ($1, $2, 'member', $3, 1, $4, now() + interval '1 day')",
    )
    .bind(space_a)
    .bind(&token_sha)
    .bind(alice_mem)
    .bind(vec![7u8; 32])
    .execute(&mut *tx_a)
    .await
    .unwrap();
    tx_a.commit().await.unwrap();

    // Bob claims -> pending_approval
    let mut tx_b = app_pool.begin().await.unwrap();
    sqlx::query("SELECT set_config('app.current_user_id', $1, true)")
        .bind(bob.to_string())
        .execute(&mut *tx_b)
        .await
        .unwrap();
    let claimed: Option<(Uuid, Uuid)> =
        sqlx::query_as("SELECT space_id, membership_id FROM syz_claim_invite($1, $2)")
            .bind(&token_sha)
            .bind(bob)
            .fetch_optional(&mut *tx_b)
            .await
            .unwrap();
    assert_eq!(claimed.map(|c| c.0), Some(space_a));

    // Pending Bob still cannot read Space A's row!
    let visible_spaces: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM spaces WHERE id = $1")
        .bind(space_a)
        .fetch_one(&mut *tx_b)
        .await
        .unwrap();
    assert_eq!(
        visible_spaces, 0,
        "Pending member must not read space payload before approval"
    );
    tx_b.commit().await.unwrap();

    // Carol cannot reuse the same one-time invite
    let mut tx_c = app_pool.begin().await.unwrap();
    sqlx::query("SELECT set_config('app.current_user_id', $1, true)")
        .bind(carol.to_string())
        .execute(&mut *tx_c)
        .await
        .unwrap();
    let reuse: Option<(Uuid,)> = sqlx::query_as("SELECT space_id FROM syz_claim_invite($1, $2)")
        .bind(&token_sha)
        .bind(carol)
        .fetch_optional(&mut *tx_c)
        .await
        .unwrap();
    assert!(reuse.is_none());
    tx_c.rollback().await.unwrap();
}
