//! HTTP-level regression tests for the security audit findings (M16).
//!
//! Each test drives the real router (`build_router`) with `tower::ServiceExt::oneshot`
//! against Postgres with FORCE RLS, using the non-superuser `syz_app` role exactly as
//! production does. Fixtures are inserted with the owner role (bypasses RLS).
//!
//! Requires DATABASE_URL (syz_app) and SYZ_MIGRATION_DATABASE_URL (owner); tests are
//! skipped when either is missing.

use std::sync::Arc;

use axum::{
    body::Body,
    http::{header, HeaderMap, Method, Request, StatusCode},
    Router,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;
use webauthn_rs::WebauthnBuilder;

use syz_server::{build_router, config::Config, db::AppState, middleware::rate_limit::RateLimiter};

struct Ctx {
    app: Router,
    admin: PgPool,
    app_pool: PgPool,
}

fn test_config(app_url: String) -> Config {
    Config {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        database_url: app_url,
        migration_database_url: None,
        rp_id: "localhost".to_string(),
        rp_origin: url::Url::parse("http://localhost:8080").unwrap(),
        rp_name: "Syz test".to_string(),
        cookie_secure: false,
        session_ttl_hours: 1,
        allowed_origins: vec![],
        trust_proxy: false,
        auth_rate_per_ip: 1000,
        auth_rate_global: 10_000,
    }
}

async fn ctx_with_limits(per_ip: u32, global: u32) -> Option<Ctx> {
    let app_url = std::env::var("DATABASE_URL").ok()?;
    let mig_url = std::env::var("SYZ_MIGRATION_DATABASE_URL").ok()?;
    let admin = PgPool::connect(&mig_url).await.ok()?;
    sqlx::migrate!("./migrations").run(&admin).await.unwrap();
    let app_pool = PgPool::connect(&app_url).await.ok()?;
    let config = test_config(app_url);
    let webauthn = WebauthnBuilder::new(&config.rp_id, &config.rp_origin)
        .unwrap()
        .rp_name(&config.rp_name)
        .build()
        .unwrap();
    let state = AppState {
        pool: app_pool.clone(),
        webauthn: Arc::new(webauthn),
        config: Arc::new(config),
        rate_limiter: Arc::new(RateLimiter::new(per_ip, global)),
    };
    Some(Ctx {
        app: build_router(state),
        admin,
        app_pool,
    })
}

async fn ctx() -> Option<Ctx> {
    ctx_with_limits(1000, 10_000).await
}

macro_rules! ctx_or_skip {
    ($e:expr) => {
        match $e {
            Some(c) => c,
            None => {
                eprintln!("Skipping HTTP test: DATABASE_URL / SYZ_MIGRATION_DATABASE_URL not set");
                return;
            }
        }
    };
}

fn ct() -> String {
    B64.encode([7u8; 48])
}

// ---------------------------------------------------------------- fixtures

/// A user with a live session; returns (user_id, cookie header value).
async fn user_with_session(admin: &PgPool) -> (Uuid, String) {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, webauthn_user_handle, identity_enc_pub, identity_sig_pub, key_backup_recovery) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(id)
    .bind(id.as_bytes().as_slice())
    .bind(vec![1u8; 65])
    .bind(vec![2u8; 65])
    .bind(vec![3u8; 64])
    .execute(admin)
    .await
    .unwrap();
    let token = format!("tok-{}", Uuid::new_v4());
    let sha = Sha256::digest(token.as_bytes()).to_vec();
    sqlx::query(
        "INSERT INTO sessions (token_sha256, user_id, expires_at) VALUES ($1, $2, now() + interval '1 hour')",
    )
    .bind(sha)
    .bind(id)
    .execute(admin)
    .await
    .unwrap();
    (id, format!("syz_session={token}"))
}

async fn space(admin: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO spaces (id, payload_ct) VALUES ($1, $2)")
        .bind(id)
        .bind(vec![9u8; 32])
        .execute(admin)
        .await
        .unwrap();
    id
}

async fn member(admin: &PgPool, space: Uuid, user: Uuid, role: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO space_memberships (id, space_id, user_id, role, status, key_epoch) VALUES ($1, $2, $3, $4::member_role, 'active', 1)",
    )
    .bind(id)
    .bind(space)
    .bind(user)
    .bind(role)
    .execute(admin)
    .await
    .unwrap();
    id
}

async fn circle(admin: &PgPool, space: Uuid, restricted: bool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO circles (id, space_id, kind, is_restricted, payload_ct) VALUES ($1, $2, 'project_crew', $3, $4)",
    )
    .bind(id)
    .bind(space)
    .bind(restricted)
    .bind(vec![9u8; 32])
    .execute(admin)
    .await
    .unwrap();
    id
}

async fn join_circle(admin: &PgPool, space: Uuid, circle: Uuid, membership: Uuid) {
    sqlx::query(
        "INSERT INTO circle_memberships (space_id, circle_id, membership_id) VALUES ($1, $2, $3)",
    )
    .bind(space)
    .bind(circle)
    .bind(membership)
    .execute(admin)
    .await
    .unwrap();
}

async fn goal(
    admin: &PgPool,
    space: Uuid,
    visibility: &str,
    circle: Option<Uuid>,
    created_by: Uuid,
) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO goals (id, space_id, circle_id, visibility, status, key_epoch, payload_ct, created_by) VALUES ($1, $2, $3, $4::visibility_tier, 'draft', 1, $5, $6)",
    )
    .bind(id)
    .bind(space)
    .bind(circle)
    .bind(visibility)
    .bind(vec![4u8; 32])
    .bind(created_by)
    .execute(admin)
    .await
    .unwrap();
    id
}

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    body: Option<Value>,
    extra: &[(&str, &str)],
) -> (StatusCode, HeaderMap, Value) {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    for (k, v) in extra {
        b = b.header(*k, *v);
    }
    let req = match body {
        Some(v) => b
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(v.to_string()))
            .unwrap(),
        None => b.body(Body::empty()).unwrap(),
    };
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = axum::body::to_bytes(res.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, headers, json)
}

// ---------------------------------------------------------------- M2 / M5 / L1 / H8

#[tokio::test]
async fn m2_cross_site_writes_are_rejected() {
    let c = ctx_or_skip!(ctx().await);
    let (alice, cookie) = user_with_session(&c.admin).await;
    let s = space(&c.admin).await;
    member(&c.admin, s, alice, "steward").await;
    let uri = format!("/api/v1/spaces/{s}/goals");
    let body = json!({ "goal_id": Uuid::new_v4(), "key_epoch": 1, "payload_ct_b64": ct() });

    let (st, _, _) = send(
        &c.app,
        Method::POST,
        &uri,
        Some(&cookie),
        Some(body.clone()),
        &[("sec-fetch-site", "cross-site")],
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "Sec-Fetch-Site: cross-site");

    let (st, _, _) = send(
        &c.app,
        Method::POST,
        &uri,
        Some(&cookie),
        Some(body.clone()),
        &[("origin", "https://evil.example")],
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "foreign Origin");

    let (st, _, _) = send(
        &c.app,
        Method::POST,
        &uri,
        Some(&cookie),
        Some(body),
        &[
            ("sec-fetch-site", "same-origin"),
            ("origin", "http://localhost:8080"),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "same-origin write succeeds");

    // Reads are never blocked.
    let (st, _, _) = send(
        &c.app,
        Method::GET,
        &uri,
        Some(&cookie),
        None,
        &[("sec-fetch-site", "cross-site")],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn m5_api_headers_and_unknown_routes() {
    let c = ctx_or_skip!(ctx().await);
    let (st, h, _) = send(&c.app, Method::GET, "/api/v1/health", None, None, &[]).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(h.get(header::CACHE_CONTROL).unwrap(), "no-store");
    assert_eq!(h.get("x-robots-tag").unwrap(), "noindex, nofollow");
    assert_eq!(
        h.get("cross-origin-resource-policy").unwrap(),
        "same-origin"
    );
    assert!(h
        .get("permissions-policy")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("camera=()"));

    let (st, _, body) = send(
        &c.app,
        Method::GET,
        "/api/v1/does-not-exist",
        None,
        None,
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert_eq!(body["error"]["code"], "NOT_FOUND");

    let (st, _, _) = send(
        &c.app,
        Method::GET,
        "/assets/missing-0000.js",
        None,
        None,
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn l1_logout_with_expired_session_clears_cookie() {
    let c = ctx_or_skip!(ctx().await);
    let (st, h, _) = send(
        &c.app,
        Method::POST,
        "/api/v1/auth/logout",
        Some("syz_session=not-a-live-token"),
        None,
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let cookies: Vec<String> = h
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect();
    assert!(
        cookies
            .iter()
            .any(|c| c.starts_with("syz_session=") && c.contains("Max-Age=0")),
        "{cookies:?}"
    );
}

#[tokio::test]
async fn h8_unauthenticated_auth_endpoints_are_rate_limited() {
    let c = ctx_or_skip!(ctx_with_limits(2, 100).await);
    for _ in 0..2 {
        let (st, _, _) = send(
            &c.app,
            Method::POST,
            "/api/v1/auth/login/start",
            None,
            None,
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }
    let (st, h, body) = send(
        &c.app,
        Method::POST,
        "/api/v1/auth/login/start",
        None,
        None,
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(h.get(header::RETRY_AFTER).unwrap(), "60");
    assert_eq!(body["error"]["code"], "RATE_LIMITED");
}

#[tokio::test]
async fn m4_backup_update_requires_recent_passkey_session() {
    let c = ctx_or_skip!(ctx().await);
    let (alice, cookie) = user_with_session(&c.admin).await;
    let backup = json!({ "key_backup_passphrase_b64": B64.encode([5u8; 200]) });

    let (st, _, _) = send(
        &c.app,
        Method::POST,
        "/api/v1/auth/keys/backup",
        Some(&cookie),
        Some(backup.clone()),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "fresh session may update");

    let (st, _, _) = send(
        &c.app,
        Method::POST,
        "/api/v1/auth/keys/backup",
        Some(&cookie),
        Some(json!({ "key_backup_passphrase_b64": B64.encode(vec![5u8; 64 * 1024]) })),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "oversized backup rejected");

    sqlx::query("UPDATE sessions SET created_at = now() - interval '1 hour' WHERE user_id = $1")
        .bind(alice)
        .execute(&c.admin)
        .await
        .unwrap();
    let (st, _, _) = send(
        &c.app,
        Method::POST,
        "/api/v1/auth/keys/backup",
        Some(&cookie),
        Some(backup),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "stale session needs step-up");
}

// ---------------------------------------------------------------- C1 / C5 / C7 / C8 / H4 / M3

struct Space {
    id: Uuid,
    alice_cookie: String,
    alice_mem: Uuid,
    bob_cookie: String,
    bob_mem: Uuid,
    restricted_circle: Uuid,
}

/// Alice: steward and member of a restricted circle. Bob: plain member, not in it.
async fn two_member_space(c: &Ctx) -> Space {
    let (alice, alice_cookie) = user_with_session(&c.admin).await;
    let (bob, bob_cookie) = user_with_session(&c.admin).await;
    let id = space(&c.admin).await;
    let alice_mem = member(&c.admin, id, alice, "steward").await;
    let bob_mem = member(&c.admin, id, bob, "member").await;
    let restricted_circle = circle(&c.admin, id, true).await;
    join_circle(&c.admin, id, restricted_circle, alice_mem).await;
    Space {
        id,
        alice_cookie,
        alice_mem,
        bob_cookie,
        bob_mem,
        restricted_circle,
    }
}

#[tokio::test]
async fn c1_activity_of_restricted_goal_is_hidden_from_outsiders() {
    let c = ctx_or_skip!(ctx().await);
    let s = two_member_space(&c).await;
    let goal_id = Uuid::new_v4();
    let (st, _, _) = send(
        &c.app,
        Method::POST,
        &format!("/api/v1/spaces/{}/goals", s.id),
        Some(&s.alice_cookie),
        Some(json!({
            "goal_id": goal_id,
            "circle_id": s.restricted_circle,
            "visibility": "restricted",
            "key_epoch": 1,
            "payload_ct_b64": ct(),
        })),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let mentions = |events: &Value| {
        events.as_array().unwrap().iter().any(|e| {
            e["entity_id"] == json!(goal_id)
                || e["meta_json"].to_string().contains(&goal_id.to_string())
        })
    };
    let (_, _, alice_view) = send(
        &c.app,
        Method::GET,
        &format!("/api/v1/spaces/{}/activity", s.id),
        Some(&s.alice_cookie),
        None,
        &[],
    )
    .await;
    assert!(mentions(&alice_view), "circle member sees the event");
    let (_, _, bob_view) = send(
        &c.app,
        Method::GET,
        &format!("/api/v1/spaces/{}/activity", s.id),
        Some(&s.bob_cookie),
        None,
        &[],
    )
    .await;
    assert!(
        !mentions(&bob_view),
        "outsider must not learn the restricted goal id"
    );
}

async fn raise_objection(c: &Ctx, s: &Space, cookie: &str, target: Uuid) -> (StatusCode, Uuid) {
    let oid = Uuid::new_v4();
    let (st, _, _) = send(
        &c.app,
        Method::POST,
        &format!("/api/v1/spaces/{}/objections", s.id),
        Some(cookie),
        Some(json!({
            "objection_id": oid,
            "target_type": "goal",
            "target_id": target,
            "severity": "concern",
            "key_epoch": 1,
            "payload_ct_b64": ct(),
        })),
        &[],
    )
    .await;
    (st, oid)
}

#[tokio::test]
async fn c7_objection_on_invisible_target_is_not_found() {
    let c = ctx_or_skip!(ctx().await);
    let s = two_member_space(&c).await;
    let hidden = goal(
        &c.admin,
        s.id,
        "restricted",
        Some(s.restricted_circle),
        s.alice_mem,
    )
    .await;
    let (st, oid) = raise_objection(&c, &s, &s.bob_cookie, hidden).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM objections WHERE id = $1")
        .bind(oid)
        .fetch_one(&c.admin)
        .await
        .unwrap();
    assert_eq!(n, 0);
}

#[tokio::test]
async fn c5_h4_members_cannot_delete_or_rewrite_others_objections() {
    let c = ctx_or_skip!(ctx().await);
    let s = two_member_space(&c).await;
    let g = goal(&c.admin, s.id, "space", None, s.alice_mem).await;
    let (st, oid) = raise_objection(&c, &s, &s.alice_cookie, g).await;
    assert_eq!(st, StatusCode::CREATED);
    let uri = format!("/api/v1/spaces/{}/objections/{oid}", s.id);

    let (st, _, _) = send(&c.app, Method::DELETE, &uri, Some(&s.bob_cookie), None, &[]).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "C5: not the author");

    let (st, _, _) = send(
        &c.app,
        Method::PATCH,
        &uri,
        Some(&s.bob_cookie),
        Some(json!({ "key_epoch": 1, "payload_ct_b64": B64.encode([1u8; 48]) })),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "H4: payload is author-only");

    let (st, _, _) = send(
        &c.app,
        Method::PATCH,
        &uri,
        Some(&s.alice_cookie),
        Some(json!({ "status": "overdue" })),
        &[],
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CONFLICT,
        "H4: overdue is derived, never set"
    );

    let (deleted, ct_row): (Option<chrono::DateTime<chrono::Utc>>, Vec<u8>) =
        sqlx::query_as("SELECT deleted_at, payload_ct FROM objections WHERE id = $1")
            .bind(oid)
            .fetch_one(&c.admin)
            .await
            .unwrap();
    assert!(deleted.is_none());
    assert_eq!(ct_row, vec![7u8; 48]);
}

#[tokio::test]
async fn m3_listing_objections_is_read_only() {
    let c = ctx_or_skip!(ctx().await);
    let s = two_member_space(&c).await;
    let g = goal(&c.admin, s.id, "space", None, s.alice_mem).await;
    let oid = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO objections (id, space_id, target_type, target_id, raised_by_membership_id, severity, status, review_due_at, key_epoch, payload_ct) VALUES ($1, $2, 'goal', $3, $4, 'paramount_blocking', 'open', now() - interval '1 hour', 1, $5)",
    )
    .bind(oid)
    .bind(s.id)
    .bind(g)
    .bind(s.alice_mem)
    .bind(vec![7u8; 48])
    .execute(&c.admin)
    .await
    .unwrap();
    let (st, _, list) = send(
        &c.app,
        Method::GET,
        &format!("/api/v1/spaces/{}/objections", s.id),
        Some(&s.bob_cookie),
        None,
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let row = list
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["id"] == json!(oid))
        .expect("objection listed");
    assert_eq!(row["status"], "overdue", "effective status is derived");
    let stored: String = sqlx::query_scalar("SELECT status::text FROM objections WHERE id = $1")
        .bind(oid)
        .fetch_one(&c.admin)
        .await
        .unwrap();
    assert_eq!(stored, "open", "GET must not write");
}

#[tokio::test]
async fn c8_purge_refuses_live_goals_and_non_creators() {
    let c = ctx_or_skip!(ctx().await);
    let s = two_member_space(&c).await;
    let g = goal(&c.admin, s.id, "space", None, s.alice_mem).await;
    let uri = format!("/api/v1/spaces/{}/trash/goal/{g}", s.id);

    let (st, _, _) = send(&c.app, Method::DELETE, &uri, Some(&s.bob_cookie), None, &[]).await;
    assert!(
        st == StatusCode::NOT_FOUND || st == StatusCode::FORBIDDEN,
        "live goal purge by non-creator: {st}"
    );
    let (st, _, _) = send(
        &c.app,
        Method::DELETE,
        &uri,
        Some(&s.alice_cookie),
        None,
        &[],
    )
    .await;
    assert_eq!(
        st,
        StatusCode::NOT_FOUND,
        "live (not trashed) goal cannot be purged"
    );

    sqlx::query("UPDATE goals SET deleted_at = now() WHERE id = $1")
        .bind(g)
        .execute(&c.admin)
        .await
        .unwrap();
    let (st, _, _) = send(&c.app, Method::DELETE, &uri, Some(&s.bob_cookie), None, &[]).await;
    assert!(
        st == StatusCode::NOT_FOUND || st == StatusCode::FORBIDDEN,
        "trashed goal purge by non-creator member: {st}"
    );
    let (st, _, _) = send(
        &c.app,
        Method::DELETE,
        &uri,
        Some(&s.alice_cookie),
        None,
        &[],
    )
    .await;
    assert_eq!(
        st,
        StatusCode::NO_CONTENT,
        "steward/creator purges trashed goal"
    );
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM goals WHERE id = $1")
        .bind(g)
        .fetch_one(&c.admin)
        .await
        .unwrap();
    assert_eq!(n, 0);
}

// ---------------------------------------------------------------- C3 / H5 / L7 / M15 / C6

#[tokio::test]
async fn c3_removing_circle_member_deletes_their_circle_envelopes() {
    let c = ctx_or_skip!(ctx().await);
    let s = two_member_space(&c).await;
    join_circle(&c.admin, s.id, s.restricted_circle, s.bob_mem).await;
    sqlx::query(
        "INSERT INTO key_envelopes (space_id, scope_type, scope_id, key_epoch, recipient_membership_id, wrapped_key, wrapped_by_membership_id, signature) VALUES ($1, 'circle', $2, 1, $3, $4, $5, $6)",
    )
    .bind(s.id)
    .bind(s.restricted_circle)
    .bind(s.bob_mem)
    .bind(vec![1u8; 120])
    .bind(s.alice_mem)
    .bind(vec![2u8; 64])
    .execute(&c.admin)
    .await
    .unwrap();

    let (st, _, _) = send(
        &c.app,
        Method::DELETE,
        &format!(
            "/api/v1/spaces/{}/circles/{}/members/{}",
            s.id, s.restricted_circle, s.bob_mem
        ),
        Some(&s.alice_cookie),
        None,
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let n: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM key_envelopes WHERE recipient_membership_id = $1 AND scope_type = 'circle'",
    )
    .bind(s.bob_mem)
    .fetch_one(&c.admin)
    .await
    .unwrap();
    assert_eq!(
        n, 0,
        "envelopes really deleted (PG16 RLS used to make this a no-op)"
    );
    // M-6: Bob held this circle's key, so the circle now needs a rotation.
    let flagged: bool =
        sqlx::query_scalar("SELECT rotation_required_since IS NOT NULL FROM circles WHERE id = $1")
            .bind(s.restricted_circle)
            .fetch_one(&c.admin)
            .await
            .unwrap();
    assert!(flagged, "circle flagged for rotation");
}

#[tokio::test]
async fn h5_steward_invites_need_quorum_once_two_stewards_exist() {
    let c = ctx_or_skip!(ctx().await);
    let s = two_member_space(&c).await;
    let (carol, _) = user_with_session(&c.admin).await;
    member(&c.admin, s.id, carol, "steward").await;
    let (st, _, body) = send(
        &c.app,
        Method::POST,
        &format!("/api/v1/spaces/{}/invites", s.id),
        Some(&s.alice_cookie),
        Some(json!({
            "invite_id": Uuid::new_v4(),
            "role": "steward",
            "key_epoch": 1,
            "label_ct_b64": ct(),
        })),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
}

#[tokio::test]
async fn l7_deleting_missing_rows_is_404() {
    let c = ctx_or_skip!(ctx().await);
    let s = two_member_space(&c).await;
    let (st, _, _) = send(
        &c.app,
        Method::DELETE,
        &format!("/api/v1/spaces/{}/edges/{}", s.id, Uuid::new_v4()),
        Some(&s.alice_cookie),
        None,
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn m15_cannot_commit_to_dropped_method() {
    let c = ctx_or_skip!(ctx().await);
    let s = two_member_space(&c).await;
    let g = goal(&c.admin, s.id, "space", None, s.alice_mem).await;
    let m = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO methods (id, space_id, goal_id, status, key_epoch, payload_ct) VALUES ($1, $2, $3, 'dropped', 1, $4)",
    )
    .bind(m)
    .bind(s.id)
    .bind(g)
    .bind(vec![4u8; 32])
    .execute(&c.admin)
    .await
    .unwrap();
    let (st, _, body) = send(
        &c.app,
        Method::PUT,
        &format!("/api/v1/spaces/{}/methods/{m}/contribution", s.id),
        Some(&s.bob_cookie),
        Some(json!({ "status": "committed" })),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(body["error"]["code"], "METHOD_NOT_OPEN");
}

#[tokio::test]
async fn c6_clone_batch_rejects_references_outside_batch_and_visibility() {
    let c = ctx_or_skip!(ctx().await);
    let s = two_member_space(&c).await;
    // A local resource of a restricted goal Bob cannot see.
    let hidden_goal = goal(
        &c.admin,
        s.id,
        "restricted",
        Some(s.restricted_circle),
        s.alice_mem,
    )
    .await;
    let hidden_res = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO resources (id, space_id, scope_goal_id, is_shared, payload_scope, payload_scope_id, kind, status, key_epoch, payload_ct) VALUES ($1, $2, $3, false, 'circle', $4, 'reusable_tool', 'available', 1, $5)",
    )
    .bind(hidden_res)
    .bind(s.id)
    .bind(hidden_goal)
    .bind(s.restricted_circle)
    .bind(vec![4u8; 32])
    .execute(&c.admin)
    .await
    .unwrap();

    let g_new = Uuid::new_v4();
    let m_new = Uuid::new_v4();
    let batch = |resource: Uuid| {
        json!({
            "goals": [{
                "id": g_new, "circle_id": null, "visibility": "space",
                "requested_status": "draft", "urgency": "normal",
                "key_epoch": 1, "payload_ct_b64": ct()
            }],
            "methods": [{
                "id": m_new, "goal_id": g_new, "status": "active_required",
                "no_resource_needed": false, "estimated_minutes": null,
                "capacity_min": 1, "capacity_max": null, "sort_order": 0,
                "key_epoch": 1, "payload_ct_b64": ct()
            }],
            "method_resource_links": [{
                "method_id": m_new, "resource_id": resource, "role": "uses", "is_required": true
            }]
        })
    };
    let uri = format!("/api/v1/spaces/{}/goals/clone-batch", s.id);
    let (st_hidden, _, _) = send(
        &c.app,
        Method::POST,
        &uri,
        Some(&s.bob_cookie),
        Some(batch(hidden_res)),
        &[],
    )
    .await;
    let (st_missing, _, _) = send(
        &c.app,
        Method::POST,
        &uri,
        Some(&s.bob_cookie),
        Some(batch(Uuid::new_v4())),
        &[],
    )
    .await;
    assert_eq!(st_hidden, StatusCode::NOT_FOUND);
    assert_eq!(st_missing, st_hidden, "no existence oracle");
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM goals WHERE id = $1")
        .bind(g_new)
        .fetch_one(&c.admin)
        .await
        .unwrap();
    assert_eq!(n, 0, "nothing written");
}

// ---------------------------------------------------------------- M1 / L8 (database layer)

async fn as_user(
    pool: &PgPool,
    user: Uuid,
    space: Uuid,
) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut tx = pool.begin().await.unwrap();
    sqlx::query(
        "SELECT set_config('app.current_user_id', $1, true), set_config('app.current_space_id', $2, true)",
    )
    .bind(user.to_string())
    .bind(space.to_string())
    .execute(&mut *tx)
    .await
    .unwrap();
    tx
}

#[tokio::test]
async fn m1_members_cannot_self_promote_and_observers_cannot_write() {
    let c = ctx_or_skip!(ctx().await);
    let (bob, _) = user_with_session(&c.admin).await;
    let (olga, _) = user_with_session(&c.admin).await;
    let s = space(&c.admin).await;
    let bob_mem = member(&c.admin, s, bob, "member").await;
    let olga_mem = member(&c.admin, s, olga, "observer").await;

    let mut tx = as_user(&c.app_pool, bob, s).await;
    let err = sqlx::query("UPDATE space_memberships SET role = 'steward' WHERE id = $1")
        .bind(bob_mem)
        .execute(&mut *tx)
        .await
        .expect_err("self-promotion must fail");
    assert_eq!(
        err.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("42501")
    );
    tx.rollback().await.unwrap();

    // Allowed self-update still works.
    let mut tx = as_user(&c.app_pool, bob, s).await;
    sqlx::query("UPDATE space_memberships SET alias_ct = $1 WHERE id = $2")
        .bind(vec![1u8; 16])
        .bind(bob_mem)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.rollback().await.unwrap();

    let mut tx = as_user(&c.app_pool, olga, s).await;
    let res = sqlx::query(
        "INSERT INTO goals (space_id, visibility, status, key_epoch, payload_ct, created_by) VALUES ($1, 'space', 'draft', 1, $2, $3)",
    )
    .bind(s)
    .bind(vec![1u8; 16])
    .bind(olga_mem)
    .execute(&mut *tx)
    .await;
    assert!(res.is_err(), "observer insert must be rejected by RLS");
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn l8_revoked_member_can_claim_a_fresh_invite() {
    let c = ctx_or_skip!(ctx().await);
    let (alice, _) = user_with_session(&c.admin).await;
    let (bob, _) = user_with_session(&c.admin).await;
    let s = space(&c.admin).await;
    let alice_mem = member(&c.admin, s, alice, "steward").await;
    let bob_mem = member(&c.admin, s, bob, "member").await;
    sqlx::query("UPDATE space_memberships SET status = 'revoked' WHERE id = $1")
        .bind(bob_mem)
        .execute(&c.admin)
        .await
        .unwrap();
    // Unique per run so the test can be re-run against the same database.
    let token_sha = Sha256::digest(format!("fresh-invite-{}", Uuid::new_v4()).as_bytes()).to_vec();
    sqlx::query(
        "INSERT INTO invites (space_id, token_sha256, role, created_by, expires_at, key_epoch, label_ct) VALUES ($1, $2, 'member', $3, now() + interval '1 day', 1, $4)",
    )
    .bind(s)
    .bind(&token_sha)
    .bind(alice_mem)
    .bind(vec![1u8; 16])
    .execute(&c.admin)
    .await
    .unwrap();

    let mut tx = c.app_pool.begin().await.unwrap();
    sqlx::query("SELECT set_config('app.current_user_id', $1, true)")
        .bind(bob.to_string())
        .execute(&mut *tx)
        .await
        .unwrap();
    let (mid, status): (Uuid, String) =
        sqlx::query_as("SELECT membership_id, status::text FROM syz_claim_invite($1, $2)")
            .bind(&token_sha)
            .bind(bob)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(mid, bob_mem, "the old row is reused");
    assert_eq!(status, "pending_approval");
}

// ---------------------------------------------------------------- H2 / C2 / H3 / L5 / H6 / H14 / M13 / C4

fn envelope(scope_type: &str, scope_id: Uuid, epoch: i32, recipient: Uuid) -> Value {
    json!({
        "scope_type": scope_type,
        "scope_id": scope_id,
        "key_epoch": epoch,
        "cipher_suite": "v1-p256-aes256gcm-hkdf",
        "recipient_membership_id": recipient,
        "wrapped_key_b64": B64.encode([3u8; 120]),
        "signature_b64": B64.encode([4u8; 64]),
    })
}

#[tokio::test]
async fn h2_rotation_must_cover_exactly_the_active_members() {
    let c = ctx_or_skip!(ctx().await);
    let s = two_member_space(&c).await;
    let uri = format!("/api/v1/spaces/{}/keys/rotate", s.id);
    // Omits Bob.
    let (st, _, body) = send(
        &c.app,
        Method::POST,
        &uri,
        Some(&s.alice_cookie),
        Some(json!({
            "scope_type": "space", "scope_id": s.id, "expected_current_epoch": 1,
            "envelopes": [envelope("space", s.id, 2, s.alice_mem)],
        })),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    // Duplicate recipient.
    let (st, _, _) = send(
        &c.app,
        Method::POST,
        &uri,
        Some(&s.alice_cookie),
        Some(json!({
            "scope_type": "space", "scope_id": s.id, "expected_current_epoch": 1,
            "envelopes": [
                envelope("space", s.id, 2, s.alice_mem),
                envelope("space", s.id, 2, s.alice_mem),
                envelope("space", s.id, 2, s.bob_mem),
            ],
        })),
        &[],
    )
    .await;
    assert!(st.is_client_error(), "duplicate recipient: {st}");
    // Complete set succeeds and rotates the stub salt (M11).
    let salt_before: Vec<u8> = sqlx::query_scalar("SELECT stub_salt FROM spaces WHERE id = $1")
        .bind(s.id)
        .fetch_one(&c.admin)
        .await
        .unwrap();
    let (st, _, body) = send(
        &c.app,
        Method::POST,
        &uri,
        Some(&s.alice_cookie),
        Some(json!({
            "scope_type": "space", "scope_id": s.id, "expected_current_epoch": 1,
            "envelopes": [
                envelope("space", s.id, 2, s.alice_mem),
                envelope("space", s.id, 2, s.bob_mem),
            ],
        })),
        &[],
    )
    .await;
    assert!(st.is_success(), "{st} {body}");
    let salt_after: Vec<u8> = sqlx::query_scalar("SELECT stub_salt FROM spaces WHERE id = $1")
        .bind(s.id)
        .fetch_one(&c.admin)
        .await
        .unwrap();
    assert_ne!(salt_before, salt_after);
}

#[tokio::test]
async fn c2_foreign_circle_ids_are_rejected() {
    let c = ctx_or_skip!(ctx().await);
    let s = two_member_space(&c).await;
    let other_space = space(&c.admin).await;
    let foreign_circle = circle(&c.admin, other_space, false).await;
    let (st, _, _) = send(
        &c.app,
        Method::POST,
        &format!("/api/v1/spaces/{}/invites", s.id),
        Some(&s.alice_cookie),
        Some(json!({
            "invite_id": Uuid::new_v4(), "role": "member",
            "target_circle_ids": [foreign_circle],
            "key_epoch": 1, "label_ct_b64": ct(),
        })),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    // A restricted circle Bob is not in is equally invisible to him as a goal scope.
    let (st, _, _) = send(
        &c.app,
        Method::POST,
        &format!("/api/v1/spaces/{}/goals", s.id),
        Some(&s.bob_cookie),
        Some(json!({
            "goal_id": Uuid::new_v4(), "circle_id": foreign_circle, "visibility": "space",
            "key_epoch": 1, "payload_ct_b64": ct(),
        })),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn h3_l5_sharing_drops_restricted_scope_goal_and_404s_when_missing() {
    let c = ctx_or_skip!(ctx().await);
    let s = two_member_space(&c).await;
    let hidden_goal = goal(
        &c.admin,
        s.id,
        "restricted",
        Some(s.restricted_circle),
        s.alice_mem,
    )
    .await;
    let r = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO resources (id, space_id, scope_goal_id, is_shared, payload_scope, payload_scope_id, kind, status, produced_by_goal_id, key_epoch, payload_ct) VALUES ($1, $2, $3, false, 'circle', $4, 'artifact', 'available', $3, 1, $5)",
    )
    .bind(r)
    .bind(s.id)
    .bind(hidden_goal)
    .bind(s.restricted_circle)
    .bind(vec![4u8; 32])
    .execute(&c.admin)
    .await
    .unwrap();

    let (st, _, _) = send(
        &c.app,
        Method::POST,
        &format!("/api/v1/spaces/{}/resources/{}/share", s.id, Uuid::new_v4()),
        Some(&s.alice_cookie),
        Some(json!({ "expected_version": 1, "key_epoch": 1, "payload_ct_b64": ct() })),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "L5");

    let (st, _, body) = send(
        &c.app,
        Method::POST,
        &format!("/api/v1/spaces/{}/resources/{r}/share", s.id),
        Some(&s.alice_cookie),
        Some(json!({ "expected_version": 1, "key_epoch": 1, "payload_ct_b64": ct() })),
        &[],
    )
    .await;
    assert!(st.is_success(), "{st} {body}");
    let scope: Option<Uuid> =
        sqlx::query_scalar("SELECT scope_goal_id FROM resources WHERE id = $1")
            .bind(r)
            .fetch_one(&c.admin)
            .await
            .unwrap();
    assert_eq!(
        scope, None,
        "shared resource no longer points at the restricted goal"
    );

    let (_, _, list) = send(
        &c.app,
        Method::GET,
        &format!("/api/v1/spaces/{}/resources", s.id),
        Some(&s.bob_cookie),
        None,
        &[],
    )
    .await;
    let text = list.to_string();
    assert!(
        text.contains(&r.to_string()),
        "Bob sees the shared resource"
    );
    assert!(
        !text.contains(&hidden_goal.to_string()),
        "but not the restricted producer id"
    );
}

#[tokio::test]
async fn h14_lifecycle_cannot_bypass_publish_or_objections() {
    let c = ctx_or_skip!(ctx().await);
    let s = two_member_space(&c).await;
    let g = goal(&c.admin, s.id, "space", None, s.alice_mem).await;
    let uri = format!("/api/v1/spaces/{}/goals/{g}/status", s.id);
    let go = |status: &'static str| {
        let uri = uri.clone();
        let cookie = s.alice_cookie.clone();
        let app = c.app.clone();
        async move {
            send(
                &app,
                Method::POST,
                &uri,
                Some(&cookie),
                Some(json!({ "status": status })),
                &[],
            )
            .await
            .0
        }
    };
    assert!(go("archived").await.is_success());
    assert_eq!(
        go("active").await,
        StatusCode::CONFLICT,
        "Archived -> Active still needs a method"
    );

    sqlx::query("UPDATE goals SET status = 'active' WHERE id = $1")
        .bind(g)
        .execute(&c.admin)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO methods (space_id, goal_id, status, no_resource_needed, key_epoch, payload_ct) VALUES ($1, $2, 'active_required', true, 1, $3)",
    )
    .bind(s.id)
    .bind(g)
    .bind(vec![4u8; 32])
    .execute(&c.admin)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO objections (space_id, target_type, target_id, raised_by_membership_id, severity, status, review_due_at, key_epoch, payload_ct) VALUES ($1, 'goal', $2, $3, 'paramount_blocking', 'open', now() + interval '2 days', 1, $4)",
    )
    .bind(s.id)
    .bind(g)
    .bind(s.bob_mem)
    .bind(vec![7u8; 48])
    .execute(&c.admin)
    .await
    .unwrap();
    // Re-derive readiness through a write path.
    let _ = go("paused").await;
    let _ = go("active").await;
    assert_eq!(
        go("completed").await,
        StatusCode::CONFLICT,
        "blocked by a paramount objection"
    );
}

#[tokio::test]
async fn h6_m13_trash_restore_checks_parents_and_lists_payload_scope() {
    let c = ctx_or_skip!(ctx().await);
    let s = two_member_space(&c).await;
    let g = goal(&c.admin, s.id, "space", None, s.alice_mem).await;
    let m = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO methods (id, space_id, goal_id, status, key_epoch, payload_ct, deleted_at) VALUES ($1, $2, $3, 'active_required', 1, $4, now())",
    )
    .bind(m)
    .bind(s.id)
    .bind(g)
    .bind(vec![4u8; 32])
    .execute(&c.admin)
    .await
    .unwrap();
    sqlx::query("UPDATE goals SET deleted_at = now() WHERE id = $1")
        .bind(g)
        .execute(&c.admin)
        .await
        .unwrap();

    let (st, _, _) = send(
        &c.app,
        Method::POST,
        &format!("/api/v1/spaces/{}/trash/method/{m}/restore", s.id),
        Some(&s.alice_cookie),
        None,
        &[],
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CONFLICT,
        "method of a trashed goal cannot be restored alone"
    );

    let (st, _, list) = send(
        &c.app,
        Method::GET,
        &format!("/api/v1/spaces/{}/trash", s.id),
        Some(&s.alice_cookie),
        None,
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(list.to_string().contains("payload_scope"), "{list}");
}

#[tokio::test]
async fn c4_envelopes_from_revoked_signers_stay_listable() {
    let c = ctx_or_skip!(ctx().await);
    let s = two_member_space(&c).await;
    sqlx::query(
        "INSERT INTO key_envelopes (space_id, scope_type, scope_id, key_epoch, recipient_membership_id, wrapped_key, wrapped_by_membership_id, signature) VALUES ($1, 'space', $1, 1, $2, $3, $4, $5)",
    )
    .bind(s.id)
    .bind(s.bob_mem)
    .bind(vec![1u8; 120])
    .bind(s.alice_mem)
    .bind(vec![2u8; 64])
    .execute(&c.admin)
    .await
    .unwrap();
    // The signer leaves (stewards' own rows become invisible to members once revoked).
    sqlx::query("UPDATE space_memberships SET status = 'revoked', role = 'member' WHERE id = $1")
        .bind(s.alice_mem)
        .execute(&c.admin)
        .await
        .unwrap();
    let (st, _, list) = send(
        &c.app,
        Method::GET,
        &format!("/api/v1/spaces/{}/keys/envelopes", s.id),
        Some(&s.bob_cookie),
        None,
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let arr = list.as_array().unwrap();
    assert_eq!(arr.len(), 1, "{list}");
    assert_eq!(arr[0]["wrapped_by_status"], "revoked");
}

#[tokio::test]
async fn m14_visibility_change_must_reencrypt_trashed_children_and_check_version() {
    let c = ctx_or_skip!(ctx().await);
    let s = two_member_space(&c).await;
    let g = goal(&c.admin, s.id, "space", None, s.alice_mem).await;
    let live = Uuid::new_v4();
    let trashed = Uuid::new_v4();
    for (id, deleted) in [(live, false), (trashed, true)] {
        sqlx::query(
            "INSERT INTO methods (id, space_id, goal_id, status, key_epoch, payload_ct, deleted_at) VALUES ($1, $2, $3, 'active_required', 1, $4, CASE WHEN $5 THEN now() END)",
        )
        .bind(id)
        .bind(s.id)
        .bind(g)
        .bind(vec![4u8; 32])
        .bind(deleted)
        .execute(&c.admin)
        .await
        .unwrap();
    }
    let uri = format!("/api/v1/spaces/{}/goals/{g}/visibility", s.id);
    let body = |methods: Vec<Uuid>, version: i32| {
        json!({
            "visibility": "restricted", "circle_id": s.restricted_circle, "key_epoch": 1,
            "goal_payload_ct_b64": ct(),
            "methods": methods.iter().map(|id| json!({ "id": id, "payload_ct_b64": ct() })).collect::<Vec<_>>(),
            "local_resources": [], "expected_version": version,
        })
    };
    let (st, _, b) = send(
        &c.app,
        Method::POST,
        &uri,
        Some(&s.alice_cookie),
        Some(body(vec![live], 1)),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(
        b["error"]["code"], "REENCRYPT_INCOMPLETE",
        "trashed method left behind"
    );
    let (st, _, b) = send(
        &c.app,
        Method::POST,
        &uri,
        Some(&s.alice_cookie),
        Some(body(vec![live, trashed], 99)),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(b["error"]["code"], "VERSION_CONFLICT");
    let (st, _, b) = send(
        &c.app,
        Method::POST,
        &uri,
        Some(&s.alice_cookie),
        Some(body(vec![live, trashed], 1)),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{b}");
    let epochs_ok: bool =
        sqlx::query_scalar("SELECT bool_and(payload_ct = $2) FROM methods WHERE goal_id = $1")
            .bind(g)
            .bind(vec![7u8; 48])
            .fetch_one(&c.admin)
            .await
            .unwrap();
    assert!(epochs_ok, "trashed method re-encrypted too");
}

// ---------------------------------------------------------------- H1 / H7 / H10 / M7

async fn space_envelope(admin: &PgPool, space: Uuid, epoch: i32, recipient: Uuid) {
    sqlx::query(
        "INSERT INTO key_envelopes (space_id, scope_type, scope_id, key_epoch, recipient_membership_id, wrapped_key, wrapped_by_membership_id, signature) VALUES ($1, 'space', $1, $2, $3, $4, $3, $5)",
    )
    .bind(space)
    .bind(epoch)
    .bind(recipient)
    .bind(vec![1u8; 80])
    .bind(vec![2u8; 64])
    .execute(admin)
    .await
    .unwrap();
}

async fn envelope_epochs(admin: &PgPool, space: Uuid, recipient: Uuid) -> Vec<i32> {
    sqlx::query_scalar(
        "SELECT key_epoch FROM key_envelopes WHERE space_id = $1 AND scope_type = 'space' AND recipient_membership_id = $2 ORDER BY key_epoch",
    )
    .bind(space)
    .bind(recipient)
    .fetch_all(admin)
    .await
    .unwrap()
}

#[tokio::test]
async fn h1_prune_keeps_epochs_still_used_by_trashed_rows() {
    let c = ctx_or_skip!(ctx().await);
    let s = two_member_space(&c).await;
    sqlx::query("UPDATE spaces SET current_key_epoch = 2 WHERE id = $1")
        .bind(s.id)
        .execute(&c.admin)
        .await
        .unwrap();
    space_envelope(&c.admin, s.id, 1, s.alice_mem).await;
    space_envelope(&c.admin, s.id, 2, s.alice_mem).await;
    // Every other epoch-1 row moves to epoch 2, except one trashed goal.
    for table in ["space_memberships", "circles"] {
        sqlx::query(&format!(
            "UPDATE {table} SET key_epoch = 2 WHERE space_id = $1"
        ))
        .bind(s.id)
        .execute(&c.admin)
        .await
        .unwrap();
    }
    let trashed = goal(&c.admin, s.id, "space", None, s.alice_mem).await;
    sqlx::query("UPDATE goals SET deleted_at = now() WHERE id = $1")
        .bind(trashed)
        .execute(&c.admin)
        .await
        .unwrap();

    let uri = format!("/api/v1/spaces/{}/keys/reencrypt-space", s.id);
    let body = json!({ "key_epoch": 2, "payload_ct_b64": ct(), "prune_unused_epochs": true });
    let (st, _, _) = send(
        &c.app,
        Method::POST,
        &uri,
        Some(&s.alice_cookie),
        Some(body.clone()),
        &[],
    )
    .await;
    assert!(st.is_success(), "reencrypt failed: {st}");
    assert_eq!(
        envelope_epochs(&c.admin, s.id, s.alice_mem).await,
        vec![1, 2],
        "epoch 1 is still needed to read the trashed goal"
    );

    sqlx::query("DELETE FROM goals WHERE id = $1")
        .bind(trashed)
        .execute(&c.admin)
        .await
        .unwrap();
    let (st, _, _) = send(
        &c.app,
        Method::POST,
        &uri,
        Some(&s.alice_cookie),
        Some(body),
        &[],
    )
    .await;
    assert!(st.is_success());
    assert_eq!(envelope_epochs(&c.admin, s.id, s.alice_mem).await, vec![2]);
}

#[tokio::test]
async fn h7_shredding_goal_with_local_resources_succeeds_and_needs_creator_or_steward() {
    let c = ctx_or_skip!(ctx().await);
    let s = two_member_space(&c).await;
    let g = goal(&c.admin, s.id, "space", None, s.alice_mem).await;
    let r = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO resources (id, space_id, scope_goal_id, is_shared, payload_scope, payload_scope_id, kind, status, key_epoch, payload_ct) VALUES ($1, $2, $3, false, 'space', $2, 'reusable_tool', 'available', 1, $4)",
    )
    .bind(r)
    .bind(s.id)
    .bind(g)
    .bind(vec![4u8; 32])
    .execute(&c.admin)
    .await
    .unwrap();

    let uri = format!("/api/v1/spaces/{}/goals/{g}/shred", s.id);
    let (st, _, _) = send(&c.app, Method::DELETE, &uri, Some(&s.bob_cookie), None, &[]).await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "a plain member who did not create it cannot shred"
    );
    let (st, _, _) = send(
        &c.app,
        Method::DELETE,
        &uri,
        Some(&s.alice_cookie),
        None,
        &[],
    )
    .await;
    assert_eq!(
        st,
        StatusCode::NO_CONTENT,
        "shred with a local resource must not 500"
    );
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM resources WHERE id = $1")
        .bind(r)
        .fetch_one(&c.admin)
        .await
        .unwrap();
    assert_eq!(left, 0, "local resource is removed with its goal");
}

#[tokio::test]
async fn h10_m7_nullable_fields_clear_and_bad_references_are_not_500() {
    let c = ctx_or_skip!(ctx().await);
    let s = two_member_space(&c).await;
    let r = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO resources (id, space_id, is_shared, payload_scope, payload_scope_id, kind, status, custodian_membership_id, key_epoch, payload_ct) VALUES ($1, $2, true, 'space', $2, 'reusable_tool', 'available', $3, 1, $4)",
    )
    .bind(r)
    .bind(s.id)
    .bind(s.bob_mem)
    .bind(vec![4u8; 32])
    .execute(&c.admin)
    .await
    .unwrap();
    let uri = format!("/api/v1/spaces/{}/resources/{r}", s.id);

    // M7/H13: a custodian that is not an active member is a client error, never a 500.
    let (st, _, _) = send(
        &c.app,
        Method::PATCH,
        &uri,
        Some(&s.alice_cookie),
        Some(json!({ "expected_version": 1, "custodian_membership_id": Uuid::new_v4() })),
        &[],
    )
    .await;
    assert!(st.is_client_error(), "unknown custodian gave {st}");

    // H10: explicit null clears the field; absence keeps it.
    let (st, _, _) = send(
        &c.app,
        Method::PATCH,
        &uri,
        Some(&s.alice_cookie),
        Some(json!({ "expected_version": 1, "custodian_membership_id": null })),
        &[],
    )
    .await;
    assert!(st.is_success(), "clearing custodian failed: {st}");
    let custodian: Option<Uuid> =
        sqlx::query_scalar("SELECT custodian_membership_id FROM resources WHERE id = $1")
            .bind(r)
            .fetch_one(&c.admin)
            .await
            .unwrap();
    assert_eq!(custodian, None);
}

// ---------------------------------------------------------------- M6

async fn rotation_flags(c: &Ctx, s: &Space) -> (Value, Value) {
    let (st, _, space) = send(
        &c.app,
        Method::GET,
        &format!("/api/v1/spaces/{}", s.id),
        Some(&s.alice_cookie),
        None,
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{space}");
    let (st, _, circles) = send(
        &c.app,
        Method::GET,
        &format!("/api/v1/spaces/{}/circles", s.id),
        Some(&s.alice_cookie),
        None,
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{circles}");
    let circle = circles
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == json!(s.restricted_circle))
        .cloned()
        .unwrap();
    (
        space["rotation_required_since"].clone(),
        circle["rotation_required_since"].clone(),
    )
}

#[tokio::test]
async fn m6_removal_flags_rotation_until_each_key_is_rotated() {
    let c = ctx_or_skip!(ctx().await);
    let s = two_member_space(&c).await;
    // Bob holds the space key and the restricted circle's key.
    join_circle(&c.admin, s.id, s.restricted_circle, s.bob_mem).await;
    space_envelope(&c.admin, s.id, 1, s.alice_mem).await;
    space_envelope(&c.admin, s.id, 1, s.bob_mem).await;
    for recipient in [s.alice_mem, s.bob_mem] {
        sqlx::query(
            "INSERT INTO key_envelopes (space_id, scope_type, scope_id, key_epoch, recipient_membership_id, wrapped_key, wrapped_by_membership_id, signature) VALUES ($1, 'circle', $2, 1, $3, $4, $5, $6)",
        )
        .bind(s.id)
        .bind(s.restricted_circle)
        .bind(recipient)
        .bind(vec![1u8; 120])
        .bind(s.alice_mem)
        .bind(vec![2u8; 64])
        .execute(&c.admin)
        .await
        .unwrap();
    }
    let (space_flag, circle_flag) = rotation_flags(&c, &s).await;
    assert!(space_flag.is_null() && circle_flag.is_null());

    let (st, _, body) = send(
        &c.app,
        Method::DELETE,
        &format!("/api/v1/spaces/{}/memberships/{}", s.id, s.bob_mem),
        Some(&s.alice_cookie),
        None,
        &[],
    )
    .await;
    assert!(st.is_success(), "{st} {body}");
    let (space_flag, circle_flag) = rotation_flags(&c, &s).await;
    assert!(space_flag.is_string(), "space flagged: {space_flag}");
    assert!(circle_flag.is_string(), "circle flagged: {circle_flag}");

    // M-6 enforced: writes at the old epoch are refused with 409 KEY_ROTATION_REQUIRED
    // while rotation_required_since is set.
    let (st, _, blocked) = send(
        &c.app,
        Method::POST,
        &format!("/api/v1/spaces/{}/goals", s.id),
        Some(&s.alice_cookie),
        Some(json!({
            "goal_id": Uuid::new_v4(),
            "visibility": "space",
            "urgency": "normal",
            "key_epoch": 1,
            "payload_ct_b64": ct(),
        })),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{blocked}");
    assert_eq!(blocked["error"]["code"], "KEY_ROTATION_REQUIRED");

    // Rotating the space key clears only the space flag.
    let (st, _, body) = send(
        &c.app,
        Method::POST,
        &format!("/api/v1/spaces/{}/keys/rotate", s.id),
        Some(&s.alice_cookie),
        Some(json!({
            "scope_type": "space", "scope_id": s.id, "expected_current_epoch": 1,
            "envelopes": [envelope("space", s.id, 2, s.alice_mem)],
        })),
        &[],
    )
    .await;
    assert!(st.is_success(), "{st} {body}");
    let (space_flag, circle_flag) = rotation_flags(&c, &s).await;
    assert!(space_flag.is_null(), "space flag cleared: {space_flag}");
    assert!(
        circle_flag.is_string(),
        "circle still flagged: {circle_flag}"
    );

    let (st, _, body) = send(
        &c.app,
        Method::POST,
        &format!("/api/v1/spaces/{}/keys/rotate", s.id),
        Some(&s.alice_cookie),
        Some(json!({
            "scope_type": "circle", "scope_id": s.restricted_circle, "expected_current_epoch": 1,
            "envelopes": [envelope("circle", s.restricted_circle, 2, s.alice_mem)],
        })),
        &[],
    )
    .await;
    assert!(st.is_success(), "{st} {body}");
    let (_, circle_flag) = rotation_flags(&c, &s).await;
    assert!(circle_flag.is_null(), "circle flag cleared: {circle_flag}");
}

#[tokio::test]
async fn m6_rejecting_a_member_without_keys_needs_no_rotation() {
    let c = ctx_or_skip!(ctx().await);
    let s = two_member_space(&c).await;
    // Bob never received an envelope (e.g. a join request that was never approved).
    let (st, _, body) = send(
        &c.app,
        Method::DELETE,
        &format!("/api/v1/spaces/{}/memberships/{}", s.id, s.bob_mem),
        Some(&s.alice_cookie),
        None,
        &[],
    )
    .await;
    assert!(st.is_success(), "{st} {body}");
    let (space_flag, circle_flag) = rotation_flags(&c, &s).await;
    assert!(space_flag.is_null() && circle_flag.is_null());
}

#[tokio::test]
async fn i1_write_counter_triggers_rotation_at_2_pow_24() {
    let c = ctx_or_skip!(ctx().await);
    let s = two_member_space(&c).await;

    sqlx::query("UPDATE spaces SET payload_write_count = 16777215 WHERE id = $1")
        .bind(s.id)
        .execute(&c.admin)
        .await
        .unwrap();

    // The 2^24th write succeeds and flags rotation_required_since.
    let (st, _, body) = send(
        &c.app,
        Method::POST,
        &format!("/api/v1/spaces/{}/goals", s.id),
        Some(&s.alice_cookie),
        Some(json!({
            "goal_id": Uuid::new_v4(),
            "visibility": "space",
            "urgency": "normal",
            "key_epoch": 1,
            "payload_ct_b64": ct(),
        })),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");

    let (space_flag, _) = rotation_flags(&c, &s).await;
    assert!(
        space_flag.is_string(),
        "expected rotation flag at 2^24: {space_flag}"
    );

    // Subsequent writes at epoch 1 are blocked with 409 KEY_ROTATION_REQUIRED.
    let (st, _, blocked) = send(
        &c.app,
        Method::POST,
        &format!("/api/v1/spaces/{}/goals", s.id),
        Some(&s.alice_cookie),
        Some(json!({
            "goal_id": Uuid::new_v4(),
            "visibility": "space",
            "urgency": "normal",
            "key_epoch": 1,
            "payload_ct_b64": ct(),
        })),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{blocked}");
    assert_eq!(blocked["error"]["code"], "KEY_ROTATION_REQUIRED");
}
