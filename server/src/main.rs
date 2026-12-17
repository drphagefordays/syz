use std::{net::SocketAddr, sync::Arc, time::Duration};

use sqlx::{postgres::PgPoolOptions, PgPool};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};
use webauthn_rs::WebauthnBuilder;

use syz_server::{build_router, config::Config, db::AppState, middleware::rate_limit::RateLimiter};

const USAGE: &str = "usage: syz-server [serve|migrate]
  serve    run the HTTP server (default). Uses DATABASE_URL (non-superuser syz_app).
  migrate  apply SQL migrations with SYZ_MIGRATION_DATABASE_URL (owner role) and exit.";

#[tokio::main]
async fn main() {
    let _ = dotenvy::dotenv();

    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "syz_server=info,tower_http=info".into()),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();

    let command = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "serve".to_string());
    match command.as_str() {
        "serve" => serve().await,
        "migrate" => {
            let Some(url) = std::env::var("SYZ_MIGRATION_DATABASE_URL")
                .ok()
                .filter(|v| !v.trim().is_empty())
            else {
                fail("SYZ_MIGRATION_DATABASE_URL must be set for `syz-server migrate`");
            };
            run_migrations(&url).await;
            tracing::info!("Migrations applied");
        }
        "-h" | "--help" | "help" => println!("{USAGE}"),
        other => {
            eprintln!("unknown command '{other}'\n{USAGE}");
            std::process::exit(2);
        }
    }
}

fn fail(msg: &str) -> ! {
    tracing::error!("{msg}");
    std::process::exit(1);
}

async fn run_migrations(url: &str) {
    let mig_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(url)
        .await
        .unwrap_or_else(|e| fail(&format!("Failed to connect migration database: {e}")));
    if let Err(e) = sqlx::migrate!("./migrations").run(&mig_pool).await {
        fail(&format!("Database migration failed: {e}"));
    }
    mig_pool.close().await;
}

/// H12: refuse to serve if the runtime role could bypass row-level security.
async fn assert_runtime_role_is_unprivileged(pool: &PgPool) {
    let row: Result<(String, bool, bool), _> = sqlx::query_as(
        "SELECT rolname::text, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user",
    )
    .fetch_one(pool)
    .await;
    match row {
        Ok((name, false, false)) => {
            tracing::info!("Runtime database role '{name}' is subject to row-level security");
        }
        Ok((name, sup, bypass)) => fail(&format!(
            "Refusing to start: DATABASE_URL role '{name}' has rolsuper={sup}, rolbypassrls={bypass}. \
             Use the non-superuser syz_app role so FORCE ROW LEVEL SECURITY applies."
        )),
        Err(e) => fail(&format!("Could not inspect runtime database role: {e}")),
    }
}

/// H8: expired challenges and sessions are deleted periodically.
fn spawn_cleanup_task(pool: PgPool) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(600));
        loop {
            tick.tick().await;
            for sql in [
                "DELETE FROM webauthn_challenges WHERE expires_at <= now()",
                "DELETE FROM sessions WHERE expires_at <= now()",
            ] {
                if let Err(e) = sqlx::query(sql).execute(&pool).await {
                    tracing::warn!(error = %e, "expired-row cleanup failed");
                }
            }
        }
    });
}

async fn serve() {
    let mut config = Config::from_env().unwrap_or_else(|e| fail(&e));
    for w in config.warnings() {
        tracing::warn!("{w}");
    }

    // Backwards compatible: if the owner URL is present, migrate once and then
    // forget it. Prefer running `syz-server migrate` as a separate one-shot step
    // so the long-running server never holds owner credentials (H12).
    if let Some(mig_url) = config.migration_database_url.take() {
        tracing::warn!(
            "SYZ_MIGRATION_DATABASE_URL is set for `serve`; running migrations now. \
             Prefer the separate `syz-server migrate` step."
        );
        run_migrations(&mig_url).await;
    }

    let pool = PgPoolOptions::new()
        .max_connections(16)
        .acquire_timeout(Duration::from_secs(10))
        .connect(&config.database_url)
        .await
        .unwrap_or_else(|e| {
            fail(&format!(
                "Failed to connect runtime database (syz_app): {e}"
            ))
        });
    assert_runtime_role_is_unprivileged(&pool).await;

    let webauthn = WebauthnBuilder::new(&config.rp_id, &config.rp_origin)
        .unwrap_or_else(|e| fail(&format!("Invalid WebAuthn RP configuration: {e}")))
        .rp_name(&config.rp_name)
        .build()
        .unwrap_or_else(|e| fail(&format!("Failed to build Webauthn instance: {e}")));

    spawn_cleanup_task(pool.clone());

    let state = AppState {
        pool: pool.clone(),
        webauthn: Arc::new(webauthn),
        rate_limiter: Arc::new(RateLimiter::new(
            config.auth_rate_per_ip,
            config.auth_rate_global,
        )),
        config: Arc::new(config.clone()),
    };

    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(config.bind_addr)
        .await
        .unwrap_or_else(|e| fail(&format!("Failed to bind TCP listener: {e}")));
    tracing::info!(
        "Syz server listening on http://{} (open {} for WebAuthn Passkeys)",
        config.bind_addr,
        config.rp_origin
    );

    if let Err(e) = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    {
        fail(&format!("Server terminated with error: {e}"));
    }
    pool.close().await;
    tracing::info!("Shutdown complete");
}

/// M12: `docker stop` sends SIGTERM; handle it (and Ctrl-C) for a graceful drain.
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("Shutdown signal received");
}
