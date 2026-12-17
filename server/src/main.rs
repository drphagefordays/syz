use std::sync::Arc;

use sqlx::postgres::PgPoolOptions;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};
use webauthn_rs::WebauthnBuilder;

use syz_server::{build_router, config::Config, db::AppState};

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

    let config = Config::from_env().unwrap_or_else(|e| {
        tracing::error!("{e}");
        std::process::exit(1);
    });

    // Run SQL migrations using the owner URL if provided (runtime uses non-superuser syz_app).
    if let Some(ref mig_url) = config.migration_database_url {
        tracing::info!("Running database migrations via SYZ_MIGRATION_DATABASE_URL");
        let mig_pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(mig_url)
            .await
            .expect("Failed to connect migration database");
        sqlx::migrate!("./migrations")
            .run(&mig_pool)
            .await
            .expect("Database migration failed");
        mig_pool.close().await;
    }

    let pool = PgPoolOptions::new()
        .max_connections(16)
        .connect(&config.database_url)
        .await
        .expect("Failed to connect runtime database (syz_app)");

    let webauthn = WebauthnBuilder::new(&config.rp_id, &config.rp_origin)
        .expect("Invalid WebAuthn RP configuration")
        .rp_name(&config.rp_name)
        .build()
        .expect("Failed to build Webauthn instance");

    let state = AppState {
        pool,
        webauthn: Arc::new(webauthn),
        config: Arc::new(config.clone()),
    };

    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(config.bind_addr)
        .await
        .expect("Failed to bind TCP listener");
    tracing::info!(
        "Syz server listening on http://{} (open {} for WebAuthn Passkeys)",
        config.bind_addr,
        config.rp_origin
    );

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .expect("Server terminated with error");
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("Shutdown signal received");
}
