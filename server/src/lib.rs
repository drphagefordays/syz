pub mod config;
pub mod db;
pub mod domain;
pub mod error;
pub mod middleware;
pub mod models;
pub mod rbac;
pub mod routes;
pub mod static_assets;

use std::time::Duration;

use axum::{extract::DefaultBodyLimit, http::StatusCode, middleware as axum_mw, Router};
use tower::limit::GlobalConcurrencyLimitLayer;
use tower_http::{timeout::TimeoutLayer, trace::TraceLayer};

use crate::{
    db::AppState,
    middleware::{csrf::reject_cross_site, security_headers::apply_security_headers},
    routes::api_router,
    static_assets::serve_spa,
};

/// M6: no request may hold a connection (and its DB transaction) forever.
/// Postgres `statement_timeout` (15 s) bounds each query; this bounds the whole
/// request including body upload.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// M6: upper bound on concurrently processed requests (the DB pool is 16).
pub const MAX_CONCURRENT_REQUESTS: usize = 256;

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .nest("/api/v1", api_router(&state))
        .fallback(serve_spa)
        .layer(DefaultBodyLimit::max(4 * 1024 * 1024)) // 4 MiB max JSON payload
        .layer(axum_mw::from_fn_with_state(
            state.clone(),
            reject_cross_site,
        ))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::SERVICE_UNAVAILABLE,
            REQUEST_TIMEOUT,
        ))
        .layer(GlobalConcurrencyLimitLayer::new(MAX_CONCURRENT_REQUESTS))
        .layer(axum_mw::from_fn_with_state(
            state.clone(),
            apply_security_headers,
        ))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}
