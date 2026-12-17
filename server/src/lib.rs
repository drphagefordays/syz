pub mod config;
pub mod db;
pub mod domain;
pub mod error;
pub mod middleware;
pub mod models;
pub mod rbac;
pub mod routes;
pub mod static_assets;

use axum::{extract::DefaultBodyLimit, middleware as axum_mw, Router};
use tower_http::trace::TraceLayer;

use crate::{
    db::AppState, middleware::security_headers::apply_security_headers, routes::api_router,
    static_assets::serve_spa,
};

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .nest("/api/v1", api_router())
        .fallback(serve_spa)
        .layer(DefaultBodyLimit::max(4 * 1024 * 1024)) // 4 MiB max JSON payload
        .layer(axum_mw::from_fn(apply_security_headers))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}
