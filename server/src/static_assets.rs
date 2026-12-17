use axum::{
    http::{header, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use rust_embed::Embed;

#[derive(Embed)]
#[folder = "../web/dist"]
struct WebAssets;

pub async fn serve_spa(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    if !path.is_empty() && !path.starts_with("api/") {
        if let Some(asset) = WebAssets::get(path) {
            let mime = mime_guess::from_path(path).first_or_octet_stream();
            let cache = if path.starts_with("assets/") {
                "public, max-age=31536000, immutable"
            } else {
                "no-cache"
            };
            return (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, mime.as_ref().to_string()),
                    (header::CACHE_CONTROL, cache.to_string()),
                ],
                asset.data.into_owned(),
            )
                .into_response();
        }
    }

    // M5: unknown API routes and missing hashed assets are real 404s. Serving the
    // SPA shell with 200 for them hides client bugs and confuses caches.
    if path == "api" || path.starts_with("api/") {
        return (
            StatusCode::NOT_FOUND,
            [(header::CONTENT_TYPE, "application/json")],
            r#"{"error":{"code":"NOT_FOUND","message":"Unknown API route"}}"#,
        )
            .into_response();
    }
    let last_segment = path.rsplit('/').next().unwrap_or("");
    if path.starts_with("assets/")
        || (last_segment.contains('.') && !last_segment.ends_with(".html"))
    {
        return (StatusCode::NOT_FOUND, "Not found").into_response();
    }

    match WebAssets::get("index.html") {
        Some(index) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "text/html; charset=utf-8".to_string()),
                (header::CACHE_CONTROL, "no-store".to_string()),
            ],
            index.data.into_owned(),
        )
            .into_response(),
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            "Frontend bundle not built. Run: pnpm --filter @syz/web build",
        )
            .into_response(),
    }
}
