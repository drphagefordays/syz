//! M2: cross-site request forgery defence for state-changing API calls.
//!
//! The session cookie is `SameSite=Strict`, which already stops cross-site
//! cookie attachment in current browsers. This middleware adds the second,
//! independent check recommended by OWASP (CSRF Prevention Cheat Sheet,
//! "Fetch Metadata" and "Verifying Origin With Standard Headers"):
//!
//! * if the browser sent `Sec-Fetch-Site`, only `same-origin` (and `none`,
//!   a user-typed navigation) are accepted;
//! * otherwise, if it sent `Origin`, it must equal the configured RP origin
//!   or one of `SYZ_ALLOWED_ORIGINS`;
//! * requests with neither header (curl, server-to-server tests) carry no
//!   ambient browser credentials and are let through.

use axum::{
    extract::{Request, State},
    http::{header, Method},
    middleware::Next,
    response::{IntoResponse, Response},
};

use crate::{db::AppState, error::ApiError};

pub async fn reject_cross_site(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    if matches!(
        *req.method(),
        Method::GET | Method::HEAD | Method::OPTIONS | Method::TRACE
    ) {
        return next.run(req).await;
    }

    let headers = req.headers();
    if let Some(site) = headers.get("sec-fetch-site") {
        let ok = matches!(site.to_str().unwrap_or(""), "same-origin" | "none");
        if !ok {
            return ApiError::Forbidden("Cross-site request rejected".to_string()).into_response();
        }
        return next.run(req).await;
    }

    if let Some(origin) = headers.get(header::ORIGIN) {
        let origin = origin.to_str().unwrap_or("").trim_end_matches('/');
        if !state.config.is_allowed_origin(origin) {
            return ApiError::Forbidden("Cross-origin request rejected".to_string())
                .into_response();
        }
    }
    next.run(req).await
}
