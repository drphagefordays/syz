use axum::{extract::FromRequestParts, http::request::Parts};
use axum_extra::extract::CookieJar;
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{db::AppState, error::ApiError};

/// Cookie name used over plain HTTP (local development).
pub const SESSION_COOKIE_NAME: &str = "syz_session";
/// M2: over HTTPS the `__Host-` prefix makes the browser refuse the cookie unless it
/// is `Secure`, has `Path=/` and no `Domain`, so a sibling subdomain cannot plant or
/// overwrite it.
pub const SECURE_SESSION_COOKIE_NAME: &str = "__Host-syz_session";

pub fn session_cookie_name(secure: bool) -> &'static str {
    if secure {
        SECURE_SESSION_COOKIE_NAME
    } else {
        SESSION_COOKIE_NAME
    }
}

/// The session token from either cookie name (prefixed name wins).
pub fn session_token_from_jar(jar: &CookieJar) -> Option<String> {
    jar.get(SECURE_SESSION_COOKIE_NAME)
        .or_else(|| jar.get(SESSION_COOKIE_NAME))
        .map(|c| c.value().to_string())
        .filter(|v| !v.is_empty())
}

#[derive(Debug, Clone)]
pub struct AuthSession {
    pub user_id: Uuid,
    pub token_sha256: Vec<u8>,
    /// When the passkey ceremony that created this session happened (step-up checks).
    pub created_at: DateTime<Utc>,
}

pub fn hash_token(token: &str) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hasher.finalize().to_vec()
}

impl FromRequestParts<AppState> for AuthSession {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let jar = CookieJar::from_headers(&parts.headers);
        let Some(token) = session_token_from_jar(&jar) else {
            return Err(ApiError::Unauthorized);
        };
        let token_sha256 = hash_token(&token);

        let row: Option<(Uuid, DateTime<Utc>)> = sqlx::query_as(
            "SELECT user_id, created_at FROM sessions WHERE token_sha256 = $1 AND expires_at > now()",
        )
        .bind(&token_sha256)
        .fetch_optional(&state.pool)
        .await
        .map_err(ApiError::Database)?;

        let Some((user_id, created_at)) = row else {
            return Err(ApiError::Unauthorized);
        };

        Ok(AuthSession {
            user_id,
            token_sha256,
            created_at,
        })
    }
}
