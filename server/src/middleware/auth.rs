use axum::{extract::FromRequestParts, http::request::Parts};
use axum_extra::extract::CookieJar;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{db::AppState, error::ApiError};

pub const SESSION_COOKIE_NAME: &str = "syz_session";

#[derive(Debug, Clone)]
pub struct AuthSession {
    pub user_id: Uuid,
    pub token_sha256: Vec<u8>,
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
        let Some(cookie) = jar.get(SESSION_COOKIE_NAME) else {
            return Err(ApiError::Unauthorized);
        };
        let token_sha256 = hash_token(cookie.value());

        let user_id: Option<Uuid> = sqlx::query_scalar(
            "SELECT user_id FROM sessions WHERE token_sha256 = $1 AND expires_at > now()",
        )
        .bind(&token_sha256)
        .fetch_optional(&state.pool)
        .await
        .map_err(ApiError::Database)?;

        let Some(user_id) = user_id else {
            return Err(ApiError::Unauthorized);
        };

        Ok(AuthSession {
            user_id,
            token_sha256,
        })
    }
}
