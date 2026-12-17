use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde::Serialize;

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("{0}")]
    BadRequest(String),

    #[error("Authentication required")]
    Unauthorized,

    #[error("{0}")]
    Forbidden(String),

    #[error("{0}")]
    NotFound(String),

    #[error("Conflict: {message}")]
    Conflict { code: &'static str, message: String },

    #[error("Database error")]
    Database(#[from] sqlx::Error),

    #[error("Internal server error")]
    Internal(String),
}

impl ApiError {
    pub fn key_epoch_stale(expected: i32, got: i32) -> Self {
        Self::Conflict {
            code: "KEY_EPOCH_STALE",
            message: format!(
                "Workspace key epoch is {expected}, received {got}. Refresh keys and re-encrypt."
            ),
        }
    }

    pub fn version_conflict() -> Self {
        Self::Conflict {
            code: "VERSION_CONFLICT",
            message: "Record was modified concurrently. Reload and retry.".to_string(),
        }
    }

    pub fn conflict(code: &'static str, message: impl Into<String>) -> Self {
        Self::Conflict {
            code,
            message: message.into(),
        }
    }
}

#[derive(Serialize)]
struct ErrorEnvelope<'a> {
    error: ErrorBody<'a>,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    code: &'a str,
    message: String,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code, message) = match self {
            ApiError::BadRequest(m) => (StatusCode::BAD_REQUEST, "BAD_REQUEST", m),
            ApiError::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                "UNAUTHORIZED",
                "Authentication required".to_string(),
            ),
            ApiError::Forbidden(m) => (StatusCode::FORBIDDEN, "FORBIDDEN", m),
            ApiError::NotFound(m) => (StatusCode::NOT_FOUND, "NOT_FOUND", m),
            ApiError::Conflict { code, message } => (StatusCode::CONFLICT, code, message),
            ApiError::Database(err) => map_database_error(err),
            ApiError::Internal(m) => {
                tracing::error!(error = %m, "internal error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "INTERNAL_ERROR",
                    "An internal server error occurred".to_string(),
                )
            }
        };

        (
            status,
            Json(ErrorEnvelope {
                error: ErrorBody { code, message },
            }),
        )
            .into_response()
    }
}

/// Maps well-known SQLSTATEs to client errors instead of a blanket 500.
/// See https://www.postgresql.org/docs/16/errcodes-appendix.html
fn map_database_error(err: sqlx::Error) -> (StatusCode, &'static str, String) {
    if let sqlx::Error::RowNotFound = err {
        return (StatusCode::NOT_FOUND, "NOT_FOUND", "Not found".to_string());
    }
    let code = err
        .as_database_error()
        .and_then(|e| e.code())
        .map(|c| c.into_owned());
    match code.as_deref() {
        Some("23505") => (
            StatusCode::CONFLICT,
            "ALREADY_EXISTS",
            "A record with this identity already exists".to_string(),
        ),
        Some("23503") => (
            StatusCode::CONFLICT,
            "REFERENCE_CONFLICT",
            "A referenced record does not exist in this space or is still in use".to_string(),
        ),
        Some("23514") | Some("23502") | Some("22023") | Some("22P02") => (
            StatusCode::BAD_REQUEST,
            "CONSTRAINT_VIOLATION",
            "The request violates a data constraint".to_string(),
        ),
        Some("42501") => (
            StatusCode::FORBIDDEN,
            "FORBIDDEN",
            "You do not have access to this resource".to_string(),
        ),
        Some("P0002") => (StatusCode::NOT_FOUND, "NOT_FOUND", "Not found".to_string()),
        Some("40001") | Some("40P01") | Some("55P03") => (
            StatusCode::CONFLICT,
            "RETRY",
            "Concurrent update detected. Retry the request.".to_string(),
        ),
        Some("57014") => (
            StatusCode::SERVICE_UNAVAILABLE,
            "TIMEOUT",
            "The request took too long".to_string(),
        ),
        _ => {
            tracing::error!(error = ?err, "database error");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "DATABASE_ERROR",
                "An internal storage error occurred".to_string(),
            )
        }
    }
}

pub type ApiResult<T> = Result<T, ApiError>;
