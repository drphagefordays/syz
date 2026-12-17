use axum::{extract::State, http::StatusCode, Json};
use axum_extra::extract::{
    cookie::{Cookie, SameSite},
    CookieJar,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{Duration, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use webauthn_rs::prelude::{
    CreationChallengeResponse, DiscoverableAuthentication, Passkey, PasskeyRegistration,
    PublicKeyCredential, RegisterPublicKeyCredential, RequestChallengeResponse,
};
use webauthn_rs_proto::options::{
    AuthenticatorSelectionCriteria, ResidentKeyRequirement, UserVerificationPolicy,
};

use crate::{
    db::AppState,
    error::{ApiError, ApiResult},
    middleware::auth::{hash_token, AuthSession, SESSION_COOKIE_NAME},
    models::{decode_b64, encode_b64, CIPHER_SUITE_V1},
};

#[derive(Serialize)]
pub struct RegisterStartResponse {
    pub challenge_id: Uuid,
    pub user_id: Uuid,
    pub user_handle_b64: String,
    pub options: CreationChallengeResponse,
}

#[derive(Deserialize)]
pub struct RegisterFinishRequest {
    pub challenge_id: Uuid,
    pub credential: RegisterPublicKeyCredential,
    pub prf_supported: bool,
    pub cipher_suite: String,
    pub identity_enc_pub_b64: String,
    pub identity_sig_pub_b64: String,
    pub key_backup_prf_b64: Option<String>,
    pub key_backup_recovery_b64: String,
    pub key_backup_passphrase_b64: Option<String>,
}

#[derive(Serialize)]
pub struct LoginStartResponse {
    pub challenge_id: Uuid,
    pub options: RequestChallengeResponse,
}

#[derive(Deserialize)]
pub struct LoginFinishRequest {
    pub challenge_id: Uuid,
    pub credential: PublicKeyCredential,
}

#[derive(Serialize)]
pub struct AuthMeResponse {
    pub user_id: Uuid,
    pub user_handle_b64: String,
    pub cipher_suite: String,
    pub identity_enc_pub_b64: String,
    pub identity_sig_pub_b64: String,
    pub key_backup_prf_b64: Option<String>,
    pub key_backup_recovery_b64: String,
    pub key_backup_passphrase_b64: Option<String>,
}

#[derive(Deserialize)]
pub struct UpdateBackupRequest {
    pub key_backup_prf_b64: Option<String>,
    pub key_backup_passphrase_b64: Option<String>,
}

fn issue_session_cookie(token: String, secure: bool, ttl_hours: i64) -> Cookie<'static> {
    Cookie::build((SESSION_COOKIE_NAME, token))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Strict)
        .secure(secure)
        .max_age(time::Duration::hours(ttl_hours))
        .build()
}

fn generate_session_token() -> String {
    let mut raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut raw);
    URL_SAFE_NO_PAD.encode(raw)
}

pub async fn register_start(
    State(state): State<AppState>,
) -> ApiResult<Json<RegisterStartResponse>> {
    let user_id = Uuid::new_v4();
    let short = &user_id.simple().to_string()[..8];
    let opaque_label = format!("syz-{short}");

    let (mut options, reg_state) = state
        .webauthn
        .start_passkey_registration(user_id, &opaque_label, "Syz Member", None)
        .map_err(|e| ApiError::Internal(format!("webauthn register start failed: {e}")))?;

    // webauthn-rs defaults to `residentKey: "discouraged"`, which breaks email-free
    // `start_discoverable_authentication()`. Require a discoverable (resident) key.
    if let Some(ref mut sel) = options.public_key.authenticator_selection {
        sel.resident_key = Some(ResidentKeyRequirement::Required);
        sel.require_resident_key = true;
    } else {
        options.public_key.authenticator_selection = Some(AuthenticatorSelectionCriteria {
            authenticator_attachment: None,
            resident_key: Some(ResidentKeyRequirement::Required),
            require_resident_key: true,
            user_verification: UserVerificationPolicy::Required,
        });
    }

    let state_json = serde_json::to_value(&reg_state)
        .map_err(|e| ApiError::Internal(format!("serialize reg state failed: {e}")))?;
    let challenge_id = Uuid::new_v4();
    let expires_at = Utc::now() + Duration::minutes(10);

    sqlx::query(
        r#"
        INSERT INTO webauthn_challenges (id, kind, state_json, expires_at)
        VALUES ($1, 'register', $2, $3)
        "#,
    )
    .bind(challenge_id)
    .bind(serde_json::json!({ "user_id": user_id, "reg": state_json }))
    .bind(expires_at)
    .execute(&state.pool)
    .await?;

    Ok(Json(RegisterStartResponse {
        challenge_id,
        user_id,
        user_handle_b64: encode_b64(user_id.as_bytes()),
        options,
    }))
}

pub async fn register_finish(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(req): Json<RegisterFinishRequest>,
) -> ApiResult<(CookieJar, Json<AuthMeResponse>)> {
    if req.cipher_suite != CIPHER_SUITE_V1 {
        return Err(ApiError::BadRequest(format!(
            "Unsupported cipher_suite '{}'",
            req.cipher_suite
        )));
    }
    let enc_pub = decode_b64(&req.identity_enc_pub_b64, "identity_enc_pub_b64")?;
    let sig_pub = decode_b64(&req.identity_sig_pub_b64, "identity_sig_pub_b64")?;
    let backup_rec = decode_b64(&req.key_backup_recovery_b64, "key_backup_recovery_b64")?;
    let backup_prf = req
        .key_backup_prf_b64
        .as_deref()
        .map(|s| decode_b64(s, "key_backup_prf_b64"))
        .transpose()?;
    let backup_pw = req
        .key_backup_passphrase_b64
        .as_deref()
        .map(|s| decode_b64(s, "key_backup_passphrase_b64"))
        .transpose()?;

    let mut tx = state.pool.begin().await?;
    let challenge_row: Option<serde_json::Value> = sqlx::query_scalar(
        "DELETE FROM webauthn_challenges WHERE id = $1 AND kind = 'register' AND expires_at > now() RETURNING state_json",
    )
    .bind(req.challenge_id)
    .fetch_optional(&mut *tx)
    .await?;

    let Some(stored) = challenge_row else {
        return Err(ApiError::BadRequest(
            "Registration challenge expired or invalid".to_string(),
        ));
    };

    let user_id: Uuid = serde_json::from_value(stored["user_id"].clone())
        .map_err(|_| ApiError::Internal("corrupt challenge user_id".to_string()))?;
    let reg_state: PasskeyRegistration = serde_json::from_value(stored["reg"].clone())
        .map_err(|_| ApiError::Internal("corrupt registration state".to_string()))?;

    let passkey = state
        .webauthn
        .finish_passkey_registration(&req.credential, &reg_state)
        .map_err(|e| ApiError::BadRequest(format!("Passkey verification failed: {e}")))?;

    let cred_id = passkey.cred_id().as_slice().to_vec();
    let passkey_json = serde_json::to_value(&passkey)
        .map_err(|e| ApiError::Internal(format!("serialize passkey failed: {e}")))?;

    sqlx::query(
        r#"
        INSERT INTO users (
          id, webauthn_user_handle, identity_enc_pub, identity_sig_pub,
          cipher_suite, key_backup_prf, key_backup_recovery, key_backup_passphrase
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
        "#,
    )
    .bind(user_id)
    .bind(user_id.as_bytes().as_slice())
    .bind(&enc_pub)
    .bind(&sig_pub)
    .bind(&req.cipher_suite)
    .bind(&backup_prf)
    .bind(&backup_rec)
    .bind(&backup_pw)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO passkeys (user_id, credential_id, passkey_json, prf_supported) VALUES ($1, $2, $3, $4)",
    )
    .bind(user_id)
    .bind(&cred_id)
    .bind(&passkey_json)
    .bind(req.prf_supported)
    .execute(&mut *tx)
    .await?;

    let token = generate_session_token();
    let token_sha = hash_token(&token);
    let expires_at = Utc::now() + Duration::hours(state.config.session_ttl_hours);
    sqlx::query("INSERT INTO sessions (token_sha256, user_id, expires_at) VALUES ($1, $2, $3)")
        .bind(&token_sha)
        .bind(user_id)
        .bind(expires_at)
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;

    let cookie = issue_session_cookie(
        token,
        state.config.cookie_secure,
        state.config.session_ttl_hours,
    );
    Ok((
        jar.add(cookie),
        Json(AuthMeResponse {
            user_id,
            user_handle_b64: encode_b64(user_id.as_bytes()),
            cipher_suite: req.cipher_suite,
            identity_enc_pub_b64: req.identity_enc_pub_b64,
            identity_sig_pub_b64: req.identity_sig_pub_b64,
            key_backup_prf_b64: req.key_backup_prf_b64,
            key_backup_recovery_b64: req.key_backup_recovery_b64,
            key_backup_passphrase_b64: req.key_backup_passphrase_b64,
        }),
    ))
}

pub async fn login_start(State(state): State<AppState>) -> ApiResult<Json<LoginStartResponse>> {
    let (options, auth_state) = state
        .webauthn
        .start_discoverable_authentication()
        .map_err(|e| ApiError::Internal(format!("webauthn login start failed: {e}")))?;

    let state_json = serde_json::to_value(&auth_state)
        .map_err(|e| ApiError::Internal(format!("serialize auth state failed: {e}")))?;
    let challenge_id = Uuid::new_v4();
    let expires_at = Utc::now() + Duration::minutes(10);

    sqlx::query(
        "INSERT INTO webauthn_challenges (id, kind, state_json, expires_at) VALUES ($1, 'authenticate', $2, $3)",
    )
    .bind(challenge_id)
    .bind(state_json)
    .bind(expires_at)
    .execute(&state.pool)
    .await?;

    Ok(Json(LoginStartResponse {
        challenge_id,
        options,
    }))
}

pub async fn login_finish(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(req): Json<LoginFinishRequest>,
) -> ApiResult<(CookieJar, Json<AuthMeResponse>)> {
    let mut tx = state.pool.begin().await?;
    let challenge_row: Option<serde_json::Value> = sqlx::query_scalar(
        "DELETE FROM webauthn_challenges WHERE id = $1 AND kind = 'authenticate' AND expires_at > now() RETURNING state_json",
    )
    .bind(req.challenge_id)
    .fetch_optional(&mut *tx)
    .await?;

    let Some(stored) = challenge_row else {
        return Err(ApiError::BadRequest(
            "Authentication challenge expired or invalid".to_string(),
        ));
    };

    let auth_state: DiscoverableAuthentication = serde_json::from_value(stored)
        .map_err(|_| ApiError::Internal("corrupt authentication state".to_string()))?;

    let (user_id, cred_id) = state
        .webauthn
        .identify_discoverable_authentication(&req.credential)
        .map_err(|e| ApiError::Unauthorized.into_reason_log(&e))?;

    let pk_row: Option<(Uuid, serde_json::Value)> = sqlx::query_as(
        "SELECT id, passkey_json FROM passkeys WHERE user_id = $1 AND credential_id = $2",
    )
    .bind(user_id)
    .bind(cred_id)
    .fetch_optional(&mut *tx)
    .await?;

    let Some((pk_id, pk_json)) = pk_row else {
        return Err(ApiError::Unauthorized);
    };

    let mut passkey: Passkey = serde_json::from_value(pk_json)
        .map_err(|_| ApiError::Internal("corrupt passkey row".to_string()))?;
    let auth_res = state
        .webauthn
        .finish_discoverable_authentication(&req.credential, auth_state, &[passkey.clone().into()])
        .map_err(|e| ApiError::Unauthorized.into_reason_log(&e))?;

    if auth_res.needs_update() {
        passkey.update_credential(&auth_res);
        let updated_json = serde_json::to_value(&passkey)
            .map_err(|e| ApiError::Internal(format!("serialize passkey failed: {e}")))?;
        sqlx::query(
            "UPDATE passkeys SET passkey_json = $1, last_used_day = CURRENT_DATE WHERE id = $2",
        )
        .bind(updated_json)
        .bind(pk_id)
        .execute(&mut *tx)
        .await?;
    } else {
        sqlx::query("UPDATE passkeys SET last_used_day = CURRENT_DATE WHERE id = $1")
            .bind(pk_id)
            .execute(&mut *tx)
            .await?;
    }

    let token = generate_session_token();
    let token_sha = hash_token(&token);
    let expires_at = Utc::now() + Duration::hours(state.config.session_ttl_hours);
    sqlx::query("INSERT INTO sessions (token_sha256, user_id, expires_at) VALUES ($1, $2, $3)")
        .bind(&token_sha)
        .bind(user_id)
        .bind(expires_at)
        .execute(&mut *tx)
        .await?;

    let me = fetch_me(&mut tx, user_id).await?;
    tx.commit().await?;

    let cookie = issue_session_cookie(
        token,
        state.config.cookie_secure,
        state.config.session_ttl_hours,
    );
    Ok((jar.add(cookie), Json(me)))
}

pub async fn logout(
    State(state): State<AppState>,
    session: AuthSession,
    jar: CookieJar,
) -> ApiResult<(CookieJar, StatusCode)> {
    sqlx::query("DELETE FROM sessions WHERE token_sha256 = $1")
        .bind(&session.token_sha256)
        .execute(&state.pool)
        .await?;
    let removal = Cookie::build((SESSION_COOKIE_NAME, ""))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Strict)
        .secure(state.config.cookie_secure)
        .max_age(time::Duration::ZERO)
        .build();
    Ok((jar.add(removal), StatusCode::NO_CONTENT))
}

pub async fn me(
    State(state): State<AppState>,
    session: AuthSession,
) -> ApiResult<Json<AuthMeResponse>> {
    let mut tx = state.pool.begin().await?;
    let me = fetch_me(&mut tx, session.user_id).await?;
    tx.commit().await?;
    Ok(Json(me))
}

pub async fn update_backups(
    State(state): State<AppState>,
    session: AuthSession,
    Json(req): Json<UpdateBackupRequest>,
) -> ApiResult<StatusCode> {
    let backup_prf = req
        .key_backup_prf_b64
        .as_deref()
        .map(|s| decode_b64(s, "key_backup_prf_b64"))
        .transpose()?;
    let backup_pw = req
        .key_backup_passphrase_b64
        .as_deref()
        .map(|s| decode_b64(s, "key_backup_passphrase_b64"))
        .transpose()?;

    sqlx::query(
        r#"
        UPDATE users
        SET key_backup_prf = COALESCE($1, key_backup_prf),
            key_backup_passphrase = COALESCE($2, key_backup_passphrase)
        WHERE id = $3
        "#,
    )
    .bind(backup_prf)
    .bind(backup_pw)
    .bind(session.user_id)
    .execute(&state.pool)
    .await?;

    Ok(StatusCode::NO_CONTENT)
}

async fn fetch_me(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
) -> ApiResult<AuthMeResponse> {
    let row: Option<(
        Vec<u8>,
        String,
        Vec<u8>,
        Vec<u8>,
        Option<Vec<u8>>,
        Vec<u8>,
        Option<Vec<u8>>,
    )> = sqlx::query_as(
        r#"
        SELECT webauthn_user_handle, cipher_suite, identity_enc_pub, identity_sig_pub,
               key_backup_prf, key_backup_recovery, key_backup_passphrase
        FROM users WHERE id = $1
        "#,
    )
    .bind(user_id)
    .fetch_optional(&mut **tx)
    .await?;

    let Some((handle, suite, enc_pub, sig_pub, prf, rec, pw)) = row else {
        return Err(ApiError::Unauthorized);
    };

    Ok(AuthMeResponse {
        user_id,
        user_handle_b64: encode_b64(&handle),
        cipher_suite: suite,
        identity_enc_pub_b64: encode_b64(&enc_pub),
        identity_sig_pub_b64: encode_b64(&sig_pub),
        key_backup_prf_b64: prf.as_deref().map(encode_b64),
        key_backup_recovery_b64: encode_b64(&rec),
        key_backup_passphrase_b64: pw.as_deref().map(encode_b64),
    })
}

trait LogErrExt {
    fn into_reason_log(self, err: &dyn std::fmt::Display) -> Self;
}

impl LogErrExt for ApiError {
    fn into_reason_log(self, err: &dyn std::fmt::Display) -> Self {
        tracing::warn!(reason = %err, "webauthn authentication rejected");
        self
    }
}
