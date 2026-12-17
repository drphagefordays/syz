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
    middleware::auth::{
        hash_token, session_cookie_name, session_token_from_jar, AuthSession,
        SECURE_SESSION_COOKIE_NAME, SESSION_COOKIE_NAME,
    },
    models::{decode_b64_bounded, encode_b64, CIPHER_SUITE_V1},
};

/// H8: hard cap on unexpired, unconsumed WebAuthn challenges.
pub const MAX_OUTSTANDING_CHALLENGES: i64 = 10_000;
/// M4: identity key backups are a few hundred bytes; 8 KiB is generous.
const MAX_BACKUP_BYTES: usize = 8 * 1024;
/// SPKI-encoded P-256 public keys are 91 bytes; raw points 65.
const MAX_PUBKEY_BYTES: usize = 256;
/// M4: replacing key backups requires a passkey ceremony this recent.
const STEP_UP_MINUTES: i64 = 10;

async fn ensure_challenge_capacity(state: &AppState) -> ApiResult<()> {
    let outstanding: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM webauthn_challenges WHERE expires_at > now()")
            .fetch_one(&state.pool)
            .await?;
    if outstanding >= MAX_OUTSTANDING_CHALLENGES {
        return Err(ApiError::conflict(
            "RATE_LIMITED",
            "Too many sign-in attempts in progress. Try again shortly.",
        ));
    }
    Ok(())
}

/// H9: consume a challenge in its own autocommit statement, so a failed
/// verification later can never roll the DELETE back and make it replayable.
async fn consume_challenge(
    state: &AppState,
    challenge_id: Uuid,
    kind: &str,
) -> ApiResult<Option<serde_json::Value>> {
    Ok(sqlx::query_scalar(
        "DELETE FROM webauthn_challenges WHERE id = $1 AND kind = $2 AND expires_at > now() RETURNING state_json",
    )
    .bind(challenge_id)
    .bind(kind)
    .fetch_optional(&state.pool)
    .await?)
}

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
    Cookie::build((session_cookie_name(secure), token))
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
    ensure_challenge_capacity(&state).await?;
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
        // Defence in depth: never rely on the crate default for UV.
        sel.user_verification = UserVerificationPolicy::Required;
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
    let enc_pub = decode_b64_bounded(
        &req.identity_enc_pub_b64,
        "identity_enc_pub_b64",
        MAX_PUBKEY_BYTES,
    )?;
    let sig_pub = decode_b64_bounded(
        &req.identity_sig_pub_b64,
        "identity_sig_pub_b64",
        MAX_PUBKEY_BYTES,
    )?;
    let backup_rec = decode_b64_bounded(
        &req.key_backup_recovery_b64,
        "key_backup_recovery_b64",
        MAX_BACKUP_BYTES,
    )?;
    let backup_prf = req
        .key_backup_prf_b64
        .as_deref()
        .map(|s| decode_b64_bounded(s, "key_backup_prf_b64", MAX_BACKUP_BYTES))
        .transpose()?;
    let backup_pw = req
        .key_backup_passphrase_b64
        .as_deref()
        .map(|s| decode_b64_bounded(s, "key_backup_passphrase_b64", MAX_BACKUP_BYTES))
        .transpose()?;

    let Some(stored) = consume_challenge(&state, req.challenge_id, "register").await? else {
        return Err(ApiError::BadRequest(
            "Registration challenge expired or invalid".to_string(),
        ));
    };

    let user_id: Uuid = serde_json::from_value(stored["user_id"].clone())
        .map_err(|_| ApiError::Internal("corrupt challenge user_id".to_string()))?;
    let reg_state: PasskeyRegistration = serde_json::from_value(stored["reg"].clone())
        .map_err(|_| ApiError::Internal("corrupt registration state".to_string()))?;

    // L2: log the library error, return a generic message.
    let passkey = state
        .webauthn
        .finish_passkey_registration(&req.credential, &reg_state)
        .map_err(|e| {
            tracing::warn!(reason = %e, "passkey registration rejected");
            ApiError::BadRequest("Passkey verification failed".to_string())
        })?;

    let mut tx = state.pool.begin().await?;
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
    ensure_challenge_capacity(&state).await?;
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
    let Some(stored) = consume_challenge(&state, req.challenge_id, "authenticate").await? else {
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

    // H9: lock the passkey row so concurrent logins cannot race the signature
    // counter update.
    let mut tx = state.pool.begin().await?;
    let pk_row: Option<(Uuid, serde_json::Value)> = sqlx::query_as(
        "SELECT id, passkey_json FROM passkeys WHERE user_id = $1 AND credential_id = $2 FOR UPDATE",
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

    let me = fetch_me(&mut *tx, user_id).await?;
    tx.commit().await?;

    let cookie = issue_session_cookie(
        token,
        state.config.cookie_secure,
        state.config.session_ttl_hours,
    );
    Ok((jar.add(cookie), Json(me)))
}

/// L1: logout always succeeds and always clears the cookie, also when the
/// session already expired (it used to answer 401 and leave the cookie).
pub async fn logout(
    State(state): State<AppState>,
    jar: CookieJar,
) -> ApiResult<(CookieJar, StatusCode)> {
    if let Some(token) = session_token_from_jar(&jar) {
        sqlx::query("DELETE FROM sessions WHERE token_sha256 = $1")
            .bind(hash_token(&token))
            .execute(&state.pool)
            .await?;
    }
    let mut jar = jar;
    for (name, secure) in [
        (SESSION_COOKIE_NAME, state.config.cookie_secure),
        (SECURE_SESSION_COOKIE_NAME, true),
    ] {
        let removal = Cookie::build((name, ""))
            .path("/")
            .http_only(true)
            .same_site(SameSite::Strict)
            .secure(secure)
            .max_age(time::Duration::ZERO)
            .build();
        jar = jar.add(removal);
    }
    Ok((jar, StatusCode::NO_CONTENT))
}

pub async fn me(
    State(state): State<AppState>,
    session: AuthSession,
) -> ApiResult<Json<AuthMeResponse>> {
    // L3: a single read needs no transaction.
    Ok(Json(fetch_me(&state.pool, session.user_id).await?))
}

/// M4: replacing a key backup can lock a user out of their keys (or let a
/// session thief swap in a backup they can open), so it requires a recent
/// passkey ceremony and bounded input.
pub async fn update_backups(
    State(state): State<AppState>,
    session: AuthSession,
    Json(req): Json<UpdateBackupRequest>,
) -> ApiResult<StatusCode> {
    if Utc::now() - session.created_at > Duration::minutes(STEP_UP_MINUTES) {
        return Err(ApiError::Forbidden(
            "Sign in again with your passkey to change key backups".to_string(),
        ));
    }
    let backup_prf = req
        .key_backup_prf_b64
        .as_deref()
        .map(|s| decode_b64_bounded(s, "key_backup_prf_b64", MAX_BACKUP_BYTES))
        .transpose()?;
    let backup_pw = req
        .key_backup_passphrase_b64
        .as_deref()
        .map(|s| decode_b64_bounded(s, "key_backup_passphrase_b64", MAX_BACKUP_BYTES))
        .transpose()?;
    if backup_prf.is_none() && backup_pw.is_none() {
        return Err(ApiError::BadRequest("No backup supplied".to_string()));
    }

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

async fn fetch_me<'e, E>(executor: E, user_id: Uuid) -> ApiResult<AuthMeResponse>
where
    E: sqlx::PgExecutor<'e>,
{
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
    .fetch_optional(executor)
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
