use std::net::SocketAddr;
use url::Url;

#[derive(Debug, Clone)]
pub struct Config {
    pub bind_addr: SocketAddr,
    /// Runtime Postgres URL using the non-superuser `syz_app` role (FORCE RLS).
    pub database_url: String,
    /// Optional owner Postgres URL used exclusively to run migrations on startup.
    pub migration_database_url: Option<String>,
    pub rp_id: String,
    pub rp_origin: Url,
    pub rp_name: String,
    pub cookie_secure: bool,
    pub session_ttl_hours: i64,
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let bind_addr: SocketAddr = std::env::var("SYZ_BIND_ADDR")
            .unwrap_or_else(|_| "127.0.0.1:8080".to_string())
            .parse()
            .map_err(|e| format!("Invalid SYZ_BIND_ADDR: {e}"))?;

        let database_url = std::env::var("DATABASE_URL")
            .map_err(|_| "DATABASE_URL must be set (pointing to syz_app role)".to_string())?;

        let migration_database_url = std::env::var("SYZ_MIGRATION_DATABASE_URL").ok();

        let rp_id = std::env::var("SYZ_RP_ID").unwrap_or_else(|_| "localhost".to_string());
        let rp_origin_raw =
            std::env::var("SYZ_RP_ORIGIN").unwrap_or_else(|_| "http://localhost:8080".to_string());
        let rp_origin =
            Url::parse(&rp_origin_raw).map_err(|e| format!("Invalid SYZ_RP_ORIGIN: {e}"))?;
        let rp_name = std::env::var("SYZ_RP_NAME").unwrap_or_else(|_| "Syz".to_string());

        let cookie_secure = std::env::var("SYZ_COOKIE_SECURE")
            .map(|v| v == "true" || v == "1")
            .unwrap_or(false);

        let session_ttl_hours: i64 = std::env::var("SYZ_SESSION_TTL_HOURS")
            .unwrap_or_else(|_| "168".to_string())
            .parse()
            .unwrap_or(168);

        Ok(Self {
            bind_addr,
            database_url,
            migration_database_url,
            rp_id,
            rp_origin,
            rp_name,
            cookie_secure,
            session_ttl_hours,
        })
    }
}
