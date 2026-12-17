use std::net::SocketAddr;
use url::Url;

#[derive(Debug, Clone)]
pub struct Config {
    pub bind_addr: SocketAddr,
    /// Runtime Postgres URL using the non-superuser `syz_app` role (FORCE RLS).
    pub database_url: String,
    /// Optional owner Postgres URL. Prefer the separate `syz-server migrate`
    /// command (H12); when set for `serve`, migrations run once at startup and
    /// the value is dropped from the config afterwards.
    pub migration_database_url: Option<String>,
    pub rp_id: String,
    pub rp_origin: Url,
    pub rp_name: String,
    /// M2: defaults to true when `SYZ_RP_ORIGIN` is https.
    pub cookie_secure: bool,
    pub session_ttl_hours: i64,
    /// Extra origins accepted by the CSRF check (comma separated, exact match).
    pub allowed_origins: Vec<String>,
    /// Trust the first `X-Forwarded-For` hop for rate limiting (H8).
    pub trust_proxy: bool,
    /// Requests per minute per client IP on unauthenticated auth endpoints.
    pub auth_rate_per_ip: u32,
    /// Requests per minute in total on unauthenticated auth endpoints.
    pub auth_rate_global: u32,
}

fn origin_string(url: &Url) -> String {
    url.origin().ascii_serialization()
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let bind_addr: SocketAddr = std::env::var("SYZ_BIND_ADDR")
            .unwrap_or_else(|_| "127.0.0.1:8080".to_string())
            .parse()
            .map_err(|e| format!("Invalid SYZ_BIND_ADDR: {e}"))?;

        let database_url = std::env::var("DATABASE_URL")
            .map_err(|_| "DATABASE_URL must be set (pointing to syz_app role)".to_string())?;

        let migration_database_url = std::env::var("SYZ_MIGRATION_DATABASE_URL")
            .ok()
            .filter(|v| !v.trim().is_empty());

        let rp_id = std::env::var("SYZ_RP_ID").unwrap_or_else(|_| "localhost".to_string());
        let rp_origin_raw =
            std::env::var("SYZ_RP_ORIGIN").unwrap_or_else(|_| "http://localhost:8080".to_string());
        let rp_origin =
            Url::parse(&rp_origin_raw).map_err(|e| format!("Invalid SYZ_RP_ORIGIN: {e}"))?;
        let rp_name = std::env::var("SYZ_RP_NAME").unwrap_or_else(|_| "Syz".to_string());

        let https = rp_origin.scheme() == "https";
        let cookie_secure = match std::env::var("SYZ_COOKIE_SECURE") {
            Ok(v) if !v.trim().is_empty() => {
                matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes")
            }
            _ => https,
        };

        let session_ttl_hours: i64 = std::env::var("SYZ_SESSION_TTL_HOURS")
            .unwrap_or_else(|_| "168".to_string())
            .parse()
            .unwrap_or(168)
            .clamp(1, 24 * 90);

        let allowed_origins = std::env::var("SYZ_ALLOWED_ORIGINS")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .collect();

        let trust_proxy = std::env::var("SYZ_TRUST_PROXY")
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes"))
            .unwrap_or(false);

        let auth_rate_per_ip = std::env::var("SYZ_AUTH_RATE_PER_IP")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(30);
        let auth_rate_global = std::env::var("SYZ_AUTH_RATE_GLOBAL")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(600);

        Ok(Self {
            bind_addr,
            database_url,
            migration_database_url,
            rp_id,
            rp_origin,
            rp_name,
            cookie_secure,
            session_ttl_hours,
            allowed_origins,
            trust_proxy,
            auth_rate_per_ip,
            auth_rate_global,
        })
    }

    /// True if `origin` (scheme://host[:port], no trailing slash) may send
    /// state-changing requests.
    pub fn is_allowed_origin(&self, origin: &str) -> bool {
        origin == origin_string(&self.rp_origin) || self.allowed_origins.iter().any(|o| o == origin)
    }

    /// Non-fatal deployment warnings logged at startup.
    pub fn warnings(&self) -> Vec<String> {
        let mut w = Vec::new();
        if self.rp_origin.scheme() == "https" && !self.cookie_secure {
            w.push(
                "SYZ_COOKIE_SECURE=false while SYZ_RP_ORIGIN is https: session cookies will not be marked Secure"
                    .to_string(),
            );
        }
        w
    }
}
