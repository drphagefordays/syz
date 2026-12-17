//! H8: rate limiting for unauthenticated endpoints (registration, login and
//! invite claiming), which otherwise let anyone fill `webauthn_challenges`.
//!
//! A fixed-window counter per client IP plus one global window. The client IP
//! is the TCP peer, or the first `X-Forwarded-For` hop when
//! `SYZ_TRUST_PROXY=true` (only enable that behind a proxy you control, e.g.
//! `tailscale serve`). The database additionally caps outstanding challenges
//! (see `routes::auth::MAX_OUTSTANDING_CHALLENGES`), so the table stays bounded
//! even if many source addresses are used.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Mutex,
    time::{Duration, Instant},
};

use axum::{
    extract::{ConnectInfo, Request, State},
    http::{header::RETRY_AFTER, HeaderValue, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};

use crate::db::AppState;

const WINDOW: Duration = Duration::from_secs(60);
const MAX_TRACKED_IPS: usize = 50_000;

#[derive(Debug)]
pub struct RateLimiter {
    per_ip_limit: u32,
    global_limit: u32,
    inner: Mutex<Inner>,
}

#[derive(Debug)]
struct Inner {
    per_ip: HashMap<IpAddr, (Instant, u32)>,
    global: (Instant, u32),
}

impl RateLimiter {
    pub fn new(per_ip_limit: u32, global_limit: u32) -> Self {
        Self {
            per_ip_limit,
            global_limit,
            inner: Mutex::new(Inner {
                per_ip: HashMap::new(),
                global: (Instant::now(), 0),
            }),
        }
    }

    /// Returns false when the request must be rejected.
    pub fn check(&self, ip: IpAddr) -> bool {
        self.check_at(ip, Instant::now())
    }

    fn check_at(&self, ip: IpAddr, now: Instant) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if now.duration_since(inner.global.0) >= WINDOW {
            inner.global = (now, 0);
        }
        if inner.global.1 >= self.global_limit {
            return false;
        }
        if inner.per_ip.len() >= MAX_TRACKED_IPS {
            inner
                .per_ip
                .retain(|_, (start, _)| now.duration_since(*start) < WINDOW);
        }
        let entry = inner.per_ip.entry(ip).or_insert((now, 0));
        if now.duration_since(entry.0) >= WINDOW {
            *entry = (now, 0);
        }
        if entry.1 >= self.per_ip_limit {
            return false;
        }
        entry.1 += 1;
        inner.global.1 += 1;
        true
    }
}

fn client_ip(req: &Request, trust_proxy: bool) -> IpAddr {
    if trust_proxy {
        if let Some(ip) = req
            .headers()
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .and_then(|v| v.trim().parse::<IpAddr>().ok())
        {
            return ip;
        }
    }
    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
}

pub async fn limit_unauthenticated(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let ip = client_ip(&req, state.config.trust_proxy);
    if !state.rate_limiter.check(ip) {
        let mut res = (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({
                "error": { "code": "RATE_LIMITED", "message": "Too many requests. Try again in a minute." }
            })),
        )
            .into_response();
        res.headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from_static("60"));
        return res;
    }
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_ip_and_global_windows() {
        let rl = RateLimiter::new(2, 3);
        let t0 = Instant::now();
        let a: IpAddr = "10.0.0.1".parse().unwrap();
        let b: IpAddr = "10.0.0.2".parse().unwrap();
        assert!(rl.check_at(a, t0));
        assert!(rl.check_at(a, t0));
        assert!(!rl.check_at(a, t0), "per-ip limit");
        assert!(rl.check_at(b, t0));
        assert!(!rl.check_at(b, t0), "global limit");
        let t1 = t0 + WINDOW;
        assert!(rl.check_at(a, t1), "window resets");
    }
}
