//! Opt-in local username/password sign-in for the OAuth facade.
//!
//! This is an independent alternative to the upstream IdP: accounts live in
//! SQLite, passwords are stored as Argon2id PHC strings (random per-account
//! salt), and local credentials are only ever accepted over a POST body on a
//! CSRF-protected, same-origin, TLS-guarded sign-in route. Local grants carry
//! the account's token version so password reset/disable/expiry/bump revoke
//! access tokens, refresh tokens, and unused authorization codes immediately.

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use argon2::Argon2;
use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::HeaderMap;
use axum::http::request::Parts;

use crate::auth::{SCOPE_APPROVALS_ANSWER, SCOPE_STOA_ADMIN, SCOPE_USE};
use crate::config::Config;
use crate::db::Db;
use crate::registry::{self, RegistryKind};
use crate::util::now_secs;

/// Extracts the direct TCP peer address when the server is run with connect
/// info (optional so tests/routers without connect info treat the peer as
/// untrusted, which can only make the guard stricter).
pub struct PeerAddr(pub Option<IpAddr>);

impl<S: Send + Sync> FromRequestParts<S> for PeerAddr {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ci| ci.0.ip());
        Ok(PeerAddr(peer))
    }
}

pub const MIN_PASSWORD_BYTES: usize = 8;
pub const MAX_PASSWORD_BYTES: usize = 256;
pub const MAX_USERNAME_BYTES: usize = 64;
const RATE_MAP_CAP: usize = 4096;

/// Normalize and validate a local username: trimmed, ASCII-lowercased,
/// 1-64 chars of `[a-z0-9._-]`.
pub fn normalize_username(raw: &str) -> anyhow::Result<String> {
    let name = raw.trim().to_ascii_lowercase();
    if name.is_empty() || name.len() > MAX_USERNAME_BYTES {
        anyhow::bail!("username must be 1-{MAX_USERNAME_BYTES} characters");
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        anyhow::bail!("username contains unsupported characters");
    }
    Ok(name)
}

pub fn validate_password_bytes(password: &str) -> anyhow::Result<()> {
    let len = password.len();
    if !(MIN_PASSWORD_BYTES..=MAX_PASSWORD_BYTES).contains(&len) {
        anyhow::bail!("password must be {MIN_PASSWORD_BYTES}-{MAX_PASSWORD_BYTES} bytes");
    }
    if password.contains('\0') {
        anyhow::bail!("password contains a NUL byte");
    }
    Ok(())
}

/// Hash a password with Argon2id and a fresh random salt (encoded as a PHC
/// string, so the algorithm, parameters, salt, and hash are self-describing).
pub fn hash_password(password: &str) -> anyhow::Result<String> {
    validate_password_bytes(password)?;
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| anyhow::anyhow!("password hashing failed: {e}"))
}

pub fn verify_password(password: &str, phc: &str) -> bool {
    if password.len() > MAX_PASSWORD_BYTES {
        return false;
    }
    match PasswordHash::new(phc) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

/// A valid Argon2id hash used for unknown usernames so the unknown-user path
/// performs the same work as the wrong-password path.
static DUMMY_HASH: LazyLock<String> = LazyLock::new(|| {
    hash_password("dummy-password-for-unknown-user").unwrap_or_else(|_| String::new())
});

/// Process-wide cap on concurrent Argon2 work. Reservations are bounded per
/// client and account before any hashing, and this semaphore additionally keeps
/// memory/CPU used by queued Argon2 verifications bounded under saturation.
pub const MAX_CONCURRENT_ARGON2: usize = 4;
static ARGON2_SEMAPHORE: LazyLock<Arc<tokio::sync::Semaphore>> =
    LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_ARGON2)));

async fn acquire_argon2_permit() -> Option<tokio::sync::OwnedSemaphorePermit> {
    ARGON2_SEMAPHORE.clone().acquire_owned().await.ok()
}

pub async fn verify_password_async(password: String, phc: String) -> bool {
    let Some(permit) = acquire_argon2_permit().await else {
        return false;
    };
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        verify_password(&password, &phc)
    })
    .await
    .unwrap_or(false)
}

pub async fn dummy_verify_async(password: String) {
    let hash = DUMMY_HASH.clone();
    let Some(permit) = acquire_argon2_permit().await else {
        return;
    };
    let _ = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        verify_password(&password, &hash)
    })
    .await;
}

/// Scopes a local account may be configured with. Defaults to `opencode.use`;
/// `opencode.admin` and `stoa.admin` only when explicitly listed (`stoa.admin`
/// lets the account sign in to the admin UI, and OAuth never grants it, see
/// `local_grant_scopes`); `approvals.answer` is never available to local
/// accounts; unknown/non-compiled scopes are rejected.
pub fn allowed_local_scopes(raw: &[String]) -> anyhow::Result<Vec<String>> {
    let facade = crate::oauth::facade_scopes();
    let mut out: Vec<String> = Vec::new();
    if raw.is_empty() {
        out.push(SCOPE_USE.to_string());
        return Ok(out);
    }
    for scope in raw {
        let scope = scope.trim();
        if scope.is_empty() {
            continue;
        }
        if scope == SCOPE_APPROVALS_ANSWER {
            anyhow::bail!("{SCOPE_APPROVALS_ANSWER} is never grantable to local accounts");
        }
        if !facade.contains(&scope) && scope != SCOPE_STOA_ADMIN {
            anyhow::bail!("unsupported scope for local accounts");
        }
        if !out.iter().any(|s| s == scope) {
            out.push(scope.to_string());
        }
    }
    if out.is_empty() {
        out.push(SCOPE_USE.to_string());
    }
    Ok(out)
}

/// Defensive filter applied when reading account scopes from storage.
fn effective_local_allowed(allowed: &[String]) -> Vec<String> {
    let facade = crate::oauth::facade_scopes();
    allowed
        .iter()
        .filter(|s| s.as_str() != SCOPE_APPROVALS_ANSWER && facade.iter().any(|f| f == &s.as_str()))
        .cloned()
        .collect()
}

/// Explicit intersection of requested scopes with a local account's allowed
/// scopes. No scope requested grants only `opencode.use` (if allowed), never
/// admin; admin is granted only when explicitly requested and allowed (and
/// then implies use); `approvals.answer` is never granted.
pub fn local_grant_scopes(requested: &[String], allowed: &[String]) -> Vec<String> {
    let allowed = effective_local_allowed(allowed);
    let mut granted: Vec<String> = Vec::new();
    if requested.is_empty() {
        if allowed.iter().any(|s| s == SCOPE_USE) {
            granted.push(SCOPE_USE.to_string());
        }
        return granted;
    }
    for scope in requested {
        if scope == SCOPE_APPROVALS_ANSWER {
            continue;
        }
        if allowed.iter().any(|s| s == scope) && !granted.iter().any(|s| s == scope) {
            granted.push(scope.clone());
        }
    }
    // Requesting an allowed module admin implies its use scope, matching the
    // facade's normal semantics, but only for the explicitly requested module.
    #[allow(unused_mut)]
    let mut pairs = vec![
        (crate::auth::SCOPE_ADMIN, crate::auth::SCOPE_USE),
        (
            crate::auth::SCOPE_KNOCK_ADMIN,
            crate::auth::SCOPE_KNOCK_SEND,
        ),
        (crate::auth::SCOPE_OPENBOT_ADMIN, crate::auth::SCOPE_OPENBOT),
        (
            crate::auth::SCOPE_INSTABOX_ADMIN,
            crate::auth::SCOPE_INSTABOX,
        ),
    ];
    #[cfg(feature = "krino")]
    pairs.push((crate::auth::SCOPE_KRINO_ADMIN, crate::auth::SCOPE_KRINO_USE));
    for (admin, use_scope) in pairs {
        if granted.iter().any(|s| s == admin)
            && allowed.iter().any(|s| s == use_scope)
            && !granted.iter().any(|s| s == use_scope)
        {
            granted.push(use_scope.to_string());
        }
    }
    granted
}

// ---- trusted proxy / TLS / origin guard ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardError {
    UntrustedForwardedHeader,
    UnsupportedForwardedHeader,
    HttpsRequired,
    OriginRequired,
    OriginMismatch,
}

impl GuardError {
    pub fn error_code(self) -> &'static str {
        match self {
            GuardError::UntrustedForwardedHeader => "untrusted_proxy_header",
            GuardError::UnsupportedForwardedHeader => "unsupported_proxy_header",
            GuardError::HttpsRequired => "https_required",
            GuardError::OriginRequired | GuardError::OriginMismatch => "origin_denied",
        }
    }
    pub fn description(self) -> &'static str {
        match self {
            GuardError::UntrustedForwardedHeader => {
                "forwarded headers are only accepted from a trusted proxy"
            }
            GuardError::UnsupportedForwardedHeader => {
                "trusted proxies may supply only a single X-Forwarded-For and/or X-Forwarded-Proto header"
            }
            GuardError::HttpsRequired => "local sign-in requires HTTPS",
            GuardError::OriginRequired => "same-origin Origin or Referer header required",
            GuardError::OriginMismatch => "request origin does not match this server",
        }
    }
}

fn parse_ip(raw: &str) -> Option<IpAddr> {
    raw.trim().parse::<IpAddr>().ok()
}

/// Match an IP against an IP or IPv4/IPv6 CIDR entry.
fn cidr_matches(entry: &str, ip: IpAddr) -> bool {
    let entry = entry.trim();
    let (addr_part, prefix_part) = match entry.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (entry, None),
    };
    let Some(net) = parse_ip(addr_part) else {
        return false;
    };
    match (net, ip) {
        (IpAddr::V4(net), IpAddr::V4(ip)) => {
            let bits: u32 = prefix_part.and_then(|p| p.parse().ok()).unwrap_or(32);
            if bits > 32 {
                return false;
            }
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            (u32::from(net) & mask) == (u32::from(ip) & mask)
        }
        (IpAddr::V6(net), IpAddr::V6(ip)) => {
            let bits: u32 = prefix_part.and_then(|p| p.parse().ok()).unwrap_or(128);
            if bits > 128 {
                return false;
            }
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits)
            };
            (u128::from(net) & mask) == (u128::from(ip) & mask)
        }
        _ => false,
    }
}

pub fn proxy_trusted(peer: Option<IpAddr>, trusted_proxies: &[String]) -> bool {
    match peer {
        Some(ip) => trusted_proxies.iter().any(|entry| cidr_matches(entry, ip)),
        None => false,
    }
}

fn is_forwarded_header(name: &str) -> bool {
    name == "forwarded"
        || name == "via"
        || name == "x-client-ip"
        || name == "x-real-ip"
        || name == "true-client-ip"
        || name == "cf-connecting-ip"
        || name.starts_with("x-forwarded-")
}

fn is_supported_forwarded_header(name: &str) -> bool {
    matches!(name, "x-forwarded-for" | "x-forwarded-proto")
}

fn has_forwarded_header(headers: &HeaderMap) -> bool {
    headers
        .keys()
        .any(|name| is_forwarded_header(name.as_str()))
}

fn has_unsupported_forwarded_header(headers: &HeaderMap) -> bool {
    headers.keys().any(|name| {
        let name = name.as_str();
        is_forwarded_header(name) && !is_supported_forwarded_header(name)
    })
}

fn forwarded_header_str<'a>(
    headers: &'a HeaderMap,
    name: &str,
) -> Result<Option<&'a str>, GuardError> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(GuardError::UnsupportedForwardedHeader);
    }
    first
        .to_str()
        .map(Some)
        .map_err(|_| GuardError::UnsupportedForwardedHeader)
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

fn base_host_is_loopback(cfg: &Config) -> bool {
    let Ok(url) = url::Url::parse(&cfg.base_url) else {
        return false;
    };
    match url.host() {
        Some(url::Host::Domain(h)) => h.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

fn base_scheme(cfg: &Config) -> Option<String> {
    url::Url::parse(&cfg.base_url)
        .ok()
        .map(|u| u.scheme().to_ascii_lowercase())
}

/// Whether a listen address string refers only to the loopback interface.
pub fn bind_is_loopback(bind: &str) -> bool {
    let host = if let Some(rest) = bind.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else if let Some((h, _port)) = bind.rsplit_once(':') {
        h
    } else {
        bind
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// The cleartext loopback exception is only safe when the deployment is
/// configured for loopback HTTP *and* the server itself is bound to loopback.
pub fn validate_local_auth_bind(cfg: &Config) -> anyhow::Result<()> {
    if !cfg.local_auth_enabled {
        return Ok(());
    }
    if base_host_is_loopback(cfg)
        && base_scheme(cfg).as_deref() == Some("http")
        && !bind_is_loopback(&cfg.bind)
    {
        anyhow::bail!(
            "loopback HTTP local sign-in requires a loopback bind address (got {})",
            cfg.bind
        );
    }
    Ok(())
}

/// The cleartext loopback exception is only for direct loopback requests on
/// a deployment configured for loopback HTTP, bound to loopback, and whose
/// peer is not explicitly configured as a trusted proxy (even when the peer
/// sends no forwarding headers).
fn loopback_http_allowed(cfg: &Config, headers: &HeaderMap, peer: Option<IpAddr>) -> bool {
    base_host_is_loopback(cfg)
        && peer.is_some_and(|ip| ip.is_loopback())
        && !proxy_trusted(peer, &cfg.trusted_proxies)
        && !has_forwarded_header(headers)
}

/// Enforce the transport guard: forwarded headers are only accepted from
/// configured trusted proxies, and only the single-valued
/// `X-Forwarded-For` / `X-Forwarded-Proto` convention is supported (first
/// comma-separated value wins). Other forwarding headers are rejected.
/// HTTPS is required except for direct loopback requests on a loopback-bound
/// HTTP deployment. Returns the effective external scheme (`http` or
/// `https`).
pub fn check_transport(
    cfg: &Config,
    headers: &HeaderMap,
    peer: Option<IpAddr>,
) -> Result<&'static str, GuardError> {
    let trusted = proxy_trusted(peer, &cfg.trusted_proxies);
    if has_forwarded_header(headers) && !trusted {
        return Err(GuardError::UntrustedForwardedHeader);
    }
    if trusted && has_unsupported_forwarded_header(headers) {
        return Err(GuardError::UnsupportedForwardedHeader);
    }
    let forwarded_for = if trusted {
        forwarded_header_str(headers, "x-forwarded-for")?
    } else {
        None
    };
    let forwarded_proto = if trusted {
        forwarded_header_str(headers, "x-forwarded-proto")?
    } else {
        None
    };
    if let Some(xff) = forwarded_for {
        let mut parts = xff.split(',');
        let first_valid = parts
            .next()
            .map(str::trim)
            .is_some_and(|first| first.parse::<IpAddr>().is_ok());
        if !first_valid || !parts.all(|part| part.trim().parse::<IpAddr>().is_ok()) {
            return Err(GuardError::UnsupportedForwardedHeader);
        }
    }
    let forwarded_proto = match forwarded_proto {
        Some(raw) => {
            let mut parts = raw.split(',');
            let first = parts
                .next()
                .map(str::trim)
                .unwrap_or("")
                .to_ascii_lowercase();
            let supported = |value: &str| matches!(value, "http" | "https");
            if !supported(&first) || !parts.all(|part| supported(&part.trim().to_ascii_lowercase()))
            {
                return Err(GuardError::UnsupportedForwardedHeader);
            }
            Some(first)
        }
        None => None,
    };
    let scheme = match forwarded_proto.as_deref() {
        Some("https") => "https",
        Some("http") => "http",
        Some(_) => return Err(GuardError::UnsupportedForwardedHeader),
        None => match base_scheme(cfg).as_deref() {
            Some("https") => "https",
            _ => "http",
        },
    };
    if scheme == "http" && !loopback_http_allowed(cfg, headers, peer) {
        return Err(GuardError::HttpsRequired);
    }
    Ok(scheme)
}

/// Expected external origin for this deployment (`scheme://host[:port]`).
pub fn expected_origin(
    cfg: &Config,
    headers: &HeaderMap,
    peer: Option<IpAddr>,
) -> Result<String, GuardError> {
    let scheme = check_transport(cfg, headers, peer)?;
    let url = url::Url::parse(&cfg.base_url).map_err(|_| GuardError::HttpsRequired)?;
    let host = match url.host() {
        Some(url::Host::Ipv6(ip)) => format!("[{ip}]"),
        Some(h) => h.to_string(),
        None => return Err(GuardError::HttpsRequired),
    };
    let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
    Ok(format!("{scheme}://{host}{port}"))
}

/// Require the browser request to carry a same-origin `Origin` (or, when
/// absent, a same-origin `Referer`). Works together with the hidden per-
/// pending-auth CSRF token.
pub fn check_origin(
    cfg: &Config,
    headers: &HeaderMap,
    peer: Option<IpAddr>,
) -> Result<String, GuardError> {
    let expected = expected_origin(cfg, headers, peer)?;
    if let Some(origin) = header_str(headers, "origin") {
        if origin
            .trim()
            .trim_end_matches('/')
            .eq_ignore_ascii_case(&expected)
        {
            return Ok(expected);
        }
        return Err(GuardError::OriginMismatch);
    }
    if let Some(referer) = header_str(headers, "referer") {
        if let Ok(u) = url::Url::parse(referer) {
            let scheme = u.scheme().to_ascii_lowercase();
            let host = match u.host() {
                Some(url::Host::Ipv6(ip)) => format!("[{ip}]"),
                Some(h) => h.to_string(),
                None => String::new(),
            };
            let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
            if format!("{scheme}://{host}{port}").eq_ignore_ascii_case(&expected) {
                return Ok(expected);
            }
        }
        return Err(GuardError::OriginMismatch);
    }
    Err(GuardError::OriginRequired)
}

/// Best-effort client key for rate limiting: trusted proxy `X-Forwarded-For`
/// first hop, otherwise the direct peer address.
pub fn client_ip_key(cfg: &Config, headers: &HeaderMap, peer: Option<IpAddr>) -> String {
    if proxy_trusted(peer, &cfg.trusted_proxies)
        && let Some(xff) = header_str(headers, "x-forwarded-for")
        && let Some(first) = xff.split(',').next().map(str::trim)
        && !first.is_empty()
    {
        if let Ok(ip) = first.parse::<IpAddr>() {
            return ip.to_string();
        }
        return first.chars().take(64).collect();
    }
    peer.map(|ip| ip.to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

// ---- bounded in-memory login rate limiter ----

const IP_ATTEMPT_MULTIPLIER: u32 = 4;

pub struct RateLimiter {
    max_identity_attempts: u32,
    max_ip_attempts: u32,
    window: Duration,
    capacity: usize,
    entries: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl RateLimiter {
    pub fn new(max_attempts: u32, window_secs: u64) -> Self {
        let identity = max_attempts.max(1);
        let ip = identity.saturating_mul(IP_ATTEMPT_MULTIPLIER);
        Self::with_limits_and_capacity(identity, ip, window_secs, RATE_MAP_CAP)
    }

    fn with_limits_and_capacity(
        max_identity_attempts: u32,
        max_ip_attempts: u32,
        window_secs: u64,
        capacity: usize,
    ) -> Self {
        RateLimiter {
            max_identity_attempts: max_identity_attempts.max(1),
            max_ip_attempts: max_ip_attempts.max(1),
            window: Duration::from_secs(window_secs.max(1)),
            capacity: capacity.max(1),
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Deterministically drop attempts older than the rolling window; live
    /// buckets are never evicted. If the bounded map is full of live entries,
    /// reservations fail closed instead of evicting another key (so spraying
    /// many usernames cannot reset a targeted account's counter).
    fn prune_expired(&self, entries: &mut HashMap<String, VecDeque<Instant>>, now: Instant) {
        let window = self.window;
        entries.retain(|_, q| {
            while q
                .front()
                .is_some_and(|t| now.saturating_duration_since(*t) > window)
            {
                q.pop_front();
            }
            !q.is_empty()
        });
    }

    /// Atomically reserve one attempt against both the aggregate per-IP and
    /// per-IP+identity bounds before expensive password verification. Both
    /// keys must be under their bounds in the same lock acquisition, so a
    /// concurrent burst cannot over-spend attempts.
    pub fn reserve(&self, ip_key: &str, identity_key: &str) -> bool {
        self.reserve_at(ip_key, identity_key, Instant::now())
    }

    fn reserve_at(&self, ip_key: &str, identity_key: &str, now: Instant) -> bool {
        let mut entries = self.entries.lock().unwrap();
        self.prune_expired(&mut entries, now);
        let checks = [
            (ip_key, self.max_ip_attempts as usize),
            (identity_key, self.max_identity_attempts as usize),
        ];
        for (key, max) in checks {
            if entries.get(key).is_some_and(|q| q.len() >= max) {
                return false;
            }
        }
        let new_keys = checks
            .iter()
            .filter(|(key, _)| !entries.contains_key(*key))
            .count();
        if entries.len().saturating_add(new_keys) > self.capacity {
            return false;
        }
        for (key, _) in checks {
            entries.entry(key.to_string()).or_default().push_back(now);
        }
        true
    }

    /// Clear a successfully authenticated identity's failure history. The
    /// aggregate per-IP reservation remains counted, so a valid login cannot
    /// reset the IP-level attempt history.
    pub fn record_success(&self, identity_key: &str) {
        self.entries.lock().unwrap().remove(identity_key);
    }
}

pub struct LocalAuth {
    pub limiter: RateLimiter,
}

impl LocalAuth {
    pub fn new(config: &Config) -> Self {
        LocalAuth {
            limiter: RateLimiter::new(
                config.local_auth_max_attempts,
                config.local_auth_window_secs,
            ),
        }
    }
}

// ---- secure stdin lifecycle CLI ----

fn read_stdin_line_bounded() -> anyhow::Result<String> {
    use std::io::{BufRead, Read};
    let stdin = std::io::stdin();
    let mut locked = stdin.lock();
    let mut line = String::new();
    let mut limited = locked.by_ref().take((MAX_PASSWORD_BYTES + 4) as u64);
    limited.read_line(&mut line)?;
    if !line.ends_with('\n') && line.len() >= MAX_PASSWORD_BYTES + 4 {
        anyhow::bail!("input is too long");
    }
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    Ok(line)
}

/// Read a password from stdin only (never argv/env). On a TTY echo is
/// disabled via termios and restored afterwards; piped stdin is also accepted
/// for automation/tests. The value is never logged.
fn read_secret_stdin(
    prompt: &str,
    validate: fn(&str) -> anyhow::Result<()>,
) -> anyhow::Result<String> {
    use std::io::{IsTerminal, Write};
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        eprint!("{prompt}");
        let _ = std::io::stderr().flush();
        #[cfg(unix)]
        {
            let mut term: libc::termios = unsafe { std::mem::zeroed() };
            if unsafe { libc::tcgetattr(0, &mut term) } != 0 {
                anyhow::bail!("could not read terminal settings");
            }
            let mut noecho = term;
            noecho.c_lflag &= !libc::ECHO;
            if unsafe { libc::tcsetattr(0, libc::TCSANOW, &noecho) } != 0 {
                anyhow::bail!("could not disable terminal echo");
            }
            let read = read_stdin_line_bounded();
            // Always restore echo, even if reading failed.
            let restore = unsafe { libc::tcsetattr(0, libc::TCSANOW, &term) };
            eprintln!();
            if restore != 0 {
                anyhow::bail!("could not restore terminal echo");
            }
            let password = read?;
            validate(&password)?;
            return Ok(password);
        }
        #[cfg(not(unix))]
        {
            let password = read_stdin_line_bounded()?;
            validate(&password)?;
            return Ok(password);
        }
    }
    let password = read_stdin_line_bounded()?;
    validate(&password)?;
    Ok(password)
}

pub fn read_password_stdin(prompt: &str) -> anyhow::Result<String> {
    read_secret_stdin(prompt, validate_password_bytes)
}

/// Read an API key secret from stdin only (same handling as passwords).
pub fn read_key_stdin(prompt: &str) -> anyhow::Result<String> {
    read_secret_stdin(prompt, crate::registry::validate_key_secret)
}

fn parse_scope_list(raw: &str) -> Vec<String> {
    raw.split(|c: char| c == ',' || c.is_whitespace())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// `admin-key-add --name NAME [--scopes a,b]`: the secret is read from stdin
/// only; it is never generated, echoed or taken from argv.
fn admin_key_add(db: &Db, args: &[String]) -> anyhow::Result<()> {
    let mut name: Option<String> = None;
    let mut scopes = vec![crate::auth::SCOPE_STOA_ADMIN.to_string()];
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--name" => {
                i += 1;
                name = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow::anyhow!("--name requires a value"))?
                        .clone(),
                );
            }
            "--scopes" => {
                i += 1;
                scopes = parse_scope_list(
                    args.get(i)
                        .ok_or_else(|| anyhow::anyhow!("--scopes requires a value"))?,
                );
            }
            _ => anyhow::bail!(
                "usage: admin-key-add --name NAME [--scopes a,b] (the key is read from stdin only)"
            ),
        }
        i += 1;
    }
    let name =
        name.ok_or_else(|| anyhow::anyhow!("usage: admin-key-add --name NAME [--scopes a,b]"))?;
    // Fail on bad name or scopes before asking for the secret.
    registry::validate_name(&name)?;
    let scopes = registry::validate_scopes(&scopes)?;
    let secret = read_key_stdin("Key: ")?;
    let added = registry::add_static_key(db, &name, &scopes, &secret)?;
    println!(
        "added admin key {name} with scopes {}",
        added["scopes"]
            .as_array()
            .map(|a| a
                .iter()
                .filter_map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(","))
            .unwrap_or_default()
    );
    Ok(())
}

/// Handle local account lifecycle subcommands before the server starts.
/// Returns `Ok(true)` when a subcommand ran. Passwords are read only from
/// stdin; output never includes passwords or password hashes.
pub fn maybe_handle_local_user_cli(args: &[String], config: &Config) -> anyhow::Result<bool> {
    let Some(cmd) = args.get(1).map(String::as_str) else {
        return Ok(false);
    };
    if !cmd.starts_with("local-user-") && !cmd.starts_with("admin-key-") {
        return Ok(false);
    }
    let db = Db::open(&config.db_path())?;
    match cmd {
        "admin-key-add" => admin_key_add(&db, args)?,
        "admin-key-list" => {
            if args.len() > 2 {
                anyhow::bail!("usage: admin-key-list");
            }
            for k in db.registry_list(RegistryKind::StaticKey)? {
                println!(
                    "{}\t{}\tscopes={}",
                    k["id"].as_str().unwrap_or_default(),
                    if k["disabled"].as_bool().unwrap_or(false) {
                        "disabled"
                    } else {
                        "active"
                    },
                    k["scopes"]
                        .as_array()
                        .map(|a| a
                            .iter()
                            .filter_map(|s| s.as_str())
                            .collect::<Vec<_>>()
                            .join(","))
                        .unwrap_or_default()
                );
            }
        }
        "admin-key-disable" | "admin-key-enable" => {
            let name = args
                .get(2)
                .ok_or_else(|| anyhow::anyhow!("usage: {cmd} <name>"))?;
            if args.len() > 3 {
                anyhow::bail!("unexpected arguments");
            }
            let disable = cmd == "admin-key-disable";
            registry::set_disabled_unguarded(&db, RegistryKind::StaticKey, name, disable)?;
            println!(
                "{} key {name}",
                if disable { "disabled" } else { "enabled" }
            );
        }
        "local-user-add" => {
            let raw_user = args
                .get(2)
                .ok_or_else(|| anyhow::anyhow!("usage: local-user-add <username> [--scopes a,b] [--expires-at EPOCH] [--expires-in-secs N]"))?;
            let username = normalize_username(raw_user)?;
            let mut scopes_raw: Vec<String> = Vec::new();
            let mut expires_at: Option<i64> = None;
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--scopes" => {
                        i += 1;
                        let v = args
                            .get(i)
                            .ok_or_else(|| anyhow::anyhow!("--scopes requires a value"))?;
                        scopes_raw = parse_scope_list(v);
                    }
                    "--expires-at" => {
                        i += 1;
                        let v = args
                            .get(i)
                            .ok_or_else(|| anyhow::anyhow!("--expires-at requires a value"))?;
                        expires_at = Some(
                            v.parse::<i64>()
                                .map_err(|_| anyhow::anyhow!("--expires-at must be an epoch"))?,
                        );
                    }
                    "--expires-in-secs" => {
                        i += 1;
                        let v = args
                            .get(i)
                            .ok_or_else(|| anyhow::anyhow!("--expires-in-secs requires a value"))?;
                        let secs: i64 = v
                            .parse()
                            .map_err(|_| anyhow::anyhow!("--expires-in-secs must be a number"))?;
                        if secs < 0 {
                            anyhow::bail!("--expires-in-secs must be non-negative");
                        }
                        expires_at = Some(now_secs().saturating_add(secs));
                    }
                    _ => anyhow::bail!("unexpected arguments (passwords are read from stdin only)"),
                }
                i += 1;
            }
            let scopes = allowed_local_scopes(&scopes_raw)?;
            let password = read_password_stdin("Password: ")?;
            let hash = hash_password(&password)?;
            if !db.insert_local_account(&username, &hash, &scopes, expires_at)? {
                anyhow::bail!("local user {username} already exists");
            }
            println!("added local user {username}");
        }
        "local-user-passwd" => {
            let username = normalize_username(
                args.get(2)
                    .ok_or_else(|| anyhow::anyhow!("usage: local-user-passwd <username>"))?,
            )?;
            if args.len() > 3 {
                anyhow::bail!("unexpected arguments (passwords are read from stdin only)");
            }
            let password = read_password_stdin("New password: ")?;
            let hash = hash_password(&password)?;
            if !db.set_local_password(&username, &hash)? {
                anyhow::bail!("unknown local user {username}");
            }
            println!("password updated for local user {username}");
        }
        "local-user-disable" | "local-user-enable" => {
            let username = normalize_username(
                args.get(2)
                    .ok_or_else(|| anyhow::anyhow!("usage: {cmd} <username>"))?,
            )?;
            if args.len() > 3 {
                anyhow::bail!("unexpected arguments");
            }
            let disable = cmd == "local-user-disable";
            if !db.set_local_disabled(&username, disable)? {
                anyhow::bail!("unknown local user {username}");
            }
            println!(
                "{} local user {username}",
                if disable { "disabled" } else { "enabled" }
            );
        }
        "local-user-expire" => {
            let username =
                normalize_username(args.get(2).ok_or_else(|| {
                    anyhow::anyhow!("usage: local-user-expire <username> [EPOCH]")
                })?)?;
            if args.len() > 4 {
                anyhow::bail!("unexpected arguments");
            }
            let expires_at = if let Some(raw) = args.get(3) {
                raw.parse::<i64>()
                    .map_err(|_| anyhow::anyhow!("expiry must be an epoch"))?
            } else {
                now_secs()
            };
            if !db.set_local_expiry(&username, Some(expires_at))? {
                anyhow::bail!("unknown local user {username}");
            }
            println!("expired local user {username}");
        }
        "local-user-list" => {
            if args.len() > 2 {
                anyhow::bail!("usage: local-user-list");
            }
            let now = now_secs();
            for acct in db.list_local_accounts()? {
                let status = if acct.disabled {
                    "disabled"
                } else if acct.expires_at.is_some_and(|e| e <= now) {
                    "expired"
                } else {
                    "active"
                };
                println!(
                    "{}\t{}\tscopes={}\tversion={}",
                    acct.username,
                    status,
                    acct.allowed_scopes.join(","),
                    acct.token_version
                );
            }
        }
        _ => anyhow::bail!("unsupported local-user command"),
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_hash_is_argon2id_with_unique_salts() {
        let a = hash_password("synthetic-fixture-password").unwrap();
        let b = hash_password("synthetic-fixture-password").unwrap();
        assert!(a.starts_with("$argon2id$"), "{a}");
        assert!(a != b, "salt must be fresh per hash");
        assert!(verify_password("synthetic-fixture-password", &a));
        assert!(!verify_password("wrong-password", &a));
        assert!(!verify_password("synthetic-fixture-password", "not-a-phc"));
    }

    #[test]
    fn local_scopes_never_implicit_admin_or_approvals() {
        let allowed = vec![SCOPE_USE.to_string(), crate::auth::SCOPE_ADMIN.to_string()];
        // No scopes requested: use only, never admin.
        assert_eq!(
            local_grant_scopes(&[], &allowed),
            vec![SCOPE_USE.to_string()]
        );
        // Explicit admin request grants admin + use.
        let g = local_grant_scopes(&[crate::auth::SCOPE_ADMIN.to_string()], &allowed);
        assert!(g.iter().any(|s| s == SCOPE_USE));
        assert!(g.iter().any(|s| s == crate::auth::SCOPE_ADMIN));
        // Use-only account requesting admin gets neither admin nor implicit escalation.
        let use_only = vec![SCOPE_USE.to_string()];
        let g = local_grant_scopes(&[crate::auth::SCOPE_ADMIN.to_string()], &use_only);
        assert!(g.is_empty(), "{g:?}");
        // approvals.answer is never granted even if stored.
        let weird = vec![SCOPE_USE.to_string(), SCOPE_APPROVALS_ANSWER.to_string()];
        let g = local_grant_scopes(&[SCOPE_APPROVALS_ANSWER.to_string()], &weird);
        assert!(!g.iter().any(|s| s == SCOPE_APPROVALS_ANSWER), "{g:?}");
        // Configuration rejects approvals.answer and unknown scopes.
        assert!(allowed_local_scopes(&[SCOPE_APPROVALS_ANSWER.to_string()]).is_err());
        assert!(allowed_local_scopes(&["not.a.scope".to_string()]).is_err());
    }

    #[test]
    fn stoa_admin_is_storable_but_never_oauth_granted() {
        // An operator may list stoa.admin for an account (admin UI sign-in).
        assert_eq!(
            allowed_local_scopes(&[crate::auth::SCOPE_STOA_ADMIN.to_string()]).unwrap(),
            vec![crate::auth::SCOPE_STOA_ADMIN.to_string()]
        );
        // An OAuth request for it is never granted, even when stored.
        let stored = vec![
            SCOPE_USE.to_string(),
            crate::auth::SCOPE_STOA_ADMIN.to_string(),
        ];
        let requested = vec![crate::auth::SCOPE_STOA_ADMIN.to_string()];
        let g = local_grant_scopes(&requested, &stored);
        assert!(g.is_empty(), "{g:?}");
        let g = local_grant_scopes(&[], &stored);
        assert_eq!(g, vec![SCOPE_USE.to_string()]);
    }

    #[cfg(feature = "krino")]
    #[test]
    fn local_krino_scopes_imply_use_without_implicit_admin() {
        use crate::auth::{SCOPE_KRINO_ADMIN, SCOPE_KRINO_USE};
        let allowed =
            allowed_local_scopes(&[SCOPE_KRINO_USE.to_string(), SCOPE_KRINO_ADMIN.to_string()])
                .unwrap();
        assert_eq!(
            allowed,
            vec![SCOPE_KRINO_USE.to_string(), SCOPE_KRINO_ADMIN.to_string()]
        );

        // Exact requested krino.admin -> granted krino.admin + krino.use.
        let granted = local_grant_scopes(&[SCOPE_KRINO_ADMIN.to_string()], &allowed);
        assert_eq!(
            granted,
            vec![SCOPE_KRINO_ADMIN.to_string(), SCOPE_KRINO_USE.to_string()]
        );

        // Requesting only krino.use never grants krino.admin.
        let granted = local_grant_scopes(&[SCOPE_KRINO_USE.to_string()], &allowed);
        assert_eq!(granted, vec![SCOPE_KRINO_USE.to_string()]);
    }

    fn cfg_with(base_url: &str) -> Config {
        Config {
            base_url: base_url.into(),
            resource_url: format!("{base_url}/mcp"),
            bind: "127.0.0.1:18765".into(),
            auth_disabled: false,
            local_auth_enabled: true,
            ..Config::default()
        }
    }

    #[test]
    fn rate_limiter_reserves_atomically_and_expires_deterministically() {
        let r = RateLimiter::with_limits_and_capacity(2, 8, 60, 64);
        let ip = "ip:127.0.0.1";
        let id = "id:127.0.0.1|alice";
        let t0 = Instant::now();
        assert!(r.reserve_at(ip, id, t0));
        assert!(r.reserve_at(ip, id, t0));
        assert!(!r.reserve_at(ip, id, t0));
        // Exactly at the window boundary is still inside; one tick past expires.
        assert!(!r.reserve_at(ip, id, t0 + Duration::from_secs(60)));
        assert!(r.reserve_at(ip, id, t0 + Duration::from_secs(61)));
        // Success clears the identity bucket but leaves its attempt counted in
        // the aggregate per-IP bucket.
        let r2 = RateLimiter::with_limits_and_capacity(2, 1, 60, 64);
        assert!(r2.reserve(ip, id));
        r2.record_success(id);
        assert!(!r2.reserve(ip, id), "per-IP bound remains after success");
    }

    #[test]
    fn rate_limiter_enforces_aggregate_per_ip_and_independent_identities() {
        let r = RateLimiter::with_limits_and_capacity(2, 3, 60, 64);
        let ip = "ip:127.0.0.1";
        assert!(r.reserve(ip, "id:127.0.0.1|u1"));
        assert!(r.reserve(ip, "id:127.0.0.1|u2"));
        assert!(r.reserve(ip, "id:127.0.0.1|u3"));
        // Third identity is still under its own bound (1/2), but the IP bucket is full.
        assert!(!r.reserve(ip, "id:127.0.0.1|u4"));
        // A distinct client IP has an independent aggregate bucket.
        assert!(r.reserve("ip:127.0.0.2", "id:127.0.0.2|u4"));
    }

    #[test]
    fn rate_limiter_concurrent_burst_cannot_over_reserve() {
        let r = Arc::new(RateLimiter::new(3, 60));
        let barrier = Arc::new(std::sync::Barrier::new(20));
        let mut handles = Vec::new();
        for _ in 0..20 {
            let r = r.clone();
            let barrier = barrier.clone();
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                r.reserve("ip:127.0.0.1", "id:127.0.0.1|u")
            }));
        }
        let allowed = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|allowed| *allowed)
            .count();
        assert_eq!(allowed, 3);
    }

    #[test]
    fn rate_limiter_spray_cannot_reset_target_or_evict_live_entries() {
        let r = RateLimiter::with_limits_and_capacity(4, 4, 60, 4);
        let target_ip = "ip:127.0.0.1";
        let target_id = "id:127.0.0.1|target";
        for _ in 0..4 {
            assert!(r.reserve(target_ip, target_id));
        }
        assert!(!r.reserve(target_ip, target_id));
        // A spray fills the remaining capacity but never evicts the target.
        assert!(r.reserve("ip:198.51.100.1", "id:198.51.100.1|spray"));
        for i in 0..100 {
            let ip = format!("ip:198.51.100.{}", 2 + i % 200);
            let id = format!("id:198.51.100.{}|spray-{i}", 2 + i % 200);
            assert!(
                !r.reserve(&ip, &id),
                "map full of live entries must fail closed"
            );
        }
        assert!(
            !r.reserve(target_ip, target_id),
            "target reservation must remain locked after spray"
        );
        assert!(r.entries.lock().unwrap().len() <= 4);
    }

    #[test]
    fn local_scopes_redact_unsupported_values() {
        let err = allowed_local_scopes(&["dummy-positional-password-scope".to_string()])
            .unwrap_err()
            .to_string();
        assert!(!err.contains("dummy-positional-password-scope"), "{err}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn argon2_concurrency_is_globally_bounded() {
        let password = "synthetic-concurrency-fixture".to_string();
        let hash = hash_password(&password).unwrap();
        let permits = ARGON2_SEMAPHORE
            .clone()
            .acquire_many_owned(MAX_CONCURRENT_ARGON2 as u32)
            .await
            .unwrap();
        let pw = password.clone();
        let h = hash.clone();
        let handle = tokio::spawn(async move { verify_password_async(pw, h).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !handle.is_finished(),
            "Argon2 verify must wait when the global bound is saturated"
        );
        drop(permits);
        let ok = tokio::time::timeout(Duration::from_secs(10), handle)
            .await
            .unwrap()
            .unwrap();
        assert!(ok);
        assert_eq!(ARGON2_SEMAPHORE.available_permits(), MAX_CONCURRENT_ARGON2);
    }

    #[test]
    fn loopback_http_requires_loopback_peer_and_safe_bind() {
        use axum::http::HeaderValue;
        let headers = HeaderMap::new();
        let cfg = cfg_with("http://localhost:18765");
        assert_eq!(
            check_transport(&cfg, &headers, Some("127.0.0.1".parse().unwrap())),
            Ok("http")
        );
        assert_eq!(
            check_transport(&cfg, &headers, Some("::1".parse().unwrap())),
            Ok("http")
        );
        // Non-loopback peer is denied even when base_url says localhost.
        assert_eq!(
            check_transport(&cfg, &headers, Some("203.0.113.5".parse().unwrap())),
            Err(GuardError::HttpsRequired)
        );
        assert_eq!(
            check_transport(&cfg, &headers, None),
            Err(GuardError::HttpsRequired)
        );

        let mut proxy = cfg_with("http://localhost:18765");
        proxy.trusted_proxies = vec!["127.0.0.0/8".into()];
        // A peer configured as a trusted proxy never receives the direct
        // loopback plaintext exception, even with no forwarding headers.
        assert_eq!(
            check_transport(
                &proxy,
                &HeaderMap::new(),
                Some("127.0.0.1".parse().unwrap())
            ),
            Err(GuardError::HttpsRequired)
        );
        // A trusted-proxy CIDR that does not match the loopback peer does not
        // remove that peer's direct loopback exception.
        let mut unrelated_proxy = cfg_with("http://localhost:18765");
        unrelated_proxy.trusted_proxies = vec!["10.0.0.0/8".into()];
        assert_eq!(
            check_transport(
                &unrelated_proxy,
                &HeaderMap::new(),
                Some("127.0.0.1".parse().unwrap())
            ),
            Ok("http")
        );
        let mut hm = HeaderMap::new();
        hm.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.7"));
        hm.insert("x-forwarded-proto", HeaderValue::from_static("http"));
        // Trusted proxy on loopback forwarding a remote client over HTTP is denied.
        assert_eq!(
            check_transport(&proxy, &hm, Some("127.0.0.1".parse().unwrap())),
            Err(GuardError::HttpsRequired)
        );
        // Trusted proxy HTTPS path remains accepted.
        hm.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        assert_eq!(
            check_transport(&proxy, &hm, Some("127.0.0.1".parse().unwrap())),
            Ok("https")
        );
        hm.insert("x-forwarded-for", HeaderValue::from_static("127.0.0.2"));
        hm.insert("x-forwarded-proto", HeaderValue::from_static("http"));
        // Proxied plaintext is never eligible for the direct-loopback exception.
        assert_eq!(
            check_transport(&proxy, &hm, Some("127.0.0.1".parse().unwrap())),
            Err(GuardError::HttpsRequired)
        );

        let mut unsafe_bind = cfg_with("http://127.0.0.1:18765");
        unsafe_bind.bind = "0.0.0.0:18765".into();
        assert!(validate_local_auth_bind(&unsafe_bind).is_err());
        let mut safe_bind = cfg_with("http://127.0.0.1:18765");
        safe_bind.bind = "127.0.0.1:18765".into();
        assert!(validate_local_auth_bind(&safe_bind).is_ok());
        let mut proxied = cfg_with("http://stoa.example.com");
        proxied.bind = "127.0.0.1:18765".into();
        assert!(validate_local_auth_bind(&proxied).is_ok());
        assert!(!bind_is_loopback("0.0.0.0:18765"));
        assert!(bind_is_loopback("[::1]:18765"));
    }

    #[test]
    fn trusted_proxy_forwarded_and_proxied_plaintext_fail_closed() {
        use axum::http::HeaderValue;
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();
        let mut cfg = cfg_with("http://localhost:18765");
        cfg.trusted_proxies = vec!["127.0.0.0/8".into()];

        // Forwarded is detected but unsupported: deny it instead of falling
        // back to the direct-loopback HTTP exception.
        let mut hm = HeaderMap::new();
        hm.insert(
            "forwarded",
            HeaderValue::from_static("for=203.0.113.7;proto=http"),
        );
        assert_eq!(
            check_transport(&cfg, &hm, Some(loopback)),
            Err(GuardError::UnsupportedForwardedHeader)
        );
        let mut hm = HeaderMap::new();
        hm.insert(
            "forwarded",
            HeaderValue::from_static("for=203.0.113.7;proto=https"),
        );
        assert_eq!(
            check_transport(&cfg, &hm, Some(loopback)),
            Err(GuardError::UnsupportedForwardedHeader)
        );
        let untrusted_cfg = cfg_with("http://localhost:18765");
        let mut hm = HeaderMap::new();
        hm.insert(
            "forwarded",
            HeaderValue::from_static("for=203.0.113.7;proto=http"),
        );
        assert_eq!(
            check_transport(&untrusted_cfg, &hm, Some(loopback)),
            Err(GuardError::UntrustedForwardedHeader)
        );

        // Other X-Forwarded-* headers are outside the supported convention.
        let mut hm = HeaderMap::new();
        hm.insert(
            "x-forwarded-host",
            HeaderValue::from_static("stoa.example.com"),
        );
        assert_eq!(
            check_transport(&cfg, &hm, Some(loopback)),
            Err(GuardError::UnsupportedForwardedHeader)
        );
        // Duplicate header lines are ambiguous and denied.
        let mut hm = HeaderMap::new();
        hm.append("x-forwarded-proto", HeaderValue::from_static("https"));
        hm.append("x-forwarded-proto", HeaderValue::from_static("http"));
        assert_eq!(
            check_transport(&cfg, &hm, Some(loopback)),
            Err(GuardError::UnsupportedForwardedHeader)
        );
        // Unsupported protocol value is denied.
        let mut hm = HeaderMap::new();
        hm.insert("x-forwarded-proto", HeaderValue::from_static("ftp"));
        assert_eq!(
            check_transport(&cfg, &hm, Some(loopback)),
            Err(GuardError::UnsupportedForwardedHeader)
        );
        // Empty forwarding values and malformed XFF entries are denied.
        let mut hm = HeaderMap::new();
        hm.insert("x-forwarded-proto", HeaderValue::from_static(""));
        assert_eq!(
            check_transport(&cfg, &hm, Some(loopback)),
            Err(GuardError::UnsupportedForwardedHeader)
        );
        let mut hm = HeaderMap::new();
        hm.insert("x-forwarded-for", HeaderValue::from_static("not-an-ip"));
        hm.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        assert_eq!(
            check_transport(&cfg, &hm, Some(loopback)),
            Err(GuardError::UnsupportedForwardedHeader)
        );
        let mut hm = HeaderMap::new();
        hm.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.7, not-an-ip"),
        );
        hm.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        assert_eq!(
            check_transport(&cfg, &hm, Some(loopback)),
            Err(GuardError::UnsupportedForwardedHeader)
        );
        // Duplicate X-Forwarded-For header lines are ambiguous and denied.
        let mut hm = HeaderMap::new();
        hm.append("x-forwarded-for", HeaderValue::from_static("203.0.113.7"));
        hm.append("x-forwarded-for", HeaderValue::from_static("203.0.113.8"));
        hm.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        assert_eq!(
            check_transport(&cfg, &hm, Some(loopback)),
            Err(GuardError::UnsupportedForwardedHeader)
        );
        // Via and X-Client-IP are rejected as unsupported forwarding
        // indications from trusted and untrusted peers alike.
        for name in ["via", "x-client-ip"] {
            let mut hm = HeaderMap::new();
            hm.insert(name, HeaderValue::from_static("203.0.113.7"));
            assert_eq!(
                check_transport(&cfg, &hm, Some(loopback)),
                Err(GuardError::UnsupportedForwardedHeader),
                "{name}"
            );
            assert_eq!(
                check_transport(&untrusted_cfg, &hm, Some(loopback)),
                Err(GuardError::UntrustedForwardedHeader),
                "{name}"
            );
        }

        // Proxied plaintext is denied even with a loopback effective client.
        let mut hm = HeaderMap::new();
        hm.insert("x-forwarded-for", HeaderValue::from_static("127.0.0.2"));
        hm.insert("x-forwarded-proto", HeaderValue::from_static("http"));
        assert_eq!(
            check_transport(&cfg, &hm, Some(loopback)),
            Err(GuardError::HttpsRequired)
        );

        // A peer configured as a trusted proxy never uses the direct loopback
        // HTTP exception, even without forwarding headers.
        let hm = HeaderMap::new();
        assert_eq!(
            check_transport(&cfg, &hm, Some(loopback)),
            Err(GuardError::HttpsRequired)
        );

        // Genuine direct loopback (no trusted proxy configured for the peer,
        // no forwarding headers) still uses the HTTP exception.
        let no_proxy_cfg = cfg_with("http://localhost:18765");
        assert_eq!(
            check_transport(&no_proxy_cfg, &hm, Some(loopback)),
            Ok("http")
        );

        // Trusted proxy HTTPS remains accepted with supported headers.
        let mut hm = HeaderMap::new();
        hm.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.7"));
        hm.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        assert_eq!(check_transport(&cfg, &hm, Some(loopback)), Ok("https"));
    }

    #[test]
    fn cidr_matching() {
        let ip: IpAddr = "10.1.2.3".parse().unwrap();
        assert!(cidr_matches("10.0.0.0/8", ip));
        assert!(cidr_matches("10.1.2.3", ip));
        assert!(!cidr_matches("10.2.0.0/16", ip));
        let v6: IpAddr = "fd00::1".parse().unwrap();
        assert!(cidr_matches("fd00::/8", v6));
        assert!(!cidr_matches("fe80::/10", v6));
    }
}
