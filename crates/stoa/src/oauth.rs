use std::net::IpAddr;
use std::sync::Arc;

use axum::{
    Json,
    extract::{Form, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
};
use serde::Deserialize;
use serde_json::{Value, json};

#[cfg(any(feature = "muse", test))]
use crate::auth::SCOPE_MUSE_CHAT;
use crate::auth::{
    Claims, SCOPE_ADMIN, SCOPE_APPROVALS_ANSWER, SCOPE_FEEDBACK_USE, SCOPE_GENERAL_EDIT,
    SCOPE_INSTABOX, SCOPE_INSTABOX_ADMIN, SCOPE_KNOCK_ADMIN, SCOPE_KNOCK_SEND, SCOPE_KRINO_ADMIN,
    SCOPE_KRINO_USE, SCOPE_OPENBOT, SCOPE_OPENBOT_ADMIN, SCOPE_STOA_ADMIN, SCOPE_USE, admin_of,
    issue_downstream_local_token, issue_downstream_token, validate_issuer_jwt,
};
use crate::config::TrustedIssuer;
use crate::db::{AuthCode, OAuthClient, PendingAuth, RefreshToken};
use crate::local_auth::{
    PeerAddr, check_origin, check_transport, client_ip_key, dummy_verify_async, local_grant_scopes,
    normalize_username, verify_password_async,
};
use crate::util::{
    ct_eq, html_escape, now_secs, random_token, redirect_allowed, sha256_b64url, sha256_hex,
};
use crate::{AppState, PRODUCT_NAME};

/// Scopes the OAuth facade can grant on this build: opencode always,
/// knock/openbot/muse only when those modules are compiled in. A scope is
/// granted only when the upstream token is entitled to it (see callback);
/// advertising it here never grants it by itself. `approvals.answer` is
/// advertised under feature `muse` so the owner's client can request it, but
/// it is granted only on explicit request plus upstream entitlement
/// (`approvals_answer` boolean claim; see `grant_scopes`).
pub fn facade_scopes() -> Vec<&'static str> {
    #[allow(unused_mut)]
    let mut scopes = vec![SCOPE_USE, SCOPE_ADMIN, SCOPE_GENERAL_EDIT];
    #[cfg(feature = "knock")]
    scopes.extend([SCOPE_KNOCK_SEND, SCOPE_KNOCK_ADMIN]);
    #[cfg(feature = "openbot")]
    scopes.extend([SCOPE_OPENBOT, SCOPE_OPENBOT_ADMIN]);
    #[cfg(feature = "instabox")]
    scopes.extend([SCOPE_INSTABOX, SCOPE_INSTABOX_ADMIN]);
    #[cfg(feature = "krino")]
    scopes.extend([SCOPE_KRINO_USE, SCOPE_KRINO_ADMIN]);
    #[cfg(feature = "feedback")]
    scopes.push(SCOPE_FEEDBACK_USE);
    #[cfg(feature = "muse")]
    scopes.extend([SCOPE_MUSE_CHAT, SCOPE_APPROVALS_ANSWER]);
    scopes
}

/// Decide which facade scopes a downstream token carries: requested ∩
/// entitled (module admin implies its use scope). No scope requested at
/// all = every entitled scope (previous behaviour) — except
/// `approvals.answer`, the human-only scope, which is never granted by
/// omission: the owner's client must ask for it explicitly, and the upstream
/// token must be entitled to it.
fn grant_scopes(requested: &[String], entitled_all: &[String]) -> Vec<String> {
    let mut granted: Vec<String> = Vec::new();
    for scope in facade_scopes() {
        let entitled = entitled_all.iter().any(|s| s == scope)
            || admin_of(scope).is_some_and(|admin| entitled_all.iter().any(|s| s == admin));
        let requested = if scope == SCOPE_APPROVALS_ANSWER {
            requested.iter().any(|s| s == scope)
        } else {
            requested.is_empty()
                || requested.iter().any(|s| s == scope)
                || admin_of(scope).is_some_and(|admin| requested.iter().any(|s| s == admin))
        };
        if entitled && requested {
            granted.push(scope.to_string());
        }
    }
    granted
}

/// The built-in first-party client of the admin UI. Its id is fixed and it is
/// not stored: `/authorize` and `/token` resolve this id to
/// `builtin_admin_client`, so no dynamically registered, static or machine
/// client can be it. It is the only client that can be granted `stoa.admin`
/// through the authorization flow (see `admin_ui_grant`).
pub const ADMIN_UI_CLIENT_ID: &str = "stoa-admin-ui";

fn builtin_admin_client(cfg: &crate::config::Config) -> OAuthClient {
    OAuthClient {
        client_id: ADMIN_UI_CLIENT_ID.to_string(),
        client_name: Some("Stoa admin UI".to_string()),
        redirect_uris: vec![format!("{}/admin/callback", cfg.base_url)],
        token_endpoint_auth_method: "none".to_string(),
        secret_sha256: None,
    }
}

/// The client a `client_id` names: the built-in admin UI client, or a client
/// stored in the database.
fn resolve_client(state: &AppState, client_id: &str) -> anyhow::Result<Option<OAuthClient>> {
    if client_id == ADMIN_UI_CLIENT_ID {
        return Ok(Some(builtin_admin_client(&state.config)));
    }
    state.db.get_client(client_id)
}

/// `stoa.admin` for the built-in admin UI client only, and only when the
/// request asks for it and the identity is entitled to it (a local account
/// holding it, or an upstream `stoa_admin` claim). Every other client is
/// denied through `grant_scopes` or `local_grant_scopes`, which never grant it.
pub(crate) fn admin_ui_grant(requested: &[String], entitled: bool) -> Vec<String> {
    if entitled && requested.iter().any(|s| s == SCOPE_STOA_ADMIN) {
        vec![SCOPE_STOA_ADMIN.to_string()]
    } else {
        Vec::new()
    }
}

fn oauth_error(status: StatusCode, error: &str, description: &str) -> Response {
    (
        status,
        Json(json!({"error": error, "error_description": description})),
    )
        .into_response()
}

/// RFC 9728 protected-resource metadata for this configuration.
pub fn protected_resource_document(cfg: &crate::config::Config) -> Value {
    let mut authorization_servers: Vec<String> = Vec::new();
    if cfg.facade_enabled() {
        authorization_servers.push(cfg.base_url.clone());
    }
    for issuer in &cfg.trusted_issuers {
        authorization_servers.push(issuer.issuer.clone());
    }
    if authorization_servers.is_empty()
        && let Some(up) = &cfg.upstream_issuer
    {
        authorization_servers.push(up.clone());
    }
    json!({
        "resource": cfg.resource_url,
        "authorization_servers": authorization_servers,
        "scopes_supported": facade_scopes(),
        "bearer_methods_supported": ["header"],
        "resource_name": PRODUCT_NAME,
    })
}

/// RFC 8414 authorization-server metadata of the facade; `None` when the
/// facade is not enabled.
pub fn authorization_server_document(cfg: &crate::config::Config) -> Option<Value> {
    if !cfg.facade_enabled() {
        return None;
    }
    Some(json!({
        "issuer": cfg.base_url,
        "authorization_endpoint": format!("{}/authorize", cfg.base_url),
        "token_endpoint": format!("{}/token", cfg.base_url),
        "registration_endpoint": format!("{}/register", cfg.base_url),
        "revocation_endpoint": format!("{}/revoke", cfg.base_url),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
        "scopes_supported": facade_scopes().into_iter().chain(["openid", "offline_access"]).collect::<Vec<_>>(),
    }))
}

pub async fn protected_resource_metadata(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(protected_resource_document(&state.config))
}

pub async fn authorization_server_metadata(State(state): State<Arc<AppState>>) -> Response {
    match authorization_server_document(&state.config) {
        Some(doc) => Json(doc).into_response(),
        None => oauth_error(
            StatusCode::NOT_FOUND,
            "not_found",
            "OAuth facade not enabled",
        ),
    }
}

#[derive(Debug, Deserialize)]
pub struct RegisterRequest {
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub client_name: Option<String>,
    #[serde(default)]
    pub grant_types: Option<Vec<String>>,
    #[serde(default)]
    pub response_types: Option<Vec<String>>,
    #[serde(default)]
    pub token_endpoint_auth_method: Option<String>,
}

pub async fn register(
    State(state): State<Arc<AppState>>,
    PeerAddr(peer): PeerAddr,
    headers: HeaderMap,
    Json(req): Json<RegisterRequest>,
) -> Response {
    let cfg = &state.config;
    if !cfg.facade_enabled() {
        return oauth_error(
            StatusCode::NOT_FOUND,
            "not_found",
            "OAuth facade not enabled",
        );
    }
    // Every attempt past the facade check counts, valid or not.
    let source = crate::register_limit::source_key(&client_ip_key(cfg, &headers, peer));
    if let Err(retry_after) = state.register_limit.reserve(&source) {
        let mut resp = oauth_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "too many client registrations from this address; try again later",
        );
        if let Ok(value) = header::HeaderValue::from_str(&retry_after.to_string()) {
            resp.headers_mut().insert(header::RETRY_AFTER, value);
        }
        return resp;
    }
    if req.redirect_uris.is_empty() || req.redirect_uris.len() > 10 {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "1-10 redirect_uris required",
        );
    }
    // Patterns are database state; a lookup failure denies.
    let patterns = state.db.active_redirect_patterns().unwrap_or_default();
    for uri in &req.redirect_uris {
        if !redirect_allowed(uri, &patterns) {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_redirect_uri",
                "redirect_uri is not in the allowlist for this server",
            );
        }
    }
    let method = req
        .token_endpoint_auth_method
        .clone()
        .unwrap_or_else(|| "none".to_string());
    if !matches!(
        method.as_str(),
        "none" | "client_secret_post" | "client_secret_basic"
    ) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "token_endpoint_auth_method must be none, client_secret_post or client_secret_basic",
        );
    }
    // A confidential client gets a high-entropy secret, shown once; only its
    // SHA-256 is stored. Public clients have no secret and rely on PKCE.
    let client_secret = (method != "none").then(|| format!("stoa_s_{}", random_token(32)));
    let client_id = format!("stoa_{}", random_token(24));
    let client = OAuthClient {
        client_id: client_id.clone(),
        client_name: req.client_name.clone(),
        redirect_uris: req.redirect_uris.clone(),
        token_endpoint_auth_method: method.clone(),
        secret_sha256: client_secret.as_deref().map(sha256_hex),
    };
    match state
        .db
        .insert_client_capped(&client, cfg.register_max_clients)
    {
        Ok(true) => {}
        Ok(false) => {
            return oauth_error(
                StatusCode::FORBIDDEN,
                "registration_closed",
                "the client registration limit of this server is reached",
            );
        }
        Err(e) => {
            tracing::error!("client insert failed: {e}");
            return oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "registration failed",
            );
        }
    }
    let mut body = json!({
        "client_id": client_id,
        "client_name": req.client_name,
        "redirect_uris": req.redirect_uris,
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": method,
        "client_id_issued_at": now_secs(),
    });
    if let Some(secret) = client_secret {
        body["client_secret"] = json!(secret);
        body["client_secret_expires_at"] = json!(0);
    }
    // The response carries the secret: never cache it.
    with_no_store((StatusCode::CREATED, Json(body)).into_response())
}

/// Client authentication (RFC 6749 section 2.3.1) at the token and revocation
/// endpoints. A public client (no stored secret) authenticates by `client_id`
/// alone, so presenting a secret it never received is refused rather than
/// ignored. A confidential client must present its secret through the method
/// it registered, compared in constant time against the stored hash.
fn client_authenticated(
    client: &OAuthClient,
    basic: Option<&(String, String)>,
    form_secret: Option<&str>,
) -> bool {
    let Some(stored) = client.secret_sha256.as_deref() else {
        let presented_basic = basic.is_some_and(|(_, secret)| !secret.is_empty());
        let presented_form = form_secret.is_some_and(|secret| !secret.is_empty());
        return !presented_basic && !presented_form;
    };
    let presented = match client.token_endpoint_auth_method.as_str() {
        "client_secret_basic" => basic
            .filter(|(id, _)| id == &client.client_id)
            .map(|(_, secret)| secret.as_str()),
        _ => form_secret,
    };
    presented.is_some_and(|secret| ct_eq(&sha256_hex(secret), stored))
}

fn invalid_client() -> Response {
    oauth_error(
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "client authentication failed",
    )
}

/// The `client_id`/`secret` pair of an HTTP Basic `Authorization` header.
fn basic_credentials(headers: &HeaderMap) -> Option<(String, String)> {
    use base64::Engine;
    let b64 = headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Basic ")?;
    let decoded = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    let s = String::from_utf8(decoded).ok()?;
    let (id, secret) = s.split_once(':')?;
    Some((id.to_string(), secret.to_string()))
}

#[derive(Debug, Deserialize)]
pub struct AuthorizeQuery {
    pub response_type: Option<String>,
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub state: Option<String>,
    pub scope: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub resource: Option<String>,
}

pub async fn authorize(
    State(state): State<Arc<AppState>>,
    Query(q): Query<AuthorizeQuery>,
) -> Response {
    let cfg = &state.config;
    if !cfg.facade_enabled() {
        return oauth_error(
            StatusCode::NOT_FOUND,
            "not_found",
            "OAuth facade not enabled",
        );
    }
    let _ = state.db.prune_expired();
    if q.response_type.as_deref() != Some("code") {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_response_type",
            "only code",
        );
    }
    let Some(client_id) = q.client_id.clone() else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "client_id required",
        );
    };
    let client = match resolve_client(&state, &client_id) {
        Ok(Some(c)) => c,
        _ => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_client",
                "unknown client_id",
            );
        }
    };
    let Some(redirect_uri) = q.redirect_uri.clone() else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "redirect_uri required",
        );
    };
    if !client.redirect_uris.contains(&redirect_uri) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "redirect_uri not registered for this client",
        );
    }
    let Some(challenge) = q.code_challenge.clone() else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "PKCE code_challenge required",
        );
    };
    if q.code_challenge_method.as_deref().unwrap_or("S256") != "S256" {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "only S256 PKCE");
    }
    let requested_scopes: Vec<String> = q
        .scope
        .clone()
        .unwrap_or_default()
        .split_whitespace()
        .map(|s| s.to_string())
        .collect();
    let pending = PendingAuth {
        id: random_token(32),
        client_id: client_id.clone(),
        redirect_uri: redirect_uri.clone(),
        state: q.state.clone(),
        code_challenge: challenge,
        requested_scopes: requested_scopes.clone(),
        csrf: random_token(32),
        upstream_verifier: None,
        expires_at: now_secs() + 600,
    };
    if state.db.insert_pending(&pending).is_err() {
        return oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "could not start authorization",
        );
    }
    let client_label = html_escape(client.client_name.as_deref().unwrap_or(&client_id));
    let scopes_label = html_escape(&if requested_scopes.is_empty() {
        SCOPE_USE.to_string()
    } else {
        requested_scopes.join(" ")
    });
    if cfg.local_auth_enabled {
        let mut resp = Html(format!(
            r#"<!DOCTYPE html><html><head><meta charset="utf-8"><title>Sign in to {PRODUCT_NAME}</title>
<meta name="viewport" content="width=device-width, initial-scale=1"></head>
<body style="font-family:system-ui;max-width:32rem;margin:3rem auto;padding:0 1rem">
<h1>Sign in to {PRODUCT_NAME}</h1>
<p><strong>{client_label}</strong> is requesting access with scopes: <code>{scopes_label}</code></p>
<p>Use your local account username and password. The credentials are submitted only in this form's POST body.</p>
<form method="post" action="/authorize/login">
<input type="hidden" name="pending_id" value="{}">
<input type="hidden" name="csrf" value="{}">
<p><label>Username <input name="username" autocomplete="username" required></label></p>
<p><label>Password <input name="password" type="password" autocomplete="current-password" required></label></p>
<button name="decision" value="approve" type="submit">Sign in</button>
<button name="decision" value="deny" type="submit">Deny</button>
</form></body></html>"#,
            html_escape(&pending.id),
            html_escape(&pending.csrf),
        ))
        .into_response();
        resp.headers_mut().insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("no-store"),
        );
        return resp;
    }
    Html(format!(
        r#"<!DOCTYPE html><html><head><meta charset="utf-8"><title>Authorize {PRODUCT_NAME}</title>
<meta name="viewport" content="width=device-width, initial-scale=1"></head>
<body style="font-family:system-ui;max-width:32rem;margin:3rem auto;padding:0 1rem">
<h1>Authorize access to {PRODUCT_NAME}</h1>
<p><strong>{client_label}</strong> is requesting access with scopes: <code>{scopes_label}</code></p>
<p>You will be redirected to your identity provider to sign in. The client receives
a short-lived token for this MCP server only, not the server's integration credentials.</p>
<form method="post" action="/authorize/consent">
<input type="hidden" name="pending_id" value="{}">
<input type="hidden" name="csrf" value="{}">
<button name="decision" value="approve" type="submit">Approve</button>
<button name="decision" value="deny" type="submit">Deny</button>
</form></body></html>"#,
        html_escape(&pending.id),
        html_escape(&pending.csrf),
    ))
    .into_response()
}

#[derive(Debug, Deserialize)]
pub struct ConsentForm {
    pub pending_id: String,
    pub csrf: String,
    pub decision: String,
}

#[derive(Debug, Deserialize)]
pub struct LocalLoginForm {
    pub pending_id: String,
    pub csrf: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub decision: Option<String>,
}

fn with_no_store(mut resp: Response) -> Response {
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    resp.headers_mut()
        .insert(header::PRAGMA, header::HeaderValue::from_static("no-cache"));
    resp
}

fn guard_error_response(err: crate::local_auth::GuardError) -> Response {
    with_no_store(oauth_error(
        StatusCode::FORBIDDEN,
        err.error_code(),
        err.description(),
    ))
}

fn generic_invalid_credentials() -> Response {
    with_no_store(oauth_error(
        StatusCode::UNAUTHORIZED,
        "invalid_credentials",
        "invalid username or password",
    ))
}

/// Why a username and password did not sign in. Callers map each case to
/// their own response.
pub(crate) enum LocalSignInError {
    RateLimited,
    Invalid,
    Server,
}

/// Rate limit, verify the password and check the account is active. Shared
/// by the OAuth local sign-in and the admin UI sign-in. Callers check the
/// transport and origin first.
pub(crate) async fn verify_local_sign_in(
    state: &AppState,
    headers: &HeaderMap,
    peer: Option<IpAddr>,
    username: &str,
    password: &str,
) -> Result<crate::db::LocalAccount, LocalSignInError> {
    let cfg = &state.config;
    let usernames_key: String = username
        .trim()
        .to_ascii_lowercase()
        .chars()
        .take(64)
        .collect();
    let client_key = client_ip_key(cfg, headers, peer);
    let ip_key = format!("ip:{client_key}");
    let identity_key = format!("id:{client_key}|{usernames_key}");
    if !state.local_auth.limiter.reserve(&ip_key, &identity_key) {
        return Err(LocalSignInError::RateLimited);
    }
    let account = match normalize_username(username) {
        Ok(name) => match state.db.get_local_account(&name) {
            Ok(acct) => acct,
            Err(e) => {
                tracing::error!("local account lookup failed: {e}");
                return Err(LocalSignInError::Server);
            }
        },
        Err(_) => None,
    };
    let password_ok = match &account {
        Some(acct) => verify_password_async(password.to_string(), acct.password_hash.clone()).await,
        None => {
            dummy_verify_async(password.to_string()).await;
            false
        }
    };
    // The attempt was already reserved before Argon2 work; its failure
    // count remains until expiry or a successful login for this identity.
    let now = now_secs();
    let acct = account
        .filter(|a| password_ok && a.is_active(now))
        .ok_or(LocalSignInError::Invalid)?;
    state.local_auth.limiter.record_success(&identity_key);
    Ok(acct)
}

/// Local username/password sign-in. POST only (credentials are never accepted
/// in a URL/query string); requires the pending auth CSRF token, a same-origin
/// Origin/Referer, and the trusted-proxy/TLS transport guard.
pub async fn local_login(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    PeerAddr(peer): PeerAddr,
    Form(form): Form<LocalLoginForm>,
) -> Response {
    let cfg = &state.config;
    if !cfg.local_auth_enabled {
        return oauth_error(
            StatusCode::NOT_FOUND,
            "not_found",
            "local sign-in not enabled",
        );
    }
    if let Err(e) = check_transport(cfg, &headers, peer) {
        return guard_error_response(e);
    }
    if let Err(e) = check_origin(cfg, &headers, peer) {
        return guard_error_response(e);
    }
    let pending = match state.db.get_pending(&form.pending_id) {
        Ok(Some(p)) if p.expires_at > now_secs() => p,
        _ => {
            return with_no_store(oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "authorization request expired",
            ));
        }
    };
    if !ct_eq(&form.csrf, &pending.csrf) {
        return with_no_store(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "csrf check failed",
        ));
    }
    if form.decision.as_deref() == Some("deny") {
        let _ = state.db.delete_pending(&pending.id);
        return with_no_store(redirect_with_error(&pending, "access_denied"));
    }
    let acct =
        match verify_local_sign_in(&state, &headers, peer, &form.username, &form.password).await {
            Ok(acct) => acct,
            Err(LocalSignInError::RateLimited) => {
                let mut resp = oauth_error(
                    StatusCode::TOO_MANY_REQUESTS,
                    "rate_limited",
                    "too many sign-in attempts; try again later",
                );
                if let Ok(value) =
                    header::HeaderValue::from_str(&cfg.local_auth_window_secs.max(1).to_string())
                {
                    resp.headers_mut().insert(header::RETRY_AFTER, value);
                }
                return with_no_store(resp);
            }
            Err(LocalSignInError::Server) => {
                return with_no_store(oauth_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    "sign-in failed",
                ));
            }
            Err(LocalSignInError::Invalid) => return generic_invalid_credentials(),
        };
    let granted = if pending.client_id == ADMIN_UI_CLIENT_ID {
        let entitled = acct.allowed_scopes.iter().any(|s| s == SCOPE_STOA_ADMIN);
        admin_ui_grant(&pending.requested_scopes, entitled)
    } else {
        local_grant_scopes(&pending.requested_scopes, &acct.allowed_scopes)
    };
    if granted.is_empty() {
        let _ = state.db.delete_pending(&pending.id);
        return with_no_store(redirect_with_error(&pending, "access_denied"));
    }
    let downstream_code = random_token(48);
    let record = AuthCode {
        client_id: pending.client_id.clone(),
        redirect_uri: pending.redirect_uri.clone(),
        code_challenge: pending.code_challenge.clone(),
        subject: format!("local:{}", acct.username),
        scopes: granted,
        expires_at: now_secs() + 300,
        local_account: Some(acct.username.clone()),
        local_token_version: Some(acct.token_version),
    };
    if state
        .db
        .insert_code(&sha256_hex(&downstream_code), &record)
        .is_err()
    {
        return with_no_store(oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "could not issue code",
        ));
    }
    let _ = state.db.delete_pending(&pending.id);
    let mut url = pending.redirect_uri.clone();
    url.push_str(if url.contains('?') { "&" } else { "?" });
    url.push_str(&format!("code={}", urlencoding(&downstream_code)));
    if let Some(s) = &pending.state {
        url.push_str(&format!("&state={}", urlencoding(s)));
    }
    with_no_store(Redirect::to(&url).into_response())
}

async fn upstream_endpoints(state: &AppState) -> anyhow::Result<(String, String)> {
    let cfg = &state.config;
    if let (Some(a), Some(t)) = (&cfg.upstream_authorize_url, &cfg.upstream_token_url) {
        return Ok((a.clone(), t.clone()));
    }
    let issuer = cfg.upstream_issuer.as_deref().unwrap_or_default();
    let doc = state.jwks.discover(issuer).await?;
    let authorize = cfg
        .upstream_authorize_url
        .clone()
        .or_else(|| {
            doc.get("authorization_endpoint")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        })
        .ok_or_else(|| anyhow::anyhow!("no authorization_endpoint in upstream discovery"))?;
    let token = cfg
        .upstream_token_url
        .clone()
        .or_else(|| {
            doc.get("token_endpoint")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        })
        .ok_or_else(|| anyhow::anyhow!("no token_endpoint in upstream discovery"))?;
    Ok((authorize, token))
}

pub async fn consent(
    State(state): State<Arc<AppState>>,
    Form(form): Form<ConsentForm>,
) -> Response {
    with_no_store(consent_inner(state, form).await)
}

async fn consent_inner(state: Arc<AppState>, form: ConsentForm) -> Response {
    let cfg = &state.config;
    let pending = match state.db.get_pending(&form.pending_id) {
        Ok(Some(p)) if p.expires_at > now_secs() => p,
        _ => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "authorization request expired",
            );
        }
    };
    if !ct_eq(&form.csrf, &pending.csrf) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "csrf check failed",
        );
    }
    if form.decision != "approve" {
        let _ = state.db.delete_pending(&pending.id);
        let mut url = pending.redirect_uri.clone();
        url.push_str(if url.contains('?') { "&" } else { "?" });
        url.push_str("error=access_denied");
        if let Some(s) = &pending.state {
            url.push_str(&format!("&state={}", urlencoding(s)));
        }
        return Redirect::to(&url).into_response();
    }
    let (authorize_url, _) = match upstream_endpoints(&state).await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("upstream discovery failed: {e}");
            return oauth_error(
                StatusCode::BAD_GATEWAY,
                "server_error",
                "identity provider unavailable",
            );
        }
    };
    let verifier = random_token(48);
    let challenge = sha256_b64url(&verifier);
    if state
        .db
        .set_pending_verifier(&pending.id, &verifier)
        .is_err()
    {
        return oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "could not continue authorization",
        );
    }
    let params = [
        ("response_type", "code".to_string()),
        (
            "client_id",
            cfg.upstream_client_id.clone().unwrap_or_default(),
        ),
        ("redirect_uri", format!("{}/auth/callback", cfg.base_url)),
        ("scope", cfg.upstream_scopes.clone()),
        ("state", pending.id.clone()),
        ("code_challenge", challenge),
        ("code_challenge_method", "S256".to_string()),
    ];
    let query: Vec<String> = params
        .iter()
        .map(|(k, v)| format!("{}={}", k, urlencoding(v)))
        .collect();
    let sep = if authorize_url.contains('?') {
        "&"
    } else {
        "?"
    };
    Redirect::to(&format!("{authorize_url}{sep}{}", query.join("&"))).into_response()
}

#[derive(Debug, Deserialize)]
pub struct CallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
}

pub async fn callback(
    State(state): State<Arc<AppState>>,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let cfg = &state.config;
    let Some(pending_id) = q.state.clone() else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "missing state");
    };
    let pending = match state.db.get_pending(&pending_id) {
        Ok(Some(p)) if p.expires_at > now_secs() => p,
        _ => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "authorization request expired",
            );
        }
    };
    let _ = state.db.delete_pending(&pending.id);
    if q.error.is_some() || q.code.is_none() {
        return redirect_with_error(&pending, "access_denied");
    }
    let code = q.code.unwrap();
    let verifier = pending.upstream_verifier.clone().unwrap_or_default();
    let (_, token_url) = match upstream_endpoints(&state).await {
        Ok(v) => v,
        Err(_) => {
            return oauth_error(
                StatusCode::BAD_GATEWAY,
                "server_error",
                "identity provider unavailable",
            );
        }
    };
    let resp = state
        .http
        .post(&token_url)
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", &format!("{}/auth/callback", cfg.base_url)),
            (
                "client_id",
                cfg.upstream_client_id.as_deref().unwrap_or_default(),
            ),
            ("code_verifier", &verifier),
        ])
        .send()
        .await;
    let token_json: Value = match resp {
        Ok(r) if r.status().is_success() => match r.json().await {
            Ok(v) => v,
            Err(_) => {
                return oauth_error(
                    StatusCode::BAD_GATEWAY,
                    "server_error",
                    "bad token response",
                );
            }
        },
        Ok(r) => {
            tracing::warn!("upstream token exchange failed: HTTP {}", r.status());
            return redirect_with_error(&pending, "server_error");
        }
        Err(e) => {
            tracing::warn!("upstream token exchange error: {e}");
            return oauth_error(
                StatusCode::BAD_GATEWAY,
                "server_error",
                "identity provider unavailable",
            );
        }
    };
    let Some(access_token) = token_json.get("access_token").and_then(|v| v.as_str()) else {
        return oauth_error(
            StatusCode::BAD_GATEWAY,
            "server_error",
            "no access_token from identity provider",
        );
    };
    // Validate upstream JWT: issuer + audience = dedicated upstream client_id
    // (Authentik) or resource URL (generic IdPs).
    let issuer = TrustedIssuer {
        issuer: cfg.upstream_issuer.clone().unwrap_or_default(),
        audiences: vec![
            cfg.upstream_client_id.clone().unwrap_or_default(),
            cfg.resource_url.clone(),
        ],
        jwks_uri: cfg.upstream_jwks_uri.clone(),
    };
    let claims = match validate_issuer_jwt(&state.jwks, &issuer, access_token).await {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!("upstream token validation failed: {e}");
            return redirect_with_error(&pending, "access_denied");
        }
    };
    // Requesting a module admin implies its use scope; requesting only
    // knock.send must not also grant opencode.use, and approvals.answer
    // is never granted unless explicitly requested (see grant_scopes).
    let granted = if pending.client_id == ADMIN_UI_CLIENT_ID {
        // The upstream admin claim is the entitlement, as documented for the
        // scope mapping of stoa.admin; a scope string alone is not enough.
        admin_ui_grant(&pending.requested_scopes, claims.stoa_admin == Some(true))
    } else {
        grant_scopes(&pending.requested_scopes, &claims.scopes())
    };
    // Scope-level observability for grant diagnosis (round-2 trace): scope
    // names and boolean present/absent flags only — never the subject,
    // token material, or claim values beyond those flags.
    tracing::info!(
        "{}",
        grant_log_line(&pending.requested_scopes, &claims, &granted)
    );
    if granted.is_empty() {
        return redirect_with_error(&pending, "access_denied");
    }
    let downstream_code = random_token(48);
    let record = AuthCode {
        client_id: pending.client_id.clone(),
        redirect_uri: pending.redirect_uri.clone(),
        code_challenge: pending.code_challenge.clone(),
        subject: claims.sub.clone(),
        scopes: granted,
        expires_at: now_secs() + 300,
        local_account: None,
        local_token_version: None,
    };
    if state
        .db
        .insert_code(&sha256_hex(&downstream_code), &record)
        .is_err()
    {
        return oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "could not issue code",
        );
    }
    let mut url = pending.redirect_uri.clone();
    url.push_str(if url.contains('?') { "&" } else { "?" });
    url.push_str(&format!("code={}", urlencoding(&downstream_code)));
    if let Some(s) = &pending.state {
        url.push_str(&format!("&state={}", urlencoding(s)));
    }
    Redirect::to(&url).into_response()
}

/// One-line, scope-only record of an authorization decision: downstream
/// requested scopes, the upstream token's scope-string scopes, which
/// boolean entitlement claims were present (and true/false), the derived
/// entitled scopes, and the granted scopes. Contains no subject, no token
/// material, and no claim values other than the boolean flags — safe to
/// log at info level for grant-path diagnosis.
pub fn grant_log_line(requested: &[String], claims: &Claims, granted: &[String]) -> String {
    let mut upstream_scope: Vec<String> = Vec::new();
    if let Some(s) = &claims.scope {
        upstream_scope.extend(s.split_whitespace().map(|x| x.to_string()));
    }
    if let Some(serde_json::Value::Array(a)) = &claims.scp {
        upstream_scope.extend(a.iter().filter_map(|v| v.as_str().map(|x| x.to_string())));
    }
    let flag = |v: Option<bool>| match v {
        Some(true) => "true",
        Some(false) => "false",
        None => "absent",
    };
    format!(
        "oauth_grant requested=[{}] upstream_scope=[{}] entitlement_claims={{opencode_use:{} opencode_admin:{} knock_send:{} knock_admin:{} openbot:{} openbot_admin:{} instabox:{} instabox_admin:{} krino_use:{} krino_admin:{} muse_chat:{} general_edit:{} approvals_answer:{}}} entitled=[{}] granted=[{}]",
        requested.join(" "),
        upstream_scope.join(" "),
        flag(claims.opencode_use),
        flag(claims.opencode_admin),
        flag(claims.knock_send),
        flag(claims.knock_admin),
        flag(claims.openbot),
        flag(claims.openbot_admin),
        flag(claims.instabox),
        flag(claims.instabox_admin),
        flag(claims.krino_use),
        flag(claims.krino_admin),
        flag(claims.muse_chat),
        flag(claims.general_edit),
        flag(claims.approvals_answer),
        claims.scopes().join(" "),
        granted.join(" "),
    )
}

fn redirect_with_error(pending: &PendingAuth, error: &str) -> Response {
    let mut url = pending.redirect_uri.clone();
    url.push_str(if url.contains('?') { "&" } else { "?" });
    url.push_str(&format!("error={error}"));
    if let Some(s) = &pending.state {
        url.push_str(&format!("&state={}", urlencoding(s)));
    }
    Redirect::to(&url).into_response()
}

#[derive(Debug, Deserialize)]
pub struct TokenForm {
    pub grant_type: String,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub redirect_uri: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub code_verifier: Option<String>,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub resource: Option<String>,
}

fn token_response(
    state: &AppState,
    subject: &str,
    client_id: &str,
    scopes: &[String],
    with_refresh: bool,
    local: Option<(&str, i64)>,
) -> Response {
    let access = match local {
        Some((account, version)) => issue_downstream_local_token(
            &state.signing_key,
            &state.config,
            subject,
            client_id,
            scopes,
            account,
            version,
        ),
        None => issue_downstream_token(
            &state.signing_key,
            &state.config,
            subject,
            client_id,
            scopes,
        ),
    };
    let access = match access {
        Ok(t) => t,
        Err(_) => {
            return oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "token issue failed",
            );
        }
    };
    let mut body = json!({
        "access_token": access,
        "token_type": "Bearer",
        "expires_in": state.config.access_token_ttl_secs,
        "scope": scopes.join(" "),
    });
    if with_refresh {
        let refresh = random_token(48);
        let record = RefreshToken {
            client_id: client_id.to_string(),
            subject: subject.to_string(),
            scopes: scopes.to_vec(),
            expires_at: now_secs() + state.config.refresh_token_ttl_secs,
            revoked: false,
            local_account: local.map(|(a, _)| a.to_string()),
            local_token_version: local.map(|(_, v)| v),
        };
        if state
            .db
            .insert_refresh(&sha256_hex(&refresh), &record)
            .is_ok()
        {
            body["refresh_token"] = json!(refresh);
        }
    }
    Json(body).into_response()
}

pub async fn token(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<TokenForm>,
) -> Response {
    let cfg = &state.config;
    if !cfg.facade_enabled() && form.grant_type != "client_credentials" {
        return oauth_error(
            StatusCode::NOT_FOUND,
            "not_found",
            "OAuth facade not enabled",
        );
    }
    // client_secret_basic support
    let basic = basic_credentials(&headers);
    let mut client_id = form.client_id.clone();
    let mut client_secret = form.client_secret.clone();
    if client_id.is_none()
        && let Some((id, secret)) = &basic
    {
        client_id = Some(id.clone());
        client_secret = Some(secret.clone());
    }
    match form.grant_type.as_str() {
        "authorization_code" => {
            let (Some(code), Some(verifier)) = (form.code.clone(), form.code_verifier.clone())
            else {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "code and code_verifier required",
                );
            };
            let record = match state.db.take_code(&sha256_hex(&code)) {
                Ok(Some(r)) if r.expires_at > now_secs() => r,
                _ => {
                    return oauth_error(
                        StatusCode::BAD_REQUEST,
                        "invalid_grant",
                        "code expired or already used",
                    );
                }
            };
            if client_id.as_deref() != Some(record.client_id.as_str()) {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "client_id mismatch",
                );
            }
            // Defence in depth: only the built-in admin client holds stoa.admin.
            if record.client_id != ADMIN_UI_CLIENT_ID
                && record.scopes.iter().any(|s| s == SCOPE_STOA_ADMIN)
            {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_scope",
                    "stoa.admin not granted",
                );
            }
            let Ok(Some(client)) = resolve_client(&state, &record.client_id) else {
                return invalid_client();
            };
            if !client_authenticated(&client, basic.as_ref(), form.client_secret.as_deref()) {
                return invalid_client();
            }
            if form.redirect_uri.as_deref() != Some(record.redirect_uri.as_str()) {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "redirect_uri mismatch",
                );
            }
            if !ct_eq(&sha256_b64url(&verifier), &record.code_challenge) {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "PKCE verification failed",
                );
            }
            let local = match (record.local_account.as_deref(), record.local_token_version) {
                (Some(acct), Some(version)) => {
                    if !state.db.local_binding_valid(acct, version).unwrap_or(false) {
                        return oauth_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_grant",
                            "code expired or already used",
                        );
                    }
                    Some((acct, version))
                }
                (None, None) => None,
                _ => {
                    return oauth_error(
                        StatusCode::BAD_REQUEST,
                        "invalid_grant",
                        "code expired or already used",
                    );
                }
            };
            // The admin UI signs in once and keeps no refresh token: its session
            // is the bound lifetime, re-checked as described in docs/security.md.
            let with_refresh = record.client_id != ADMIN_UI_CLIENT_ID;
            token_response(
                &state,
                &record.subject,
                &record.client_id,
                &record.scopes,
                with_refresh,
                local,
            )
        }
        "refresh_token" => {
            let Some(presented) = form.refresh_token.clone() else {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "refresh_token required",
                );
            };
            let hash = sha256_hex(&presented);
            let record = match state.db.get_refresh(&hash) {
                Ok(Some(r)) if !r.revoked && r.expires_at > now_secs() => r,
                _ => {
                    return oauth_error(
                        StatusCode::BAD_REQUEST,
                        "invalid_grant",
                        "refresh token invalid or revoked",
                    );
                }
            };
            if client_id.as_deref() != Some(record.client_id.as_str()) {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "client_id mismatch",
                );
            }
            let Ok(Some(client)) = state.db.get_client(&record.client_id) else {
                return invalid_client();
            };
            if !client_authenticated(&client, basic.as_ref(), form.client_secret.as_deref()) {
                return invalid_client();
            }
            let local = match (record.local_account.as_deref(), record.local_token_version) {
                (Some(acct), Some(version)) => {
                    if !state.db.local_binding_valid(acct, version).unwrap_or(false) {
                        let _ = state.db.revoke_refresh(&hash);
                        return oauth_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_grant",
                            "refresh token invalid or revoked",
                        );
                    }
                    Some((acct, version))
                }
                (None, None) => None,
                _ => {
                    let _ = state.db.revoke_refresh(&hash);
                    return oauth_error(
                        StatusCode::BAD_REQUEST,
                        "invalid_grant",
                        "refresh token invalid or revoked",
                    );
                }
            };
            // Rotate: revoke presented, issue new pair.
            let _ = state.db.revoke_refresh(&hash);
            token_response(
                &state,
                &record.subject,
                &record.client_id,
                &record.scopes,
                true,
                local,
            )
        }
        "client_credentials" => {
            let (Some(id), Some(secret)) = (client_id.clone(), client_secret.clone()) else {
                return oauth_error(
                    StatusCode::UNAUTHORIZED,
                    "invalid_client",
                    "client credentials required",
                );
            };
            let hash = sha256_hex(&secret);
            let clients = state.db.active_machine_clients().unwrap_or_default();
            let machine = clients
                .iter()
                .find(|m| m.client_id == id && ct_eq(&hash, &m.secret_sha256.to_ascii_lowercase()));
            let Some(machine) = machine else {
                return oauth_error(
                    StatusCode::UNAUTHORIZED,
                    "invalid_client",
                    "unknown machine client",
                );
            };
            // allowed_scopes() strips approvals.answer unless the entry
            // explicitly opts in ("approvals_answer": true) — agent
            // machine clients cannot obtain it from the scope list alone.
            let allowed: Vec<String> = machine.allowed_scopes();
            let requested: Vec<String> = form
                .scope
                .clone()
                .unwrap_or_default()
                .split_whitespace()
                .map(|s| s.to_string())
                .collect();
            let granted: Vec<String> = if requested.is_empty() {
                // approvals.answer is never granted by omission, even to
                // an explicitly opted-in machine client.
                allowed
                    .iter()
                    .filter(|s| s.as_str() != SCOPE_APPROVALS_ANSWER)
                    .cloned()
                    .collect()
            } else {
                requested
                    .iter()
                    .filter(|s| allowed.contains(s))
                    .cloned()
                    .collect()
            };
            if granted.is_empty() {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_scope",
                    "no requested scope is allowed for this client",
                );
            }
            token_response(&state, &format!("machine:{id}"), &id, &granted, false, None)
        }
        other => oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            &format!("grant_type {other} not supported"),
        ),
    }
}

#[derive(Debug, Deserialize)]
pub struct RevokeForm {
    pub token: String,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_secret: Option<String>,
}

/// Token revocation (RFC 7009). The caller authenticates as a client first,
/// with the same rules as the token endpoint, and may revoke only refresh
/// tokens issued to that client. Any other token, including an unknown one,
/// gets the same empty 200, so the response does not reveal which tokens exist.
pub async fn revoke(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<RevokeForm>,
) -> Response {
    let basic = basic_credentials(&headers);
    let client_id = form
        .client_id
        .clone()
        .or_else(|| basic.as_ref().map(|(id, _)| id.clone()));
    let Some(client_id) = client_id else {
        return invalid_client();
    };
    let Ok(Some(client)) = state.db.get_client(&client_id) else {
        return invalid_client();
    };
    if !client_authenticated(&client, basic.as_ref(), form.client_secret.as_deref()) {
        return invalid_client();
    }
    let hash = sha256_hex(&form.token);
    if let Ok(Some(record)) = state.db.get_refresh(&hash)
        && record.client_id == client.client_id
    {
        let _ = state.db.revoke_refresh(&hash);
    }
    StatusCode::OK.into_response()
}

pub fn urlencoding(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn admin_ui_grant_is_only_requested_and_entitled_stoa_admin() {
        let req = strings(&["stoa.admin"]);
        assert_eq!(admin_ui_grant(&req, true), strings(&["stoa.admin"]));
        assert!(admin_ui_grant(&req, false).is_empty());
        assert!(admin_ui_grant(&strings(&["opencode.use"]), true).is_empty());
        // The general grant never gives stoa.admin, even when it is entitled.
        let entitled = strings(&["stoa.admin", "opencode.use"]);
        assert!(
            !grant_scopes(&req, &entitled)
                .iter()
                .any(|s| s == SCOPE_STOA_ADMIN)
        );
    }

    #[test]
    fn grant_scopes_no_crossing() {
        // Agent entitled to knock.send + muse.chat, requesting everything:
        // approvals.answer and opencode scopes do not cross in.
        let entitled = strings(&[SCOPE_KNOCK_SEND, SCOPE_MUSE_CHAT]);
        let requested = strings(&[
            SCOPE_KNOCK_SEND,
            SCOPE_MUSE_CHAT,
            SCOPE_APPROVALS_ANSWER,
            SCOPE_USE,
            SCOPE_ADMIN,
        ]);
        let granted = grant_scopes(&requested, &entitled);
        #[cfg(feature = "muse")]
        assert!(granted.iter().any(|s| s == SCOPE_MUSE_CHAT), "{granted:?}");
        assert!(
            !granted.iter().any(|s| s == SCOPE_APPROVALS_ANSWER),
            "{granted:?}"
        );
        assert!(!granted.iter().any(|s| s == SCOPE_USE), "{granted:?}");
        assert!(!granted.iter().any(|s| s == SCOPE_ADMIN), "{granted:?}");
    }

    #[test]
    fn general_edit_granted_only_when_entitled() {
        // Off by omission: an entitled-everything-else token does not get it.
        let granted = grant_scopes(&[], &strings(&[SCOPE_USE]));
        assert!(
            !granted.iter().any(|s| s == SCOPE_GENERAL_EDIT),
            "{granted:?}"
        );
        // Requested but not entitled: not granted.
        let granted = grant_scopes(&strings(&[SCOPE_GENERAL_EDIT]), &strings(&[SCOPE_USE]));
        assert!(
            !granted.iter().any(|s| s == SCOPE_GENERAL_EDIT),
            "{granted:?}"
        );
        // Requested and entitled: granted, and nothing else crosses in.
        let granted = grant_scopes(
            &strings(&[SCOPE_GENERAL_EDIT]),
            &strings(&[SCOPE_GENERAL_EDIT]),
        );
        assert_eq!(granted, strings(&[SCOPE_GENERAL_EDIT]));
    }

    #[cfg(feature = "muse")]
    #[test]
    fn approvals_granted_only_on_explicit_request_and_entitlement() {
        let entitled = strings(&[SCOPE_USE, SCOPE_APPROVALS_ANSWER]);
        // No scope requested: entitled scopes flow, approvals does not.
        let granted = grant_scopes(&[], &entitled);
        assert!(granted.iter().any(|s| s == SCOPE_USE), "{granted:?}");
        assert!(
            !granted.iter().any(|s| s == SCOPE_APPROVALS_ANSWER),
            "{granted:?}"
        );
        // Explicit request + entitlement: granted (the owner's client).
        let granted = grant_scopes(&strings(&[SCOPE_APPROVALS_ANSWER]), &entitled);
        assert_eq!(granted, strings(&[SCOPE_APPROVALS_ANSWER]));
        // Explicit request without entitlement: not granted.
        let granted = grant_scopes(&strings(&[SCOPE_APPROVALS_ANSWER]), &strings(&[SCOPE_USE]));
        assert!(granted.is_empty(), "{granted:?}");
        // muse.chat follows the normal pattern (entitled + requested).
        let granted = grant_scopes(
            &strings(&[SCOPE_MUSE_CHAT]),
            &strings(&[SCOPE_MUSE_CHAT, SCOPE_APPROVALS_ANSWER]),
        );
        assert_eq!(granted, strings(&[SCOPE_MUSE_CHAT]));
    }

    #[cfg(feature = "krino")]
    #[test]
    fn krino_scopes_implication_and_no_crossing() {
        let facade = facade_scopes();
        assert!(facade.contains(&SCOPE_KRINO_USE));
        assert!(facade.contains(&SCOPE_KRINO_ADMIN));

        // Requesting admin with admin entitlement grants both admin and use.
        let granted = grant_scopes(
            &strings(&[SCOPE_KRINO_ADMIN]),
            &strings(&[SCOPE_KRINO_ADMIN]),
        );
        assert!(
            granted.iter().any(|s| s == SCOPE_KRINO_ADMIN),
            "{granted:?}"
        );
        assert!(granted.iter().any(|s| s == SCOPE_KRINO_USE), "{granted:?}");

        // Requesting only use does not grant admin even when entitled.
        let granted = grant_scopes(&strings(&[SCOPE_KRINO_USE]), &strings(&[SCOPE_KRINO_ADMIN]));
        assert_eq!(granted, strings(&[SCOPE_KRINO_USE]));

        // Admin request with only use entitlement never yields admin.
        let granted = grant_scopes(&strings(&[SCOPE_KRINO_ADMIN]), &strings(&[SCOPE_KRINO_USE]));
        assert!(
            !granted.iter().any(|s| s == SCOPE_KRINO_ADMIN),
            "{granted:?}"
        );
        assert!(granted.iter().any(|s| s == SCOPE_KRINO_USE), "{granted:?}");

        // Krino entitlement does not cross into other modules.
        let granted = grant_scopes(&strings(&[SCOPE_USE]), &strings(&[SCOPE_KRINO_USE]));
        assert!(granted.is_empty(), "{granted:?}");

        let claims = claims_from(json!({
            "iss": "https://idp.example", "sub": "user-42",
            "scope": "krino.use",
            "krino_use": true, "krino_admin": false,
        }));
        let line = grant_log_line(
            &strings(&[SCOPE_KRINO_USE]),
            &claims,
            &strings(&[SCOPE_KRINO_USE]),
        );
        assert!(line.contains("krino_use:true"), "{line}");
        assert!(line.contains("krino_admin:false"), "{line}");
    }

    fn claims_from(v: Value) -> Claims {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn grant_log_line_records_scopes_and_flags_only() {
        // Positive case: knock_send boolean present and true.
        let claims = claims_from(json!({
            "iss": "https://idp.example", "sub": "user-42-secret-subject",
            "scope": "openid opencode.use knock.send offline_access",
            "opencode_use": true, "opencode_admin": false, "knock_send": true,
        }));
        let line = grant_log_line(
            &strings(&[SCOPE_USE, SCOPE_KNOCK_SEND]),
            &claims,
            &strings(&[SCOPE_USE, SCOPE_KNOCK_SEND]),
        );
        assert!(
            line.contains("requested=[opencode.use knock.send]"),
            "{line}"
        );
        assert!(line.contains("knock_send:true"), "{line}");
        assert!(line.contains("opencode_admin:false"), "{line}");
        assert!(line.contains("knock_admin:absent"), "{line}");
        assert!(line.contains("granted=[opencode.use knock.send]"), "{line}");
        // Privacy guard: no subject or other claim values leak into the line.
        assert!(!line.contains("user-42-secret-subject"), "{line}");

        // Missing-claim case: booleans present, knock_send absent.
        let claims = claims_from(json!({
            "iss": "https://idp.example", "sub": "user-42",
            "scope": "openid opencode.use knock.send offline_access",
            "opencode_use": true, "opencode_admin": false,
        }));
        let line = grant_log_line(
            &strings(&[SCOPE_USE, SCOPE_KNOCK_SEND]),
            &claims,
            &strings(&[SCOPE_USE]),
        );
        assert!(line.contains("knock_send:absent"), "{line}");
        assert!(line.contains("granted=[opencode.use]"), "{line}");
    }
}
