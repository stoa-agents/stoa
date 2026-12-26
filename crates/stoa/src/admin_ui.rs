//! The admin UI: server-rendered HTML (no scripts, no external assets) for
//! the status of the server and a few knobs. It adds no logic of its own:
//! every change calls the same `registry::` functions as the `admin.*`
//! tools.
//!
//! Sign-in exchanges a credential that holds `stoa.admin` for a short-lived
//! in-memory session cookie. The credential is never stored or rendered.
//! The main path is the built-in admin client: a PKCE authorization-code flow
//! against Stoa's own `/authorize` (`oauth_start`), completed at
//! `/admin/callback` (`oauth_callback`) by exchanging the code at `/token`.
//! Credentials can also be an admin key, an access token (pasted), or a local
//! account holding `stoa.admin` (username and password, when local sign-in is
//! enabled). Mutating requests need the session, a same-origin
//! `Origin`/`Referer`, and the session's CSRF token.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use axum::{
    Form,
    body::Bytes,
    extract::{Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
};
use serde::Deserialize;

use crate::AppState;
use crate::auth::{
    AuthContext, SCOPE_APPROVALS_ANSWER, SCOPE_DOCS, SCOPE_STOA_ADMIN, SURFACE_SCOPES,
};
use crate::local_auth::{PeerAddr, check_origin, check_transport, client_ip_key};
use crate::oauth::{ADMIN_UI_CLIENT_ID, LocalSignInError, TokenForm, verify_local_sign_in};
use crate::opencode::OcError;
use crate::registry::{self, RegistryKind, ScopeKind};
use crate::util::{
    ct_eq, html_escape as esc, iso8601_utc, now_secs, random_token, sha256_b64url, sha256_hex,
};

const COOKIE: &str = "stoa_admin_session";
const SESSION_SECS: i64 = 3600;
const MAX_SESSIONS: usize = 64;
/// The browser's flow cookie, which ties a built-in sign-in to the browser
/// that started it. Its lifetime bounds how long a sign-in can take.
const FLOW_COOKIE: &str = "stoa_admin_flow";
const FLOW_SECS: i64 = 600;
const MAX_FLOWS: usize = 64;

/// How a session is re-validated on every request, so disabling the
/// credential that signed in ends the session.
enum Recheck {
    StaticKey(String),
    /// A local account: the session ends when the account is disabled,
    /// expires, is reset (token version changes) or loses `stoa.admin`.
    Local {
        username: String,
        version: i64,
    },
    /// Access tokens are bounded by the session lifetime.
    None,
}

struct Session {
    ctx: AuthContext,
    csrf: String,
    expires: i64,
    recheck: Recheck,
    flash: Option<String>,
}

/// A built-in sign-in in progress. Keyed by the hash of its `state`; it is
/// single-use and bound to the browser by the hash of the flow cookie.
struct Flow {
    cookie: String,
    verifier: String,
    expires: i64,
}

#[derive(Default)]
pub struct AdminSessions {
    sessions: Mutex<HashMap<String, Session>>,
    flows: Mutex<HashMap<String, Flow>>,
}

struct Active {
    actor: String,
    csrf: String,
    flash: Option<String>,
}

enum Denied {
    /// No usable session: sign in.
    SignIn,
    Response(Response),
}

fn page_response(status: StatusCode, body: String) -> Response {
    let mut resp = (status, body).into_response();
    let h = resp.headers_mut();
    for (k, v) in [
        (header::CONTENT_TYPE, "text/html; charset=utf-8"),
        (header::CACHE_CONTROL, "no-store"),
        (header::PRAGMA, "no-cache"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        // With no-referrer a browser can send Origin: null for a form POST
        // back to this server. Keep the origin check and suppress referrers
        // on requests to other sites.
        (header::REFERRER_POLICY, "same-origin"),
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        ),
    ] {
        h.insert(k, header::HeaderValue::from_static(v));
    }
    resp
}

fn text_error(status: StatusCode, msg: &str) -> Response {
    page_response(
        status,
        layout(
            None,
            "Refused",
            &format!("<p class=\"err\">{}</p>", esc(msg)),
        ),
    )
}

fn cookie_named(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    raw.split(';')
        .filter_map(|p| p.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_string())
}

fn cookie_id(headers: &HeaderMap) -> Option<String> {
    cookie_named(headers, COOKIE)
}

impl AdminSessions {
    fn insert_flow(&self, flow_state: &str, flow: Flow) {
        let mut map = self.flows.lock().unwrap();
        let now = now_secs();
        map.retain(|_, f| f.expires > now);
        if map.len() >= MAX_FLOWS
            && let Some(oldest) = map
                .iter()
                .min_by_key(|(_, f)| f.expires)
                .map(|(k, _)| k.clone())
        {
            map.remove(&oldest);
        }
        map.insert(sha256_hex(flow_state), flow);
    }

    /// Remove and return the flow for a `state`: one attempt per flow.
    fn take_flow(&self, flow_state: &str) -> Option<Flow> {
        self.flows.lock().unwrap().remove(&sha256_hex(flow_state))
    }
}

impl AppState {
    fn admin_session(&self, headers: &HeaderMap) -> Result<Active, Denied> {
        if self.config.auth_disabled {
            return Err(Denied::Response(text_error(
                StatusCode::NOT_FOUND,
                "the admin UI needs authentication, which is disabled on this server",
            )));
        }
        let Some(id) = cookie_id(headers) else {
            return Err(Denied::SignIn);
        };
        let key = sha256_hex(&id);
        let mut map = self.admin_sessions.sessions.lock().unwrap();
        let now = now_secs();
        let valid = match map.get(&key) {
            Some(s) if s.expires > now && s.ctx.has(SCOPE_STOA_ADMIN) => match &s.recheck {
                Recheck::StaticKey(name) => self
                    .db
                    .active_static_keys()
                    .map(|keys| {
                        keys.iter().any(|k| {
                            &k.name == name && k.scopes.iter().any(|s| s == SCOPE_STOA_ADMIN)
                        })
                    })
                    .unwrap_or(false),
                Recheck::Local { username, version } => self
                    .db
                    .get_local_account(username)
                    .ok()
                    .flatten()
                    .is_some_and(|a| {
                        a.is_active(now)
                            && a.token_version == *version
                            && a.allowed_scopes.iter().any(|s| s == SCOPE_STOA_ADMIN)
                    }),
                Recheck::None => true,
            },
            _ => false,
        };
        if !valid {
            map.remove(&key);
            return Err(Denied::SignIn);
        }
        let s = map.get_mut(&key).expect("checked above");
        Ok(Active {
            actor: s.ctx.subject.clone(),
            csrf: s.csrf.clone(),
            flash: s.flash.take(),
        })
    }

    fn admin_flash(&self, headers: &HeaderMap, msg: String) {
        if let Some(id) = cookie_id(headers)
            && let Some(s) = self
                .admin_sessions
                .sessions
                .lock()
                .unwrap()
                .get_mut(&sha256_hex(&id))
        {
            s.flash = Some(msg);
        }
    }
}

fn guard(
    state: &AppState,
    headers: &HeaderMap,
    peer: Option<IpAddr>,
    mutating: bool,
) -> Option<Response> {
    let cfg = &state.config;
    let r = if mutating {
        check_origin(cfg, headers, peer).map(|_| ())
    } else {
        check_transport(cfg, headers, peer).map(|_| ())
    };
    r.err()
        .map(|e| text_error(StatusCode::FORBIDDEN, e.description()))
}

// ---------- pages ----------

fn layout(nav: Option<&str>, title: &str, body: &str) -> String {
    let nav = match nav {
        Some(csrf) => format!(
            "<nav><a href=\"/admin\">Status</a> <a href=\"/admin/registries\">Registries</a>\
             <form method=\"post\" action=\"/admin/logout\" class=\"inline\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{}\"><button>Sign out</button></form></nav>",
            esc(csrf)
        ),
        None => String::new(),
    };
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Stoa admin - {}</title>\
         <style>body{{font:14px system-ui,sans-serif;max-width:60rem;margin:1rem auto;padding:0 1rem}}\
         table{{border-collapse:collapse;width:100%;margin:.5rem 0}}td,th{{border-bottom:1px solid #ccc;padding:.25rem .5rem;text-align:left}}\
         nav a{{margin-right:1rem}}form.inline{{display:inline}}.err{{color:#a00}}.warn{{color:#850}}.flash{{background:#eef;padding:.5rem}}\
         code{{background:#eee;padding:0 .25rem}}input[type=text],input[type=password]{{width:24rem}}</style></head><body>\
         <h1>Stoa admin</h1>{nav}<h2>{}</h2>{body}</body></html>",
        esc(title),
        esc(title)
    )
}

fn flash_html(f: &Option<String>) -> String {
    f.as_ref()
        .map(|m| format!("<p class=\"flash\">{}</p>", esc(m)))
        .unwrap_or_default()
}

fn post_form(csrf: &str, action: &str, fields: &[(&str, &str)], button: &str) -> String {
    let mut s = String::from("<form method=\"post\" action=\"/admin/act\" class=\"inline\">");
    s.push_str(&format!(
        "<input type=\"hidden\" name=\"csrf\" value=\"{}\">",
        esc(csrf)
    ));
    s.push_str(&format!(
        "<input type=\"hidden\" name=\"action\" value=\"{}\">",
        esc(action)
    ));
    for (k, v) in fields {
        s.push_str(&format!(
            "<input type=\"hidden\" name=\"{}\" value=\"{}\">",
            esc(k),
            esc(v)
        ));
    }
    s.push_str(&format!("<button>{}</button></form>", esc(button)));
    s
}

fn count(state: &AppState, table: &str) -> String {
    // `table` is always a literal from this file.
    let conn = state.db.conn();
    conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| {
        r.get::<_, i64>(0)
    })
    .map(|n| n.to_string())
    .unwrap_or_else(|_| "n/a".into())
}

fn status_body(state: &AppState, csrf: &str) -> String {
    let db = &state.db;
    let cfg = &state.config;
    let mut b = String::new();
    let ready = db.list_servers().is_ok();
    b.push_str(&format!(
        "<table><tr><th>Version</th><td>{}</td></tr><tr><th>Ready</th><td>{}</td></tr>\
         <tr><th>OAuth facade</th><td>{}</td></tr><tr><th>Local sign-in</th><td>{}</td></tr></table>",
        env!("CARGO_PKG_VERSION"),
        if ready { "yes" } else { "database error" },
        if cfg.facade_enabled() { "enabled" } else { "disabled" },
        if cfg.local_auth_enabled { "enabled" } else { "disabled" },
    ));
    b.push_str("<h3>Modules</h3><table><tr><th>Module</th><th>State</th><th></th></tr>");
    let modules = registry::list_modules(db);
    for m in modules["items"].as_array().into_iter().flatten() {
        let name = m["name"].as_str().unwrap_or_default();
        let on = m["enabled"].as_bool().unwrap_or(true);
        b.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(name),
            if on { "enabled" } else { "disabled" },
            post_form(
                csrf,
                "set_module",
                &[
                    ("name", name),
                    ("enabled", if on { "false" } else { "true" })
                ],
                if on { "Disable" } else { "Enable" }
            )
        ));
    }
    b.push_str("</table><p>The admin and general tools are core and cannot be disabled.</p>");
    let g = db.current_guidance(crate::tools::GUIDANCE_TEXT).ok();
    b.push_str("<h3>State</h3><table>");
    for (label, v) in [
        ("Static keys", count(state, "static_keys")),
        ("Machine clients", count(state, "machine_clients")),
        ("Redirect patterns", count(state, "redirect_patterns")),
        ("Callback ranges", count(state, "callback_ranges")),
        ("OpenCode servers", count(state, "servers")),
        ("InstaBox accounts", count(state, "instabox_accounts")),
        ("Krino instances", count(state, "krino_instances")),
        ("Knock subscribers", count(state, "knock_subscribers")),
        ("Registered OAuth clients", count(state, "oauth_clients")),
    ] {
        b.push_str(&format!("<tr><th>{label}</th><td>{}</td></tr>", esc(&v)));
    }
    if let Some(g) = g {
        b.push_str(&format!(
            "<tr><th>Guidance</th><td>version {}, updated by {} at {}</td></tr>",
            g.version,
            esc(&g.updated_by),
            esc(&iso8601_utc(g.updated_at))
        ));
    }
    b.push_str("</table><h3>Warnings</h3><ul>");
    let mut warnings: Vec<String> = Vec::new();
    if !registry_has_admin_key(state) {
        warnings.push("no active admin key: add one with `stoa admin-key-add`".into());
    }
    if db
        .registry_list(RegistryKind::CallbackRange)
        .map(|r| r.is_empty())
        .unwrap_or(false)
    {
        warnings.push(
            "callback policy is strict: only public https and same-host loopback http".into(),
        );
    }
    if db
        .registry_list(RegistryKind::RedirectPattern)
        .map(|r| r.is_empty())
        .unwrap_or(false)
    {
        warnings.push("no allowed redirect patterns: no OAuth client can register".into());
    }
    if db.module_enabled("openbot")
        && registry::MODULES.contains(&"openbot")
        && (db.setting(registry::SETTING_OPENBOT_API_URL).is_none()
            || db.setting(registry::SETTING_OPENBOT_SIGNAL_URL).is_none())
    {
        warnings.push("openbot is enabled but its API or signal URL is not set".into());
    }
    let off = db.disabled_modules();
    if !off.is_empty() {
        warnings.push(format!("disabled modules: {}", off.join(", ")));
    }
    if warnings.is_empty() {
        b.push_str("<li>none</li>");
    }
    for w in warnings {
        b.push_str(&format!("<li class=\"warn\">{}</li>", esc(&w)));
    }
    b.push_str("</ul>");
    b
}

fn registry_has_admin_key(state: &AppState) -> bool {
    let holds = |s: &[String]| s.iter().any(|x| x == SCOPE_STOA_ADMIN);
    state
        .db
        .active_static_keys()
        .map(|k| k.iter().any(|k| holds(&k.scopes)))
        .unwrap_or(false)
        || state
            .db
            .active_machine_clients()
            .map(|c| c.iter().any(|c| holds(&c.scopes)))
            .unwrap_or(false)
}

fn registries_body(state: &AppState, csrf: &str) -> String {
    let mut b = String::new();
    for (kind, kname, title) in [
        (RegistryKind::StaticKey, "static_key", "Static keys"),
        (
            RegistryKind::MachineClient,
            "machine_client",
            "Machine clients",
        ),
        (
            RegistryKind::RedirectPattern,
            "redirect_pattern",
            "Redirect patterns",
        ),
        (
            RegistryKind::CallbackRange,
            "callback_range",
            "Callback ranges",
        ),
    ] {
        b.push_str(&format!(
            "<h3>{title}</h3><table><tr><th>Id</th><th>Scopes</th><th>State</th><th></th></tr>"
        ));
        for r in state.db.registry_list(kind).unwrap_or_default() {
            let id = r["id"].as_str().unwrap_or_default();
            let disabled = r["disabled"].as_bool().unwrap_or(false);
            let scopes = r["scopes"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .unwrap_or_default();
            let f = [("kind", kname), ("id", id)];
            let mut toggle = f.to_vec();
            toggle.push(("disabled", if disabled { "false" } else { "true" }));
            b.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{} {}</td></tr>",
                esc(id),
                esc(&scopes),
                if disabled { "disabled" } else { "active" },
                post_form(
                    csrf,
                    "set_disabled",
                    &toggle,
                    if disabled { "Enable" } else { "Disable" }
                ),
                post_form(csrf, "delete", &f, "Delete"),
            ));
            let scope_kind = match kind {
                RegistryKind::StaticKey => Some(ScopeKind::StaticKey),
                RegistryKind::MachineClient => Some(ScopeKind::MachineClient),
                _ => None,
            };
            if let Some(scope_kind) = scope_kind {
                let held: Vec<String> = r["scopes"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|s| s.as_str().map(String::from))
                    .collect();
                b.push_str(&format!(
                    "<tr><td colspan=\"4\">{}</td></tr>",
                    scope_form(csrf, scope_kind, id, &held)
                ));
            }
        }
        b.push_str("</table>");
        let add = |action: &str, label: &str, field: &str, scopes: bool| {
            format!(
                "<form method=\"post\" action=\"/admin/act\"><input type=\"hidden\" name=\"csrf\" value=\"{}\">\
                 <input type=\"hidden\" name=\"action\" value=\"{action}\">\
                 <input type=\"text\" name=\"{field}\" placeholder=\"{label}\" required>{}\
                 <button>Add</button></form>",
                esc(csrf),
                if scopes {
                    " <input type=\"text\" name=\"scopes\" placeholder=\"scopes (default opencode.use)\">"
                } else {
                    ""
                }
            )
        };
        b.push_str(&match kind {
            RegistryKind::StaticKey => add("create_static_key", "name", "name", true),
            RegistryKind::MachineClient => add("create_machine_client", "client id", "name", true),
            RegistryKind::RedirectPattern => add(
                "add_redirect_pattern",
                "https://host/path/*",
                "value",
                false,
            ),
            RegistryKind::CallbackRange => {
                add("add_callback_range", "192.168.1.0/24", "value", false)
            }
        });
    }
    b.push_str("<h3>Settings</h3><table><tr><th>Name</th><th>Value</th><th></th></tr>");
    for name in registry::SETTING_NAMES {
        let v = state.db.setting(name).unwrap_or_default();
        b.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td><form method=\"post\" action=\"/admin/act\" class=\"inline\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{}\"><input type=\"hidden\" name=\"action\" value=\"set_setting\">\
             <input type=\"hidden\" name=\"name\" value=\"{}\"><input type=\"text\" name=\"value\" placeholder=\"new value (empty unsets)\">\
             <button>Save</button></form></td></tr>",
            esc(name),
            if v.is_empty() { "(unset)".into() } else { esc(&v) },
            esc(csrf),
            esc(name),
        ));
    }
    b.push_str("</table>");
    b
}

/// One participant's scope checkboxes: one per surface scope except
/// `approvals.answer` (never grantable here), checked when held.
fn scope_form(csrf: &str, kind: ScopeKind, id: &str, held: &[String]) -> String {
    let kind_name = match kind {
        ScopeKind::StaticKey => "static_key",
        ScopeKind::MachineClient => "machine_client",
    };
    let mut s = format!(
        "<details><summary>Scopes</summary><form method=\"post\" action=\"/admin/scopes\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{}\"><input type=\"hidden\" name=\"kind\" value=\"{kind_name}\">\
         <input type=\"hidden\" name=\"id\" value=\"{}\">",
        esc(csrf),
        esc(id)
    );
    for scope in SURFACE_SCOPES
        .iter()
        .filter(|s| **s != SCOPE_APPROVALS_ANSWER)
    {
        let doc = SCOPE_DOCS
            .iter()
            .find(|(s, _)| s == scope)
            .map(|(_, d)| *d)
            .unwrap_or_default();
        let checked = if held.iter().any(|h| h.as_str() == *scope) {
            " checked"
        } else {
            ""
        };
        s.push_str(&format!(
            "<p><label><input type=\"checkbox\" name=\"scopes\" value=\"{0}\"{checked}> <code>{0}</code> {1}</label></p>",
            esc(scope),
            esc(doc)
        ));
    }
    if held.iter().any(|h| h.as_str() == SCOPE_APPROVALS_ANSWER) {
        s.push_str(
            "<p class=\"warn\">Holds approvals.answer (an operator opt-in). It cannot be granted or \
             removed here; saving this form leaves it as it is.</p>",
        );
    }
    s.push_str("<button>Save scopes</button></form></details>");
    s
}

fn login_page(msg: Option<&str>, local: bool, built_in: bool) -> String {
    let built_in_form = if built_in {
        "<h3>Stoa sign-in</h3><p>Sign in through this server's own authorization: the local accounts \
         and identity provider it is configured with. The admin page gets a session from the same \
         authorization code flow as any client.</p>\
         <form method=\"get\" action=\"/admin/oauth/start\"><button>Sign in with Stoa</button></form>"
    } else {
        ""
    };
    let local_form = if local {
        "<h3>Local account</h3><p>Sign in with a local account that holds <code>stoa.admin</code>.</p>\
         <form method=\"post\" action=\"/admin/login/local\"><p><label>Username <input type=\"text\" name=\"username\" \
         autocomplete=\"username\" required></label></p><p><label>Password <input type=\"password\" name=\"password\" \
         autocomplete=\"current-password\" required></label></p><button>Sign in</button></form>\
         <h3>Access token or admin key</h3>"
    } else {
        ""
    };
    layout(
        None,
        "Sign in",
        &format!(
            "{}{built_in_form}{local_form}<p>Paste a credential that holds <code>stoa.admin</code>: an admin key or an access token. \
             It is exchanged for a session and not stored. A session from a pasted access token lasts at most an hour \
             and is not re-checked against revocation.</p>\
             <form method=\"post\" action=\"/admin/login\"><input type=\"password\" name=\"credential\" \
             autocomplete=\"off\" required> <button>Sign in</button></form>",
            msg.map(|m| format!("<p class=\"err\">{}</p>", esc(m)))
                .unwrap_or_default()
        ),
    )
}

// ---------- handlers ----------

fn sign_in_redirect() -> Response {
    Redirect::to("/admin/login").into_response()
}

fn denied(d: Denied, mutating: bool) -> Response {
    match d {
        Denied::Response(r) => r,
        Denied::SignIn if mutating => text_error(StatusCode::UNAUTHORIZED, "sign in required"),
        Denied::SignIn => sign_in_redirect(),
    }
}

pub async fn status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    PeerAddr(peer): PeerAddr,
) -> Response {
    if let Some(r) = guard(&state, &headers, peer, false) {
        return r;
    }
    match state.admin_session(&headers) {
        Ok(a) => page_response(
            StatusCode::OK,
            layout(
                Some(&a.csrf),
                "Status",
                &(flash_html(&a.flash) + &status_body(&state, &a.csrf)),
            ),
        ),
        Err(d) => denied(d, false),
    }
}

pub async fn registries(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    PeerAddr(peer): PeerAddr,
) -> Response {
    if let Some(r) = guard(&state, &headers, peer, false) {
        return r;
    }
    match state.admin_session(&headers) {
        Ok(a) => page_response(
            StatusCode::OK,
            layout(
                Some(&a.csrf),
                "Registries",
                &(flash_html(&a.flash) + &registries_body(&state, &a.csrf)),
            ),
        ),
        Err(d) => denied(d, false),
    }
}

pub async fn login_form(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    PeerAddr(peer): PeerAddr,
) -> Response {
    if let Some(r) = guard(&state, &headers, peer, false) {
        return r;
    }
    if state.config.auth_disabled {
        return text_error(StatusCode::NOT_FOUND, "the admin UI needs authentication");
    }
    page_response(
        StatusCode::OK,
        login_page(
            None,
            state.config.local_auth_enabled,
            state.config.facade_enabled(),
        ),
    )
}

#[derive(Deserialize)]
pub struct LoginForm {
    credential: String,
}

pub async fn login(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    PeerAddr(peer): PeerAddr,
    Form(form): Form<LoginForm>,
) -> Response {
    if state.config.auth_disabled {
        return text_error(StatusCode::NOT_FOUND, "the admin UI needs authentication");
    }
    // Same-origin, so another site cannot sign a browser in with its own key.
    if let Some(r) = guard(&state, &headers, peer, true) {
        return r;
    }
    let ip = client_ip_key(&state.config, &headers, peer);
    if !state
        .local_auth
        .limiter
        .reserve(&format!("ip:{ip}"), &format!("admin-login:{ip}"))
    {
        return text_error(
            StatusCode::TOO_MANY_REQUESTS,
            "too many sign-in attempts; try again later",
        );
    }
    let credential = form.credential.trim();
    let Some(ctx) = crate::authenticate(&state, credential).await else {
        return page_response(
            StatusCode::UNAUTHORIZED,
            login_page(
                Some("invalid credential"),
                state.config.local_auth_enabled,
                state.config.facade_enabled(),
            ),
        );
    };
    if !ctx.has(SCOPE_STOA_ADMIN) {
        return page_response(
            StatusCode::FORBIDDEN,
            login_page(
                Some("this credential does not hold stoa.admin"),
                state.config.local_auth_enabled,
                state.config.facade_enabled(),
            ),
        );
    }
    let recheck = match (ctx.issuer.as_str(), ctx.subject.strip_prefix("static:")) {
        ("static", Some(name)) => Recheck::StaticKey(name.to_string()),
        _ => Recheck::None,
    };
    start_session(&state, &headers, peer, ctx, recheck, admin_redirect())
}

#[derive(Deserialize)]
pub struct LocalLoginForm {
    username: String,
    password: String,
}

/// Sign-in with a local account. The account must hold `stoa.admin`; the
/// same rate limit, password check and account state as the OAuth local
/// sign-in apply (see `verify_local_sign_in`).
pub async fn local_login(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    PeerAddr(peer): PeerAddr,
    Form(form): Form<LocalLoginForm>,
) -> Response {
    if state.config.auth_disabled || !state.config.local_auth_enabled {
        return text_error(StatusCode::NOT_FOUND, "local sign-in is not enabled");
    }
    if let Some(r) = guard(&state, &headers, peer, true) {
        return r;
    }
    if let Err(e) = check_transport(&state.config, &headers, peer) {
        return text_error(StatusCode::FORBIDDEN, e.description());
    }
    let account =
        match verify_local_sign_in(&state, &headers, peer, &form.username, &form.password).await {
            Ok(a) => a,
            Err(LocalSignInError::RateLimited) => {
                return text_error(
                    StatusCode::TOO_MANY_REQUESTS,
                    "too many sign-in attempts; try again later",
                );
            }
            Err(LocalSignInError::Invalid) => {
                return page_response(
                    StatusCode::UNAUTHORIZED,
                    login_page(
                        Some("invalid username or password"),
                        true,
                        state.config.facade_enabled(),
                    ),
                );
            }
            Err(LocalSignInError::Server) => {
                return text_error(StatusCode::INTERNAL_SERVER_ERROR, "sign-in failed");
            }
        };
    if !account.allowed_scopes.iter().any(|s| s == SCOPE_STOA_ADMIN) {
        return page_response(
            StatusCode::FORBIDDEN,
            login_page(
                Some("this account does not hold stoa.admin"),
                true,
                state.config.facade_enabled(),
            ),
        );
    }
    let ctx = AuthContext {
        subject: format!("local:{}", account.username),
        client_id: None,
        scopes: vec![SCOPE_STOA_ADMIN.to_string()],
        issuer: state.config.base_url.clone(),
    };
    let recheck = Recheck::Local {
        username: account.username,
        version: account.token_version,
    };
    start_session(&state, &headers, peer, ctx, recheck, admin_redirect())
}

fn admin_redirect() -> Response {
    Redirect::to("/admin").into_response()
}

/// A redirect chain from another site can withhold the Strict session
/// cookie all the way to /admin. Finish that navigation here, then start
/// a same-site one. Never send the callback's code or state as a referrer.
fn upstream_landing() -> Response {
    let mut resp = page_response(
        StatusCode::OK,
        concat!(
            r#"<!doctype html><html lang="en"><head><meta charset="utf-8">"#,
            r#"<meta http-equiv="refresh" content="0;url=/admin">"#,
            r#"<title>Signed in to Stoa</title></head><body>"#,
            r#"<a href="/admin">Continue to Stoa admin</a></body></html>"#,
        )
        .into(),
    );
    resp.headers_mut().insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("no-referrer"),
    );
    resp
}

/// Create the session for a verified credential and set its cookie.
fn start_session(
    state: &AppState,
    headers: &HeaderMap,
    peer: Option<IpAddr>,
    ctx: AuthContext,
    recheck: Recheck,
    mut resp: Response,
) -> Response {
    let id = random_token(32);
    let csrf = random_token(24);
    {
        let mut map = state.admin_sessions.sessions.lock().unwrap();
        let now = now_secs();
        map.retain(|_, s| s.expires > now);
        if map.len() >= MAX_SESSIONS
            && let Some(oldest) = map
                .iter()
                .min_by_key(|(_, s)| s.expires)
                .map(|(k, _)| k.clone())
        {
            map.remove(&oldest);
        }
        map.insert(
            sha256_hex(&id),
            Session {
                ctx,
                csrf,
                expires: now + SESSION_SECS,
                recheck,
                flash: None,
            },
        );
    }
    let secure = check_transport(&state.config, headers, peer).is_ok_and(|s| s == "https");
    let cookie = format!(
        "{COOKIE}={id}; HttpOnly; SameSite=Strict; Path=/admin; Max-Age={SESSION_SECS}{}",
        if secure { "; Secure" } else { "" }
    );
    if let Ok(v) = cookie.parse() {
        resp.headers_mut().insert(header::SET_COOKIE, v);
    }
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    resp
}

#[derive(Deserialize)]
pub struct AdminCallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

/// Start the built-in sign-in: an authorization-code + PKCE request to Stoa's
/// own `/authorize` for the built-in admin client, which offers whatever
/// sign-in methods the operator configured. The state and the verifier stay
/// on the server; the browser gets only the flow cookie.
pub async fn oauth_start(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    PeerAddr(peer): PeerAddr,
) -> Response {
    if state.config.auth_disabled {
        return text_error(StatusCode::NOT_FOUND, "the admin UI needs authentication");
    }
    if let Some(r) = guard(&state, &headers, peer, false) {
        return r;
    }
    if !state.config.facade_enabled() {
        return text_error(
            StatusCode::NOT_FOUND,
            "sign-in through Stoa needs local sign-in or an identity provider on this server",
        );
    }
    let verifier = random_token(48);
    let flow_state = random_token(32);
    let cookie = random_token(32);
    state.admin_sessions.insert_flow(
        &flow_state,
        Flow {
            cookie: sha256_hex(&cookie),
            verifier: verifier.clone(),
            expires: now_secs() + FLOW_SECS,
        },
    );
    let base = &state.config.base_url;
    let query = [
        ("response_type", "code".to_string()),
        ("client_id", ADMIN_UI_CLIENT_ID.to_string()),
        ("redirect_uri", format!("{base}/admin/callback")),
        ("state", flow_state),
        ("code_challenge", sha256_b64url(&verifier)),
        ("code_challenge_method", "S256".to_string()),
        ("scope", SCOPE_STOA_ADMIN.to_string()),
    ]
    .iter()
    .map(|(k, v)| format!("{k}={}", crate::oauth::urlencoding(v)))
    .collect::<Vec<_>>()
    .join("&");
    let mut resp = Redirect::to(&format!("{base}/authorize?{query}")).into_response();
    let secure = check_transport(&state.config, &headers, peer).is_ok_and(|s| s == "https");
    set_cookie(
        &mut resp,
        &format!(
            "{FLOW_COOKIE}={cookie}; HttpOnly; SameSite=Lax; Path=/admin; Max-Age={FLOW_SECS}{}",
            if secure { "; Secure" } else { "" }
        ),
    );
    no_store(&mut resp);
    resp
}

/// Complete the built-in sign-in. The `state` is single-use and must belong
/// to this browser's flow cookie; the code is exchanged at `/token` (in
/// process, through the same handler) and must yield a session token for the
/// built-in client that holds `stoa.admin`.
pub async fn oauth_callback(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    PeerAddr(peer): PeerAddr,
    Query(q): Query<AdminCallbackQuery>,
) -> Response {
    if state.config.auth_disabled {
        return text_error(StatusCode::NOT_FOUND, "the admin UI needs authentication");
    }
    if let Some(r) = guard(&state, &headers, peer, false) {
        return r;
    }
    let local = state.config.local_auth_enabled;
    let built_in = state.config.facade_enabled();
    // Taken whether or not it matches: a flow is one attempt.
    let flow = q
        .state
        .as_deref()
        .and_then(|s| state.admin_sessions.take_flow(s));
    let bound = flow.as_ref().is_some_and(|f| {
        f.expires > now_secs()
            && cookie_named(&headers, FLOW_COOKIE)
                .is_some_and(|c| ct_eq(&sha256_hex(&c), &f.cookie))
    });
    let Some(flow) = flow.filter(|_| bound) else {
        return page_response(
            StatusCode::BAD_REQUEST,
            login_page(
                Some("sign-in could not be completed: start again from this browser"),
                local,
                built_in,
            ),
        );
    };
    let code = match (q.error.as_deref(), q.code) {
        (None, Some(code)) => code,
        _ => {
            return page_response(
                StatusCode::FORBIDDEN,
                login_page(
                    Some("sign-in was not granted: the account must hold stoa.admin"),
                    local,
                    built_in,
                ),
            );
        }
    };
    let form = TokenForm {
        grant_type: "authorization_code".into(),
        code: Some(code),
        redirect_uri: Some(format!("{}/admin/callback", state.config.base_url)),
        client_id: Some(ADMIN_UI_CLIENT_ID.into()),
        client_secret: None,
        code_verifier: Some(flow.verifier),
        refresh_token: None,
        scope: None,
        resource: None,
    };
    let token = crate::oauth::token(State(state.clone()), HeaderMap::new(), Form(form)).await;
    let access = if token.status() == StatusCode::OK {
        axum::body::to_bytes(token.into_body(), 16 * 1024)
            .await
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .and_then(|v| v["access_token"].as_str().map(String::from))
    } else {
        None
    };
    let validated = access.and_then(|t| {
        crate::auth::validate_downstream_token_full(&state.signing_key, &state.config, &t).ok()
    });
    let Some(validated) = validated else {
        return page_response(
            StatusCode::UNAUTHORIZED,
            login_page(Some("sign-in failed: start again"), local, built_in),
        );
    };
    if !validated.ctx.has(SCOPE_STOA_ADMIN)
        || validated.ctx.client_id.as_deref() != Some(ADMIN_UI_CLIENT_ID)
    {
        return page_response(
            StatusCode::FORBIDDEN,
            login_page(
                Some("this account does not hold stoa.admin"),
                local,
                built_in,
            ),
        );
    }
    // A local account is re-checked on every request; an upstream identity
    // has no local record to re-check (see docs/security.md).
    let (recheck, landing) = match validated.local {
        Some((username, version)) => (Recheck::Local { username, version }, admin_redirect()),
        None => (Recheck::None, upstream_landing()),
    };
    let mut resp = start_session(&state, &headers, peer, validated.ctx, recheck, landing);
    let secure = check_transport(&state.config, &headers, peer).is_ok_and(|s| s == "https");
    set_cookie(
        &mut resp,
        &format!(
            "{FLOW_COOKIE}=; HttpOnly; SameSite=Lax; Path=/admin; Max-Age=0{}",
            if secure { "; Secure" } else { "" }
        ),
    );
    resp
}

fn set_cookie(resp: &mut Response, value: &str) {
    if let Ok(v) = header::HeaderValue::from_str(value) {
        resp.headers_mut().append(header::SET_COOKIE, v);
    }
}

fn no_store(resp: &mut Response) {
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
}

#[derive(Deserialize)]
pub struct LogoutForm {
    csrf: String,
}

pub async fn logout(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    PeerAddr(peer): PeerAddr,
    Form(form): Form<LogoutForm>,
) -> Response {
    if let Some(r) = guard(&state, &headers, peer, true) {
        return r;
    }
    let active = match state.admin_session(&headers) {
        Ok(a) => a,
        Err(d) => return denied(d, true),
    };
    if !ct_eq(&form.csrf, &active.csrf) {
        return text_error(StatusCode::FORBIDDEN, "csrf check failed");
    }
    if let Some(id) = cookie_id(&headers) {
        state
            .admin_sessions
            .sessions
            .lock()
            .unwrap()
            .remove(&sha256_hex(&id));
    }
    let mut resp = Redirect::to("/admin/login").into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        header::HeaderValue::from_static(
            "stoa_admin_session=; HttpOnly; SameSite=Strict; Path=/admin; Max-Age=0",
        ),
    );
    resp
}

#[derive(Deserialize)]
pub struct ActForm {
    csrf: String,
    action: String,
    name: Option<String>,
    value: Option<String>,
    scopes: Option<String>,
    kind: Option<String>,
    id: Option<String>,
    enabled: Option<String>,
    disabled: Option<String>,
}

fn field(v: &Option<String>, what: &str) -> Result<String, OcError> {
    v.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .ok_or_else(|| OcError::Invalid(format!("{what} is required")))
}

fn kind_of(f: &ActForm) -> Result<RegistryKind, OcError> {
    serde_json::from_value(serde_json::json!(field(&f.kind, "kind")?))
        .map_err(|_| OcError::Invalid("unknown registry kind".into()))
}

/// Run one action through the shared registry functions. `Ok` carries a
/// one-time value to show once (a new key or secret) or a plain message.
fn perform(state: &AppState, f: &ActForm) -> Result<(String, Option<serde_json::Value>), OcError> {
    let db = &state.db;
    let scopes: Vec<String> = f
        .scopes
        .as_deref()
        .unwrap_or("")
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    Ok(match f.action.as_str() {
        "set_module" => {
            let name = field(&f.name, "name")?;
            let on = f.enabled.as_deref() == Some("true");
            registry::set_module_enabled(db, &name, on)?;
            (
                format!("{name} {}", if on { "enabled" } else { "disabled" }),
                None,
            )
        }
        "create_static_key" => {
            let v = registry::create_static_key(db, &field(&f.name, "name")?, &scopes)?;
            ("static key created".into(), Some(v))
        }
        "create_machine_client" => {
            let v = registry::create_machine_client(db, &field(&f.name, "name")?, &scopes)?;
            ("machine client created".into(), Some(v))
        }
        "add_redirect_pattern" => {
            registry::add_redirect_pattern(db, &field(&f.value, "value")?)?;
            ("redirect pattern added".into(), None)
        }
        "add_callback_range" => {
            registry::add_callback_range(db, &field(&f.value, "value")?)?;
            ("callback range added".into(), None)
        }
        "set_disabled" => {
            let id = field(&f.id, "id")?;
            registry::set_disabled(db, kind_of(f)?, &id, f.disabled.as_deref() == Some("true"))?;
            (format!("{id} updated"), None)
        }
        "delete" => {
            let id = field(&f.id, "id")?;
            registry::delete(db, kind_of(f)?, &id)?;
            (format!("{id} deleted"), None)
        }
        "set_setting" => {
            let name = field(&f.name, "name")?;
            let value = f.value.as_deref().map(str::trim).filter(|v| !v.is_empty());
            registry::set_setting(db, &name, value)?;
            (format!("{name} saved"), None)
        }
        other => return Err(OcError::Invalid(format!("unknown action {other}"))),
    })
}

pub async fn act(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    PeerAddr(peer): PeerAddr,
    Form(form): Form<ActForm>,
) -> Response {
    if let Some(r) = guard(&state, &headers, peer, true) {
        return r;
    }
    let active = match state.admin_session(&headers) {
        Ok(a) => a,
        Err(d) => return denied(d, true),
    };
    if !ct_eq(&form.csrf, &active.csrf) {
        return text_error(StatusCode::FORBIDDEN, "csrf check failed");
    }
    let back = if form.action == "set_module" {
        "/admin"
    } else {
        "/admin/registries"
    };
    match perform(&state, &form) {
        // A new key or secret is rendered in this response only: it is not
        // stored anywhere and cannot be shown again.
        Ok((msg, Some(secret))) => {
            let mut rows = String::new();
            for k in ["key", "client_secret"] {
                if let Some(v) = secret.get(k).and_then(|v| v.as_str()) {
                    rows.push_str(&format!("<p>Shown once: <code>{}</code></p>", esc(v)));
                }
            }
            page_response(
                StatusCode::OK,
                layout(
                    Some(&active.csrf),
                    "Created",
                    &format!(
                        "<p>{}</p>{rows}<p>Store it now: only its hash is kept.</p><p><a href=\"{back}\">Back</a></p>",
                        esc(&msg)
                    ),
                ),
            )
        }
        Ok((msg, None)) => {
            state.admin_flash(&headers, msg);
            Redirect::to(back).into_response()
        }
        Err(e) => {
            state.admin_flash(&headers, format!("Refused: {e}"));
            Redirect::to(back).into_response()
        }
    }
}

/// Replace a participant's scopes from the checkboxes on the registries page.
/// Same session, CSRF and Origin checks as `/admin/act`; the change is
/// `registry::set_scopes`, the function behind `admin.set_scopes`. The result
/// is shown as a flash on the registries page.
pub async fn set_scopes(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    PeerAddr(peer): PeerAddr,
    body: Bytes,
) -> Response {
    if let Some(r) = guard(&state, &headers, peer, true) {
        return r;
    }
    let active = match state.admin_session(&headers) {
        Ok(a) => a,
        Err(d) => return denied(d, true),
    };
    // Each checked box repeats `scopes`, which a struct extractor cannot read.
    let (mut csrf, mut kind, mut id) = (String::new(), String::new(), String::new());
    let mut scopes = Vec::new();
    for (key, value) in url::form_urlencoded::parse(&body) {
        match key.as_ref() {
            "csrf" => csrf = value.into_owned(),
            "kind" => kind = value.into_owned(),
            "id" => id = value.into_owned(),
            "scopes" => scopes.push(value.into_owned()),
            _ => {}
        }
    }
    if !ct_eq(&csrf, &active.csrf) {
        return text_error(StatusCode::FORBIDDEN, "csrf check failed");
    }
    let id = id.trim().to_string();
    let kind = match kind.as_str() {
        "static_key" => Ok(ScopeKind::StaticKey),
        "machine_client" => Ok(ScopeKind::MachineClient),
        _ => Err(OcError::Invalid("unknown registry kind".into())),
    };
    let msg = match kind
        .and_then(|kind| registry::set_scopes(&state.db, &active.actor, kind, &id, &scopes))
    {
        Ok(_) => format!("{id} scopes saved"),
        Err(e) => format!("Refused: {e}"),
    };
    state.admin_flash(&headers, msg);
    Redirect::to("/admin/registries").into_response()
}
