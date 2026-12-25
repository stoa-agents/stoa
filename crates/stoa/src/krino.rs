//! Krino module (feature `krino`): registered Krino instances behind the
//! same single MCP surface, modelled on the OpenCode/InstaBox registries.
//!
//! This MCP server is the Krino client. It holds each Krino operator MCP
//! key server-side in a credential file named by `credential_ref` (never
//! in tool arguments or output), and speaks Krino's native operator MCP
//! (`POST /mcp` JSON-RPC: `initialize`, `tools/list`, and the operator
//! `api` tool) with that bearer key. No Origin header is sent; redirects
//! are never followed; the endpoint must be an HTTPS origin (plain HTTP
//! is accepted only for explicitly opted-in loopback synthetic tests).
//!
//! Every operation is a typed tool over an exact native route allowlist.
//! Raw `api` proxy calls, settings, approvals, grants, credentials,
//! queues, terminal actions, gate/approval bypasses and publishing are
//! not exposed. Mission listing is sourced internally from `GET /api/desk`
//! and projected to safe task summaries only. Instances are read-only by
//! default (`allow_writes=false`); create/send tools require an explicit
//! per-instance write opt-in and still send only their narrow typed
//! fields (no permissions/model/tool/workspace override). Direct
//! messages to the standing Krino Assistant use the exact native
//! `POST /api/assistant/message` route with only `text` and optional
//! `request_id`; no assistant history/session/undo controls are exposed.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use url::Host;

use crate::db::{Db, KrinoInstanceRecord};
use crate::opencode::validate_credential_ref;

/// Protocol version offered in the operator MCP initialize handshake.
pub const MCP_PROTOCOL_VERSION: &str = "2025-06-18";
/// Upper bound accepted for an MCP response body.
pub const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug)]
pub enum KrinoError {
    Unavailable(String),
    Auth(String),
    NotFound(String),
    Invalid(String),
    Conflict(String),
    Forbidden(String),
    Upstream {
        status: u16,
        code: String,
        message: String,
    },
}

impl std::fmt::Display for KrinoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KrinoError::Unavailable(m) => write!(f, "krino unavailable: {m}"),
            KrinoError::Auth(m) => write!(f, "krino authentication failed: {m}"),
            KrinoError::NotFound(m) => write!(f, "krino not found: {m}"),
            KrinoError::Invalid(m) => write!(f, "invalid request: {m}"),
            KrinoError::Conflict(m) => write!(f, "krino conflict: {m}"),
            KrinoError::Forbidden(m) => write!(f, "krino forbidden: {m}"),
            KrinoError::Upstream {
                status,
                code,
                message,
            } => write!(f, "krino {status} {code}: {message}"),
        }
    }
}
impl std::error::Error for KrinoError {}

impl KrinoError {
    pub fn kind(&self) -> &'static str {
        match self {
            KrinoError::Unavailable(_) => "server_unavailable",
            KrinoError::Auth(_) => "upstream_auth",
            KrinoError::NotFound(_) => "not_found",
            KrinoError::Invalid(_) => "invalid_params",
            KrinoError::Conflict(_) => "conflict",
            KrinoError::Forbidden(_) => "forbidden",
            KrinoError::Upstream { .. } => "upstream_error",
        }
    }
}

/// Instance names follow the existing registry naming rule.
pub fn validate_instance_name(name: &str) -> Result<(), KrinoError> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(KrinoError::Invalid(
            "instance name must be 1-64 chars of [A-Za-z0-9._-]".into(),
        ));
    }
    Ok(())
}

fn is_loopback_host(u: &url::Url) -> bool {
    match u.host() {
        Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

fn is_metadata_host(u: &url::Url) -> bool {
    let host = u
        .host_str()
        .unwrap_or("")
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if matches!(
        host.as_str(),
        "169.254.169.254"
            | "metadata.google.internal"
            | "metadata.google.com"
            | "metadata"
            | "fd00:ec2::254"
            | "100.100.100.200"
            | "192.0.0.192"
    ) {
        return true;
    }
    match u.host() {
        Some(Host::Ipv4(ip)) => ip.is_link_local() || ip.is_broadcast() || ip.is_unspecified(),
        Some(Host::Ipv6(ip)) => {
            let first = ip.segments()[0];
            (first & 0xffc0) == 0xfe80
                || ip.is_unspecified()
                || ip
                    .to_ipv4_mapped()
                    .is_some_and(|v4| v4.is_link_local() || v4.is_unspecified())
        }
        _ => false,
    }
}

/// Validate and normalize a Krino base URL to a bare origin. Real
/// endpoints must be HTTPS; plain HTTP is permitted only for an explicit
/// loopback synthetic-test opt-in (`allow_loopback_http`). Credentials,
/// query, fragment, path/traversal and metadata hosts are rejected.
pub fn normalize_base_url(raw: &str, allow_loopback_http: bool) -> Result<String, KrinoError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
        || trimmed.contains('\\')
        || trimmed.contains("..")
    {
        return Err(KrinoError::Invalid(
            "base_url must be a plain URL without whitespace or traversal".into(),
        ));
    }
    let mut u = url::Url::parse(trimmed)
        .map_err(|e| KrinoError::Invalid(format!("invalid base_url: {e}")))?;
    match u.scheme() {
        "https" => {}
        "http" => {
            if !allow_loopback_http || !is_loopback_host(&u) {
                return Err(KrinoError::Invalid(
                    "base_url must use https; plain http is allowed only for explicitly opted-in loopback synthetic tests"
                        .into(),
                ));
            }
        }
        _ => {
            return Err(KrinoError::Invalid(
                "base_url must use https (or explicitly opted-in loopback http)".into(),
            ));
        }
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(KrinoError::Invalid(
            "base_url must not contain credentials; use credential_ref".into(),
        ));
    }
    if u.query().is_some() || u.fragment().is_some() {
        return Err(KrinoError::Invalid(
            "base_url must not contain query or fragment".into(),
        ));
    }
    if u.host_str().unwrap_or("").is_empty() {
        return Err(KrinoError::Invalid("base_url must have a host".into()));
    }
    if u.path() != "/" && !u.path().is_empty() {
        return Err(KrinoError::Invalid(
            "base_url must be an origin with no path".into(),
        ));
    }
    if is_metadata_host(&u) {
        return Err(KrinoError::Invalid(
            "cloud metadata endpoints are not allowed".into(),
        ));
    }
    u.set_path("");
    u.set_query(None);
    u.set_fragment(None);
    Ok(u.as_str().trim_end_matches('/').to_string())
}

/// Read an instance's operator MCP key from the secrets dir. The file is
/// either the plain key or JSON `{"operator_key": "..."}` (also accepts
/// `{"api_key": "..."}`). The secret itself never leaves this module.
pub fn read_krino_credential(
    secrets_dir: Option<&Path>,
    reference: &str,
) -> Result<String, KrinoError> {
    validate_credential_ref(reference).map_err(|e| KrinoError::Invalid(e.to_string()))?;
    let dir = secrets_dir.ok_or_else(|| {
        KrinoError::Invalid("no secrets directory configured on this MCP server".into())
    })?;
    let path = dir.join(reference);
    if path.parent() != Some(dir) {
        return Err(KrinoError::Invalid("invalid credential_ref".into()));
    }
    let content = std::fs::read_to_string(&path).map_err(|_| {
        KrinoError::Invalid(format!(
            "credential_ref '{reference}' not found in secrets directory"
        ))
    })?;
    parse_krino_credential(reference, content.trim())
}

fn validate_bearer_secret(reference: &str, key: &str) -> Result<String, KrinoError> {
    if key.is_empty() {
        return Err(KrinoError::Invalid(format!(
            "credential '{reference}' is empty"
        )));
    }
    if key.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(KrinoError::Invalid(format!(
            "credential '{reference}' contains invalid characters"
        )));
    }
    Ok(key.to_string())
}

pub fn parse_krino_credential(reference: &str, content: &str) -> Result<String, KrinoError> {
    if content.is_empty() {
        return Err(KrinoError::Invalid(format!(
            "credential '{reference}' is empty"
        )));
    }
    if !content.starts_with('{') {
        return validate_bearer_secret(reference, content);
    }
    let v: Value = serde_json::from_str(content)
        .map_err(|_| KrinoError::Invalid(format!("credential '{reference}' is not valid JSON")))?;
    let key = v
        .get("operator_key")
        .and_then(Value::as_str)
        .or_else(|| v.get("api_key").and_then(Value::as_str));
    match key {
        Some(k) => validate_bearer_secret(reference, k.trim()),
        None => Err(KrinoError::Invalid(format!(
            "credential '{reference}' has no operator_key"
        ))),
    }
}

fn validate_session_id(id: &str) -> Result<(), KrinoError> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Err(KrinoError::Invalid(
            "session_id must be 1-128 chars of [A-Za-z0-9_-]".into(),
        ));
    }
    Ok(())
}

fn validate_mission_id(id: i64) -> Result<(), KrinoError> {
    if id <= 0 {
        return Err(KrinoError::Invalid(
            "mission_id must be a positive integer".into(),
        ));
    }
    Ok(())
}

fn validate_nonempty(value: &str, field: &str, max: usize) -> Result<(), KrinoError> {
    if value.trim().is_empty() {
        return Err(KrinoError::Invalid(format!("{field} must not be empty")));
    }
    if value.len() > max {
        return Err(KrinoError::Invalid(format!(
            "{field} must be at most {max} bytes"
        )));
    }
    Ok(())
}

fn validate_request_id(id: &str) -> Result<(), KrinoError> {
    if id.is_empty() || id.len() > 128 || id.chars().any(|c| c.is_control()) {
        return Err(KrinoError::Invalid(
            "request_id must be 1-128 printable characters".into(),
        ));
    }
    Ok(())
}

/// Exact native route allowlist. Only the routes used by typed tools are
/// accepted; arbitrary API paths, settings, approvals, grants, terminal,
/// publishing and traversal are rejected before any request is sent.
pub fn validate_api_route(method: &str, path: &str) -> Result<(), KrinoError> {
    if !path.starts_with("/api/")
        || path.contains("..")
        || path.contains("//")
        || path.contains('\\')
        || path.contains('#')
        || path.contains('%')
        || path.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(KrinoError::Invalid(
            "path is not an allowed Krino API route".into(),
        ));
    }
    let (route, query) = match path.split_once('?') {
        Some((r, q)) => (r, Some(q)),
        None => (path, None),
    };
    if let Some(q) = query {
        if route != "/api/conversations" {
            return Err(KrinoError::Invalid(
                "query is not allowed on this Krino API route".into(),
            ));
        }
        let Some(before) = q.strip_prefix("before=") else {
            return Err(KrinoError::Invalid(
                "only the conversations before cursor is allowed".into(),
            ));
        };
        if before.is_empty() || before.len() > 20 || !before.bytes().all(|b| b.is_ascii_digit()) {
            return Err(KrinoError::Invalid(
                "conversations cursor must be digits".into(),
            ));
        }
    }
    match method.trim().to_ascii_uppercase().as_str() {
        "GET" => match route {
            "/api/health" | "/api/desk" | "/api/conversations" => Ok(()),
            _ if route.starts_with("/api/missions/") => {
                let id = &route["/api/missions/".len()..];
                if id.is_empty()
                    || id.len() > 20
                    || !id.bytes().all(|b| b.is_ascii_digit())
                    || id.parse::<i64>().map_or(true, |n| n <= 0)
                {
                    return Err(KrinoError::Invalid("invalid mission id".into()));
                }
                Ok(())
            }
            _ if route.starts_with("/api/sessions/") => {
                let id = &route["/api/sessions/".len()..];
                if id.contains('/') {
                    return Err(KrinoError::Invalid("invalid session id".into()));
                }
                validate_session_id(id)
            }
            _ => Err(KrinoError::Invalid(
                "GET route is not on the Krino allowlist".into(),
            )),
        },
        "POST" => match route {
            "/api/missions" | "/api/sessions" | "/api/assistant/message" => Ok(()),
            _ if route.starts_with("/api/sessions/") && route.ends_with("/message") => {
                let id = &route["/api/sessions/".len()..route.len() - "/message".len()];
                if id.contains('/') {
                    return Err(KrinoError::Invalid("invalid session id".into()));
                }
                validate_session_id(id)
            }
            _ => Err(KrinoError::Invalid(
                "POST route is not on the Krino allowlist".into(),
            )),
        },
        _ => Err(KrinoError::Invalid(
            "method must be GET or POST on the Krino allowlist".into(),
        )),
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct KrinoResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

pub type KrinoFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

/// Transport for one JSON-RPC POST to `{base_url}/mcp`. It owns the wire
/// framing and auth header so tests can fake the wire without faking
/// credentials.
pub trait KrinoTransport: Send + Sync {
    fn post_mcp<'a>(
        &'a self,
        base_url: &'a str,
        bearer: &'a str,
        payload: Value,
    ) -> KrinoFuture<'a, Result<KrinoResponse, KrinoError>>;
}

/// Real wire: reqwest with no redirect following and no Origin header.
pub struct HttpTransport {
    http: reqwest::Client,
    timeout: Duration,
}

impl HttpTransport {
    /// Own a dedicated HTTP client with redirect following disabled by
    /// construction: credentials must never cross a redirect.
    pub fn new(connect_timeout: Duration, timeout: Duration) -> Result<Self, reqwest::Error> {
        let http = reqwest::Client::builder()
            .connect_timeout(connect_timeout)
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .pool_max_idle_per_host(4)
            .user_agent(concat!("stoa/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(HttpTransport { http, timeout })
    }
}

impl KrinoTransport for HttpTransport {
    fn post_mcp<'a>(
        &'a self,
        base_url: &'a str,
        bearer: &'a str,
        payload: Value,
    ) -> KrinoFuture<'a, Result<KrinoResponse, KrinoError>> {
        Box::pin(async move {
            let url = format!("{}/mcp", base_url.trim_end_matches('/'));
            let resp = self
                .http
                .post(url)
                .timeout(self.timeout)
                .header("accept", "application/json")
                .bearer_auth(bearer)
                .json(&payload)
                .send()
                .await
                .map_err(|e| KrinoError::Unavailable(clip(&e.to_string(), 500)))?;
            let status = resp.status();
            if status.is_redirection() {
                return Err(KrinoError::Unavailable(format!(
                    "krino operator MCP returned redirect {status}; refusing to forward credentials"
                )));
            }
            let mut resp = resp;
            let mut bytes = Vec::new();
            while let Some(chunk) = resp
                .chunk()
                .await
                .map_err(|e| KrinoError::Unavailable(clip(&e.to_string(), 500)))?
            {
                if bytes.len() + chunk.len() > MAX_RESPONSE_BYTES {
                    return Err(KrinoError::Upstream {
                        status: 502,
                        code: "ResponseTooLarge".into(),
                        message: format!(
                            "krino response exceeds limit of {MAX_RESPONSE_BYTES} bytes"
                        ),
                    });
                }
                bytes.extend_from_slice(&chunk);
            }
            Ok(KrinoResponse {
                status: status.as_u16(),
                body: bytes,
            })
        })
    }
}

fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push('…');
        out
    }
}

fn error_fields(v: &Value) -> (String, String) {
    let err = v.get("error");
    let code = err
        .and_then(|e| e.get("code"))
        .map(|c| match c {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        })
        .unwrap_or_else(|| "Error".into());
    let message = err
        .and_then(|e| e.get("message"))
        .and_then(Value::as_str)
        .or_else(|| err.and_then(Value::as_str))
        .unwrap_or("upstream error")
        .to_string();
    (clip(&code, 100), clip(&message, 500))
}

pub fn map_http_error(status: u16, body: &[u8]) -> KrinoError {
    let v: Option<Value> = serde_json::from_slice(body).ok();
    let (code, message) = v
        .as_ref()
        .map(error_fields)
        .unwrap_or_else(|| ("Error".into(), format!("HTTP {status}")));
    match status {
        401 | 403 => KrinoError::Auth(format!("{code}: {message}")),
        404 => KrinoError::NotFound(format!("{code}: {message}")),
        400 | 422 => KrinoError::Invalid(format!("{code}: {message}")),
        409 => KrinoError::Conflict(format!("{code}: {message}")),
        _ => KrinoError::Upstream {
            status,
            code,
            message,
        },
    }
}

fn map_api_error(status: u16, body: &Value) -> KrinoError {
    let (code, message) = if body.get("error").is_some() {
        error_fields(body)
    } else {
        ("Error".into(), format!("HTTP {status}"))
    };
    match status {
        401 | 403 => KrinoError::Auth(format!("{code}: {message}")),
        404 => KrinoError::NotFound(format!("{code}: {message}")),
        400 | 422 => KrinoError::Invalid(format!("{code}: {message}")),
        409 => KrinoError::Conflict(format!("{code}: {message}")),
        _ => KrinoError::Upstream {
            status,
            code,
            message,
        },
    }
}

fn string_field(v: &Value, key: &str, max: usize) -> Value {
    match v.get(key) {
        Some(Value::String(s)) => Value::String(clip(s, max)),
        _ => Value::Null,
    }
}

fn int_field(v: &Value, key: &str) -> Value {
    match v.get(key) {
        Some(Value::Number(n)) => n.as_i64().map(Value::from).unwrap_or(Value::Null),
        _ => Value::Null,
    }
}

fn bool_field(v: &Value, key: &str) -> Value {
    match v.get(key) {
        Some(Value::Bool(b)) => Value::Bool(*b),
        _ => Value::Null,
    }
}

fn int_array_field(v: &Value, key: &str) -> Value {
    let Some(arr) = v.get(key).and_then(Value::as_array) else {
        return Value::Null;
    };
    Value::Array(
        arr.iter()
            .take(100)
            .filter_map(|x| x.as_i64().map(Value::from))
            .collect(),
    )
}

fn array_len(v: &Value, key: &str) -> usize {
    v.get(key)
        .and_then(Value::as_array)
        .map(|a| a.len())
        .unwrap_or(0)
}

/// Explicit safe task projection. Never copies unknown task fields
/// (permissions, handoff, routes, model/tool configuration, etc.).
pub fn task_summary(t: &Value) -> Value {
    json!({
        "id": int_field(t, "id"),
        "code": string_field(t, "code", 64),
        "title": string_field(t, "title", 500),
        "brief": string_field(t, "brief", 4000),
        "workspace": string_field(t, "workspace", 1000),
        "status": string_field(t, "status", 64),
        "ready": bool_field(t, "ready"),
        "priority": string_field(t, "priority", 16),
        "owner_session": string_field(t, "owner_session", 128),
        "owner_name": string_field(t, "owner_name", 200),
        "agent_name": string_field(t, "agent_name", 200),
        "parent_id": int_field(t, "parent_id"),
        "depends_on": int_array_field(t, "depends_on"),
        "subtasks": int_array_field(t, "subtasks"),
        "done_when": string_field(t, "done_when", 2000),
        "outcome": string_field(t, "outcome", 500),
        "result": string_field(t, "result", 4000),
        "note": string_field(t, "note", 4000),
        "created_at": string_field(t, "created_at", 64),
        "updated_at": string_field(t, "updated_at", 64),
        "completed_at": string_field(t, "completed_at", 64),
        "reviewed": bool_field(t, "reviewed"),
        "origin": string_field(t, "origin", 64),
    })
}

/// Explicit safe session projection. Never copies unknown session fields
/// (model, permissions, env, pending prompt, attention/context, etc.).
pub fn session_summary(s: &Value) -> Value {
    json!({
        "id": string_field(s, "id", 128),
        "name": string_field(s, "name", 300),
        "state": string_field(s, "state", 64),
        "status": string_field(s, "status", 64),
        "waiting": string_field(s, "waiting", 64),
        "waiting_reason": string_field(s, "waiting_reason", 64),
        "workspace": string_field(s, "workspace", 1000),
        "origin": string_field(s, "origin", 64),
        "tool": string_field(s, "tool", 64),
        "agent_name": string_field(s, "agent_name", 200),
        "task_id": int_field(s, "task_id"),
        "parent_id": string_field(s, "parent_id", 128),
        "activity": string_field(s, "activity", 500),
        "created_at": string_field(s, "created_at", 64),
        "updated_at": string_field(s, "updated_at", 64),
        "activity_at": string_field(s, "activity_at", 64),
    })
}

fn conversation_summary(c: &Value) -> Value {
    json!({
        "id": string_field(c, "id", 128),
        "name": string_field(c, "name", 300),
        "state": string_field(c, "state", 64),
        "workspace": string_field(c, "workspace", 1000),
    })
}

/// Public registry view: never the credential, only its reference name.
pub fn instance_view(i: &KrinoInstanceRecord) -> Value {
    json!({
        "name": i.name,
        "base_url": i.base_url,
        "credential_ref": i.credential_ref,
        "enabled": i.enabled,
        "allow_writes": i.allow_writes,
        "created_at": i.created_at,
        "updated_at": i.updated_at,
    })
}

/// The module service: instance registry (via `Db`), credential
/// resolution, operator MCP handshake, and one method per typed tool.
pub struct KrinoService {
    db: Arc<Db>,
    secrets_dir: Option<PathBuf>,
    allow_loopback_http: bool,
    transport: Arc<dyn KrinoTransport>,
}

impl KrinoService {
    pub fn new(
        db: Arc<Db>,
        secrets_dir: Option<PathBuf>,
        allow_loopback_http: bool,
        transport: Arc<dyn KrinoTransport>,
    ) -> Self {
        KrinoService {
            db,
            secrets_dir,
            allow_loopback_http,
            transport,
        }
    }

    pub fn allow_loopback_http(&self) -> bool {
        self.allow_loopback_http
    }

    pub fn list_instances(&self) -> Result<Vec<KrinoInstanceRecord>, KrinoError> {
        self.db
            .list_krino_instances()
            .map_err(|e| KrinoError::Unavailable(e.to_string()))
    }

    pub fn resolve_instance(&self, name: Option<&str>) -> Result<KrinoInstanceRecord, KrinoError> {
        let instances = self.list_instances()?;
        let mut chosen = match name {
            Some(n) => {
                let i = instances.into_iter().find(|i| i.name == n).ok_or_else(|| {
                    KrinoError::NotFound(format!("krino instance '{n}' is not registered"))
                })?;
                if !i.enabled {
                    return Err(KrinoError::Invalid(format!(
                        "krino instance '{n}' is disabled"
                    )));
                }
                i
            }
            None => {
                let total = instances.len();
                let enabled: Vec<_> = instances.into_iter().filter(|i| i.enabled).collect();
                match enabled.len() {
                    1 => enabled.into_iter().next().unwrap(),
                    0 => {
                        return Err(KrinoError::NotFound(if total == 0 {
                            "no krino instance is registered on this MCP server".into()
                        } else {
                            "no enabled krino instance is registered on this MCP server".into()
                        }));
                    }
                    _ => {
                        return Err(KrinoError::Invalid(format!(
                            "instance is required: {} krino instances are registered ({})",
                            enabled.len(),
                            enabled
                                .iter()
                                .map(|i| i.name.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        )));
                    }
                }
            }
        };
        // Revalidate the stored origin against the current transport
        // policy on every use: disabling the loopback HTTP opt-in (or
        // tightening validation) immediately blocks previously stored URLs.
        chosen.base_url = normalize_base_url(&chosen.base_url, self.allow_loopback_http)?;
        Ok(chosen)
    }

    fn bearer_for(&self, instance: &KrinoInstanceRecord) -> Result<String, KrinoError> {
        read_krino_credential(self.secrets_dir.as_deref(), &instance.credential_ref)
    }

    async fn rpc(
        &self,
        instance: &KrinoInstanceRecord,
        method: &str,
        params: Value,
    ) -> Result<Value, KrinoError> {
        let bearer = self.bearer_for(instance)?;
        let payload = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let resp = self
            .transport
            .post_mcp(&instance.base_url, &bearer, payload)
            .await?;
        if !(200..300).contains(&resp.status) {
            return Err(map_http_error(resp.status, &resp.body));
        }
        let v: Value = serde_json::from_slice(&resp.body).map_err(|_| KrinoError::Upstream {
            status: resp.status,
            code: "NonJsonResponse".into(),
            message: "expected JSON from the Krino operator MCP".into(),
        })?;
        if let Some(err) = v.get("error") {
            let (code, message) = error_fields(&json!({"error": err}));
            return Err(if code == "-32602" {
                KrinoError::Invalid(format!("{code}: {message}"))
            } else {
                KrinoError::Upstream {
                    status: resp.status,
                    code,
                    message,
                }
            });
        }
        v.get("result")
            .cloned()
            .ok_or_else(|| KrinoError::Upstream {
                status: resp.status,
                code: "MissingResult".into(),
                message: "Krino MCP response had no result".into(),
            })
    }

    /// Native operator MCP `initialize`. Returns only a safe projection.
    pub async fn initialize(&self, instance: &KrinoInstanceRecord) -> Result<Value, KrinoError> {
        let result = self
            .rpc(
                instance,
                "initialize",
                json!({
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "stoa", "version": env!("CARGO_PKG_VERSION")},
                }),
            )
            .await?;
        if !result.is_object() {
            return Err(KrinoError::Invalid(
                "Krino initialize returned an unexpected shape".into(),
            ));
        }
        Ok(json!({
            "protocol_version": string_field(&result, "protocolVersion", 64),
            "server_name": string_field(
                &json!({"v": result.pointer("/serverInfo/name").and_then(Value::as_str).unwrap_or("")}),
                "v",
                200,
            ),
            "server_version": string_field(
                &json!({"v": result.pointer("/serverInfo/version").and_then(Value::as_str).unwrap_or("")}),
                "v",
                100,
            ),
        }))
    }

    /// Native operator MCP `tools/list`, returning only tool names.
    pub async fn list_remote_tools(
        &self,
        instance: &KrinoInstanceRecord,
    ) -> Result<Vec<String>, KrinoError> {
        let result = self.rpc(instance, "tools/list", json!({})).await?;
        let tools = result
            .get("tools")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                KrinoError::Invalid("Krino tools/list returned an unexpected shape".into())
            })?;
        Ok(tools
            .iter()
            .take(100)
            .filter_map(|t| t.get("name").and_then(Value::as_str).map(str::to_owned))
            .collect())
    }

    async fn validate_remote(&self, instance: &KrinoInstanceRecord) -> Result<(), KrinoError> {
        self.initialize(instance).await?;
        let tools = self.list_remote_tools(instance).await?;
        if !tools.iter().any(|t| t == "api") {
            return Err(KrinoError::Invalid(
                "Krino operator MCP did not expose the expected api tool".into(),
            ));
        }
        Ok(())
    }

    /// Call the operator MCP `api` tool with an exact-allowlisted route.
    pub async fn call_api(
        &self,
        instance: &KrinoInstanceRecord,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value, KrinoError> {
        let method = method.trim().to_ascii_uppercase();
        validate_api_route(&method, path)?;
        if let Some(b) = &body
            && !b.is_object()
        {
            return Err(KrinoError::Invalid(
                "api call body must be a JSON object".into(),
            ));
        }
        let mut args = json!({"method": method, "path": path});
        if let Some(b) = body {
            args["body"] = b;
        }
        let result = self
            .rpc(
                instance,
                "tools/call",
                json!({"name": "api", "arguments": args}),
            )
            .await?;
        if result.get("isError").and_then(Value::as_bool) == Some(true) {
            let text = result
                .pointer("/content/0/text")
                .and_then(Value::as_str)
                .unwrap_or("Krino tool call failed");
            return Err(KrinoError::Invalid(format!(
                "Krino rejected the request: {}",
                clip(text, 500)
            )));
        }
        let text = result
            .pointer("/content/0/text")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                KrinoError::Invalid("Krino tools/call returned no text content".into())
            })?;
        let parsed: Value = serde_json::from_str(text).map_err(|_| KrinoError::Upstream {
            status: 200,
            code: "NonJsonResponse".into(),
            message: "expected JSON from the Krino api tool".into(),
        })?;
        let status = parsed.get("status").and_then(Value::as_u64).unwrap_or(0) as u16;
        let body = parsed.get("body").cloned().unwrap_or(Value::Null);
        if !(200..300).contains(&status) {
            return Err(map_api_error(status, &body));
        }
        Ok(body)
    }

    pub async fn add_instance(
        &self,
        name: &str,
        base_url: &str,
        credential_ref: &str,
        enabled: bool,
        allow_writes: bool,
        validate: bool,
    ) -> Result<Value, KrinoError> {
        validate_instance_name(name)?;
        let base = normalize_base_url(base_url, self.allow_loopback_http)?;
        validate_credential_ref(credential_ref).map_err(|e| KrinoError::Invalid(e.to_string()))?;
        let record = KrinoInstanceRecord {
            name: name.to_string(),
            base_url: base.clone(),
            credential_ref: credential_ref.to_string(),
            enabled,
            allow_writes,
            created_at: 0,
            updated_at: 0,
        };
        // Fail early if the credential file is missing or malformed, even
        // when remote validation is skipped.
        self.bearer_for(&record)?;
        if validate {
            self.validate_remote(&record).await?;
        }
        self.db
            .upsert_krino_instance(name, &base, credential_ref, enabled, allow_writes, false)
            .map_err(|e| KrinoError::Unavailable(e.to_string()))?;
        let stored = self
            .db
            .get_krino_instance(name)
            .map_err(|e| KrinoError::Unavailable(e.to_string()))?
            .ok_or_else(|| {
                KrinoError::Unavailable("krino instance vanished after upsert".into())
            })?;
        Ok(instance_view(&stored))
    }

    pub fn remove_instance(&self, name: &str) -> Result<Value, KrinoError> {
        validate_instance_name(name)?;
        let removed = self
            .db
            .remove_krino_instance(name)
            .map_err(|e| KrinoError::Unavailable(e.to_string()))?;
        if !removed {
            return Err(KrinoError::NotFound(format!(
                "krino instance '{name}' is not registered"
            )));
        }
        Ok(json!({"removed": name}))
    }

    pub async fn health(&self, instance: Option<&str>) -> Result<Value, KrinoError> {
        let i = self.resolve_instance(instance)?;
        let body = self.call_api(&i, "GET", "/api/health", None).await?;
        if !body.is_object() {
            return Err(KrinoError::Invalid(
                "Krino health response was not an object".into(),
            ));
        }
        Ok(json!({
            "instance": i.name,
            "ok": bool_field(&body, "ok"),
            "service": string_field(&body, "service", 100),
            "version": string_field(&body, "version", 100),
        }))
    }

    pub async fn list_missions(
        &self,
        instance: Option<&str>,
        limit: Option<u32>,
    ) -> Result<Value, KrinoError> {
        let i = self.resolve_instance(instance)?;
        let limit = limit.unwrap_or(50).clamp(1, 100) as usize;
        let body = self.call_api(&i, "GET", "/api/desk", None).await?;
        let tasks = body
            .get("tasks")
            .and_then(Value::as_array)
            .ok_or_else(|| KrinoError::Invalid("Krino desk response had no tasks list".into()))?;
        let total = tasks.len();
        let missions: Vec<Value> = tasks.iter().take(limit).map(task_summary).collect();
        Ok(json!({
            "instance": i.name,
            "missions": missions,
            "total": total,
            "truncated": total > missions.len(),
        }))
    }

    pub async fn get_mission(
        &self,
        instance: Option<&str>,
        mission_id: i64,
    ) -> Result<Value, KrinoError> {
        validate_mission_id(mission_id)?;
        let i = self.resolve_instance(instance)?;
        let path = format!("/api/missions/{mission_id}");
        let body = self.call_api(&i, "GET", &path, None).await?;
        let task = body
            .get("task")
            .filter(|t| t.is_object())
            .ok_or_else(|| KrinoError::Invalid("Krino mission response had no task".into()))?;
        let subtasks: Vec<Value> = body
            .get("subtasks")
            .and_then(Value::as_array)
            .map(|a| a.iter().take(100).map(task_summary).collect())
            .unwrap_or_default();
        let subtask_count = body
            .get("subtasks")
            .and_then(Value::as_array)
            .map(|a| a.len())
            .unwrap_or(0);
        Ok(json!({
            "instance": i.name,
            "mission": task_summary(task),
            "subtasks": subtasks,
            "subtask_count": subtask_count,
            "message_count": array_len(&body, "messages"),
            "evidence_count": array_len(&body, "evidence"),
        }))
    }

    pub async fn list_sessions(
        &self,
        instance: Option<&str>,
        before: Option<&str>,
    ) -> Result<Value, KrinoError> {
        let i = self.resolve_instance(instance)?;
        let path = match before {
            Some(cursor) => {
                if cursor.is_empty()
                    || cursor.len() > 20
                    || !cursor.bytes().all(|b| b.is_ascii_digit())
                {
                    return Err(KrinoError::Invalid("before cursor must be digits".into()));
                }
                format!("/api/conversations?before={cursor}")
            }
            None => "/api/conversations".to_string(),
        };
        let body = self.call_api(&i, "GET", &path, None).await?;
        let conversations = body
            .get("conversations")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                KrinoError::Invalid("Krino conversations response had no list".into())
            })?;
        let sessions: Vec<Value> = conversations
            .iter()
            .take(100)
            .map(conversation_summary)
            .collect();
        let next = match body.get("next") {
            Some(Value::String(s)) => Value::String(clip(s, 32)),
            _ => Value::Null,
        };
        Ok(json!({
            "instance": i.name,
            "sessions": sessions,
            "next": next,
        }))
    }

    pub async fn get_session(
        &self,
        instance: Option<&str>,
        session_id: &str,
    ) -> Result<Value, KrinoError> {
        validate_session_id(session_id)?;
        let i = self.resolve_instance(instance)?;
        let path = format!("/api/sessions/{session_id}");
        let body = self.call_api(&i, "GET", &path, None).await?;
        let session = body
            .get("session")
            .filter(|s| s.is_object())
            .ok_or_else(|| KrinoError::Invalid("Krino session response had no session".into()))?;
        let task = body
            .get("task")
            .filter(|t| t.is_object())
            .map(task_summary)
            .unwrap_or(Value::Null);
        Ok(json!({
            "instance": i.name,
            "session": session_summary(session),
            "task": task,
            "counts": {
                "runs": array_len(&body, "runs"),
                "events": array_len(&body, "events"),
                "questions": array_len(&body, "questions"),
                "children": array_len(&body, "children"),
                "messages": array_len(&body, "messages"),
                "output": array_len(&body, "output"),
            },
        }))
    }

    fn require_writes(&self, instance: &KrinoInstanceRecord) -> Result<(), KrinoError> {
        if !instance.allow_writes {
            return Err(KrinoError::Forbidden(format!(
                "krino instance '{}' is read-only (allow_writes=false); enable writes explicitly on the instance registration",
                instance.name
            )));
        }
        Ok(())
    }

    pub async fn create_mission(
        &self,
        instance: Option<&str>,
        title: &str,
        brief: &str,
        done_when: Option<&str>,
    ) -> Result<Value, KrinoError> {
        let i = self.resolve_instance(instance)?;
        self.require_writes(&i)?;
        validate_nonempty(title, "title", 500)?;
        validate_nonempty(brief, "brief", 8000)?;
        let mut request = json!({"title": title, "brief": brief});
        if let Some(dw) = done_when {
            validate_nonempty(dw, "done_when", 4000)?;
            request["done_when"] = json!(dw);
        }
        let body = self
            .call_api(&i, "POST", "/api/missions", Some(request))
            .await?;
        let task = body
            .get("task")
            .filter(|t| t.is_object())
            .ok_or_else(|| KrinoError::Invalid("Krino create mission returned no task".into()))?;
        Ok(json!({
            "instance": i.name,
            "mission": task_summary(task),
        }))
    }

    pub async fn create_session(
        &self,
        instance: Option<&str>,
        prompt: &str,
        name: Option<&str>,
    ) -> Result<Value, KrinoError> {
        let i = self.resolve_instance(instance)?;
        self.require_writes(&i)?;
        validate_nonempty(prompt, "prompt", 8000)?;
        let mut request = json!({"prompt": prompt});
        if let Some(n) = name {
            validate_nonempty(n, "name", 200)?;
            request["name"] = json!(n);
        }
        let body = self
            .call_api(&i, "POST", "/api/sessions", Some(request))
            .await?;
        let session = body
            .get("session")
            .filter(|s| s.is_object())
            .ok_or_else(|| {
                KrinoError::Invalid("Krino create session returned no session".into())
            })?;
        Ok(json!({
            "instance": i.name,
            "session": session_summary(session),
        }))
    }

    /// Send a narrow direct message to the standing Krino Assistant via
    /// the native operator route `POST /api/assistant/message`. Only
    /// `text` and optional `request_id` are sent; session selection,
    /// undo, permissions and other fields are never accepted.
    pub async fn message_assistant(
        &self,
        instance: Option<&str>,
        text: &str,
        request_id: Option<&str>,
    ) -> Result<Value, KrinoError> {
        let i = self.resolve_instance(instance)?;
        self.require_writes(&i)?;
        validate_nonempty(text, "text", 8000)?;
        let mut request = json!({"text": text});
        if let Some(rid) = request_id {
            validate_request_id(rid)?;
            request["request_id"] = json!(rid);
        }
        let body = self
            .call_api(&i, "POST", "/api/assistant/message", Some(request))
            .await?;
        let session_id = body
            .get("session_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                KrinoError::Invalid("Krino assistant message response had no session_id".into())
            })?;
        let response_request_id = match body.get("request_id") {
            Some(Value::String(s)) => Value::String(clip(s, 128)),
            _ => request_id
                .map(|s| Value::String(clip(s, 128)))
                .unwrap_or(Value::Null),
        };
        Ok(json!({
            "instance": i.name,
            "request_id": response_request_id,
            "session_id": Value::String(clip(session_id, 128)),
            "delivery": string_field(&body, "delivery", 64),
        }))
    }

    pub async fn send_session_message(
        &self,
        instance: Option<&str>,
        session_id: &str,
        text: &str,
        request_id: Option<&str>,
    ) -> Result<Value, KrinoError> {
        let i = self.resolve_instance(instance)?;
        self.require_writes(&i)?;
        validate_session_id(session_id)?;
        validate_nonempty(text, "text", 8000)?;
        let mut request = json!({"text": text});
        if let Some(rid) = request_id {
            validate_request_id(rid)?;
            request["request_id"] = json!(rid);
        }
        let path = format!("/api/sessions/{session_id}/message");
        let body = self.call_api(&i, "POST", &path, Some(request)).await?;
        let response_request_id = match body.get("request_id") {
            Some(Value::String(s)) => Value::String(clip(s, 128)),
            _ => request_id
                .map(|s| Value::String(clip(s, 128)))
                .unwrap_or(Value::Null),
        };
        let response_session_id = match body.get("session_id") {
            Some(Value::String(s)) => Value::String(clip(s, 128)),
            _ => Value::String(session_id.to_string()),
        };
        Ok(json!({
            "instance": i.name,
            "request_id": response_request_id,
            "session_id": response_session_id,
            "delivery": string_field(&body, "delivery", 64),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_url_validation() {
        assert_eq!(
            normalize_base_url("https://krino.example.invalid/", false).unwrap(),
            "https://krino.example.invalid"
        );
        assert!(normalize_base_url("http://krino.example.invalid", false).is_err());
        assert!(normalize_base_url("http://127.0.0.1:9999", false).is_err());
        assert_eq!(
            normalize_base_url("http://127.0.0.1:9999/", true).unwrap(),
            "http://127.0.0.1:9999"
        );
        assert_eq!(
            normalize_base_url("http://localhost:9999", true).unwrap(),
            "http://localhost:9999"
        );
        assert!(normalize_base_url("http://example.com", true).is_err());
        assert!(normalize_base_url("https://user:pass@krino.example.invalid", false).is_err());
        assert!(normalize_base_url("https://krino.example.invalid?x=1", false).is_err());
        assert!(normalize_base_url("https://krino.example.invalid#frag", false).is_err());
        assert!(normalize_base_url("https://krino.example.invalid/base", false).is_err());
        assert!(normalize_base_url("https://krino.example.invalid/../mcp", false).is_err());
        assert!(normalize_base_url("https://169.254.169.254", false).is_err());
        assert!(normalize_base_url("https://169.254.169.254./", false).is_err());
        assert!(normalize_base_url("https://[::ffff:169.254.169.254]", false).is_err());
        assert!(normalize_base_url("https://metadata.google.internal", false).is_err());
        assert!(normalize_base_url("https://[fd00:ec2::254]", false).is_err());
        assert!(normalize_base_url("ftp://krino.example.invalid", false).is_err());
    }

    #[test]
    fn credential_formats() {
        assert_eq!(
            parse_krino_credential("r", "kro_example").unwrap(),
            "kro_example"
        );
        assert_eq!(
            parse_krino_credential("r", r#"{"operator_key":"kro_x"}"#).unwrap(),
            "kro_x"
        );
        assert_eq!(
            parse_krino_credential("r", r#"{"api_key":"kro_y"}"#).unwrap(),
            "kro_y"
        );
        assert!(parse_krino_credential("r", "").is_err());
        assert!(parse_krino_credential("r", "bad key").is_err());
        assert!(parse_krino_credential("r", "{not json").is_err());
        assert!(parse_krino_credential("r", r#"{"nope":1}"#).is_err());
        assert!(parse_krino_credential("r", r#"{"operator_key":"bad\nkey"}"#).is_err());
    }

    #[test]
    fn route_allowlist_is_exact() {
        for (m, p) in [
            ("GET", "/api/health"),
            ("GET", "/api/desk"),
            ("GET", "/api/conversations"),
            ("GET", "/api/conversations?before=123"),
            ("GET", "/api/missions/1"),
            ("GET", "/api/sessions/550e8400-e29b-41d4-a716-446655440000"),
            ("POST", "/api/missions"),
            ("POST", "/api/sessions"),
            ("POST", "/api/assistant/message"),
            ("POST", "/api/sessions/abc-1/message"),
        ] {
            assert!(validate_api_route(m, p).is_ok(), "{m} {p}");
        }
        for (m, p) in [
            ("GET", "/api/assistant/message"),
            ("GET", "/api/assistant/history"),
            ("POST", "/api/assistant/history"),
            ("POST", "/api/assistant/fresh"),
            ("POST", "/api/assistant/open"),
            ("POST", "/api/assistant/message/"),
            ("POST", "/api/assistant/message/extra"),
            ("POST", "/api/assistant/message?x=1"),
            ("POST", "/api/assistant/message%2F"),
            ("GET", "/api/settings"),
            ("GET", "/api/approvals"),
            ("GET", "/api/projects"),
            ("GET", "/api/terminal"),
            ("GET", "/api/missions/0"),
            ("GET", "/api/missions/1/verdict"),
            ("GET", "/api/sessions/../settings"),
            ("GET", "/api/conversations?before=x"),
            ("GET", "/api/health?x=1"),
            ("POST", "/api/settings"),
            ("POST", "/api/approvals"),
            ("POST", "/api/sessions/abc/stop"),
            ("POST", "/api/sessions/abc/queue/add"),
            ("DELETE", "/api/missions/1"),
        ] {
            assert!(validate_api_route(m, p).is_err(), "{m} {p}");
        }
    }

    #[test]
    fn projections_drop_unknown_fields() {
        let task = json!({
            "id": 7, "code": "T-7", "title": "Do work", "brief": "brief",
            "status": "open", "permissions": "autopilot", "handoff": {"secret": "x"},
            "route": "/secret", "model": "m", "tool": "t"
        });
        let out = task_summary(&task);
        assert_eq!(out["id"], 7);
        assert_eq!(out["code"], "T-7");
        assert!(out.get("permissions").is_none());
        assert!(out.get("handoff").is_none());
        assert!(out.get("route").is_none());

        let session = json!({
            "id": "s1", "name": "n", "state": "running", "permissions": "autopilot",
            "env": {"SECRET": "x"}, "attention": {"message": "x"}
        });
        let out = session_summary(&session);
        assert_eq!(out["id"], "s1");
        assert!(out.get("permissions").is_none());
        assert!(out.get("env").is_none());
        assert!(out.get("attention").is_none());
    }
}
