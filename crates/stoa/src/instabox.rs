//! InstaBox module (feature `instabox`): shared test machines behind the
//! same surface, modelled on the OpenCode server registry.
//!
//! This MCP server is the InstaBox client: it holds the API keys of
//! the registered InstaBox accounts server-side (credential files in the
//! secrets directory, named by `credential_ref` — participants never see
//! a credential, exactly like the OpenCode registry). Any authenticated
//! participant holding the `instabox` scope discovers and uses machines
//! across every enabled account; there is no per-organization or
//! per-agent partitioning of machines. Account onboarding/revocation is
//! administrative (`instabox.admin`).
//!
//! API grounding (instabox.sh docs + the live OpenAPI description at
//! https://api.instabox.sh/v1/openapi.json):
//! - Base URL `https://api.instabox.sh`; bodies are JSON except file
//!   upload/download, which are raw bytes.
//! - Auth: an API key (`ibk_...`) as `Authorization: Bearer <token>`
//!   (a key also works as `X-API-Key`). API keys only, by design:
//!   InstaBox also offers OAuth apps, but this module deliberately
//!   does not use them — no token exchange, no refresh handling.
//! - Every credential belongs to exactly one workspace (org): a key
//!   reaches nothing outside it. `GET /v1/orgs` called with a credential
//!   lists only its own workspace — so one registered account per
//!   workspace is how multiple workspaces are aggregated here.
//! - Machines: `GET /v1/machines`, `GET /v1/machines/{id}` (the id may
//!   also be the machine's name). Lifecycle changes answer `202` with an
//!   operation object and REQUIRE an `Idempotency-Key` header:
//!   `POST /v1/machines/{id}/suspend`, `POST /v1/machines/{id}/resume`.
//! - Exec: `POST /v1/machines/{id}/exec` with exactly one of `cmd`
//!   (shell string, run with `bash -lc`) or `argv` (no shell), plus
//!   optional `cwd`, `envs`, `stdin`, `timeoutSeconds` (default 60, max
//!   600). NO Idempotency-Key: a retry runs the command again. A non-zero
//!   exit code is a 200 result, not an error.
//! - Files: `PUT /v1/machines/{id}/files?path=<abs>` with a raw
//!   octet-stream body (optional `mode`, `parents=true` query params)
//!   writes a file; `GET /v1/machines/{id}/files/content?path=<abs>`
//!   streams a file's exact bytes back.
//! - Usage: `GET /v1/usage` (optional `?org=<org id>`) returns the
//!   account/workspace usage and limits; `GET /v1/machines/{id}/usage`
//!   and `/metrics` exist per machine (not surfaced here yet).
//! - Errors are JSON `{"error": {"code": ..., "message": ...}}` style
//!   bodies whose `error.code` names the failure (`missing_key`,
//!   `missing_scope`, `machine_not_running`, `not_found`, ...); the code
//!   is preserved on the mapped error below.
//!
//! What is NOT implemented yet, deliberately:
//! - OAuth: InstaBox supports OAuth apps, but credentials here are
//!   API keys only (see the auth note above). There is no token
//!   exchange or refresh-token handling in this module.
//! - Machine create/delete and snapshots: the issue's tool list is the
//!   nine tools in `tools.rs`; lifecycle beyond resume/suspend is out of
//!   scope for this module's first cut.

#[cfg(test)]
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use serde_json::{Value, json};

use crate::db::{Db, InstaboxAccountRecord};
use crate::opencode::validate_credential_ref;
use crate::util::random_token;

pub const DEFAULT_API_BASE_URL: &str = "https://api.instabox.sh";
/// read_file refuses bodies larger than this: MCP results are JSON text,
/// so a file comes back base64-encoded and must stay bounded.
pub const MAX_READ_FILE_BYTES: usize = 4 * 1024 * 1024;
/// write_file accepts at most this many decoded bytes per call.
pub const MAX_WRITE_FILE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug)]
pub enum IbError {
    Unavailable(String),
    Auth(String),
    NotFound(String),
    Invalid(String),
    Conflict(String),
    Upstream {
        status: u16,
        code: String,
        message: String,
    },
}

impl std::fmt::Display for IbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IbError::Unavailable(m) => write!(f, "instabox unavailable: {m}"),
            IbError::Auth(m) => write!(f, "instabox authentication failed: {m}"),
            IbError::NotFound(m) => write!(f, "instabox not found: {m}"),
            IbError::Invalid(m) => write!(f, "invalid request: {m}"),
            IbError::Conflict(m) => write!(f, "instabox conflict: {m}"),
            IbError::Upstream {
                status,
                code,
                message,
            } => write!(f, "instabox {status} {code}: {message}"),
        }
    }
}
impl std::error::Error for IbError {}

impl IbError {
    pub fn kind(&self) -> &'static str {
        match self {
            IbError::Unavailable(_) => "server_unavailable",
            IbError::Auth(_) => "upstream_auth",
            IbError::NotFound(_) => "not_found",
            IbError::Invalid(_) => "invalid_params",
            IbError::Conflict(_) => "conflict",
            IbError::Upstream { .. } => "upstream_error",
        }
    }
}

/// Account names follow the OpenCode server-name rule (see
/// `opencode::validate_server_name`); kept local so this module does not
/// grow a second meaning for that validator.
pub fn validate_account_name(name: &str) -> Result<(), IbError> {
    crate::opencode::validate_server_name(name)
        .map_err(|e| IbError::Invalid(e.to_string().replace("server name", "account name")))
}

/// Validate an account's API base URL: http(s), no embedded credentials,
/// no query/fragment, no cloud-metadata host (mirrors
/// `opencode::normalize_server_url`, minus its OpenCode `/api` rule).
pub fn normalize_api_base_url(raw: &str) -> Result<String, IbError> {
    let u = url::Url::parse(raw.trim())
        .map_err(|e| IbError::Invalid(format!("invalid api base url: {e}")))?;
    if !matches!(u.scheme(), "http" | "https") {
        return Err(IbError::Invalid(
            "api base url must be http or https".into(),
        ));
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(IbError::Invalid(
            "api base url must not contain credentials; use credential_ref".into(),
        ));
    }
    if u.fragment().is_some() || u.query().is_some() {
        return Err(IbError::Invalid(
            "api base url must not contain query/fragment".into(),
        ));
    }
    let host = u.host_str().unwrap_or("").to_ascii_lowercase();
    if host.is_empty() {
        return Err(IbError::Invalid("api base url must have a host".into()));
    }
    if host == "169.254.169.254" || host == "metadata.google.internal" || host == "fd00:ec2::254" {
        return Err(IbError::Invalid(
            "cloud metadata endpoints are not allowed".into(),
        ));
    }
    Ok(u.to_string().trim_end_matches('/').to_string())
}

/// Read an account's API key from the secrets dir and return it as
/// the bearer token to send. File content is either the plain key
/// (`ibk_...`) or JSON: `{"api_key": "..."}`. API keys only — OAuth
/// grants are deliberately not supported (see the module docs), and
/// the `{"access_token": ...}` form is rejected rather than treated
/// as a static credential: an `iboa_...` access token expires after
/// an hour, so accepting one here would fail silently later. The
/// secret itself never leaves this module.
pub fn read_instabox_credential(
    secrets_dir: Option<&Path>,
    reference: &str,
) -> Result<String, IbError> {
    validate_credential_ref(reference).map_err(|e| IbError::Invalid(e.to_string()))?;
    let dir = secrets_dir.ok_or_else(|| {
        IbError::Invalid("no secrets directory configured on this MCP server".into())
    })?;
    let path = dir.join(reference);
    if path.parent() != Some(dir) {
        return Err(IbError::Invalid("invalid credential_ref".into()));
    }
    let content = std::fs::read_to_string(&path).map_err(|_| {
        IbError::Invalid(format!(
            "credential_ref '{reference}' not found in secrets directory"
        ))
    })?;
    parse_instabox_credential(reference, content.trim())
}

pub fn parse_instabox_credential(reference: &str, content: &str) -> Result<String, IbError> {
    if !content.starts_with('{') {
        if content.is_empty() {
            return Err(IbError::Invalid(format!(
                "credential '{reference}' is empty"
            )));
        }
        return Ok(content.to_string());
    }
    let v: Value = serde_json::from_str(content)
        .map_err(|_| IbError::Invalid(format!("credential '{reference}' is not valid JSON")))?;
    match v.get("api_key").and_then(|x| x.as_str()) {
        Some(key) => Ok(key.to_string()),
        None => Err(IbError::Invalid(format!(
            "credential '{reference}' has no api_key (API keys only; OAuth grants are not supported)"
        ))),
    }
}

/// One HTTP call against the InstaBox API. The transport owns auth
/// (it is given the resolved bearer token per call) so tests can fake
/// the wire without faking credentials.
#[derive(Debug, Clone, PartialEq)]
pub struct IbRequest {
    pub method: String,
    /// Path beginning with `/v1/`, appended to the account's base URL.
    pub path: String,
    pub query: Vec<(String, String)>,
    pub json_body: Option<Value>,
    pub raw_body: Option<Vec<u8>>,
    pub form_body: Option<Vec<(String, String)>>,
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct IbResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

impl IbResponse {
    pub fn json(&self) -> Result<Value, IbError> {
        if self.body.is_empty() {
            return Ok(json!({}));
        }
        serde_json::from_slice(&self.body).map_err(|_| IbError::Upstream {
            status: self.status,
            code: "NonJsonResponse".into(),
            message: "expected JSON from the InstaBox API".into(),
        })
    }
}

pub type IbFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

pub trait InstaboxTransport: Send + Sync {
    fn send<'a>(
        &'a self,
        base_url: &'a str,
        bearer: &'a str,
        req: IbRequest,
    ) -> IbFuture<'a, Result<IbResponse, IbError>>;
}

/// The real wire: reqwest with the same redirect policy as the OpenCode
/// client (never follow a redirect with a credential attached).
pub struct HttpTransport {
    http: reqwest::Client,
    timeout: Duration,
}

impl HttpTransport {
    pub fn new(http: reqwest::Client, timeout: Duration) -> Self {
        HttpTransport { http, timeout }
    }
}

impl InstaboxTransport for HttpTransport {
    fn send<'a>(
        &'a self,
        base_url: &'a str,
        bearer: &'a str,
        req: IbRequest,
    ) -> IbFuture<'a, Result<IbResponse, IbError>> {
        Box::pin(async move {
            let url = format!("{}{}", base_url.trim_end_matches('/'), req.path);
            let method = reqwest::Method::from_bytes(req.method.as_bytes())
                .map_err(|e| IbError::Invalid(format!("bad method: {e}")))?;
            let mut r = self
                .http
                .request(method, url)
                .timeout(self.timeout)
                .header("accept", "application/json")
                .bearer_auth(bearer);
            if !req.query.is_empty() {
                r = r.query(&req.query);
            }
            if let Some(key) = &req.idempotency_key {
                r = r.header("Idempotency-Key", key);
            }
            if let Some(body) = &req.json_body {
                r = r.json(body);
            }
            if let Some(bytes) = &req.raw_body {
                r = r
                    .header("content-type", "application/octet-stream")
                    .body(bytes.clone());
            }
            if let Some(pairs) = &req.form_body {
                r = r.form(pairs);
            }
            let resp = r
                .send()
                .await
                .map_err(|e| IbError::Unavailable(e.to_string()))?;
            let status = resp.status();
            if status.is_redirection() {
                return Err(IbError::Unavailable(format!(
                    "instabox API returned redirect {status}; refusing to forward credentials"
                )));
            }
            let body = resp
                .bytes()
                .await
                .map_err(|e| IbError::Unavailable(e.to_string()))?
                .to_vec();
            Ok(IbResponse {
                status: status.as_u16(),
                body,
            })
        })
    }
}

/// The module service: account registry (via `Db`), credential
/// resolution, and one method per tool.
pub struct InstaboxService {
    db: Arc<Db>,
    secrets_dir: Option<PathBuf>,
    default_base_url: String,
    transport: Arc<dyn InstaboxTransport>,
}

impl InstaboxService {
    pub fn new(
        db: Arc<Db>,
        secrets_dir: Option<PathBuf>,
        default_base_url: String,
        transport: Arc<dyn InstaboxTransport>,
    ) -> Self {
        InstaboxService {
            db,
            secrets_dir,
            default_base_url,
            transport,
        }
    }

    pub fn default_base_url(&self) -> &str {
        &self.default_base_url
    }

    pub fn list_accounts(&self) -> Result<Vec<InstaboxAccountRecord>, IbError> {
        self.db
            .list_instabox_accounts()
            .map_err(|e| IbError::Unavailable(e.to_string()))
    }

    /// Resolve the account a call should use: the named one, or the
    /// single enabled account when there is exactly one. Anything else
    /// is an explicit error naming the registered accounts — discovery
    /// stays honest instead of guessing across workspaces.
    pub fn resolve_account(&self, name: Option<&str>) -> Result<InstaboxAccountRecord, IbError> {
        let accounts = self.list_accounts()?;
        match name {
            Some(n) => {
                let a = accounts.into_iter().find(|a| a.name == n).ok_or_else(|| {
                    IbError::NotFound(format!("instabox account '{n}' is not registered"))
                })?;
                if !a.enabled {
                    return Err(IbError::Invalid(format!(
                        "instabox account '{n}' is disabled"
                    )));
                }
                Ok(a)
            }
            None => {
                let enabled: Vec<_> = accounts.into_iter().filter(|a| a.enabled).collect();
                match enabled.len() {
                    1 => Ok(enabled.into_iter().next().unwrap()),
                    0 => Err(IbError::NotFound(
                        "no instabox account is registered on this MCP server".into(),
                    )),
                    _ => Err(IbError::Invalid(format!(
                        "account is required: {} accounts are registered ({})",
                        enabled.len(),
                        enabled
                            .iter()
                            .map(|a| a.name.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ))),
                }
            }
        }
    }

    fn enabled_accounts(&self) -> Result<Vec<InstaboxAccountRecord>, IbError> {
        Ok(self
            .list_accounts()?
            .into_iter()
            .filter(|a| a.enabled)
            .collect())
    }

    /// Resolve the bearer token for an account: its API key, read
    /// from the credential file on every call (keys do not expire or
    /// rotate, so there is nothing to cache or exchange).
    fn bearer_for(&self, account: &InstaboxAccountRecord) -> Result<String, IbError> {
        let reference = account.credential_ref.as_deref().ok_or_else(|| {
            IbError::Invalid(format!(
                "instabox account '{}' has no credential_ref",
                account.name
            ))
        })?;
        read_instabox_credential(self.secrets_dir.as_deref(), reference)
    }

    async fn call(
        &self,
        account: &InstaboxAccountRecord,
        req: IbRequest,
    ) -> Result<IbResponse, IbError> {
        let bearer = self.bearer_for(account)?;
        let resp = self
            .transport
            .send(&account.api_base_url, &bearer, req)
            .await?;
        if (200..300).contains(&resp.status) {
            Ok(resp)
        } else {
            Err(map_error(resp.status, &resp.body))
        }
    }

    async fn call_json(
        &self,
        account: &InstaboxAccountRecord,
        req: IbRequest,
    ) -> Result<Value, IbError> {
        self.call(account, req).await?.json()
    }

    /// GET /v1/orgs per account (a credential lists only its own
    /// workspace), aggregated with the account name attached.
    pub async fn list_workspaces(&self, account: Option<&str>) -> Result<Value, IbError> {
        let accounts = match account {
            Some(n) => vec![self.resolve_account(Some(n))?],
            None => self.enabled_accounts()?,
        };
        let mut out = Vec::new();
        for a in &accounts {
            let v = self.call_json(a, IbRequest::get("/v1/orgs")).await?;
            let orgs = v
                .get("orgs")
                .and_then(|o| o.as_array())
                .cloned()
                .unwrap_or_default();
            for mut org in orgs {
                if let Some(obj) = org.as_object_mut() {
                    obj.insert("account".into(), json!(a.name));
                }
                out.push(org);
            }
        }
        Ok(
            json!({"workspaces": out, "accounts": accounts.iter().map(account_view).collect::<Vec<_>>()}),
        )
    }

    /// GET /v1/machines, aggregated across accounts (or one account),
    /// each machine tagged with its account.
    pub async fn list_machines(&self, account: Option<&str>) -> Result<Value, IbError> {
        let accounts = match account {
            Some(n) => vec![self.resolve_account(Some(n))?],
            None => self.enabled_accounts()?,
        };
        let mut out = Vec::new();
        for a in &accounts {
            let v = self.call_json(a, IbRequest::get("/v1/machines")).await?;
            let machines = v
                .get("machines")
                .and_then(|m| m.as_array())
                .cloned()
                .unwrap_or_else(|| {
                    if v.is_array() {
                        v.as_array().unwrap().clone()
                    } else {
                        vec![]
                    }
                });
            for mut m in machines {
                if let Some(obj) = m.as_object_mut() {
                    obj.insert("account".into(), json!(a.name));
                }
                out.push(m);
            }
        }
        Ok(json!({"machines": out}))
    }

    pub async fn get_machine(
        &self,
        account: Option<&str>,
        machine_id: &str,
    ) -> Result<Value, IbError> {
        let a = self.resolve_account(account)?;
        self.call_json(&a, IbRequest::get(&format!("/v1/machines/{machine_id}")))
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn exec(
        &self,
        account: Option<&str>,
        machine_id: &str,
        cmd: Option<&str>,
        argv: Option<&[String]>,
        cwd: Option<&str>,
        envs: Option<&Value>,
        stdin: Option<&str>,
        timeout_seconds: Option<u64>,
    ) -> Result<Value, IbError> {
        match (cmd, argv) {
            (Some(_), Some(_)) => {
                return Err(IbError::Invalid(
                    "pass exactly one of cmd or argv, not both".into(),
                ));
            }
            (None, None) => {
                return Err(IbError::Invalid("one of cmd or argv is required".into()));
            }
            _ => {}
        }
        if let Some(t) = timeout_seconds
            && !(1..=600).contains(&t)
        {
            return Err(IbError::Invalid(
                "timeout_seconds must be between 1 and 600 (the API kills the command at 600)"
                    .into(),
            ));
        }
        let mut body = json!({});
        if let Some(c) = cmd {
            body["cmd"] = json!(c);
        }
        if let Some(a) = argv {
            body["argv"] = json!(a);
        }
        if let Some(c) = cwd {
            body["cwd"] = json!(c);
        }
        if let Some(e) = envs {
            body["envs"] = e.clone();
        }
        if let Some(s) = stdin {
            body["stdin"] = json!(s);
        }
        if let Some(t) = timeout_seconds {
            body["timeoutSeconds"] = json!(t);
        }
        let a = self.resolve_account(account)?;
        // No Idempotency-Key on exec (documented): a retry re-runs the
        // command, so the transport must never silently retry either.
        self.call_json(
            &a,
            IbRequest {
                method: "POST".into(),
                path: format!("/v1/machines/{machine_id}/exec"),
                query: vec![],
                json_body: Some(body),
                raw_body: None,
                form_body: None,
                idempotency_key: None,
            },
        )
        .await
    }

    pub async fn read_file(
        &self,
        account: Option<&str>,
        machine_id: &str,
        path: &str,
    ) -> Result<Value, IbError> {
        validate_file_path(path)?;
        let a = self.resolve_account(account)?;
        let resp = self
            .call(
                &a,
                IbRequest {
                    method: "GET".into(),
                    path: format!("/v1/machines/{machine_id}/files/content"),
                    query: vec![("path".into(), path.to_string())],
                    json_body: None,
                    raw_body: None,
                    form_body: None,
                    idempotency_key: None,
                },
            )
            .await?;
        if resp.body.len() > MAX_READ_FILE_BYTES {
            return Err(IbError::Invalid(format!(
                "file is {} bytes; read_file returns at most {MAX_READ_FILE_BYTES}",
                resp.body.len()
            )));
        }
        let mut out = json!({
            "account": a.name,
            "machine_id": machine_id,
            "path": path,
            "size_bytes": resp.body.len(),
            "content_base64": base64::engine::general_purpose::STANDARD.encode(&resp.body),
        });
        if let Ok(text) = std::str::from_utf8(&resp.body) {
            out["content_text"] = json!(text);
        }
        Ok(out)
    }

    pub async fn write_file(
        &self,
        account: Option<&str>,
        machine_id: &str,
        path: &str,
        bytes: Vec<u8>,
        mode: Option<&str>,
        parents: bool,
    ) -> Result<Value, IbError> {
        validate_file_path(path)?;
        if bytes.len() > MAX_WRITE_FILE_BYTES {
            return Err(IbError::Invalid(format!(
                "content is {} bytes; write_file accepts at most {MAX_WRITE_FILE_BYTES}",
                bytes.len()
            )));
        }
        let mut query = vec![("path".into(), path.to_string())];
        if let Some(m) = mode {
            query.push(("mode".into(), m.to_string()));
        }
        if parents {
            query.push(("parents".into(), "true".into()));
        }
        let a = self.resolve_account(account)?;
        let mut v = self
            .call_json(
                &a,
                IbRequest {
                    method: "PUT".into(),
                    path: format!("/v1/machines/{machine_id}/files"),
                    query,
                    json_body: None,
                    raw_body: Some(bytes),
                    form_body: None,
                    idempotency_key: None,
                },
            )
            .await?;
        if let Some(obj) = v.as_object_mut() {
            obj.insert("account".into(), json!(a.name));
        }
        Ok(v)
    }

    pub async fn resume_machine(
        &self,
        account: Option<&str>,
        machine_id: &str,
    ) -> Result<Value, IbError> {
        self.lifecycle(account, machine_id, "resume").await
    }

    pub async fn suspend_machine(
        &self,
        account: Option<&str>,
        machine_id: &str,
    ) -> Result<Value, IbError> {
        self.lifecycle(account, machine_id, "suspend").await
    }

    /// Lifecycle changes answer 202 with an operation object; the
    /// operation is returned as-is (poll it via get_machine) rather
    /// than blocking the tool call on completion.
    async fn lifecycle(
        &self,
        account: Option<&str>,
        machine_id: &str,
        action: &str,
    ) -> Result<Value, IbError> {
        let a = self.resolve_account(account)?;
        self.call_json(
            &a,
            IbRequest {
                method: "POST".into(),
                path: format!("/v1/machines/{machine_id}/{action}"),
                query: vec![],
                json_body: Some(json!({})),
                raw_body: None,
                form_body: None,
                idempotency_key: Some(random_token(16)),
            },
        )
        .await
    }

    /// GET /v1/usage for the resolved account. The optional `org`
    /// is passed through as the `org` query parameter, and the
    /// result is tagged with the account's name.
    pub async fn get_usage(
        &self,
        account: Option<&str>,
        org: Option<&str>,
    ) -> Result<Value, IbError> {
        let a = self.resolve_account(account)?;
        let query = match org {
            Some(o) => vec![("org".into(), o.to_string())],
            None => vec![],
        };
        let mut v = self
            .call_json(
                &a,
                IbRequest {
                    method: "GET".into(),
                    path: "/v1/usage".into(),
                    query,
                    json_body: None,
                    raw_body: None,
                    form_body: None,
                    idempotency_key: None,
                },
            )
            .await?;
        if let Some(obj) = v.as_object_mut() {
            obj.insert("account".into(), json!(a.name));
        }
        Ok(v)
    }
}

impl IbRequest {
    pub fn get(path: &str) -> Self {
        IbRequest {
            method: "GET".into(),
            path: path.to_string(),
            query: vec![],
            json_body: None,
            raw_body: None,
            form_body: None,
            idempotency_key: None,
        }
    }
}

fn validate_file_path(path: &str) -> Result<(), IbError> {
    if !path.starts_with('/') || path.len() > 4096 {
        return Err(IbError::Invalid(
            "path must be an absolute path of at most 4096 bytes".into(),
        ));
    }
    Ok(())
}

/// Public view of an account: never the credential, only its reference
/// name (mirrors how server records are projected).
pub fn account_view(a: &InstaboxAccountRecord) -> Value {
    json!({
        "name": a.name,
        "api_base_url": a.api_base_url,
        "credential_ref": a.credential_ref,
        "enabled": a.enabled,
        "created_at": a.created_at,
        "updated_at": a.updated_at,
    })
}

/// Map an InstaBox error body to an error. The documented body shape is
/// `{"error": {"code": ..., "message": ...}}`; the code is preserved so
/// callers can tell `missing_key` from `machine_not_running`.
pub fn map_error(status: u16, body: &[u8]) -> IbError {
    let v: Option<Value> = serde_json::from_slice(body).ok();
    let (code, message) = v
        .as_ref()
        .and_then(|v| v.get("error"))
        .map(|e| {
            (
                e.get("code")
                    .and_then(|c| c.as_str())
                    .unwrap_or("Error")
                    .to_string(),
                e.get("message")
                    .and_then(|m| m.as_str())
                    .unwrap_or("upstream error")
                    .to_string(),
            )
        })
        .unwrap_or_else(|| ("Error".into(), format!("HTTP {status}")));
    match status {
        401 | 403 => IbError::Auth(format!("{code}: {message}")),
        404 => IbError::NotFound(format!("{code}: {message}")),
        400 => IbError::Invalid(format!("{code}: {message}")),
        409 => IbError::Conflict(format!("{code}: {message}")),
        _ => IbError::Upstream {
            status,
            code,
            message,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    #[test]
    fn credential_formats() {
        // Plain token: the API key itself, used as-is.
        assert_eq!(
            parse_instabox_credential("r", "ibk_example").unwrap(),
            "ibk_example"
        );
        // JSON form: {"api_key": "..."}.
        assert_eq!(
            parse_instabox_credential("r", r#"{"api_key":"ibk_x"}"#).unwrap(),
            "ibk_x"
        );
        // API keys only: an OAuth access token or grant is rejected,
        // not silently treated as a static credential.
        assert!(parse_instabox_credential("r", r#"{"access_token":"iboa_x"}"#).is_err());
        assert!(
            parse_instabox_credential("r", r#"{"client_id":"app_1","refresh_token":"rt_1"}"#)
                .is_err()
        );
        assert!(parse_instabox_credential("r", "").is_err());
        assert!(parse_instabox_credential("r", r#"{"nope":1}"#).is_err());
        assert!(parse_instabox_credential("r", "{not json").is_err());
    }

    #[test]
    fn base_url_validation() {
        assert_eq!(
            normalize_api_base_url("https://api.instabox.sh/").unwrap(),
            "https://api.instabox.sh"
        );
        assert!(normalize_api_base_url("https://user:pass@api.instabox.sh").is_err());
        assert!(normalize_api_base_url("http://169.254.169.254").is_err());
        assert!(normalize_api_base_url("ftp://api.instabox.sh").is_err());
    }

    #[test]
    fn error_mapping_keeps_codes() {
        let e = map_error(
            409,
            br#"{"error":{"code":"machine_not_running","message":"the sandbox is not running"}}"#,
        );
        assert_eq!(e.kind(), "conflict");
        assert!(e.to_string().contains("machine_not_running"));
        let e = map_error(
            401,
            br#"{"error":{"code":"invalid_key","message":"bad key"}}"#,
        );
        assert_eq!(e.kind(), "upstream_auth");
        let e = map_error(503, b"not json");
        assert_eq!(e.kind(), "upstream_error");
    }

    /// Records every request and answers from a script keyed by path.
    struct FakeTransport {
        calls: StdMutex<Vec<(String, String, IbRequest)>>,
        replies: HashMap<String, Value>,
    }

    impl FakeTransport {
        fn new(replies: HashMap<String, Value>) -> Arc<Self> {
            Arc::new(FakeTransport {
                calls: StdMutex::new(Vec::new()),
                replies,
            })
        }
    }

    impl InstaboxTransport for FakeTransport {
        fn send<'a>(
            &'a self,
            base_url: &'a str,
            bearer: &'a str,
            req: IbRequest,
        ) -> IbFuture<'a, Result<IbResponse, IbError>> {
            Box::pin(async move {
                let key = format!("{} {}", req.method, req.path);
                self.calls
                    .lock()
                    .unwrap()
                    .push((base_url.to_string(), bearer.to_string(), req));
                match self.replies.get(&key) {
                    Some(v) => Ok(IbResponse {
                        status: 200,
                        body: serde_json::to_vec(v).unwrap(),
                    }),
                    None => Ok(IbResponse {
                        status: 404,
                        body:
                            br#"{"error":{"code":"not_found","message":"no such route in fake"}}"#
                                .to_vec(),
                    }),
                }
            })
        }
    }

    fn service_with(replies: HashMap<String, Value>) -> (InstaboxService, Arc<FakeTransport>) {
        // Each call gets its own secrets dir: tests run on parallel threads
        // in one process, and a shared `acct-key` file races — `fs::write`
        // truncates before writing, so a concurrent credential read can see
        // empty content and fail with "credential 'acct-key' is empty".
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("stoa-instabox-unit-{}-{}", std::process::id(), n));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("acct-key"), "ibk_test_token").unwrap();
        let db = Arc::new(Db::open_memory().unwrap());
        db.upsert_instabox_account(
            "acct-a",
            "https://api.instabox.sh",
            Some("acct-key"),
            true,
            false,
        )
        .unwrap();
        let fake = FakeTransport::new(replies);
        let svc = InstaboxService::new(
            db,
            Some(dir),
            "https://api.instabox.sh".into(),
            fake.clone(),
        );
        (svc, fake)
    }

    #[tokio::test]
    async fn registry_and_resolution() {
        let (svc, _fake) = service_with(HashMap::new());
        let a = svc.resolve_account(None).unwrap();
        assert_eq!(a.name, "acct-a");
        assert!(svc.resolve_account(Some("nope")).is_err());
        svc.db
            .upsert_instabox_account("acct-b", "https://api.instabox.sh", None, true, false)
            .unwrap();
        // Two enabled accounts: the caller must name one.
        assert!(svc.resolve_account(None).is_err());
        assert_eq!(svc.resolve_account(Some("acct-b")).unwrap().name, "acct-b");
        assert!(svc.db.remove_instabox_account("acct-b").unwrap());
        assert_eq!(svc.list_accounts().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn exec_shapes_and_lifecycle_idempotency() {
        let mut replies = HashMap::new();
        replies.insert(
            "POST /v1/machines/m_abc/exec".to_string(),
            json!({"stdout": "hi", "stderr": "", "exitCode": 0}),
        );
        replies.insert(
            "POST /v1/machines/m_abc/suspend".to_string(),
            json!({"id": "op_1", "state": "running"}),
        );
        let (svc, fake) = service_with(replies);
        let out = svc
            .exec(None, "m_abc", Some("echo hi"), None, None, None, None, None)
            .await
            .unwrap();
        assert_eq!(out["stdout"], "hi");
        // cmd+argv together is refused before any wire call.
        assert!(
            svc.exec(
                None,
                "m_abc",
                Some("x"),
                Some(&["y".to_string()]),
                None,
                None,
                None,
                None
            )
            .await
            .is_err()
        );
        svc.suspend_machine(None, "m_abc").await.unwrap();
        let calls = fake.calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        let exec_call = &calls[0].2;
        assert_eq!(exec_call.json_body.as_ref().unwrap()["cmd"], "echo hi");
        assert!(
            exec_call.idempotency_key.is_none(),
            "exec takes no idempotency key"
        );
        let suspend_call = &calls[1].2;
        assert!(
            suspend_call.idempotency_key.is_some(),
            "lifecycle calls require an Idempotency-Key"
        );
        assert_eq!(
            calls[0].1, "ibk_test_token",
            "bearer resolved from credential file"
        );
    }

    #[tokio::test]
    async fn workspaces_and_usage_paths() {
        let mut replies = HashMap::new();
        replies.insert(
            "GET /v1/orgs".to_string(),
            json!({"orgs": [{"id": "org_1", "name": "ws-one", "kind": "workspace"}]}),
        );
        replies.insert("GET /v1/usage".to_string(), json!({"machines": 1}));
        let (svc, fake) = service_with(replies);
        let ws = svc.list_workspaces(None).await.unwrap();
        assert_eq!(ws["workspaces"][0]["name"], "ws-one");
        assert_eq!(ws["workspaces"][0]["account"], "acct-a");
        let usage = svc.get_usage(None, Some("org_1")).await.unwrap();
        assert_eq!(usage["account"], "acct-a");
        let calls = fake.calls.lock().unwrap();
        assert_eq!(
            calls[1].2.query,
            vec![("org".to_string(), "org_1".to_string())]
        );
    }

    #[tokio::test]
    async fn exec_timeout_must_be_within_1_to_600() {
        let (svc, fake) = service_with(HashMap::new());
        for t in [0, 601] {
            let e = svc
                .exec(None, "m_abc", Some("true"), None, None, None, None, Some(t))
                .await
                .unwrap_err();
            assert!(e.to_string().contains("between 1 and 600"), "{e}");
        }
        assert!(
            fake.calls.lock().unwrap().is_empty(),
            "validation happens before any wire call"
        );
    }
}
