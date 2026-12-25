use std::path::Path;
use std::time::Duration;

use serde_json::{Value, json};

use crate::db::ServerRecord;

#[derive(Debug)]
pub enum OcError {
    Unavailable(String),
    Auth(String),
    NotFound(String),
    Invalid(String),
    Conflict(String),
    Upstream {
        status: u16,
        tag: String,
        message: String,
    },
}

impl std::fmt::Display for OcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OcError::Unavailable(m) => write!(f, "server unavailable: {m}"),
            OcError::Auth(m) => write!(f, "authentication failed: {m}"),
            OcError::NotFound(m) => write!(f, "not found: {m}"),
            OcError::Invalid(m) => write!(f, "invalid request: {m}"),
            OcError::Conflict(m) => write!(f, "conflict: {m}"),
            OcError::Upstream {
                status,
                tag,
                message,
            } => {
                write!(f, "upstream {status} {tag}: {message}")
            }
        }
    }
}
impl std::error::Error for OcError {}

impl OcError {
    pub fn kind(&self) -> &'static str {
        match self {
            OcError::Unavailable(_) => "server_unavailable",
            OcError::Auth(_) => "upstream_auth",
            OcError::NotFound(_) => "not_found",
            OcError::Invalid(_) => "invalid_params",
            OcError::Conflict(_) => "conflict",
            OcError::Upstream { .. } => "upstream_error",
        }
    }
}

pub fn validate_server_name(name: &str) -> Result<(), OcError> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(OcError::Invalid(
            "server name must be 1-64 chars of [A-Za-z0-9._-]".into(),
        ));
    }
    Ok(())
}

pub fn validate_credential_ref(r: &str) -> Result<(), OcError> {
    if r.is_empty()
        || r.len() > 128
        || r.contains("..")
        || !r
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(OcError::Invalid(
            "credential_ref must be a plain file name of [A-Za-z0-9._-]".into(),
        ));
    }
    Ok(())
}

/// Normalize and validate a server base URL. Strips one trailing `/api`.
pub fn normalize_server_url(raw: &str) -> Result<String, OcError> {
    let mut u = url::Url::parse(raw.trim())
        .map_err(|e| OcError::Invalid(format!("invalid server url: {e}")))?;
    if !matches!(u.scheme(), "http" | "https") {
        return Err(OcError::Invalid("server url must be http or https".into()));
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(OcError::Invalid(
            "server url must not contain credentials; use credential_ref".into(),
        ));
    }
    if u.fragment().is_some() || u.query().is_some() {
        return Err(OcError::Invalid(
            "server url must not contain query/fragment".into(),
        ));
    }
    let host = u.host_str().unwrap_or("").to_ascii_lowercase();
    if host.is_empty() {
        return Err(OcError::Invalid("server url must have a host".into()));
    }
    if host == "169.254.169.254" || host == "metadata.google.internal" || host == "fd00:ec2::254" {
        return Err(OcError::Invalid(
            "cloud metadata endpoints are not allowed".into(),
        ));
    }
    let path = u.path().trim_end_matches('/').to_string();
    let path = path.strip_suffix("/api").unwrap_or(&path).to_string();
    u.set_path(&path);
    Ok(u.to_string().trim_end_matches('/').to_string())
}

#[derive(Debug, Clone)]
pub struct Credential {
    pub username: String,
    pub password: String,
}

/// Read a credential from the secrets dir. File content is either the plain
/// password, or JSON {"username": "...", "password": "..."}.
pub fn read_credential(secrets_dir: Option<&Path>, reference: &str) -> Result<Credential, OcError> {
    validate_credential_ref(reference)?;
    let dir = secrets_dir.ok_or_else(|| {
        OcError::Invalid("no secrets directory configured on this MCP server".into())
    })?;
    let path = dir.join(reference);
    // Defense in depth: resolved parent must be the secrets dir itself.
    if path.parent() != Some(dir) {
        return Err(OcError::Invalid("invalid credential_ref".into()));
    }
    let content = std::fs::read_to_string(&path).map_err(|_| {
        OcError::Invalid(format!(
            "credential_ref '{reference}' not found in secrets directory"
        ))
    })?;
    let content = content.trim();
    if content.starts_with('{') {
        let v: Value = serde_json::from_str(content)
            .map_err(|_| OcError::Invalid(format!("credential '{reference}' is not valid JSON")))?;
        let password = v
            .get("password")
            .and_then(|p| p.as_str())
            .ok_or_else(|| OcError::Invalid(format!("credential '{reference}' has no password")))?
            .to_string();
        let username = v
            .get("username")
            .and_then(|p| p.as_str())
            .unwrap_or("opencode")
            .to_string();
        Ok(Credential { username, password })
    } else {
        if content.is_empty() {
            return Err(OcError::Invalid(format!(
                "credential '{reference}' is empty"
            )));
        }
        Ok(Credential {
            username: "opencode".into(),
            password: content.to_string(),
        })
    }
}

pub struct OcClient {
    http: reqwest::Client,
    timeout: Duration,
}

impl OcClient {
    pub fn new(http: reqwest::Client, timeout: Duration) -> Self {
        OcClient { http, timeout }
    }

    fn request(
        &self,
        server: &ServerRecord,
        cred: Option<&Credential>,
        method: reqwest::Method,
        path: &str,
    ) -> reqwest::RequestBuilder {
        let url = format!("{}{}", server.url.trim_end_matches('/'), path);
        let mut req = self
            .http
            .request(method, url)
            .timeout(self.timeout)
            .header("accept", "application/json");
        if let Some(c) = cred {
            req = req.basic_auth(&c.username, Some(&c.password));
        }
        req
    }

    async fn send(&self, req: reqwest::RequestBuilder) -> Result<Value, OcError> {
        let resp = req
            .send()
            .await
            .map_err(|e| OcError::Unavailable(e.to_string()))?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if status.is_redirection() {
            return Err(OcError::Unavailable(format!(
                "server returned redirect {status}; refusing to forward credentials"
            )));
        }
        let value: Option<Value> = serde_json::from_str(&text).ok();
        if status.is_success() {
            match value {
                Some(v) => Ok(v),
                None => {
                    if text.trim().is_empty() {
                        Ok(json!({}))
                    } else {
                        Err(OcError::Upstream {
                            status: status.as_u16(),
                            tag: "NonJsonResponse".into(),
                            message:
                                "expected JSON from OpenCode API (got HTML/text); check server URL"
                                    .into(),
                        })
                    }
                }
            }
        } else {
            let (tag, message) = value
                .as_ref()
                .map(|v| {
                    (
                        v.get("_tag")
                            .and_then(|t| t.as_str())
                            .unwrap_or("Error")
                            .to_string(),
                        v.get("message")
                            .and_then(|t| t.as_str())
                            .unwrap_or("upstream error")
                            .to_string(),
                    )
                })
                .unwrap_or_else(|| ("Error".into(), format!("HTTP {status}")));
            Err(match status.as_u16() {
                401 | 403 => OcError::Auth(message),
                404 => OcError::NotFound(message),
                400 => OcError::Invalid(message),
                409 => OcError::Conflict(message),
                _ => OcError::Upstream {
                    status: status.as_u16(),
                    tag,
                    message,
                },
            })
        }
    }

    pub async fn get(
        &self,
        server: &ServerRecord,
        cred: Option<&Credential>,
        path: &str,
        query: &[(String, String)],
    ) -> Result<Value, OcError> {
        let req = self
            .request(server, cred, reqwest::Method::GET, path)
            .query(query);
        self.send(req).await
    }

    pub async fn post(
        &self,
        server: &ServerRecord,
        cred: Option<&Credential>,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value, OcError> {
        let mut req = self.request(server, cred, reqwest::Method::POST, path);
        if let Some(b) = body {
            req = req.json(&b);
        }
        self.send(req).await
    }

    pub async fn patch(
        &self,
        server: &ServerRecord,
        cred: Option<&Credential>,
        path: &str,
        body: Value,
    ) -> Result<Value, OcError> {
        let req = self
            .request(server, cred, reqwest::Method::PATCH, path)
            .json(&body);
        self.send(req).await
    }

    pub async fn delete(
        &self,
        server: &ServerRecord,
        cred: Option<&Credential>,
        path: &str,
    ) -> Result<Value, OcError> {
        let req = self.request(server, cred, reqwest::Method::DELETE, path);
        self.send(req).await
    }

    /// GET /api/info — health, version, auth in one. Also probes whether the
    /// server answers unauthenticated (open server warning).
    pub async fn info(
        &self,
        server: &ServerRecord,
        cred: Option<&Credential>,
    ) -> Result<Value, OcError> {
        let v = self.get(server, cred, "/api/info", &[]).await?;
        if v.get("version").is_none() {
            return Err(OcError::Upstream {
                status: 200,
                tag: "UnexpectedShape".into(),
                message: "/api/info response has no version field; not an OpenCode V2 server?"
                    .into(),
            });
        }
        Ok(v)
    }

    pub async fn answers_unauthenticated(&self, server: &ServerRecord) -> bool {
        self.get(server, None, "/api/info", &[]).await.is_ok()
    }

    /// Model catalog loads asynchronously per location; poll while empty.
    pub async fn models(
        &self,
        server: &ServerRecord,
        cred: Option<&Credential>,
        directory: Option<&str>,
        wait_secs: u64,
    ) -> Result<Value, OcError> {
        let mut query: Vec<(String, String)> = Vec::new();
        if let Some(d) = directory {
            query.push(("location[directory]".into(), d.to_string()));
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(wait_secs.min(30));
        loop {
            match self.get(server, cred, "/api/model", &query).await {
                Ok(v) => {
                    let count = v
                        .get("data")
                        .and_then(|d| d.as_array())
                        .map(|a| a.len())
                        .unwrap_or(0);
                    if count > 0 || std::time::Instant::now() >= deadline {
                        return Ok(v);
                    }
                }
                Err(OcError::Upstream { status: 503, .. })
                | Err(OcError::Upstream { status: 429, .. }) => {
                    if std::time::Instant::now() >= deadline {
                        return self.get(server, cred, "/api/model", &query).await;
                    }
                }
                Err(e) => return Err(e),
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    /// Feature detection via /openapi.json paths (cached by caller if desired).
    pub async fn has_path(
        &self,
        server: &ServerRecord,
        cred: Option<&Credential>,
        path: &str,
        method: &str,
    ) -> bool {
        match self.get(server, cred, "/openapi.json", &[]).await {
            Ok(v) => v
                .get("paths")
                .and_then(|p| p.get(path))
                .and_then(|p| p.get(method))
                .is_some(),
            Err(_) => false,
        }
    }
}

/// Strip credential-bearing fields from model/agent payloads before they
/// leave this server.
pub fn sanitize_models(mut v: Value) -> Value {
    if let Some(models) = v.get_mut("data").and_then(|d| d.as_array_mut()) {
        for m in models.iter_mut() {
            if let Some(obj) = m.as_object_mut() {
                for k in ["settings", "headers", "body", "package", "compatibility"] {
                    obj.remove(k);
                }
            }
        }
    }
    v
}

pub fn sanitize_agents(mut v: Value) -> Value {
    if let Some(agents) = v.get_mut("data").and_then(|d| d.as_array_mut()) {
        for a in agents.iter_mut() {
            if let Some(obj) = a.as_object_mut() {
                for k in ["request", "system", "instructions"] {
                    obj.remove(k);
                }
            }
        }
    }
    v
}

/// Project a native message to a bounded text form.
pub fn project_message(m: &Value, max_chars: usize) -> Value {
    let ty = m.get("type").and_then(|t| t.as_str()).unwrap_or("unknown");
    let mut text = String::new();
    if let Some(t) = m.get("text").and_then(|t| t.as_str()) {
        text.push_str(t);
    }
    if let Some(content) = m.get("content").and_then(|c| c.as_array()) {
        for part in content {
            match part.get("type").and_then(|t| t.as_str()) {
                Some("text") => {
                    if let Some(t) = part.get("text").and_then(|t| t.as_str()) {
                        if !text.is_empty() {
                            text.push('\n');
                        }
                        text.push_str(t);
                    }
                }
                Some("tool") => {
                    let name = part.get("name").and_then(|t| t.as_str()).unwrap_or("tool");
                    let status = part
                        .get("state")
                        .and_then(|s| s.get("status"))
                        .and_then(|t| t.as_str())
                        .unwrap_or("");
                    if !text.is_empty() {
                        text.push('\n');
                    }
                    text.push_str(&format!("[tool {name} {status}]"));
                }
                Some("reasoning") => {}
                _ => {}
            }
        }
    }
    let truncated = text.chars().count() > max_chars;
    if truncated {
        text = text.chars().take(max_chars).collect();
    }
    let mut out = json!({
        "id": m.get("id"),
        "type": ty,
        "time": m.get("time"),
        "text": text,
    });
    if truncated {
        out["truncated"] = json!(true);
    }
    if let Some(err) = m.get("error") {
        out["error"] = err.clone();
    }
    if let Some(finish) = m.get("finish") {
        out["finish"] = finish.clone();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn url_normalization() {
        assert_eq!(
            normalize_server_url("https://srv1.example.invalid/").unwrap(),
            "https://srv1.example.invalid"
        );
        assert_eq!(
            normalize_server_url("https://srv1.example.invalid/api").unwrap(),
            "https://srv1.example.invalid"
        );
        assert_eq!(
            normalize_server_url("http://127.0.0.1:4096").unwrap(),
            "http://127.0.0.1:4096"
        );
        assert!(normalize_server_url("https://user:pass@srv1.example.invalid").is_err());
        assert!(normalize_server_url("ftp://srv1.example.invalid").is_err());
        assert!(normalize_server_url("http://169.254.169.254").is_err());
    }
    #[test]
    fn sanitize_strips_keys() {
        let v = json!({"data":[{"id":"m1","settings":{"apiKey":"SECRET"},"headers":{"x":"y"}}]});
        let s = sanitize_models(v).to_string();
        assert!(!s.contains("SECRET"));
    }
}
