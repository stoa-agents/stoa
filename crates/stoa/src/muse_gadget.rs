//! Muse gadget credentials and HTTPS calls (feature `knock`): phase 1 of the
//! muse-gadget knock backend.
//!
//! Phase 1 covers what needs no realtime transport:
//! - per-agent credential files in the secrets directory, private to the
//!   owner and single-homed: only Stoa reads and rotates them, because a
//!   copy elsewhere goes stale when the refresh token rotates;
//! - device-token refresh (`POST /device_token/refresh`), which persists the
//!   rotated pair before it returns;
//! - VM wake (`POST /vm/wake`).
//!
//! Not in phase 1: the Noise XX / WSS / envelope transport that carries chat
//! send, subscribe and approval events. Knock delivery to a muse-gadget
//! label therefore stays refused (see `knock.rs`).
//!
//! Secrets policy: credential values never appear in `Debug`, `Display` or
//! error text, and no tool returns them. The refresh and wake paths take the
//! API root as an argument; this module ships no default host.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::opencode::validate_credential_ref;
use crate::util::random_token;

const REFRESH_PATH: &str = "/device_token/refresh";
const WAKE_PATH: &str = "/vm/wake";
const REFRESH_TIMEOUT: Duration = Duration::from_secs(15);
const WAKE_TIMEOUT: Duration = Duration::from_secs(10);
const RETRY_AFTER_MAX_S: u64 = 86_400;

/// One paired gadget identity. Secret fields are redacted in `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MuseCredential {
    pub device_id: String,
    pub vm_id: String,
    pub refresh_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdk_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_expires_at: Option<i64>,
}

impl fmt::Debug for MuseCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MuseCredential")
            .field("device_id", &"<redacted>")
            .field("vm_id", &"<redacted>")
            .field("refresh_token", &"<redacted>")
            .field("sdk_token", &self.sdk_token.as_ref().map(|_| "<redacted>"))
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "<redacted>"),
            )
            .field("access_expires_at", &self.access_expires_at)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MuseError {
    /// The credential reference or API root was refused before any I/O.
    Invalid(String),
    /// No usable credential file: missing, not private, or unparseable.
    Credential(String),
    /// The refresh failed. `status` is None when the request never reached
    /// the API whole. `may_have_rotated` says the server may have rotated
    /// the pair, so the stored refresh token could now be one behind.
    Refresh {
        status: Option<u16>,
        may_have_rotated: bool,
    },
    /// The rotated pair could not be written back. The server may already
    /// hold the new refresh token; the stored file is left unchanged.
    Persist(String),
}

impl fmt::Display for MuseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MuseError::Invalid(m) => write!(f, "invalid muse gadget request: {m}"),
            MuseError::Credential(m) => write!(f, "muse gadget credential: {m}"),
            MuseError::Refresh {
                status: Some(s),
                may_have_rotated,
            } => write!(
                f,
                "token refresh failed: HTTP {s}{}",
                if *may_have_rotated {
                    " (the pair may have rotated; pair the gadget again if it stays refused)"
                } else {
                    ""
                }
            ),
            MuseError::Refresh {
                status: None,
                may_have_rotated,
            } => write!(
                f,
                "token refresh failed: no complete request reached the API{}",
                if *may_have_rotated {
                    " (may have rotated)"
                } else {
                    ""
                }
            ),
            MuseError::Persist(m) => write!(f, "muse gadget credential not saved: {m}"),
        }
    }
}

impl std::error::Error for MuseError {}

/// What `wake` heard: the HTTP status (None: no response) and, on a 429 or
/// 503, the Retry-After in seconds when the server sent one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WakeAnswer {
    pub status: Option<u16>,
    pub retry_after_s: Option<u64>,
}

/// Accept `https`, or `http` to a loopback address only, with no user info.
pub fn validate_api_root(raw: &str) -> Result<url::Url, MuseError> {
    let u = url::Url::parse(raw.trim())
        .map_err(|_| MuseError::Invalid("api root is not a valid URL".into()))?;
    if !u.username().is_empty() || u.password().is_some() {
        return Err(MuseError::Invalid(
            "api root must not contain credentials".into(),
        ));
    }
    let loopback = match u.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    match u.scheme() {
        "https" => Ok(u),
        "http" if loopback => Ok(u),
        _ => Err(MuseError::Invalid(
            "api root must be https (http only to loopback)".into(),
        )),
    }
}

fn client(timeout: Duration) -> Result<reqwest::Client, MuseError> {
    reqwest::Client::builder()
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("stoa/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|_| MuseError::Invalid("cannot build HTTP client".into()))
}

fn credential_path(secrets_dir: &Path, reference: &str) -> Result<PathBuf, MuseError> {
    validate_credential_ref(reference).map_err(|e| MuseError::Invalid(e.to_string()))?;
    let path = secrets_dir.join(reference);
    if path.parent() != Some(secrets_dir) {
        return Err(MuseError::Invalid("invalid credential reference".into()));
    }
    Ok(path)
}

/// Load a credential file. Refuses group- or world-accessible files on unix.
/// Errors never include file content.
pub fn load_credential(secrets_dir: &Path, reference: &str) -> Result<MuseCredential, MuseError> {
    let path = credential_path(secrets_dir, reference)?;
    let not_private = || MuseError::Credential("missing or not a private owner-only file".into());
    let meta = std::fs::metadata(&path).map_err(|_| not_private())?;
    if !meta.is_file() {
        return Err(not_private());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(not_private());
        }
    }
    let raw = std::fs::read_to_string(&path).map_err(|_| not_private())?;
    serde_json::from_str::<MuseCredential>(&raw)
        .map_err(|_| MuseError::Credential("file is not a valid credential document".into()))
}

/// Write a credential file atomically with owner-only permissions.
pub fn save_credential(
    secrets_dir: &Path,
    reference: &str,
    cred: &MuseCredential,
) -> Result<(), MuseError> {
    let path = credential_path(secrets_dir, reference)?;
    let body = serde_json::to_string(cred)
        .map_err(|_| MuseError::Persist("cannot encode credential".into()))?;
    let tmp = secrets_dir.join(format!(".{reference}.{}.tmp", random_token(9)));
    let result = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(body.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&tmp, &path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result.map_err(|_| MuseError::Persist("file could not be written".into()))
}

/// Rotate the device token pair with the stored refresh token and persist the
/// result. The access token is never presented to this endpoint. On any
/// failure the stored file is left as it was.
pub async fn refresh_device_token(
    api_root: &str,
    secrets_dir: &Path,
    reference: &str,
) -> Result<MuseCredential, MuseError> {
    let root = validate_api_root(api_root)?;
    let mut cred = load_credential(secrets_dir, reference)?;
    // Apps may hand over a refresh token with a `prefix:` in front; the
    // server takes the bare token behind a single `hatch_refresh:` prefix.
    let raw_refresh = cred.refresh_token.rsplit(':').next().unwrap_or_default();
    let mut body = json!({ "device_id": cred.device_id });
    if let Some(sdk) = &cred.sdk_token {
        body["sdk_token"] = json!(sdk);
    }
    let url = endpoint(&root, REFRESH_PATH);
    let sent = client(REFRESH_TIMEOUT)?
        .post(url)
        .header(
            "Authorization",
            format!("Bearer hatch_refresh:{raw_refresh}"),
        )
        .json(&body)
        .send()
        .await;
    let resp = match sent {
        Ok(r) => r,
        // Connecting or sending failed: the API never had the whole request.
        Err(e) if e.is_connect() || e.is_request() => {
            return Err(MuseError::Refresh {
                status: None,
                may_have_rotated: false,
            });
        }
        // Waiting for the answer failed: it may have rotated the pair.
        Err(_) => {
            return Err(MuseError::Refresh {
                status: None,
                may_have_rotated: true,
            });
        }
    };
    let status = resp.status().as_u16();
    if !resp.status().is_success() {
        return Err(MuseError::Refresh {
            status: Some(status),
            may_have_rotated: status >= 500 && status != 503,
        });
    }
    // The answer may wrap the pair in a `payload` object.
    let tokens: Option<Value> = resp
        .json::<Value>()
        .await
        .ok()
        .map(|v| match v.get("payload") {
            Some(p) if p.is_object() => p.clone(),
            _ => v,
        });
    let access = tokens
        .as_ref()
        .and_then(|t| t.get("access_token"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let refresh = tokens
        .as_ref()
        .and_then(|t| t.get("refresh_token"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let (Some(access), Some(refresh)) = (access, refresh) else {
        // A 200 we could not use: the server may have rotated the pair.
        return Err(MuseError::Refresh {
            status: Some(status),
            may_have_rotated: true,
        });
    };
    cred.access_token = Some(access);
    cred.access_expires_at = tokens
        .as_ref()
        .and_then(|t| t.get("expires_at"))
        .and_then(Value::as_i64);
    cred.refresh_token = refresh;
    save_credential(secrets_dir, reference, &cred)?;
    Ok(cred)
}

/// Ask the API to start a suspended VM. Never persists anything.
pub async fn wake_vm(
    api_root: &str,
    access_token: &str,
    vm_id: &str,
) -> Result<WakeAnswer, MuseError> {
    let root = validate_api_root(api_root)?;
    let url = endpoint(&root, WAKE_PATH);
    let sent = client(WAKE_TIMEOUT)?
        .post(url)
        .header("Authorization", format!("Bearer {access_token}"))
        .header("X-API-Version", "1.0.0")
        .json(&json!({ "vm_id": vm_id }))
        .send()
        .await;
    let resp = match sent {
        Ok(r) => r,
        Err(_) => {
            return Ok(WakeAnswer {
                status: None,
                retry_after_s: None,
            });
        }
    };
    let status = resp.status().as_u16();
    let retry_after_s = if status == 429 || status == 503 {
        resp.headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(|s| s.min(RETRY_AFTER_MAX_S))
    } else {
        None
    };
    Ok(WakeAnswer {
        status: Some(status),
        retry_after_s,
    })
}

fn endpoint(root: &url::Url, path: &str) -> url::Url {
    let mut base = root.clone();
    let prefix = base.path().trim_end_matches('/').to_owned();
    base.set_path(&format!("{prefix}{path}"));
    base
}
