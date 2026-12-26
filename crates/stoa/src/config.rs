use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct TrustedIssuer {
    pub issuer: String,
    pub audiences: Vec<String>,
    pub jwks_uri: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub bind: String,
    pub base_url: String,
    pub resource_url: String,
    pub data_dir: PathBuf,
    pub secrets_dir: Option<PathBuf>,
    pub auth_disabled: bool,
    /// Opt-in local username/password sign-in (independent of upstream IdP).
    pub local_auth_enabled: bool,
    /// Trusted reverse-proxy peer IPs/CIDRs. Forwarded headers are only
    /// honoured (and otherwise rejected) when the peer is in this list.
    pub trusted_proxies: Vec<String>,
    pub local_auth_max_attempts: u32,
    pub local_auth_window_secs: u64,
    pub upstream_issuer: Option<String>,
    pub upstream_client_id: Option<String>,
    pub upstream_authorize_url: Option<String>,
    pub upstream_token_url: Option<String>,
    pub upstream_jwks_uri: Option<String>,
    pub upstream_scopes: String,
    pub trusted_issuers: Vec<TrustedIssuer>,
    pub allowed_hosts: Vec<String>,
    pub deny_origin: bool,
    pub allowed_client_redirects: Vec<String>,
    /// CIDRs seeded once into the callback-range registry (default: none).
    pub allowed_callback_ranges: Vec<String>,
    pub static_keys_file: Option<PathBuf>,
    pub machine_clients_file: Option<PathBuf>,
    pub seed_servers_file: Option<PathBuf>,
    pub access_token_ttl_secs: i64,
    pub refresh_token_ttl_secs: i64,
    pub legacy_session_mode: bool,
    pub max_body_bytes: usize,
    pub request_timeout_secs: u64,
    pub connect_timeout_secs: u64,
    pub signing_key_file: Option<PathBuf>,
    // knock module (feature "knock")
    pub knock_rate_per_min: u32,
    pub knock_max_hops: u32,
    pub knock_retry_base_ms: u64,
    // openbot module (feature "openbot"): native peer subprocess + session
    // credential_ref.
    pub openbot_peer_binary: Option<PathBuf>,
    pub openbot_session_credential_ref: Option<String>,
    pub openbot_policy_path: Option<PathBuf>,
    /// State dir for the receipts + channel-feed store
    /// (`receipts.sqlite` inside it). The session file itself stays a credential_ref in
    /// the secrets dir, as in phase 1.
    pub openbot_state_dir: Option<PathBuf>,
    /// OpenBot account API and signal URLs: required to use the module, no
    /// built-in defaults. Seeded once into the settings table.
    pub openbot_api_url: Option<String>,
    pub openbot_signal_url: Option<String>,
    // instabox module (feature "instabox"): API base URL accounts default
    // to (each account record may override it) and an optional seed file
    // for the account registry, mirroring seed_servers_file.
    pub instabox_api_base_url: String,
    pub seed_instabox_accounts_file: Option<PathBuf>,
    // krino module (feature "krino"): optional seed file for the instance
    // registry and an explicit opt-in for plain-HTTP loopback synthetic
    // test endpoints (real endpoints must be HTTPS).
    pub seed_krino_instances_file: Option<PathBuf>,
    pub krino_allow_loopback_http: bool,
    /// Optional hardening profile: master key file (see `hardening`).
    pub hardening_master_key_file: Option<PathBuf>,
    // feedback module (feature "feedback"): off unless both a target
    // repository and a token file are set. The token is read from the file
    // at startup and never stored in settings or logs (see feedback.rs).
    pub feedback_repo: Option<String>,
    pub feedback_token_file: Option<PathBuf>,
    pub feedback_api_base_url: String,
    pub feedback_rate_per_hour: u32,
    // dynamic client registration (`/register`): per-source-address rate and
    // a global cap on registered clients.
    pub register_rate_per_hour: u32,
    pub register_max_clients: u32,
}

/// OAuth client redirect patterns used to seed an empty registry when
/// `STOA_ALLOWED_CLIENT_REDIRECTS` is unset. `*` matches within a URL; the
/// Gemini entries are prefix forms because Google's redirect proxies add a
/// per-app suffix and one unlisted URI refuses the whole registration.
pub const DEFAULT_CLIENT_REDIRECTS: &[&str] = &[
    "https://chatgpt.com/connector_platform_oauth_redirect",
    "https://chatgpt.com/connector/oauth/*",
    "https://claude.ai/api/mcp/auth_callback",
    "https://oauth-redirect.googleusercontent.com/r/*",
    "https://oauth-redirect.googleusercontent.com/a/*",
    "https://oauth-redirect-sandbox.googleusercontent.com/r/*",
    "https://oauth-redirect-sandbox.googleusercontent.com/a/*",
    "https://oauth-redirect-test.googleusercontent.com/r/*",
    "https://oauth-redirect-test.googleusercontent.com/a/*",
    "http://localhost:*/*",
    "http://127.0.0.1:*/*",
];

/// Scopes requested from the upstream IdP when `STOA_UPSTREAM_SCOPES` is unset.
/// Module scopes are not requested until the operator has created the
/// matching scope mappings upstream (an undefined scope can fail the whole
/// authorize request); see docs/oauth.md.
pub const DEFAULT_UPSTREAM_SCOPES: &str = "openid opencode.use opencode.admin offline_access";

/// Reads configuration through a lookup function so the same code serves the
/// process environment, `stoa doctor` and tests. Blank values count as unset.
struct Env<'a>(&'a dyn Fn(&str) -> Option<String>);

impl Env<'_> {
    fn get(&self, key: &str) -> Option<String> {
        (self.0)(key).filter(|v| !v.trim().is_empty())
    }
    fn bool(&self, key: &str, default: bool) -> bool {
        self.get(key)
            .map(|v| {
                matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                )
            })
            .unwrap_or(default)
    }
    fn list(&self, key: &str) -> Vec<String> {
        self.get(key)
            .map(|v| {
                v.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    }
}
fn trim_slash(s: &str) -> String {
    s.trim().trim_end_matches('/').to_string()
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    /// Build the configuration from any key lookup (the environment, a test map).
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> anyhow::Result<Self> {
        let e = Env(&lookup);
        let bind = e
            .get("STOA_BIND")
            .unwrap_or_else(|| "127.0.0.1:18765".into());
        let base_url = trim_slash(
            &e.get("STOA_BASE_URL")
                .unwrap_or_else(|| format!("http://{bind}")),
        );
        let resource_url = trim_slash(
            &e.get("STOA_RESOURCE_URL")
                .unwrap_or_else(|| format!("{base_url}/mcp")),
        );
        let data_dir = PathBuf::from(e.get("STOA_DATA_DIR").unwrap_or_else(|| "./data".into()));
        let secrets_dir = e.get("STOA_SECRETS_DIR").map(PathBuf::from);
        let upstream_issuer = e.get("STOA_UPSTREAM_ISSUER");
        // Trusted issuers format: issuer|aud1,aud2;issuer2|aud  (jwks discovered)
        let mut trusted_issuers = Vec::new();
        if let Some(raw) = e.get("STOA_TRUSTED_ISSUERS") {
            for part in raw.split(';').filter(|s| !s.trim().is_empty()) {
                let mut it = part.splitn(2, '|');
                let issuer = it.next().unwrap_or("").trim().to_string();
                let audiences: Vec<String> = it
                    .next()
                    .unwrap_or("")
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                if !issuer.is_empty() {
                    trusted_issuers.push(TrustedIssuer {
                        issuer,
                        audiences,
                        jwks_uri: None,
                    });
                }
            }
        }
        let mut allowed_hosts = e.list("STOA_ALLOWED_HOSTS");
        if allowed_hosts.is_empty() {
            if let Ok(u) = url::Url::parse(&base_url)
                && let Some(h) = u.host_str()
            {
                allowed_hosts.push(h.to_string());
            }
            for h in ["localhost", "127.0.0.1", "::1"] {
                if !allowed_hosts.iter().any(|x| x == h) {
                    allowed_hosts.push(h.into());
                }
            }
        }
        let mut allowed_client_redirects = e.list("STOA_ALLOWED_CLIENT_REDIRECTS");
        if allowed_client_redirects.is_empty() {
            allowed_client_redirects = DEFAULT_CLIENT_REDIRECTS
                .iter()
                .map(|s| s.to_string())
                .collect();
        }
        let cfg = Config {
            bind,
            base_url,
            resource_url,
            data_dir,
            secrets_dir: secrets_dir.clone(),
            auth_disabled: e.bool("STOA_AUTH_DISABLED", false),
            local_auth_enabled: e.bool("STOA_LOCAL_AUTH_ENABLED", false),
            trusted_proxies: e.list("STOA_TRUSTED_PROXIES"),
            local_auth_max_attempts: e
                .get("STOA_LOCAL_AUTH_MAX_ATTEMPTS")
                .and_then(|v| v.parse().ok())
                .filter(|v: &u32| *v > 0)
                .unwrap_or(5),
            local_auth_window_secs: e
                .get("STOA_LOCAL_AUTH_WINDOW_SECS")
                .and_then(|v| v.parse().ok())
                .filter(|v: &u64| *v > 0)
                .unwrap_or(300),
            upstream_issuer,
            upstream_client_id: e.get("STOA_UPSTREAM_CLIENT_ID"),
            upstream_authorize_url: e.get("STOA_UPSTREAM_AUTHORIZE_URL"),
            upstream_token_url: e.get("STOA_UPSTREAM_TOKEN_URL"),
            upstream_jwks_uri: e.get("STOA_UPSTREAM_JWKS_URI"),
            upstream_scopes: e
                .get("STOA_UPSTREAM_SCOPES")
                .unwrap_or_else(|| DEFAULT_UPSTREAM_SCOPES.into()),
            trusted_issuers,
            allowed_hosts,
            deny_origin: e.bool("STOA_DENY_ORIGIN", true),
            allowed_client_redirects,
            allowed_callback_ranges: e.list("STOA_ALLOWED_CALLBACK_RANGES"),
            static_keys_file: e
                .get("STOA_STATIC_KEYS_FILE")
                .map(PathBuf::from)
                .or_else(|| {
                    secrets_dir
                        .as_ref()
                        .map(|d| d.join("static-keys.json"))
                        .filter(|p| p.exists())
                }),
            machine_clients_file: e
                .get("STOA_MACHINE_CLIENTS_FILE")
                .map(PathBuf::from)
                .or_else(|| {
                    secrets_dir
                        .as_ref()
                        .map(|d| d.join("machine-clients.json"))
                        .filter(|p| p.exists())
                }),
            seed_servers_file: e.get("STOA_SEED_SERVERS_FILE").map(PathBuf::from),
            access_token_ttl_secs: e
                .get("STOA_ACCESS_TOKEN_TTL_SECS")
                .and_then(|v| v.parse().ok())
                .unwrap_or(300),
            refresh_token_ttl_secs: e
                .get("STOA_REFRESH_TOKEN_TTL_SECS")
                .and_then(|v| v.parse().ok())
                .unwrap_or(30 * 24 * 3600),
            legacy_session_mode: e.bool("STOA_LEGACY_SESSION_MODE", false),
            max_body_bytes: e
                .get("STOA_MAX_BODY_BYTES")
                .and_then(|v| v.parse().ok())
                .unwrap_or(4 * 1024 * 1024),
            request_timeout_secs: e
                .get("STOA_REQUEST_TIMEOUT_SECS")
                .and_then(|v| v.parse().ok())
                .unwrap_or(30),
            connect_timeout_secs: e
                .get("STOA_CONNECT_TIMEOUT_SECS")
                .and_then(|v| v.parse().ok())
                .unwrap_or(10),
            signing_key_file: e.get("STOA_SIGNING_KEY_FILE").map(PathBuf::from),
            knock_rate_per_min: e
                .get("STOA_KNOCK_RATE_PER_MIN")
                .and_then(|v| v.parse().ok())
                .unwrap_or(60),
            knock_max_hops: e
                .get("STOA_KNOCK_MAX_HOPS")
                .and_then(|v| v.parse().ok())
                .unwrap_or(8),
            knock_retry_base_ms: e
                .get("STOA_KNOCK_RETRY_BASE_MS")
                .and_then(|v| v.parse().ok())
                .unwrap_or(1000),
            openbot_peer_binary: e.get("STOA_OPENBOT_PEER_BINARY").map(PathBuf::from),
            openbot_session_credential_ref: e.get("STOA_OPENBOT_SESSION_CREDENTIAL_REF"),
            openbot_policy_path: e.get("STOA_OPENBOT_POLICY_PATH").map(PathBuf::from),
            openbot_state_dir: e.get("STOA_OPENBOT_STATE_DIR").map(PathBuf::from),
            openbot_api_url: e.get("STOA_OPENBOT_API_URL"),
            openbot_signal_url: e.get("STOA_OPENBOT_SIGNAL_URL"),
            instabox_api_base_url: trim_slash(
                &e.get("STOA_INSTABOX_API_BASE_URL")
                    .unwrap_or_else(|| "https://api.instabox.sh".into()),
            ),
            seed_instabox_accounts_file: e
                .get("STOA_SEED_INSTABOX_ACCOUNTS_FILE")
                .map(PathBuf::from),
            seed_krino_instances_file: e.get("STOA_SEED_KRINO_INSTANCES_FILE").map(PathBuf::from),
            krino_allow_loopback_http: e.bool("STOA_KRINO_ALLOW_LOOPBACK_HTTP", false),
            hardening_master_key_file: e.get("STOA_HARDENING_MASTER_KEY_FILE").map(PathBuf::from),
            feedback_repo: e.get("STOA_FEEDBACK_REPO").map(|v| v.trim().to_string()),
            feedback_token_file: e.get("STOA_FEEDBACK_TOKEN_FILE").map(PathBuf::from),
            feedback_api_base_url: trim_slash(
                &e.get("STOA_FEEDBACK_API_BASE_URL")
                    .unwrap_or_else(|| "https://api.github.com".into()),
            ),
            feedback_rate_per_hour: e
                .get("STOA_FEEDBACK_RATE_PER_HOUR")
                .and_then(|v| v.parse().ok())
                .unwrap_or(5),
            register_rate_per_hour: e
                .get("STOA_REGISTER_RATE_PER_HOUR")
                .and_then(|v| v.parse().ok())
                .filter(|v: &u32| *v > 0)
                .unwrap_or(30),
            register_max_clients: e
                .get("STOA_REGISTER_MAX_CLIENTS")
                .and_then(|v| v.parse().ok())
                .filter(|v: &u32| *v > 0)
                .unwrap_or(1000),
        };
        if let Some(key) = &cfg.hardening_master_key_file {
            crate::hardening::check_key_location(key, &cfg.data_dir, cfg.secrets_dir.as_deref())?;
        }
        if cfg.auth_disabled {
            let host = cfg.bind.rsplit(':').nth(1).unwrap_or("");
            let loopback = matches!(host, "127.0.0.1" | "::1" | "localhost" | "[::1]");
            if !loopback {
                anyhow::bail!("STOA_AUTH_DISABLED requires a loopback bind address");
            }
            tracing::warn!("authentication disabled (loopback dev mode)");
        }
        if cfg.upstream_issuer.is_some() && cfg.upstream_client_id.is_none() {
            anyhow::bail!("STOA_UPSTREAM_CLIENT_ID required with upstream issuer");
        }
        crate::local_auth::validate_local_auth_bind(&cfg)?;
        Ok(cfg)
    }

    pub fn facade_enabled(&self) -> bool {
        (self.upstream_issuer.is_some() || self.local_auth_enabled) && !self.auth_disabled
    }
    pub fn prm_url(&self) -> String {
        format!("{}/.well-known/oauth-protected-resource/mcp", self.base_url)
    }
    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("stoa.sqlite")
    }
}

impl Default for Config {
    fn default() -> Self {
        // Test-friendly default: loopback, auth disabled, temp-ish data dir set by caller.
        Config {
            bind: "127.0.0.1:0".into(),
            base_url: "http://127.0.0.1:18765".into(),
            resource_url: "http://127.0.0.1:18765/mcp".into(),
            data_dir: PathBuf::from("./data"),
            secrets_dir: None,
            auth_disabled: true,
            local_auth_enabled: false,
            trusted_proxies: Vec::new(),
            local_auth_max_attempts: 5,
            local_auth_window_secs: 300,
            upstream_issuer: None,
            upstream_client_id: None,
            upstream_authorize_url: None,
            upstream_token_url: None,
            upstream_jwks_uri: None,
            upstream_scopes: DEFAULT_UPSTREAM_SCOPES.into(),
            trusted_issuers: Vec::new(),
            allowed_hosts: vec!["127.0.0.1".into(), "localhost".into(), "::1".into()],
            deny_origin: true,
            allowed_client_redirects: vec![
                "https://chatgpt.com/connector_platform_oauth_redirect".into(),
                "https://chatgpt.com/connector/oauth/*".into(),
                // Claude (claude.ai web, Desktop, mobile, Cowork): one fixed
                // callback per Anthropic's connector authentication docs.
                "https://claude.ai/api/mcp/auth_callback".into(),
                "http://localhost:*/*".into(),
                "http://127.0.0.1:*/*".into(),
            ],
            allowed_callback_ranges: Vec::new(),
            static_keys_file: None,
            machine_clients_file: None,
            seed_servers_file: None,
            access_token_ttl_secs: 300,
            refresh_token_ttl_secs: 30 * 24 * 3600,
            legacy_session_mode: false,
            max_body_bytes: 4 * 1024 * 1024,
            request_timeout_secs: 30,
            connect_timeout_secs: 10,
            signing_key_file: None,
            knock_rate_per_min: 60,
            knock_max_hops: 8,
            knock_retry_base_ms: 1000,
            openbot_peer_binary: None,
            openbot_session_credential_ref: None,
            openbot_policy_path: None,
            openbot_state_dir: None,
            openbot_api_url: None,
            openbot_signal_url: None,
            instabox_api_base_url: "https://api.instabox.sh".into(),
            seed_instabox_accounts_file: None,
            seed_krino_instances_file: None,
            krino_allow_loopback_http: false,
            hardening_master_key_file: None,
            feedback_repo: None,
            feedback_token_file: None,
            feedback_api_base_url: "https://api.github.com".into(),
            feedback_rate_per_hour: 5,
            register_rate_per_hour: 30,
            register_max_clients: 1000,
        }
    }
}

/// One environment variable the server reads. This table is the source of the
/// generated reference (`stoa reference`); a test fails if the code reads a
/// `STOA_*` variable that is not listed here, so it cannot drift silently.
pub struct EnvVar {
    pub name: &'static str,
    /// Value used when unset, as text. Empty means "unset" (feature off or optional).
    pub default: &'static str,
    /// Module the variable belongs to; `None` for the core server.
    pub module: Option<&'static str>,
    pub doc: &'static str,
}

const fn var(
    name: &'static str,
    default: &'static str,
    module: Option<&'static str>,
    doc: &'static str,
) -> EnvVar {
    EnvVar {
        name,
        default,
        module,
        doc,
    }
}

pub const ENV_VARS: &[EnvVar] = &[
    var("STOA_BIND", "127.0.0.1:18765", None, "Listen address."),
    var(
        "STOA_BASE_URL",
        "http://<STOA_BIND>",
        None,
        "Public base URL; OAuth metadata and the admin UI are built from it.",
    ),
    var(
        "STOA_RESOURCE_URL",
        "<STOA_BASE_URL>/mcp",
        None,
        "The MCP resource URL clients connect to.",
    ),
    var(
        "STOA_DATA_DIR",
        "./data",
        None,
        "Directory holding the SQLite database (stoa.sqlite) and generated state.",
    ),
    var(
        "STOA_SECRETS_DIR",
        "",
        None,
        "Directory of credential files referenced by name; also where seed files are looked for.",
    ),
    var(
        "STOA_HARDENING_MASTER_KEY_FILE",
        "",
        None,
        "Optional hardening profile: a file holding a master key (at least 32 bytes), outside the data and secrets directories. When set, new webhook signing secrets are derived from it and the database keeps only a version per subscriber; rotating the version changes the secret. Unset, stored random secrets are used. Keep an offline copy of the file: derived secrets cannot be recovered without it. Check with stoa doctor --hardening.",
    ),
    var(
        "STOA_SIGNING_KEY_FILE",
        "<STOA_DATA_DIR>/oauth-signing",
        None,
        "Token signing key file; created on first start if missing.",
    ),
    var(
        "STOA_AUTH_DISABLED",
        "false",
        None,
        "Skip authentication (loopback bind only, for development).",
    ),
    var(
        "STOA_ALLOWED_HOSTS",
        "host of STOA_BASE_URL, localhost, 127.0.0.1, ::1",
        None,
        "Comma-separated Host header allowlist for /mcp.",
    ),
    var(
        "STOA_DENY_ORIGIN",
        "true",
        None,
        "Refuse /mcp requests that carry an Origin header (browser requests).",
    ),
    var(
        "STOA_UPSTREAM_ISSUER",
        "",
        None,
        "Upstream OIDC issuer; enables the OAuth facade in front of it.",
    ),
    var(
        "STOA_UPSTREAM_CLIENT_ID",
        "",
        None,
        "Public PKCE client id at the upstream issuer (required with an issuer).",
    ),
    var(
        "STOA_UPSTREAM_AUTHORIZE_URL",
        "",
        None,
        "Override the discovered upstream authorization endpoint.",
    ),
    var(
        "STOA_UPSTREAM_TOKEN_URL",
        "",
        None,
        "Override the discovered upstream token endpoint.",
    ),
    var(
        "STOA_UPSTREAM_JWKS_URI",
        "",
        None,
        "Override the discovered upstream JWKS URI.",
    ),
    var(
        "STOA_UPSTREAM_SCOPES",
        DEFAULT_UPSTREAM_SCOPES,
        None,
        "Space-separated scopes requested from the upstream issuer.",
    ),
    var(
        "STOA_TRUSTED_ISSUERS",
        "",
        None,
        "Issuers whose JWTs are accepted directly: `issuer|aud1,aud2;issuer2|aud`.",
    ),
    var(
        "STOA_LOCAL_AUTH_ENABLED",
        "false",
        None,
        "Serve local username/password sign-in instead of an IdP redirect.",
    ),
    var(
        "STOA_TRUSTED_PROXIES",
        "",
        None,
        "Comma-separated proxy IPs/CIDRs whose forwarded headers are honoured.",
    ),
    var(
        "STOA_LOCAL_AUTH_MAX_ATTEMPTS",
        "5",
        None,
        "Failed sign-ins allowed per window.",
    ),
    var(
        "STOA_LOCAL_AUTH_WINDOW_SECS",
        "300",
        None,
        "Sign-in rate-limit window.",
    ),
    var(
        "STOA_ALLOWED_CLIENT_REDIRECTS",
        "built-in list",
        None,
        "OAuth client redirect patterns; seeds once (see Seeding).",
    ),
    var(
        "STOA_STATIC_KEYS_FILE",
        "<STOA_SECRETS_DIR>/static-keys.json if present",
        None,
        "Static key seed file; seeds once (see Seeding).",
    ),
    var(
        "STOA_MACHINE_CLIENTS_FILE",
        "<STOA_SECRETS_DIR>/machine-clients.json if present",
        None,
        "Machine client seed file; seeds once (see Seeding).",
    ),
    var(
        "STOA_SEED_SERVERS_FILE",
        "",
        Some("opencode"),
        "JSON file of OpenCode servers; seeds once (see Seeding).",
    ),
    var(
        "STOA_REGISTER_RATE_PER_HOUR",
        "30",
        None,
        "Dynamic client registrations allowed per source address per hour (429 with Retry-After beyond it).",
    ),
    var(
        "STOA_REGISTER_MAX_CLIENTS",
        "1000",
        None,
        "Cap on dynamically registered OAuth clients; registration is refused (403) at the cap.",
    ),
    var(
        "STOA_ACCESS_TOKEN_TTL_SECS",
        "300",
        None,
        "Lifetime of issued access tokens.",
    ),
    var(
        "STOA_REFRESH_TOKEN_TTL_SECS",
        "2592000",
        None,
        "Lifetime of issued refresh tokens.",
    ),
    var(
        "STOA_LEGACY_SESSION_MODE",
        "false",
        None,
        "Use stateful MCP sessions with SSE instead of stateless JSON responses.",
    ),
    var(
        "STOA_MAX_BODY_BYTES",
        "4194304",
        None,
        "Maximum request body size.",
    ),
    var(
        "STOA_REQUEST_TIMEOUT_SECS",
        "30",
        None,
        "Timeout for upstream requests.",
    ),
    var(
        "STOA_CONNECT_TIMEOUT_SECS",
        "10",
        None,
        "Connect timeout for upstream requests.",
    ),
    var(
        "STOA_ALLOWED_CALLBACK_RANGES",
        "",
        Some("knock"),
        "CIDRs seeded once into the webhook callback-range registry (see Seeding); link-local and metadata ranges are always refused.",
    ),
    var(
        "STOA_KNOCK_RATE_PER_MIN",
        "60",
        Some("knock"),
        "Knocks per minute per sender.",
    ),
    var(
        "STOA_KNOCK_MAX_HOPS",
        "8",
        Some("knock"),
        "Maximum hop count on a knock envelope.",
    ),
    var(
        "STOA_KNOCK_RETRY_BASE_MS",
        "1000",
        Some("knock"),
        "Base delay for webhook delivery retries.",
    ),
    var(
        "STOA_OPENBOT_PEER_BINARY",
        "",
        Some("openbot"),
        "Path of the OpenBot peer script, run with node.",
    ),
    var(
        "STOA_OPENBOT_SESSION_CREDENTIAL_REF",
        "",
        Some("openbot"),
        "Credential file name (in the secrets directory) holding the account session.",
    ),
    var(
        "STOA_OPENBOT_POLICY_PATH",
        "",
        Some("openbot"),
        "Legacy host policy file, read once to seed the OpenBot policy database (hosts and grants); the database is authoritative after that. Without pinned hosts no host is reachable.",
    ),
    var(
        "STOA_OPENBOT_STATE_DIR",
        "",
        Some("openbot"),
        "Directory for the receipts and channel-feed store.",
    ),
    var(
        "STOA_OPENBOT_API_URL",
        "",
        Some("openbot"),
        "Account API origin; required, no default. Seeds the openbot_api_url setting once (see Seeding).",
    ),
    var(
        "STOA_OPENBOT_SIGNAL_URL",
        "",
        Some("openbot"),
        "Signal server URL; required, no default. Seeds the openbot_signal_url setting once (see Seeding).",
    ),
    var(
        "STOA_INSTABOX_API_BASE_URL",
        "https://api.instabox.sh",
        Some("instabox"),
        "API base URL accounts default to.",
    ),
    var(
        "STOA_SEED_INSTABOX_ACCOUNTS_FILE",
        "",
        Some("instabox"),
        "JSON file of InstaBox accounts; seeds once (see Seeding).",
    ),
    var(
        "STOA_SEED_KRINO_INSTANCES_FILE",
        "",
        Some("krino"),
        "JSON file of Krino instances; seeds once (see Seeding).",
    ),
    var(
        "STOA_KRINO_ALLOW_LOOPBACK_HTTP",
        "false",
        Some("krino"),
        "Allow plain-HTTP loopback Krino endpoints (tests only).",
    ),
    var(
        "STOA_FEEDBACK_REPO",
        "",
        Some("feedback"),
        "Target repository (owner/name) for agent-filed issues; with STOA_FEEDBACK_TOKEN_FILE it enables the feedback module, unset means off.",
    ),
    var(
        "STOA_FEEDBACK_TOKEN_FILE",
        "",
        Some("feedback"),
        "File holding the GitHub token that files issues; read once at startup, never logged or returned.",
    ),
    var(
        "STOA_FEEDBACK_API_BASE_URL",
        "https://api.github.com",
        Some("feedback"),
        "GitHub API base URL; https, or http on loopback (tests only).",
    ),
    var(
        "STOA_FEEDBACK_RATE_PER_HOUR",
        "5",
        Some("feedback"),
        "Submissions allowed per client per hour for feedback.file_issue.",
    ),
];

#[cfg(test)]
mod tests {
    use super::*;

    fn none(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn env_table_has_no_duplicates() {
        let mut names: Vec<_> = ENV_VARS.iter().map(|v| v.name).collect();
        names.sort();
        let before = names.len();
        names.dedup();
        assert_eq!(before, names.len());
    }

    #[test]
    fn documented_numeric_and_boolean_defaults_match_the_code() {
        let c = Config::from_lookup(none).unwrap();
        let actual: &[(&str, String)] = &[
            ("STOA_BIND", c.bind.clone()),
            ("STOA_DATA_DIR", c.data_dir.display().to_string()),
            ("STOA_AUTH_DISABLED", c.auth_disabled.to_string()),
            ("STOA_DENY_ORIGIN", c.deny_origin.to_string()),
            ("STOA_UPSTREAM_SCOPES", c.upstream_scopes.clone()),
            ("STOA_LOCAL_AUTH_ENABLED", c.local_auth_enabled.to_string()),
            (
                "STOA_LOCAL_AUTH_MAX_ATTEMPTS",
                c.local_auth_max_attempts.to_string(),
            ),
            (
                "STOA_LOCAL_AUTH_WINDOW_SECS",
                c.local_auth_window_secs.to_string(),
            ),
            (
                "STOA_REGISTER_RATE_PER_HOUR",
                c.register_rate_per_hour.to_string(),
            ),
            (
                "STOA_REGISTER_MAX_CLIENTS",
                c.register_max_clients.to_string(),
            ),
            (
                "STOA_ACCESS_TOKEN_TTL_SECS",
                c.access_token_ttl_secs.to_string(),
            ),
            (
                "STOA_REFRESH_TOKEN_TTL_SECS",
                c.refresh_token_ttl_secs.to_string(),
            ),
            (
                "STOA_LEGACY_SESSION_MODE",
                c.legacy_session_mode.to_string(),
            ),
            ("STOA_MAX_BODY_BYTES", c.max_body_bytes.to_string()),
            (
                "STOA_REQUEST_TIMEOUT_SECS",
                c.request_timeout_secs.to_string(),
            ),
            (
                "STOA_CONNECT_TIMEOUT_SECS",
                c.connect_timeout_secs.to_string(),
            ),
            ("STOA_KNOCK_RATE_PER_MIN", c.knock_rate_per_min.to_string()),
            ("STOA_KNOCK_MAX_HOPS", c.knock_max_hops.to_string()),
            (
                "STOA_KNOCK_RETRY_BASE_MS",
                c.knock_retry_base_ms.to_string(),
            ),
            (
                "STOA_INSTABOX_API_BASE_URL",
                c.instabox_api_base_url.clone(),
            ),
            (
                "STOA_KRINO_ALLOW_LOOPBACK_HTTP",
                c.krino_allow_loopback_http.to_string(),
            ),
        ];
        for (name, value) in actual {
            let documented = ENV_VARS.iter().find(|v| v.name == *name).unwrap();
            assert_eq!(documented.default, value, "{name}");
        }
    }

    #[test]
    fn blank_values_count_as_unset() {
        let c = Config::from_lookup(|k| (k == "STOA_BIND").then(|| "  ".to_string())).unwrap();
        assert_eq!(c.bind, "127.0.0.1:18765");
    }
}
