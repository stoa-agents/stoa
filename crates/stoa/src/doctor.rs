//! `stoa doctor`: probe an installation and say what is wrong.
//!
//! Each probe has a stable id and a one-line remedy. Output is human text by
//! default and JSON with `--json`; the exit code is 1 if any probe fails
//! (warnings and skips pass).

use std::time::Duration;

use serde_json::{Value, json};

use crate::auth::{SCOPE_STOA_ADMIN, SURFACE_SCOPES, tool_scope};
use crate::config::Config;
use crate::db::Db;
use crate::hardening;
use crate::registry::{self, RegistryKind};
use crate::{oauth, reference};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Ok,
    Warn,
    Fail,
    Skip,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Ok => "ok",
            Status::Warn => "warn",
            Status::Fail => "fail",
            Status::Skip => "skip",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProbeResult {
    pub id: &'static str,
    pub status: Status,
    pub detail: String,
    pub remedy: &'static str,
}

/// Probe ids in run order, each with its one-line remedy. These ids are a
/// public contract: docs/troubleshooting.md refers to them and a test checks
/// that every referenced id exists.
pub const PROBES: &[(&str, &str)] = &[
    (
        "config",
        "Fix the variable named in the message; stoa reference lists every variable and default.",
    ),
    (
        "schema",
        "A newer database needs a newer stoa (or a backup made by this version); an older one migrates forward on the next start.",
    ),
    (
        "database",
        "Make STOA_DATA_DIR a directory the server user can create files in and write to.",
    ),
    (
        "openbot_policy",
        "The OpenBot policy is database state: pin hosts and grant clients with admin.set_openbot_host and admin.set_openbot_grant. STOA_OPENBOT_POLICY_PATH only seeds an empty database once.",
    ),
    (
        "base_url",
        "Set STOA_BASE_URL to the public https URL clients use (claude.ai and ChatGPT cannot reach plain http or a private address).",
    ),
    (
        "host_allowlist",
        "Add the host of STOA_BASE_URL to STOA_ALLOWED_HOSTS.",
    ),
    (
        "issuer",
        "Check STOA_UPSTREAM_ISSUER or STOA_TRUSTED_ISSUERS: the issuer must serve /.well-known/openid-configuration to this host.",
    ),
    (
        "callback_ranges",
        "Add private ranges with admin.add_callback_range if subscribers sit on a LAN or tailnet.",
    ),
    (
        "modules",
        "Enable a module with admin.set_module or from the admin UI.",
    ),
    (
        "seeds",
        "Stored state is authoritative once a kind is seeded: change entries with the admin tools, and remove or correct the seed input (stoa reference, Seeding).",
    ),
    (
        "scopes",
        "Request only scopes this build offers (stoa reference lists them) in STOA_UPSTREAM_SCOPES.",
    ),
    (
        "admin_access",
        "Create an admin key: printf %s \"$KEY\" | stoa admin-key-add --name root.",
    ),
    (
        "auth",
        "Set STOA_UPSTREAM_ISSUER or STOA_LOCAL_AUTH_ENABLED, or provision keys, so clients can authenticate.",
    ),
];

/// Hardening probe ids (`stoa doctor --hardening`). A probe appears only when
/// it has a finding, so a clean installation prints nothing extra.
pub const HARDENING_PROBES: &[(&str, &str)] = &[
    (
        "hardening_permissions",
        "Restrict each listed path to the server user: chmod 600 for files, 700 for directories.",
    ),
    (
        "hardening_backup",
        "Restore the database (with its -wal file, or from sqlite3 .backup), the knock-secrets directory and the master key file together: derived webhook secrets need that same master key.",
    ),
];

fn remedy(id: &str) -> &'static str {
    PROBES
        .iter()
        .chain(HARDENING_PROBES)
        .find(|(i, _)| *i == id)
        .map(|(_, r)| *r)
        .unwrap_or("")
}

fn result(id: &'static str, status: Status, detail: impl Into<String>) -> ProbeResult {
    ProbeResult {
        id,
        status,
        detail: detail.into(),
        remedy: remedy(id),
    }
}

#[derive(Debug)]
pub struct Report {
    pub probes: Vec<ProbeResult>,
}

impl Report {
    pub fn ok(&self) -> bool {
        self.probes.iter().all(|p| p.status != Status::Fail)
    }

    pub fn exit_code(&self) -> i32 {
        if self.ok() { 0 } else { 1 }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "ok": self.ok(),
            "probes": self.probes.iter().map(|p| json!({
                "id": p.id,
                "status": p.status.as_str(),
                "detail": p.detail,
                "remedy": p.remedy,
            })).collect::<Vec<_>>(),
        })
    }

    pub fn to_text(&self) -> String {
        let mut out = String::new();
        for p in &self.probes {
            let tag = match p.status {
                Status::Ok => " ok ",
                Status::Warn => "warn",
                Status::Fail => "FAIL",
                Status::Skip => "skip",
            };
            out.push_str(&format!("[{tag}] {:<16} {}\n", p.id, p.detail));
            if matches!(p.status, Status::Warn | Status::Fail) {
                out.push_str(&format!("       fix: {}\n", p.remedy));
            }
        }
        out.push_str(if self.ok() {
            "\nAll probes passed.\n"
        } else {
            "\nSome probes failed.\n"
        });
        out
    }
}

fn seed_detail(diffs: &[registry::SeedDiff], skipped: &[String]) -> String {
    let mut parts: Vec<String> = diffs
        .iter()
        .map(|d| {
            let state = if d.marked {
                "already seeded, not re-applied"
            } else if d.stored == 0 {
                "applies on next start"
            } else {
                "will not apply: the store already has rows"
            };
            format!(
                "{}: {} missing, {} changed ({state})",
                d.kind, d.missing, d.changed
            )
        })
        .collect();
    if !skipped.is_empty() {
        parts.push(format!(
            "{} invalid seed entries are never stored",
            skipped.len()
        ));
    }
    parts.join("; ")
}

fn is_loopback(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]")
}

async fn probe_issuer(client: &reqwest::Client, issuer: &str) -> Result<(), String> {
    let url = format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    );
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("{issuer}: {}", e.without_url()))?;
    if !resp.status().is_success() {
        return Err(format!(
            "{issuer}: discovery answered HTTP {}",
            resp.status()
        ));
    }
    let doc: Value = resp
        .json()
        .await
        .map_err(|_| format!("{issuer}: discovery is not JSON"))?;
    if doc.get("issuer").and_then(|v| v.as_str()).is_none() {
        return Err(format!("{issuer}: discovery has no issuer"));
    }
    Ok(())
}

/// A configured URL as shown in doctor output: no credentials, query or
/// fragment, which may carry secrets.
fn display_url(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(mut u) => {
            let _ = u.set_username("");
            let _ = u.set_password(None);
            u.set_query(None);
            u.set_fragment(None);
            u.to_string()
        }
        Err(_) => "(invalid URL)".to_string(),
    }
}

/// Probe an explicit upstream endpoint. Any HTTP answer counts as reachable,
/// except a 404 or a 5xx, which means the configured URL does not serve the
/// endpoint. A transport error (refused, timeout, bad TLS) fails.
async fn probe_endpoint(client: &reqwest::Client, url: &str) -> Result<(), String> {
    let shown = display_url(url);
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("{shown}: {}", e.without_url()))?;
    let status = resp.status();
    if status.is_server_error() || status.as_u16() == 404 {
        return Err(format!("{shown}: answered HTTP {status}"));
    }
    Ok(())
}

/// Report where the OpenBot policy comes from. Read-only: the tables are
/// created by the module on start, so their absence is not a failure.
fn openbot_policy_probe(db: &Db) -> ProbeResult {
    let conn = db.conn();
    let count = |sql: &str| -> Option<i64> { conn.query_row(sql, [], |r| r.get(0)).ok() };
    let table_exists =
        count("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='openbot_hosts'")
            .unwrap_or(0)
            > 0;
    if !table_exists {
        return result(
            "openbot_policy",
            Status::Ok,
            "source: database (no OpenBot policy yet; the table is created on first start)",
        );
    }
    let hosts = count("SELECT COUNT(*) FROM openbot_hosts").unwrap_or(0);
    let grants = count("SELECT COUNT(*) FROM openbot_grants").unwrap_or(0);
    let seeded =
        count("SELECT COUNT(*) FROM registry_seeded WHERE kind='openbot_hosts'").unwrap_or(0) > 0;
    let mut detail = format!("source: database; {hosts} pinned host(s), {grants} grant(s)");
    if seeded {
        detail.push_str("; seeded once from the policy file");
    }
    result("openbot_policy", Status::Ok, detail)
}

/// Permission findings: paths readable or writable by other users. Unix only;
/// elsewhere the modes are not checked and nothing is reported.
#[cfg(unix)]
fn permission_findings(config: &Config) -> Vec<String> {
    use std::os::unix::fs::PermissionsExt;
    let mut findings = Vec::new();
    let mut check = |path: &std::path::Path, want: u32| {
        if let Ok(meta) = std::fs::metadata(path) {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                findings.push(format!(
                    "{} is mode {mode:o}, expected {want:o}",
                    path.display()
                ));
            }
        }
    };
    check(&config.data_dir, 0o700);
    let db = config.db_path();
    for suffix in ["", "-wal", "-shm"] {
        let mut path = db.clone().into_os_string();
        path.push(suffix);
        check(std::path::Path::new(&path), 0o600);
    }
    let signing_key = config
        .signing_key_file
        .clone()
        .unwrap_or_else(|| config.data_dir.join("oauth-signing"));
    check(&signing_key, 0o600);
    if let Some(key) = &config.hardening_master_key_file {
        check(key, 0o600);
    }
    let mut dirs = vec![config.data_dir.join("knock-secrets")];
    dirs.extend(config.secrets_dir.clone());
    for dir in dirs {
        if !dir.is_dir() {
            continue;
        }
        check(&dir, 0o700);
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                if entry.path().is_file() {
                    check(&entry.path(), 0o600);
                }
            }
        }
    }
    findings
}

#[cfg(not(unix))]
fn permission_findings(_config: &Config) -> Vec<String> {
    Vec::new()
}

/// Backup findings: the restore set is incomplete for what the database
/// refers to. Read-only; a database that does not exist has nothing to check.
fn backup_findings(config: &Config) -> Vec<String> {
    let mut findings = Vec::new();
    let db_path = config.db_path();
    if !db_path.is_file() {
        return findings;
    }
    let Ok(conn) =
        rusqlite::Connection::open_with_flags(&db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
    else {
        return findings;
    };
    let derived: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM knock_subscribers \
             WHERE signing_secret LIKE 'derived:%' OR prev_signing_secret LIKE 'derived:%'",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);
    if derived > 0 {
        let key_available = matches!(
            hardening::load_master_key(config.hardening_master_key_file.as_deref()),
            Ok(Some(_))
        );
        if !key_available {
            findings.push(format!(
                "{derived} webhook subscriber(s) hold secrets derived from the master key, which is not available: restore the file named by STOA_HARDENING_MASTER_KEY_FILE"
            ));
        }
    }
    let secrets_dir = config.data_dir.join("knock-secrets");
    let refs: Vec<String> = conn
        .prepare("SELECT credential_ref FROM knock_events_subscriptions")
        .and_then(|mut stmt| {
            stmt.query_map([], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<String>>>()
        })
        .unwrap_or_default();
    let missing = refs
        .iter()
        .filter(|name| !secrets_dir.join(name).is_file())
        .count();
    if missing > 0 {
        findings.push(format!(
            "{missing} MCP Events signing secret file(s) named by the database are missing from {}: a restore must include that directory",
            secrets_dir.display()
        ));
    }
    findings
}

/// Hardening findings for the configuration read through `lookup`: only the
/// probes that have a finding. An empty result means all is well.
pub fn hardening(lookup: impl Fn(&str) -> Option<String>) -> Vec<ProbeResult> {
    // An invalid configuration is the config probe's finding, not this one's.
    let Ok(config) = Config::from_lookup(&lookup) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let permissions = permission_findings(&config);
    if !permissions.is_empty() {
        out.push(result(
            "hardening_permissions",
            Status::Warn,
            permissions.join("; "),
        ));
    }
    let backup = backup_findings(&config);
    if !backup.is_empty() {
        out.push(result("hardening_backup", Status::Warn, backup.join("; ")));
    }
    out
}

/// Run every probe against the configuration read through `lookup`.
pub async fn run(lookup: impl Fn(&str) -> Option<String>) -> Report {
    let mut probes = Vec::new();
    let config = match Config::from_lookup(lookup) {
        Ok(c) => {
            probes.push(result("config", Status::Ok, "configuration is valid"));
            c
        }
        Err(e) => {
            probes.push(result("config", Status::Fail, e.to_string()));
            for (id, _) in PROBES.iter().skip(1) {
                probes.push(result(id, Status::Skip, "configuration is invalid"));
            }
            return Report { probes };
        }
    };

    // schema: read-only look at the recorded version, before anything opens
    // (and so migrates) the database.
    let schema_blocks_open = match crate::db::schema_status(&config.db_path()) {
        Ok(None) => {
            probes.push(result(
                "schema",
                Status::Ok,
                format!(
                    "no database yet; it starts at schema {}",
                    crate::db::SCHEMA_VERSION
                ),
            ));
            false
        }
        Ok(Some(s)) if s.is_newer() => {
            probes.push(result(
                "schema",
                Status::Fail,
                format!(
                    "database is at schema {}, this build supports up to {}",
                    s.current, s.required
                ),
            ));
            true
        }
        Ok(Some(s)) if !s.pending.is_empty() => {
            probes.push(result(
                "schema",
                Status::Warn,
                format!(
                    "database is at schema {}, this build needs {}; the next start applies: {}",
                    s.current,
                    s.required,
                    s.pending
                        .iter()
                        .map(|(v, n)| format!("{v} {n}"))
                        .collect::<Vec<_>>()
                        .join("; ")
                ),
            ));
            true
        }
        Ok(Some(s)) => {
            probes.push(result(
                "schema",
                Status::Ok,
                format!("database is at schema {} (current)", s.current),
            ));
            false
        }
        Err(e) => {
            probes.push(result("schema", Status::Fail, e.to_string()));
            true
        }
    };

    // database: the data directory and file must be writable by this user.
    // Skipped when the schema probe already found a reason not to open it
    // (opening migrates, and doctor changes nothing).
    let opened = if schema_blocks_open {
        None
    } else {
        Some(
            std::fs::create_dir_all(&config.data_dir)
                .map_err(anyhow::Error::from)
                .and_then(|_| Db::open(&config.db_path()))
                .and_then(|db| db.check_writable().map(|_| db)),
        )
    };
    let db = match opened {
        None => {
            probes.push(result(
                "database",
                Status::Skip,
                "not opened: see the schema probe",
            ));
            None
        }
        Some(Ok(db)) => {
            let path = config.db_path().display().to_string();
            let (status, detail) = match db.connection_settings() {
                Ok(s) => {
                    let expected = s.journal_mode == "wal"
                        && s.busy_timeout_ms == crate::db::BUSY_TIMEOUT_MS as i64;
                    let status = if expected { Status::Ok } else { Status::Warn };
                    let note = if expected {
                        String::new()
                    } else {
                        format!(" (expected wal and {} ms)", crate::db::BUSY_TIMEOUT_MS)
                    };
                    (
                        status,
                        format!(
                            "{path} is writable; journal_mode={}, busy_timeout_ms={}{note}",
                            s.journal_mode, s.busy_timeout_ms
                        ),
                    )
                }
                Err(e) => (
                    Status::Warn,
                    format!("{path} is writable; settings unreadable: {e}"),
                ),
            };
            probes.push(result("database", status, detail));
            Some(db)
        }
        Some(Err(e)) => {
            probes.push(result(
                "database",
                Status::Fail,
                format!("{}: {e}", config.db_path().display()),
            ));
            None
        }
    };

    // openbot_policy: where the operations policy comes from (read-only).
    probes.push(match &db {
        None => result(
            "openbot_policy",
            Status::Skip,
            "not checked: database not opened",
        ),
        Some(db) => openbot_policy_probe(db),
    });

    // base_url
    let base = url::Url::parse(&config.base_url).ok();
    let base_host = base.as_ref().and_then(|u| u.host_str()).unwrap_or("");
    probes.push(match &base {
        None => result(
            "base_url",
            Status::Fail,
            format!("{} is not a URL", config.base_url),
        ),
        Some(u) if u.scheme() != "https" && !is_loopback(base_host) => result(
            "base_url",
            Status::Warn,
            format!("{} is plain http on a non-loopback host", config.base_url),
        ),
        Some(_) => result("base_url", Status::Ok, config.base_url.clone()),
    });

    // host_allowlist
    probes.push(if config.allowed_hosts.iter().any(|h| h == base_host) {
        result(
            "host_allowlist",
            Status::Ok,
            format!("{base_host} is allowed (hosts: {})", config.allowed_hosts.join(", ")),
        )
    } else {
        result(
            "host_allowlist",
            Status::Fail,
            format!(
                "host {base_host} of STOA_BASE_URL is not in the allowlist ({}); /mcp would answer 403",
                config.allowed_hosts.join(", ")
            ),
        )
    });

    // issuer
    // With both authorize and token URLs set, the facade does not run
    // discovery for the upstream issuer (oauth::upstream_endpoints), so the
    // probe checks those URLs instead.
    let overrides = match (&config.upstream_authorize_url, &config.upstream_token_url) {
        (Some(a), Some(t)) if config.upstream_issuer.is_some() => Some([a.clone(), t.clone()]),
        _ => None,
    };
    let mut issuers: Vec<String> = Vec::new();
    if let (Some(i), None) = (&config.upstream_issuer, &overrides) {
        issuers.push(i.clone());
    }
    issuers.extend(config.trusted_issuers.iter().map(|t| t.issuer.clone()));
    probes.push(if issuers.is_empty() && overrides.is_none() {
        result(
            "issuer",
            Status::Skip,
            "no upstream or trusted issuer configured",
        )
    } else {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .build();
        match client {
            Err(e) => result("issuer", Status::Fail, e.to_string()),
            Ok(client) => {
                let mut failures = Vec::new();
                let mut checked: Vec<String> = Vec::new();
                if let Some(urls) = &overrides {
                    for url in urls {
                        match probe_endpoint(&client, url).await {
                            Ok(()) => checked.push(display_url(url)),
                            Err(e) => failures.push(e),
                        }
                    }
                }
                for issuer in &issuers {
                    match probe_issuer(&client, issuer).await {
                        Ok(()) => checked.push(issuer.clone()),
                        Err(e) => failures.push(e),
                    }
                }
                if failures.is_empty() {
                    result(
                        "issuer",
                        Status::Ok,
                        format!("reachable: {}", checked.join(", ")),
                    )
                } else {
                    result("issuer", Status::Fail, failures.join("; "))
                }
            }
        }
    });

    // callback_ranges, modules, admin_access need the database.
    match &db {
        Some(db) => {
            // Settings seed once from the environment, so a fresh database has
            // not seen STOA_ALLOWED_CALLBACK_RANGES yet: show the effective set.
            let mut ranges: Vec<String> = db
                .active_callback_ranges()
                .iter()
                .map(|c| c.to_string())
                .collect();
            if ranges.is_empty() {
                ranges.extend(config.allowed_callback_ranges.iter().cloned());
            }
            probes.push(result(
                "callback_ranges",
                Status::Ok,
                if ranges.is_empty() {
                    "strict: public https and same-host loopback only".to_string()
                } else {
                    format!(
                        "public https, same-host loopback, plus {}",
                        ranges.join(", ")
                    )
                },
            ));
            let disabled = db.disabled_modules();
            let enabled: Vec<&str> = registry::MODULES
                .iter()
                .copied()
                .filter(|m| !disabled.contains(m))
                .collect();
            probes.push(if enabled.is_empty() {
                result("modules", Status::Warn, "every module is disabled")
            } else {
                result(
                    "modules",
                    Status::Ok,
                    format!(
                        "enabled: {}{}",
                        enabled.join(", "),
                        if disabled.is_empty() {
                            String::new()
                        } else {
                            format!("; disabled: {}", disabled.join(", "))
                        }
                    ),
                )
            });
        }
        None => {
            probes.push(result(
                "callback_ranges",
                Status::Skip,
                "database unavailable",
            ));
            probes.push(result("modules", Status::Skip, "database unavailable"));
        }
    }

    // seeds: seed inputs against stored state (read-only; see registry).
    probes.push(match &db {
        None => result("seeds", Status::Skip, "database unavailable"),
        Some(db) => match registry::seed_differences(db, &config) {
            Err(e) => result("seeds", Status::Fail, e.to_string()),
            Ok((diffs, skipped)) if diffs.is_empty() && skipped.is_empty() => result(
                "seeds",
                Status::Ok,
                "no seed input differs from stored state",
            ),
            Ok((diffs, skipped)) => result("seeds", Status::Warn, seed_detail(&diffs, &skipped)),
        },
    });

    // scopes: the scope table must agree with itself and with the request.
    probes.push(match reference::all_tools() {
        Err(e) => result(
            "scopes",
            Status::Fail,
            format!("cannot build the tool catalog: {e}"),
        ),
        Ok(tools) => {
            let mut problems: Vec<String> = Vec::new();
            for t in &tools {
                if let Some((scope, _)) = tool_scope(&t.name)
                    && !SURFACE_SCOPES.contains(&scope)
                {
                    problems.push(format!("tool {} needs unknown scope {scope}", t.name));
                }
            }
            for s in oauth::facade_scopes() {
                if !SURFACE_SCOPES.contains(&s) {
                    problems.push(format!("facade offers unknown scope {s}"));
                }
            }
            if !problems.is_empty() {
                result("scopes", Status::Fail, problems.join("; "))
            } else {
                let offered = oauth::facade_scopes();
                let unknown: Vec<&str> = config
                    .upstream_scopes
                    .split_whitespace()
                    .filter(|s| !offered.contains(s) && !matches!(*s, "openid" | "offline_access"))
                    .collect();
                if unknown.is_empty() {
                    result(
                        "scopes",
                        Status::Ok,
                        format!(
                            "{} tools map to {} known scopes",
                            tools.len(),
                            SURFACE_SCOPES.len()
                        ),
                    )
                } else {
                    result(
                        "scopes",
                        Status::Warn,
                        format!(
                            "STOA_UPSTREAM_SCOPES requests scopes this build does not offer: {}",
                            unknown.join(", ")
                        ),
                    )
                }
            }
        }
    });

    // admin_access
    probes.push(match &db {
        None => result("admin_access", Status::Skip, "database unavailable"),
        Some(db) => {
            let keys = db.registry_list(RegistryKind::StaticKey).unwrap_or_default();
            let active_admin = keys.iter().any(|k| {
                !k["disabled"].as_bool().unwrap_or(false)
                    && k["scopes"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|s| s == SCOPE_STOA_ADMIN))
            });
            if active_admin {
                result("admin_access", Status::Ok, "an active static key holds stoa.admin")
            } else {
                result(
                    "admin_access",
                    Status::Warn,
                    "no active static key holds stoa.admin (IdP and local-account admins are not counted)",
                )
            }
        }
    });

    // auth
    probes.push(if config.auth_disabled {
        result(
            "auth",
            Status::Warn,
            "authentication is disabled (loopback development mode)",
        )
    } else if config.facade_enabled() {
        result(
            "auth",
            Status::Ok,
            if config.local_auth_enabled {
                "OAuth facade with local sign-in"
            } else {
                "OAuth facade in front of the upstream issuer"
            },
        )
    } else if !config.trusted_issuers.is_empty() {
        result(
            "auth",
            Status::Ok,
            "trusted-issuer JWTs and registered keys",
        )
    } else {
        // Static keys and machine clients are the only way in; that is valid.
        let has_keys = db
            .as_ref()
            .and_then(|d| d.active_static_keys().ok())
            .is_some_and(|k| !k.is_empty());
        if has_keys {
            result(
                "auth",
                Status::Ok,
                "registered static keys (no OAuth facade: clients must send a bearer key)",
            )
        } else {
            result(
                "auth",
                Status::Warn,
                "no OAuth facade, no trusted issuer and no static key: nobody can authenticate",
            )
        }
    });

    debug_assert_eq!(
        probes.iter().map(|p| p.id).collect::<Vec<_>>(),
        PROBES.iter().map(|(i, _)| *i).collect::<Vec<_>>()
    );
    Report { probes }
}
