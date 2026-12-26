//! Registration as state: static keys, machine clients and the allowed OAuth
//! redirect patterns live in SQLite and are managed at runtime by the
//! `admin.*` tools. Environment variables and files only seed an empty
//! database once (see `seed`); afterwards the database is the source of truth
//! and a change takes effect on the next request, with no restart.
//!
//! Key material is shown once at creation and only its SHA-256 is stored.

use rusqlite::{Connection, OptionalExtension, params};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::{
    MachineClient, SCOPE_APPROVALS_ANSWER, SCOPE_STOA_ADMIN, SCOPE_USE, SURFACE_SCOPES, StaticKey,
};
use crate::cidr::Cidr;
use crate::config::Config;
use crate::db::Db;
use crate::opencode::OcError;
use crate::util::{now_secs, random_token, sha256_hex};

#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RegistryKind {
    StaticKey,
    MachineClient,
    RedirectPattern,
    CallbackRange,
}

impl RegistryKind {
    fn table(self) -> &'static str {
        match self {
            RegistryKind::StaticKey => "static_keys",
            RegistryKind::MachineClient => "machine_clients",
            RegistryKind::RedirectPattern => "redirect_patterns",
            RegistryKind::CallbackRange => "callback_ranges",
        }
    }
    fn id_column(self) -> &'static str {
        match self {
            RegistryKind::StaticKey => "name",
            RegistryKind::MachineClient => "client_id",
            RegistryKind::RedirectPattern => "pattern",
            RegistryKind::CallbackRange => "cidr",
        }
    }
}

fn unavailable(e: impl std::fmt::Display) -> OcError {
    OcError::Unavailable(e.to_string())
}

fn scopes_json(scopes: &[String]) -> String {
    serde_json::to_string(scopes).unwrap_or_else(|_| "[]".into())
}

fn scopes_from(s: String) -> Vec<String> {
    serde_json::from_str(&s).unwrap_or_default()
}

// ---------- validation ----------

/// Names double as identities (`static:<name>`, `machine:<id>`), so keep
/// them to a conservative alphabet.
pub fn validate_name(name: &str) -> Result<(), OcError> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if ok {
        Ok(())
    } else {
        Err(OcError::Invalid(
            "name must be 1-64 characters of letters, digits, '.', '_' or '-'".into(),
        ))
    }
}

/// Scopes the registry tools may hand out. `approvals.answer` is human-only
/// and is never granted through the tools.
pub fn validate_scopes(scopes: &[String]) -> Result<Vec<String>, OcError> {
    let mut out: Vec<String> = Vec::new();
    for s in scopes {
        if s == SCOPE_APPROVALS_ANSWER {
            return Err(OcError::Invalid(
                "approvals.answer cannot be granted through the registry tools".into(),
            ));
        }
        if !SURFACE_SCOPES.contains(&s.as_str()) {
            return Err(OcError::Invalid(format!("unknown scope {s}")));
        }
        if !out.contains(s) {
            out.push(s.clone());
        }
    }
    if out.is_empty() {
        out.push(SCOPE_USE.into());
    }
    Ok(out)
}

/// A redirect pattern is an exact URI or one ending in `/*` (see
/// `util::redirect_allowed`); the scheme/host part must be well formed so a
/// pattern like `https:/*` cannot match everything.
pub fn validate_pattern(pattern: &str) -> Result<(), OcError> {
    let invalid = |m: &str| Err(OcError::Invalid(format!("redirect pattern: {m}")));
    if pattern.len() > 300 || pattern.chars().any(|c| c.is_whitespace() || c == '#') {
        return invalid("must be a single URI without whitespace or fragment, at most 300 chars");
    }
    let base = pattern.strip_suffix("/*").unwrap_or(pattern);
    let Ok(u) = url::Url::parse(&base.replace(":*", ":1")) else {
        return invalid("not a valid URI pattern");
    };
    let host = u.host_str().unwrap_or("");
    let loopback = matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "::1");
    if host.is_empty() || !(u.scheme() == "https" || (u.scheme() == "http" && loopback)) {
        return invalid("must be https, or http on loopback, with a host");
    }
    Ok(())
}

/// A callback range must parse and must not include link-local, cloud
/// metadata, multicast or "this host" addresses: those are never allowable.
pub fn validate_callback_range(raw: &str) -> Result<Cidr, OcError> {
    let cidr: Cidr = raw
        .trim()
        .parse()
        .map_err(|e: String| OcError::Invalid(format!("callback range: {e}")))?;
    if cidr.touches_floor() {
        return Err(OcError::Invalid(
            "callback range: includes link-local, cloud-metadata, multicast or unspecified \
             addresses, which can never be allowed"
                .into(),
        ));
    }
    Ok(cidr)
}

// ---------- settings ----------

pub const SETTING_OPENBOT_API_URL: &str = "openbot_api_url";
pub const SETTING_OPENBOT_SIGNAL_URL: &str = "openbot_signal_url";
pub const SETTING_NAMES: &[&str] = &[SETTING_OPENBOT_API_URL, SETTING_OPENBOT_SIGNAL_URL];
/// What each setting is and how it is validated, for the generated reference.
pub const SETTING_DOCS: &[(&str, &str)] = &[
    (
        SETTING_OPENBOT_API_URL,
        "OpenBot account API origin (https, no path). Required to use the openbot module.",
    ),
    (
        SETTING_OPENBOT_SIGNAL_URL,
        "OpenBot signal server URL (wss). Required to use the openbot module.",
    ),
];

fn endpoint_url(name: &str, raw: &str, scheme: &str, allow_path: bool) -> Result<String, OcError> {
    let invalid = |m: &str| Err(OcError::Invalid(format!("{name}: {m}")));
    let Ok(u) = url::Url::parse(raw.trim()) else {
        return invalid("not a valid URL");
    };
    if u.scheme() != scheme || u.host_str().is_none() {
        return invalid(&format!("must be a {scheme}:// URL with a host"));
    }
    if !u.username().is_empty()
        || u.password().is_some()
        || u.fragment().is_some()
        || u.query().is_some()
    {
        return invalid("must not contain credentials, a query or a fragment");
    }
    if !allow_path && u.path() != "/" {
        return invalid("must be an origin without a path");
    }
    Ok(if allow_path {
        u.as_str().to_string()
    } else {
        u.as_str().trim_end_matches('/').to_string()
    })
}

/// Validate and normalise a setting value; unknown names are refused.
pub fn validate_setting(name: &str, value: &str) -> Result<String, OcError> {
    match name {
        SETTING_OPENBOT_API_URL => endpoint_url(name, value, "https", false),
        SETTING_OPENBOT_SIGNAL_URL => endpoint_url(name, value, "wss", true),
        _ => Err(OcError::Invalid(format!(
            "unknown setting {name}; known: {}",
            SETTING_NAMES.join(", ")
        ))),
    }
}

impl Db {
    pub fn setting(&self, name: &str) -> Option<String> {
        let conn = self.conn();
        conn.query_row(
            "SELECT value FROM settings WHERE name=?1",
            params![name],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten()
    }

    pub fn settings_list(&self) -> Vec<(String, String)> {
        let conn = self.conn();
        let Ok(mut stmt) = conn.prepare("SELECT name,value FROM settings ORDER BY name") else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))) else {
            return Vec::new();
        };
        rows.flatten().collect()
    }
}

/// Set (or, with `None`, unset) a setting. The values are endpoint URLs, not
/// secrets, so they are returned.
pub fn set_setting(db: &Db, name: &str, value: Option<&str>) -> Result<Value, OcError> {
    let conn = db.conn();
    match value {
        Some(v) => {
            let v = validate_setting(name, v)?;
            conn.execute(
                "INSERT INTO settings(name,value,updated_at) VALUES(?1,?2,?3) \
                 ON CONFLICT(name) DO UPDATE SET value=?2, updated_at=?3",
                params![name, v, now_secs()],
            )
            .map_err(unavailable)?;
            Ok(json!({"name": name, "value": v}))
        }
        None => {
            if !SETTING_NAMES.contains(&name) {
                return Err(OcError::Invalid(format!("unknown setting {name}")));
            }
            conn.execute("DELETE FROM settings WHERE name=?1", params![name])
                .map_err(unavailable)?;
            Ok(json!({"name": name, "value": null}))
        }
    }
}

// ---------- modules ----------

/// Capability modules compiled into this build, in display order. Enablement
/// is a runtime setting: a module is on unless a `module.<name>` row says
/// `disabled`. `general.*` and `admin.*` (and the admin UI) are the core, not
/// modules: they cannot be disabled, so turning every module off still leaves
/// an administrator able to turn one back on.
pub const MODULES: &[&str] = &[
    "opencode",
    #[cfg(feature = "knock")]
    "knock",
    #[cfg(feature = "openbot")]
    "openbot",
    #[cfg(feature = "instabox")]
    "instabox",
    #[cfg(feature = "krino")]
    "krino",
    #[cfg(feature = "muse")]
    "muse",
];

const MODULE_SETTING_PREFIX: &str = "module.";

/// The module a tool belongs to; `None` for the core (`general.*`, `admin.*`)
/// and for names no module claims. Bare names are the opencode module.
pub fn module_of_tool(tool: &str) -> Option<&'static str> {
    let module = match tool.split_once('.') {
        None => "opencode",
        Some(("knock", _)) => "knock",
        Some(("openbot", _)) => "openbot",
        Some(("instabox", _)) => "instabox",
        Some(("krino", _)) => "krino",
        Some(("muse", _)) => "muse",
        // Human approvals travel with the muse module.
        Some(("approvals", "answer")) => "muse",
        _ => return None,
    };
    MODULES.contains(&module).then_some(module)
}

impl Db {
    /// Names of compiled-in modules an administrator has disabled.
    pub fn disabled_modules(&self) -> Vec<&'static str> {
        let rows = self.settings_list();
        MODULES
            .iter()
            .copied()
            .filter(|m| {
                rows.iter()
                    .any(|(n, v)| n == &format!("{MODULE_SETTING_PREFIX}{m}") && v == "disabled")
            })
            .collect()
    }

    pub fn module_enabled(&self, module: &str) -> bool {
        !self.disabled_modules().contains(&module)
    }
}

/// Modules with their runtime state, for the admin tools and UI.
pub fn list_modules(db: &Db) -> Value {
    let disabled = db.disabled_modules();
    json!({"items": MODULES.iter().map(|m| json!({"name": m, "enabled": !disabled.contains(m)})).collect::<Vec<_>>()})
}

/// Enable or disable a compiled-in module. Takes effect on the next request.
pub fn set_module_enabled(db: &Db, name: &str, enabled: bool) -> Result<Value, OcError> {
    if !MODULES.contains(&name) {
        return Err(OcError::Invalid(format!(
            "unknown module {name}; known: {}",
            MODULES.join(", ")
        )));
    }
    let key = format!("{MODULE_SETTING_PREFIX}{name}");
    let conn = db.conn();
    if enabled {
        conn.execute("DELETE FROM settings WHERE name=?1", params![key])
    } else {
        conn.execute(
            "INSERT INTO settings(name,value,updated_at) VALUES(?1,'disabled',?2) \
             ON CONFLICT(name) DO UPDATE SET value='disabled', updated_at=?2",
            params![key, now_secs()],
        )
    }
    .map_err(unavailable)?;
    Ok(json!({"name": name, "enabled": enabled}))
}

// ---------- reads used on the request path ----------

impl Db {
    pub fn active_static_keys(&self) -> anyhow::Result<Vec<StaticKey>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT name,key_sha256,scopes,approvals_answer FROM static_keys WHERE disabled=0",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(StaticKey {
                name: r.get(0)?,
                key_sha256: r.get(1)?,
                scopes: scopes_from(r.get(2)?),
                approvals_answer: r.get::<_, i64>(3)? != 0,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn active_machine_clients(&self) -> anyhow::Result<Vec<MachineClient>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT client_id,secret_sha256,scopes,approvals_answer FROM machine_clients WHERE disabled=0",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(MachineClient {
                client_id: r.get(0)?,
                secret_sha256: r.get(1)?,
                scopes: scopes_from(r.get(2)?),
                approvals_answer: r.get::<_, i64>(3)? != 0,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn active_redirect_patterns(&self) -> anyhow::Result<Vec<String>> {
        let conn = self.conn();
        let mut stmt = conn.prepare("SELECT pattern FROM redirect_patterns WHERE disabled=0")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Operator-allowed callback ranges. Read per delivery so a change takes
    /// effect immediately. Rows that are not valid or that touch the
    /// never-allowable floor are ignored (fail closed), whatever wrote them.
    pub fn active_callback_ranges(&self) -> Vec<Cidr> {
        let conn = self.conn();
        let Ok(mut stmt) = conn.prepare("SELECT cidr FROM callback_ranges WHERE disabled=0") else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) else {
            return Vec::new();
        };
        rows.flatten()
            .filter_map(|s| s.parse::<Cidr>().ok())
            .filter(|c| !c.touches_floor())
            .collect()
    }

    // ---------- admin writes ----------

    /// Insert a row; false when the id (or key hash) already exists.
    fn registry_insert(&self, sql: &str, args: &[&dyn rusqlite::ToSql]) -> Result<bool, OcError> {
        let conn = self.conn();
        conn.execute(sql, args).map(|n| n > 0).map_err(unavailable)
    }

    pub fn registry_list(&self, kind: RegistryKind) -> Result<Vec<Value>, OcError> {
        let conn = self.conn();
        let sql = match kind {
            RegistryKind::StaticKey => {
                "SELECT name,scopes,approvals_answer,disabled,created_at FROM static_keys ORDER BY name"
            }
            RegistryKind::MachineClient => {
                "SELECT client_id,scopes,approvals_answer,disabled,created_at FROM machine_clients ORDER BY client_id"
            }
            RegistryKind::RedirectPattern => {
                "SELECT pattern,NULL,0,disabled,created_at FROM redirect_patterns ORDER BY pattern"
            }
            RegistryKind::CallbackRange => {
                "SELECT cidr,NULL,0,disabled,created_at FROM callback_ranges ORDER BY cidr"
            }
        };
        let mut stmt = conn.prepare(sql).map_err(unavailable)?;
        let rows = stmt
            .query_map([], |r| {
                let id: String = r.get(0)?;
                let scopes: Option<String> = r.get(1)?;
                let mut v = json!({
                    "id": id,
                    "disabled": r.get::<_, i64>(3)? != 0,
                    "created_at": r.get::<_, i64>(4)?,
                });
                if let Some(s) = scopes {
                    v["scopes"] = json!(scopes_from(s));
                    v["approvals_answer"] = json!(r.get::<_, i64>(2)? != 0);
                }
                Ok(v)
            })
            .map_err(unavailable)?;
        rows.collect::<Result<_, _>>().map_err(unavailable)
    }

    pub fn registry_set_disabled(
        &self,
        kind: RegistryKind,
        id: &str,
        disabled: bool,
    ) -> Result<bool, OcError> {
        let conn = self.conn();
        let sql = format!(
            "UPDATE {} SET disabled=?1, updated_at=?2 WHERE {}=?3",
            kind.table(),
            kind.id_column()
        );
        conn.execute(&sql, params![disabled as i64, now_secs(), id])
            .map(|n| n > 0)
            .map_err(unavailable)
    }

    pub fn registry_delete(&self, kind: RegistryKind, id: &str) -> Result<bool, OcError> {
        let conn = self.conn();
        let sql = format!("DELETE FROM {} WHERE {}=?1", kind.table(), kind.id_column());
        conn.execute(&sql, params![id])
            .map(|n| n > 0)
            .map_err(unavailable)
    }

    /// Run `insert` once per kind, and only while the table is still empty.
    /// The marker survives deleting every row, so a later start never
    /// re-seeds what an admin removed. An empty seed leaves no marker so
    /// configuration added before the first real use can still seed.
    pub(crate) fn seed_once(
        &self,
        kind: &str,
        table: &str,
        insert: impl FnOnce(&Connection, i64) -> anyhow::Result<usize>,
    ) -> anyhow::Result<usize> {
        let conn = self.conn();
        let tx = conn.unchecked_transaction()?;
        let marked = tx
            .query_row(
                "SELECT 1 FROM registry_seeded WHERE kind=?1",
                params![kind],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if marked {
            return Ok(0);
        }
        let existing: i64 =
            tx.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))?;
        let now = now_secs();
        let inserted = if existing == 0 { insert(&tx, now)? } else { 0 };
        if existing > 0 || inserted > 0 {
            tx.execute(
                "INSERT OR IGNORE INTO registry_seeded(kind,seeded_at) VALUES(?1,?2)",
                params![kind, now],
            )?;
        }
        tx.commit()?;
        Ok(inserted)
    }
}

fn valid_hash(h: &str) -> bool {
    h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit())
}

/// One-time seed of an empty registry from the legacy env/file inputs.
pub fn seed(db: &Db, config: &Config) -> anyhow::Result<()> {
    let keys = crate::auth::load_static_keys(config.static_keys_file.as_deref());
    db.seed_once("static_keys", "static_keys", |conn, now| {
        let mut n = 0;
        for k in keys {
            if k.name.is_empty() || !valid_hash(&k.key_sha256) {
                tracing::warn!("skipping invalid seed static key entry");
                continue;
            }
            n += conn.execute(
                "INSERT OR IGNORE INTO static_keys(name,key_sha256,scopes,approvals_answer,disabled,created_at,updated_at) VALUES(?1,?2,?3,?4,0,?5,?5)",
                params![k.name, k.key_sha256.to_ascii_lowercase(), scopes_json(&k.scopes), k.approvals_answer as i64, now],
            )?;
        }
        Ok(n)
    })?;
    let clients = crate::auth::load_machine_clients(config.machine_clients_file.as_deref());
    db.seed_once("machine_clients", "machine_clients", |conn, now| {
        let mut n = 0;
        for c in clients {
            if c.client_id.is_empty() || !valid_hash(&c.secret_sha256) {
                tracing::warn!("skipping invalid seed machine client entry");
                continue;
            }
            n += conn.execute(
                "INSERT OR IGNORE INTO machine_clients(client_id,secret_sha256,scopes,approvals_answer,disabled,created_at,updated_at) VALUES(?1,?2,?3,?4,0,?5,?5)",
                params![c.client_id, c.secret_sha256.to_ascii_lowercase(), scopes_json(&c.scopes), c.approvals_answer as i64, now],
            )?;
        }
        Ok(n)
    })?;
    let patterns = config.allowed_client_redirects.clone();
    db.seed_once("redirect_patterns", "redirect_patterns", |conn, now| {
        let mut n = 0;
        for p in patterns.iter().map(|p| p.trim()).filter(|p| !p.is_empty()) {
            n += conn.execute(
                "INSERT OR IGNORE INTO redirect_patterns(pattern,disabled,created_at,updated_at) VALUES(?1,0,?2,?2)",
                params![p, now],
            )?;
        }
        Ok(n)
    })?;
    let settings = [
        (SETTING_OPENBOT_API_URL, config.openbot_api_url.clone()),
        (
            SETTING_OPENBOT_SIGNAL_URL,
            config.openbot_signal_url.clone(),
        ),
    ];
    db.seed_once("settings", "settings", |conn, now| {
        let mut n = 0;
        for (name, raw) in settings {
            let Some(raw) = raw.filter(|r| !r.trim().is_empty()) else {
                continue;
            };
            let Ok(value) = validate_setting(name, &raw) else {
                tracing::warn!("skipping invalid seed value for setting {name}");
                continue;
            };
            n += conn.execute(
                "INSERT OR IGNORE INTO settings(name,value,updated_at) VALUES(?1,?2,?3)",
                params![name, value, now],
            )?;
        }
        Ok(n)
    })?;
    let ranges = config.allowed_callback_ranges.clone();
    db.seed_once("callback_ranges", "callback_ranges", |conn, now| {
        let mut n = 0;
        for r in ranges.iter().map(|r| r.trim()).filter(|r| !r.is_empty()) {
            let Ok(cidr) = validate_callback_range(r) else {
                tracing::warn!("skipping invalid seed callback range {r}");
                continue;
            };
            n += conn.execute(
                "INSERT OR IGNORE INTO callback_ranges(cidr,disabled,created_at,updated_at) VALUES(?1,0,?2,?2)",
                params![cidr.to_string(), now],
            )?;
        }
        Ok(n)
    })?;
    Ok(())
}

// ---------- operations behind the admin tools ----------

/// Shortest key secret accepted when the operator supplies it.
const MIN_KEY_BYTES: usize = 16;
const MAX_KEY_BYTES: usize = 256;

pub fn validate_key_secret(secret: &str) -> anyhow::Result<()> {
    if !(MIN_KEY_BYTES..=MAX_KEY_BYTES).contains(&secret.len())
        || secret.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        anyhow::bail!(
            "key must be {MIN_KEY_BYTES}-{MAX_KEY_BYTES} bytes without whitespace or control characters"
        );
    }
    Ok(())
}

/// Store a static key whose secret is already known; only its hash is kept.
/// The returned value never contains the secret.
pub fn add_static_key(
    db: &Db,
    name: &str,
    scopes: &[String],
    secret: &str,
) -> Result<Value, OcError> {
    validate_name(name)?;
    let scopes = validate_scopes(scopes)?;
    let created = db.registry_insert(
        "INSERT OR IGNORE INTO static_keys(name,key_sha256,scopes,approvals_answer,disabled,created_at,updated_at) VALUES(?1,?2,?3,0,0,?4,?4)",
        &[&name, &sha256_hex(secret), &scopes_json(&scopes), &now_secs()],
    )?;
    if !created {
        return Err(OcError::Conflict(format!(
            "static key {name} already exists"
        )));
    }
    Ok(json!({"name": name, "scopes": scopes}))
}

pub fn create_static_key(db: &Db, name: &str, scopes: &[String]) -> Result<Value, OcError> {
    let key = format!("stoa_k_{}", random_token(32));
    let mut out = add_static_key(db, name, scopes, &key)?;
    out["key"] = json!(key);
    out["note"] = json!("Store this key now: it is shown only once and only its hash is kept.");
    Ok(out)
}

pub fn create_machine_client(
    db: &Db,
    client_id: &str,
    scopes: &[String],
) -> Result<Value, OcError> {
    validate_name(client_id)?;
    let scopes = validate_scopes(scopes)?;
    let secret = format!("stoa_s_{}", random_token(32));
    let created = db.registry_insert(
        "INSERT OR IGNORE INTO machine_clients(client_id,secret_sha256,scopes,approvals_answer,disabled,created_at,updated_at) VALUES(?1,?2,?3,0,0,?4,?4)",
        &[&client_id, &sha256_hex(&secret), &scopes_json(&scopes), &now_secs()],
    )?;
    if !created {
        return Err(OcError::Conflict(format!(
            "machine client {client_id} already exists"
        )));
    }
    Ok(json!({
        "client_id": client_id,
        "scopes": scopes,
        "client_secret": secret,
        "note": "Store this secret now: it is shown only once and only its hash is kept.",
    }))
}

pub fn add_redirect_pattern(db: &Db, pattern: &str) -> Result<Value, OcError> {
    let pattern = pattern.trim();
    validate_pattern(pattern)?;
    let created = db.registry_insert(
        "INSERT OR IGNORE INTO redirect_patterns(pattern,disabled,created_at,updated_at) VALUES(?1,0,?2,?2)",
        &[&pattern, &now_secs()],
    )?;
    if !created {
        return Err(OcError::Conflict("redirect pattern already exists".into()));
    }
    Ok(json!({"pattern": pattern}))
}

pub fn add_callback_range(db: &Db, cidr: &str) -> Result<Value, OcError> {
    let cidr = validate_callback_range(cidr)?.to_string();
    let created = db.registry_insert(
        "INSERT OR IGNORE INTO callback_ranges(cidr,disabled,created_at,updated_at) VALUES(?1,0,?2,?2)",
        &[&cidr, &now_secs()],
    )?;
    if !created {
        return Err(OcError::Conflict("callback range already exists".into()));
    }
    Ok(json!({"cidr": cidr}))
}

/// Safeguard: the last active credential that holds `stoa.admin` cannot be
/// disabled or deleted through the tools or the admin UI, so an administrator
/// cannot lock every admin path out of a running server. (Local accounts and
/// IdP claims are not counted: keep one admin key as the break-glass path.
/// The `stoa admin-key-*` CLI works on the database directly and is not
/// subject to this check; it is the recovery path.)
fn guard_last_admin(db: &Db, kind: RegistryKind, id: &str) -> Result<(), OcError> {
    let holds = |scopes: &[String]| scopes.iter().any(|s| s == SCOPE_STOA_ADMIN);
    let (target, others) = match kind {
        RegistryKind::StaticKey => {
            let keys = db.active_static_keys().map_err(unavailable)?;
            let target = keys.iter().any(|k| k.name == id && holds(&k.scopes));
            let others = keys
                .iter()
                .filter(|k| k.name != id && holds(&k.scopes))
                .count()
                + db.active_machine_clients()
                    .map_err(unavailable)?
                    .iter()
                    .filter(|c| holds(&c.scopes))
                    .count();
            (target, others)
        }
        RegistryKind::MachineClient => {
            let clients = db.active_machine_clients().map_err(unavailable)?;
            let target = clients
                .iter()
                .any(|c| c.client_id == id && holds(&c.scopes));
            let others = clients
                .iter()
                .filter(|c| c.client_id != id && holds(&c.scopes))
                .count()
                + db.active_static_keys()
                    .map_err(unavailable)?
                    .iter()
                    .filter(|k| holds(&k.scopes))
                    .count();
            (target, others)
        }
        _ => return Ok(()),
    };
    if target && others == 0 {
        return Err(OcError::Conflict(format!(
            "{id} is the last active credential with stoa.admin; add another admin key first \
             (or use `stoa admin-key-*` on the host)"
        )));
    }
    Ok(())
}

pub fn set_disabled(
    db: &Db,
    kind: RegistryKind,
    id: &str,
    disabled: bool,
) -> Result<Value, OcError> {
    if disabled {
        guard_last_admin(db, kind, id)?;
    }
    set_disabled_unguarded(db, kind, id, disabled)
}

/// Without the last-admin safeguard: for the host-side recovery CLI only.
pub fn set_disabled_unguarded(
    db: &Db,
    kind: RegistryKind,
    id: &str,
    disabled: bool,
) -> Result<Value, OcError> {
    if db.registry_set_disabled(kind, id, disabled)? {
        Ok(json!({"id": id, "disabled": disabled}))
    } else {
        Err(OcError::NotFound(format!("{id} is not registered")))
    }
}

pub fn delete(db: &Db, kind: RegistryKind, id: &str) -> Result<Value, OcError> {
    guard_last_admin(db, kind, id)?;
    if db.registry_delete(kind, id)? {
        Ok(json!({"id": id, "deleted": true}))
    } else {
        Err(OcError::NotFound(format!("{id} is not registered")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pattern_validation() {
        for ok in [
            "https://claude.ai/api/mcp/auth_callback",
            "https://example.com/cb/*",
            "http://localhost:*/*",
            "http://127.0.0.1:8080/cb",
        ] {
            assert!(validate_pattern(ok).is_ok(), "{ok}");
        }
        for bad in [
            "https:/*",
            "https://*",
            "*",
            "http://example.com/cb",
            "https://a.example/cb#frag",
            "https://a.example/ cb",
            "",
        ] {
            assert!(validate_pattern(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn scope_validation() {
        assert_eq!(validate_scopes(&[]).unwrap(), vec![SCOPE_USE.to_string()]);
        assert!(validate_scopes(&["approvals.answer".into()]).is_err());
        assert!(validate_scopes(&["nope".into()]).is_err());
        assert!(validate_scopes(&["stoa.admin".into()]).is_ok());
    }

    #[test]
    fn seed_is_once_even_after_delete() {
        let db = Db::open_memory().unwrap();
        let config = Config::default();
        seed(&db, &config).unwrap();
        let n = db.active_redirect_patterns().unwrap().len();
        assert_eq!(n, config.allowed_client_redirects.len());
        for p in db.active_redirect_patterns().unwrap() {
            db.registry_delete(RegistryKind::RedirectPattern, &p)
                .unwrap();
        }
        seed(&db, &config).unwrap();
        assert!(db.active_redirect_patterns().unwrap().is_empty());
    }
}
