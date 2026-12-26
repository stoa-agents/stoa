//! Registration as state: static keys, machine clients and the allowed OAuth
//! redirect patterns live in SQLite and are managed at runtime by the
//! `admin.*` tools. Environment variables and files only seed an empty
//! database once (see `seed`); afterwards the database is the source of truth
//! and a change takes effect on the next request, with no restart.
//!
//! Key material is shown once at creation and only its SHA-256 is stored.

use std::collections::HashMap;
use std::path::Path;

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::{
    MachineClient, SCOPE_APPROVALS_ANSWER, SCOPE_STOA_ADMIN, SCOPE_USE, SURFACE_SCOPES, StaticKey,
};
use crate::cidr::Cidr;
use crate::config::Config;
use crate::db::Db;
#[cfg(feature = "instabox")]
use crate::instabox::{normalize_api_base_url, validate_account_name};
#[cfg(feature = "krino")]
use crate::krino::{normalize_base_url, validate_instance_name};
#[cfg(any(feature = "instabox", feature = "krino"))]
use crate::opencode::validate_credential_ref;
use crate::opencode::{OcError, normalize_server_url};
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
        let mut conn = self.conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(unavailable)?;
        if disabled {
            guard_last_admin(&tx, kind, id)?;
        }
        let changed = write_disabled(&tx, kind, id, disabled)?;
        tx.commit().map_err(unavailable)?;
        Ok(changed)
    }

    pub fn registry_delete(&self, kind: RegistryKind, id: &str) -> Result<bool, OcError> {
        let mut conn = self.conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(unavailable)?;
        guard_last_admin(&tx, kind, id)?;
        let sql = format!("DELETE FROM {} WHERE {}=?1", kind.table(), kind.id_column());
        let changed = tx.execute(&sql, params![id]).map_err(unavailable)?;
        tx.commit().map_err(unavailable)?;
        Ok(changed > 0)
    }

    /// Run `insert` for one seed kind, once: only while the kind has no
    /// marker and its store has no rows. The marker and the insert commit
    /// together, so a failed seed leaves nothing behind. A kind that stores
    /// nothing gets no marker and can still seed on a later start.
    pub(crate) fn seed_once(
        &self,
        store: &SeedStore,
        insert: impl FnOnce(&Connection, i64) -> anyhow::Result<usize>,
    ) -> anyhow::Result<usize> {
        let conn = self.conn();
        let tx = conn.unchecked_transaction()?;
        if is_marked(&tx, store.kind)? {
            return Ok(0);
        }
        let existing: i64 = tx.query_row(store.count, [], |r| r.get(0))?;
        let now = now_secs();
        let inserted = if existing == 0 { insert(&tx, now)? } else { 0 };
        if existing > 0 || inserted > 0 {
            tx.execute(
                "INSERT OR IGNORE INTO registry_seeded(kind,seeded_at) VALUES(?1,?2)",
                params![store.kind, now],
            )?;
        }
        tx.commit()?;
        Ok(inserted)
    }
}

fn valid_hash(h: &str) -> bool {
    h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit())
}

/// A seed kind: its marker name, the SQL that counts its stored rows, and the
/// SQL that lists them as (id, value) for `seed_differences`.
pub(crate) struct SeedStore {
    pub(crate) kind: &'static str,
    pub(crate) count: &'static str,
    pub(crate) rows: &'static str,
}

/// The OpenBot operations policy (hosts and grants), seeded from the legacy
/// policy file by the OpenBot module rather than by `seed`.
pub(crate) const STORE_OPENBOT_HOSTS: SeedStore = SeedStore {
    kind: "openbot_hosts",
    count: "SELECT COUNT(*) FROM openbot_hosts",
    rows: "SELECT host_id,fingerprint FROM openbot_hosts",
};
const STORE_STATIC_KEYS: SeedStore = SeedStore {
    kind: "static_keys",
    count: "SELECT COUNT(*) FROM static_keys",
    rows: "SELECT name,key_sha256 FROM static_keys",
};
const STORE_MACHINE_CLIENTS: SeedStore = SeedStore {
    kind: "machine_clients",
    count: "SELECT COUNT(*) FROM machine_clients",
    rows: "SELECT client_id,secret_sha256 FROM machine_clients",
};
const STORE_REDIRECT_PATTERNS: SeedStore = SeedStore {
    kind: "redirect_patterns",
    count: "SELECT COUNT(*) FROM redirect_patterns",
    rows: "SELECT pattern,'' FROM redirect_patterns",
};
const STORE_SETTINGS: SeedStore = SeedStore {
    kind: "settings",
    count: "SELECT COUNT(*) FROM settings WHERE name NOT LIKE 'module.%'",
    rows: "SELECT name,value FROM settings",
};
const STORE_CALLBACK_RANGES: SeedStore = SeedStore {
    kind: "callback_ranges",
    count: "SELECT COUNT(*) FROM callback_ranges",
    rows: "SELECT cidr,'' FROM callback_ranges",
};
const STORE_SERVERS: SeedStore = SeedStore {
    kind: "servers",
    count: "SELECT COUNT(*) FROM servers",
    rows: "SELECT name,url FROM servers",
};
const STORE_INSTABOX_ACCOUNTS: SeedStore = SeedStore {
    kind: "instabox_accounts",
    count: "SELECT COUNT(*) FROM instabox_accounts",
    rows: "SELECT name,api_base_url FROM instabox_accounts",
};
const STORE_KRINO_INSTANCES: SeedStore = SeedStore {
    kind: "krino_instances",
    count: "SELECT COUNT(*) FROM krino_instances",
    rows: "SELECT name,base_url FROM krino_instances",
};

/// Every seed kind, in seeding order.
const SEED_STORES: &[&SeedStore] = &[
    &STORE_STATIC_KEYS,
    &STORE_MACHINE_CLIENTS,
    &STORE_REDIRECT_PATTERNS,
    &STORE_SETTINGS,
    &STORE_CALLBACK_RANGES,
    &STORE_SERVERS,
    &STORE_INSTABOX_ACCOUNTS,
    &STORE_KRINO_INSTANCES,
];

fn is_marked(conn: &Connection, kind: &str) -> anyhow::Result<bool> {
    Ok(conn
        .query_row(
            "SELECT 1 FROM registry_seeded WHERE kind=?1",
            params![kind],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

fn skip(skipped: &mut Vec<String>, what: String) {
    tracing::warn!("skipping invalid seed: {what}");
    skipped.push(what);
}

/// The entries of a JSON seed file. A missing file is no input; a file that
/// cannot be read or parsed is reported and is no input either.
fn read_seed_file(path: Option<&Path>, skipped: &mut Vec<String>) -> Vec<Value> {
    let Some(path) = path else {
        return Vec::new();
    };
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(e) => {
            skip(skipped, format!("file {}: {e}", path.display()));
            return Vec::new();
        }
    };
    // Parse errors can quote the offending value, so only the position is kept.
    serde_json::from_str::<Vec<Value>>(&text).unwrap_or_else(|e| {
        skip(
            skipped,
            format!(
                "file {}: not a JSON array (line {}, column {})",
                path.display(),
                e.line(),
                e.column()
            ),
        );
        Vec::new()
    })
}

fn seed_text<'a>(entry: &'a Value, key: &str) -> &'a str {
    entry.get(key).and_then(Value::as_str).unwrap_or_default()
}

fn seed_enabled(entry: &Value) -> bool {
    entry
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(true)
}

/// One server seed entry: (name, normalised URL, credential reference, enabled).
fn server_seed(entry: &Value) -> Result<(String, String, Option<String>, bool), String> {
    let name = seed_text(entry, "name");
    if name.is_empty() {
        return Err("server: an entry has no name".into());
    }
    let url =
        normalize_server_url(seed_text(entry, "url")).map_err(|e| format!("server {name}: {e}"))?;
    let credential_ref = entry
        .get("credential_ref")
        .and_then(Value::as_str)
        .map(str::to_string);
    Ok((name.to_string(), url, credential_ref, seed_enabled(entry)))
}

/// One InstaBox account seed entry: (name, API base URL, credential, enabled).
#[cfg(feature = "instabox")]
fn instabox_seed(
    entry: &Value,
    config: &Config,
) -> Result<(String, String, Option<String>, bool), String> {
    let name = seed_text(entry, "name");
    validate_account_name(name).map_err(|e| format!("InstaBox account {name}: {e}"))?;
    let base = entry
        .get("api_base_url")
        .and_then(Value::as_str)
        .unwrap_or(&config.instabox_api_base_url);
    let base = normalize_api_base_url(base).map_err(|e| format!("InstaBox account {name}: {e}"))?;
    let credential_ref = entry
        .get("credential_ref")
        .and_then(Value::as_str)
        .map(str::to_string);
    if let Some(r) = &credential_ref {
        validate_credential_ref(r).map_err(|e| format!("InstaBox account {name}: {e}"))?;
    }
    Ok((name.to_string(), base, credential_ref, seed_enabled(entry)))
}

/// One Krino instance seed entry: (name, base URL, credential, enabled, allow_writes).
#[cfg(feature = "krino")]
fn krino_seed(
    entry: &Value,
    config: &Config,
) -> Result<(String, String, String, bool, bool), String> {
    let name = seed_text(entry, "name");
    validate_instance_name(name).map_err(|e| format!("Krino instance {name}: {e}"))?;
    let base = entry
        .get("base_url")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("Krino instance {name}: base_url required"))?;
    let base = normalize_base_url(base, config.krino_allow_loopback_http)
        .map_err(|e| format!("Krino instance {name}: {e}"))?;
    let credential_ref = entry
        .get("credential_ref")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("Krino instance {name}: credential_ref required"))?;
    validate_credential_ref(credential_ref).map_err(|e| format!("Krino instance {name}: {e}"))?;
    let allow_writes = entry
        .get("allow_writes")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Ok((
        name.to_string(),
        base,
        credential_ref.to_string(),
        seed_enabled(entry),
        allow_writes,
    ))
}

/// Seed every registry kind and setting from its env or file input, each kind
/// once. The rule is documented in the generated reference (section
/// "Seeding"). Returns the invalid entries that were skipped.
pub fn seed(db: &Db, config: &Config) -> anyhow::Result<Vec<String>> {
    let mut skipped = Vec::new();
    db.seed_once(&STORE_STATIC_KEYS, |conn, now| {
        let mut n = 0;
        for entry in read_seed_file(config.static_keys_file.as_deref(), &mut skipped) {
            let k: StaticKey = match serde_json::from_value(entry) {
                Ok(k) => k,
                Err(_) => {
                    skip(&mut skipped, "static key: entry does not match the expected fields".into());
                    continue;
                }
            };
            if k.name.is_empty() || !valid_hash(&k.key_sha256) {
                skip(&mut skipped, format!("static key {}: needs a name and a key hash", k.name));
                continue;
            }
            n += conn.execute(
                "INSERT OR IGNORE INTO static_keys(name,key_sha256,scopes,approvals_answer,disabled,created_at,updated_at) VALUES(?1,?2,?3,?4,0,?5,?5)",
                params![k.name, k.key_sha256.to_ascii_lowercase(), scopes_json(&k.scopes), k.approvals_answer as i64, now],
            )?;
        }
        Ok(n)
    })?;
    db.seed_once(&STORE_MACHINE_CLIENTS, |conn, now| {
        let mut n = 0;
        for entry in read_seed_file(config.machine_clients_file.as_deref(), &mut skipped) {
            let c: MachineClient = match serde_json::from_value(entry) {
                Ok(c) => c,
                Err(_) => {
                    skip(&mut skipped, "machine client: entry does not match the expected fields".into());
                    continue;
                }
            };
            if c.client_id.is_empty() || !valid_hash(&c.secret_sha256) {
                skip(&mut skipped, format!("machine client {}: needs an id and a secret hash", c.client_id));
                continue;
            }
            n += conn.execute(
                "INSERT OR IGNORE INTO machine_clients(client_id,secret_sha256,scopes,approvals_answer,disabled,created_at,updated_at) VALUES(?1,?2,?3,?4,0,?5,?5)",
                params![c.client_id, c.secret_sha256.to_ascii_lowercase(), scopes_json(&c.scopes), c.approvals_answer as i64, now],
            )?;
        }
        Ok(n)
    })?;
    db.seed_once(&STORE_REDIRECT_PATTERNS, |conn, now| {
        let mut n = 0;
        for p in config.allowed_client_redirects.iter().map(|p| p.trim()).filter(|p| !p.is_empty()) {
            if let Err(e) = validate_pattern(p) {
                skip(&mut skipped, format!("redirect pattern {p}: {e}"));
                continue;
            }
            n += conn.execute(
                "INSERT OR IGNORE INTO redirect_patterns(pattern,disabled,created_at,updated_at) VALUES(?1,0,?2,?2)",
                params![p, now],
            )?;
        }
        Ok(n)
    })?;
    db.seed_once(&STORE_SETTINGS, |conn, now| {
        let mut n = 0;
        let inputs = [
            (SETTING_OPENBOT_API_URL, config.openbot_api_url.as_deref()),
            (
                SETTING_OPENBOT_SIGNAL_URL,
                config.openbot_signal_url.as_deref(),
            ),
        ];
        for (name, raw) in inputs {
            let Some(raw) = raw.map(str::trim).filter(|r| !r.is_empty()) else {
                continue;
            };
            match validate_setting(name, raw) {
                Ok(value) => {
                    n += conn.execute(
                        "INSERT OR IGNORE INTO settings(name,value,updated_at) VALUES(?1,?2,?3)",
                        params![name, value, now],
                    )?;
                }
                Err(e) => skip(&mut skipped, format!("setting {name}: {e}")),
            }
        }
        Ok(n)
    })?;
    db.seed_once(&STORE_CALLBACK_RANGES, |conn, now| {
        let mut n = 0;
        for r in config.allowed_callback_ranges.iter().map(|r| r.trim()).filter(|r| !r.is_empty()) {
            let cidr = match validate_callback_range(r) {
                Ok(cidr) => cidr,
                Err(e) => {
                    skip(&mut skipped, format!("callback range {r}: {e}"));
                    continue;
                }
            };
            n += conn.execute(
                "INSERT OR IGNORE INTO callback_ranges(cidr,disabled,created_at,updated_at) VALUES(?1,0,?2,?2)",
                params![cidr.to_string(), now],
            )?;
        }
        Ok(n)
    })?;
    db.seed_once(&STORE_SERVERS, |conn, now| {
        let mut n = 0;
        for entry in read_seed_file(config.seed_servers_file.as_deref(), &mut skipped) {
            match server_seed(&entry) {
                Ok((name, url, credential_ref, enabled)) => {
                    n += conn.execute(
                        "INSERT OR IGNORE INTO servers(name,url,credential_ref,enabled,created_at,updated_at) VALUES(?1,?2,?3,?4,?5,?5)",
                        params![name, url, credential_ref, enabled as i64, now],
                    )?;
                }
                Err(why) => skip(&mut skipped, why),
            }
        }
        Ok(n)
    })?;
    #[cfg(feature = "instabox")]
    db.seed_once(&STORE_INSTABOX_ACCOUNTS, |conn, now| {
        let mut n = 0;
        for entry in read_seed_file(config.seed_instabox_accounts_file.as_deref(), &mut skipped) {
            match instabox_seed(&entry, config) {
                Ok((name, base, credential_ref, enabled)) => {
                    n += conn.execute(
                        "INSERT OR IGNORE INTO instabox_accounts(name,api_base_url,credential_ref,enabled,created_at,updated_at) VALUES(?1,?2,?3,?4,?5,?5)",
                        params![name, base, credential_ref, enabled as i64, now],
                    )?;
                }
                Err(why) => skip(&mut skipped, why),
            }
        }
        Ok(n)
    })?;
    #[cfg(feature = "krino")]
    db.seed_once(&STORE_KRINO_INSTANCES, |conn, now| {
        let mut n = 0;
        for entry in read_seed_file(config.seed_krino_instances_file.as_deref(), &mut skipped) {
            match krino_seed(&entry, config) {
                Ok((name, base, credential_ref, enabled, allow_writes)) => {
                    n += conn.execute(
                        "INSERT OR IGNORE INTO krino_instances(name,base_url,credential_ref,enabled,allow_writes,created_at,updated_at) VALUES(?1,?2,?3,?4,?5,?6,?6)",
                        params![name, base, credential_ref, enabled as i64, allow_writes as i64, now],
                    )?;
                }
                Err(why) => skip(&mut skipped, why),
            }
        }
        Ok(n)
    })?;
    Ok(skipped)
}

/// One seed kind whose input the store does not hold as written.
pub struct SeedDiff {
    pub kind: &'static str,
    /// Seed entries with no stored row (deleted, or never stored).
    pub missing: usize,
    /// Seed entries whose stored value differs from the input.
    pub changed: usize,
    /// Whether the kind already carries its seeded-once marker.
    pub marked: bool,
    /// Rows the store holds for this kind.
    pub stored: i64,
}

fn id_values(db: &Db, sql: &str) -> anyhow::Result<HashMap<String, String>> {
    let conn = db.conn();
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Compare the seed inputs with the stored rows; changes nothing. The seeding
/// code runs against an empty in-memory database, so the rule and the
/// validation are the ones start-up applies. Returns the kinds that differ and
/// the invalid entries that seeding skips.
pub fn seed_differences(db: &Db, config: &Config) -> anyhow::Result<(Vec<SeedDiff>, Vec<String>)> {
    let scratch = Db::open_memory()?;
    let skipped = seed(&scratch, config)?;
    let mut diffs = Vec::new();
    for store in SEED_STORES {
        let want = id_values(&scratch, store.rows)?;
        let have = id_values(db, store.rows)?;
        let missing = want.keys().filter(|id| !have.contains_key(*id)).count();
        let changed = want
            .iter()
            .filter(|(id, value)| have.get(id.as_str()).is_some_and(|h| h != *value))
            .count();
        if missing + changed == 0 {
            continue;
        }
        let marked = is_marked(&db.conn(), store.kind)?;
        let stored: i64 = db.conn().query_row(store.count, [], |r| r.get(0))?;
        diffs.push(SeedDiff {
            kind: store.kind,
            missing,
            changed,
            marked,
            stored,
        });
    }
    Ok((diffs, skipped))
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
/// demoted, disabled or deleted through the tools or the admin UI. Take the
/// SQLite write lock before checking and hold it through the change so two
/// requests cannot each rely on the other remaining an admin. An administrator
/// cannot lock every admin path out of a running server. (Local accounts and
/// IdP claims are not counted: keep one admin key as the break-glass path.
/// The `stoa admin-key-*` CLI works on the database directly and is not
/// subject to this check; it is the recovery path.)
fn guard_last_admin(tx: &Transaction<'_>, kind: RegistryKind, id: &str) -> Result<(), OcError> {
    let is_key = match kind {
        RegistryKind::StaticKey => true,
        RegistryKind::MachineClient => false,
        _ => return Ok(()),
    };
    // Read both kinds from the writer's snapshot. A key and a client may
    // have the same name, so the name alone does not identify the target.
    let mut stmt = tx
        .prepare(
            "SELECT 1, name, scopes FROM static_keys WHERE disabled=0
             UNION ALL
             SELECT 0, client_id, scopes FROM machine_clients WHERE disabled=0",
        )
        .map_err(unavailable)?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, bool>(0)?,
                r.get::<_, String>(1)?,
                scopes_from(r.get(2)?),
            ))
        })
        .map_err(unavailable)?;
    let mut target_is_admin = false;
    for row in rows {
        let (key, name, scopes) = row.map_err(unavailable)?;
        if scopes.iter().any(|s| s == SCOPE_STOA_ADMIN) {
            if key != is_key || name != id {
                return Ok(());
            }
            target_is_admin = true;
        }
    }
    if target_is_admin {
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
    disabled_result(db.registry_set_disabled(kind, id, disabled)?, id, disabled)
}

/// Without the last-admin safeguard: for the host-side recovery CLI only.
pub fn set_disabled_unguarded(
    db: &Db,
    kind: RegistryKind,
    id: &str,
    disabled: bool,
) -> Result<Value, OcError> {
    disabled_result(
        write_disabled(&db.conn(), kind, id, disabled)?,
        id,
        disabled,
    )
}

fn write_disabled(
    conn: &Connection,
    kind: RegistryKind,
    id: &str,
    disabled: bool,
) -> Result<bool, OcError> {
    let sql = format!(
        "UPDATE {} SET disabled=?1, updated_at=?2 WHERE {}=?3",
        kind.table(),
        kind.id_column()
    );
    conn.execute(&sql, params![disabled as i64, now_secs(), id])
        .map(|n| n > 0)
        .map_err(unavailable)
}

fn disabled_result(changed: bool, id: &str, disabled: bool) -> Result<Value, OcError> {
    if changed {
        Ok(json!({"id": id, "disabled": disabled}))
    } else {
        Err(OcError::NotFound(format!("{id} is not registered")))
    }
}

pub fn delete(db: &Db, kind: RegistryKind, id: &str) -> Result<Value, OcError> {
    if db.registry_delete(kind, id)? {
        Ok(json!({"id": id, "deleted": true}))
    } else {
        Err(OcError::NotFound(format!("{id} is not registered")))
    }
}

/// Participants whose scope list `set_scopes` can replace after creation.
/// Local accounts are not here: their allowed scopes are a ceiling on OAuth
/// grants, set by the host-side CLI and checked by their own rules.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScopeKind {
    StaticKey,
    MachineClient,
}

impl ScopeKind {
    fn name(self) -> &'static str {
        match self {
            ScopeKind::StaticKey => "static_key",
            ScopeKind::MachineClient => "machine_client",
        }
    }
    fn registry(self) -> RegistryKind {
        match self {
            ScopeKind::StaticKey => RegistryKind::StaticKey,
            ScopeKind::MachineClient => RegistryKind::MachineClient,
        }
    }
}

/// Replace a static key's or machine client's scopes with `scopes`, the full
/// new list (empty means opencode.use, as at creation). The creation rules
/// apply: `approvals.answer` in `scopes` is refused, and the last active
/// credential holding `stoa.admin` cannot give it up. A credential the operator
/// opted in to `approvals.answer` keeps that scope and its flag untouched:
/// this path can neither grant nor remove it. The change and its audit row
/// (actor, time, old and new list) commit together.
pub fn set_scopes(
    db: &Db,
    actor: &str,
    kind: ScopeKind,
    id: &str,
    scopes: &[String],
) -> Result<Value, OcError> {
    let scopes = validate_scopes(scopes)?;
    let (table, column) = match kind {
        ScopeKind::StaticKey => ("static_keys", "name"),
        ScopeKind::MachineClient => ("machine_clients", "client_id"),
    };
    let now = now_secs();
    let mut conn = db.conn();
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(unavailable)?;
    if !scopes.iter().any(|s| s == SCOPE_STOA_ADMIN) {
        guard_last_admin(&tx, kind.registry(), id)?;
    }
    let (old_json, opted_in): (String, bool) = tx
        .query_row(
            &format!("SELECT scopes, approvals_answer FROM {table} WHERE {column}=?1"),
            params![id],
            |r| Ok((r.get(0)?, r.get::<_, i64>(1)? != 0)),
        )
        .optional()
        .map_err(unavailable)?
        .ok_or_else(|| OcError::NotFound(format!("{id} is not registered")))?;
    // The caller's list never carries approvals.answer; an operator opt-in
    // already held (scope and flag) is carried over unchanged.
    let mut scopes = scopes;
    if opted_in
        && scopes_from(old_json.clone())
            .iter()
            .any(|s| s == SCOPE_APPROVALS_ANSWER)
    {
        scopes.push(SCOPE_APPROVALS_ANSWER.into());
    }
    let new_json = scopes_json(&scopes);
    tx.execute(
        &format!("UPDATE {table} SET scopes=?1, updated_at=?2 WHERE {column}=?3"),
        params![new_json, now, id],
    )
    .map_err(unavailable)?;
    tx.execute(
        "INSERT INTO registry_scope_audit(actor,kind,id,old_scopes,new_scopes,at) VALUES(?1,?2,?3,?4,?5,?6)",
        params![actor, kind.name(), id, old_json, new_json, now],
    )
    .map_err(unavailable)?;
    tx.commit().map_err(unavailable)?;
    Ok(json!({"kind": kind.name(), "id": id, "scopes": scopes}))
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
        assert!(validate_scopes(&["general.edit".into()]).is_ok());
    }

    #[test]
    fn competing_admin_changes_recheck_after_the_other_writer_commits() {
        // Hold a demotion open on a second connection. Commit it precisely when
        // the contender tries to take the write lock, without racing a timer.
        static WRITER: std::sync::Mutex<Option<Connection>> = std::sync::Mutex::new(None);
        let dir = std::env::temp_dir().join(format!("stoa-admin-{}", random_token(8)));
        let path = dir.join("stoa.sqlite");
        let db = Db::open(&path).unwrap();
        let admin = [SCOPE_STOA_ADMIN.to_string()];
        create_static_key(&db, "key", &admin).unwrap();
        create_machine_client(&db, "client", &admin).unwrap();
        db.conn()
            .busy_handler(Some(|_| {
                WRITER
                    .lock()
                    .unwrap()
                    .take()
                    .is_some_and(|conn| conn.execute_batch("COMMIT").is_ok())
            }))
            .unwrap();

        for action in ["disable", "delete", "demote"] {
            let writer = crate::db::open_connection(&path).unwrap();
            writer
                .execute_batch(
                    "UPDATE machine_clients SET scopes='[\"stoa.admin\"]';
                     BEGIN IMMEDIATE;
                     UPDATE machine_clients SET scopes='[]';",
                )
                .unwrap();
            *WRITER.lock().unwrap() = Some(writer);
            let result = match action {
                "disable" => set_disabled(&db, RegistryKind::StaticKey, "key", true),
                "delete" => delete(&db, RegistryKind::StaticKey, "key"),
                _ => set_scopes(&db, "operator", ScopeKind::StaticKey, "key", &[]),
            };
            assert!(
                matches!(&result, Err(OcError::Conflict(msg)) if msg.contains("last active credential")),
                "{action}: {result:?}"
            );
            assert_eq!(db.active_static_keys().unwrap()[0].scopes, admin);
            assert!(db.active_machine_clients().unwrap()[0].scopes.is_empty());
        }
        let audits: i64 = db
            .conn()
            .query_row("SELECT COUNT(*) FROM registry_scope_audit", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(audits, 0);
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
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

    #[test]
    fn seed_warnings_never_quote_input_values() {
        let dir = std::env::temp_dir().join(format!("stoa-seed-quote-{}", random_token(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let keys = dir.join("keys.json");
        let clients = dir.join("clients.json");
        // A bare string where an entry is expected, and a non-array file.
        std::fs::write(&keys, r#"["plaintext-secret-key"]"#).unwrap();
        std::fs::write(&clients, r#""plaintext-secret-client""#).unwrap();
        let config = Config {
            static_keys_file: Some(keys),
            machine_clients_file: Some(clients),
            ..Config::default()
        };
        let skipped = seed(&Db::open_memory().unwrap(), &config).unwrap();
        assert_eq!(skipped.len(), 2, "{skipped:?}");
        assert!(
            skipped.iter().all(|s| !s.contains("plaintext-secret")),
            "{skipped:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_kind_that_already_has_rows_is_marked_and_not_imported() {
        let db = Db::open_memory().unwrap();
        let none = Config {
            allowed_client_redirects: vec!["https://old.example.test/cb".into()],
            ..Config::default()
        };
        seed(&db, &none).unwrap();
        // Simulate an install from before the marker: rows, no marker.
        db.conn()
            .execute("DELETE FROM registry_seeded", [])
            .unwrap();
        let later = Config {
            allowed_client_redirects: vec!["https://new.example.test/cb".into()],
            ..Config::default()
        };
        seed(&db, &later).unwrap();
        assert_eq!(
            db.active_redirect_patterns().unwrap(),
            vec!["https://old.example.test/cb".to_string()]
        );
        assert!(is_marked(&db.conn(), "redirect_patterns").unwrap());
    }
}
