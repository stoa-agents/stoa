use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::util::now_secs;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerRecord {
    pub name: String,
    pub url: String,
    pub credential_ref: Option<String>,
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_test: Option<serde_json::Value>,
}

/// One registered InstaBox account (feature "instabox"): a named handle
/// for one InstaBox credential held server-side. The credential itself is
/// never stored here — only the `credential_ref` naming its file in the
/// secrets directory, exactly like `ServerRecord`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstaboxAccountRecord {
    pub name: String,
    pub api_base_url: String,
    pub credential_ref: Option<String>,
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

/// One registered Krino instance (feature "krino"): a named handle for
/// one Krino operator MCP credential held server-side. The credential
/// itself is never stored here — only the `credential_ref` naming its
/// file in the secrets directory. `allow_writes` defaults to false, so
/// the instance is read-only unless explicitly opted in.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KrinoInstanceRecord {
    pub name: String,
    pub base_url: String,
    pub credential_ref: String,
    pub enabled: bool,
    pub allow_writes: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

/// One revision of the shared coordination guidance (`general.guidance`).
/// The `guidance_revisions` table is append-only: the current text is the
/// row with the highest `version`, and every earlier row is the audit
/// history (who changed it, when). Version 1 is the compiled-in factory
/// default, seeded on first access.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuidanceRevision {
    pub version: i64,
    pub text: String,
    pub updated_by: String,
    pub updated_at: i64,
}

#[derive(Debug, Clone)]
pub struct OAuthClient {
    pub client_id: String,
    pub client_name: Option<String>,
    pub redirect_uris: Vec<String>,
    /// `none` for public clients, `client_secret_post` or `client_secret_basic`
    /// for confidential ones.
    pub token_endpoint_auth_method: String,
    /// SHA-256 hex of the client secret; `None` for public clients.
    pub secret_sha256: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PendingAuth {
    pub id: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub state: Option<String>,
    pub code_challenge: String,
    pub requested_scopes: Vec<String>,
    pub csrf: String,
    pub upstream_verifier: Option<String>,
    pub expires_at: i64,
}

#[derive(Debug, Clone)]
pub struct AuthCode {
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub subject: String,
    pub scopes: Vec<String>,
    pub expires_at: i64,
    /// Local account binding (None for upstream/static identities).
    pub local_account: Option<String>,
    pub local_token_version: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct RefreshToken {
    pub client_id: String,
    pub subject: String,
    pub scopes: Vec<String>,
    pub expires_at: i64,
    pub revoked: bool,
    pub local_account: Option<String>,
    pub local_token_version: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct LocalAccount {
    pub username: String,
    pub password_hash: String,
    pub token_version: i64,
    pub disabled: bool,
    pub expires_at: Option<i64>,
    pub allowed_scopes: Vec<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl LocalAccount {
    pub fn is_active(&self, now: i64) -> bool {
        !self.disabled && self.expires_at.is_none_or(|e| e > now)
    }
}

/// One forward-only schema step. Steps are idempotent. Append new steps at
/// the end; never edit or reorder a released one.
struct Migration {
    name: &'static str,
    apply: fn(&Connection) -> anyhow::Result<()>,
}

/// The schema as ordered steps; a database at version N has applied the
/// first N. `SCHEMA_VERSION`, the pending list in `stoa doctor` and the
/// generated reference all derive from this table. Version 1 is the
/// baseline. Tables owned by a module without a history of its own (openbot,
/// muse) are created when the module starts.
const MIGRATIONS: &[Migration] = &[
    Migration {
        name: "baseline schema",
        apply: |conn| conn.execute_batch(BASELINE_TABLES).map_err(Into::into),
    },
    Migration {
        name: "temporary subscriber registrations",
        apply: |conn| {
            conn.execute_batch(
                "ALTER TABLE knock_subscribers ADD COLUMN expires_at INTEGER;
                 ALTER TABLE knock_subscribers ADD COLUMN registration_id TEXT NOT NULL DEFAULT '';
                 UPDATE knock_subscribers SET registration_id=lower(hex(randomblob(16)));
                 CREATE INDEX knock_inbox_by_label ON knock_inbox(label);
                 CREATE INDEX knock_deliveries_by_label ON knock_deliveries(to_label);
                 CREATE INDEX knock_subscriber_expiry ON knock_subscribers(expires_at)
                   WHERE expires_at IS NOT NULL;",
            )?;
            Ok(())
        },
    },
    Migration {
        name: "subscriber delivery diagnostics",
        apply: |conn| {
            conn.execute_batch(
                "ALTER TABLE knock_subscribers ADD COLUMN last_delivery_outcome TEXT;
                 ALTER TABLE knock_subscribers ADD COLUMN last_delivery_at INTEGER;
                 CREATE INDEX knock_subscriptions_by_label_expiry
                    ON knock_events_subscriptions(label, expires_at);",
            )
            .map_err(Into::into)
        },
    },
];

/// The schema version this build reads and writes.
pub const SCHEMA_VERSION: i64 = MIGRATIONS.len() as i64;

/// How long a connection waits for a lock before it fails with SQLITE_BUSY.
pub const BUSY_TIMEOUT_MS: u64 = 5_000;

/// Open a database file with the settings every Stoa store shares: the busy
/// timeout, WAL journaling (stored in the file) and NORMAL synchronous.
/// `Db::open` and the module stores all open through here.
pub(crate) fn open_connection(path: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open(path)?;
    configure(&conn)?;
    Ok(conn)
}

fn configure(conn: &Connection) -> rusqlite::Result<()> {
    // The timeout comes first so the WAL switch itself waits instead of failing.
    conn.busy_timeout(std::time::Duration::from_millis(BUSY_TIMEOUT_MS))?;
    conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;")
}

/// (version, description) of every migration, in order.
pub fn migration_list() -> Vec<(i64, &'static str)> {
    MIGRATIONS
        .iter()
        .enumerate()
        .map(|(i, m)| (i as i64 + 1, m.name))
        .collect()
}

/// Where a database stands relative to this build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaStatus {
    /// Version recorded in the database (0: no schema has been applied yet).
    pub current: i64,
    /// Version this build requires.
    pub required: i64,
    /// Migrations that would run on the next start (empty when current or newer).
    pub pending: Vec<(i64, &'static str)>,
}

impl SchemaStatus {
    pub fn is_newer(&self) -> bool {
        self.current > self.required
    }
}

fn user_version(conn: &Connection) -> anyhow::Result<i64> {
    Ok(conn.query_row("PRAGMA user_version", [], |r| r.get(0))?)
}

/// Read-only look at the database file: `None` if it does not exist yet.
/// Never creates, locks for writing or changes anything.
pub fn schema_status(path: &Path) -> anyhow::Result<Option<SchemaStatus>> {
    if !path.exists() {
        return Ok(None);
    }
    let conn = Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(std::time::Duration::from_millis(BUSY_TIMEOUT_MS))?;
    let current = user_version(&conn)?;
    Ok(Some(SchemaStatus {
        current,
        required: SCHEMA_VERSION,
        pending: migration_list()
            .into_iter()
            .filter(|(v, _)| *v > current)
            .collect(),
    }))
}

/// Bring the database to `SCHEMA_VERSION`, one transaction per step, or
/// refuse if it was written by a newer build.
fn init_schema(conn: &mut Connection) -> anyhow::Result<()> {
    let refuse = |found: i64| {
        anyhow::anyhow!(
            "database schema version {found} is newer than this build supports ({SCHEMA_VERSION}); \
             run a newer stoa or restore a backup made by this version"
        )
    };
    let found = user_version(conn)?;
    if found > SCHEMA_VERSION {
        return Err(refuse(found));
    }
    conn.execute_batch("PRAGMA foreign_keys=ON;")?;
    for (i, m) in MIGRATIONS.iter().enumerate() {
        let version = i as i64 + 1;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        // Another process may have migrated while this one waited for the lock.
        let found = user_version(&tx)?;
        if found > SCHEMA_VERSION {
            return Err(refuse(found));
        }
        if found >= version {
            continue;
        }
        (m.apply)(&tx)?;
        tx.pragma_update(None, "user_version", version)?;
        tx.commit()?;
    }
    Ok(())
}

const BASELINE_TABLES: &str = "
         CREATE TABLE IF NOT EXISTS servers(
           name TEXT PRIMARY KEY, url TEXT NOT NULL, credential_ref TEXT,
           enabled INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL,
           updated_at INTEGER NOT NULL, last_test TEXT);
         CREATE TABLE IF NOT EXISTS guidance_revisions(
           version INTEGER PRIMARY KEY, text TEXT NOT NULL,
           updated_by TEXT NOT NULL, updated_at INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS oauth_clients(
           client_id TEXT PRIMARY KEY, client_name TEXT,
           redirect_uris TEXT NOT NULL, created_at INTEGER NOT NULL,
           token_endpoint_auth_method TEXT NOT NULL DEFAULT 'none',
           secret_sha256 TEXT);
         CREATE TABLE IF NOT EXISTS instabox_accounts(
           name TEXT PRIMARY KEY, api_base_url TEXT NOT NULL, credential_ref TEXT,
           enabled INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL,
           updated_at INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS krino_instances(
           name TEXT PRIMARY KEY, base_url TEXT NOT NULL, credential_ref TEXT NOT NULL,
           enabled INTEGER NOT NULL DEFAULT 1, allow_writes INTEGER NOT NULL DEFAULT 0,
           created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS pending_auth(
           id TEXT PRIMARY KEY, client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL,
           state TEXT, code_challenge TEXT NOT NULL, requested_scopes TEXT NOT NULL,
           csrf TEXT NOT NULL, upstream_verifier TEXT, expires_at INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS auth_codes(
           code_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL,
           code_challenge TEXT NOT NULL, subject TEXT NOT NULL, scopes TEXT NOT NULL,
           expires_at INTEGER NOT NULL, local_account TEXT, local_token_version INTEGER);
         CREATE TABLE IF NOT EXISTS refresh_tokens(
           token_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, subject TEXT NOT NULL,
           scopes TEXT NOT NULL, expires_at INTEGER NOT NULL,
           revoked INTEGER NOT NULL DEFAULT 0,
           local_account TEXT, local_token_version INTEGER);
         CREATE TABLE IF NOT EXISTS local_accounts(
           username TEXT PRIMARY KEY, password_hash TEXT NOT NULL,
           token_version INTEGER NOT NULL DEFAULT 1,
           disabled INTEGER NOT NULL DEFAULT 0, expires_at INTEGER,
           allowed_scopes TEXT NOT NULL, created_at INTEGER NOT NULL,
           updated_at INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS static_keys(
           name TEXT PRIMARY KEY, key_sha256 TEXT NOT NULL UNIQUE,
           scopes TEXT NOT NULL, approvals_answer INTEGER NOT NULL DEFAULT 0,
           disabled INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL,
           updated_at INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS machine_clients(
           client_id TEXT PRIMARY KEY, secret_sha256 TEXT NOT NULL,
           scopes TEXT NOT NULL, approvals_answer INTEGER NOT NULL DEFAULT 0,
           disabled INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL,
           updated_at INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS redirect_patterns(
           pattern TEXT PRIMARY KEY, disabled INTEGER NOT NULL DEFAULT 0,
           created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS callback_ranges(
           cidr TEXT PRIMARY KEY, disabled INTEGER NOT NULL DEFAULT 0,
           created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS settings(
           name TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS registry_seeded(
           kind TEXT PRIMARY KEY, seeded_at INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS registry_scope_audit(
           seq INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT NOT NULL,
           kind TEXT NOT NULL, id TEXT NOT NULL,
           old_scopes TEXT NOT NULL, new_scopes TEXT NOT NULL,
           at INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS knock_subscribers(
           label TEXT PRIMARY KEY, backend TEXT NOT NULL,
           owner_principal TEXT NOT NULL, endpoint_url TEXT,
           created_at INTEGER NOT NULL, owner_client_id TEXT,
           signing_secret TEXT, prev_signing_secret TEXT,
           prev_secret_expires_at INTEGER);
         CREATE TABLE IF NOT EXISTS knock_deliveries(
           correlation_id TEXT NOT NULL, to_label TEXT NOT NULL,
           sender TEXT NOT NULL, status TEXT NOT NULL, detail TEXT,
           created_at INTEGER NOT NULL,
           PRIMARY KEY(correlation_id, to_label));
         CREATE TABLE IF NOT EXISTS knock_inbox(
           event_id TEXT PRIMARY KEY, label TEXT NOT NULL,
           envelope TEXT NOT NULL, received_at INTEGER NOT NULL,
           read_at INTEGER);
         CREATE TABLE IF NOT EXISTS knock_events_subscriptions(
           id TEXT PRIMARY KEY, label TEXT NOT NULL,
           owner_principal TEXT NOT NULL, callback_url TEXT NOT NULL,
           credential_ref TEXT NOT NULL, prev_credential_ref TEXT,
           prev_secret_expires_at INTEGER, expires_at INTEGER,
           created_at INTEGER NOT NULL);";

/// Settings read back from a live connection (see `Db::connection_settings`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionSettings {
    pub journal_mode: String,
    pub busy_timeout_ms: i64,
}

pub struct Db {
    conn: Mutex<Connection>,
}

impl Db {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
        // A transient lock (WAL setup, a second opener) waits, not fails the start.
        let mut conn = open_connection(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        init_schema(&mut conn)?;
        Ok(Db {
            conn: Mutex::new(conn),
        })
    }

    /// Fails if this database cannot be written (read-only file or volume,
    /// no permission). Takes and releases the write lock; changes nothing.
    pub fn check_writable(&self) -> anyhow::Result<()> {
        self.conn().execute_batch("BEGIN IMMEDIATE; ROLLBACK;")?;
        Ok(())
    }

    pub fn open_memory() -> anyhow::Result<Self> {
        let mut conn = Connection::open_in_memory()?;
        configure(&conn)?;
        init_schema(&mut conn)?;
        Ok(Db {
            conn: Mutex::new(conn),
        })
    }

    /// Journal mode and busy timeout as the live connection reports them.
    pub fn connection_settings(&self) -> anyhow::Result<ConnectionSettings> {
        let conn = self.conn();
        Ok(ConnectionSettings {
            journal_mode: conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?,
            busy_timeout_ms: conn.query_row("PRAGMA busy_timeout", [], |r| r.get(0))?,
        })
    }

    /// Shared connection for modules (registry, knock, muse) that own
    /// their own tables in the same SQLite file.
    pub(crate) fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap()
    }

    // ---- servers ----
    pub fn list_servers(&self) -> anyhow::Result<Vec<ServerRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT name,url,credential_ref,enabled,created_at,updated_at,last_test FROM servers ORDER BY name",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ServerRecord {
                name: r.get(0)?,
                url: r.get(1)?,
                credential_ref: r.get(2)?,
                enabled: r.get::<_, i64>(3)? != 0,
                created_at: r.get(4)?,
                updated_at: r.get(5)?,
                last_test: r
                    .get::<_, Option<String>>(6)?
                    .and_then(|s| serde_json::from_str(&s).ok()),
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn get_server(&self, name: &str) -> anyhow::Result<Option<ServerRecord>> {
        Ok(self.list_servers()?.into_iter().find(|s| s.name == name))
    }

    pub fn upsert_server(
        &self,
        name: &str,
        url: &str,
        credential_ref: Option<&str>,
        enabled: bool,
        only_if_absent: bool,
    ) -> anyhow::Result<bool> {
        let now = now_secs();
        let conn = self.conn.lock().unwrap();
        let sql = if only_if_absent {
            "INSERT OR IGNORE INTO servers(name,url,credential_ref,enabled,created_at,updated_at)
             VALUES(?1,?2,?3,?4,?5,?5)"
        } else {
            "INSERT INTO servers(name,url,credential_ref,enabled,created_at,updated_at)
             VALUES(?1,?2,?3,?4,?5,?5)
             ON CONFLICT(name) DO UPDATE SET url=excluded.url,
               credential_ref=excluded.credential_ref, enabled=excluded.enabled,
               updated_at=excluded.updated_at"
        };
        let n = conn.execute(sql, params![name, url, credential_ref, enabled as i64, now])?;
        Ok(n > 0)
    }

    pub fn remove_server(&self, name: &str) -> anyhow::Result<bool> {
        let conn = self.conn.lock().unwrap();
        Ok(conn.execute("DELETE FROM servers WHERE name=?1", params![name])? > 0)
    }

    // ---- instabox accounts ----
    pub fn list_instabox_accounts(&self) -> anyhow::Result<Vec<InstaboxAccountRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT name,api_base_url,credential_ref,enabled,created_at,updated_at \
             FROM instabox_accounts ORDER BY name",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(InstaboxAccountRecord {
                name: r.get(0)?,
                api_base_url: r.get(1)?,
                credential_ref: r.get(2)?,
                enabled: r.get::<_, i64>(3)? != 0,
                created_at: r.get(4)?,
                updated_at: r.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn get_instabox_account(
        &self,
        name: &str,
    ) -> anyhow::Result<Option<InstaboxAccountRecord>> {
        Ok(self
            .list_instabox_accounts()?
            .into_iter()
            .find(|a| a.name == name))
    }

    pub fn upsert_instabox_account(
        &self,
        name: &str,
        api_base_url: &str,
        credential_ref: Option<&str>,
        enabled: bool,
        only_if_absent: bool,
    ) -> anyhow::Result<bool> {
        let now = now_secs();
        let conn = self.conn.lock().unwrap();
        let sql = if only_if_absent {
            "INSERT OR IGNORE INTO instabox_accounts(name,api_base_url,credential_ref,enabled,created_at,updated_at)
             VALUES(?1,?2,?3,?4,?5,?5)"
        } else {
            "INSERT INTO instabox_accounts(name,api_base_url,credential_ref,enabled,created_at,updated_at)
             VALUES(?1,?2,?3,?4,?5,?5)
             ON CONFLICT(name) DO UPDATE SET api_base_url=excluded.api_base_url,
               credential_ref=excluded.credential_ref, enabled=excluded.enabled,
               updated_at=excluded.updated_at"
        };
        let n = conn.execute(
            sql,
            params![name, api_base_url, credential_ref, enabled as i64, now],
        )?;
        Ok(n > 0)
    }

    pub fn remove_instabox_account(&self, name: &str) -> anyhow::Result<bool> {
        let conn = self.conn.lock().unwrap();
        Ok(conn.execute("DELETE FROM instabox_accounts WHERE name=?1", params![name])? > 0)
    }

    // ---- krino instances ----
    pub fn list_krino_instances(&self) -> anyhow::Result<Vec<KrinoInstanceRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT name,base_url,credential_ref,enabled,allow_writes,created_at,updated_at \
             FROM krino_instances ORDER BY name",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(KrinoInstanceRecord {
                name: r.get(0)?,
                base_url: r.get(1)?,
                credential_ref: r.get(2)?,
                enabled: r.get::<_, i64>(3)? != 0,
                allow_writes: r.get::<_, i64>(4)? != 0,
                created_at: r.get(5)?,
                updated_at: r.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn get_krino_instance(&self, name: &str) -> anyhow::Result<Option<KrinoInstanceRecord>> {
        Ok(self
            .list_krino_instances()?
            .into_iter()
            .find(|i| i.name == name))
    }

    pub fn upsert_krino_instance(
        &self,
        name: &str,
        base_url: &str,
        credential_ref: &str,
        enabled: bool,
        allow_writes: bool,
        only_if_absent: bool,
    ) -> anyhow::Result<bool> {
        let now = now_secs();
        let conn = self.conn.lock().unwrap();
        let sql = if only_if_absent {
            "INSERT OR IGNORE INTO krino_instances(name,base_url,credential_ref,enabled,allow_writes,created_at,updated_at)
             VALUES(?1,?2,?3,?4,?5,?6,?6)"
        } else {
            "INSERT INTO krino_instances(name,base_url,credential_ref,enabled,allow_writes,created_at,updated_at)
             VALUES(?1,?2,?3,?4,?5,?6,?6)
             ON CONFLICT(name) DO UPDATE SET base_url=excluded.base_url,
               credential_ref=excluded.credential_ref, enabled=excluded.enabled,
               allow_writes=excluded.allow_writes, updated_at=excluded.updated_at"
        };
        let n = conn.execute(
            sql,
            params![
                name,
                base_url,
                credential_ref,
                enabled as i64,
                allow_writes as i64,
                now
            ],
        )?;
        Ok(n > 0)
    }

    pub fn remove_krino_instance(&self, name: &str) -> anyhow::Result<bool> {
        let conn = self.conn.lock().unwrap();
        Ok(conn.execute("DELETE FROM krino_instances WHERE name=?1", params![name])? > 0)
    }

    pub fn set_last_test(&self, name: &str, result: &serde_json::Value) -> anyhow::Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE servers SET last_test=?2 WHERE name=?1",
            params![name, result.to_string()],
        )?;
        Ok(())
    }

    // ---- oauth clients ----
    pub fn insert_client(&self, c: &OAuthClient) -> anyhow::Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO oauth_clients(client_id,client_name,redirect_uris,created_at,token_endpoint_auth_method,secret_sha256) VALUES(?1,?2,?3,?4,?5,?6)",
            params![
                c.client_id,
                c.client_name,
                serde_json::to_string(&c.redirect_uris)?,
                now_secs(),
                c.token_endpoint_auth_method,
                c.secret_sha256
            ],
        )?;
        Ok(())
    }
    /// Inserts a dynamically registered client unless `max_clients` are
    /// already stored. The count and the insert share one lock, so concurrent
    /// registrations cannot overshoot the cap. Returns `false` at the cap.
    pub fn insert_client_capped(&self, c: &OAuthClient, max_clients: u32) -> anyhow::Result<bool> {
        let conn = self.conn.lock().unwrap();
        let stored: i64 = conn.query_row("SELECT COUNT(*) FROM oauth_clients", [], |r| r.get(0))?;
        if stored >= i64::from(max_clients) {
            return Ok(false);
        }
        conn.execute(
            "INSERT INTO oauth_clients(client_id,client_name,redirect_uris,created_at,token_endpoint_auth_method,secret_sha256) VALUES(?1,?2,?3,?4,?5,?6)",
            params![
                c.client_id,
                c.client_name,
                serde_json::to_string(&c.redirect_uris)?,
                now_secs(),
                c.token_endpoint_auth_method,
                c.secret_sha256
            ],
        )?;
        Ok(true)
    }
    pub fn get_client(&self, client_id: &str) -> anyhow::Result<Option<OAuthClient>> {
        let conn = self.conn.lock().unwrap();
        let row = conn
            .query_row(
                "SELECT client_id,client_name,redirect_uris,token_endpoint_auth_method,secret_sha256 FROM oauth_clients WHERE client_id=?1",
                params![client_id],
                |r| {
                    Ok(OAuthClient {
                        client_id: r.get(0)?,
                        client_name: r.get(1)?,
                        redirect_uris: serde_json::from_str(&r.get::<_, String>(2)?)
                            .unwrap_or_default(),
                        token_endpoint_auth_method: r.get(3)?,
                        secret_sha256: r.get(4)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    // ---- pending auth ----
    pub fn insert_pending(&self, p: &PendingAuth) -> anyhow::Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO pending_auth(id,client_id,redirect_uri,state,code_challenge,requested_scopes,csrf,upstream_verifier,expires_at)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![
                p.id, p.client_id, p.redirect_uri, p.state, p.code_challenge,
                serde_json::to_string(&p.requested_scopes)?, p.csrf, p.upstream_verifier,
                p.expires_at
            ],
        )?;
        Ok(())
    }
    pub fn get_pending(&self, id: &str) -> anyhow::Result<Option<PendingAuth>> {
        let conn = self.conn.lock().unwrap();
        let row = conn
            .query_row(
                "SELECT id,client_id,redirect_uri,state,code_challenge,requested_scopes,csrf,upstream_verifier,expires_at FROM pending_auth WHERE id=?1",
                params![id],
                |r| {
                    Ok(PendingAuth {
                        id: r.get(0)?,
                        client_id: r.get(1)?,
                        redirect_uri: r.get(2)?,
                        state: r.get(3)?,
                        code_challenge: r.get(4)?,
                        requested_scopes: serde_json::from_str(&r.get::<_, String>(5)?)
                            .unwrap_or_default(),
                        csrf: r.get(6)?,
                        upstream_verifier: r.get(7)?,
                        expires_at: r.get(8)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }
    pub fn set_pending_verifier(&self, id: &str, verifier: &str) -> anyhow::Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE pending_auth SET upstream_verifier=?2 WHERE id=?1",
            params![id, verifier],
        )?;
        Ok(())
    }
    pub fn delete_pending(&self, id: &str) -> anyhow::Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM pending_auth WHERE id=?1", params![id])?;
        Ok(())
    }

    // ---- auth codes / refresh ----
    pub fn insert_code(&self, code_hash: &str, c: &AuthCode) -> anyhow::Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO auth_codes(code_hash,client_id,redirect_uri,code_challenge,subject,scopes,expires_at,local_account,local_token_version)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![
                code_hash,
                c.client_id,
                c.redirect_uri,
                c.code_challenge,
                c.subject,
                serde_json::to_string(&c.scopes)?,
                c.expires_at,
                c.local_account,
                c.local_token_version
            ],
        )?;
        Ok(())
    }
    /// Atomically consume a code (single use).
    pub fn take_code(&self, code_hash: &str) -> anyhow::Result<Option<AuthCode>> {
        let conn = self.conn.lock().unwrap();
        let row = conn
            .query_row(
                "SELECT client_id,redirect_uri,code_challenge,subject,scopes,expires_at,local_account,local_token_version FROM auth_codes WHERE code_hash=?1",
                params![code_hash],
                |r| {
                    Ok(AuthCode {
                        client_id: r.get(0)?,
                        redirect_uri: r.get(1)?,
                        code_challenge: r.get(2)?,
                        subject: r.get(3)?,
                        scopes: serde_json::from_str(&r.get::<_, String>(4)?).unwrap_or_default(),
                        expires_at: r.get(5)?,
                        local_account: r.get(6)?,
                        local_token_version: r.get(7)?,
                    })
                },
            )
            .optional()?;
        if row.is_some() {
            conn.execute(
                "DELETE FROM auth_codes WHERE code_hash=?1",
                params![code_hash],
            )?;
        }
        Ok(row)
    }
    pub fn insert_refresh(&self, token_hash: &str, t: &RefreshToken) -> anyhow::Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO refresh_tokens(token_hash,client_id,subject,scopes,expires_at,revoked,local_account,local_token_version)
             VALUES(?1,?2,?3,?4,?5,0,?6,?7)",
            params![
                token_hash,
                t.client_id,
                t.subject,
                serde_json::to_string(&t.scopes)?,
                t.expires_at,
                t.local_account,
                t.local_token_version
            ],
        )?;
        Ok(())
    }
    pub fn get_refresh(&self, token_hash: &str) -> anyhow::Result<Option<RefreshToken>> {
        let conn = self.conn.lock().unwrap();
        let row = conn
            .query_row(
                "SELECT client_id,subject,scopes,expires_at,revoked,local_account,local_token_version FROM refresh_tokens WHERE token_hash=?1",
                params![token_hash],
                |r| {
                    Ok(RefreshToken {
                        client_id: r.get(0)?,
                        subject: r.get(1)?,
                        scopes: serde_json::from_str(&r.get::<_, String>(2)?).unwrap_or_default(),
                        expires_at: r.get(3)?,
                        revoked: r.get::<_, i64>(4)? != 0,
                        local_account: r.get(5)?,
                        local_token_version: r.get(6)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }
    pub fn revoke_refresh(&self, token_hash: &str) -> anyhow::Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE refresh_tokens SET revoked=1 WHERE token_hash=?1",
            params![token_hash],
        )?;
        Ok(())
    }

    // ---- local accounts ----
    pub fn insert_local_account(
        &self,
        username: &str,
        password_hash: &str,
        allowed_scopes: &[String],
        expires_at: Option<i64>,
    ) -> anyhow::Result<bool> {
        let now = now_secs();
        let conn = self.conn.lock().unwrap();
        let n = conn.execute(
            "INSERT OR IGNORE INTO local_accounts(username,password_hash,token_version,disabled,expires_at,allowed_scopes,created_at,updated_at)
             VALUES(?1,?2,1,0,?3,?4,?5,?5)",
            params![
                username,
                password_hash,
                expires_at,
                serde_json::to_string(allowed_scopes)?,
                now
            ],
        )?;
        Ok(n > 0)
    }

    pub fn get_local_account(&self, username: &str) -> anyhow::Result<Option<LocalAccount>> {
        let conn = self.conn.lock().unwrap();
        let row = conn
            .query_row(
                "SELECT username,password_hash,token_version,disabled,expires_at,allowed_scopes,created_at,updated_at FROM local_accounts WHERE username=?1",
                params![username],
                |r| {
                    Ok(LocalAccount {
                        username: r.get(0)?,
                        password_hash: r.get(1)?,
                        token_version: r.get(2)?,
                        disabled: r.get::<_, i64>(3)? != 0,
                        expires_at: r.get(4)?,
                        allowed_scopes: serde_json::from_str(&r.get::<_, String>(5)?)
                            .unwrap_or_default(),
                        created_at: r.get(6)?,
                        updated_at: r.get(7)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn list_local_accounts(&self) -> anyhow::Result<Vec<LocalAccount>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT username,password_hash,token_version,disabled,expires_at,allowed_scopes,created_at,updated_at FROM local_accounts ORDER BY username",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(LocalAccount {
                username: r.get(0)?,
                password_hash: r.get(1)?,
                token_version: r.get(2)?,
                disabled: r.get::<_, i64>(3)? != 0,
                expires_at: r.get(4)?,
                allowed_scopes: serde_json::from_str(&r.get::<_, String>(5)?).unwrap_or_default(),
                created_at: r.get(6)?,
                updated_at: r.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Check that a local account exists, is active, and still has the
    /// token version bound into a token/code/refresh record.
    pub fn local_binding_valid(&self, username: &str, version: i64) -> anyhow::Result<bool> {
        Ok(self
            .get_local_account(username)?
            .is_some_and(|a| a.is_active(now_secs()) && a.token_version == version))
    }

    fn revoke_local_grants_tx(
        tx: &rusqlite::Transaction<'_>,
        username: &str,
    ) -> anyhow::Result<()> {
        tx.execute(
            "UPDATE refresh_tokens SET revoked=1 WHERE local_account=?1",
            params![username],
        )?;
        tx.execute(
            "DELETE FROM auth_codes WHERE local_account=?1",
            params![username],
        )?;
        Ok(())
    }

    pub fn set_local_password(&self, username: &str, password_hash: &str) -> anyhow::Result<bool> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let now = now_secs();
        let n = tx.execute(
            "UPDATE local_accounts SET password_hash=?2, token_version=token_version+1, updated_at=?3 WHERE username=?1",
            params![username, password_hash, now],
        )?;
        if n > 0 {
            Self::revoke_local_grants_tx(&tx, username)?;
        }
        tx.commit()?;
        Ok(n > 0)
    }

    pub fn set_local_disabled(&self, username: &str, disabled: bool) -> anyhow::Result<bool> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let now = now_secs();
        let bump = i64::from(disabled);
        let n = tx.execute(
            "UPDATE local_accounts SET disabled=?2, token_version=token_version+?3, updated_at=?4 WHERE username=?1",
            params![username, disabled as i64, bump, now],
        )?;
        if n > 0 && disabled {
            Self::revoke_local_grants_tx(&tx, username)?;
        }
        tx.commit()?;
        Ok(n > 0)
    }

    pub fn set_local_expiry(
        &self,
        username: &str,
        expires_at: Option<i64>,
    ) -> anyhow::Result<bool> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let now = now_secs();
        let n = tx.execute(
            "UPDATE local_accounts SET expires_at=?2, token_version=token_version+1, updated_at=?3 WHERE username=?1",
            params![username, expires_at, now],
        )?;
        if n > 0 {
            Self::revoke_local_grants_tx(&tx, username)?;
        }
        tx.commit()?;
        Ok(n > 0)
    }

    pub fn bump_local_token_version(&self, username: &str) -> anyhow::Result<bool> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let now = now_secs();
        let n = tx.execute(
            "UPDATE local_accounts SET token_version=token_version+1, updated_at=?2 WHERE username=?1",
            params![username, now],
        )?;
        if n > 0 {
            Self::revoke_local_grants_tx(&tx, username)?;
        }
        tx.commit()?;
        Ok(n > 0)
    }
    // ---- guidance (general.guidance state) ----
    /// The current guidance revision, seeding the table with the
    /// compiled-in factory default (`seed`, recorded as version 1 by
    /// "system:seed") when no revision exists yet.
    pub fn current_guidance(&self, seed: &str) -> anyhow::Result<GuidanceRevision> {
        let conn = self.conn.lock().unwrap();
        Self::guidance_inner(&conn, seed)
    }

    /// Append a new guidance revision and return it. The seed is stored
    /// first when the table is still empty, so the history always shows
    /// the factory default an update replaced. No content rules are
    /// enforced here by design: the update discipline is a
    /// norm in the guidance text itself; this layer only stores.
    pub fn update_guidance(
        &self,
        seed: &str,
        text: &str,
        updated_by: &str,
    ) -> anyhow::Result<GuidanceRevision> {
        let conn = self.conn.lock().unwrap();
        Self::guidance_inner(&conn, seed)?;
        Self::append_guidance(&conn, text, updated_by)
    }

    /// Read the current guidance, pass it to `edit`, and append the result
    /// as a new revision, all under one lock so concurrent edits cannot
    /// overwrite each other. `edit` returns the replacement text, or a
    /// message that rejects the edit; a rejection stores nothing and comes
    /// back as the inner `Err`.
    pub fn edit_guidance(
        &self,
        seed: &str,
        updated_by: &str,
        edit: impl FnOnce(&str) -> Result<String, String>,
    ) -> anyhow::Result<Result<GuidanceRevision, String>> {
        let conn = self.conn.lock().unwrap();
        let current = Self::guidance_inner(&conn, seed)?;
        match edit(&current.text) {
            Ok(text) => Ok(Ok(Self::append_guidance(&conn, &text, updated_by)?)),
            Err(message) => Ok(Err(message)),
        }
    }

    fn append_guidance(
        conn: &Connection,
        text: &str,
        updated_by: &str,
    ) -> anyhow::Result<GuidanceRevision> {
        let next: i64 = conn.query_row(
            "SELECT COALESCE(MAX(version),0)+1 FROM guidance_revisions",
            [],
            |r| r.get(0),
        )?;
        let now = now_secs();
        conn.execute(
            "INSERT INTO guidance_revisions(version,text,updated_by,updated_at) VALUES(?1,?2,?3,?4)",
            params![next, text, updated_by, now],
        )?;
        Ok(GuidanceRevision {
            version: next,
            text: text.to_string(),
            updated_by: updated_by.to_string(),
            updated_at: now,
        })
    }

    /// Every guidance revision, oldest first (the audit history).
    pub fn guidance_history(&self) -> anyhow::Result<Vec<GuidanceRevision>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT version,text,updated_by,updated_at FROM guidance_revisions ORDER BY version",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(GuidanceRevision {
                version: r.get(0)?,
                text: r.get(1)?,
                updated_by: r.get(2)?,
                updated_at: r.get(3)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// One guidance revision by its version, or `None` when no such
    /// revision exists.
    pub fn guidance_revision(&self, version: i64) -> anyhow::Result<Option<GuidanceRevision>> {
        let conn = self.conn.lock().unwrap();
        let row = conn
            .query_row(
                "SELECT version,text,updated_by,updated_at FROM guidance_revisions WHERE version=?1",
                params![version],
                |r| {
                    Ok(GuidanceRevision {
                        version: r.get(0)?,
                        text: r.get(1)?,
                        updated_by: r.get(2)?,
                        updated_at: r.get(3)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    fn guidance_inner(conn: &Connection, seed: &str) -> anyhow::Result<GuidanceRevision> {
        let row = conn
            .query_row(
                "SELECT version,text,updated_by,updated_at FROM guidance_revisions \
                 ORDER BY version DESC LIMIT 1",
                [],
                |r| {
                    Ok(GuidanceRevision {
                        version: r.get(0)?,
                        text: r.get(1)?,
                        updated_by: r.get(2)?,
                        updated_at: r.get(3)?,
                    })
                },
            )
            .optional()?;
        if let Some(rev) = row {
            return Ok(rev);
        }
        let now = now_secs();
        conn.execute(
            "INSERT INTO guidance_revisions(version,text,updated_by,updated_at) VALUES(1,?1,'system:seed',?2)",
            params![seed, now],
        )?;
        Ok(GuidanceRevision {
            version: 1,
            text: seed.to_string(),
            updated_by: "system:seed".to_string(),
            updated_at: now,
        })
    }

    pub fn prune_expired(&self) -> anyhow::Result<()> {
        let now = now_secs();
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM pending_auth WHERE expires_at<?1", params![now])?;
        conn.execute("DELETE FROM auth_codes WHERE expires_at<?1", params![now])?;
        conn.execute(
            "DELETE FROM refresh_tokens WHERE expires_at<?1",
            params![now],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: &str = "factory default guidance";

    #[test]
    fn baseline_labels_remain_permanent_and_receive_distinct_registration_ids() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(BASELINE_TABLES).unwrap();
        conn.execute_batch(
            "PRAGMA user_version=1;
             INSERT INTO knock_subscribers(label,backend,owner_principal,created_at)
             VALUES('first','inbox','owner',1),('second','mcp-events','owner',2);",
        )
        .unwrap();
        init_schema(&mut conn).unwrap();
        let read = |c: &Connection| {
            c.prepare("SELECT registration_id FROM knock_subscribers WHERE expires_at IS NULL ORDER BY label")
                .unwrap().query_map([], |r| r.get::<_,String>(0)).unwrap()
                .collect::<rusqlite::Result<Vec<_>>>().unwrap()
        };
        let ids = read(&conn);
        assert_eq!(ids.len(), 2);
        assert!(ids.iter().all(|id| !id.is_empty()));
        assert_ne!(ids[0], ids[1]);
        init_schema(&mut conn).unwrap();
        assert_eq!(read(&conn), ids);
    }

    #[test]
    fn guidance_seeds_on_fresh_db() {
        let db = Db::open_memory().unwrap();
        let rev = db.current_guidance(SEED).unwrap();
        assert_eq!(rev.version, 1);
        assert_eq!(rev.text, SEED);
        assert_eq!(rev.updated_by, "system:seed");
        // A second read returns the stored row, not a re-seed.
        let again = db.current_guidance("some other seed").unwrap();
        assert_eq!(again.version, 1);
        assert_eq!(again.text, SEED);
    }

    fn scratch_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("stoa-db-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn reopening_with_a_new_seed_preserves_initial_and_edited_guidance() {
        let dir = scratch_dir("guidance-upgrade");
        let path = dir.join("stoa.sqlite");
        let previous = "Original guidance\n\nIdentity\n- Previous rules.";
        let seed = crate::tools::GUIDANCE_TEXT;
        {
            let db = Db::open(&path).unwrap();
            db.current_guidance(previous).unwrap();
        }
        {
            let db = Db::open(&path).unwrap();
            let initial = db.current_guidance(seed).unwrap();
            assert_eq!(initial.version, 1);
            assert_eq!(initial.updated_by, "system:seed");
            assert_eq!(initial.text, previous);
            db.update_guidance(seed, "Local rules", "operator").unwrap();
        }
        {
            let db = Db::open(&path).unwrap();
            let current = db.current_guidance(seed).unwrap();
            assert_eq!(current.version, 2);
            assert_eq!(current.updated_by, "operator");
            assert_eq!(current.text, "Local rules");
            let history = db.guidance_history().unwrap();
            assert_eq!(history.len(), 2);
            assert_eq!(history[0].text, previous);
            assert_eq!(history[1].text, current.text);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn fresh_database_opens_in_wal_with_busy_timeout() {
        let dir = scratch_dir("settings");
        let path = dir.join("stoa.sqlite");
        let db = Db::open(&path).unwrap();
        let settings = db.connection_settings().unwrap();
        assert_eq!(settings.journal_mode, "wal");
        assert_eq!(settings.busy_timeout_ms, BUSY_TIMEOUT_MS as i64);
        let synchronous: i64 = db
            .conn()
            .query_row("PRAGMA synchronous", [], |r| r.get(0))
            .unwrap();
        assert_eq!(synchronous, 1, "synchronous=NORMAL");
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "openbot")]
    #[test]
    fn module_store_database_is_wal() {
        let dir = scratch_dir("module");
        let path = dir.join("receipts.sqlite");
        let store = crate::openbot::OpenBotStore::open(&path).unwrap();
        drop(store);
        // Journal mode is stored in the file, so a fresh connection sees it.
        let conn = Connection::open(&path).unwrap();
        let mode: String = conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn guidance_update_appends_and_history_records_revisions() {
        let db = Db::open_memory().unwrap();
        // An update on a fresh DB stores the seed first, so the history
        // shows what the update replaced.
        let rev = db.update_guidance(SEED, "house rules v2", "alice").unwrap();
        assert_eq!(rev.version, 2);
        assert_eq!(rev.text, "house rules v2");
        assert_eq!(rev.updated_by, "alice");

        let rev = db.update_guidance(SEED, "house rules v3", "bob").unwrap();
        assert_eq!(rev.version, 3);

        let current = db.current_guidance(SEED).unwrap();
        assert_eq!(current.version, 3);
        assert_eq!(current.text, "house rules v3");
        assert_eq!(current.updated_by, "bob");

        let history = db.guidance_history().unwrap();
        assert_eq!(history.len(), 3);
        assert_eq!(history[0].version, 1);
        assert_eq!(history[0].text, SEED);
        assert_eq!(history[0].updated_by, "system:seed");
        assert_eq!(history[1].version, 2);
        assert_eq!(history[1].updated_by, "alice");
        assert_eq!(history[2].version, 3);
        assert_eq!(history[2].updated_by, "bob");
        assert!(history.iter().all(|r| r.updated_at > 0));
    }

    #[test]
    fn guidance_edit_appends_the_result_and_a_rejection_stores_nothing() {
        let db = Db::open_memory().unwrap();
        let rev = db
            .edit_guidance(SEED, "bob", |current| Ok(format!("{current} + edit")))
            .unwrap()
            .unwrap();
        assert_eq!(rev.version, 2);
        assert_eq!(rev.text, format!("{SEED} + edit"));

        let rejected = db
            .edit_guidance(SEED, "bob", |_| Err("nope".to_string()))
            .unwrap();
        assert_eq!(rejected.unwrap_err(), "nope");
        assert_eq!(db.current_guidance(SEED).unwrap().version, 2);
        assert_eq!(db.guidance_history().unwrap().len(), 2);
    }

    #[test]
    fn guidance_revision_fetches_one_version_or_none() {
        let db = Db::open_memory().unwrap();
        db.update_guidance(SEED, "house rules v2", "alice").unwrap();
        db.update_guidance(SEED, "house rules v3", "bob").unwrap();

        // An earlier revision comes back with its own text and writer,
        // not the current one.
        let early = db.guidance_revision(2).unwrap().expect("version 2 exists");
        assert_eq!(early.text, "house rules v2");
        assert_eq!(early.updated_by, "alice");
        // The seed is version 1 and stays retrievable.
        let seed = db.guidance_revision(1).unwrap().expect("version 1 exists");
        assert_eq!(seed.text, SEED);
        // A version that was never written is absent, not an error.
        assert!(db.guidance_revision(4).unwrap().is_none());
        assert!(db.guidance_revision(0).unwrap().is_none());
    }
}
