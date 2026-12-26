//! Registration is database state: keys, machine clients and redirect
//! patterns are managed through the `admin.*` tools and take effect
//! immediately; env/files only seed an empty database once.
mod common;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use stoa::config::Config;
use stoa::{AppState, build_router};

const ROOT: &str = "root-key-0123456789abcdef"; // stoa.admin only
const AGENT: &str = "agent-key-0123456789abcdef"; // opencode.use
const MODULES: &str = "modules-key-0123456789abcd"; // every admin scope except stoa.admin

fn sha256_hex(s: &str) -> String {
    Sha256::digest(s.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn fresh_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("stoa-registry-{}", common::rand_suffix()));
    std::fs::create_dir_all(dir.join("data")).unwrap();
    std::fs::create_dir_all(dir.join("secrets")).unwrap();
    dir
}

fn write_seed_files(dir: &Path) {
    let keys = json!([
        {"name": "root", "key_sha256": sha256_hex(ROOT), "scopes": ["stoa.admin"]},
        {"name": "agent", "key_sha256": sha256_hex(AGENT), "scopes": ["opencode.use"]},
        {"name": "modules", "key_sha256": sha256_hex(MODULES),
         "scopes": ["opencode.admin", "knock.admin", "openbot.admin", "instabox.admin", "krino.admin"]},
    ]);
    std::fs::write(dir.join("secrets/static-keys.json"), keys.to_string()).unwrap();
    let machines = json!([
        {"client_id": "seeded-machine", "secret_sha256": sha256_hex("seeded-secret"), "scopes": ["opencode.use"]},
    ]);
    std::fs::write(
        dir.join("secrets/machine-clients.json"),
        machines.to_string(),
    )
    .unwrap();
}

fn config(dir: &Path) -> Config {
    Config {
        data_dir: dir.join("data"),
        secrets_dir: Some(dir.join("secrets")),
        auth_disabled: false,
        // Enables the OAuth facade so /register is served; no upstream call
        // is made by registration.
        upstream_issuer: Some("https://idp.example".into()),
        static_keys_file: Some(dir.join("secrets/static-keys.json")),
        machine_clients_file: Some(dir.join("secrets/machine-clients.json")),
        ..Config::default()
    }
}

struct Server {
    base: String,
    client: reqwest::Client,
}

async fn start(config: Config) -> Server {
    let state = AppState::new(config).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_router(state);
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    Server {
        base: format!("http://{addr}"),
        client: reqwest::Client::new(),
    }
}

async fn spawn() -> (Server, PathBuf) {
    let dir = fresh_dir();
    write_seed_files(&dir);
    (start(config(&dir)).await, dir)
}

impl Server {
    async fn rpc(&self, key: &str, method: &str, params: Value) -> (u16, Value) {
        let resp = self
            .client
            .post(format!("{}/mcp", self.base))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .header("authorization", format!("Bearer {key}"))
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
            .send()
            .await
            .unwrap();
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap();
        (
            status,
            serde_json::from_str(&text).unwrap_or(json!({"raw": text})),
        )
    }
    async fn tool(&self, key: &str, name: &str, args: Value) -> (u16, Value) {
        self.rpc(key, "tools/call", json!({"name": name, "arguments": args}))
            .await
    }
    /// Call an admin tool as ROOT and return its structured result.
    async fn admin(&self, name: &str, args: Value) -> Value {
        let (status, v) = self.tool(ROOT, name, args).await;
        assert_eq!(status, 200, "{name}: {v}");
        v.pointer("/result/structuredContent")
            .cloned()
            .unwrap_or_else(|| panic!("{name} failed: {v}"))
    }
    async fn names(&self, key: &str) -> Vec<String> {
        let (status, v) = self.rpc(key, "tools/list", json!({})).await;
        assert_eq!(status, 200, "{v}");
        v.pointer("/result/tools")
            .and_then(|t| t.as_array())
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str().map(String::from))
            .collect()
    }
    async fn status_with(&self, key: &str) -> u16 {
        self.rpc(key, "tools/list", json!({})).await.0
    }
    async fn token(&self, id: &str, secret: &str) -> (u16, Value) {
        let resp = self
            .client
            .post(format!("{}/token", self.base))
            .form(&[
                ("grant_type", "client_credentials"),
                ("client_id", id),
                ("client_secret", secret),
            ])
            .send()
            .await
            .unwrap();
        let status = resp.status().as_u16();
        (status, resp.json().await.unwrap_or(Value::Null))
    }
    async fn register(&self, uri: &str) -> u16 {
        self.client
            .post(format!("{}/register", self.base))
            .json(&json!({"redirect_uris": [uri]}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    }
}

#[tokio::test]
async fn created_key_authenticates_without_restart_and_dies_immediately() {
    let (s, dir) = spawn().await;
    let created = s
        .admin(
            "admin.create_static_key",
            json!({"name": "new-agent", "scopes": ["opencode.use"]}),
        )
        .await;
    let key = created["key"].as_str().unwrap().to_string();
    assert_eq!(s.status_with(&key).await, 200, "usable with no restart");

    // Only the hash is stored: inspect the table and the raw database files.
    let conn = rusqlite::Connection::open(dir.join("data/stoa.sqlite")).unwrap();
    let stored: String = conn
        .query_row(
            "SELECT key_sha256 FROM static_keys WHERE name='new-agent'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(stored, sha256_hex(&key));
    for name in ["stoa.sqlite", "stoa.sqlite-wal"] {
        if let Ok(bytes) = std::fs::read(dir.join("data").join(name)) {
            assert!(
                !bytes.windows(key.len()).any(|w| w == key.as_bytes()),
                "raw key found in {name}"
            );
        }
    }

    // Listing never returns key material (nor its hash).
    let listed = s.admin("admin.list", json!({"kind": "static_key"})).await;
    let text = listed.to_string();
    assert!(text.contains("new-agent") && text.contains("root"));
    assert!(!text.contains(&key) && !text.contains(&stored));

    s.admin(
        "admin.set_disabled",
        json!({"kind": "static_key", "id": "new-agent", "disabled": true}),
    )
    .await;
    assert_eq!(s.status_with(&key).await, 401, "disabled key rejected");
    s.admin(
        "admin.set_disabled",
        json!({"kind": "static_key", "id": "new-agent", "disabled": false}),
    )
    .await;
    assert_eq!(s.status_with(&key).await, 200, "re-enabled");
    s.admin(
        "admin.delete",
        json!({"kind": "static_key", "id": "new-agent"}),
    )
    .await;
    assert_eq!(s.status_with(&key).await, 401, "deleted key rejected");
}

#[tokio::test]
async fn machine_client_from_database() {
    let (s, dir) = spawn().await;
    // Seeded from the legacy file on the fresh database.
    assert_eq!(s.token("seeded-machine", "seeded-secret").await.0, 200);
    let created = s
        .admin("admin.create_machine_client", json!({"name": "ci-bot"}))
        .await;
    let secret = created["client_secret"].as_str().unwrap().to_string();
    let (status, body) = s.token("ci-bot", &secret).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["scope"], "opencode.use");
    let access = body["access_token"].as_str().unwrap();
    assert_eq!(s.status_with(access).await, 200);
    assert_eq!(s.token("ci-bot", "wrong").await.0, 401);

    let conn = rusqlite::Connection::open(dir.join("data/stoa.sqlite")).unwrap();
    let stored: String = conn
        .query_row(
            "SELECT secret_sha256 FROM machine_clients WHERE client_id='ci-bot'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(stored, sha256_hex(&secret));

    s.admin(
        "admin.set_disabled",
        json!({"kind": "machine_client", "id": "ci-bot", "disabled": true}),
    )
    .await;
    assert_eq!(s.token("ci-bot", &secret).await.0, 401);
    s.admin(
        "admin.set_disabled",
        json!({"kind": "machine_client", "id": "ci-bot", "disabled": false}),
    )
    .await;
    assert_eq!(s.token("ci-bot", &secret).await.0, 200);
    s.admin(
        "admin.delete",
        json!({"kind": "machine_client", "id": "ci-bot"}),
    )
    .await;
    assert_eq!(s.token("ci-bot", &secret).await.0, 401);
}

#[tokio::test]
async fn redirect_patterns_are_database_state() {
    let (s, _dir) = spawn().await;
    // Defaults were seeded.
    assert_eq!(
        s.register("https://chatgpt.com/connector/oauth/abc").await,
        201
    );
    let uri = "https://newclient.example/oauth/callback";
    assert_eq!(s.register(uri).await, 400);
    s.admin("admin.add_redirect_pattern", json!({"pattern": uri}))
        .await;
    assert_eq!(s.register(uri).await, 201, "effective with no restart");
    s.admin(
        "admin.set_disabled",
        json!({"kind": "redirect_pattern", "id": uri, "disabled": true}),
    )
    .await;
    assert_eq!(s.register(uri).await, 400);
    s.admin(
        "admin.set_disabled",
        json!({"kind": "redirect_pattern", "id": uri, "disabled": false}),
    )
    .await;
    assert_eq!(s.register(uri).await, 201);
    s.admin(
        "admin.delete",
        json!({"kind": "redirect_pattern", "id": uri}),
    )
    .await;
    assert_eq!(s.register(uri).await, 400, "removed pattern refused");
    // Defaults are ordinary rows and can be removed too.
    s.admin(
        "admin.delete",
        json!({"kind": "redirect_pattern", "id": "https://chatgpt.com/connector/oauth/*"}),
    )
    .await;
    assert_eq!(
        s.register("https://chatgpt.com/connector/oauth/abc").await,
        400
    );
}

#[tokio::test]
async fn callback_ranges_seed_once_and_refuse_the_floor() {
    let dir = fresh_dir();
    write_seed_files(&dir);
    let mut cfg = config(&dir);
    cfg.allowed_callback_ranges = vec![
        "10.20.0.0/16".into(),
        "169.254.0.0/16".into(), // floor: skipped with a warning
        "not-a-cidr".into(),
    ];
    let s = start(cfg).await;
    let listed = s
        .admin("admin.list", json!({"kind": "callback_range"}))
        .await;
    let ids: Vec<&str> = listed["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["10.20.0.0/16"]);

    for bad in [
        "169.254.169.254/32",
        "0.0.0.0/0",
        "fe80::/10",
        "10.0.0.1/8",
        "x",
    ] {
        let (_, v) = s
            .tool(ROOT, "admin.add_callback_range", json!({"cidr": bad}))
            .await;
        assert!(v.get("error").is_some(), "{bad}: {v}");
    }
    s.admin(
        "admin.add_callback_range",
        json!({"cidr": "192.168.0.0/16"}),
    )
    .await;
    s.admin(
        "admin.delete",
        json!({"kind": "callback_range", "id": "10.20.0.0/16"}),
    )
    .await;

    // A restart with the same env does not re-seed what an admin removed.
    let mut cfg = config(&dir);
    cfg.allowed_callback_ranges = vec!["10.20.0.0/16".into()];
    let s2 = start(cfg).await;
    let listed = s2
        .admin("admin.list", json!({"kind": "callback_range"}))
        .await;
    let ids: Vec<&str> = listed["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["192.168.0.0/16"]);
}

#[tokio::test]
async fn openbot_endpoints_are_settings_seeded_once_and_admin_managed() {
    let dir = fresh_dir();
    write_seed_files(&dir);
    let mut cfg = config(&dir);
    cfg.openbot_api_url = Some("https://api.example.test/".into());
    cfg.openbot_signal_url = Some("http://not-wss.example.test".into()); // invalid: skipped
    let s = start(cfg).await;
    let listed = s.admin("admin.list_settings", json!({})).await;
    assert_eq!(
        listed["items"],
        json!([{"name": "openbot_api_url", "value": "https://api.example.test"}])
    );
    let with_userinfo = ["https://user", ":secret", "@api.example.test"].concat();
    for (name, bad) in [
        ("openbot_signal_url", "https://signal.example.test"),
        ("openbot_api_url", with_userinfo.as_str()),
        ("openbot_api_url", "https://api.example.test/path"),
        ("other", "https://x.example.test"),
    ] {
        let (_, v) = s
            .tool(
                ROOT,
                "admin.set_setting",
                json!({"name": name, "value": bad}),
            )
            .await;
        assert!(v.get("error").is_some(), "{name}={bad}: {v}");
    }
    s.admin(
        "admin.set_setting",
        json!({"name": "openbot_signal_url", "value": "wss://signal.example.test/v1/signal"}),
    )
    .await;
    // Not an admin: refused.
    let (_, v) = s.tool(AGENT, "admin.list_settings", json!({})).await;
    assert!(v.get("error").is_some(), "{v}");
    s.admin("admin.set_setting", json!({"name": "openbot_api_url"}))
        .await;

    // A restart with the same env does not bring back what an admin unset.
    let mut cfg = config(&dir);
    cfg.openbot_api_url = Some("https://api.example.test".into());
    let s2 = start(cfg).await;
    let listed = s2.admin("admin.list_settings", json!({})).await;
    assert_eq!(
        listed["items"],
        json!([{"name": "openbot_signal_url", "value": "wss://signal.example.test/v1/signal"}])
    );
}

#[tokio::test]
async fn admin_tools_hidden_and_refused_without_scope() {
    let (s, _dir) = spawn().await;
    let admin_tools = [
        "admin.create_static_key",
        "admin.create_machine_client",
        "admin.add_redirect_pattern",
        "admin.list",
        "admin.set_disabled",
        "admin.delete",
    ];
    // Discovery: only stoa.admin shows them, and it shows nothing else's.
    let root = s.names(ROOT).await;
    for t in admin_tools {
        assert!(root.iter().any(|n| n == t), "root missing {t}");
    }
    assert!(!root.iter().any(|n| n == "list_servers"), "{root:?}");
    for key in [AGENT, MODULES] {
        let names = s.names(key).await;
        assert!(
            !names.iter().any(|n| n.starts_with("admin.")),
            "{key} sees admin tools: {names:?}"
        );
    }
    // Call time: 403 insufficient_scope from the middleware.
    for key in [AGENT, MODULES] {
        for t in admin_tools {
            let (status, _) = s.tool(key, t, json!({"kind": "static_key"})).await;
            assert_eq!(status, 403, "{key} {t}");
        }
    }
    // stoa.admin does not imply any other scope.
    let (status, _) = s.tool(ROOT, "list_servers", json!({})).await;
    assert_eq!(status, 403);
    // A key granted stoa.admin through the tool works, and never gains more.
    let k = s
        .admin(
            "admin.create_static_key",
            json!({"name": "second-admin", "scopes": ["stoa.admin"]}),
        )
        .await;
    let key = k["key"].as_str().unwrap();
    assert!(s.names(key).await.iter().any(|n| n == "admin.list"));
}

#[tokio::test]
async fn invalid_requests_are_refused() {
    let (s, _dir) = spawn().await;
    for (tool, args) in [
        (
            "admin.create_static_key",
            json!({"name": "a", "scopes": ["approvals.answer"]}),
        ),
        (
            "admin.create_static_key",
            json!({"name": "a", "scopes": ["bogus"]}),
        ),
        ("admin.create_static_key", json!({"name": "bad name!"})),
        ("admin.create_machine_client", json!({"name": ""})),
        ("admin.add_redirect_pattern", json!({"pattern": "https:/*"})),
        (
            "admin.add_redirect_pattern",
            json!({"pattern": "http://example.com/cb"}),
        ),
        ("admin.create_static_key", json!({"name": "root"})), // duplicate (seeded)
        (
            "admin.delete",
            json!({"kind": "static_key", "id": "missing"}),
        ),
    ] {
        let (_, v) = s.tool(ROOT, tool, args.clone()).await;
        assert!(v.get("error").is_some(), "{tool} {args} accepted: {v}");
    }
}

#[tokio::test]
async fn seeding_happens_once_and_database_wins_afterwards() {
    let (s, dir) = spawn().await;
    assert_eq!(s.status_with(AGENT).await, 200);
    s.admin("admin.delete", json!({"kind": "static_key", "id": "agent"}))
        .await;
    s.admin(
        "admin.delete",
        json!({"kind": "machine_client", "id": "seeded-machine"}),
    )
    .await;
    s.admin(
        "admin.delete",
        json!({"kind": "redirect_pattern", "id": "http://localhost:*/*"}),
    )
    .await;
    // Restart over the same database with the same env/files: no re-seed.
    let s2 = start(config(&dir)).await;
    assert_eq!(
        s2.status_with(AGENT).await,
        401,
        "deleted key stays deleted"
    );
    assert_eq!(s2.status_with(ROOT).await, 200, "other rows remain");
    assert_eq!(s2.token("seeded-machine", "seeded-secret").await.0, 401);
    assert_eq!(s2.register("http://localhost:8123/cb").await, 400);
    assert_eq!(
        s2.register("https://chatgpt.com/connector/oauth/x").await,
        201
    );
    // Rows added by the file after the first start are not imported either.
    let keys =
        json!([{"name": "late", "key_sha256": sha256_hex("late-key"), "scopes": ["opencode.use"]}]);
    std::fs::write(dir.join("secrets/static-keys.json"), keys.to_string()).unwrap();
    let s3 = start(config(&dir)).await;
    assert_eq!(s3.status_with("late-key").await, 401);
}

#[tokio::test]
async fn legacy_env_only_start_still_works() {
    // Fresh database + env/file configuration only, no admin tool involved.
    let dir = fresh_dir();
    write_seed_files(&dir);
    let mut cfg = config(&dir);
    cfg.allowed_client_redirects = vec!["https://only.example/cb/*".into()];
    let s = start(cfg).await;
    assert_eq!(s.status_with(AGENT).await, 200);
    assert_eq!(s.status_with("nope").await, 401);
    assert_eq!(s.token("seeded-machine", "seeded-secret").await.0, 200);
    assert_eq!(s.register("https://only.example/cb/1").await, 201);
    assert_eq!(
        s.register("https://chatgpt.com/connector/oauth/x").await,
        400
    );
}

// ---------- admin-key CLI ----------

fn run_admin_cli(dir: &Path, args: &[&str], stdin: Option<&str>) -> (bool, String) {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut child = Command::new(env!("CARGO_BIN_EXE_stoa"))
        .args(args)
        .env("STOA_DATA_DIR", dir.join("data"))
        .env("STOA_UPSTREAM_ISSUER", "")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut pipe = child.stdin.take().unwrap();
    if let Some(s) = stdin {
        // The child may exit before reading when it rejects the arguments.
        let _ = writeln!(pipe, "{s}");
    }
    drop(pipe);
    let out = child.wait_with_output().unwrap();
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

#[tokio::test]
async fn admin_key_cli_bootstraps_a_running_server_without_restart() {
    const KEY: &str = "cli-admin-key-0123456789abcdef";
    let dir = fresh_dir();
    // No seed files: the registry starts empty and nothing can authenticate.
    let server = start(Config {
        data_dir: dir.join("data"),
        secrets_dir: Some(dir.join("secrets")),
        auth_disabled: false,
        upstream_issuer: Some("https://idp.example".into()),
        ..Config::default()
    })
    .await;
    assert_eq!(server.status_with(KEY).await, 401);

    // The secret comes from stdin only; argv and an empty stdin are refused.
    let (ok, out) = run_admin_cli(&dir, &["admin-key-add", "--name", "boot"], None);
    assert!(!ok, "{out}");
    let (ok, out) = run_admin_cli(&dir, &["admin-key-add", "--name", "boot", KEY], None);
    assert!(!ok && !out.contains(KEY), "{out}");
    let (ok, out) = run_admin_cli(
        &dir,
        &["admin-key-add", "--name", "boot", "--key", KEY],
        None,
    );
    assert!(!ok && !out.contains(KEY), "{out}");

    // Defaults to stoa.admin, prints no secret, and works at once.
    let (ok, out) = run_admin_cli(&dir, &["admin-key-add", "--name", "boot"], Some(KEY));
    assert!(ok, "{out}");
    assert!(out.contains("boot") && out.contains("stoa.admin"), "{out}");
    assert!(
        !out.contains(KEY) && !out.contains(&sha256_hex(KEY)),
        "{out}"
    );
    assert_eq!(server.status_with(KEY).await, 200);
    let tools = server.names(KEY).await;
    assert!(tools.iter().any(|t| t.starts_with("admin.")), "{tools:?}");

    // Only the hash is stored.
    let conn = rusqlite::Connection::open(dir.join("data/stoa.sqlite")).unwrap();
    let stored: String = conn
        .query_row(
            "SELECT key_sha256 FROM static_keys WHERE name='boot'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(stored, sha256_hex(KEY));

    // Duplicates, unknown scopes, approvals.answer and bad names are refused.
    let other = "another-key-0123456789abcdef";
    for args in [
        vec!["admin-key-add", "--name", "boot"],
        vec!["admin-key-add", "--name", "x", "--scopes", "nope"],
        vec![
            "admin-key-add",
            "--name",
            "x",
            "--scopes",
            "approvals.answer",
        ],
        vec!["admin-key-add", "--name", "bad name"],
    ] {
        let (ok, out) = run_admin_cli(&dir, &args, Some(other));
        assert!(!ok && !out.contains(other), "{args:?}: {out}");
    }
    let (ok, out) = run_admin_cli(&dir, &["admin-key-add", "--name", "short"], Some("tiny"));
    assert!(!ok && !out.contains("tiny"), "{out}");

    // List shows names, scopes and state, never secrets; disable takes effect.
    let (ok, out) = run_admin_cli(&dir, &["admin-key-list"], None);
    assert!(
        ok && out.contains("boot") && out.contains("active"),
        "{out}"
    );
    assert!(
        !out.contains(KEY) && !out.contains(&sha256_hex(KEY)),
        "{out}"
    );
    let (ok, out) = run_admin_cli(&dir, &["admin-key-disable", "boot"], None);
    assert!(ok, "{out}");
    assert_eq!(server.status_with(KEY).await, 401);
    let (ok, out) = run_admin_cli(&dir, &["admin-key-list"], None);
    assert!(ok && out.contains("disabled"), "{out}");
    let (ok, out) = run_admin_cli(&dir, &["admin-key-enable", "boot"], None);
    assert!(ok, "{out}");
    assert_eq!(server.status_with(KEY).await, 200);
    let (ok, _) = run_admin_cli(&dir, &["admin-key-disable", "missing"], None);
    assert!(!ok);
}

/// Config seeding every kind from env and files, with the seed files written
/// under `dir/secrets`. Used by the seed-rule tests below.
fn all_kinds_config(dir: &Path, api_url: &str, signal_url: &str) -> Config {
    write_seed_files(dir);
    let servers = json!([{"name": "box", "url": "https://servers.example.test"}]);
    std::fs::write(dir.join("secrets/servers.json"), servers.to_string()).unwrap();
    let accounts = json!([{"name": "acct-a", "credential_ref": "instabox-token"}]);
    std::fs::write(dir.join("secrets/instabox.json"), accounts.to_string()).unwrap();
    let instances = json!([{
        "name": "inst-a",
        "base_url": "https://krino.example.test",
        "credential_ref": "krino-token",
    }]);
    std::fs::write(dir.join("secrets/krino.json"), instances.to_string()).unwrap();
    Config {
        allowed_client_redirects: vec!["https://app.example.test/cb".into()],
        allowed_callback_ranges: vec!["10.20.0.0/16".into()],
        openbot_api_url: Some(api_url.into()),
        openbot_signal_url: Some(signal_url.into()),
        seed_servers_file: Some(dir.join("secrets/servers.json")),
        seed_instabox_accounts_file: Some(dir.join("secrets/instabox.json")),
        seed_krino_instances_file: Some(dir.join("secrets/krino.json")),
        ..config(dir)
    }
}

/// Every seed kind follows the one rule (reference: Seeding): seeded once,
/// a deleted row stays deleted, and a changed input never overwrites stored
/// state. Covers all eight kinds.
#[test]
fn every_seed_kind_follows_one_rule() {
    use stoa::db::Db;
    use stoa::registry::{self, RegistryKind};

    let dir = fresh_dir();
    let cfg = all_kinds_config(
        &dir,
        "https://api.example.test",
        "wss://signal.example.test/v1",
    );
    let db = Db::open(&cfg.db_path()).unwrap();
    assert!(registry::seed(&db, &cfg).unwrap().is_empty());
    assert_eq!(db.active_static_keys().unwrap().len(), 3);
    assert_eq!(db.active_machine_clients().unwrap().len(), 1);
    assert_eq!(db.active_redirect_patterns().unwrap().len(), 1);
    assert_eq!(db.active_callback_ranges().len(), 1);
    assert_eq!(
        db.setting("openbot_api_url").as_deref(),
        Some("https://api.example.test")
    );
    assert_eq!(db.list_servers().unwrap().len(), 1);
    // InstaBox and Krino seed only in builds with those modules.
    assert_eq!(
        db.list_instabox_accounts().unwrap().len(),
        usize::from(cfg!(feature = "instabox"))
    );
    assert_eq!(
        db.list_krino_instances().unwrap().len(),
        usize::from(cfg!(feature = "krino"))
    );

    // An admin removes one row of every kind.
    registry::delete(&db, RegistryKind::StaticKey, "agent").unwrap();
    registry::delete(&db, RegistryKind::MachineClient, "seeded-machine").unwrap();
    registry::delete(
        &db,
        RegistryKind::RedirectPattern,
        "https://app.example.test/cb",
    )
    .unwrap();
    registry::delete(&db, RegistryKind::CallbackRange, "10.20.0.0/16").unwrap();
    registry::set_setting(&db, "openbot_api_url", None).unwrap();
    db.remove_server("box").unwrap();
    db.remove_instabox_account("acct-a").unwrap();
    db.remove_krino_instance("inst-a").unwrap();

    // Restart with changed inputs: nothing is re-seeded, and the changed
    // signal URL does not overwrite the stored setting.
    let changed = all_kinds_config(
        &dir,
        "https://other.example.test",
        "wss://other.example.test/v1",
    );
    assert!(registry::seed(&db, &changed).unwrap().is_empty());
    assert_eq!(db.active_static_keys().unwrap().len(), 2);
    assert!(db.active_machine_clients().unwrap().is_empty());
    assert!(db.active_redirect_patterns().unwrap().is_empty());
    assert!(db.active_callback_ranges().is_empty());
    assert!(db.setting("openbot_api_url").is_none());
    assert_eq!(
        db.setting("openbot_signal_url").as_deref(),
        Some("wss://signal.example.test/v1")
    );
    assert!(db.list_servers().unwrap().is_empty());
    assert!(db.list_instabox_accounts().unwrap().is_empty());
    assert!(db.list_krino_instances().unwrap().is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

/// A module toggle is not a seeded setting: it must not stop the OpenBot
/// endpoint settings from seeding.
#[test]
fn module_toggles_do_not_block_the_settings_seed() {
    use stoa::db::Db;
    use stoa::registry;

    let dir = fresh_dir();
    let cfg = all_kinds_config(
        &dir,
        "https://api.example.test",
        "wss://signal.example.test/v1",
    );
    let db = Db::open(&cfg.db_path()).unwrap();
    registry::set_module_enabled(&db, "opencode", false).unwrap();
    registry::seed(&db, &cfg).unwrap();
    assert_eq!(
        db.setting("openbot_api_url").as_deref(),
        Some("https://api.example.test")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// An entry that fails validation is skipped and reported; the valid entries
/// of the same kind are still stored, and start-up does not fail.
#[test]
fn an_invalid_seed_entry_is_skipped_and_the_rest_are_stored() {
    use stoa::db::Db;
    use stoa::registry;

    let dir = fresh_dir();
    let mut cfg = all_kinds_config(
        &dir,
        "https://api.example.test",
        "wss://signal.example.test/v1",
    );
    let servers = json!([
        {"name": "bad", "url": "ftp://servers.example.test"},
        {"name": "good", "url": "https://servers.example.test"},
    ]);
    std::fs::write(dir.join("secrets/servers.json"), servers.to_string()).unwrap();
    cfg.allowed_callback_ranges = vec!["169.254.0.0/16".into(), "10.20.0.0/16".into()];
    let db = Db::open(&cfg.db_path()).unwrap();
    let skipped = registry::seed(&db, &cfg).unwrap();
    assert_eq!(skipped.len(), 2, "{skipped:?}");
    let names: Vec<String> = db
        .list_servers()
        .unwrap()
        .into_iter()
        .map(|s| s.name)
        .collect();
    assert_eq!(names, ["good"]);
    assert_eq!(db.active_callback_ranges().len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Scope list of a static key or machine client, as `admin.list` shows it.
async fn listed_scopes(s: &Server, kind: &str, id: &str) -> Vec<String> {
    let listed = s.admin("admin.list", json!({"kind": kind})).await;
    listed["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["id"] == id)
        .unwrap_or_else(|| panic!("{id} not listed"))["scopes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect()
}

#[tokio::test]
async fn admin_set_scopes_grants_and_revokes_for_a_static_key_on_the_next_request() {
    let (s, _dir) = spawn().await;
    let created = s
        .admin(
            "admin.create_static_key",
            json!({"name": "helper", "scopes": ["opencode.use"]}),
        )
        .await;
    let key = created["key"].as_str().unwrap().to_string();
    let edit = "general.guidance_update";
    assert!(!s.names(&key).await.iter().any(|n| n == edit));

    // Grant one scope to the existing key: no new key, no restart.
    let set = s
        .admin(
            "admin.set_scopes",
            json!({"kind": "static_key", "id": "helper", "scopes": ["opencode.use", "general.edit"]}),
        )
        .await;
    assert_eq!(set["scopes"], json!(["opencode.use", "general.edit"]));
    assert!(s.names(&key).await.iter().any(|n| n == edit), "granted");
    assert_eq!(
        listed_scopes(&s, "static_key", "helper").await,
        ["opencode.use", "general.edit"]
    );

    // Revoke by leaving it out of the full list.
    s.admin(
        "admin.set_scopes",
        json!({"kind": "static_key", "id": "helper", "scopes": ["opencode.use"]}),
    )
    .await;
    assert!(!s.names(&key).await.iter().any(|n| n == edit), "revoked");
    let (status, v) = s.tool(&key, edit, json!({"text": "Nope."})).await;
    assert_eq!(status, 403, "{v}");
}

#[tokio::test]
async fn admin_set_scopes_takes_effect_for_machine_clients_on_the_next_token() {
    let (s, _dir) = spawn().await;
    let created = s
        .admin("admin.create_machine_client", json!({"name": "bot"}))
        .await;
    let secret = created["client_secret"].as_str().unwrap().to_string();
    let edit = "general.guidance_update";

    s.admin(
        "admin.set_scopes",
        json!({"kind": "machine_client", "id": "bot", "scopes": ["opencode.use", "general.edit"]}),
    )
    .await;
    let (status, body) = s.token("bot", &secret).await;
    assert_eq!(status, 200, "{body}");
    let granted = body["access_token"].as_str().unwrap().to_string();
    assert!(body["scope"].as_str().unwrap().contains("general.edit"));
    assert!(s.names(&granted).await.iter().any(|n| n == edit));

    // Revoking changes the next token. A token already issued keeps its
    // scopes until it expires, as documented in docs/oauth.md.
    s.admin(
        "admin.set_scopes",
        json!({"kind": "machine_client", "id": "bot", "scopes": ["opencode.use"]}),
    )
    .await;
    let (_, body) = s.token("bot", &secret).await;
    let narrowed = body["access_token"].as_str().unwrap().to_string();
    assert!(!s.names(&narrowed).await.iter().any(|n| n == edit));
    assert!(
        s.names(&granted).await.iter().any(|n| n == edit),
        "an issued token keeps its scopes"
    );
}

#[tokio::test]
async fn admin_set_scopes_refuses_unknown_scopes_and_approvals_answer_and_changes_nothing() {
    let (s, _dir) = spawn().await;
    s.admin(
        "admin.create_static_key",
        json!({"name": "helper", "scopes": ["opencode.use"]}),
    )
    .await;
    for (scopes, why) in [
        (json!(["opencode.use", "nope.scope"]), "unknown scope"),
        (json!(["approvals.answer"]), "approvals.answer"),
        (
            json!(["opencode.use", "approvals.answer"]),
            "approvals.answer",
        ),
    ] {
        let (status, v) = s
            .tool(
                ROOT,
                "admin.set_scopes",
                json!({"kind": "static_key", "id": "helper", "scopes": scopes}),
            )
            .await;
        assert_eq!(status, 200, "{v}");
        assert!(v.to_string().contains(why), "{why}: {v}");
        assert_eq!(
            listed_scopes(&s, "static_key", "helper").await,
            ["opencode.use"],
            "{why} changed the scopes"
        );
    }
    // Unknown participants are refused too.
    let (_, v) = s
        .tool(
            ROOT,
            "admin.set_scopes",
            json!({"kind": "static_key", "id": "nobody", "scopes": []}),
        )
        .await;
    assert!(v.to_string().contains("not registered"), "{v}");
    // Only stoa.admin may call the tool.
    let (_, v) = s
        .tool(
            AGENT,
            "admin.set_scopes",
            json!({"kind": "static_key", "id": "helper", "scopes": ["general.edit"]}),
        )
        .await;
    assert!(v.pointer("/result/structuredContent").is_none(), "{v}");
    assert_eq!(
        listed_scopes(&s, "static_key", "helper").await,
        ["opencode.use"]
    );
}

#[tokio::test]
async fn admin_set_scopes_keeps_the_last_admin_credential_an_admin() {
    let (s, _dir) = spawn().await;
    // The only stoa.admin credential cannot give the scope up.
    let (_, v) = s
        .tool(
            ROOT,
            "admin.set_scopes",
            json!({"kind": "static_key", "id": "root", "scopes": ["opencode.use"]}),
        )
        .await;
    assert!(v.to_string().contains("last active credential"), "{v}");
    assert_eq!(
        listed_scopes(&s, "static_key", "root").await,
        ["stoa.admin"]
    );

    // With a second admin key, the first may give it up; the second then may not.
    let created = s
        .admin(
            "admin.create_machine_client",
            json!({"name": "backup", "scopes": ["stoa.admin"]}),
        )
        .await;
    let backup = created["client_secret"].as_str().unwrap().to_string();
    let (_, v) = s
        .tool(
            ROOT,
            "admin.set_scopes",
            json!({"kind": "static_key", "id": "root", "scopes": ["opencode.use"]}),
        )
        .await;
    assert!(v.get("error").is_none(), "{v}");
    let (_, body) = s.token("backup", &backup).await;
    let backup_token = body["access_token"].as_str().unwrap().to_string();
    let (_, v) = s
        .tool(
            &backup_token,
            "admin.set_scopes",
            json!({"kind": "machine_client", "id": "backup", "scopes": ["opencode.use"]}),
        )
        .await;
    assert!(v.to_string().contains("last active credential"), "{v}");
}

#[tokio::test]
async fn admin_set_scopes_writes_an_audit_row_with_actor_and_time() {
    let (s, dir) = spawn().await;
    s.admin(
        "admin.create_static_key",
        json!({"name": "helper", "scopes": ["opencode.use"]}),
    )
    .await;
    let before = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    s.admin(
        "admin.set_scopes",
        json!({"kind": "static_key", "id": "helper", "scopes": ["opencode.use", "general.edit"]}),
    )
    .await;
    let conn = rusqlite::Connection::open(dir.join("data/stoa.sqlite")).unwrap();
    let row = conn
        .query_row(
            "SELECT actor, kind, id, old_scopes, new_scopes, at FROM registry_scope_audit",
            [],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(row.0, "static:root");
    assert_eq!(row.1, "static_key");
    assert_eq!(row.2, "helper");
    assert_eq!(row.3, r#"["opencode.use"]"#);
    assert_eq!(row.4, r#"["opencode.use","general.edit"]"#);
    assert!(row.5 >= before, "time recorded");
}

#[tokio::test]
async fn admin_set_scopes_leaves_an_operator_approvals_opt_in_unchanged() {
    let (s, dir) = spawn().await;
    s.admin(
        "admin.create_static_key",
        json!({"name": "owner", "scopes": ["opencode.use"]}),
    )
    .await;
    // The opt-in is operator-only (seed file or CLI); simulate it in the database.
    let conn = rusqlite::Connection::open(dir.join("data/stoa.sqlite")).unwrap();
    conn.execute(
        "UPDATE static_keys SET scopes=?1, approvals_answer=1 WHERE name='owner'",
        [r#"["opencode.use","approvals.answer"]"#],
    )
    .unwrap();
    let set = s
        .admin(
            "admin.set_scopes",
            json!({"kind": "static_key", "id": "owner", "scopes": ["general.edit"]}),
        )
        .await;
    assert_eq!(set["scopes"], json!(["general.edit", "approvals.answer"]));
    let (scopes, flag): (String, i64) = conn
        .query_row(
            "SELECT scopes, approvals_answer FROM static_keys WHERE name='owner'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(scopes, r#"["general.edit","approvals.answer"]"#);
    assert_eq!(flag, 1);
    // Asking for it is still refused, held or not.
    let (_, v) = s
        .tool(
            ROOT,
            "admin.set_scopes",
            json!({"kind": "static_key", "id": "owner", "scopes": ["approvals.answer"]}),
        )
        .await;
    assert!(v.to_string().contains("approvals.answer"), "{v}");
}
