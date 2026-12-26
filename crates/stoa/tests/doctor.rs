use std::collections::HashMap;
use std::process::Command;
use std::sync::{Arc, Mutex};

use serde_json::Value;
use stoa::doctor::{PROBES, Status, run};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("stoa-doctor-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn lookup(vars: HashMap<String, String>) -> impl Fn(&str) -> Option<String> {
    move |k| vars.get(k).cloned()
}

fn vars(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn failing(report: &stoa::doctor::Report) -> Vec<&'static str> {
    report
        .probes
        .iter()
        .filter(|p| p.status == Status::Fail)
        .map(|p| p.id)
        .collect()
}

#[tokio::test]
async fn a_healthy_configuration_passes_every_probe_and_exits_zero() {
    let dir = temp_dir("healthy");
    let data = dir.join("data");
    let report = run(lookup(vars(&[("STOA_DATA_DIR", data.to_str().unwrap())]))).await;
    assert_eq!(report.exit_code(), 0, "{}", report.to_text());
    assert!(failing(&report).is_empty());
    let ids: Vec<_> = report.probes.iter().map(|p| p.id).collect();
    let expected: Vec<_> = PROBES.iter().map(|(i, _)| *i).collect();
    assert_eq!(ids, expected);
    for p in &report.probes {
        assert!(!p.remedy.is_empty(), "{} has no remedy", p.id);
    }
    let json = report.to_json();
    assert_eq!(json["ok"], true);
    assert_eq!(json["probes"].as_array().unwrap().len(), PROBES.len());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn the_database_probe_reports_wal_mode_and_busy_timeout() {
    let dir = temp_dir("db-settings");
    let data = dir.join("data");
    let report = run(lookup(vars(&[("STOA_DATA_DIR", data.to_str().unwrap())]))).await;
    let probe = report.probes.iter().find(|p| p.id == "database").unwrap();
    assert_eq!(probe.status, Status::Ok, "{}", report.to_text());
    assert!(
        probe.detail.contains("journal_mode=wal"),
        "{}",
        probe.detail
    );
    assert!(
        probe.detail.contains("busy_timeout_ms=5000"),
        "{}",
        probe.detail
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_broken_configuration_fails_the_probes_that_cover_the_cause() {
    let dir = temp_dir("broken");
    // The data directory is a regular file, the issuer refuses connections,
    // and the base URL's host is not in the allowlist.
    let file = dir.join("not-a-directory");
    std::fs::write(&file, b"x").unwrap();
    let report = run(lookup(vars(&[
        ("STOA_DATA_DIR", file.to_str().unwrap()),
        ("STOA_UPSTREAM_ISSUER", "http://127.0.0.1:1"),
        ("STOA_UPSTREAM_CLIENT_ID", "stoa"),
        ("STOA_BASE_URL", "https://stoa.example.test"),
        ("STOA_ALLOWED_HOSTS", "other.example.test"),
    ])))
    .await;
    assert_eq!(report.exit_code(), 1);
    let mut failed = failing(&report);
    failed.sort();
    assert_eq!(failed, vec!["database", "host_allowlist", "issuer"]);
    let json = report.to_json();
    assert_eq!(json["ok"], false);
    let text = report.to_text();
    assert!(text.contains("FAIL") && text.contains("fix:"), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn an_invalid_configuration_fails_config_and_skips_the_rest() {
    let report = run(lookup(vars(&[(
        "STOA_UPSTREAM_ISSUER",
        "https://idp.example.test",
    )])))
    .await;
    assert_eq!(failing(&report), vec!["config"]);
    assert!(report.probes[1..].iter().all(|p| p.status == Status::Skip));
    assert_eq!(report.exit_code(), 1);
}

#[test]
fn the_binary_exits_one_with_valid_json_on_failure_and_zero_when_healthy() {
    let dir = temp_dir("bin");
    let file = dir.join("not-a-directory");
    std::fs::write(&file, b"x").unwrap();
    let bin = env!("CARGO_BIN_EXE_stoa");
    let clean = |cmd: &mut Command| {
        for (k, _) in std::env::vars() {
            if k.starts_with("STOA_") {
                cmd.env_remove(k);
            }
        }
    };

    let mut cmd = Command::new(bin);
    clean(&mut cmd);
    let out = cmd
        .args(["doctor", "--json"])
        .env("STOA_DATA_DIR", &file)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let json: Value = serde_json::from_slice(&out.stdout).expect("--json prints JSON");
    assert_eq!(json["ok"], false);
    let failed: Vec<&str> = json["probes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| p["status"] == "fail")
        .map(|p| p["id"].as_str().unwrap())
        .collect();
    assert_eq!(failed, vec!["database"]);

    let mut cmd = Command::new(bin);
    clean(&mut cmd);
    let out = cmd
        .args(["doctor", "--json"])
        .env("STOA_DATA_DIR", dir.join("ok-data"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["ok"], true);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A local HTTP server answering each `(path, status, body)` route and
/// answering 404 to any other path. Returns its base URL and every request
/// path it saw, in order.
async fn spawn_server(
    routes: &'static [(&'static str, u16, &'static str)],
) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let log = log.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&buf);
                let path = head.split_whitespace().nth(1).unwrap_or("").to_string();
                log.lock().unwrap().push(path.clone());
                let (status, body) = routes
                    .iter()
                    .find(|(p, _, _)| *p == path)
                    .map(|(_, s, b)| (*s, *b))
                    .unwrap_or((404, ""));
                let reply = format!(
                    "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(reply.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    (format!("http://{addr}"), seen)
}

const DISCOVERY: &str =
    r#"{"issuer":"https://idp.example.test","authorization_endpoint":"x","token_endpoint":"x"}"#;

fn issuer_probe(report: &stoa::doctor::Report) -> stoa::doctor::ProbeResult {
    report
        .probes
        .iter()
        .find(|p| p.id == "issuer")
        .cloned()
        .unwrap()
}

#[tokio::test]
async fn explicit_upstream_overrides_are_probed_instead_of_discovery() {
    let dir = temp_dir("overrides-ok");
    // Discovery is answered 404, so a probe that still ran discovery would fail.
    let (base, seen) = spawn_server(&[("/authorize", 302, ""), ("/token", 405, "")]).await;
    let authorize = format!("{base}/authorize");
    let token = format!("{base}/token");
    let report = run(lookup(vars(&[
        ("STOA_DATA_DIR", dir.join("data").to_str().unwrap()),
        ("STOA_UPSTREAM_ISSUER", base.as_str()),
        ("STOA_UPSTREAM_CLIENT_ID", "stoa"),
        ("STOA_UPSTREAM_AUTHORIZE_URL", authorize.as_str()),
        ("STOA_UPSTREAM_TOKEN_URL", token.as_str()),
    ])))
    .await;
    let issuer = issuer_probe(&report);
    assert_eq!(issuer.status, Status::Ok, "{}", report.to_text());
    assert_eq!(*seen.lock().unwrap(), vec!["/authorize", "/token"]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_failing_override_fails_the_issuer_probe_even_when_discovery_works() {
    let dir = temp_dir("overrides-bad");
    let (base, seen) = spawn_server(&[
        ("/.well-known/openid-configuration", 200, DISCOVERY),
        ("/authorize", 200, ""),
        // /token is not served: the configured token URL is wrong.
    ])
    .await;
    let authorize = format!("{base}/authorize");
    let token = format!("{base}/token");
    let report = run(lookup(vars(&[
        ("STOA_DATA_DIR", dir.join("data").to_str().unwrap()),
        ("STOA_UPSTREAM_ISSUER", base.as_str()),
        ("STOA_UPSTREAM_CLIENT_ID", "stoa"),
        ("STOA_UPSTREAM_AUTHORIZE_URL", authorize.as_str()),
        ("STOA_UPSTREAM_TOKEN_URL", token.as_str()),
    ])))
    .await;
    let issuer = issuer_probe(&report);
    assert_eq!(issuer.status, Status::Fail, "{}", report.to_text());
    assert!(issuer.detail.contains("/token"), "{}", issuer.detail);
    let paths = seen.lock().unwrap().clone();
    assert!(
        paths.iter().all(|p| !p.starts_with("/.well-known")),
        "discovery must not be used: {paths:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn without_overrides_the_issuer_probe_still_uses_discovery() {
    let dir = temp_dir("no-overrides");
    let (base, seen) = spawn_server(&[("/.well-known/openid-configuration", 200, DISCOVERY)]).await;
    let report = run(lookup(vars(&[
        ("STOA_DATA_DIR", dir.join("data").to_str().unwrap()),
        ("STOA_UPSTREAM_ISSUER", base.as_str()),
        ("STOA_UPSTREAM_CLIENT_ID", "stoa"),
    ])))
    .await;
    let issuer = issuer_probe(&report);
    assert_eq!(issuer.status, Status::Ok, "{}", report.to_text());
    assert_eq!(
        *seen.lock().unwrap(),
        vec!["/.well-known/openid-configuration"]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_partial_override_still_uses_discovery_and_does_not_leak_credentials() {
    let dir = temp_dir("partial-override");
    let (base, seen) = spawn_server(&[("/.well-known/openid-configuration", 200, DISCOVERY)]).await;
    // Only the authorize URL is set, so the facade still runs discovery.
    let authorize = format!("{base}/authorize?client_secret=hunter2");
    let report = run(lookup(vars(&[
        ("STOA_DATA_DIR", dir.join("data").to_str().unwrap()),
        ("STOA_UPSTREAM_ISSUER", base.as_str()),
        ("STOA_UPSTREAM_CLIENT_ID", "stoa"),
        ("STOA_UPSTREAM_AUTHORIZE_URL", authorize.as_str()),
    ])))
    .await;
    assert_eq!(
        issuer_probe(&report).status,
        Status::Ok,
        "{}",
        report.to_text()
    );
    assert_eq!(
        *seen.lock().unwrap(),
        vec!["/.well-known/openid-configuration"]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn failing_override_output_omits_credentials_and_query() {
    let dir = temp_dir("override-redact");
    let (base, _seen) = spawn_server(&[("/authorize", 200, "")]).await;
    let authorize = format!("{base}/authorize");
    let host = base.trim_start_matches("http://");
    let token = format!("http://user:hunter2@{host}/token?client_secret=hunter2");
    let report = run(lookup(vars(&[
        ("STOA_DATA_DIR", dir.join("data").to_str().unwrap()),
        ("STOA_UPSTREAM_ISSUER", base.as_str()),
        ("STOA_UPSTREAM_CLIENT_ID", "stoa"),
        ("STOA_UPSTREAM_AUTHORIZE_URL", authorize.as_str()),
        ("STOA_UPSTREAM_TOKEN_URL", token.as_str()),
    ])))
    .await;
    let issuer = issuer_probe(&report);
    assert_eq!(issuer.status, Status::Fail, "{}", report.to_text());
    assert!(issuer.detail.contains("/token"), "{}", issuer.detail);
    assert!(
        !report.to_text().contains("hunter2"),
        "{}",
        report.to_text()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn the_openbot_policy_probe_reports_the_database_as_its_source() {
    let dir = temp_dir("openbot-policy");
    let data = dir.join("data");
    std::fs::create_dir_all(&data).unwrap();
    let vars_for = |data: &std::path::Path| vars(&[("STOA_DATA_DIR", data.to_str().unwrap())]);

    // Before any start the policy tables do not exist yet: still a database
    // source, and doctor creates nothing.
    let report = run(lookup(vars_for(&data))).await;
    let probe = report
        .probes
        .iter()
        .find(|p| p.id == "openbot_policy")
        .unwrap();
    assert_eq!(probe.status, Status::Ok);
    assert!(
        probe.detail.contains("source: database"),
        "{}",
        probe.detail
    );

    // A pinned host in the database is reported, and nothing is seeded from a file.
    // The tables are the OpenBot module's own, so write them directly: this
    // test must build without the openbot feature.
    let conn = rusqlite::Connection::open(data.join("stoa.sqlite")).unwrap();
    conn.execute_batch(&format!(
        "CREATE TABLE openbot_hosts(host_id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL,
           required INTEGER NOT NULL DEFAULT 1, updated_by TEXT NOT NULL, updated_at INTEGER NOT NULL);
         CREATE TABLE openbot_grants(host_id TEXT NOT NULL, client_id TEXT NOT NULL,
           operations TEXT NOT NULL, updated_by TEXT NOT NULL, updated_at INTEGER NOT NULL,
           PRIMARY KEY(host_id, client_id));
         INSERT INTO openbot_hosts VALUES('one', '{}', 1, 'ops', 1);",
        "e".repeat(64)
    ))
    .unwrap();
    drop(conn);
    let report = run(lookup(vars_for(&data))).await;
    let probe = report
        .probes
        .iter()
        .find(|p| p.id == "openbot_policy")
        .unwrap();
    assert!(
        probe.detail.contains("1 pinned host(s)"),
        "{}",
        probe.detail
    );
    assert!(!probe.detail.contains("seeded"), "{}", probe.detail);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Seed the database under `data` as start-up does, with the given environment.
fn seed_db(data: &std::path::Path, env: &[(&str, &str)]) {
    std::fs::create_dir_all(data).unwrap();
    let cfg = stoa::config::Config::from_lookup(lookup(vars(env))).unwrap();
    let db = stoa::db::Db::open(&cfg.db_path()).unwrap();
    stoa::registry::seed(&db, &cfg).unwrap();
}

#[tokio::test]
async fn doctor_passes_the_seeds_probe_while_inputs_match_stored_state() {
    let dir = temp_dir("seeds-match");
    let data = dir.join("data");
    let data_str = data.to_str().unwrap().to_string();
    let env = [
        ("STOA_DATA_DIR", data_str.as_str()),
        ("STOA_OPENBOT_API_URL", "https://api.example.test"),
    ];
    seed_db(&data, &env);
    let report = run(lookup(vars(&env))).await;
    let seeds = report.probes.iter().find(|p| p.id == "seeds").unwrap();
    assert_eq!(seeds.status, Status::Ok, "{}", report.to_text());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn doctor_reports_a_seed_input_that_differs_from_stored_state() {
    let dir = temp_dir("seeds-differ");
    let data = dir.join("data");
    let data_str = data.to_str().unwrap().to_string();
    let env = [
        ("STOA_DATA_DIR", data_str.as_str()),
        ("STOA_OPENBOT_API_URL", "https://api.example.test"),
    ];
    seed_db(&data, &env);
    // An admin unsets the seeded setting after start-up.
    let cfg = stoa::config::Config::from_lookup(lookup(vars(&env))).unwrap();
    let db = stoa::db::Db::open(&cfg.db_path()).unwrap();
    stoa::registry::set_setting(&db, "openbot_api_url", None).unwrap();
    drop(db);

    let report = run(lookup(vars(&env))).await;
    let seeds = report.probes.iter().find(|p| p.id == "seeds").unwrap();
    assert_eq!(seeds.status, Status::Warn, "{}", report.to_text());
    assert!(
        seeds.detail.contains("settings: 1 missing"),
        "{}",
        seeds.detail
    );
    assert!(seeds.detail.contains("already seeded"), "{}", seeds.detail);
    // Doctor changes nothing: the setting stays unset.
    let db = stoa::db::Db::open(&cfg.db_path()).unwrap();
    assert!(db.setting("openbot_api_url").is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn hardening_reports_permission_findings_with_remedy() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_dir("hardening-perms");
    let data = dir.join("data");
    let secrets = data.join("knock-secrets");
    std::fs::create_dir_all(&secrets).unwrap();
    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o700)).unwrap();
    let file = secrets.join("events-ref-open");
    std::fs::write(&file, "whsec_x").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();

    let findings =
        stoa::doctor::hardening(lookup(vars(&[("STOA_DATA_DIR", data.to_str().unwrap())])));
    let probe = findings
        .iter()
        .find(|p| p.id == "hardening_permissions")
        .expect("a permission finding");
    assert_eq!(probe.status, Status::Warn);
    assert!(probe.detail.contains("events-ref-open"), "{}", probe.detail);
    assert!(probe.detail.contains("expected 600"), "{}", probe.detail);
    assert!(!probe.remedy.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn hardening_is_silent_when_all_is_well() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_dir("hardening-quiet");
    let data = dir.join("data");
    std::fs::create_dir_all(data.join("knock-secrets")).unwrap();
    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(
        data.join("knock-secrets"),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let key = dir.join("master.key");
    std::fs::write(&key, "0123456789abcdef0123456789abcdef").unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();

    let findings = stoa::doctor::hardening(lookup(vars(&[
        ("STOA_DATA_DIR", data.to_str().unwrap()),
        ("STOA_HARDENING_MASTER_KEY_FILE", key.to_str().unwrap()),
    ])));
    assert!(findings.is_empty(), "{findings:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn hardening_backup_reports_derived_secrets_without_their_master_key() {
    let dir = temp_dir("hardening-backup");
    let data = dir.join("data");
    std::fs::create_dir_all(&data).unwrap();
    let key = dir.join("master.key");
    std::fs::write(&key, "0123456789abcdef0123456789abcdef").unwrap();
    // Opening the database creates its schema; the rows are then written
    // directly, as a restored database would hold them.
    drop(stoa::db::Db::open(&data.join("stoa.sqlite")).unwrap());
    let conn = rusqlite::Connection::open(data.join("stoa.sqlite")).unwrap();
    conn.execute(
        "INSERT INTO knock_subscribers(label,backend,owner_principal,created_at,signing_secret) \
         VALUES('a','webhook','p',0,'derived:1')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO knock_events_subscriptions(id,label,owner_principal,callback_url,credential_ref,created_at) \
         VALUES('s1','a','p','https://example.com/cb','events-ref-missing',0)",
        [],
    )
    .unwrap();
    drop(conn);
    let data_str = data.to_str().unwrap();
    let without_key = stoa::doctor::hardening(lookup(vars(&[("STOA_DATA_DIR", data_str)])));
    let probe = without_key
        .iter()
        .find(|p| p.id == "hardening_backup")
        .expect("a backup finding");
    assert_eq!(probe.status, Status::Warn);
    assert!(probe.detail.contains("master key"), "{}", probe.detail);
    assert!(
        probe.detail.contains("MCP Events signing secret file"),
        "{}",
        probe.detail
    );

    let with_key = stoa::doctor::hardening(lookup(vars(&[
        ("STOA_DATA_DIR", data_str),
        ("STOA_HARDENING_MASTER_KEY_FILE", key.to_str().unwrap()),
    ])));
    let backup: Vec<_> = with_key
        .iter()
        .filter(|p| p.id == "hardening_backup")
        .collect();
    assert_eq!(backup.len(), 1, "only the missing secret file is reported");
    assert!(
        !backup[0].detail.contains("derived from the master key"),
        "{}",
        backup[0].detail
    );
    assert!(
        backup[0].detail.contains("MCP Events signing secret file"),
        "{}",
        backup[0].detail
    );
    let _ = std::fs::remove_dir_all(&dir);
}
