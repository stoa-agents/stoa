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
    let db = stoa::db::Db::open(&data.join("stoa.sqlite")).unwrap();
    stoa::openbot::ensure_policy_schema(&db).unwrap();
    stoa::openbot::set_host(&db, "ops", "one", Some(&"e".repeat(64))).unwrap();
    drop(db);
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
