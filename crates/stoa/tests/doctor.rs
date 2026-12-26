use std::collections::HashMap;
use std::process::Command;

use serde_json::Value;
use stoa::doctor::{PROBES, Status, run};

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
