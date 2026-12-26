//! The schema version is recorded in the database: a fresh database is
//! created at the current version, reopening changes nothing, an older
//! version migrates forward, a newer one is refused, and `stoa doctor`
//! reports each case without changing anything.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use rusqlite::Connection;
use stoa::db::{Db, SCHEMA_VERSION, migration_list, schema_status};
use stoa::doctor::{Status, run};

mod common;

fn data_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("stoa-schema-{}", common::rand_suffix()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn version_of(path: &Path) -> i64 {
    Connection::open(path)
        .unwrap()
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap()
}

fn tables(path: &Path) -> Vec<String> {
    let conn = Connection::open(path).unwrap();
    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
        .unwrap();
    stmt.query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// A database file that exists but has no schema recorded (version 0): what
/// a build with a newer baseline sees as "older".
fn unversioned_db(dir: &Path) -> PathBuf {
    let path = dir.join("stoa.sqlite");
    Connection::open(&path)
        .unwrap()
        .execute_batch("CREATE TABLE unrelated(x INTEGER);")
        .unwrap();
    path
}

async fn doctor_in(dir: &Path) -> stoa::doctor::Report {
    let vars: HashMap<String, String> =
        HashMap::from([("STOA_DATA_DIR".into(), dir.to_str().unwrap().into())]);
    run(move |k| vars.get(k).cloned()).await
}

#[test]
fn migrations_are_numbered_from_one_and_define_the_version() {
    let list = migration_list();
    assert_eq!(list[0], (1, "baseline schema"));
    assert_eq!(list[1], (2, "temporary subscriber registrations"));
    assert_eq!(list.len() as i64, SCHEMA_VERSION);
    for (i, (version, name)) in list.iter().enumerate() {
        assert_eq!(*version, i as i64 + 1);
        assert!(!name.is_empty());
    }
}

#[test]
fn a_fresh_database_is_created_at_the_current_version() {
    let dir = data_dir();
    let path = dir.join("stoa.sqlite");
    assert_eq!(schema_status(&path).unwrap(), None);
    drop(Db::open(&path).unwrap());
    let status = schema_status(&path).unwrap().unwrap();
    assert_eq!(status.current, SCHEMA_VERSION);
    assert_eq!(status.required, SCHEMA_VERSION);
    assert!(status.pending.is_empty());
    assert!(!status.is_newer());
    assert_eq!(version_of(&path), SCHEMA_VERSION);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_fresh_database_has_the_baseline_tables_and_reopening_is_idempotent() {
    let dir = data_dir();
    let path = dir.join("stoa.sqlite");
    drop(Db::open(&path).unwrap());
    let first = tables(&path);
    for table in [
        "servers",
        "auth_codes",
        "refresh_tokens",
        "local_accounts",
        "knock_subscribers",
        "knock_events_subscriptions",
    ] {
        assert!(first.contains(&table.to_string()), "{table} in {first:?}");
    }
    assert_eq!(version_of(&path), SCHEMA_VERSION);

    // Opening again changes nothing.
    drop(Db::open(&path).unwrap());
    assert_eq!(version_of(&path), SCHEMA_VERSION);
    assert_eq!(tables(&path), first);
    assert!(schema_status(&path).unwrap().unwrap().pending.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_older_version_migrates_forward() {
    let dir = data_dir();
    let path = unversioned_db(&dir);
    let before = schema_status(&path).unwrap().unwrap();
    assert_eq!(before.current, 0);
    assert_eq!(before.pending, migration_list());

    drop(Db::open(&path).unwrap());
    assert_eq!(version_of(&path), SCHEMA_VERSION);
    assert!(schema_status(&path).unwrap().unwrap().pending.is_empty());
    assert!(tables(&path).contains(&"servers".to_string()));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_newer_database_is_refused_and_left_untouched() {
    let dir = data_dir();
    let path = dir.join("stoa.sqlite");
    drop(Db::open(&path).unwrap());
    let newer = SCHEMA_VERSION + 1;
    Connection::open(&path)
        .unwrap()
        .pragma_update(None, "user_version", newer)
        .unwrap();

    let err = Db::open(&path).err().expect("must refuse a newer schema");
    assert!(err.to_string().contains("newer"), "{err}");
    assert_eq!(version_of(&path), newer);
    assert!(schema_status(&path).unwrap().unwrap().is_newer());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn doctor_reports_the_schema_state_and_changes_nothing() {
    // Absent database: ok. Current: ok.
    let dir = data_dir();
    let report = doctor_in(&dir).await;
    let schema = report.probes.iter().find(|p| p.id == "schema").unwrap();
    assert_eq!(schema.status, Status::Ok, "{}", report.to_text());
    let report = doctor_in(&dir).await;
    let schema = report.probes.iter().find(|p| p.id == "schema").unwrap();
    assert_eq!(schema.status, Status::Ok, "{}", schema.detail);
    assert!(schema.detail.contains("current"), "{}", schema.detail);
    let _ = std::fs::remove_dir_all(&dir);

    // Older: warns and names the pending migrations; the file stays at 0.
    let dir = data_dir();
    let path = unversioned_db(&dir);
    let report = doctor_in(&dir).await;
    let schema = report.probes.iter().find(|p| p.id == "schema").unwrap();
    assert_eq!(schema.status, Status::Warn, "{}", report.to_text());
    for (_, name) in migration_list() {
        assert!(schema.detail.contains(name), "{}", schema.detail);
    }
    assert_eq!(report.exit_code(), 0);
    assert_eq!(version_of(&path), 0);
    let _ = std::fs::remove_dir_all(&dir);

    // Newer: fails, and the database probe does not open it.
    let dir = data_dir();
    let path = dir.join("stoa.sqlite");
    drop(Db::open(&path).unwrap());
    Connection::open(&path)
        .unwrap()
        .pragma_update(None, "user_version", SCHEMA_VERSION + 1)
        .unwrap();
    let report = doctor_in(&dir).await;
    let status_of = |id: &str| report.probes.iter().find(|p| p.id == id).unwrap().status;
    assert_eq!(status_of("schema"), Status::Fail, "{}", report.to_text());
    assert_eq!(status_of("database"), Status::Skip);
    assert_eq!(report.exit_code(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}
