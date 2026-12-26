//! Muse gadget phase 1 tests (feature `knock`): credential files, device-token
//! refresh and VM wake against loopback mock servers. No Muse host is ever
//! contacted. The Noise / WSS transport is not part of phase 1.

#![cfg(feature = "knock")]
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, Response, StatusCode};
use axum::routing::post;
use stoa::muse_gadget::{
    MuseCredential, MuseError, WakeAnswer, load_credential, refresh_device_token, save_credential,
    validate_api_root, wake_vm,
};

#[derive(Debug, Clone)]
struct Seen {
    path: String,
    authorization: String,
    api_version: String,
    body: String,
}

type Log = Arc<Mutex<Vec<Seen>>>;

fn reply(status: u16, body: &'static str, retry_after: Option<&'static str>) -> Response<Body> {
    let mut b = Response::builder()
        .status(StatusCode::from_u16(status).unwrap())
        .header("Content-Type", "application/json");
    if let Some(ra) = retry_after {
        b = b.header("Retry-After", ra);
    }
    b.body(Body::from(body)).unwrap()
}

fn record(log: &Log, path: &str, h: &HeaderMap, body: &Bytes) {
    let get = |k: &str| {
        h.get(k)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    };
    log.lock().unwrap().push(Seen {
        path: path.to_owned(),
        authorization: get("authorization"),
        api_version: get("x-api-version"),
        body: String::from_utf8_lossy(body).into_owned(),
    });
}

/// Serve one canned answer on both API paths. Returns the root URL and the
/// requests the server saw.
async fn spawn(
    refresh: (u16, &'static str),
    wake: (u16, &'static str, Option<&'static str>),
) -> (String, Log) {
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let (l1, l2) = (log.clone(), log.clone());
    let app = Router::new()
        .route(
            "/device_token/refresh",
            post(move |h: HeaderMap, b: Bytes| {
                let log = l1.clone();
                async move {
                    record(&log, "/device_token/refresh", &h, &b);
                    reply(refresh.0, refresh.1, None)
                }
            }),
        )
        .route(
            "/vm/wake",
            post(move |h: HeaderMap, b: Bytes| {
                let log = l2.clone();
                async move {
                    record(&log, "/vm/wake", &h, &b);
                    reply(wake.0, wake.1, wake.2)
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), log)
}

/// A port with nothing listening: connecting to it fails before any request.
async fn dead_root() -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    drop(l);
    format!("http://{addr}")
}

fn secrets_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("muse-gadget-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn stored(refresh: &str) -> MuseCredential {
    MuseCredential {
        device_id: "dev-1".into(),
        vm_id: "vm-1".into(),
        refresh_token: refresh.into(),
        sdk_token: Some("sdk-1".into()),
        access_token: None,
        access_expires_at: None,
    }
}

fn file_bytes(dir: &Path, reference: &str) -> Vec<u8> {
    std::fs::read(dir.join(reference)).unwrap()
}

#[tokio::test]
async fn refresh_rotates_pair_and_persists_it() {
    let dir = secrets_dir("rotate");
    save_credential(&dir, "gadget-a.json", &stored("hatch_old:RAW-OLD")).unwrap();
    let (root, log) = spawn(
        (
            200,
            r#"{"payload":{"access_token":"ACC-2","refresh_token":"RAW-NEW","expires_at":4102444800}}"#,
        ),
        (200, "{}", None),
    )
    .await;

    let cred = refresh_device_token(&root, &dir, "gadget-a.json")
        .await
        .expect("refresh succeeds");

    let seen = log.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].path, "/device_token/refresh");
    // The bare token goes behind one hatch_refresh: prefix; no access token is presented.
    assert_eq!(seen[0].authorization, "Bearer hatch_refresh:RAW-OLD");
    assert!(
        seen[0].body.contains("\"device_id\":\"dev-1\""),
        "{}",
        seen[0].body
    );
    assert!(
        seen[0].body.contains("\"sdk_token\":\"sdk-1\""),
        "{}",
        seen[0].body
    );
    assert_eq!(cred.refresh_token, "RAW-NEW");
    assert_eq!(cred.access_token.as_deref(), Some("ACC-2"));

    // Rotated pair is on disk, so the next refresh uses it.
    let reloaded = load_credential(&dir, "gadget-a.json").unwrap();
    assert_eq!(reloaded.refresh_token, "RAW-NEW");
    assert_eq!(reloaded.access_token.as_deref(), Some("ACC-2"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.join("gadget-a.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[tokio::test]
async fn refused_refresh_leaves_stored_file_unchanged() {
    let dir = secrets_dir("refused");
    save_credential(&dir, "gadget-b.json", &stored("RAW-B")).unwrap();
    let before = file_bytes(&dir, "gadget-b.json");
    let (root, _log) = spawn((401, r#"{"error":"nope"}"#), (200, "{}", None)).await;

    let err = refresh_device_token(&root, &dir, "gadget-b.json")
        .await
        .unwrap_err();
    assert_eq!(
        err,
        MuseError::Refresh {
            status: Some(401),
            may_have_rotated: false
        }
    );
    assert_eq!(file_bytes(&dir, "gadget-b.json"), before);
}

#[tokio::test]
async fn refresh_failure_classes_say_whether_the_pair_may_have_rotated() {
    let dir = secrets_dir("classes");
    save_credential(&dir, "gadget-c.json", &stored("RAW-C")).unwrap();

    // A 500 may come after the rotation; a 503 says the API did not use the token.
    let (root, _) = spawn((500, "{}"), (200, "{}", None)).await;
    let e500 = refresh_device_token(&root, &dir, "gadget-c.json")
        .await
        .unwrap_err();
    assert_eq!(
        e500,
        MuseError::Refresh {
            status: Some(500),
            may_have_rotated: true
        }
    );
    let (root, _) = spawn((503, "{}"), (200, "{}", None)).await;
    let e503 = refresh_device_token(&root, &dir, "gadget-c.json")
        .await
        .unwrap_err();
    assert_eq!(
        e503,
        MuseError::Refresh {
            status: Some(503),
            may_have_rotated: false
        }
    );

    // A 200 with no usable pair: the server may have rotated it.
    let (root, _) = spawn((200, r#"{"unexpected":true}"#), (200, "{}", None)).await;
    let e200 = refresh_device_token(&root, &dir, "gadget-c.json")
        .await
        .unwrap_err();
    assert_eq!(
        e200,
        MuseError::Refresh {
            status: Some(200),
            may_have_rotated: true
        }
    );
    assert_eq!(
        load_credential(&dir, "gadget-c.json")
            .unwrap()
            .refresh_token,
        "RAW-C"
    );
}

#[tokio::test]
async fn unreachable_refresh_is_reported_as_not_sent() {
    let dir = secrets_dir("unreachable");
    save_credential(&dir, "gadget-d.json", &stored("RAW-D")).unwrap();
    let root = dead_root().await;
    let err = refresh_device_token(&root, &dir, "gadget-d.json")
        .await
        .unwrap_err();
    assert_eq!(
        err,
        MuseError::Refresh {
            status: None,
            may_have_rotated: false
        }
    );
}

#[tokio::test]
async fn wake_sends_bearer_and_vm_id_and_reports_status() {
    let (root, log) = spawn((200, "{}"), (503, "{}", Some("7"))).await;
    let answer = wake_vm(&root, "ACC-W", "vm-9").await.unwrap();
    assert_eq!(
        answer,
        WakeAnswer {
            status: Some(503),
            retry_after_s: Some(7)
        }
    );
    let seen = log.lock().unwrap().clone();
    assert_eq!(seen[0].path, "/vm/wake");
    assert_eq!(seen[0].authorization, "Bearer ACC-W");
    assert_eq!(seen[0].api_version, "1.0.0");
    assert_eq!(seen[0].body, r#"{"vm_id":"vm-9"}"#);

    let (root, _) = spawn((200, "{}"), (200, "{}", None)).await;
    let ok = wake_vm(&root, "ACC-W", "vm-9").await.unwrap();
    assert_eq!(
        ok,
        WakeAnswer {
            status: Some(200),
            retry_after_s: None
        }
    );
}

#[tokio::test]
async fn wake_without_a_response_reports_no_status() {
    let root = dead_root().await;
    let answer = wake_vm(&root, "ACC-W", "vm-9").await.unwrap();
    assert_eq!(
        answer,
        WakeAnswer {
            status: None,
            retry_after_s: None
        }
    );
}

#[test]
fn api_root_must_be_https_or_loopback_without_user_info() {
    assert!(validate_api_root("https://api.example.com").is_ok());
    assert!(validate_api_root("http://127.0.0.1:9").is_ok());
    assert!(validate_api_root("http://localhost:9").is_ok());
    assert!(validate_api_root("http://api.example.com").is_err());
    assert!(validate_api_root("https://user:pw@api.example.com").is_err());
    assert!(validate_api_root("ftp://api.example.com").is_err());
}

#[test]
fn credential_reference_must_be_a_plain_file_name() {
    let dir = secrets_dir("refs");
    assert!(matches!(
        load_credential(&dir, "../escape.json"),
        Err(MuseError::Invalid(_))
    ));
    assert!(matches!(
        save_credential(&dir, "a/b.json", &stored("x")),
        Err(MuseError::Invalid(_))
    ));
}

#[cfg(unix)]
#[test]
fn credential_file_must_be_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = secrets_dir("perm");
    save_credential(&dir, "gadget-p.json", &stored("SECRET-PERM-TOKEN")).unwrap();
    let path = dir.join("gadget-p.json");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let err = load_credential(&dir, "gadget-p.json").unwrap_err();
    assert!(matches!(err, MuseError::Credential(_)), "{err:?}");
    assert!(!err.to_string().contains("SECRET-PERM-TOKEN"), "{err}");
}

/// Item 4 for phase 1: no credential value appears in `Debug`, `Display`, or an
/// error, including when the server echoes the refresh token back or the file
/// is malformed. Phase 1 has no tool that reads credential files.
#[tokio::test]
async fn credentials_never_appear_in_debug_or_errors() {
    let dir = secrets_dir("secrecy");
    let cred = MuseCredential {
        access_token: Some("ACCESS-VALUE-Q1".into()),
        ..stored("REFRESH-VALUE-Q1")
    };
    let rendered = format!("{cred:?}");
    for secret in [
        "REFRESH-VALUE-Q1",
        "ACCESS-VALUE-Q1",
        "sdk-1",
        "dev-1",
        "vm-1",
    ] {
        assert!(!rendered.contains(secret), "{rendered}");
    }

    // Malformed file: the parse error must not echo its contents.
    std::fs::write(dir.join("gadget-m.json"), b"not json REFRESH-VALUE-Q1").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            dir.join("gadget-m.json"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
    let err = load_credential(&dir, "gadget-m.json").unwrap_err();
    assert!(!err.to_string().contains("REFRESH-VALUE-Q1"), "{err}");
    assert!(!format!("{err:?}").contains("REFRESH-VALUE-Q1"), "{err:?}");

    // Server echoes the presented refresh token in a 401 body; it must not surface.
    save_credential(&dir, "gadget-e.json", &stored("REFRESH-VALUE-Q1")).unwrap();
    let (root, _) = spawn(
        (401, r#"{"echo":"Bearer hatch_refresh:REFRESH-VALUE-Q1"}"#),
        (200, "{}", None),
    )
    .await;
    let err = refresh_device_token(&root, &dir, "gadget-e.json")
        .await
        .unwrap_err();
    assert!(!err.to_string().contains("REFRESH-VALUE-Q1"), "{err}");
    assert!(!format!("{err:?}").contains("REFRESH-VALUE-Q1"), "{err:?}");
}
