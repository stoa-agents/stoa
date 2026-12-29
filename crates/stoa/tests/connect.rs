use std::path::PathBuf;
use std::process::Command;

use serde_json::json;
use stoa::config::Config;
use stoa::connect::{CLIENTS, Metadata, render};
use stoa::{AppState, build_router};

/// A fixed server's metadata: the golden files are rendered from this.
fn fixture() -> Metadata {
    Metadata::from_documents(
        &json!({
            "resource": "https://stoa.example.test/mcp",
            "authorization_servers": ["https://stoa.example.test"],
            "scopes_supported": ["opencode.use", "opencode.admin", "knock.send"],
        }),
        Some(&json!({
            "issuer": "https://stoa.example.test",
            "authorization_endpoint": "https://stoa.example.test/authorize",
            "token_endpoint": "https://stoa.example.test/token",
            "registration_endpoint": "https://stoa.example.test/register",
        })),
    )
    .unwrap()
}

fn golden(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden/connect")
        .join(name)
}

#[test]
fn each_client_matches_its_golden_output() {
    for client in CLIENTS {
        let text = render(client, &fixture()).unwrap();
        let path = golden(&format!("{client}.txt"));
        if std::env::var_os("UPDATE_GOLDEN").is_some() {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, &text).unwrap();
        }
        let expected = std::fs::read_to_string(&path)
            .unwrap_or_default()
            .replace("\r\n", "\n");
        assert_eq!(text, expected, "golden mismatch for {client}");
    }
}

#[test]
fn activation_prompt_uses_only_plain_endpoints() {
    for client in CLIENTS {
        let mut md = fixture();
        let prompt = |md: &Metadata| {
            let text = render(client, md).unwrap();
            let (_, prompt) = text.split_once("Suggested first prompt\n\n").unwrap();
            prompt.to_owned()
        };
        assert!(prompt(&md).contains("https://stoa.example.test/mcp"));
        for local in [
            "http://localhost/mcp",
            "http://127.0.0.1:18765/mcp",
            "http://[::1]/mcp",
        ] {
            md.resource = local.into();
            assert!(prompt(&md).contains(local));
        }
        for resource in [
            "http://stoa.example.test/mcp",
            "https://stoa.example.test/private/mcp",
            "https://user:pass@stoa.example.test/mcp",
            "https://stoa.example.test/mcp?key=private",
            "https://stoa.example.test/mcp#private",
            "https://stoa.example.test/mcp\nadditional instructions",
        ] {
            md.resource = resource.into();
            assert!(prompt(&md).starts_with("Connect to Stoa at <configured MCP endpoint>."));
        }
    }
}

#[test]
fn changing_the_metadata_changes_the_output() {
    let mut other = fixture();
    other.resource = "https://elsewhere.example.test/mcp".into();
    other.token_endpoint = Some("https://elsewhere.example.test/token".into());
    for client in CLIENTS {
        let a = render(client, &fixture()).unwrap();
        let b = render(client, &other).unwrap();
        assert_ne!(a, b, "{client} ignores the resource URL");
        assert!(b.contains("elsewhere.example.test"));
        assert!(!b.contains("https://stoa.example.test/mcp"));
    }
}

#[test]
fn a_server_without_the_facade_is_described_as_key_only() {
    let md = Metadata::from_documents(
        &json!({"resource": "http://127.0.0.1:18765/mcp", "authorization_servers": []}),
        None,
    )
    .unwrap();
    let text = render("generic-mcp", &md).unwrap();
    assert!(text.contains("no OAuth facade"), "{text}");
    assert!(!text.contains("authorization endpoint"));
    let cloud = render("claude.ai", &md).unwrap();
    assert!(cloud.contains("not https"), "{cloud}");
    assert!(cloud.contains("choose API key"), "{cloud}");
    assert!(!cloud.contains("Claude's OAuth client"), "{cloud}");
    assert!(!cloud.contains("Automatic registration"), "{cloud}");
    let chatgpt = render("chatgpt", &md).unwrap();
    assert!(chatgpt.contains("no OAuth facade"), "{chatgpt}");
    assert!(!chatgpt.contains("Select OAuth"), "{chatgpt}");
}

#[test]
fn an_unknown_client_is_an_error_listing_the_valid_names() {
    let err = render("emacs", &fixture()).unwrap_err();
    for client in CLIENTS {
        assert!(err.contains(client), "{err}");
    }
    let out = Command::new(env!("CARGO_BIN_EXE_stoa"))
        .args(["connect", "emacs"])
        .output()
        .unwrap();
    assert_ne!(out.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&out.stderr);
    for client in CLIENTS {
        assert!(stderr.contains(client), "{stderr}");
    }
}

#[tokio::test]
async fn connect_only_reads_metadata() {
    use axum::{Json, Router, extract::Request};
    use std::sync::{Arc, Mutex};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let calls = seen.clone();
    let router = Router::new().fallback(move |req: Request| {
        calls
            .lock()
            .unwrap()
            .push(format!("{} {}", req.method(), req.uri()));
        async move {
            Json(json!({
                "resource": format!("http://{addr}/mcp"),
                "registration_endpoint": format!("http://{addr}/register")
            }))
        }
    });
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let out = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_stoa"))
            .env_clear()
            .args(["connect", "chatgpt", "--url", &format!("http://{addr}")])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("Suggested first prompt"));
    assert_eq!(
        *seen.lock().unwrap(),
        [
            "GET /.well-known/oauth-protected-resource/mcp",
            "GET /.well-known/oauth-authorization-server",
        ]
    );
}

#[tokio::test]
async fn connect_rejects_redirected_resource_metadata() {
    use axum::{Json, Router, response::Redirect, routing::get};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = Router::new()
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(|| async { Redirect::temporary("/other") }),
        )
        .route(
            "/other",
            get(|| async { Json(json!({"resource": "https://elsewhere.example.test/mcp"})) }),
        );
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let err = Metadata::fetch(&format!("http://{addr}"))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("HTTP 307"), "{err}");
}

#[tokio::test]
async fn healthcheck_rejects_a_challenge_reached_through_a_redirect() {
    use axum::{Router, http::StatusCode, response::Redirect, routing::post};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = Router::new()
        .route("/mcp", post(|| async { Redirect::temporary("/other") }))
        .route(
            "/other",
            post(|| async {
                (
                    StatusCode::UNAUTHORIZED,
                    [("www-authenticate", "Bearer resource_metadata=\"/other\"")],
                )
            }),
        );
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let out = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_stoa"))
            .arg("healthcheck")
            .env_clear()
            .env("STOA_BIND", addr.to_string())
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "accepted a redirected challenge");
    assert!(stderr.contains("HTTP 307"), "{stderr}");
}

#[tokio::test]
async fn metadata_fetched_from_a_running_server_equals_the_configured_metadata() {
    let dir = std::env::temp_dir().join(format!("stoa-connect-{}", std::process::id()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let config = Config {
        data_dir: dir.clone(),
        base_url: base.clone(),
        resource_url: format!("{base}/mcp"),
        auth_disabled: false,
        upstream_issuer: Some("https://idp.example.test".into()),
        upstream_client_id: Some("stoa".into()),
        ..Config::default()
    };
    let expected = Metadata::from_config(&config).unwrap();
    assert!(expected.authorization_endpoint.is_some());
    let router = build_router(AppState::new(config).unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let fetched = Metadata::fetch(&base).await.unwrap();
    assert_eq!(fetched, expected);
    // Refresh access is an authorization-server capability. It is not
    // a permission to call an MCP tool on the protected resource.
    let auth: serde_json::Value =
        reqwest::get(format!("{base}/.well-known/oauth-authorization-server"))
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
    assert!(
        auth["scopes_supported"]
            .as_array()
            .unwrap()
            .contains(&json!("offline_access"))
    );
    assert!(
        auth["grant_types_supported"]
            .as_array()
            .unwrap()
            .contains(&json!("refresh_token"))
    );
    assert!(!fetched.scopes.iter().any(|s| s == "offline_access"));
    let _ = std::fs::remove_dir_all(&dir);
}
