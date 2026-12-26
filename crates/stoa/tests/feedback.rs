//! Feedback module tests (feature `feedback`): discovery gating, scope
//! gating, the content check, the per-client rate limit and a valid
//! submission, all against a loopback stub of the GitHub issues API. No
//! real GitHub account, token or repository is ever touched: the token is a
//! fake value in a temp secrets dir.
#![cfg(feature = "feedback")]

mod common;
use common::rand_suffix;
use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::post,
};
use serde_json::{Value, json};

use stoa::config::Config;
use stoa::util::sha256_hex;
use stoa::{AppState, build_router};

const FEEDBACK: &str = "feedback-key-0123456789abcdef"; // feedback.use
const OTHER: &str = "other-key-0123456789abcdef0"; // feedback.use, second client
const PLAIN: &str = "plain-key-0123456789abcdef0"; // opencode.use only
const TOKEN: &str = "stub-token-0123456789abcdef";
const REPO: &str = "owner-x/triage";

// ---------- stub GitHub issues API ----------

#[derive(Clone, Default)]
struct Stub {
    /// (path, authorization header, request body) per received creation.
    seen: Arc<Mutex<Vec<(String, String, Value)>>>,
}

async fn stub_create(
    State(st): State<Stub>,
    Path((owner, name)): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    st.seen
        .lock()
        .unwrap()
        .push((format!("{owner}/{name}"), auth, body));
    (
        StatusCode::CREATED,
        Json(json!({"number": 7, "html_url": "https://example.invalid/issues/7"})),
    )
}

async fn spawn_stub() -> (String, Stub) {
    let st = Stub::default();
    let app = Router::new()
        .route("/repos/{owner}/{name}/issues", post(stub_create))
        .with_state(st.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), st)
}

// ---------- MCP harness (mirrors tests/instabox.rs) ----------

struct Harness {
    base: String,
    client: reqwest::Client,
}

/// `configured`: the stub base and rate limit to configure the module with;
/// `None` leaves the module off.
async fn spawn_harness(configured: Option<(&str, u32)>) -> Harness {
    let dir = std::env::temp_dir().join(format!("stoa-feedback-test-{}", rand_suffix()));
    std::fs::create_dir_all(dir.join("data")).unwrap();
    std::fs::create_dir_all(dir.join("secrets")).unwrap();
    let keys = json!([
        {"name": "feedback", "key_sha256": sha256_hex(FEEDBACK), "scopes": ["feedback.use"]},
        {"name": "other", "key_sha256": sha256_hex(OTHER), "scopes": ["feedback.use"]},
        {"name": "plain", "key_sha256": sha256_hex(PLAIN), "scopes": ["opencode.use"]},
    ]);
    std::fs::write(dir.join("secrets/static-keys.json"), keys.to_string()).unwrap();
    std::fs::write(dir.join("secrets/gh-token"), format!("{TOKEN}\n")).unwrap();
    let mut config = Config {
        data_dir: dir.join("data"),
        secrets_dir: Some(dir.join("secrets")),
        auth_disabled: false,
        static_keys_file: Some(dir.join("secrets/static-keys.json")),
        upstream_issuer: Some("https://idp.example.invalid".into()),
        upstream_client_id: Some("stoa".into()),
        ..Config::default()
    };
    if let Some((base, rate)) = configured {
        config.feedback_repo = Some(REPO.into());
        config.feedback_token_file = Some(dir.join("secrets/gh-token"));
        config.feedback_api_base_url = base.to_string();
        config.feedback_rate_per_hour = rate;
    }
    let state = AppState::new(config).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, build_router(state)).await.unwrap();
    });
    Harness {
        base: format!("http://{addr}"),
        client: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
    }
}

impl Harness {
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
    async fn file_issue(&self, key: &str, kind: &str, title: &str, body: &str) -> (u16, Value) {
        self.rpc(
            key,
            "tools/call",
            json!({"name": "feedback.file_issue",
                   "arguments": {"kind": kind, "title": title, "body": body}}),
        )
        .await
    }
    async fn tool_names(&self, key: &str) -> Vec<String> {
        let (status, v) = self.rpc(key, "tools/list", json!({})).await;
        assert_eq!(status, 200, "{v}");
        v["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str().map(|s| s.to_string()))
            .collect()
    }
}

#[tokio::test]
async fn feedback_tool_is_absent_until_configured() {
    // Off: the scoped caller does not see the tool and cannot call it.
    let off = spawn_harness(None).await;
    let names = off.tool_names(FEEDBACK).await;
    assert!(
        !names.iter().any(|n| n == "feedback.file_issue"),
        "{names:?}"
    );
    let (_, v) = off.file_issue(FEEDBACK, "bug", "a title", "a body").await;
    assert!(v.get("error").is_some(), "{v}");
    assert_eq!(v["error"]["data"]["kind"], "unavailable", "{v}");

    // On: the scoped caller sees it; a caller without the scope does not,
    // and calling it without the scope is refused by the scope gate.
    let (stub, _) = spawn_stub().await;
    let on = spawn_harness(Some((&stub, 5))).await;
    let names = on.tool_names(FEEDBACK).await;
    assert!(
        names.iter().any(|n| n == "feedback.file_issue"),
        "{names:?}"
    );
    let names = on.tool_names(PLAIN).await;
    assert!(
        !names.iter().any(|n| n.starts_with("feedback.")),
        "{names:?}"
    );
    let (status, v) = on.file_issue(PLAIN, "bug", "a title", "a body").await;
    assert_eq!(status, 403, "{v}");
    assert_eq!(v["error"], "insufficient_scope", "{v}");
}

#[tokio::test]
async fn content_with_secret_email_or_local_path_is_refused_upstream_never_sees_it() {
    let (stub, seen) = spawn_stub().await;
    let h = spawn_harness(Some((&stub, 50))).await;
    // Fixtures are assembled at runtime so this file holds no complete
    // secret, person-like mailbox or profile path.
    let token = format!("{}{}", "ghp_", "b".repeat(36));
    let mail = ["jane.doe", "@", "contact-desk", ".org"].concat();
    let profile = ["C:", "\\Users\\", "jdoe", "\\notes.txt"].concat();
    for body in [
        format!("the token {token} leaked"),
        format!("reach me at {mail}"),
        format!("the file is at {profile}"),
    ] {
        let (_, v) = h.file_issue(FEEDBACK, "bug", "refused title", &body).await;
        assert_eq!(v["error"]["data"]["kind"], "refused", "{v}");
        let msg = v["error"]["message"].as_str().unwrap_or("");
        assert!(!msg.contains(&token) && !msg.contains(&mail), "{v}");
    }
    assert!(seen.seen.lock().unwrap().is_empty(), "upstream was called");
}

#[tokio::test]
async fn valid_submission_creates_one_issue_in_the_configured_repository() {
    let (stub, seen) = spawn_stub().await;
    let h = spawn_harness(Some((&stub, 5))).await;
    let (status, v) = h
        .rpc(
            FEEDBACK,
            "tools/call",
            json!({"name": "feedback.file_issue", "arguments": {
                "kind": "gap",
                "title": "Tool list lacks a retry hint",
                "body": "Steps: call the tool twice. Expected a retry hint."
            }}),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    let sc = &v["result"]["structuredContent"];
    assert_eq!(sc["number"], 7, "{v}");
    assert_eq!(sc["repo"], REPO, "{v}");

    let seen = seen.seen.lock().unwrap();
    assert_eq!(seen.len(), 1, "{seen:?}");
    let (path, auth, body) = &seen[0];
    assert_eq!(path, REPO);
    assert_eq!(auth, &format!("Bearer {TOKEN}"));
    assert_eq!(body["title"], "Tool list lacks a retry hint");
    let text = body["body"].as_str().unwrap();
    assert!(text.starts_with("Kind: gap\n\n"), "{text}");
    assert!(!text.contains(TOKEN), "token leaked into the issue body");
}

#[tokio::test]
async fn invalid_fields_are_refused_before_upstream() {
    let (stub, seen) = spawn_stub().await;
    let h = spawn_harness(Some((&stub, 50))).await;
    for (kind, title, body) in [
        ("rant", "a title", "a body"),
        ("bug", "two\nlines", "a body"),
        ("bug", "   ", "a body"),
        ("bug", "a title", "   "),
    ] {
        let (_, v) = h.file_issue(FEEDBACK, kind, title, body).await;
        assert_eq!(v["error"]["data"]["kind"], "invalid_params", "{v}");
    }
    assert!(seen.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn rate_limit_is_enforced_per_client() {
    let (stub, seen) = spawn_stub().await;
    let h = spawn_harness(Some((&stub, 2))).await;
    for _ in 0..2 {
        let (_, v) = h.file_issue(FEEDBACK, "bug", "a title", "a body").await;
        assert!(v.get("error").is_none(), "{v}");
    }
    let (_, v) = h.file_issue(FEEDBACK, "bug", "a title", "a body").await;
    assert_eq!(v["error"]["data"]["kind"], "rate_limited", "{v}");

    // A different client is counted separately.
    let (_, v) = h.file_issue(OTHER, "bug", "a title", "a body").await;
    assert!(v.get("error").is_none(), "{v}");
    assert_eq!(seen.seen.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn mentions_are_neutralized_and_redirects_are_not_followed() {
    // The upstream answers 307 to a second stub: the token must not follow.
    let (target, target_seen) = spawn_stub().await;
    let redirect_to = format!("{target}/repos/{REPO}/issues");
    let app = Router::new().route(
        "/repos/{owner}/{name}/issues",
        post(move || {
            let loc = redirect_to.clone();
            async move { (StatusCode::TEMPORARY_REDIRECT, [("location", loc)]) }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redirector = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let h = spawn_harness(Some((&redirector, 5))).await;
    let (_, v) = h.file_issue(FEEDBACK, "bug", "a title", "a body").await;
    assert_eq!(v["error"]["data"]["kind"], "unavailable", "{v}");
    assert!(
        target_seen.seen.lock().unwrap().is_empty(),
        "redirect followed"
    );

    // @mentions and issue references reach the upstream defused.
    let (stub, seen) = spawn_stub().await;
    let h = spawn_harness(Some((&stub, 5))).await;
    let (_, v) = h
        .file_issue(FEEDBACK, "bug", "see #5 @victim", "cc @victim and #9")
        .await;
    assert!(v.get("error").is_none(), "{v}");
    let seen = seen.seen.lock().unwrap();
    let (_, _, body) = &seen[0];
    let all = format!("{}{}", body["title"], body["body"]);
    for raw in ["@victim", "#5", "#9"] {
        assert!(!all.contains(raw), "{raw} reached the upstream: {all}");
    }
}
