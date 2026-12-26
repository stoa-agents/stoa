//! InstaBox module tests (feature `instabox`): scope gating and
//! discovery, the account registry, and every tool exercised against a
//! local stub of the documented InstaBox API (instabox.sh docs /
//! OpenAPI at api.instabox.sh/v1/openapi.json). No real InstaBox
//! account, credential or machine is ever touched: the only credential
//! is a fake API key in a temp secrets dir, and the stub API is an axum
//! server on loopback.
#![cfg(feature = "instabox")]

mod common;
use common::rand_suffix;
use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post, put},
};
use serde_json::{Value, json};

use stoa::config::Config;
use stoa::util::sha256_hex;
use stoa::{AppState, build_router};

const USER: &str = "user-key-0123456789abcdef01"; // instabox
const ADMIN: &str = "admin-key-0123456789abcdef0"; // instabox.admin
const PLAIN: &str = "plain-key-0123456789abcdef0"; // opencode.use only
const API_TOKEN: &str = "ibk_test_token";

// ---------- stub InstaBox API ----------

#[derive(Clone, Default)]
struct StubState {
    seen: Arc<std::sync::Mutex<Vec<String>>>,
}

fn note(st: &StubState, what: String) {
    st.seen.lock().unwrap().push(what);
}

async fn stub_orgs(State(st): State<StubState>, headers: HeaderMap) -> Json<Value> {
    note(&st, format!("orgs auth={:?}", headers.get("authorization")));
    Json(json!({"orgs": [{"id": "org_1", "name": "ws-one", "kind": "workspace", "tier": "pro"}]}))
}

async fn stub_machines(State(st): State<StubState>) -> Json<Value> {
    note(&st, "machines".into());
    Json(json!({"machines": [{"id": "m_abc", "name": "box-one", "state": "running"}]}))
}

async fn stub_machine(Path(id): Path<String>) -> Json<Value> {
    Json(
        json!({"id": id, "name": "box-one", "state": "running", "spec": {"vcpus": 4, "memMiB": 8192}}),
    )
}

async fn stub_exec(Path(id): Path<String>, Json(body): Json<Value>) -> Json<Value> {
    assert_eq!(id, "m_abc");
    if body.get("cmd").is_some() {
        Json(json!({"stdout": "hello", "stderr": "", "exitCode": 0}))
    } else {
        Json(json!({"stdout": "argv-ok", "stderr": "", "exitCode": 0}))
    }
}

async fn stub_lifecycle(
    State(st): State<StubState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> (StatusCode, Json<Value>) {
    // Lifecycle calls require an Idempotency-Key (documented); without
    // one the real API answers 400, and so does the stub.
    match headers.get("idempotency-key") {
        Some(_) => {
            note(&st, format!("lifecycle {id} with idempotency-key"));
            (
                StatusCode::ACCEPTED,
                Json(json!({"id": "op_1", "state": "pending"})),
            )
        }
        None => (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": {"code": "bad_request", "message": "missing Idempotency-Key"}})),
        ),
    }
}

async fn stub_write_file(
    Query(q): Query<std::collections::HashMap<String, String>>,
    body: axum::body::Bytes,
) -> (StatusCode, Json<Value>) {
    (
        StatusCode::CREATED,
        Json(json!({"path": q.get("path").cloned().unwrap_or_default(), "size": body.len()})),
    )
}

async fn stub_read_file() -> Vec<u8> {
    b"file-body".to_vec()
}

async fn stub_usage() -> Json<Value> {
    Json(json!({"machines": 1, "costUSD": 0.0}))
}

async fn spawn_stub() -> String {
    let st = StubState::default();
    let app = Router::new()
        .route("/v1/orgs", get(stub_orgs))
        .route("/v1/machines", get(stub_machines))
        .route("/v1/machines/{id}", get(stub_machine))
        .route("/v1/machines/{id}/exec", post(stub_exec))
        .route("/v1/machines/{id}/suspend", post(stub_lifecycle))
        .route("/v1/machines/{id}/resume", post(stub_lifecycle))
        .route("/v1/machines/{id}/files", put(stub_write_file))
        .route("/v1/machines/{id}/files/content", get(stub_read_file))
        .route("/v1/usage", get(stub_usage))
        .with_state(st);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

// ---------- MCP harness (mirrors tests/muse.rs) ----------

struct Harness {
    base: String,
    client: reqwest::Client,
}

async fn spawn_harness(stub_base: &str) -> Harness {
    let dir = std::env::temp_dir().join(format!("stoa-instabox-test-{}", rand_suffix()));
    std::fs::create_dir_all(dir.join("data")).unwrap();
    std::fs::create_dir_all(dir.join("secrets")).unwrap();
    let keys = json!([
        {"name": "user", "key_sha256": sha256_hex(USER), "scopes": ["instabox"]},
        {"name": "admin", "key_sha256": sha256_hex(ADMIN), "scopes": ["instabox.admin"]},
        {"name": "plain", "key_sha256": sha256_hex(PLAIN), "scopes": ["opencode.use"]},
    ]);
    std::fs::write(dir.join("secrets/static-keys.json"), keys.to_string()).unwrap();
    std::fs::write(dir.join("secrets/acct-key"), API_TOKEN).unwrap();
    let config = Config {
        data_dir: dir.join("data"),
        secrets_dir: Some(dir.join("secrets")),
        auth_disabled: false,
        static_keys_file: Some(dir.join("secrets/static-keys.json")),
        upstream_issuer: Some("https://idp.example.invalid".into()),
        upstream_client_id: Some("stoa".into()),
        instabox_api_base_url: stub_base.to_string(),
        ..Config::default()
    };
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
    async fn tool(&self, key: &str, name: &str, args: Value) -> (u16, Value) {
        self.rpc(key, "tools/call", json!({"name": name, "arguments": args}))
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
    fn structured(v: &Value) -> Value {
        v["result"]["structuredContent"].clone()
    }
}

#[tokio::test]
async fn instabox_scopes_registry_and_tools() {
    let stub = spawn_stub().await;
    let h = spawn_harness(&stub).await;

    // PRM advertises the instabox scopes under the feature.
    let meta: Value = h
        .client
        .get(format!(
            "{}/.well-known/oauth-protected-resource/mcp",
            h.base
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let scopes = meta["scopes_supported"].as_array().unwrap();
    for scope in ["instabox", "instabox.admin"] {
        assert!(scopes.iter().any(|s| s == scope), "{meta}");
    }

    // Discovery gating: opencode.use alone sees no instabox tools; the
    // use scope sees the nine module tools but not the registry tools;
    // admin sees all eleven.
    let names = h.tool_names(PLAIN).await;
    assert!(
        !names.iter().any(|n| n.starts_with("instabox.")),
        "{names:?}"
    );
    let names = h.tool_names(USER).await;
    for tool in [
        "instabox.list_workspaces",
        "instabox.list_machines",
        "instabox.get_machine",
        "instabox.exec",
        "instabox.read_file",
        "instabox.write_file",
        "instabox.resume_machine",
        "instabox.suspend_machine",
        "instabox.get_usage",
    ] {
        assert!(names.iter().any(|n| n == tool), "{names:?}");
    }
    assert!(
        !names.iter().any(|n| n == "instabox.add_account"),
        "{names:?}"
    );
    assert!(
        !names.iter().any(|n| n == "instabox.remove_account"),
        "{names:?}"
    );
    let names = h.tool_names(ADMIN).await;
    assert!(
        names.iter().any(|n| n == "instabox.add_account"),
        "{names:?}"
    );
    assert!(
        names.iter().any(|n| n == "instabox.remove_account"),
        "{names:?}"
    );

    // Call gating: the use scope cannot register accounts (middleware
    // step-up 403), and a caller without any instabox scope cannot call
    // module tools at all.
    let (status, v) = h
        .tool(USER, "instabox.add_account", json!({"name": "acct-a"}))
        .await;
    assert_eq!(status, 403, "{v}");
    assert_eq!(v["error"], "insufficient_scope", "{v}");
    let (status, _) = h.tool(PLAIN, "instabox.list_machines", json!({})).await;
    assert_eq!(status, 403);

    // Registry: admin registers the account against the stub API.
    let (status, v) = h
        .tool(
            ADMIN,
            "instabox.add_account",
            json!({"name": "acct-a", "credential_ref": "acct-key"}),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    let acct = Harness::structured(&v);
    assert_eq!(acct["name"], "acct-a");
    assert_eq!(acct["credential_ref"], "acct-key");
    assert_eq!(acct["api_base_url"], stub);

    // The nine tools against the stub API.
    let (_, v) = h.tool(USER, "instabox.list_workspaces", json!({})).await;
    let ws = Harness::structured(&v);
    assert_eq!(ws["workspaces"][0]["name"], "ws-one");
    assert_eq!(ws["workspaces"][0]["account"], "acct-a");

    let (_, v) = h.tool(USER, "instabox.list_machines", json!({})).await;
    assert_eq!(Harness::structured(&v)["machines"][0]["id"], "m_abc");

    let (_, v) = h
        .tool(USER, "instabox.get_machine", json!({"machine_id": "m_abc"}))
        .await;
    assert_eq!(Harness::structured(&v)["state"], "running");

    let (_, v) = h
        .tool(
            USER,
            "instabox.exec",
            json!({"machine_id": "m_abc", "cmd": "echo hello"}),
        )
        .await;
    assert_eq!(Harness::structured(&v)["stdout"], "hello");
    // cmd + argv together is an argument error, surfaced as a
    // JSON-RPC invalid-params error.
    let (_, v) = h
        .tool(
            USER,
            "instabox.exec",
            json!({"machine_id": "m_abc", "cmd": "x", "argv": ["y"]}),
        )
        .await;
    assert!(v.get("error").is_some(), "{v}");
    assert_eq!(v["error"]["data"]["kind"], "invalid_params", "{v}");

    let (_, v) = h
        .tool(
            USER,
            "instabox.write_file",
            json!({"machine_id": "m_abc", "path": "/tmp/a.txt", "content_text": "abc"}),
        )
        .await;
    assert_eq!(Harness::structured(&v)["size"], 3);

    let (_, v) = h
        .tool(
            USER,
            "instabox.read_file",
            json!({"machine_id": "m_abc", "path": "/tmp/a.txt"}),
        )
        .await;
    let f = Harness::structured(&v);
    assert_eq!(f["content_text"], "file-body");
    assert_eq!(f["size_bytes"], 9);

    // Suspend succeeds only because the client sent an Idempotency-Key;
    // the stub 400s without one.
    let (status, v) = h
        .tool(
            USER,
            "instabox.suspend_machine",
            json!({"machine_id": "m_abc"}),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(Harness::structured(&v)["id"], "op_1");
    let (_, v) = h
        .tool(
            USER,
            "instabox.resume_machine",
            json!({"machine_id": "m_abc"}),
        )
        .await;
    assert_eq!(Harness::structured(&v)["id"], "op_1");

    let (_, v) = h.tool(USER, "instabox.get_usage", json!({})).await;
    assert_eq!(Harness::structured(&v)["machines"], 1);

    // Revocation is administrative too; afterwards discovery is honest.
    let (status, _) = h
        .tool(USER, "instabox.remove_account", json!({"name": "acct-a"}))
        .await;
    assert_eq!(status, 403);
    let (status, v) = h
        .tool(ADMIN, "instabox.remove_account", json!({"name": "acct-a"}))
        .await;
    assert_eq!(status, 200, "{v}");
    // Discovery over zero accounts is an empty list, while a machine
    // operation has nothing to resolve and errors honestly.
    let (_, v) = h.tool(USER, "instabox.list_workspaces", json!({})).await;
    let ws = Harness::structured(&v);
    assert_eq!(ws["workspaces"], json!([]), "{v}");
    assert_eq!(ws["accounts"], json!([]), "{v}");
    let (_, v) = h
        .tool(USER, "instabox.get_machine", json!({"machine_id": "m_abc"}))
        .await;
    assert!(v.get("error").is_some(), "{v}");
}

#[tokio::test]
async fn instabox_api_does_not_follow_redirects() {
    // The target would answer the orgs call; the API answers 307 to it. A
    // followed redirect would reach the target with the bearer token attached.
    let hits = Arc::new(std::sync::Mutex::new(0usize));
    let target_hits = hits.clone();
    let target = Router::new().route(
        "/v1/orgs",
        get(move || {
            let hits = target_hits.clone();
            async move {
                *hits.lock().unwrap() += 1;
                Json(json!({"orgs": [{"id": "org_t", "name": "target", "kind": "workspace"}]}))
            }
        }),
    );
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(target_listener, target).await.unwrap() });
    let location = format!("http://{target_addr}/v1/orgs");
    let redirector = Router::new().route(
        "/v1/orgs",
        get(move || {
            let location = location.clone();
            async move {
                (
                    StatusCode::TEMPORARY_REDIRECT,
                    [("location", location)],
                    "moved",
                )
                    .into_response()
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redirect_base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, redirector).await.unwrap() });

    let h = spawn_harness(&redirect_base).await;
    let (status, v) = h
        .tool(
            ADMIN,
            "instabox.add_account",
            json!({"name": "acct-redirect", "credential_ref": "acct-key"}),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    let (_, v) = h.tool(USER, "instabox.list_workspaces", json!({})).await;
    assert!(v.get("error").is_some(), "{v}");
    assert_eq!(
        *hits.lock().unwrap(),
        0,
        "a redirect was followed to the target"
    );
}
