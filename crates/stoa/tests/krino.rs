//! Krino module tests (feature `krino`): scope gating and discovery, the
//! instance registry, native operator MCP handshake/tool calls, exact
//! route allowlisting, safe projections, read-only default writes gating,
//! URL/transport validation and error mapping. No real Krino instance,
//! credential or network endpoint is touched: the operator MCP is a local
//! axum stub on loopback with a fake key in a temp secrets dir.
#![cfg(feature = "krino")]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::post,
};
use serde_json::{Value, json};

use stoa::config::Config;
use stoa::krino::MAX_RESPONSE_BYTES;
use stoa::util::sha256_hex;
use stoa::{AppState, build_router};

const USER: &str = "user-key-0123456789abcdef01"; // krino.use
const ADMIN: &str = "admin-key-0123456789abcdef0"; // krino.admin
const PLAIN: &str = "plain-key-0123456789abcdef0"; // opencode.use only
const OPERATOR_KEY: &str = "fake-krino-operator-key-not-real";
const KEY_A: &str = "fake-krino-operator-key-a-not-real";
const KEY_B: &str = "fake-krino-operator-key-b-not-real";
const KEY_DISABLED: &str = "fake-krino-operator-key-disabled-not-real";
const KEY_HTTP_ERROR: &str = "fake-krino-operator-key-http-error-not-real";
const KEY_RPC_ERROR: &str = "fake-krino-operator-key-rpc-error-not-real";
const KEY_OVERSIZE: &str = "fake-krino-operator-key-oversize-not-real";
const KEY_NO_API: &str = "fake-krino-operator-key-no-api-not-real";
const KEY_BAD_JSON: &str = "fake-krino-operator-key-bad-json-not-real";
const KEY_REFUSE_ASSISTANT: &str = "fake-krino-operator-key-refuse-assistant-not-real";
const KEY_ASSISTANT_NO_SESSION: &str = "fake-krino-operator-key-assistant-no-session-not-real";

// ---------- stub Krino operator MCP ----------

#[derive(Clone, Default)]
struct StubState {
    rpc_methods: Arc<Mutex<Vec<String>>>,
    api_calls: Arc<Mutex<Vec<Value>>>,
    bearers: Arc<Mutex<Vec<String>>>,
    saw_origin: Arc<Mutex<bool>>,
}

impl StubState {
    fn api_calls(&self) -> Vec<Value> {
        self.api_calls.lock().unwrap().clone()
    }
    fn rpc_methods(&self) -> Vec<String> {
        self.rpc_methods.lock().unwrap().clone()
    }
    fn bearers(&self) -> Vec<String> {
        self.bearers.lock().unwrap().clone()
    }
}

fn rpc_error(id: Value, code: i64, message: &str) -> (StatusCode, Json<Value>) {
    (
        StatusCode::OK,
        Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {"code": code, "message": message}
        })),
    )
}

fn sample_task(id: i64, title: &str) -> Value {
    json!({
        "id": id,
        "code": format!("T-{id}"),
        "title": title,
        "brief": format!("Brief for {title}"),
        "workspace": "/work/project",
        "status": "open",
        "ready": true,
        "priority": "p2",
        "owner_session": null,
        "owner_name": null,
        "agent_name": "Engineer",
        "parent_id": null,
        "depends_on": [],
        "subtasks": [],
        "done_when": "Done when verified",
        "outcome": null,
        "result": null,
        "note": null,
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:00Z",
        "completed_at": null,
        "reviewed": false,
        "origin": "operator",
        // Sensitive/unknown fields that must never survive projection.
        "permissions": "autopilot",
        "handoff": {"secret": "handoff-secret"},
        "route": "/secret-route",
        "model": "secret-model",
        "tool": "secret-tool"
    })
}

fn sample_session(id: &str, name: &str) -> Value {
    json!({
        "id": id,
        "name": name,
        "workspace": "/work/project",
        "origin": "launched",
        "tool": "copilot",
        "model": "secret-model",
        "permissions": "autopilot",
        "parent_id": null,
        "task_id": 1,
        "agent_id": "agent-1",
        "agent_name": "Engineer",
        "state": "running",
        "waiting": null,
        "status": "active",
        "waiting_reason": "active",
        "activity": "Working",
        "activity_at": "2026-01-01T00:00:00Z",
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:00Z",
        "env": {"SECRET_TOKEN": "env-secret"},
        "attention": {"message": "attention-secret"},
        "pending_prompt": "pending-secret"
    })
}

fn stub_api(method: &str, path: &str, body: &Value) -> (u16, Value) {
    let (route, query) = match path.split_once('?') {
        Some((r, q)) => (r, Some(q)),
        None => (path, None),
    };
    match (method, route) {
        ("GET", "/api/health") => (
            200,
            json!({
                "ok": true,
                "service": "krino",
                "version": "0.1.0-stub",
                "secret_extra": "do-not-leak-health"
            }),
        ),
        ("GET", "/api/desk") => (
            200,
            json!({
                "operator": "Secret Operator",
                "settings": {"token": "secret-setting"},
                "needs_you": [{"secret": "secret-approval"}],
                "sessions": [sample_session("secret-session", "Secret Session")],
                "tasks": [
                    sample_task(1, "First mission"),
                    sample_task(2, "Second mission")
                ],
                "agents": [{"secret": "secret-agent"}]
            }),
        ),
        ("GET", "/api/missions/1") => (
            200,
            json!({
                "task": sample_task(1, "First mission"),
                "subtasks": [sample_task(3, "Subtask mission")],
                "messages": [{"text": "secret-message-body"}],
                "evidence": [{"secret": "secret-evidence"}]
            }),
        ),
        ("GET", "/api/missions/500") => (
            500,
            json!({"error": {"code": "INTERNAL_BANG", "message": "e".repeat(5000)}}),
        ),
        ("GET", "/api/missions/999") => (
            404,
            json!({"error": {"code": "NOT_FOUND", "message": "No mission 999"}}),
        ),
        ("GET", "/api/conversations") => match query {
            None => (
                200,
                json!({
                    "conversations": [{
                        "id": "sess-1",
                        "name": "First session",
                        "state": "running",
                        "workspace": "/work/project",
                        "secret": "secret-conversation-field"
                    }],
                    "next": "12"
                }),
            ),
            Some("before=12") => (
                200,
                json!({
                    "conversations": [{
                        "id": "sess-0",
                        "name": "Older session",
                        "state": "idle",
                        "workspace": "/work/project"
                    }],
                    "next": null
                }),
            ),
            Some(_) => (
                400,
                json!({"error": {"code": "BAD_CURSOR", "message": "bad cursor"}}),
            ),
        },
        ("GET", "/api/sessions/sess-1") => (
            200,
            json!({
                "session": sample_session("sess-1", "First session"),
                "runs": [{"secret": "secret-run"}],
                "events": [{"secret": "secret-event"}],
                "questions": [{"secret": "secret-question"}],
                "output": [{"secret": "secret-output"}],
                "children": [],
                "task": sample_task(1, "First mission"),
                "messages": [{"secret": "secret-mail"}],
                "link": "http://secret-link"
            }),
        ),
        ("POST", "/api/missions") => {
            let id = 9;
            let mut task = sample_task(id, body["title"].as_str().unwrap_or("Untitled"));
            task["brief"] = body["brief"].clone();
            if let Some(dw) = body.get("done_when") {
                task["done_when"] = dw.clone();
            }
            task["secret_extra"] = json!("do-not-leak-create-mission");
            (200, json!({"task": task}))
        }
        ("POST", "/api/sessions") => {
            let name = body["name"].as_str().unwrap_or("New session");
            let mut session = sample_session("sess-new", name);
            session["state"] = json!("idle");
            session["status"] = json!("ready");
            session["secret_extra"] = json!("do-not-leak-create-session");
            (200, json!({"session": session}))
        }
        ("POST", "/api/sessions/sess-1/message") => {
            let mut out = json!({"delivery": "resume", "secret_extra": "do-not-leak-delivery"});
            if let Some(rid) = body.get("request_id") {
                out["request_id"] = rid.clone();
                out["session_id"] = json!("sess-1");
            }
            (200, out)
        }
        // Echoes request_id only to verify propagation. This stub does not
        // model native Krino idempotency, replay or conflicting-body behavior.
        ("POST", "/api/assistant/message") => {
            let mut out = json!({
                "session_id": "assistant-sess-1",
                "delivery": "resume",
                "secret_extra": "do-not-leak-assistant-delivery"
            });
            if let Some(rid) = body.get("request_id") {
                out["request_id"] = rid.clone();
            }
            (200, out)
        }
        _ => (
            403,
            json!({"error": {"code": "NOT_ALLOWED", "message": format!("route {method} {path} not allowed")}}),
        ),
    }
}

async fn stub_mcp(
    State(st): State<StubState>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> axum::response::Response {
    if headers.contains_key("origin") {
        *st.saw_origin.lock().unwrap() = true;
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "browser origins are not allowed"})),
        )
            .into_response();
    }
    let host = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if host.is_empty() || host.chars().any(char::is_whitespace) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "host not allowed"})),
        )
            .into_response();
    }
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let token = auth.strip_prefix("Bearer ").unwrap_or("");
    let label = match token {
        OPERATOR_KEY => "stub",
        KEY_A => "alpha",
        KEY_B => "beta",
        KEY_DISABLED => "disabled",
        KEY_HTTP_ERROR => "http-error",
        KEY_RPC_ERROR => "rpc-error",
        KEY_OVERSIZE => "oversize",
        KEY_NO_API => "no-api",
        KEY_BAD_JSON => "bad-json",
        KEY_REFUSE_ASSISTANT => "refuse-assistant",
        KEY_ASSISTANT_NO_SESSION => "assistant-no-session",
        _ => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "unknown operator key"})),
            )
                .into_response();
        }
    };
    st.bearers.lock().unwrap().push(label.to_string());
    if token == KEY_HTTP_ERROR {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "error": {
                    "code": "UPSTREAM_BOOM",
                    "message": "x".repeat(5000)
                }
            })),
        )
            .into_response();
    }
    if token == KEY_OVERSIZE {
        let body = axum::body::Body::from(vec![b'x'; MAX_RESPONSE_BYTES + 1]);
        return axum::response::Response::builder()
            .status(StatusCode::OK)
            .header(axum::http::header::CONTENT_TYPE, "application/json")
            .body(body)
            .unwrap();
    }
    if token == KEY_BAD_JSON {
        return (StatusCode::OK, "not-json").into_response();
    }
    let method = req
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    st.rpc_methods.lock().unwrap().push(method.clone());
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    if token == KEY_RPC_ERROR {
        return rpc_error(id, -32602, &"r".repeat(5000)).into_response();
    }
    let result = match method.as_str() {
        "initialize" => json!({
            "protocolVersion": "2025-06-18",
            "capabilities": {"tools": {"listChanged": false}},
            "serverInfo": {"name": "Krino", "version": "0.1.0-stub"}
        }),
        "tools/list" => {
            if token == KEY_NO_API {
                json!({"tools": [{"name": "other", "inputSchema": {"type": "object"}}]})
            } else {
                json!({"tools": [{"name": "api", "inputSchema": {"type": "object"}}]})
            }
        }
        "tools/call" => {
            let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            if name != "api" {
                return rpc_error(id, -32602, "operator key exposes only api").into_response();
            }
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            st.api_calls.lock().unwrap().push(args.clone());
            let m = args.get("method").and_then(Value::as_str).unwrap_or("");
            let p = args.get("path").and_then(Value::as_str).unwrap_or("");
            if token == KEY_REFUSE_ASSISTANT && p == "/api/assistant/message" {
                let denied = json!({
                    "content": [{
                        "type": "text",
                        "text": "BAD_REQUEST: /api/assistant/message isn't available to the assistant"
                    }],
                    "isError": true
                });
                return (
                    StatusCode::OK,
                    Json(json!({"jsonrpc": "2.0", "id": id, "result": denied})),
                )
                    .into_response();
            }
            if token == KEY_ASSISTANT_NO_SESSION && p == "/api/assistant/message" {
                let payload = json!({
                    "status": 200,
                    "body": {
                        "delivery": "resume",
                        "secret_extra": "do-not-leak-assistant-delivery"
                    }
                });
                let result = json!({
                    "content": [{"type": "text", "text": payload.to_string()}],
                    "isError": false
                });
                return (
                    StatusCode::OK,
                    Json(json!({"jsonrpc": "2.0", "id": id, "result": result})),
                )
                    .into_response();
            }
            let b = args.get("body").cloned().unwrap_or(Value::Null);
            let (status, body) = stub_api(m, p, &b);
            let payload = json!({"status": status, "body": body});
            json!({
                "content": [{"type": "text", "text": payload.to_string()}],
                "isError": false
            })
        }
        _ => return rpc_error(id, -32601, "Method not found").into_response(),
    };
    (
        StatusCode::OK,
        Json(json!({"jsonrpc": "2.0", "id": id, "result": result})),
    )
        .into_response()
}

async fn spawn_stub() -> (String, StubState) {
    let st = StubState::default();
    let app = Router::new()
        .route("/mcp", post(stub_mcp))
        .with_state(st.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), st)
}

async fn spawn_redirect_target() -> (String, Arc<Mutex<usize>>) {
    let hits = Arc::new(Mutex::new(0usize));
    let app_hits = hits.clone();
    let app = Router::new().route(
        "/mcp",
        post(move || {
            let hits = app_hits.clone();
            async move {
                *hits.lock().unwrap() += 1;
                (
                    StatusCode::OK,
                    Json(json!({"jsonrpc": "2.0", "id": 1, "result": {}})),
                )
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}/mcp"), hits)
}

async fn spawn_redirect_stub(location: String) -> String {
    let app = Router::new().route(
        "/mcp",
        post(move || {
            let location = location.clone();
            async move {
                let value = axum::http::header::HeaderValue::from_str(&location).unwrap();
                (
                    StatusCode::TEMPORARY_REDIRECT,
                    [(axum::http::header::LOCATION, value)],
                    "redirect",
                )
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

// ---------- MCP harness (mirrors tests/instabox.rs) ----------

struct Harness {
    base: String,
    client: reqwest::Client,
}

fn new_test_root() -> PathBuf {
    let temp_dir = std::env::temp_dir();
    let root = loop {
        let suffix = rand::random::<u64>();
        let candidate = temp_dir.join(format!("stoa-krino-test-{suffix:016x}"));
        // Claim the root atomically; never reuse another test's database.
        match std::fs::create_dir(&candidate) {
            Ok(()) => break candidate,
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => panic!("could not create {}: {err}", candidate.display()),
        }
    };
    std::fs::create_dir_all(root.join("data")).unwrap();
    std::fs::create_dir_all(root.join("secrets")).unwrap();
    let keys = json!([
        {"name": "user", "key_sha256": sha256_hex(USER), "scopes": ["krino.use"]},
        {"name": "admin", "key_sha256": sha256_hex(ADMIN), "scopes": ["krino.admin"]},
        {"name": "plain", "key_sha256": sha256_hex(PLAIN), "scopes": ["opencode.use"]},
    ]);
    std::fs::write(root.join("secrets/static-keys.json"), keys.to_string()).unwrap();
    for (name, value) in [
        ("krino-key", OPERATOR_KEY),
        ("krino-key-a", KEY_A),
        ("krino-key-b", KEY_B),
        ("krino-key-disabled", KEY_DISABLED),
        ("krino-http-error", KEY_HTTP_ERROR),
        ("krino-rpc-error", KEY_RPC_ERROR),
        ("krino-oversize", KEY_OVERSIZE),
        ("krino-no-api", KEY_NO_API),
        ("krino-bad-json", KEY_BAD_JSON),
        ("krino-refuse-assistant", KEY_REFUSE_ASSISTANT),
        ("krino-assistant-no-session", KEY_ASSISTANT_NO_SESSION),
    ] {
        std::fs::write(root.join("secrets").join(name), value).unwrap();
    }
    std::fs::write(
        root.join("secrets/krino-key-json"),
        json!({"operator_key": KEY_B}).to_string(),
    )
    .unwrap();
    std::fs::write(root.join("secrets/bad-json"), "{not json").unwrap();
    std::fs::write(root.join("secrets/no-key"), r#"{"nope":1}"#).unwrap();
    root
}

async fn spawn_harness_at(
    root: PathBuf,
    allow_loopback_http: bool,
    seed_file: Option<PathBuf>,
) -> Harness {
    let config = Config {
        data_dir: root.join("data"),
        secrets_dir: Some(root.join("secrets")),
        auth_disabled: false,
        static_keys_file: Some(root.join("secrets/static-keys.json")),
        upstream_issuer: Some("https://idp.example.invalid".into()),
        upstream_client_id: Some("stoa".into()),
        krino_allow_loopback_http: allow_loopback_http,
        seed_krino_instances_file: seed_file,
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

async fn spawn_harness(allow_loopback_http: bool) -> Harness {
    spawn_harness_at(new_test_root(), allow_loopback_http, None).await
}

impl Harness {
    async fn rpc(
        &self,
        key: Option<&str>,
        method: &str,
        params: Value,
    ) -> (u16, Value, Option<String>) {
        let mut req = self
            .client
            .post(format!("{}/mcp", self.base))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}));
        if let Some(k) = key {
            req = req.header("authorization", format!("Bearer {k}"));
        }
        let resp = req.send().await.unwrap();
        let status = resp.status().as_u16();
        let challenge = resp
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let text = resp.text().await.unwrap();
        (
            status,
            serde_json::from_str(&text).unwrap_or(json!({"raw": text})),
            challenge,
        )
    }
    async fn tool(&self, key: &str, name: &str, args: Value) -> (u16, Value) {
        let (status, v, _) = self
            .rpc(
                Some(key),
                "tools/call",
                json!({"name": name, "arguments": args}),
            )
            .await;
        (status, v)
    }
    async fn tool_names(&self, key: &str) -> Vec<String> {
        let (status, v, _) = self.rpc(Some(key), "tools/list", json!({})).await;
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
async fn krino_scopes_registry_reads_and_writes_gating() {
    let (stub_base, stub) = spawn_stub().await;
    let h = spawn_harness(true).await;

    // PRM advertises krino scopes under the feature.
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
    for scope in ["krino.use", "krino.admin"] {
        assert!(scopes.iter().any(|s| s == scope), "{meta}");
    }

    // Initial challenge advertises the module use scope.
    let (status, _, challenge) = h.rpc(None, "tools/list", json!({})).await;
    assert_eq!(status, 401);
    assert!(
        challenge.unwrap_or_default().contains("krino.use"),
        "challenge missing krino.use"
    );

    // Discovery gating: opencode.use sees no krino tools; krino.use sees
    // module tools but not registry mutations; krino.admin sees all.
    let names = h.tool_names(PLAIN).await;
    assert!(!names.iter().any(|n| n.starts_with("krino.")), "{names:?}");
    let names = h.tool_names(USER).await;
    for tool in [
        "krino.list_instances",
        "krino.get_health",
        "krino.list_missions",
        "krino.get_mission",
        "krino.list_sessions",
        "krino.get_session",
        "krino.create_mission",
        "krino.create_session",
        "krino.message_assistant",
        "krino.send_session_message",
    ] {
        assert!(names.iter().any(|n| n == tool), "{names:?}");
    }
    assert!(
        !names.iter().any(|n| n == "krino.add_instance"),
        "{names:?}"
    );
    assert!(
        !names.iter().any(|n| n == "krino.remove_instance"),
        "{names:?}"
    );
    let names = h.tool_names(ADMIN).await;
    assert!(names.iter().any(|n| n == "krino.add_instance"), "{names:?}");
    assert!(
        names.iter().any(|n| n == "krino.remove_instance"),
        "{names:?}"
    );
    // krino.admin implies krino.use.
    assert!(
        names.iter().any(|n| n == "krino.list_missions"),
        "{names:?}"
    );

    // Call gating: use cannot register instances, and no krino scope cannot
    // call module tools at all.
    let (status, v) = h
        .tool(
            USER,
            "krino.add_instance",
            json!({"name": "nope", "base_url": stub_base, "credential_ref": "krino-key"}),
        )
        .await;
    assert_eq!(status, 403, "{v}");
    assert_eq!(v["error"], "insufficient_scope", "{v}");
    let (status, _) = h.tool(PLAIN, "krino.list_missions", json!({})).await;
    assert_eq!(status, 403);

    // URL validation: metadata endpoints, non-loopback HTTP, userinfo,
    // query/fragment/path traversal are rejected.
    for bad in [
        "https://169.254.169.254",
        "https://metadata.google.internal",
        "http://example.com",
        "https://user:pass@krino.example.invalid",
        "https://krino.example.invalid?x=1",
        "https://krino.example.invalid#frag",
        "https://krino.example.invalid/base",
        "https://krino.example.invalid/../mcp",
    ] {
        let (_, v) = h
            .tool(
                ADMIN,
                "krino.add_instance",
                json!({"name": "bad", "base_url": bad, "credential_ref": "krino-key", "validate": false}),
            )
            .await;
        assert!(v.get("error").is_some(), "{bad}: {v}");
        assert_eq!(v["error"]["data"]["kind"], "invalid_params", "{bad}: {v}");
    }

    // Missing credential file is rejected during validation, and even
    // when remote validation is skipped.
    let (_, v) = h
        .tool(
            ADMIN,
            "krino.add_instance",
            json!({"name": "missing-cred", "base_url": stub_base, "credential_ref": "missing-key"}),
        )
        .await;
    assert!(v.get("error").is_some(), "{v}");
    assert_eq!(v["error"]["data"]["kind"], "invalid_params", "{v}");
    let (_, v) = h
        .tool(
            ADMIN,
            "krino.add_instance",
            json!({"name": "missing-cred", "base_url": stub_base, "credential_ref": "missing-key", "validate": false}),
        )
        .await;
    assert!(v.get("error").is_some(), "{v}");
    assert_eq!(v["error"]["data"]["kind"], "invalid_params", "{v}");

    // Credential path traversal and malformed JSON/non-key credential files
    // are rejected without exposing file contents.
    for bad_ref in ["../secret", "sub/key", ".", ""] {
        let (_, v) = h
            .tool(
                ADMIN,
                "krino.add_instance",
                json!({"name": "bad-cred", "base_url": stub_base, "credential_ref": bad_ref, "validate": false}),
            )
            .await;
        assert!(v.get("error").is_some(), "{bad_ref}: {v}");
        assert_eq!(
            v["error"]["data"]["kind"], "invalid_params",
            "{bad_ref}: {v}"
        );
    }
    for bad_file in ["bad-json", "no-key"] {
        let (_, v) = h
            .tool(
                ADMIN,
                "krino.add_instance",
                json!({"name": "bad-cred", "base_url": stub_base, "credential_ref": bad_file, "validate": false}),
            )
            .await;
        assert!(v.get("error").is_some(), "{bad_file}: {v}");
        assert_eq!(
            v["error"]["data"]["kind"], "invalid_params",
            "{bad_file}: {v}"
        );
        assert!(!v.to_string().contains("not json"), "{bad_file}: {v}");
    }

    // Register the loopback stub instance (read-only by default) and
    // verify the native operator MCP handshake ran without Origin.
    let (status, v) = h
        .tool(
            ADMIN,
            "krino.add_instance",
            json!({"name": "stub", "base_url": stub_base, "credential_ref": "krino-key"}),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    let inst = Harness::structured(&v);
    assert_eq!(inst["name"], "stub");
    assert_eq!(inst["base_url"], stub_base);
    assert_eq!(inst["credential_ref"], "krino-key");
    assert_eq!(inst["allow_writes"], false);
    assert_eq!(inst["enabled"], true);
    assert!(!v.to_string().contains(OPERATOR_KEY), "{v}");
    let methods = stub.rpc_methods();
    assert!(methods.iter().any(|m| m == "initialize"), "{methods:?}");
    assert!(methods.iter().any(|m| m == "tools/list"), "{methods:?}");
    assert!(!*stub.saw_origin.lock().unwrap());

    let (_, v) = h.tool(USER, "krino.list_instances", json!({})).await;
    let list = Harness::structured(&v);
    assert_eq!(list["instances"][0]["name"], "stub", "{v}");
    assert!(!v.to_string().contains(OPERATOR_KEY), "{v}");

    // krino.admin implies krino.use for calls as well as discovery.
    let (_, v) = h.tool(ADMIN, "krino.get_health", json!({})).await;
    assert_eq!(Harness::structured(&v)["instance"], "stub", "{v}");

    // Read tools: safe projections only.
    let (_, v) = h.tool(USER, "krino.get_health", json!({})).await;
    let health = Harness::structured(&v);
    assert_eq!(health["instance"], "stub");
    assert_eq!(health["ok"], true);
    assert_eq!(health["service"], "krino");
    assert_eq!(health["version"], "0.1.0-stub");
    assert!(health.get("secret_extra").is_none(), "{v}");
    assert!(!v.to_string().contains("do-not-leak-health"), "{v}");

    let (_, v) = h.tool(USER, "krino.list_missions", json!({})).await;
    let missions = Harness::structured(&v);
    assert_eq!(missions["instance"], "stub");
    assert_eq!(missions["total"], 2);
    assert_eq!(missions["truncated"], false);
    assert_eq!(missions["missions"][0]["id"], 1);
    assert_eq!(missions["missions"][0]["title"], "First mission");
    assert_eq!(missions["missions"][0]["code"], "T-1");
    let text = v.to_string();
    for forbidden in [
        "secret-setting",
        "secret-approval",
        "secret-agent",
        "handoff-secret",
        "secret-route",
        "secret-model",
        "secret-tool",
        "autopilot",
    ] {
        assert!(!text.contains(forbidden), "leaked {forbidden}: {v}");
    }
    // Limit bounds the projection.
    let (_, v) = h
        .tool(USER, "krino.list_missions", json!({"limit": 1}))
        .await;
    let limited = Harness::structured(&v);
    assert_eq!(limited["missions"].as_array().unwrap().len(), 1);
    assert_eq!(limited["total"], 2);
    assert_eq!(limited["truncated"], true);

    let (_, v) = h
        .tool(USER, "krino.get_mission", json!({"mission_id": 1}))
        .await;
    let mission = Harness::structured(&v);
    assert_eq!(mission["mission"]["id"], 1);
    assert_eq!(mission["mission"]["title"], "First mission");
    assert_eq!(mission["subtasks"].as_array().unwrap().len(), 1);
    assert_eq!(mission["subtasks"][0]["id"], 3);
    assert_eq!(mission["message_count"], 1);
    assert_eq!(mission["evidence_count"], 1);
    let text = v.to_string();
    assert!(!text.contains("secret-message-body"), "{v}");
    assert!(!text.contains("secret-evidence"), "{v}");
    let (_, v) = h
        .tool(USER, "krino.get_mission", json!({"mission_id": 999}))
        .await;
    assert_eq!(v["error"]["data"]["kind"], "not_found", "{v}");

    let (_, v) = h.tool(USER, "krino.list_sessions", json!({})).await;
    let sessions = Harness::structured(&v);
    assert_eq!(sessions["sessions"][0]["id"], "sess-1");
    assert_eq!(sessions["sessions"][0]["name"], "First session");
    assert_eq!(sessions["next"], "12");
    assert!(!v.to_string().contains("secret-conversation-field"), "{v}");
    let (_, v) = h
        .tool(USER, "krino.list_sessions", json!({"before": "12"}))
        .await;
    let page = Harness::structured(&v);
    assert_eq!(page["sessions"][0]["id"], "sess-0");
    assert_eq!(page["next"], Value::Null);
    let (_, v) = h
        .tool(USER, "krino.list_sessions", json!({"before": "abc"}))
        .await;
    assert_eq!(v["error"]["data"]["kind"], "invalid_params", "{v}");

    let (_, v) = h
        .tool(USER, "krino.get_session", json!({"session_id": "sess-1"}))
        .await;
    let detail = Harness::structured(&v);
    assert_eq!(detail["session"]["id"], "sess-1");
    assert_eq!(detail["session"]["name"], "First session");
    assert_eq!(detail["task"]["id"], 1);
    assert_eq!(detail["counts"]["runs"], 1);
    assert_eq!(detail["counts"]["events"], 1);
    assert_eq!(detail["counts"]["questions"], 1);
    assert_eq!(detail["counts"]["messages"], 1);
    let text = v.to_string();
    for forbidden in [
        "secret-mail",
        "secret-event",
        "secret-question",
        "secret-output",
        "secret-run",
        "secret-link",
        "env-secret",
        "attention-secret",
        "pending-secret",
        "autopilot",
        "secret-model",
    ] {
        assert!(!text.contains(forbidden), "leaked {forbidden}: {v}");
    }

    // Read-only default: write tools are refused before any remote POST.
    let before = stub.api_calls().len();
    for (tool, args) in [
        (
            "krino.create_mission",
            json!({"title": "New", "brief": "Do it"}),
        ),
        ("krino.create_session", json!({"prompt": "Hello"})),
        (
            "krino.message_assistant",
            json!({"text": "Hello assistant"}),
        ),
        (
            "krino.send_session_message",
            json!({"session_id": "sess-1", "text": "Hi"}),
        ),
    ] {
        let (_, v) = h.tool(USER, tool, args).await;
        assert!(v.get("error").is_some(), "{tool}: {v}");
        assert_eq!(v["error"]["data"]["kind"], "forbidden", "{tool}: {v}");
    }
    let after = stub.api_calls();
    assert_eq!(after.len(), before);
    assert!(
        !after
            .iter()
            .any(|c| c["method"] == "POST" && c["path"] == "/api/missions"),
        "{after:?}"
    );

    // Unknown override fields are denied by the typed parameter schema.
    let (_, v) = h
        .tool(
            USER,
            "krino.create_mission",
            json!({"title": "New", "brief": "Do it", "permissions": "autopilot"}),
        )
        .await;
    let rejected = v.get("error").is_some() || v.pointer("/result/isError") == Some(&json!(true));
    assert!(rejected, "{v}");
    assert_eq!(stub.api_calls().len(), before);

    // Explicit write opt-in for the instance.
    let (status, v) = h
        .tool(
            ADMIN,
            "krino.add_instance",
            json!({
                "name": "stub",
                "base_url": stub_base,
                "credential_ref": "krino-key",
                "allow_writes": true
            }),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(Harness::structured(&v)["allow_writes"], true);

    // On a write-enabled instance, unknown/override fields are rejected by
    // the typed schema (not by require_writes) before any upstream call.
    let before_extra = stub.api_calls().len();
    for (args, field) in [
        (json!({"text": "Hello", "undo": true}), "undo"),
        (
            json!({"text": "Hello", "session_id": "assistant-sess-1"}),
            "session_id",
        ),
        (
            json!({"text": "Hello", "permissions": "autopilot"}),
            "permissions",
        ),
        (json!({"text": "Hello", "model": "secret-model"}), "model"),
        (json!({"text": "Hello", "tool": "secret-tool"}), "tool"),
        (
            json!({"text": "Hello", "workspace": "/work/project"}),
            "workspace",
        ),
    ] {
        let (_, v) = h.tool(USER, "krino.message_assistant", args).await;
        assert!(v.get("error").is_none(), "{v}");
        assert_eq!(v.pointer("/result/isError"), Some(&json!(true)), "{v}");
        let message = v
            .pointer("/result/content/0/text")
            .and_then(Value::as_str)
            .unwrap_or("");
        assert!(
            message.contains("failed to deserialize parameters")
                && message.contains(&format!("unknown field `{field}`")),
            "{v}"
        );
    }
    assert_eq!(stub.api_calls().len(), before_extra);

    let (status, v) = h
        .tool(
            USER,
            "krino.create_mission",
            json!({"title": "New mission", "brief": "Do the thing", "done_when": "It works"}),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    let created = Harness::structured(&v);
    assert_eq!(created["mission"]["id"], 9);
    assert_eq!(created["mission"]["title"], "New mission");
    assert_eq!(created["mission"]["done_when"], "It works");
    assert!(!v.to_string().contains("do-not-leak-create-mission"), "{v}");
    let calls = stub.api_calls();
    let post = calls
        .iter()
        .rev()
        .find(|c| c["method"] == "POST" && c["path"] == "/api/missions")
        .expect("POST /api/missions recorded");
    assert_eq!(
        post["body"],
        json!({"title": "New mission", "brief": "Do the thing", "done_when": "It works"})
    );

    let (status, v) = h
        .tool(
            USER,
            "krino.create_session",
            json!({"prompt": "Start work", "name": "Worker"}),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    let created = Harness::structured(&v);
    assert_eq!(created["session"]["id"], "sess-new");
    assert_eq!(created["session"]["name"], "Worker");
    assert!(!v.to_string().contains("do-not-leak-create-session"), "{v}");
    let calls = stub.api_calls();
    let post = calls
        .iter()
        .rev()
        .find(|c| c["method"] == "POST" && c["path"] == "/api/sessions")
        .expect("POST /api/sessions recorded");
    assert_eq!(
        post["body"],
        json!({"prompt": "Start work", "name": "Worker"})
    );

    // These tests cover the narrow request shape and request_id propagation
    // through Stoa. They do not prove native Krino idempotency, replay or
    // conflicting-body behavior; those live in native Krino send_message and
    // need companion tests there.
    let (status, v) = h
        .tool(
            USER,
            "krino.message_assistant",
            json!({"text": "Please review the project", "request_id": "assist-1"}),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    let sent = Harness::structured(&v);
    assert_eq!(sent["instance"], "stub");
    assert_eq!(sent["request_id"], "assist-1");
    assert_eq!(sent["session_id"], "assistant-sess-1");
    assert_eq!(sent["delivery"], "resume");
    assert!(
        !v.to_string().contains("do-not-leak-assistant-delivery"),
        "{v}"
    );
    let calls = stub.api_calls();
    let post = calls
        .iter()
        .rev()
        .find(|c| c["method"] == "POST" && c["path"] == "/api/assistant/message")
        .expect("POST assistant message recorded");
    assert_eq!(
        post["body"],
        json!({"text": "Please review the project", "request_id": "assist-1"})
    );

    let (status, v) = h
        .tool(
            USER,
            "krino.message_assistant",
            json!({"text": "Follow up without request id"}),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    let sent = Harness::structured(&v);
    assert_eq!(sent["instance"], "stub");
    assert_eq!(sent["request_id"], Value::Null);
    assert_eq!(sent["session_id"], "assistant-sess-1");
    let calls = stub.api_calls();
    let post = calls
        .iter()
        .rev()
        .find(|c| c["method"] == "POST" && c["path"] == "/api/assistant/message")
        .expect("POST assistant message recorded");
    assert_eq!(
        post["body"],
        json!({"text": "Follow up without request id"})
    );

    // Local validation rejects bad assistant message inputs before any
    // upstream request.
    let before_invalid = stub.api_calls().len();
    for (args, marker) in [
        (json!({"text": ""}), "text must not be empty"),
        (json!({"text": "   \n "}), "text must not be empty"),
        (
            json!({"text": "x".repeat(8001)}),
            "text must be at most 8000 bytes",
        ),
        (
            json!({"text": "Hello", "request_id": ""}),
            "request_id must be 1-128 printable characters",
        ),
        (
            json!({"text": "Hello", "request_id": "r".repeat(129)}),
            "request_id must be 1-128 printable characters",
        ),
        (
            json!({"text": "Hello", "request_id": "bad\nid"}),
            "request_id must be 1-128 printable characters",
        ),
    ] {
        let (_, v) = h.tool(USER, "krino.message_assistant", args).await;
        assert_eq!(v["error"]["data"]["kind"], "invalid_params", "{v}");
        let message = v["error"]["message"].as_str().unwrap_or("");
        assert!(message.contains(marker), "missing '{marker}': {v}");
    }
    assert_eq!(stub.api_calls().len(), before_invalid);

    // Exact validation boundaries are accepted and propagated unchanged.
    let boundary_text = "x".repeat(8000);
    let boundary_request_id = "r".repeat(128);
    let (status, v) = h
        .tool(
            USER,
            "krino.message_assistant",
            json!({
                "text": boundary_text.clone(),
                "request_id": boundary_request_id.clone()
            }),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    let sent = Harness::structured(&v);
    assert_eq!(sent["request_id"], boundary_request_id);
    assert_eq!(sent["session_id"], "assistant-sess-1");
    let calls = stub.api_calls();
    let post = calls
        .iter()
        .rev()
        .find(|c| c["method"] == "POST" && c["path"] == "/api/assistant/message")
        .expect("POST assistant message recorded");
    assert_eq!(
        post["body"],
        json!({"text": boundary_text, "request_id": boundary_request_id})
    );

    let (status, v) = h
        .tool(
            USER,
            "krino.send_session_message",
            json!({"session_id": "sess-1", "text": "Please continue", "request_id": "req-1"}),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    let sent = Harness::structured(&v);
    assert_eq!(sent["instance"], "stub");
    assert_eq!(sent["request_id"], "req-1");
    assert_eq!(sent["session_id"], "sess-1");
    assert_eq!(sent["delivery"], "resume");
    assert!(!v.to_string().contains("do-not-leak-delivery"), "{v}");
    let calls = stub.api_calls();
    let post = calls
        .iter()
        .rev()
        .find(|c| c["method"] == "POST" && c["path"] == "/api/sessions/sess-1/message")
        .expect("POST session message recorded");
    assert_eq!(
        post["body"],
        json!({"text": "Please continue", "request_id": "req-1"})
    );

    // Revocation is administrative; afterwards discovery is honest.
    let (status, _) = h
        .tool(USER, "krino.remove_instance", json!({"name": "stub"}))
        .await;
    assert_eq!(status, 403);
    let (status, v) = h
        .tool(ADMIN, "krino.remove_instance", json!({"name": "stub"}))
        .await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(Harness::structured(&v)["removed"], "stub");
    let (_, v) = h.tool(USER, "krino.list_instances", json!({})).await;
    assert_eq!(Harness::structured(&v)["instances"], json!([]));
    let (_, v) = h.tool(USER, "krino.get_health", json!({})).await;
    assert_eq!(v["error"]["data"]["kind"], "not_found", "{v}");
}

#[tokio::test]
async fn krino_assistant_message_fails_closed_when_route_refused() {
    let (stub_base, stub) = spawn_stub().await;
    let h = spawn_harness(true).await;
    let (status, v) = h
        .tool(
            ADMIN,
            "krino.add_instance",
            json!({
                "name": "refuse",
                "base_url": stub_base,
                "credential_ref": "krino-refuse-assistant",
                "allow_writes": true,
                "validate": false
            }),
        )
        .await;
    assert_eq!(status, 200, "{v}");

    let (_, v) = h
        .tool(
            USER,
            "krino.message_assistant",
            json!({"text": "Please review", "request_id": "assist-refused"}),
        )
        .await;
    assert_eq!(v["error"]["data"]["kind"], "invalid_params", "{v}");
    let message = v["error"]["message"].as_str().unwrap_or("");
    assert!(
        message.contains("/api/assistant/message isn't available"),
        "{v}"
    );
    assert!(message.len() < 1000, "{v}");
    let calls = stub.api_calls();
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert_eq!(calls[0]["method"], "POST");
    assert_eq!(calls[0]["path"], "/api/assistant/message");
    assert_eq!(
        calls[0]["body"],
        json!({"text": "Please review", "request_id": "assist-refused"})
    );
    assert!(
        !calls.iter().any(|c| c["path"]
            .as_str()
            .is_some_and(|p| p.starts_with("/api/sessions/"))),
        "must not fall back to assistant session mutation: {calls:?}"
    );
}

#[tokio::test]
async fn krino_assistant_message_requires_response_session_id() {
    let (stub_base, stub) = spawn_stub().await;
    let h = spawn_harness(true).await;
    let (status, v) = h
        .tool(
            ADMIN,
            "krino.add_instance",
            json!({
                "name": "no-session",
                "base_url": stub_base,
                "credential_ref": "krino-assistant-no-session",
                "allow_writes": true,
                "validate": false
            }),
        )
        .await;
    assert_eq!(status, 200, "{v}");

    let (_, v) = h
        .tool(
            USER,
            "krino.message_assistant",
            json!({"text": "Please review", "request_id": "assist-no-session"}),
        )
        .await;
    assert_eq!(v["error"]["data"]["kind"], "invalid_params", "{v}");
    let message = v["error"]["message"].as_str().unwrap_or("");
    assert!(message.contains("had no session_id"), "{v}");
    let calls = stub.api_calls();
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert_eq!(calls[0]["method"], "POST");
    assert_eq!(calls[0]["path"], "/api/assistant/message");
    assert_eq!(
        calls[0]["body"],
        json!({"text": "Please review", "request_id": "assist-no-session"})
    );
}

#[tokio::test]
async fn krino_http_requires_explicit_loopback_opt_in_and_rejects_redirects() {
    let (stub_base, _stub) = spawn_stub().await;
    let h = spawn_harness(false).await;
    // Loopback HTTP is refused unless the synthetic-test opt-in is set.
    let (_, v) = h
        .tool(
            ADMIN,
            "krino.add_instance",
            json!({"name": "stub", "base_url": stub_base, "credential_ref": "krino-key", "validate": false}),
        )
        .await;
    assert!(v.get("error").is_some(), "{v}");
    assert_eq!(v["error"]["data"]["kind"], "invalid_params", "{v}");

    // A redirect from the operator MCP is refused and never followed with
    // the bearer key attached: the local redirect target sees no hit.
    let (target, hits) = spawn_redirect_target().await;
    let redirect = spawn_redirect_stub(target).await;
    let h = spawn_harness(true).await;
    let (_, v) = h
        .tool(
            ADMIN,
            "krino.add_instance",
            json!({"name": "redirect", "base_url": redirect, "credential_ref": "krino-key"}),
        )
        .await;
    assert!(v.get("error").is_some(), "{v}");
    assert_eq!(*hits.lock().unwrap(), 0);
    let (_, v) = h.tool(ADMIN, "krino.list_instances", json!({})).await;
    assert_eq!(Harness::structured(&v)["instances"], json!([]));
}

#[tokio::test]
async fn krino_multi_instance_selection_and_bearer_isolation() {
    let (stub_base, stub) = spawn_stub().await;
    let h = spawn_harness(true).await;

    // Zero registered: default and explicit both fail cleanly.
    let (_, v) = h.tool(USER, "krino.get_health", json!({})).await;
    assert_eq!(v["error"]["data"]["kind"], "not_found", "{v}");
    let (_, v) = h
        .tool(USER, "krino.get_health", json!({"instance": "unknown"}))
        .await;
    assert_eq!(v["error"]["data"]["kind"], "not_found", "{v}");

    // Register two enabled instances with separate credentials (one plain,
    // one JSON operator_key file) and one disabled instance.
    for (name, cred, enabled) in [
        ("alpha", "krino-key-a", true),
        ("beta", "krino-key-json", true),
        ("parked", "krino-key-disabled", false),
    ] {
        let (status, v) = h
            .tool(
                ADMIN,
                "krino.add_instance",
                json!({
                    "name": name,
                    "base_url": stub_base,
                    "credential_ref": cred,
                    "enabled": enabled,
                    "validate": false
                }),
            )
            .await;
        assert_eq!(status, 200, "{name}: {v}");
        assert_eq!(Harness::structured(&v)["enabled"], enabled, "{name}: {v}");
    }

    // Multiple enabled: omission requires an explicit instance; no upstream
    // request is made.
    let before = stub.bearers().len();
    let (_, v) = h.tool(USER, "krino.get_health", json!({})).await;
    assert_eq!(v["error"]["data"]["kind"], "invalid_params", "{v}");
    let msg = v["error"]["message"].as_str().unwrap_or("");
    assert!(msg.contains("alpha") && msg.contains("beta"), "{v}");
    assert_eq!(stub.bearers().len(), before);

    // Explicit selection uses that instance's own bearer credential.
    let (_, v) = h
        .tool(USER, "krino.get_health", json!({"instance": "alpha"}))
        .await;
    assert_eq!(Harness::structured(&v)["instance"], "alpha", "{v}");
    assert_eq!(stub.bearers().last().cloned(), Some("alpha".to_string()));
    let (_, v) = h
        .tool(USER, "krino.get_health", json!({"instance": "beta"}))
        .await;
    assert_eq!(Harness::structured(&v)["instance"], "beta", "{v}");
    assert_eq!(stub.bearers().last().cloned(), Some("beta".to_string()));

    // Disabled and unknown instances fail before any upstream request.
    let before = stub.bearers().len();
    let (_, v) = h
        .tool(USER, "krino.get_health", json!({"instance": "parked"}))
        .await;
    assert_eq!(v["error"]["data"]["kind"], "invalid_params", "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("disabled"),
        "{v}"
    );
    let (_, v) = h
        .tool(USER, "krino.get_health", json!({"instance": "ghost"}))
        .await;
    assert_eq!(v["error"]["data"]["kind"], "not_found", "{v}");
    assert_eq!(stub.bearers().len(), before);

    // One enabled remains after disabling beta: default selection resolves it.
    let (status, v) = h
        .tool(
            ADMIN,
            "krino.add_instance",
            json!({
                "name": "beta",
                "base_url": stub_base,
                "credential_ref": "krino-key-json",
                "enabled": false,
                "validate": false
            }),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    let (_, v) = h.tool(USER, "krino.get_health", json!({})).await;
    assert_eq!(Harness::structured(&v)["instance"], "alpha", "{v}");
    assert_eq!(stub.bearers().last().cloned(), Some("alpha".to_string()));

    // Zero enabled: default is not_found.
    let (status, v) = h
        .tool(
            ADMIN,
            "krino.add_instance",
            json!({
                "name": "alpha",
                "base_url": stub_base,
                "credential_ref": "krino-key-a",
                "enabled": false,
                "validate": false
            }),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    let (_, v) = h.tool(USER, "krino.get_health", json!({})).await;
    assert_eq!(v["error"]["data"]["kind"], "not_found", "{v}");
}

#[tokio::test]
async fn krino_revalidates_stored_base_url_against_current_loopback_opt_in() {
    let (stub_base, stub) = spawn_stub().await;
    let root = new_test_root();
    let h = spawn_harness_at(root.clone(), true, None).await;
    let (status, v) = h
        .tool(
            ADMIN,
            "krino.add_instance",
            json!({
                "name": "stored",
                "base_url": stub_base,
                "credential_ref": "krino-key",
                "validate": false
            }),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    let before = stub.bearers().len();

    // Restart with loopback HTTP opt-in disabled: the stored URL remains in
    // the registry, but every use revalidates and refuses before a request.
    let h2 = spawn_harness_at(root.clone(), false, None).await;
    let (_, v) = h2.tool(USER, "krino.list_instances", json!({})).await;
    assert_eq!(
        Harness::structured(&v)["instances"][0]["name"],
        "stored",
        "{v}"
    );
    let (_, v) = h2.tool(USER, "krino.get_health", json!({})).await;
    assert_eq!(v["error"]["data"]["kind"], "invalid_params", "{v}");
    assert_eq!(stub.bearers().len(), before);

    // Re-enabling the explicit opt-in makes the stored instance usable again.
    let h3 = spawn_harness_at(root, true, None).await;
    let (_, v) = h3.tool(USER, "krino.get_health", json!({})).await;
    assert_eq!(Harness::structured(&v)["instance"], "stored", "{v}");
    assert_eq!(stub.bearers().len(), before + 1);
}

#[tokio::test]
async fn krino_seed_insert_if_absent_and_persists_across_restart() {
    let (stub_base, _stub) = spawn_stub().await;
    let root = new_test_root();
    let seed = root.join("seed-krino.json");
    std::fs::write(
        &seed,
        json!([
            {
                "name": "seeded",
                "base_url": stub_base,
                "credential_ref": "krino-key",
                "allow_writes": false
            },
            {
                "name": "seeded-disabled",
                "base_url": stub_base,
                "credential_ref": "krino-key-b",
                "enabled": false
            }
        ])
        .to_string(),
    )
    .unwrap();
    let h = spawn_harness_at(root.clone(), true, Some(seed.clone())).await;
    let (_, v) = h.tool(USER, "krino.list_instances", json!({})).await;
    let instances = Harness::structured(&v)["instances"].clone();
    let list = instances.as_array().unwrap();
    assert_eq!(list.len(), 2, "{v}");
    let seeded = list.iter().find(|i| i["name"] == "seeded").unwrap();
    assert_eq!(seeded["allow_writes"], false);
    assert_eq!(seeded["enabled"], true);
    let disabled = list
        .iter()
        .find(|i| i["name"] == "seeded-disabled")
        .unwrap();
    assert_eq!(disabled["enabled"], false);

    // Admin edit persists and is not overwritten by the seed on restart.
    let (status, v) = h
        .tool(
            ADMIN,
            "krino.add_instance",
            json!({
                "name": "seeded",
                "base_url": stub_base,
                "credential_ref": "krino-key",
                "allow_writes": true,
                "validate": false
            }),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    let h2 = spawn_harness_at(root.clone(), true, Some(seed)).await;
    let (_, v) = h2.tool(USER, "krino.list_instances", json!({})).await;
    let instances = Harness::structured(&v)["instances"].clone();
    let seeded = instances
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["name"] == "seeded")
        .unwrap()
        .clone();
    assert_eq!(seeded["allow_writes"], true, "{v}");

    // A runtime-added instance persists across restart even without the seed.
    let (status, v) = h2
        .tool(
            ADMIN,
            "krino.add_instance",
            json!({
                "name": "runtime",
                "base_url": stub_base,
                "credential_ref": "krino-key-a",
                "validate": false
            }),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    let h3 = spawn_harness_at(root, true, None).await;
    let (_, v) = h3.tool(USER, "krino.list_instances", json!({})).await;
    let instances = Harness::structured(&v)["instances"].clone();
    let list = instances.as_array().unwrap();
    let names: Vec<&str> = list.iter().map(|i| i["name"].as_str().unwrap()).collect();
    assert_eq!(names, vec!["runtime", "seeded", "seeded-disabled"]);
    let seeded = list.iter().find(|i| i["name"] == "seeded").unwrap();
    assert_eq!(seeded["allow_writes"], true);
    let runtime = list.iter().find(|i| i["name"] == "runtime").unwrap();
    assert_eq!(runtime["enabled"], true);
    assert_eq!(runtime["allow_writes"], false);
    assert_eq!(runtime["credential_ref"], "krino-key-a");
}

#[tokio::test]
async fn krino_bounded_errors_missing_api_and_response_limit() {
    let (stub_base, _stub) = spawn_stub().await;
    let h = spawn_harness(true).await;

    // Missing api tool in tools/list fails validation and is not saved.
    let (_, v) = h
        .tool(
            ADMIN,
            "krino.add_instance",
            json!({
                "name": "no-api",
                "base_url": stub_base,
                "credential_ref": "krino-no-api"
            }),
        )
        .await;
    assert!(v.get("error").is_some(), "{v}");
    assert_eq!(v["error"]["data"]["kind"], "invalid_params", "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("api tool"),
        "{v}"
    );
    let (_, v) = h.tool(USER, "krino.list_instances", json!({})).await;
    assert_eq!(Harness::structured(&v)["instances"], json!([]), "{v}");

    // Representative transport/RPC errors map to bounded kinds/messages.
    for (name, cred) in [
        ("http-error", "krino-http-error"),
        ("rpc-error", "krino-rpc-error"),
        ("bad-json", "krino-bad-json"),
        ("oversize", "krino-oversize"),
    ] {
        let (status, v) = h
            .tool(
                ADMIN,
                "krino.add_instance",
                json!({
                    "name": name,
                    "base_url": stub_base,
                    "credential_ref": cred,
                    "validate": false
                }),
            )
            .await;
        assert_eq!(status, 200, "{name}: {v}");
    }
    let assert_bounded = |v: &Value, kind: &str, marker: &str| {
        assert_eq!(v["error"]["data"]["kind"], kind, "{v}");
        let message = v["error"]["message"].as_str().unwrap_or("");
        assert!(
            message.len() < 1000,
            "error message is not bounded: {} bytes: {message}",
            message.len()
        );
        assert!(message.contains(marker), "{marker}: {v}");
    };
    let (_, v) = h
        .tool(USER, "krino.get_health", json!({"instance": "http-error"}))
        .await;
    assert_bounded(&v, "upstream_error", "UPSTREAM_BOOM");
    assert!(!v.to_string().contains(&"x".repeat(600)), "{v}");
    let (_, v) = h
        .tool(USER, "krino.get_health", json!({"instance": "rpc-error"}))
        .await;
    assert_bounded(&v, "invalid_params", "-32602");
    assert!(!v.to_string().contains(&"r".repeat(600)), "{v}");
    let (_, v) = h
        .tool(USER, "krino.get_health", json!({"instance": "bad-json"}))
        .await;
    assert_bounded(&v, "upstream_error", "NonJson");
    let (_, v) = h
        .tool(USER, "krino.get_health", json!({"instance": "oversize"}))
        .await;
    assert_bounded(&v, "upstream_error", "exceeds limit");

    // Representative api-tool error is mapped and bounded too.
    let (status, v) = h
        .tool(
            ADMIN,
            "krino.add_instance",
            json!({
                "name": "normal",
                "base_url": stub_base,
                "credential_ref": "krino-key",
                "validate": false
            }),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    let (_, v) = h
        .tool(
            USER,
            "krino.get_mission",
            json!({"instance": "normal", "mission_id": 500}),
        )
        .await;
    assert_bounded(&v, "upstream_error", "INTERNAL_BANG");
    assert!(!v.to_string().contains(&"e".repeat(600)), "{v}");
}
